#include <chrono>
#include <cstdlib>
#include <fstream>
#include <iterator>
#include <iostream>
#include <memory>
#include <sstream>
#include <string>
#include <vector>
#ifdef NVAT_PRIVATE_IPC_PROBE
#include <sys/prctl.h>
#include <sys/resource.h>
#include <unistd.h>
#endif

#include <jwt-cpp/jwt.h>
#include <jwt-cpp/traits/nlohmann-json/traits.h>
#include <openssl/ec.h>
#include <openssl/pem.h>
#include "nv_attestation/gpu/evidence.h"
#include "nv_attestation/gpu/verify.h"
#include "nv_attestation/init.h"
#include "nv_attestation/nv_jwt.h"

namespace nv = nvattestation;

namespace {
unsigned checks = 0;

void require(bool value, const char* code) {
    if (!value) {
        std::cout << "FAIL " << code << "\n";
        std::exit(1);
    }
    ++checks;
}

class SilentLogger final : public nv::ILogger {
public:
    unsigned log_calls = 0;
    bool should_log(nv::LogLevel, const std::string&, const std::string&, int) override {
        return false;
    }
    void log(nv::LogLevel, const std::string&, const std::string&,
             const std::string&, int) override {
        ++log_calls;
    }
    void flush() override {}
};

class DenyRim final : public nv::IRimStore {
public:
    unsigned calls = 0;
    nv::Error get_rim(const std::string&, nv::RimDocument&) override {
        ++calls;
        return nv::Error::BadArgument;
    }
};

class DenyOcsp final : public nv::IOcspHttpClient {
public:
    unsigned calls = 0;
    nv::Error get_ocsp_response(
        const nv::nv_unique_ptr<X509>&, const nv::nv_unique_ptr<X509>&,
        const nv::nv_unique_ptr<stack_st_X509>&,
        const nv::nv_unique_ptr<X509_STORE>&, nv::NvOcspResponse&) override {
        ++calls;
        return nv::Error::BadArgument;
    }
};

void supplied_reports() {
    auto rim = std::make_shared<DenyRim>();
    auto ocsp = std::make_shared<DenyOcsp>();
    nv::LocalGpuVerifier verifier;
    require(nv::LocalGpuVerifier::create(verifier, rim, ocsp, nv::DetachedEATOptions{})
                == nv::Error::Ok, "local_verifier_create");
    const std::vector<uint8_t> nonce(32, 0x42);
    const std::string nonce_hex(64, '0');
    nv::EvidencePolicy policy;
    for (const auto* malformed : {"not-json", "{}", "[{}]"}) {
        nv::GpuEvidenceSourceFromJsonString source;
        require(nv::GpuEvidenceSourceFromJsonString::create(malformed, source)
                    != nv::Error::Ok, "malformed_json_accepted");
    }
    nv::GpuEvidenceSourceFromJsonString source;
    const std::string supplied =
        "[{\"arch\":\"HOPPER\",\"nonce\":\"" + nonce_hex +
        "\",\"evidence\":\"AAAA\",\"certificate\":\"AAAA\"}]";
    require(nv::GpuEvidenceSourceFromJsonString::create(supplied, source)
                == nv::Error::Ok, "json_source_create");
    std::vector<std::shared_ptr<nv::GpuEvidence>> collection;
    require(source.get_evidence(nonce, collection) != nv::Error::Ok,
            "json_nonce_mismatch_accepted");
    require(source.get_evidence(std::vector<uint8_t>(32, 0), collection)
                == nv::Error::Ok, "json_source_collect");
    require(collection.size() == 1, "json_source_count");
    {
        nv::ClaimsCollection claims;
        require(verifier.verify_evidence(collection, policy, nullptr, claims)
                    != nv::Error::Ok, "json_invalid_report_accepted");
        require(claims.size() == 0, "json_invalid_report_claims");
    }
    for (const auto size : {0u, 1u, 8u, 128u, 1024u}) {
        auto evidence = std::make_shared<nv::GpuEvidence>(
            nv::GpuArchitecture::Hopper, 0, "", std::vector<uint8_t>(size, 0),
            "synthetic-invalid-certificate", nonce);
        nv::ClaimsCollection claims;
        require(verifier.verify_evidence({evidence}, policy, nullptr, claims)
                    != nv::Error::Ok, "synthetic_report_accepted");
        require(claims.size() == 0, "synthetic_report_claims");
    }
    nv::ClaimsCollection empty_claims;
    require(verifier.verify_evidence({}, policy, nullptr, empty_claims)
                != nv::Error::Ok, "empty_device_set_accepted");
    require(rim->calls == 0 && ocsp->calls == 0, "invalid_report_collateral_call");
}

void zero_leeway() {
    // Ephemeral test signers exercise only the official JWT primitive.
    // They are not NVIDIA trust anchors or positive NRAS appraisal fixtures.
    std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> context(
        EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr), EVP_PKEY_CTX_free);
    require(context && EVP_PKEY_keygen_init(context.get()) == 1, "test_key_context");
    require(EVP_PKEY_CTX_set_ec_paramgen_curve_nid(context.get(), NID_secp384r1) == 1,
            "test_key_curve");
    EVP_PKEY* raw_key = nullptr;
    require(EVP_PKEY_keygen(context.get(), &raw_key) == 1, "test_key_generation");
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(raw_key, EVP_PKEY_free);
    std::unique_ptr<BIO, decltype(&BIO_free)> private_bio(BIO_new(BIO_s_mem()), BIO_free);
    std::unique_ptr<BIO, decltype(&BIO_free)> public_bio(BIO_new(BIO_s_mem()), BIO_free);
    require(private_bio && public_bio, "test_key_buffers");
    require(PEM_write_bio_PrivateKey(private_bio.get(), key.get(), nullptr, nullptr,
                                    0, nullptr, nullptr) == 1, "test_private_key");
    require(PEM_write_bio_PUBKEY(public_bio.get(), key.get()) == 1, "test_public_key");
    char* private_data = nullptr;
    char* public_data = nullptr;
    const auto private_size = BIO_get_mem_data(private_bio.get(), &private_data);
    const auto public_size = BIO_get_mem_data(public_bio.get(), &public_data);
    require(private_size > 0 && public_size > 0, "test_key_serialization");
    const std::string private_key(private_data, static_cast<size_t>(private_size));
    const std::string public_key(public_data, static_cast<size_t>(public_size));
    const auto now = std::chrono::system_clock::time_point(std::chrono::seconds(1700000000));
    nv::JwtValidationOptions options;
    options.clock_skew_leeway_seconds = 0;
    const nv::Jwk jwk{"test-kid", public_key};
    auto sign = [&](int issued, int not_before, int expiry) {
        return jwt::create<jwt::traits::nlohmann_json>()
            .set_issuer("https://verifier.example")
            .set_header_claim("kid", jwt::basic_claim<jwt::traits::nlohmann_json>(
                                         std::string("test-kid")))
            .set_issued_at(now + std::chrono::seconds(issued))
            .set_not_before(now + std::chrono::seconds(not_before))
            .set_expires_at(now + std::chrono::seconds(expiry))
            .sign(jwt::algorithm::es384("", private_key, "", ""));
    };
    auto reject = [&](const std::string& token, const std::string& issuer) {
        std::string payload = "stale-output";
        require(nv::NvJwt::validate_and_decode(
                    token, jwk, options, issuer, nv::Error::NrasTokenInvalid,
                    true, now, payload) != nv::Error::Ok, "invalid_jwt_accepted");
        require(payload.empty(), "invalid_jwt_payload_retained");
    };
    reject("", "https://verifier.example");
    reject("a.b.c", "https://verifier.example");
    reject(sign(1, 0, 300), "https://verifier.example");
    reject(sign(-300, 1, 300), "https://verifier.example");
    reject(sign(-300, -300, -1), "https://verifier.example");
    reject(sign(0, 0, 300), "https://wrong-issuer.example");
    auto damaged = sign(0, 0, 300);
    damaged[damaged.rfind('.') + 1] =
        damaged[damaged.rfind('.') + 1] == 'A' ? 'B' : 'A';
    reject(damaged, "https://verifier.example");
    const auto hmac = jwt::create<jwt::traits::nlohmann_json>()
        .set_issuer("https://verifier.example")
        .set_header_claim("kid", jwt::basic_claim<jwt::traits::nlohmann_json>(
                                     std::string("test-kid")))
        .sign(jwt::algorithm::hs256(public_key));
    reject(hmac, "https://verifier.example");
    const auto unsigned_token = jwt::create<jwt::traits::nlohmann_json>()
        .set_issuer("https://verifier.example")
        .set_header_claim("kid", jwt::basic_claim<jwt::traits::nlohmann_json>(
                                     std::string("test-kid")))
        .sign(jwt::algorithm::none{});
    reject(unsigned_token, "https://verifier.example");
    const auto missing_kid = jwt::create<jwt::traits::nlohmann_json>()
        .set_issuer("https://verifier.example")
        .sign(jwt::algorithm::es384("", private_key, "", ""));
    reject(missing_kid, "https://verifier.example");
    // Record the primitive's exact expiry-boundary behavior separately.
    std::string payload;
    const auto boundary = nv::NvJwt::validate_and_decode(
        sign(-300, -300, 0), jwk, options, "https://verifier.example",
        nv::Error::NrasTokenInvalid, true, now, payload);
    std::cout << "expiry_equality="
              << (boundary == nv::Error::Ok ? "accepted_requires_policy_rejection" : "rejected")
              << "\n";
}

void mapping_presence() {
    // This is a mapper regression, not authenticated evidence.
    const auto missing_ocsp_fields = nlohmann::json::parse(
        R"({"x-nvidia-cert-expiration-date":"2099-01-01T00:00:00Z",)"
        R"("x-nvidia-cert-status":"valid","x-nvidia-cert-ocsp-status":"good"})");
    nv::SerializableCertChainClaims mapped;
    nv::from_json(missing_ocsp_fields, mapped);
    require(mapped.m_ocsp_nonce_matches && mapped.m_ocsp_response_valid,
            "upstream_ocsp_default_behavior_changed");
    require(!missing_ocsp_fields.contains("x-nvidia-cert-ocsp-nonce-matches") &&
                !missing_ocsp_fields.contains("x-nvidia-cert-ocsp-response-valid"),
            "ocsp_presence_regression_fixture");
    std::cout << "missing_ocsp_fields=defaulted_true_requires_presence_rejection\n";
}

void historical_signature_mutation() {
    std::ifstream file(NVAT_HISTORICAL_FIXTURE, std::ios::binary);
    require(file.good(), "historical_fixture_missing");
    std::ostringstream bytes;
    bytes << file.rdbuf();
    std::vector<std::shared_ptr<nv::GpuEvidence>> evidence;
    require(nv::GpuEvidence::collection_from_json(bytes.str(), evidence) == nv::Error::Ok &&
                evidence.size() == 1, "historical_fixture_parse");
    // This checks the signature parser only, not chain/time/OCSP or admission.
    nv::GpuEvidence::AttestationReport parsed;
    require(evidence[0]->get_parsed_attestation_report(parsed) == nv::Error::Ok,
            "historical_signature_baseline");
    auto report = evidence[0]->get_attestation_report();
    require(!report.empty(), "historical_report_empty");
    // Official evidence.cpp splits the final architecture-specific signature.
    report.back() ^= 1;
    evidence[0]->set_attestation_report(report);
    require(evidence[0]->get_parsed_attestation_report(parsed)
                == nv::Error::GpuEvidenceInvalidSignature,
            "historical_signature_mutation_accepted");
}

void official_policy_rejects() {
    auto evaluator = nv::ClaimsEvaluatorFactory::create_overall_result_evaluator();
    require(bool(evaluator), "official_policy_create");
    for (const auto* claims : {
             "[]", "[{}]",
             "[{\"x-nvidia-device-type\":\"gpu\",\"measres\":\"failure\"}]"}) {
        bool matched = true;
        require(evaluator->evaluate_json(claims, matched) == nv::Error::Ok,
                "official_policy_runtime");
        require(!matched, "official_policy_missing_claims_accepted");
    }
}
}

int main() {
#ifdef NVAT_PRIVATE_IPC_PROBE
    std::ostringstream diagnostics;
    auto* protocol = std::cout.rdbuf();
#endif
    try {
#ifdef NVAT_PRIVATE_IPC_PROBE
        for (char** entry = environ; *entry; ++entry) {
            const std::string variable(*entry);
            if (variable.compare(0, 5, "LANG=") &&
                variable.compare(0, 3, "TZ=") &&
                variable.compare(0, 22, "TEEPORT_HELPER_CONFIG=")) return 2;
        }
        struct rlimit limit {};
        for (const auto& item : std::vector<std::pair<int, rlim_t>>{
                 {RLIMIT_AS, 1024ull * 1024 * 1024}, {RLIMIT_CPU, 10},
                 {RLIMIT_NOFILE, 64}, {RLIMIT_CORE, 0}}) {
            if (getrlimit(item.first, &limit) != 0 || limit.rlim_cur != item.second ||
                limit.rlim_max != item.second) return 2;
        }
        if (prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1) return 2;
        const char* config_path = std::getenv("TEEPORT_HELPER_CONFIG");
        if (!config_path) return 2;
        std::ifstream config(config_path, std::ios::binary);
        std::string config_bytes((std::istreambuf_iterator<char>(config)), {});
        if (config_bytes != "{\"purpose\":\"nvat-negative-probe\"}\n") return 2;
        unsigned char header[4] = {};
        if (!std::cin.read(reinterpret_cast<char*>(header), 4)) return 2;
        const unsigned length = (unsigned(header[0]) << 24) | (unsigned(header[1]) << 16) |
                                (unsigned(header[2]) << 8) | unsigned(header[3]);
        const std::string expected = "{\"probe\":\"nvat-native-v1\"}";
        if (length != expected.size()) return 2;
        std::string request(length, '\0');
        if (!std::cin.read(&request[0], length) || request != expected ||
            std::cin.peek() != std::char_traits<char>::eof()) return 2;
        std::cout.rdbuf(diagnostics.rdbuf());
#endif
        auto logger = std::make_shared<SilentLogger>();
        auto options = std::make_shared<nv::SdkOptions>();
        options->logger = logger;
        require(nv::init(options) == nv::Error::Ok, "sdk_init");
        supplied_reports();
        zero_leeway();
        mapping_presence();
        historical_signature_mutation();
        official_policy_rejects();
        require(logger->log_calls == 0, "native_logging_not_disabled");
        nv::shutdown();
        std::cout << "PASS checks=" << checks << " admission=not_tested\n";
#ifdef NVAT_PRIVATE_IPC_PROBE
        std::cout.rdbuf(protocol);
        const std::string response = "{\"status\":\"negative_probe_passed\",\"checks\":" +
            std::to_string(checks) + ",\"admission\":false}";
        unsigned char response_header[4] = {
            static_cast<unsigned char>(response.size() >> 24),
            static_cast<unsigned char>(response.size() >> 16),
            static_cast<unsigned char>(response.size() >> 8),
            static_cast<unsigned char>(response.size()),
        };
        std::cout.write(reinterpret_cast<const char*>(response_header), 4);
        std::cout.write(response.data(), response.size());
#endif
        return 0;
    } catch (...) {
#ifdef NVAT_PRIVATE_IPC_PROBE
        std::cout.rdbuf(protocol);
#else
        std::cout << "FAIL native_exception\n";
#endif
        return 1;
    }
}
