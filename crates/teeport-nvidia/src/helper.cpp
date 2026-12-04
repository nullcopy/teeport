// SPDX-License-Identifier: AGPL-3.0-or-later
// Offline findings only. No finding is an admitted route.
#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <climits>
#include <cstdint>
#include <cstdlib>
#include <ctime>
#include <fcntl.h>
#include <map>
#include <memory>
#include <set>
#include <stdexcept>
#include <string>
#include <sys/stat.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <unistd.h>
#include <vector>

#include <jwt-cpp/jwt.h>
#include <jwt-cpp/traits/nlohmann-json/traits.h>
#include <nlohmann/json.hpp>
#include "ocsp_production_roots.hpp"
#include "ocsp_cache.hpp"
#include "nv_attestation/gpu/verify.h"
#include "nv_attestation/init.h"
#include "nv_attestation/utils.h"

namespace teeport_nvidia {
namespace nv = nvattestation;
using Json = nlohmann::json;
constexpr size_t MAX_BODY = 8 * 1024 * 1024;
constexpr size_t MAX_ARTIFACTS = 16 * 1024 * 1024;
constexpr int64_t MAX_UTC = 4102444800LL;
constexpr int64_t MAX_CERT_UTC = 253402300799LL;
const char* const SDK_REVISION = "14ac893d93b2a9e233bbade7971d51750ffeadd8";

struct Failure { const char* code; };
void need(bool condition, const char* code = "evidence_malformed") {
    if (!condition) throw Failure{code};
}
std::string digest(const std::string& bytes) {
    std::string result;
    need(nv::compute_sha256_hex(bytes, result) == nv::Error::Ok, "verifier_unavailable");
    return result;
}
std::string certificate_digest(X509* certificate) {
    unsigned char bytes[32]; unsigned size = 0;
    need(certificate && X509_digest(certificate, EVP_sha256(), bytes, &size) == 1 &&
         size == 32, "verifier_result_invalid");
    const char* digits = "0123456789abcdef";
    std::string result;
    for (auto byte : bytes) { result += digits[byte >> 4]; result += digits[byte & 15]; }
    return result;
}
std::string certificate_pair(X509* subject, X509* issuer) {
    return certificate_digest(subject) + ":" + certificate_digest(issuer);
}
bool hex(const std::string& value, size_t length) {
    return value.size() == length && value.find_first_not_of("0123456789abcdef") == std::string::npos;
}
void fields(const Json& object, const std::set<std::string>& required,
            const std::set<std::string>& optional = {}) {
    need(object.is_object());
    for (const auto& name : required) need(object.contains(name));
    for (auto i = object.begin(); i != object.end(); ++i)
        need(required.count(i.key()) || optional.count(i.key()));
}
std::string text(const Json& value, size_t maximum = 128) {
    need(value.is_string());
    const auto result = value.get<std::string>();
    need(!result.empty() && result.size() <= maximum);
    return result;
}
int64_t integer(const Json& value) {
    need(value.is_number_integer());
    if (value.is_number_unsigned()) need(value.get<uint64_t>() <= uint64_t(MAX_UTC));
    const auto result = value.get<int64_t>();
    need(result >= 0 && result <= MAX_UTC);
    return result;
}
Json strict_json(const std::string& bytes, size_t maximum = MAX_BODY) {
    need(!bytes.empty() && bytes.size() <= maximum, "resource_limit");
    std::vector<std::set<std::string>> names;
    size_t nodes = 0;
    return Json::parse(bytes, [&](int depth, Json::parse_event_t event, Json& value) {
        need(depth <= 24 && ++nodes <= 131072, "resource_limit");
        if (event == Json::parse_event_t::object_start) names.emplace_back();
        if (event == Json::parse_event_t::key) {
            need(!names.empty() && names.back().insert(value.get<std::string>()).second);
        }
        if (event == Json::parse_event_t::object_end) names.pop_back();
        return true;
    });
}

bool store_file(const std::string& path) {
    if (path.compare(0, 11, "/nix/store/") || path.size() < 45) return false;
    if (path.substr(11, 32).find_first_not_of("0123456789abcdfghijklmnpqrsvwxyz") !=
            std::string::npos || path[43] != '-' || path[44] == '/') return false;
    if (path.find("/../") != std::string::npos || path.find("/./") != std::string::npos)
        return false;
    char resolved[PATH_MAX];
    return realpath(path.c_str(), resolved) && path == resolved;
}
std::string read_fd(int fd, size_t maximum) {
    struct stat status {};
    need(fstat(fd, &status) == 0 && S_ISREG(status.st_mode) && status.st_uid == 0 &&
         !(status.st_mode & 0222) && status.st_size >= 0 &&
         uint64_t(status.st_size) <= maximum, "policy_invalid");
    std::string result(static_cast<size_t>(status.st_size), '\0');
    size_t offset = 0;
    while (offset < result.size()) {
        const auto count = read(fd, &result[offset], result.size() - offset);
        if (count < 0 && errno == EINTR) continue;
        need(count > 0, "policy_invalid");
        offset += size_t(count);
    }
    char extra;
    need(read(fd, &extra, 1) == 0, "policy_invalid");
    return result;
}
std::string immutable(const std::string& path, size_t maximum) {
    need(store_file(path), "policy_invalid");
    const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    need(fd >= 0, "policy_invalid");
    try {
        auto bytes = read_fd(fd, maximum);
        close(fd);
        return bytes;
    } catch (...) { close(fd); throw; }
}
std::string self_fingerprint() {
    std::array<char, PATH_MAX> target {};
    const auto length = readlink("/proc/self/exe", target.data(), target.size() - 1);
    need(length > 0 && size_t(length) < target.size() - 1, "policy_invalid");
    const std::string path(target.data(), size_t(length));
    need(store_file(path), "policy_invalid");
    return digest(immutable(path, 64 * 1024 * 1024));
}

class Silent final : public nv::ILogger {
public:
    bool should_log(nv::LogLevel, const std::string&, const std::string&, int) override { return false; }
    void log(nv::LogLevel, const std::string&, const std::string&, const std::string&, int) override {}
    void flush() override {}
};
struct Interval {
    int64_t lower, upper, lease_end;
    void covers(int64_t start, int64_t end) const {
        need(start < end && lower >= start && upper < end && lease_end < end,
             "collateral_expired");
    }
};
int64_t asn1_utc(const ASN1_TIME* value) {
    struct tm utc {};
    need(value && ASN1_TIME_to_tm(value, &utc) == 1, "verifier_result_invalid");
    const auto seconds = timegm(&utc);
    need(seconds >= 0 && seconds <= MAX_CERT_UTC, "verifier_result_invalid");
    return int64_t(seconds);
}
int64_t utc_text(const Json& value) {
    const auto timestamp = text(value, 20);
    need(timestamp.size() == 20 && timestamp[4] == '-' && timestamp[7] == '-' &&
         timestamp[10] == 'T' && timestamp[13] == ':' && timestamp[16] == ':' &&
         timestamp[19] == 'Z', "verifier_result_invalid");
    struct tm utc {};
    char* end = strptime(timestamp.c_str(), "%Y-%m-%dT%H:%M:%SZ", &utc);
    need(end && !*end, "verifier_result_invalid");
    const auto seconds = timegm(&utc);
    char normalized[32] {};
    struct tm roundtrip {};
    need(seconds >= 0 && seconds <= MAX_CERT_UTC && gmtime_r(&seconds, &roundtrip) &&
         strftime(normalized, sizeof(normalized), "%Y-%m-%dT%H:%M:%SZ", &roundtrip) == 20 &&
         timestamp == normalized, "verifier_result_invalid");
    return int64_t(seconds);
}

struct Config {
    std::string sha, purpose, policy;
    Json keys;
    std::map<std::string, std::string> rims;
    size_t artifact_bytes = 0;
    std::string ocsp_manifest_sha;
    std::shared_ptr<const ocsp::Cache::Artifacts> ocsp_artifacts;
};
std::string artifact(const Json& descriptor, size_t& budget) {
    fields(descriptor, {"path", "sha256"});
    auto path = text(descriptor.at("path"), PATH_MAX - 1);
    auto hash = text(descriptor.at("sha256"), 64);
    need(hex(hash, 64), "policy_invalid");
    auto bytes = immutable(path, std::min(MAX_BODY, budget));
    need(bytes.size() <= budget, "resource_limit");
    budget -= bytes.size();
    need(digest(bytes) == hash, "policy_invalid");
    return bytes;
}
Config configuration() {
    const char* path = std::getenv("TEEPORT_HELPER_CONFIG");
    need(path && std::string(path) == TEEPORT_NVIDIA_CONFIG, "policy_invalid");
    auto bytes = immutable(path, 1024 * 1024);
    need(digest(bytes) == TEEPORT_NVIDIA_CONFIG_SHA256, "policy_invalid");
    auto config = strict_json(bytes, 1024 * 1024);
    fields(config, {"schema", "purpose", "sdk_revision", "policy_sha256", "nras_keys", "rims"},
                  {"ocsp_cache"});
    need(config.at("schema") == "teeport.nvidia.config.v1" &&
         config.at("sdk_revision") == SDK_REVISION, "policy_invalid");
    Config result;
    result.sha = digest(bytes);
    result.purpose = text(config.at("purpose"));
    need(result.purpose == "production" || result.purpose == "qualification", "policy_invalid");
    result.policy = text(config.at("policy_sha256"), 64);
    need(hex(result.policy, 64) && result.policy != std::string(64, '0'), "policy_invalid");
    result.keys = config.at("nras_keys");
    need(result.keys.is_array() && result.keys.size() <= 8, "policy_invalid");
    size_t budget = MAX_ARTIFACTS - bytes.size();
    std::set<std::string> kids;
    for (auto& key : result.keys) {
        fields(key, {"kid", "pem", "not_before", "expires_at"});
        const auto kid = text(key.at("kid"));
        need(kids.insert(kid).second, "policy_invalid");
        need(integer(key.at("not_before")) < integer(key.at("expires_at")), "policy_invalid");
        const auto pem = artifact(key.at("pem"), budget);
        need(pem.size() <= 16384 &&
             pem.find("-----BEGIN PUBLIC KEY-----") == 0 &&
             pem.find("PRIVATE KEY") == std::string::npos, "policy_invalid");
        key["resolved_pem"] = pem;
    }
    const auto& rims = config.at("rims");
    need(rims.is_array() && rims.size() <= 16, "policy_invalid");
    for (const auto& rim : rims) {
        fields(rim, {"id", "artifact"});
        const auto id = text(rim.at("id"), 256);
        need(result.rims.emplace(id, artifact(rim.at("artifact"), budget)).second, "policy_invalid");
    }
    if (config.contains("ocsp_cache")) {
        const auto& descriptor = config.at("ocsp_cache");
        fields(descriptor, {"path", "sha256"});
        const auto manifest = text(descriptor.at("path"), PATH_MAX - 1);
        result.ocsp_manifest_sha = text(descriptor.at("sha256"), 64);
        result.ocsp_artifacts = ocsp::Cache::prepare(manifest, result.ocsp_manifest_sha, budget);
        const auto charged = ocsp::Cache::artifact_bytes(*result.ocsp_artifacts);
        need(charged <= budget, "resource_limit");
        budget -= charged;
    }
    result.artifact_bytes = MAX_ARTIFACTS - budget;
    return result;
}

struct Request {
    Json context;
    std::string mode, evidence, nonce;
    std::set<std::string> devices;
    Interval time;
    bool authenticated_appraisal = false;
};
Request request(const std::string& bytes, const Config& config, const std::string& self) {
    const auto value = strict_json(bytes);
    fields(value, {"schema", "request_id", "evidence_sha256", "nonce", "expected_devices",
                   "policy_sha256", "helper_sha256", "profile", "mode", "time", "evidence"});
    const bool appraisal = value.at("schema") == "teeport.nvidia.appraisal-request.v2";
    need((appraisal || value.at("schema") == "teeport.nvidia.request.v1") &&
         value.at("profile") == "legacy-confidential-v1");
    need(hex(text(value.at("request_id")), 32));
    need(hex(text(value.at("evidence_sha256")), 64) &&
         hex(text(value.at("helper_sha256")), 64));
    need(value.at("helper_sha256") == self && value.at("policy_sha256") == config.policy,
         "policy_invalid");
    Request result;
    result.authenticated_appraisal = appraisal;
    result.evidence = text(value.at("evidence"), MAX_BODY);
    need(result.evidence.size() <= MAX_ARTIFACTS - config.artifact_bytes, "resource_limit");
    need(value.at("evidence_sha256") == digest(result.evidence), "verifier_result_invalid");
    result.nonce = text(value.at("nonce"), 64);
    need(hex(result.nonce, 64));
    result.mode = text(value.at("mode"));
    need(result.mode == "gpu-local-v4" || result.mode == "nras-device-v4", "format_unsupported");
    need(value.at("expected_devices").is_array() &&
         !value.at("expected_devices").empty() && value.at("expected_devices").size() <= 8);
    for (const auto& identity : value.at("expected_devices"))
        need(result.devices.insert(text(identity)).second, "gpu_state_unacceptable");
    const auto& time = value.at("time");
    fields(time, {"lower", "upper", "lease_end"});
    result.time = {integer(time.at("lower")), integer(time.at("upper")), integer(time.at("lease_end"))};
    need(result.time.lower <= result.time.upper &&
         result.time.upper - result.time.lower <= 60 &&
         result.time.lease_end > result.time.upper &&
         result.time.lease_end - result.time.upper <= 180, "time_untrusted");
    const auto now = std::time(nullptr);
    need(now >= result.time.lower && now <= result.time.upper, "time_untrusted");
    result.context = value;
    result.context.erase("evidence");
    result.context["request_sha256"] = digest(bytes);
    result.context["config_sha256"] = config.sha;
    return result;
}

struct Findings {
    Json checks = {
        {"signature", "unknown"}, {"chain", "unknown"}, {"nonce", "unknown"},
        {"device_set", "unknown"}, {"revocation", "unknown"}, {"rim", "unknown"},
        {"secure_boot", "unknown"}, {"debug_disabled", "unknown"},
        {"cc_on", "unknown"}, {"devtools_disabled", "unknown"}, {"time", "unknown"}};
    std::string code = "verifier_unavailable";
    unsigned ocsp_calls = 0;
    unsigned rim_calls = 0;
    bool gpu_requirements_established = false;
    bool full_local_verification_attempted = false;
    int64_t chain_start = 0, chain_end = MAX_CERT_UTC;
    int64_t whole_end = MAX_CERT_UTC;
    Json references = Json::array();
    std::set<std::string> applicable_ocsp_pairs;
};

class OfflineRims final : public nv::IRimStore {
    const Config& config;
public:
    unsigned calls = 0;
    explicit OfflineRims(const Config& value): config(value) {}
    nv::Error get_rim(const std::string& id, nv::RimDocument& out) override {
        if (calls == 64) return nv::Error::BadArgument;
        ++calls;
        if (id.empty() || id.size() > 256) return nv::Error::BadArgument;
        const auto found = config.rims.find(id);
        if (found == config.rims.end()) return nv::Error::BadArgument;
        const auto error = nv::RimDocument::create_from_rim_data(found->second, out);
        if (error == nv::Error::Ok) out.set_rim_id(id);
        return error;
    }
};
class MissingOfflineOcsp final : public nv::IOcspHttpClient {
public:
    unsigned calls = 0;
    nv::Error get_ocsp_response(const nv::nv_unique_ptr<X509>&,
        const nv::nv_unique_ptr<X509>&, const nv::nv_unique_ptr<stack_st_X509>&,
        const nv::nv_unique_ptr<X509_STORE>&, nv::NvOcspResponse& out) override {
        if (calls < 64) ++calls;
        out = nv::NvOcspResponse{};
        out.status = V_OCSP_CERTSTATUS_UNKNOWN;
        out.reason = -1;
        return nv::Error::BadArgument;
    }
};
const char* ocsp_failure(ocsp::Failure failure) {
    switch (failure) {
    case ocsp::Failure::resource: return "resource_limit";
    case ocsp::Failure::configuration: return "policy_invalid";
    case ocsp::Failure::validity: return "collateral_expired";
    case ocsp::Failure::nonce: return "nonce_mismatch";
    case ocsp::Failure::trust_path:
    case ocsp::Failure::responder: return "chain_untrusted";
    case ocsp::Failure::signature: return "signature_invalid";
    case ocsp::Failure::encoding:
    case ocsp::Failure::cert_id:
    case ocsp::Failure::status: return "verifier_result_invalid";
    default: return "verifier_unavailable";
    }
}
class ConfiguredOfflineOcsp final : public nv::IOcspHttpClient {
    std::shared_ptr<ocsp::Cache> cache;
public:
    unsigned calls = 0;
    ocsp::Failure failure = ocsp::Failure::none;
    int64_t earliest = MAX_CERT_UTC;
    std::set<std::string> verified_pairs;
    explicit ConfiguredOfflineOcsp(std::shared_ptr<ocsp::Cache> value): cache(std::move(value)) {}
    nv::Error get_ocsp_response(const nv::nv_unique_ptr<X509>& subject,
        const nv::nv_unique_ptr<X509>& issuer, const nv::nv_unique_ptr<stack_st_X509>& intermediates,
        const nv::nv_unique_ptr<X509_STORE>& store, nv::NvOcspResponse& out) override {
        out = nv::NvOcspResponse{};
        out.status = V_OCSP_CERTSTATUS_UNKNOWN;
        out.reason = -1;
        if (calls == 64) {
            failure = ocsp::Failure::resource;
            return nv::Error::OcspInvalidResponse;
        }
        ++calls;
        const auto error = cache->get_ocsp_response(subject, issuer, intermediates, store, out);
        if (error != nv::Error::Ok && failure == ocsp::Failure::none)
            failure = cache->last_failure();
        if (error == nv::Error::Ok) {
            if (!out.response_valid || !out.nonce_matches || out.skipped ||
                out.status != V_OCSP_CERTSTATUS_GOOD || out.nextupd <= 0) {
                failure = ocsp::Failure::status;
                return nv::Error::OcspInvalidResponse;
            }
            earliest = std::min(earliest, int64_t(out.nextupd));
            verified_pairs.insert(certificate_pair(subject.get(), issuer.get()));
        }
        return error;
    }
};
void reference_documents(const Request& input, const Config& config,
                         const std::vector<std::shared_ptr<nv::GpuEvidence>>& collection,
                         Findings& result) {
    const char* failure = nullptr;
    for (const auto& evidence : collection) {
        nv::GpuEvidence::AttestationReport report;
        need(evidence->get_parsed_attestation_report(report) == nv::Error::Ok);
        std::string driver, vbios;
        need(report.get_driver_rim_id(evidence->get_gpu_architecture(), driver) == nv::Error::Ok &&
             report.get_vbios_rim_id(vbios) == nv::Error::Ok, "format_unsupported");
        for (const auto& id : {driver, vbios}) {
            Json reference{{"id", id}, {"sha256", nullptr}, {"signature", "unknown"},
                {"chain", "unknown"}, {"time", "unknown"}, {"code", "rim_missing"}};
            try {
                const auto found = config.rims.find(id);
                need(found != config.rims.end(), "rim_missing");
                reference["sha256"] = digest(found->second);
                nv::RimDocument rim;
                need(nv::RimDocument::create_from_rim_data(found->second, rim) == nv::Error::Ok);
                need(rim.verify_signature() == nv::Error::Ok, "signature_invalid");
                reference["signature"] = "pass";
                nv::X509CertChain chain;
                std::vector<nv::nv_unique_ptr<X509>> path;
                nv::CertificateKeySizeMinimums minimums;
                need(rim.get_cert_chain(chain) == nv::Error::Ok &&
                     chain.verify(path, false, &minimums, true) == nv::Error::Ok &&
                     !path.empty() && path.size() <= 8, "chain_untrusted");
                reference["chain"] = "pass";
                for (size_t i = 0; i + 1 < path.size(); ++i)
                    result.applicable_ocsp_pairs.insert(certificate_pair(path[i].get(), path[i+1].get()));
                for (const auto& certificate : path) {
                    const auto end = asn1_utc(X509_get0_notAfter(certificate.get()));
                    input.time.covers(asn1_utc(X509_get0_notBefore(certificate.get())), end);
                    result.whole_end = std::min(result.whole_end, end);
                }
                reference["time"] = "pass";
                reference["code"] = "verified";
            } catch (const Failure& rejected) {
                reference["code"] = rejected.code;
                if (!failure) failure = rejected.code;
            }
            result.references.push_back(std::move(reference));
        }
    }
    if (failure) throw Failure{failure};
}
void local_claims(const nv::SerializableGpuClaimsV4& claims, const Request& input) {
    need(claims.m_nonce == input.nonce, "nonce_mismatch");
    need(input.devices.count(claims.m_ueid) == 1, "gpu_state_unacceptable");
    need(claims.m_gpu_arch_match && claims.m_ar_cert_chain_fwid_match &&
         claims.m_ar_parsed && claims.m_gpu_ar_nonce_match && claims.m_ar_signature_verified &&
         claims.m_driver_rim_fetched && claims.m_driver_rim_signature_verified &&
         claims.m_gpu_driver_rim_version_match && claims.m_driver_rim_measurements_available &&
         claims.m_vbios_rim_fetched && claims.m_vbios_rim_signature_verified &&
         claims.m_gpu_vbios_rim_version_match && claims.m_vbios_rim_measurements_available &&
         claims.m_vbios_index_no_conflict, "verifier_result_invalid");
    for (const auto* chain : {&claims.m_ar_cert_chain, &claims.m_driver_rim_cert_chain,
                              &claims.m_vbios_rim_cert_chain}) {
        need(chain->m_cert_status == "valid" && chain->m_cert_ocsp_status == "good" &&
             chain->m_ocsp_nonce_matches && chain->m_ocsp_response_valid &&
             !chain->m_cert_revocation_reason, "chain_untrusted");
        input.time.covers(0, utc_text(chain->m_cert_expiration_date));
    }
    need(claims.m_measurements_matching == nv::SerializableMeasresClaim::Success &&
         (!claims.m_mismatched_measurements || claims.m_mismatched_measurements->empty()) &&
         (!claims.m_mismatched_opaque_records || claims.m_mismatched_opaque_records->empty()) &&
         claims.m_secure_boot && *claims.m_secure_boot &&
         claims.m_debug_status && *claims.m_debug_status == "disabled", "gpu_state_unacceptable");
}
Json local_payload(const Request& input) {
    auto raw = strict_json(input.evidence);
    if (input.authenticated_appraisal && raw.is_object()) {
        fields(raw, {"arch", "evidence_list", "nonce"});
        need(raw.at("nonce") == input.nonce, "nonce_mismatch");
        const auto arch = text(raw.at("arch"), 16);
        auto records = raw.at("evidence_list");
        need(records.is_array(), "evidence_malformed");
        for (const auto& device : records)
            need(device.is_object() && device.contains("arch") &&
                 device.at("arch") == arch, "gpu_state_unacceptable");
        raw = std::move(records);
    }
    return raw;
}
void local(const Request& input, const Config& config, Findings& result) {
    auto raw = local_payload(input);
    need(raw.is_array() && raw.size() == input.devices.size(), "gpu_state_unacceptable");
    for (auto& device : raw) {
        if (input.authenticated_appraisal) {
            fields(device, {"arch", "evidence", "certificate"}, {"nonce"});
            // An omitted envelope nonce is filled from the trusted caller,
            // never from report data. Both official parser nonce comparisons
            // and the independent signed-SPDM-request comparison remain below.
            if (!device.contains("nonce")) device["nonce"] = input.nonce;
        } else fields(device, {"arch", "nonce", "evidence", "certificate"});
        need(device.at("nonce") == input.nonce, "nonce_mismatch");
        text(device.at("arch"), 16);
        text(device.at("evidence"), 2 * 1024 * 1024);
        text(device.at("certificate"), 256 * 1024);
    }
    nv::GpuEvidenceSourceFromJsonString source;
    need(nv::GpuEvidenceSourceFromJsonString::create(raw.dump(), source) == nv::Error::Ok);
    const auto nonce = nv::hex_string_to_bytes(input.nonce);
    std::vector<std::shared_ptr<nv::GpuEvidence>> collection;
    need(source.get_evidence(nonce, collection) == nv::Error::Ok, "nonce_mismatch");
    std::set<std::string> identities;
    for (const auto& evidence : collection) {
        const auto& certificates = evidence->get_attestation_cert_chain();
        need(certificates.find('\0') == std::string::npos);
        size_t count = 0, offset = 0;
        while ((offset = certificates.find("-----BEGIN CERTIFICATE-----", offset)) != std::string::npos) {
            ++count;
            ++offset;
        }
        need(count > 0 && count <= 7, "resource_limit");
        nv::GpuEvidence::AttestationReport parsed;
        const auto report_error = evidence->get_parsed_attestation_report(parsed);
        need(report_error != nv::Error::GpuEvidenceInvalidSignature, "signature_invalid");
        need(report_error == nv::Error::Ok);
        nv::X509CertChain chain;
        need(nv::X509CertChain::create_from_cert_chain_str(
                 nv::CertificateChainType::GPU_DEVICE_IDENTITY, ocsp::production_roots::DEVICE_ROOT_CERT,
                 evidence->get_attestation_cert_chain(), chain) == nv::Error::Ok, "chain_untrusted");
        std::vector<nv::nv_unique_ptr<X509>> path;
        nv::CertificateKeySizeMinimums minimums;
         need(chain.verify(path, false, &minimums, true) == nv::Error::Ok &&
              !path.empty() && path.size() <= 8, "chain_untrusted");
        // The official GPU identity profile excludes its leaf and trust anchor.
        for (size_t i = 1; i + 1 < path.size(); ++i)
            result.applicable_ocsp_pairs.insert(certificate_pair(path[i].get(), path[i+1].get()));
        for (const auto& certificate : path) {
            const auto start = asn1_utc(X509_get0_notBefore(certificate.get()));
            const auto end = asn1_utc(X509_get0_notAfter(certificate.get()));
            input.time.covers(start, end);
            result.chain_start = std::max(result.chain_start, start);
            result.chain_end = std::min(result.chain_end, end);
        }
        const nv::SpdmMeasurementRequestMessage11* signed_request = nullptr;
        need(parsed.get_spdm_request(signed_request) == nv::Error::Ok && signed_request,
             "nonce_mismatch");
        const auto signed_nonce = signed_request->get_nonce();
        need(signed_nonce.size() == nonce.size() &&
             std::equal(signed_nonce.begin(), signed_nonce.end(), nonce.begin()), "nonce_mismatch");
        std::string identity;
        need(chain.get_end_entity_serial(identity) == nv::Error::Ok &&
             identities.insert(identity).second, "gpu_state_unacceptable");
    }
    result.checks["signature"] = "pass";
    result.checks["chain"] = "pass";
    result.checks["nonce"] = "pass";
    result.checks["time"] = "pass";
    need(identities == input.devices, "gpu_state_unacceptable");
    result.checks["device_set"] = "pass";
    result.whole_end = result.chain_end;
    if (input.authenticated_appraisal) reference_documents(input, config, collection, result);
    auto rims = std::make_shared<OfflineRims>(config);
    auto missing = std::make_shared<MissingOfflineOcsp>();
    std::shared_ptr<ConfiguredOfflineOcsp> configured;
    std::shared_ptr<nv::IOcspHttpClient> client = missing;
    if (config.ocsp_artifacts) {
        ocsp::Operation operation{
            input.context.at("request_sha256").get<std::string>(), config.policy,
            input.context.at("helper_sha256").get<std::string>(), config.ocsp_manifest_sha,
            input.time.lower, input.time.upper, input.time.lease_end, config.sha};
        configured = std::make_shared<ConfiguredOfflineOcsp>(
            ocsp::Cache::bind(config.ocsp_artifacts, operation));
        client = configured;
    }
    nv::LocalGpuVerifier verifier;
    need(nv::LocalGpuVerifier::create(verifier, rims, client, nv::DetachedEATOptions{}) ==
             nv::Error::Ok, "verifier_unavailable");
    nv::ClaimsCollection claims;
    result.full_local_verification_attempted = true;
    const auto error = verifier.verify_evidence(collection, nv::EvidencePolicy{}, nullptr, claims);
    result.ocsp_calls = configured ? configured->calls : missing->calls;
    result.rim_calls = rims->calls;
    if (input.authenticated_appraisal &&
        ((configured && configured->failure == ocsp::Failure::cache_miss) || missing->calls > 0))
        throw Failure{"ocsp_missing"};
    if (configured && configured->failure != ocsp::Failure::none)
        throw Failure{ocsp_failure(configured->failure)};
    // Any non-Ok return invalidates every generated aggregate/partial claim.
    need(error == nv::Error::Ok, "verifier_unavailable");
    if (!input.authenticated_appraisal) throw Failure{"format_unsupported"};
    need(configured && configured->calls > 0 && rims->calls == collection.size() * 2 &&
         claims.size() == collection.size() &&
         configured->verified_pairs == result.applicable_ocsp_pairs, "verifier_result_invalid");
    std::set<std::string> claim_devices;
    for (size_t i = 0; i < claims.size(); ++i) {
        const auto device = std::dynamic_pointer_cast<nv::SerializableGpuClaimsV4>(claims[i]);
        need(bool(device), "verifier_result_invalid");
        local_claims(*device, input);
        need(claim_devices.insert(device->m_ueid).second, "gpu_state_unacceptable");
    }
    need(claim_devices == input.devices, "gpu_state_unacceptable");
    result.whole_end = std::min(result.whole_end, configured->earliest);
    input.time.covers(input.time.lower, result.whole_end);
    for (const auto* check : {"revocation", "rim", "secure_boot", "debug_disabled"})
        result.checks[check] = "pass";
    // Measurement matching is not an independent CC-On/DevTools-off mapping.
    throw Failure{"cc_devtools_mapping_missing"};
}

void signed_time(const Json& payload, const Interval& time) {
    for (const auto* field : {"iat", "nbf", "exp"}) need(payload.contains(field), "verifier_result_invalid");
    const auto iat = integer(payload.at("iat"));
    const auto nbf = integer(payload.at("nbf"));
    const auto exp = integer(payload.at("exp"));
    time.covers(nbf, exp);
    need(iat <= time.lower && time.upper - iat <= 60 && iat < exp, "collateral_expired");
}
void chain_presence(const Json& chain, const Interval& time) {
    fields(chain, {"x-nvidia-cert-expiration-date", "x-nvidia-cert-status",
                   "x-nvidia-cert-ocsp-status", "x-nvidia-cert-ocsp-nonce-matches",
                   "x-nvidia-cert-ocsp-response-valid"},
                  {"x-nvidia-cert-revocation-reason"});
    need(chain.at("x-nvidia-cert-status") == "valid" &&
         chain.at("x-nvidia-cert-ocsp-status") == "good", "chain_untrusted");
    for (const auto* field : {"x-nvidia-cert-ocsp-nonce-matches", "x-nvidia-cert-ocsp-response-valid"})
        need(chain.at(field).is_boolean() && chain.at(field).get<bool>(), "verifier_result_invalid");
    if (chain.contains("x-nvidia-cert-revocation-reason"))
        need(chain.at("x-nvidia-cert-revocation-reason").is_null(), "revoked");
    time.covers(0, utc_text(chain.at("x-nvidia-cert-expiration-date")));
}
void device_claims_presence(const Json& payload, const Request& input) {
    fields(payload, {
        "iat", "nbf", "exp", "iss", "jti", "eat_nonce", "ueid", "hwmodel", "oemid",
        "measres", "secboot", "dbgstat", "x-nvidia-device-type", "x-nvidia-gpu-claims-version",
        "x-nvidia-gpu-driver-version", "x-nvidia-gpu-vbios-version",
        "x-nvidia-gpu-arch-check", "x-nvidia-gpu-attestation-report-cert-chain-fwid-match",
        "x-nvidia-gpu-attestation-report-parsed", "x-nvidia-gpu-attestation-report-nonce-match",
        "x-nvidia-gpu-attestation-report-signature-verified", "x-nvidia-gpu-driver-rim-fetched",
        "x-nvidia-gpu-driver-rim-signature-verified", "x-nvidia-gpu-driver-rim-version-match",
        "x-nvidia-gpu-driver-rim-measurements-available", "x-nvidia-gpu-vbios-rim-fetched",
        "x-nvidia-gpu-vbios-rim-signature-verified", "x-nvidia-gpu-vbios-rim-version-match",
        "x-nvidia-gpu-vbios-rim-measurements-available", "x-nvidia-gpu-vbios-index-no-conflict",
        "x-nvidia-gpu-attestation-report-cert-chain", "x-nvidia-gpu-driver-rim-cert-chain",
        "x-nvidia-gpu-vbios-rim-cert-chain"}, {
        "x-nvidia-mismatch-measurement-records", "x-nvidia-gpu-switch-pdis",
        "x-nvidia-attester-claims", "x-nvidia-mismatch-opaque-data-records"});
    signed_time(payload, input.time);
    need(payload.at("eat_nonce") == input.nonce, "nonce_mismatch");
    need(payload.at("x-nvidia-device-type") == "gpu" &&
         payload.at("x-nvidia-gpu-claims-version") == "4.0", "format_unsupported");
    for (const auto* field : {"iss", "jti", "ueid", "hwmodel", "oemid",
                              "x-nvidia-gpu-driver-version", "x-nvidia-gpu-vbios-version"})
        text(payload.at(field), 256);
    for (const auto* field : {"x-nvidia-mismatch-measurement-records",
                              "x-nvidia-mismatch-opaque-data-records"})
        if (payload.contains(field))
            need(payload.at(field).is_null() ||
                 (payload.at(field).is_array() && payload.at(field).empty()), "gpu_state_unacceptable");
    for (const auto* field : {
        "x-nvidia-gpu-arch-check", "x-nvidia-gpu-attestation-report-cert-chain-fwid-match",
        "x-nvidia-gpu-attestation-report-parsed", "x-nvidia-gpu-attestation-report-nonce-match",
        "x-nvidia-gpu-attestation-report-signature-verified", "x-nvidia-gpu-driver-rim-fetched",
        "x-nvidia-gpu-driver-rim-signature-verified", "x-nvidia-gpu-driver-rim-version-match",
        "x-nvidia-gpu-driver-rim-measurements-available", "x-nvidia-gpu-vbios-rim-fetched",
        "x-nvidia-gpu-vbios-rim-signature-verified", "x-nvidia-gpu-vbios-rim-version-match",
        "x-nvidia-gpu-vbios-rim-measurements-available", "x-nvidia-gpu-vbios-index-no-conflict"}) {
        need(payload.contains(field) && payload.at(field).is_boolean() &&
             payload.at(field).get<bool>(), "verifier_result_invalid");
    }
    for (const auto* field : {"x-nvidia-gpu-attestation-report-cert-chain",
                              "x-nvidia-gpu-driver-rim-cert-chain", "x-nvidia-gpu-vbios-rim-cert-chain"})
        chain_presence(payload.at(field), input.time);
    need(payload.at("measres") == "success" && payload.at("secboot").is_boolean() &&
         payload.at("secboot").get<bool>() && payload.at("dbgstat") == "disabled",
         "gpu_state_unacceptable");
    // Neither invented claim names nor defaulted typed fields establish CC/DevTools.
    // This check precedes SerializableGpuClaimsV4::from_json.
    throw Failure{"format_unsupported"};
}
Json authenticate_device(const std::string& token, const Config& config, const Request& input) {
    need(token.size() <= 1024 * 1024, "resource_limit");
    // Decode with the pinned dependency only for bounded structural policy.
    // Signature/time/issuer authentication is exclusively the official NVAT primitive.
    const auto decoded = jwt::decode<jwt::traits::nlohmann_json>(token);
    const auto header = strict_json(decoded.get_header(), 16384);
    fields(header, {"alg", "kid"}, {"typ"});
    need(header.at("alg") == "ES384", "algorithm_unsupported");
    if (header.contains("typ")) need(header.at("typ") == "JWT", "format_unsupported");
    const auto kid = text(header.at("kid"));
    const Json* selected = nullptr;
    for (const auto& key : config.keys) if (key.at("kid") == kid) selected = &key;
    need(selected, "chain_untrusted");
    input.time.covers(integer(selected->at("not_before")), integer(selected->at("expires_at")));
    nv::Jwk jwk{kid, selected->at("resolved_pem").get<std::string>()};
    nv::JwtValidationOptions options;
    options.clock_skew_leeway_seconds = 0;
    std::string payload;
    need(nv::NvJwt::validate_and_decode(
             token, jwk, options, "https://nras.attestation.nvidia.com",
             nv::Error::NrasTokenInvalid, true,
             std::chrono::system_clock::time_point(std::chrono::seconds(input.time.upper)),
             payload) == nv::Error::Ok, "verifier_result_invalid");
    return strict_json(payload, 1024 * 1024);
}
void remote(const Request& input, const Config& config, Findings& result) {
    const auto tokens = strict_json(input.evidence);
    need(tokens.is_array() && tokens.size() == input.devices.size(), "gpu_state_unacceptable");
    std::set<std::string> identities;
    std::vector<Json> authenticated;
    for (const auto& token : tokens) {
        const auto payload = authenticate_device(text(token, 1024 * 1024), config, input);
        need(payload.at("iss") == "https://nras.attestation.nvidia.com" &&
             !payload.contains("aud"), "verifier_result_invalid");
        text(payload.at("jti"), 256);
        need(payload.at("x-nvidia-gpu-claims-version") == "4.0", "format_unsupported");
        signed_time(payload, input.time);
        need(payload.at("eat_nonce") == input.nonce, "nonce_mismatch");
        need(identities.insert(text(payload.at("ueid"))).second, "gpu_state_unacceptable");
        authenticated.push_back(payload);
    }
    result.checks["signature"] = "pass";
    result.checks["nonce"] = "pass";
    result.checks["time"] = "pass";
    need(identities == input.devices, "gpu_state_unacceptable");
    result.checks["device_set"] = "pass";
    for (const auto& payload : authenticated) device_claims_presence(payload, input);
}

Json appraise(const Request& input, const Config& config) {
    if (input.authenticated_appraisal) {
        Json devices = Json::array();
        const auto evidence = local_payload(input);
        need(input.mode == "gpu-local-v4", "format_unsupported");
        need(evidence.is_array() && evidence.size() == input.devices.size(),
             "gpu_state_unacceptable");
        // Identify each authenticated report through the same complete parser/path
        // checks as local(). Unauthenticated array order never assigns identity.
        for (size_t i = 0; i < evidence.size(); ++i) {
            Request single = input;
            single.evidence = Json::array({evidence[i]}).dump();
            single.devices = input.devices;
            Findings result;
            std::string identity;
            try {
                std::vector<std::shared_ptr<nv::GpuEvidence>> parsed;
                auto envelope = Json::array({evidence[i]});
                fields(envelope[0], {"arch", "evidence", "certificate"}, {"nonce"});
                if (!envelope[0].contains("nonce")) envelope[0]["nonce"] = input.nonce;
                single.evidence = envelope.dump();
                need(nv::GpuEvidence::collection_from_json(single.evidence, parsed) == nv::Error::Ok &&
                     parsed.size() == 1);
                nv::X509CertChain chain;
                need(nv::X509CertChain::create_from_cert_chain_str(
                    nv::CertificateChainType::GPU_DEVICE_IDENTITY, ocsp::production_roots::DEVICE_ROOT_CERT,
                    parsed[0]->get_attestation_cert_chain(), chain) == nv::Error::Ok &&
                    chain.get_end_entity_serial(identity) == nv::Error::Ok &&
                    input.devices.count(identity), "gpu_state_unacceptable");
                single.devices = {identity};
                local(single, config, result);
            } catch (const Failure& failure) { result.code = failure.code; }
              catch (const ocsp::Rejection& failure) { result.code = ocsp_failure(failure.reason); }
              catch (...) { result.code = "evidence_malformed"; }
            if (result.checks.at("rim") != "pass") result.checks["time"] = "unknown";
            Json missing = Json::array();
            for (auto check = result.checks.begin(); check != result.checks.end(); ++check)
                if (check.value() != "pass") missing.push_back(check.key());
            devices.push_back({
                {"identity", identity}, {"checks", result.checks}, {"code", result.code},
                {"missing_predicates", missing}, {"references", result.references},
                {"validity", result.checks.at("rim") == "pass" ?
                    Json{{"not_before", input.time.lower}, {"not_after", result.whole_end}} : Json(nullptr)},
                {"offline_ocsp_calls", result.ocsp_calls}, {"offline_rim_calls", result.rim_calls}});
        }
        return {{"schema", "teeport.nvidia.appraisal.v2"}, {"context", input.context},
            {"purpose", config.purpose}, {"sdk_revision", SDK_REVISION}, {"devices", devices},
            {"appraised_at_unix_seconds", std::time(nullptr)},
            {"gpu_requirements_established", false}, {"cpu_gpu_relationship", "unknown"},
            {"runtime_execution", "unknown"}, {"admission", false}};
    }
    Findings result;
    try {
        if (input.mode == "gpu-local-v4") local(input, config, result);
        else remote(input, config, result);
    } catch (const Failure& failure) { result.code = failure.code; }
      catch (const ocsp::Rejection& failure) { result.code = ocsp_failure(failure.reason); }
      catch (...) { result.code = "evidence_malformed"; }
    return {
        {"schema", "teeport.nvidia.findings.v1"}, {"context", input.context},
        {"purpose", config.purpose}, {"sdk_revision", SDK_REVISION},
        {"checks", result.checks}, {"code", result.code},
        {"offline_ocsp_calls", result.ocsp_calls}, {"offline_rim_calls", result.rim_calls},
        {"full_local_verification_attempted", result.full_local_verification_attempted},
        {"appraised_at_unix_seconds", std::time(nullptr)},
        {"report_chain_validity", result.checks.at("chain") == "pass" ?
            Json{{"not_before", result.chain_start}, {"not_after", result.chain_end}} : Json(nullptr)},
        {"gpu_requirements_established", result.gpu_requirements_established},
        {"cpu_gpu_relationship", "unknown"}, {"runtime_execution", "unknown"},
        {"admission", false}};
}
void exact_read(int fd, char* bytes, size_t length) {
    size_t offset = 0;
    while (offset < length) {
        const auto count = read(fd, bytes + offset, length - offset);
        if (count < 0 && errno == EINTR) continue;
        need(count > 0);
        offset += size_t(count);
    }
}
void exact_write(int fd, const char* bytes, size_t length) {
    size_t offset = 0;
    while (offset < length) {
        const auto count = write(fd, bytes + offset, length - offset);
        if (count < 0 && errno == EINTR) continue;
        need(count > 0, "verifier_unavailable");
        offset += size_t(count);
    }
}
int run() {
    for (char** entry = environ; *entry; ++entry) {
        const std::string variable(*entry);
        need(variable.compare(0, 5, "LANG=") == 0 ||
             variable.compare(0, 3, "TZ=") == 0 ||
             variable.compare(0, 22, "TEEPORT_HELPER_CONFIG=") == 0, "policy_invalid");
    }
    struct rlimit limit {};
    need(getrlimit(RLIMIT_AS, &limit) == 0 && limit.rlim_cur > 0 &&
         limit.rlim_max <= 1024ull * 1024 * 1024, "policy_invalid");
    need(getrlimit(RLIMIT_CPU, &limit) == 0 && limit.rlim_cur > 0 &&
         limit.rlim_max <= 10, "policy_invalid");
    need(getrlimit(RLIMIT_NOFILE, &limit) == 0 && limit.rlim_cur >= 5 &&
         limit.rlim_max <= 64, "policy_invalid");
    need(getrlimit(RLIMIT_CORE, &limit) == 0 &&
         limit.rlim_cur == 0 && limit.rlim_max == 0, "policy_invalid");
    need(prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == 1, "policy_invalid");
    need(prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) == 0, "policy_invalid");
    // Reserve a private result FD; native stdout/stderr cannot enter the protocol.
    const int protocol = fcntl(STDOUT_FILENO, F_DUPFD_CLOEXEC, 3);
    need(protocol >= 0, "verifier_unavailable");
    const int sink = open("/dev/null", O_WRONLY | O_CLOEXEC);
    need(sink >= 0 && dup2(sink, 1) == 1 && dup2(sink, 2) == 2, "verifier_unavailable");
    close(sink);
    auto options = std::make_shared<nv::SdkOptions>();
    options->logger = std::make_shared<Silent>();
    need(nv::init(options) == nv::Error::Ok, "verifier_unavailable");
    const auto config = configuration();
    const auto self = self_fingerprint();
    unsigned char header[4] {};
    exact_read(0, reinterpret_cast<char*>(header), 4);
    const uint32_t length = (uint32_t(header[0]) << 24) | (uint32_t(header[1]) << 16) |
                            (uint32_t(header[2]) << 8) | uint32_t(header[3]);
    need(length > 0 && length <= MAX_BODY, "resource_limit");
    std::string body(length, '\0');
    exact_read(0, &body[0], body.size());
    char extra;
    need(read(0, &extra, 1) == 0);
    const auto input = request(body, config, self);
    const auto output = appraise(input, config).dump();
    need(std::time(nullptr) >= input.time.lower && std::time(nullptr) <= input.time.upper,
         "time_untrusted");
    need(output.size() <= 1024 * 1024, "resource_limit");
    const uint32_t size = uint32_t(output.size());
    unsigned char reply[4] {static_cast<unsigned char>(size >> 24), static_cast<unsigned char>(size >> 16),
                           static_cast<unsigned char>(size >> 8), static_cast<unsigned char>(size)};
    exact_write(protocol, reinterpret_cast<const char*>(reply), 4);
    exact_write(protocol, output.data(), output.size());
    close(protocol);
    nv::shutdown();
    return 0;
}
} // namespace teeport_nvidia

#ifndef TEEPORT_NVIDIA_LIBRARY_ONLY
int main(int argc, char**) {
    if (argc != 1) return 2;
    try { return teeport_nvidia::run(); }
    catch (...) { return 2; }
}
#endif
