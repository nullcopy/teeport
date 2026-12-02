// SPDX-License-Identifier: AGPL-3.0-or-later
#define TEEPORT_NVIDIA_LIBRARY_ONLY
#include "helper.cpp"
#include <fstream>
#include <openssl/pem.h>

using namespace teeport_nvidia;
template<class T> std::string der(const T* value, int (*encode)(const T*, unsigned char**)) {
    const int size = encode(value, nullptr);
    need(size > 0);
    std::string bytes(size_t(size), '\0');
    auto* cursor = reinterpret_cast<unsigned char*>(&bytes[0]);
    need(encode(value, &cursor) == size);
    return bytes;
}
void write(const std::string& path, const std::string& bytes) {
    std::ofstream file(path, std::ios::binary);
    file.write(bytes.data(), std::streamsize(bytes.size()));
    need(bool(file));
}
int main(int argc, char** argv) {
    try {
        need(argc == 5);
        const std::string output = argv[1], historical = argv[2], keys = argv[3];
        const auto now = time_t(integer(Json::parse(argv[4])));
        auto options = std::make_shared<nv::SdkOptions>();
        options->logger = std::make_shared<Silent>();
        need(nv::init(options) == nv::Error::Ok);
        std::ifstream file(historical);
        const std::string evidence((std::istreambuf_iterator<char>(file)), {});
        const auto raw = strict_json(evidence);
        nv::GpuEvidenceSourceFromJsonString source;
        need(nv::GpuEvidenceSourceFromJsonString::create(evidence, source) == nv::Error::Ok);
        std::vector<std::shared_ptr<nv::GpuEvidence>> collection;
        need(source.get_evidence(nv::hex_string_to_bytes(raw[0].at("nonce")), collection) == nv::Error::Ok &&
             collection.size() == 1);
        nv::X509CertChain chain;
        need(nv::X509CertChain::create_from_cert_chain_str(nv::CertificateChainType::GPU_DEVICE_IDENTITY,
            ocsp::production_roots::DEVICE_ROOT_CERT, collection[0]->get_attestation_cert_chain(),
            chain) == nv::Error::Ok);
        std::vector<nv::nv_unique_ptr<X509>> path;
        need(chain.verify(path, false, nullptr, false, true) == nv::Error::Ok && path.size() >= 3);
        X509* subject = path[path.size()-2].get();
        X509* issuer = path.back().get();
        nv::nv_unique_ptr<BIO> key_input(BIO_new_file((keys + "/root-key.pem").c_str(), "r"));
        nv::nv_unique_ptr<EVP_PKEY> key(PEM_read_bio_PrivateKey(key_input.get(), nullptr, nullptr, nullptr));
        nv::nv_unique_ptr<BIO> cert_input(BIO_new_file((keys + "/root-cert.pem").c_str(), "r"));
        nv::nv_unique_ptr<X509> signer(PEM_read_bio_X509(cert_input.get(), nullptr, nullptr, nullptr));
        need(key && signer);
        nv::nv_unique_ptr<OCSP_REQUEST> request(OCSP_REQUEST_new());
        auto* id = OCSP_cert_to_id(EVP_sha256(), subject, issuer);
        need(request && id && OCSP_request_add0_id(request.get(), id));
        unsigned char nonce[32]; std::fill(std::begin(nonce), std::end(nonce), 'N');
        need(OCSP_request_add1_nonce(request.get(), nonce, 32) == 1);
        std::unique_ptr<ASN1_TIME, decltype(&ASN1_TIME_free)> updated(ASN1_TIME_set(nullptr, now-10), ASN1_TIME_free);
        std::unique_ptr<ASN1_TIME, decltype(&ASN1_TIME_free)> next(ASN1_TIME_set(nullptr, now+3600), ASN1_TIME_free);
        nv::nv_unique_ptr<OCSP_BASICRESP> basic(OCSP_BASICRESP_new());
        need(basic && OCSP_basic_add1_status(basic.get(), id, V_OCSP_CERTSTATUS_GOOD, -1,
            nullptr, updated.get(), next.get()));
        auto* produced = const_cast<ASN1_GENERALIZEDTIME*>(OCSP_resp_get0_produced_at(basic.get()));
        need(produced && ASN1_GENERALIZEDTIME_set(produced, now));
        // Signing uses the explicit untrusted fixture epoch, not the build clock.
        need(OCSP_basic_add1_nonce(basic.get(), nonce, 32) == 1 &&
            OCSP_basic_sign(basic.get(), signer.get(), key.get(), EVP_sha384(), nullptr,
                           OCSP_NOTIME) == 1);
        nv::nv_unique_ptr<OCSP_RESPONSE> response(OCSP_response_create(OCSP_RESPONSE_STATUS_SUCCESSFUL, basic.get()));
        need(bool(response));
        auto descriptor = [&](const std::string& name, const std::string& bytes) {
            write(output + "/" + name, bytes);
            return Json{{"path", output + "/" + name}, {"sha256", digest(bytes)}};
        };
        Json record{
            {"subject_sha256", digest(der(subject, i2d_X509))},
            {"issuer_sha256", digest(der(issuer, i2d_X509))},
            {"nonce_sha256", digest(std::string(32, 'N'))},
            {"acquired_lower", now-1}, {"acquired_upper", now+1},
            {"request", descriptor("request.der", der(request.get(), i2d_OCSP_REQUEST))},
            {"response", descriptor("response.der", der(response.get(), i2d_OCSP_RESPONSE))}};
        auto manifest = [&](const std::string& name, const Json& pair) {
            write(output + "/" + name, Json{{"schema", "teeport.nvidia.ocsp-cache.v1"},
                {"pairs", Json::array({pair})}}.dump());
        };
        manifest("foreign.json", record);
        auto changed = record; changed["subject_sha256"] = std::string(64, 'a');
        manifest("miss.json", changed);
        changed = record; changed["acquired_lower"] = now-4000; changed["acquired_upper"] = now-3999;
        manifest("stale.json", changed);
        changed = record; changed["acquired_lower"] = now+4000; changed["acquired_upper"] = now+4001;
        manifest("future.json", changed);
        changed = record; changed["response"] = descriptor("malformed.der", "not DER");
        manifest("der.json", changed);
        write(output + "/empty.json", R"({"schema":"teeport.nvidia.ocsp-cache.v1","pairs":[]})");
        write(output + "/malformed.json", "{invalid");
        nv::shutdown();
        return 0;
    } catch (...) { return 1; }
}
