// SPDX-License-Identifier: AGPL-3.0-or-later
#define TEEPORT_NVIDIA_LIBRARY_ONLY
#include "helper.cpp"
#include <fstream>
#include <iostream>
#include <openssl/pem.h>
#include <openssl/rand.h>

std::string read_file(const std::string& path) {
    std::ifstream file(path, std::ios::binary);
    teeport_nvidia::need(bool(file));
    return std::string(std::istreambuf_iterator<char>(file), {});
}
void write_file(const std::string& path, const std::string& bytes) {
    std::ofstream file(path, std::ios::binary);
    file.write(bytes.data(), std::streamsize(bytes.size()));
    teeport_nvidia::need(bool(file));
}
template<class T> std::string der(const T* object, int (*encode)(const T*, unsigned char**)) {
    const int size = encode(object, nullptr);
    teeport_nvidia::need(size > 0);
    std::string bytes(size_t(size), '\0');
    auto* cursor = reinterpret_cast<unsigned char*>(&bytes[0]);
    teeport_nvidia::need(encode(object, &cursor) == size);
    return bytes;
}
std::string pem(X509* certificate) {
    nvattestation::nv_unique_ptr<BIO> bio(BIO_new(BIO_s_mem()));
    teeport_nvidia::need(bio && PEM_write_bio_X509(bio.get(), certificate) == 1);
    char* bytes = nullptr;
    const auto size = BIO_get_mem_data(bio.get(), &bytes);
    teeport_nvidia::need(size > 0);
    return std::string(bytes, size_t(size));
}
int main(int argc, char** argv) {
    using namespace teeport_nvidia;
    try {
        need(argc >= 3);
        auto options = std::make_shared<nv::SdkOptions>();
        options->logger = std::make_shared<Silent>();
        need(nv::init(options) == nv::Error::Ok);
        const std::string mode = argv[1], directory = argv[2];
        if (mode == "prepare") {
            need(argc == 5 && OpenSSL_version_num() == OPENSSL_VERSION_NUMBER);
            const auto clock = strict_json(read_file(argv[4]));
            need(clock.at("healthy") == true);
            Interval interval{integer(clock.at("lower")), integer(clock.at("upper")),
                integer(clock.at("upper")) + 180};
            const auto evidence = read_file(argv[3]);
            need(digest(evidence) == "81f93aaa4774bca5c773146cd3e189bc061eb0088fc801d7921cc8fb04dc42c1");
            const auto raw = strict_json(evidence);
            nv::GpuEvidenceSourceFromJsonString source;
            need(nv::GpuEvidenceSourceFromJsonString::create(evidence, source) == nv::Error::Ok);
            std::vector<std::shared_ptr<nv::GpuEvidence>> collection;
            need(source.get_evidence(nv::hex_string_to_bytes(raw[0].at("nonce")), collection) == nv::Error::Ok &&
                 collection.size() == 1);
            nv::X509CertChain chain;
            need(nv::X509CertChain::create_from_cert_chain_str(nv::CertificateChainType::GPU_DEVICE_IDENTITY,
                ocsp::production_roots::DEVICE_ROOT_CERT,
                collection[0]->get_attestation_cert_chain(), chain) == nv::Error::Ok);
            std::vector<nv::nv_unique_ptr<X509>> path;
            need(chain.verify(path, false, nullptr, false, true) == nv::Error::Ok && path.size() >= 3);
            for (const auto& certificate : path)
                interval.covers(asn1_utc(X509_get0_notBefore(certificate.get())),
                                asn1_utc(X509_get0_notAfter(certificate.get())));
            Json entries = Json::array();
            for (size_t index = path.size()-2; index > 0; --index) {
                auto* subject = path[index].get(); auto* issuer = path[index+1].get();
                const auto name = std::to_string(index);
                write_file(directory + "/" + name + "-subject.pem", pem(subject));
                write_file(directory + "/" + name + "-issuer.pem", pem(issuer));
                Json urls = Json::array();
                auto* aia = X509_get1_ocsp(subject);
                for (int i = 0; aia && i < sk_OPENSSL_STRING_num(aia); ++i)
                    urls.push_back(sk_OPENSSL_STRING_value(aia, i));
                X509_email_free(aia);
                for (const auto* md : {EVP_sha256(), EVP_sha384()}) {
                    const auto algorithm = EVP_MD_get_type(md) == NID_sha256 ? "sha256" : "sha384";
                    nv::nv_unique_ptr<OCSP_REQUEST> request(OCSP_REQUEST_new());
                    auto* id = OCSP_cert_to_id(md, subject, issuer);
                    unsigned char nonce[32];
                    need(RAND_priv_bytes(nonce, sizeof(nonce)) == 1);
                    need(request && id && OCSP_request_add0_id(request.get(), id) &&
                         OCSP_request_add1_nonce(request.get(), nonce, sizeof(nonce)) == 1);
                    const auto bytes = der(request.get(), i2d_OCSP_REQUEST);
                    const auto filename = name + "-" + algorithm + ".der";
                    write_file(directory + "/" + filename, bytes);
                    entries.push_back({
                        {"index", index}, {"algorithm", algorithm}, {"aia", urls},
                        {"subject_sha256", digest(der(subject, i2d_X509))},
                        {"issuer_sha256", digest(der(issuer, i2d_X509))},
                        {"request", filename}, {"request_sha256", digest(bytes)},
                        {"nonce_sha256", digest(std::string(reinterpret_cast<char*>(nonce), sizeof(nonce)))}
                    });
                }
            }
            write_file(directory + "/prepared.json", Json{
                {"sdk_revision", SDK_REVISION}, {"fixture_sha256", digest(evidence)},
                {"path_current_interval_verified", true}, {"clock", clock}, {"pairs", entries}}.dump());
            std::cout << "public_path_verified=true prepared_requests=" << entries.size() << "\n";
        } else if (mode == "inspect") {
            need(argc == 5);
            const auto bytes = read_file(argv[3]), request_bytes = read_file(argv[4]);
            const auto* cursor = reinterpret_cast<const unsigned char*>(bytes.data());
            nv::nv_unique_ptr<OCSP_RESPONSE> response(d2i_OCSP_RESPONSE(nullptr, &cursor, long(bytes.size())));
            Json result{{"der", false}};
            if (response && cursor == reinterpret_cast<const unsigned char*>(bytes.data()) + bytes.size()) {
                result = {{"der", true}, {"ocsp_status", OCSP_response_status(response.get())}};
                nv::nv_unique_ptr<OCSP_BASICRESP> basic(OCSP_response_get1_basic(response.get()));
                if (basic) {
                    const auto* req_cursor = reinterpret_cast<const unsigned char*>(request_bytes.data());
                    nv::nv_unique_ptr<OCSP_REQUEST> request(
                        d2i_OCSP_REQUEST(nullptr, &req_cursor, long(request_bytes.size())));
                    need(bool(request));
                    result["nonce_check"] = OCSP_check_nonce(request.get(), basic.get());
                    result["statuses"] = OCSP_resp_count(basic.get());
                    if (OCSP_resp_count(basic.get()) == 1) {
                        int reason = -1;
                        ASN1_GENERALIZEDTIME *revoked = nullptr, *updated = nullptr, *next = nullptr;
                        result["certificate_status"] = OCSP_single_get0_status(OCSP_resp_get0(basic.get(), 0),
                            &reason, &revoked, &updated, &next);
                        result["next_update_present"] = next != nullptr;
                    }
                    X509* signer = nullptr;
                    result["embedded_signer_found"] = OCSP_resp_get0_signer(basic.get(), &signer, nullptr) == 1;
                    if (signer) {
                        result["signer_has_key_usage"] = bool(X509_get_extension_flags(signer) & EXFLAG_KUSAGE);
                        result["signer_digital_signature"] = bool(X509_get_key_usage(signer) & KU_DIGITAL_SIGNATURE);
                        result["signer_ocsp_signing_eku"] = bool(X509_get_extended_key_usage(signer) & XKU_OCSP_SIGN);
                        int count = 0, position = -1;
                        while ((position = X509_get_ext_by_NID(signer, NID_id_pkix_OCSP_noCheck, position)) >= 0)
                            ++count;
                        result["signer_nocheck_count"] = count;
                    }
                }
            }
            write_file(directory, result.dump());
            std::cout << "response_inspected=true\n";
        } else if (mode == "verify") {
            need(argc == 6);
            const auto operation = strict_json(read_file(argv[4]));
            ocsp::Operation context{
                operation.at("request_sha256"), operation.at("policy_sha256"),
                operation.at("helper_sha256"), digest(read_file(argv[3])),
                integer(operation.at("lower")), integer(operation.at("upper")),
                integer(operation.at("lease_end")), operation.at("config_sha256")};
            need(context.helper_sha256 == digest(read_file(argv[0])));
            auto cache = ocsp::Cache::load(argv[3], context);
            const std::string index = argv[5];
            need(index == "1" || index == "2" || index == "3");
            auto certificate = [&](const std::string& file) {
                nv::nv_unique_ptr<BIO> bio(BIO_new_file((directory + "/" + file).c_str(), "r"));
                nv::nv_unique_ptr<X509> cert(bio ? PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr) : nullptr);
                need(bool(cert));
                return cert;
            };
            auto subject = certificate(index + "-subject.pem");
            auto issuer = certificate(index + "-issuer.pem");
            std::vector<nv::nv_unique_ptr<X509>> owners;
            nv::nv_unique_ptr<stack_st_X509> extra(sk_X509_new_null());
            need(bool(extra));
            for (const auto* name : {"1-subject.pem", "2-subject.pem", "3-subject.pem", "3-issuer.pem"}) {
                owners.push_back(certificate(name));
                need(sk_X509_push(extra.get(), owners.back().get()) > 0);
            }
            nv::nv_unique_ptr<X509_STORE> ignored;
            nv::NvOcspResponse status{};
            const auto error = cache->get_ocsp_response(subject, issuer, extra, ignored, status);
            write_file(argv[4] + std::string(".result.json"), Json{
                {"production_cache_authenticated", error == nv::Error::Ok},
                {"failure", int(cache->last_failure())},
                {"status", status.status}, {"nonce_matches", status.nonce_matches},
                {"response_valid", status.response_valid},
                {"this_update", status.thisupd}, {"next_update_bound", status.nextupd},
                {"produced_at", status.producedat},
                {"operation_fingerprint", cache->operation_fingerprint()}, {"admission", false}}.dump());
            std::cout << "production_cache_authenticated=" << (error == nv::Error::Ok ? "true" : "false")
                      << " failure=" << int(cache->last_failure()) << " admission=false\n";
        } else { need(false); }
        nv::shutdown();
        return 0;
    } catch (...) { std::cerr << "collateral_check_failed\n"; return 1; }
}
