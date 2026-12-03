// SPDX-License-Identifier: AGPL-3.0-or-later
#define TEEPORT_NVIDIA_LIBRARY_ONLY
#include "helper.cpp"
#include <fstream>
#include <iostream>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <libxml/xmlerror.h>
#include <xmlsec/errors.h>

using namespace teeport_nvidia;
void silent_xml(void*, const char*, ...) {}
void silent_xmlsec(const char*, int, const char*, const char*, const char*, int, const char*) {}
std::string file(const std::string& path) {
    std::ifstream stream(path, std::ios::binary);
    need(bool(stream), "policy_invalid");
    std::string bytes((std::istreambuf_iterator<char>(stream)), {});
    need(bytes.size() <= MAX_BODY, "resource_limit");
    return bytes;
}
void save(const std::string& path, const std::string& bytes) {
    std::ofstream stream(path, std::ios::binary);
    stream.write(bytes.data(), std::streamsize(bytes.size()));
    need(bool(stream), "policy_invalid");
}
template<class T> std::string der(const T* value, int (*encode)(const T*, unsigned char**)) {
    const int length = encode(value, nullptr);
    need(length > 0 && size_t(length) <= MAX_BODY);
    std::string bytes(size_t(length), '\0');
    auto* cursor = reinterpret_cast<unsigned char*>(&bytes[0]);
    need(encode(value, &cursor) == length);
    return bytes;
}
std::string pem(X509* certificate) {
    nv::nv_unique_ptr<BIO> bio(BIO_new(BIO_s_mem()));
    need(bio && PEM_write_bio_X509(bio.get(), certificate) == 1);
    char* bytes = nullptr;
    const auto length = BIO_get_mem_data(bio.get(), &bytes);
    need(length > 0);
    return std::string(bytes, size_t(length));
}
Json cdp(X509* certificate) {
    Json urls = Json::array();
    std::unique_ptr<CRL_DIST_POINTS, decltype(&CRL_DIST_POINTS_free)> points(
        static_cast<CRL_DIST_POINTS*>(X509_get_ext_d2i(certificate, NID_crl_distribution_points,
                                                     nullptr, nullptr)), CRL_DIST_POINTS_free);
    for (int i = 0; points && i < sk_DIST_POINT_num(points.get()); ++i) {
        auto* point = sk_DIST_POINT_value(points.get(), i);
        if (!point->distpoint || point->distpoint->type != 0) continue;
        auto* names = point->distpoint->name.fullname;
        for (int j = 0; names && j < sk_GENERAL_NAME_num(names); ++j) {
            auto* name = sk_GENERAL_NAME_value(names, j);
            if (name->type != GEN_URI) continue;
            auto* uri = name->d.uniformResourceIdentifier;
            urls.push_back(std::string(reinterpret_cast<const char*>(ASN1_STRING_get0_data(uri)),
                                       size_t(ASN1_STRING_length(uri))));
        }
    }
    return urls;
}
nv::nv_unique_ptr<X509> certificate(const std::string& path) {
    nv::nv_unique_ptr<BIO> bio(BIO_new_file(path.c_str(), "r"));
    nv::nv_unique_ptr<X509> out(bio ? PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr) : nullptr);
    need(bool(out));
    return out;
}
Config rims(const std::string& driver, const std::string& vbios) {
    Config config;
    for (const auto& entry : std::vector<std::pair<std::string, std::string>>{{driver,
        "265e3bd2775d44c8799158c14a7bfb7882e2687464cf45c66bc3dda0c2beb40c"}, {vbios,
        "8381ddcdc4f8610d4066e6144081a51157ad74bbecd6ee611f322ca4d314a1e6"}}) {
        const auto response = strict_json(file(entry.first));
        std::string xml;
        need(nv::decode_base64(response.at("rim"), xml) == nv::Error::Ok &&
             digest(xml) == entry.second, "policy_invalid");
        config.rims.emplace(text(response.at("id"), 256), xml);
    }
    return config;
}
void prepare(const std::string& directory, const std::string& capture_path,
             const std::string& driver, const std::string& vbios, const Json& clock,
             const std::string& nonce_path) {
    need(clock.at("healthy") == true);
    const Interval interval{integer(clock.at("lower")), integer(clock.at("upper")),
                            integer(clock.at("upper")) + 180};
    const auto capture = strict_json(file(capture_path));
    auto config = rims(driver, vbios);
    Request input;
    input.authenticated_appraisal = true;
    input.evidence = capture.at("nvidia_payload").get<std::string>();
    input.nonce = file(nonce_path);
    while (!input.nonce.empty() && (input.nonce.back() == '\n' || input.nonce.back() == '\r'))
        input.nonce.pop_back();
    need(hex(input.nonce, 64) && capture.at("nonce") == input.nonce, "nonce_mismatch");
    input.time = interval;
    const auto payload = local_payload(input);
    need(payload.size() == 4);
    Json pairs = Json::array();
    std::set<std::string> seen;
    auto path_pairs = [&](nv::X509CertChain& chain, size_t first, const std::string& role) {
        std::vector<nv::nv_unique_ptr<X509>> path;
        nv::CertificateKeySizeMinimums minimums;
        need(chain.verify(path, false, &minimums, true) == nv::Error::Ok &&
             !path.empty() && path.size() <= 8, "chain_untrusted");
        for (const auto& cert : path)
            interval.covers(asn1_utc(X509_get0_notBefore(cert.get())),
                            asn1_utc(X509_get0_notAfter(cert.get())));
        for (size_t i = first; i + 1 < path.size(); ++i) {
            auto* subject = path[i].get(); auto* issuer = path[i+1].get();
            if (!seen.insert(certificate_pair(subject, issuer)).second) continue;
            need(seen.size() <= 16, "resource_limit");
            const auto index = std::to_string(pairs.size());
            save(directory + "/" + index + "-subject.pem", pem(subject));
            save(directory + "/" + index + "-issuer.pem", pem(issuer));
            std::string intermediates;
            for (const auto& cert : path) intermediates += pem(cert.get());
            save(directory + "/" + index + "-path.pem", intermediates);
            nv::nv_unique_ptr<OCSP_REQUEST> request(OCSP_REQUEST_new());
            auto* id = OCSP_cert_to_id(EVP_sha384(), subject, issuer);
            unsigned char nonce[32];
            need(RAND_priv_bytes(nonce, sizeof(nonce)) == 1 && request && id &&
                 OCSP_request_add0_id(request.get(), id) &&
                 OCSP_request_add1_nonce(request.get(), nonce, sizeof(nonce)) == 1);
            const auto bytes = der(request.get(), i2d_OCSP_REQUEST);
            save(directory + "/" + index + "-request.der", bytes);
            Json aia = Json::array();
            auto* urls = X509_get1_ocsp(subject);
            for (int j = 0; urls && j < sk_OPENSSL_STRING_num(urls); ++j)
                aia.push_back(sk_OPENSSL_STRING_value(urls, j));
            X509_email_free(urls);
            pairs.push_back({{"index", pairs.size()}, {"role", role}, {"aia", aia},
                {"subject_cdp_candidates", cdp(subject)}, {"issuer_cdp_candidates", cdp(issuer)},
                {"subject_sha256", certificate_digest(subject)}, {"issuer_sha256", certificate_digest(issuer)},
                {"request_sha256", digest(bytes)},
                {"nonce_sha256", digest(std::string(reinterpret_cast<char*>(nonce), sizeof(nonce)))}});
        }
    };
    for (const auto& record : payload) {
        Request single = input;
        single.evidence = Json::array({record}).dump();
        auto normalized = record;
        if (!normalized.contains("nonce")) normalized["nonce"] = input.nonce;
        std::vector<std::shared_ptr<nv::GpuEvidence>> parsed;
        need(nv::GpuEvidence::collection_from_json(Json::array({normalized}).dump(), parsed) == nv::Error::Ok &&
             parsed.size() == 1);
        nv::X509CertChain chain;
        std::string identity;
        need(nv::X509CertChain::create_from_cert_chain_str(nv::CertificateChainType::GPU_DEVICE_IDENTITY,
            ocsp::production_roots::DEVICE_ROOT_CERT, parsed[0]->get_attestation_cert_chain(), chain) == nv::Error::Ok &&
            chain.get_end_entity_serial(identity) == nv::Error::Ok);
        single.devices = {identity};
        Findings result;
        try { local(single, config, result); need(false); }
        catch (const Failure& failure) { need(std::string(failure.code) == "ocsp_missing"); }
        path_pairs(chain, 1, "gpu_identity_intermediate");
    }
    for (const auto& entry : config.rims) {
        nv::RimDocument rim;
        nv::X509CertChain chain;
        need(nv::RimDocument::create_from_rim_data(entry.second, rim) == nv::Error::Ok &&
             rim.verify_signature() == nv::Error::Ok && rim.get_cert_chain(chain) == nv::Error::Ok);
        path_pairs(chain, 0, "rim_non_root");
    }
    save(directory + "/prepared.json", Json{{"schema", "teeport.nvidia.public-collateral-plan.v1"},
        {"sdk_revision", SDK_REVISION}, {"capture_sha256", digest(file(capture_path))},
        {"clock", clock}, {"pairs", pairs},
        {"caller_nonce_sha256", digest(input.nonce)},
        {"ocsp_endpoint", nv::NvHttpOcspClient::DEFAULT_BASE_URL},
        {"endpoint_source", "pinned_sdk/include/nv_attestation/nv_ocsp.h:105"},
        {"admission", false}}.dump());
    std::cout << "authenticated_reports=4 authenticated_rims=8 unique_ocsp_pairs=" << pairs.size() << "\n";
}
void verify(const std::string& directory, const std::string& manifest_path, const Json& clock) {
    need(clock.at("healthy") == true);
    const auto prepared = strict_json(file(directory + "/prepared.json"));
    ocsp::Operation operation{std::string(64, '1'), std::string(64, '2'),
        digest(file("/proc/self/exe")), digest(file(manifest_path)),
        integer(clock.at("lower")), integer(clock.at("upper")),
        integer(clock.at("upper")) + 180, std::string(64, '3')};
    auto cache = ocsp::Cache::load(manifest_path, operation);
    Json results = Json::array();
    for (const auto& pair : prepared.at("pairs")) {
        const auto index = std::to_string(pair.at("index").get<size_t>());
        auto subject = certificate(directory + "/" + index + "-subject.pem");
        auto issuer = certificate(directory + "/" + index + "-issuer.pem");
        nv::nv_unique_ptr<BIO> input(BIO_new_file((directory + "/" + index + "-path.pem").c_str(), "r"));
        std::vector<nv::nv_unique_ptr<X509>> owners;
        nv::nv_unique_ptr<stack_st_X509> extra(sk_X509_new_null());
        while (true) {
            nv::nv_unique_ptr<X509> cert(PEM_read_bio_X509(input.get(), nullptr, nullptr, nullptr));
            if (!cert) break;
            need(sk_X509_push(extra.get(), cert.get()) > 0);
            owners.push_back(std::move(cert));
        }
        nv::nv_unique_ptr<X509_STORE> ignored;
        nv::NvOcspResponse out{};
        const auto error = cache->get_ocsp_response(subject, issuer, extra, ignored, out);
        Json row{{"index", pair.at("index")}, {"role", pair.at("role")},
            {"authenticated", error == nv::Error::Ok}, {"failure", int(cache->last_failure())},
            {"next_update_bound", out.nextupd}, {"signer_cdp_candidates", Json::array()},
            {"subject_cdp_candidates", pair.at("subject_cdp_candidates")},
            {"issuer_cdp_candidates", pair.at("issuer_cdp_candidates")}};
        const auto response_path = directory + "/" + index + "-response.der";
        std::ifstream present(response_path);
        if (present) {
            const auto bytes = file(response_path);
            const auto* cursor = reinterpret_cast<const unsigned char*>(bytes.data());
            nv::nv_unique_ptr<OCSP_RESPONSE> response(d2i_OCSP_RESPONSE(nullptr, &cursor, long(bytes.size())));
            nv::nv_unique_ptr<OCSP_BASICRESP> basic(response ? OCSP_response_get1_basic(response.get()) : nullptr);
            if (basic) {
                const auto request_bytes = file(directory + "/" + index + "-request.der");
                const auto* request_cursor = reinterpret_cast<const unsigned char*>(request_bytes.data());
                nv::nv_unique_ptr<OCSP_REQUEST> request(
                    d2i_OCSP_REQUEST(nullptr, &request_cursor, long(request_bytes.size())));
                need(bool(request));
                row["nonce_check"] = OCSP_check_nonce(request.get(), basic.get());
                row["produced_at"] = asn1_utc(OCSP_resp_get0_produced_at(basic.get()));
                if (OCSP_resp_count(basic.get()) == 1) {
                    int reason = -1;
                    ASN1_GENERALIZEDTIME *revoked = nullptr, *updated = nullptr, *next = nullptr;
                    row["certificate_status"] = OCSP_single_get0_status(OCSP_resp_get0(basic.get(), 0),
                        &reason, &revoked, &updated, &next);
                    row["this_update"] = updated ? Json(asn1_utc(updated)) : Json(nullptr);
                    row["next_update"] = next ? Json(asn1_utc(next)) : Json(nullptr);
                }
            }
            X509* signer = nullptr;
            if (basic && OCSP_resp_get0_signer(basic.get(), &signer, extra.get()) == 1 && signer) {
                row["signer_sha256"] = certificate_digest(signer);
                row["signer_has_nocheck"] = X509_get_ext_by_NID(signer, NID_id_pkix_OCSP_noCheck, -1) >= 0;
                row["signer_cdp_candidates"] = cdp(signer);
                save(directory + "/" + index + "-signer.pem", pem(signer));
            }
        }
        results.push_back(row);
        std::cout << "pair=" << index << " authenticated=" << (error == nv::Error::Ok)
                  << " failure=" << int(cache->last_failure()) << "\n";
    }
    save(directory + "/verification.json", Json{{"results", results}, {"clock", clock}, {"admission", false}}.dump());
}
void prepare_responder(const std::string& directory, const Json& clock) {
    need(clock.at("healthy") == true);
    auto prepared = strict_json(file(directory + "/prepared.json"));
    const auto verification = strict_json(file(directory + "/verification.json"));
    for (const auto& row : verification.at("results")) {
        if (row.at("authenticated") == true || row.at("failure") != int(ocsp::Failure::responder) ||
            row.at("signer_has_nocheck") != false) continue;
        const auto source = std::to_string(row.at("index").get<size_t>());
        auto signer = certificate(directory + "/" + source + "-signer.pem");
        auto issuer = certificate(directory + "/" + source + "-issuer.pem");
        need(certificate_digest(signer.get()) == row.at("signer_sha256"));
        nv::nv_unique_ptr<EVP_PKEY> key(X509_get_pubkey(issuer.get()));
        need(key && X509_verify(signer.get(), key.get()) == 1 &&
             X509_check_issued(issuer.get(), signer.get()) == X509_V_OK);
        const Interval interval{integer(clock.at("lower")), integer(clock.at("upper")),
                                integer(clock.at("upper")) + 180};
        interval.covers(asn1_utc(X509_get0_notBefore(signer.get())),
                        asn1_utc(X509_get0_notAfter(signer.get())));
        const auto index = prepared.at("pairs").size();
        need(index < 16 && row.at("role") == "gpu_identity_intermediate");
        const auto name = std::to_string(index);
        save(directory + "/" + name + "-subject.pem", pem(signer.get()));
        save(directory + "/" + name + "-issuer.pem", pem(issuer.get()));
        save(directory + "/" + name + "-path.pem", file(directory + "/" + source + "-path.pem") + pem(signer.get()));
        nv::nv_unique_ptr<OCSP_REQUEST> request(OCSP_REQUEST_new());
        auto* id = OCSP_cert_to_id(EVP_sha384(), signer.get(), issuer.get());
        unsigned char nonce[32];
        need(RAND_priv_bytes(nonce, sizeof(nonce)) == 1 && request && id &&
             OCSP_request_add0_id(request.get(), id) &&
             OCSP_request_add1_nonce(request.get(), nonce, sizeof(nonce)) == 1);
        const auto bytes = der(request.get(), i2d_OCSP_REQUEST);
        save(directory + "/" + name + "-request.der", bytes);
        prepared["pairs"].push_back({{"index", index}, {"role", "delegated_responder"},
            {"aia", Json::array()}, {"subject_cdp_candidates", cdp(signer.get())},
            {"issuer_cdp_candidates", cdp(issuer.get())},
            {"subject_sha256", certificate_digest(signer.get())},
            {"issuer_sha256", certificate_digest(issuer.get())},
            {"request_sha256", digest(bytes)},
            {"nonce_sha256", digest(std::string(reinterpret_cast<char*>(nonce), sizeof(nonce)))}});
        save(directory + "/prepared.json", prepared.dump());
        std::cout << "delegated_responder_query_prepared=1 admission=false\n";
        return;
    }
    need(false, "policy_invalid");
}
int main(int argc, char** argv) {
    try {
        auto options = std::make_shared<nv::SdkOptions>();
        options->logger = std::make_shared<Silent>();
        need(nv::init(options) == nv::Error::Ok);
        xmlSetGenericErrorFunc(nullptr, silent_xml);
        xmlSecErrorsSetCallback(silent_xmlsec);
        need(argc >= 5);
        const std::string mode = argv[1];
        if (mode == "prepare") {
            need(argc == 8);
            prepare(argv[2], argv[3], argv[4], argv[5], strict_json(file(argv[6])), argv[7]);
        } else if (mode == "verify") {
            need(argc == 5);
            verify(argv[2], argv[3], strict_json(file(argv[4])));
        } else if (mode == "prepare-responder") {
            need(argc == 5 && std::string(argv[4]) == "explicit-public-query");
            prepare_responder(argv[2], strict_json(file(argv[3])));
        } else if (mode == "crl-issuer") {
            need(argc == 5);
            auto issuer = certificate(argv[2]);
            const auto bytes = file(argv[3]);
            const auto* cursor = reinterpret_cast<const unsigned char*>(bytes.data());
            std::unique_ptr<X509_CRL, decltype(&X509_CRL_free)> crl(
                d2i_X509_CRL(nullptr, &cursor, long(bytes.size())), X509_CRL_free);
            nv::nv_unique_ptr<EVP_PKEY> key(X509_get_pubkey(issuer.get()));
            const bool matches = crl && key &&
                X509_NAME_cmp(X509_CRL_get_issuer(crl.get()), X509_get_subject_name(issuer.get())) == 0 &&
                X509_CRL_verify(crl.get(), key.get()) == 1;
            save(argv[4], Json{{"issuer_signature_matches", matches},
                {"this_update", matches ? asn1_utc(X509_CRL_get0_lastUpdate(crl.get())) : 0}}.dump());
        } else if (mode == "mutate-response-signature") {
            need(argc == 5 && std::string(argv[4]) == "negative-test");
            const auto bytes = file(argv[2]);
            const auto* cursor = reinterpret_cast<const unsigned char*>(bytes.data());
            nv::nv_unique_ptr<OCSP_RESPONSE> response(d2i_OCSP_RESPONSE(nullptr, &cursor, long(bytes.size())));
            nv::nv_unique_ptr<OCSP_BASICRESP> basic(response ? OCSP_response_get1_basic(response.get()) : nullptr);
            need(bool(basic));
            auto* signature = const_cast<ASN1_OCTET_STRING*>(OCSP_resp_get0_signature(basic.get()));
            need(signature && ASN1_STRING_length(signature) > 0);
            std::string changed(reinterpret_cast<const char*>(ASN1_STRING_get0_data(signature)),
                                size_t(ASN1_STRING_length(signature)));
            changed.back() ^= 1;
            need(ASN1_OCTET_STRING_set(signature,
                reinterpret_cast<const unsigned char*>(changed.data()), int(changed.size())) == 1);
            nv::nv_unique_ptr<OCSP_RESPONSE> out(OCSP_response_create(OCSP_RESPONSE_STATUS_SUCCESSFUL, basic.get()));
            need(bool(out));
            save(argv[3], der(out.get(), i2d_OCSP_RESPONSE));
        } else if (mode == "mutate-request-nonce") {
            need(argc == 5 && std::string(argv[4]) == "negative-test");
            const auto bytes = file(argv[2]);
            const auto* cursor = reinterpret_cast<const unsigned char*>(bytes.data());
            nv::nv_unique_ptr<OCSP_REQUEST> request(d2i_OCSP_REQUEST(nullptr, &cursor, long(bytes.size())));
            need(bool(request));
            const int index = OCSP_REQUEST_get_ext_by_NID(request.get(), NID_id_pkix_OCSP_Nonce, -1);
            need(index >= 0);
            X509_EXTENSION_free(OCSP_REQUEST_delete_ext(request.get(), index));
            unsigned char nonce[32];
            std::fill(std::begin(nonce), std::end(nonce), static_cast<unsigned char>('X'));
            need(OCSP_request_add1_nonce(request.get(), nonce, sizeof(nonce)) == 1);
            save(argv[3], der(request.get(), i2d_OCSP_REQUEST));
        } else need(false);
        nv::shutdown();
        return 0;
    } catch (...) {
        std::cout << "collateral_operation=failed admission=false\n";
        return 1;
    }
}
