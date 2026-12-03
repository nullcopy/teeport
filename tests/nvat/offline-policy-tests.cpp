// SPDX-License-Identifier: AGPL-3.0-or-later
#define TEEPORT_NVIDIA_LIBRARY_ONLY
#include "helper.cpp"
#include <fstream>
#include <iostream>
#include <libxml/xmlerror.h>
#include <xmlsec/errors.h>

using namespace teeport_nvidia;
unsigned checks = 0;
void silent_xml(void*, const char*, ...) {}
void silent_xmlsec(const char*, int, const char*, const char*, const char*, int, const char*) {}
void check(bool condition) {
    if (!condition) throw std::runtime_error("policy_test_failed");
    ++checks;
}
template<class F> void rejects(F operation) {
    try { operation(); } catch (...) { ++checks; return; }
    throw std::runtime_error("policy_test_failed");
}
int main() {
    try {
        auto options = std::make_shared<nv::SdkOptions>();
        options->logger = std::make_shared<Silent>();
        check(nv::init(options) == nv::Error::Ok);
        xmlSetGenericErrorFunc(nullptr, silent_xml);
        xmlSecErrorsSetCallback(silent_xmlsec);
        for (const auto* duplicate : {
            R"({"a":1,"a":2})", R"({"a":1,"\u0061":2})",
            R"({"x":[{"a":1,"\u0061":2}]})"})
            rejects([&] { strict_json(duplicate); });
        check(strict_json(R"({"a":[{"a":1},{"a":2}]})").is_object());
        std::string deep(32, '[');
        deep += "0" + std::string(32, ']');
        rejects([&] { strict_json(deep); });
        rejects([] { integer(Json(1.5)); });
        rejects([] { integer(Json(uint64_t(-1))); });
        const Interval time{100, 102, 120};
        time.covers(100, 121); ++checks;
        rejects([&] { time.covers(101, 121); });
        rejects([&] { time.covers(0, 120); });
        rejects([&] { time.covers(0, 102); });
        rejects([&] { time.covers(0, 99); });
        Json payload = {{"iat", 100}, {"nbf", 100}, {"exp", 121}};
        signed_time(payload, time); ++checks;
        for (const auto* claim : {"iat", "nbf", "exp"}) {
            auto missing = payload;
            missing.erase(claim);
            rejects([&] { signed_time(missing, time); });
            auto wrong = payload;
            wrong[claim] = "100";
            rejects([&] { signed_time(wrong, time); });
        }
        payload["iat"] = 101;
        rejects([&] { signed_time(payload, time); });
        payload["iat"] = 0;
        rejects([&] { signed_time(payload, time); });
        Json chain = {
            {"x-nvidia-cert-expiration-date", "2099-01-01T00:00:00Z"},
            {"x-nvidia-cert-status", "valid"}, {"x-nvidia-cert-ocsp-status", "good"},
            {"x-nvidia-cert-ocsp-nonce-matches", true},
            {"x-nvidia-cert-ocsp-response-valid", true}};
        chain_presence(chain, time); ++checks; // Structural policy only, not certificate verification.
        for (const auto* field : {"x-nvidia-cert-ocsp-nonce-matches",
                                  "x-nvidia-cert-ocsp-response-valid"}) {
            auto missing = chain; missing.erase(field);
            rejects([&] { chain_presence(missing, time); });
            auto wrong = chain; wrong[field] = "true";
            rejects([&] { chain_presence(wrong, time); });
            wrong[field] = false;
            rejects([&] { chain_presence(wrong, time); });
        }
        rejects([] { utc_text("2026-02-30T00:00:00Z"); });
        rejects([] { utc_text("2026-01-01T00:00:00+00:00"); });
        rejects([] { utc_text("2026-01-01T00:00:00.1Z"); });
        {
            MissingOfflineOcsp missing;
            missing.calls = 63;
            nv::nv_unique_ptr<X509> subject, issuer;
            nv::nv_unique_ptr<stack_st_X509> intermediates;
            nv::nv_unique_ptr<X509_STORE> store;
            nv::NvOcspResponse response{};
            response.response_valid = response.nonce_matches = true;
            missing.get_ocsp_response(subject, issuer, intermediates, store, response);
            missing.get_ocsp_response(subject, issuer, intermediates, store, response);
            check(missing.calls == 64);
            check(!response.response_valid && !response.nonce_matches &&
                  response.status == V_OCSP_CERTSTATUS_UNKNOWN && !response.skipped);
            ConfiguredOfflineOcsp configured(nullptr);
            configured.calls = 64;
            configured.get_ocsp_response(subject, issuer, intermediates, store, response);
            check(configured.calls == 64 && configured.failure == ocsp::Failure::resource &&
                  !response.response_valid && response.status == V_OCSP_CERTSTATUS_UNKNOWN);
            Config empty;
            OfflineRims bounded(empty);
            bounded.calls = 63;
            nv::RimDocument absent;
            bounded.get_rim("", absent); bounded.get_rim("", absent);
            check(bounded.calls == 64);
            check(std::string(ocsp_failure(ocsp::Failure::validity)) == "collateral_expired");
            Config budget;
            budget.policy = std::string(64, '1'); budget.sha = std::string(64, '3');
            budget.artifact_bytes = MAX_ARTIFACTS - 2;
            const auto now = std::time(nullptr);
            const auto self = std::string(64, '2');
            Json value{{"schema", "teeport.nvidia.request.v1"}, {"request_id", std::string(32, '2')},
                {"evidence", "[]"}, {"evidence_sha256", digest("[]")},
                {"nonce", std::string(64, 'a')}, {"expected_devices", Json::array({"1"})},
                {"policy_sha256", budget.policy}, {"helper_sha256", self},
                {"profile", "legacy-confidential-v1"}, {"mode", "gpu-local-v4"},
                {"time", {{"lower", now-2}, {"upper", now+5}, {"lease_end", now+180}}}};
            check(request(value.dump(), budget, self).evidence == "[]");
            budget.artifact_bytes++;
            rejects([&] { request(value.dump(), budget, self); });
        }
        // Authentic frozen RIM signature primitive; no OCSP or current appraisal is inferred.
        const std::string root = POLICY_FIXTURE_DIRECTORY;
        std::ifstream rim_file(root + "/driver550.xml", std::ios::binary);
        const std::string rim_bytes((std::istreambuf_iterator<char>(rim_file)), {});
        Config cached;
        cached.rims.emplace("NV_GPU_DRIVER_GH100_550.144.03", rim_bytes);
        OfflineRims cache(cached);
        nv::RimDocument rim;
        check(cache.get_rim("NV_GPU_DRIVER_GH100_550.144.03", rim) == nv::Error::Ok);
        check(rim.get_raw_rim_data() == rim_bytes);
        check(rim.verify_signature() == nv::Error::Ok);
        nv::X509CertChain rim_chain;
        check(rim.get_cert_chain(rim_chain) == nv::Error::Ok);
        std::vector<nv::nv_unique_ptr<X509>> rim_path;
        check(rim_chain.verify(rim_path) == nv::Error::Ok);
        check(!rim_path.empty() && rim_path.size() <= 8);
        int64_t valid_from = 0, valid_until = MAX_CERT_UTC;
        for (const auto& certificate : rim_path) {
            valid_from = std::max(valid_from, asn1_utc(X509_get0_notBefore(certificate.get())));
            valid_until = std::min(valid_until, asn1_utc(X509_get0_notAfter(certificate.get())));
        }
        // SDK verify() disables certificate time checks. Appraise every returned
        // path certificate explicitly; signature/path success is not current validity.
        const auto path_covers = [&](const Interval& interval) {
            try {
                for (const auto& certificate : rim_path)
                    interval.covers(asn1_utc(X509_get0_notBefore(certificate.get())),
                                    asn1_utc(X509_get0_notAfter(certificate.get())));
                return true;
            } catch (const Failure&) { return false; }
        };
        check(valid_until > valid_from + 3);
        check(path_covers({valid_from + 1, valid_from + 2, valid_from + 3}));
        check(!path_covers({valid_until, valid_until, valid_until + 1}));
        check(!path_covers({valid_until - 2, valid_until - 1, valid_until}));
        check(!path_covers({valid_from - 1, valid_from - 1, valid_from}));
        const auto current = std::time(nullptr);
        check(current > 0);
        const bool current_valid = path_covers({current - 1, current + 1, current + 180});
        std::cout << "historical_rim_verified_path_interval=pass\n";
        std::cout << "historical_rim_current_utc_interval="
                  << (current_valid ? "pass" : current >= valid_until ? "expired" :
                      current < valid_from ? "not_yet_valid" : "lease_not_covered") << "\n";
        nv::RimDocument absent;
        check(cache.get_rim("../unconfigured", absent) != nv::Error::Ok);
        check(cache.calls == 2);
        nv::RimDocument bad;
        check(nv::RimDocument::create_from_file(root + "/driver550-bad-signature.xml", bad) == nv::Error::Ok);
        check(bad.verify_signature() != nv::Error::Ok);
        // A fully populated structural fixture still cannot establish absent
        // CC/DevTools semantics. This is not a positive authenticated appraisal.
        Request input;
        input.time = time;
        input.nonce = std::string(64, '0');
        Json complete = {{"iat", 100}, {"nbf", 100}, {"exp", 121},
                         {"eat_nonce", input.nonce}, {"measres", "success"},
                         {"secboot", true}, {"dbgstat", "disabled"},
                         {"iss", "https://nras.attestation.nvidia.com"}, {"jti", "unit"},
                         {"ueid", "unit"}, {"hwmodel", "unit"}, {"oemid", "unit"},
                         {"x-nvidia-device-type", "gpu"}, {"x-nvidia-gpu-claims-version", "4.0"},
                         {"x-nvidia-gpu-driver-version", "unit"}, {"x-nvidia-gpu-vbios-version", "unit"}};
        for (const auto* field : {
            "x-nvidia-gpu-arch-check", "x-nvidia-gpu-attestation-report-cert-chain-fwid-match",
            "x-nvidia-gpu-attestation-report-parsed", "x-nvidia-gpu-attestation-report-nonce-match",
            "x-nvidia-gpu-attestation-report-signature-verified", "x-nvidia-gpu-driver-rim-fetched",
            "x-nvidia-gpu-driver-rim-signature-verified", "x-nvidia-gpu-driver-rim-version-match",
            "x-nvidia-gpu-driver-rim-measurements-available", "x-nvidia-gpu-vbios-rim-fetched",
            "x-nvidia-gpu-vbios-rim-signature-verified", "x-nvidia-gpu-vbios-rim-version-match",
            "x-nvidia-gpu-vbios-rim-measurements-available", "x-nvidia-gpu-vbios-index-no-conflict"})
            complete[field] = true;
        for (const auto* field : {"x-nvidia-gpu-attestation-report-cert-chain",
                                  "x-nvidia-gpu-driver-rim-cert-chain",
                                  "x-nvidia-gpu-vbios-rim-cert-chain"})
            complete[field] = chain;
        try { device_claims_presence(complete, input); check(false); }
        catch (const Failure& failure) { check(std::string(failure.code) == "format_unsupported"); }
        // The original NVIDIA JWT is rejected using an unrelated GPU leaf key.
        // No generated test root/key is accepted as a positive NRAS fixture.
        std::ifstream evidence_file(root + "/historical.json");
        Json evidence_json; evidence_file >> evidence_json;
        std::vector<std::shared_ptr<nv::GpuEvidence>> evidence;
        check(nv::GpuEvidence::collection_from_json(evidence_json.dump(), evidence) == nv::Error::Ok);
        {
            nv::GpuEvidence::AttestationReport report;
            check(evidence[0]->get_parsed_attestation_report(report) == nv::Error::Ok);
            std::string driver, vbios;
            check(report.get_driver_rim_id(evidence[0]->get_gpu_architecture(), driver) == nv::Error::Ok &&
                  report.get_vbios_rim_id(vbios) == nv::Error::Ok);
            check(driver == "NV_GPU_DRIVER_GH100_590.12" &&
                  vbios == "NV_GPU_VBIOS_G520_0200_885_9600A50001");
            Request local_input;
            local_input.authenticated_appraisal = true;
            local_input.time = {1773358970, 1773359030, 1773359210};
            local_input.nonce = evidence_json[0]["nonce"].get<std::string>();
            local_input.evidence = evidence_json.dump();
            Findings partial;
            // An unrelated signed 550 RIM must not stand in for parser-derived 590.
            try { reference_documents(local_input, cached, evidence, partial); check(false); }
            catch (const Failure& failure) { check(std::string(failure.code) == "rim_missing"); }
            check(partial.references.size() == 2 &&
                  partial.references[0]["id"] == driver &&
                  partial.references[1]["id"] == vbios &&
                  partial.references[0]["signature"] == "unknown");
            std::ifstream vbios_file(root + "/vbios.xml", std::ios::binary);
#ifdef POLICY_EXPECT_VBIOS
            check(bool(vbios_file));
#endif
            if (vbios_file) {
                const std::string vbios_bytes((std::istreambuf_iterator<char>(vbios_file)), {});
                check(digest(vbios_bytes) ==
                      "f30d5c5d3626ea63ed63721e15dd643b973e74fc697c61d5c5f0b39fece04068");
                cached.rims.emplace(vbios, vbios_bytes);
                Findings authenticated_vbios;
                try { reference_documents(local_input, cached, evidence, authenticated_vbios); check(false); }
                catch (const Failure& failure) { check(std::string(failure.code) == "rim_missing"); }
                check(authenticated_vbios.references[0]["code"] == "rim_missing" &&
                      authenticated_vbios.references[1]["code"] == "verified" &&
                      authenticated_vbios.references[1]["signature"] == "pass" &&
                      authenticated_vbios.references[1]["time"] == "pass" &&
                      authenticated_vbios.whole_end == 1836430969);
                // Version equality/path success never manufactures a measurement match.
                check(authenticated_vbios.checks["rim"] == "unknown" &&
                      authenticated_vbios.checks["cc_on"] == "unknown" &&
                      authenticated_vbios.checks["devtools_disabled"] == "unknown");
                local_input.time = {1836430729, 1836430789, 1836430969};
                Findings expired_vbios;
                rejects([&] { reference_documents(local_input, cached, evidence, expired_vbios); });
                check(expired_vbios.references[1]["code"] == "collateral_expired" &&
                      expired_vbios.references[1]["time"] == "unknown");
            }
            // Default SDK output fields and Error::Ok alone are not findings.
            nv::SerializableGpuClaimsV4 empty_claims;
            rejects([&] { local_claims(empty_claims, local_input); });
        }
        nv::X509CertChain gpu_chain;
        check(nv::X509CertChain::create_from_cert_chain_str(
                  nv::CertificateChainType::GPU_DEVICE_IDENTITY, ocsp::production_roots::DEVICE_ROOT_CERT,
                  evidence.at(0)->get_attestation_cert_chain(), gpu_chain) == nv::Error::Ok);
        std::string unrelated_key;
        check(gpu_chain.get_end_entity_public_key_pem(unrelated_key) == nv::Error::Ok);
        std::ifstream nras_file(root + "/historical-nras.json");
        Json detached; nras_file >> detached;
        const auto token = detached.at(1).begin().value().get<std::string>();
        const auto decoded = jwt::decode<jwt::traits::nlohmann_json>(token);
        const auto header = strict_json(decoded.get_header());
        const auto historical_payload = strict_json(decoded.get_payload());
        input.time = {integer(historical_payload.at("iat")),
                      integer(historical_payload.at("iat")),
                      integer(historical_payload.at("iat")) + 1};
        Config wrong_key;
        wrong_key.keys = Json::array({{
            {"kid", header.at("kid")}, {"resolved_pem", unrelated_key},
            {"not_before", 0}, {"expires_at", MAX_UTC},
        }});
        nv::Jwk jwk{header.at("kid").get<std::string>(), unrelated_key};
        nv::JwtValidationOptions jwt_options;
        jwt_options.clock_skew_leeway_seconds = 0;
        std::string cleared = "stale";
        check(nv::NvJwt::validate_and_decode(
                  token, jwk, jwt_options, "https://nras.attestation.nvidia.com",
                  nv::Error::NrasTokenInvalid, true,
                  std::chrono::system_clock::time_point(std::chrono::seconds(input.time.upper)),
                  cleared) != nv::Error::Ok && cleared.empty());
        rejects([&] { authenticate_device(token, wrong_key, input); });
        nv::shutdown();
        std::cout << "offline policy and historical RIM signature checks=" << checks
                  << " admission=false\n";
        return 0;
    } catch (...) {
        std::cout << "FAIL offline_policy_after_checks=" << checks << "\n";
        return 1;
    }
}
