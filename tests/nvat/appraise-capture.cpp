// SPDX-License-Identifier: AGPL-3.0-or-later
// Explicit private offline capture diagnostic. No evidence/identities are emitted.
#define TEEPORT_NVIDIA_LIBRARY_ONLY
#include "helper.cpp"
#include <fstream>
#include <iostream>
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
int main(int argc, char** argv) {
    try {
        need(argc == 4);
        auto options = std::make_shared<nv::SdkOptions>();
        options->logger = std::make_shared<Silent>();
        need(nv::init(options) == nv::Error::Ok);
        xmlSetGenericErrorFunc(nullptr, silent_xml);
        xmlSecErrorsSetCallback(silent_xmlsec);
        const auto capture = strict_json(file(argv[1]));
        auto payload = strict_json(capture.at("nvidia_payload").get<std::string>()).at("evidence_list");
        need(payload.is_array() && payload.size() == 4);
        Config config;
        const std::vector<std::pair<std::string, std::string>> expected{
            {"NV_GPU_CC_DRIVER_GB110_595.91.07", "265e3bd2775d44c8799158c14a7bfb7882e2687464cf45c66bc3dda0c2beb40c"},
            {"NV_GPU_VBIOS_G540_0216_887_971064000C", "8381ddcdc4f8610d4066e6144081a51157ad74bbecd6ee611f322ca4d314a1e6"}};
        for (size_t i = 0; i < expected.size(); ++i) {
            const auto response = strict_json(file(argv[i+2]));
            need(response.at("id") == expected[i].first && response.at("rim_format") == "TCG");
            std::string xml;
            need(nv::decode_base64(response.at("rim"), xml) == nv::Error::Ok &&
                 digest(xml) == expected[i].second, "policy_invalid");
            config.rims.emplace(expected[i].first, xml);
        }
        std::set<std::string> devices;
        size_t report_authenticated = 0, rims_authenticated = 0, sdk_attempted = 0;
        for (auto record : payload) {
            Request input;
            input.authenticated_appraisal = true;
            input.mode = "gpu-local-v4";
            input.nonce = text(capture.at("nonce"), 64);
            need(hex(input.nonce, 64));
            input.evidence = Json::array({record}).dump();
            auto parser_envelope = Json::array({record});
            if (!parser_envelope[0].contains("nonce")) parser_envelope[0]["nonce"] = input.nonce;
            std::vector<std::shared_ptr<nv::GpuEvidence>> parsed;
            need(nv::GpuEvidence::collection_from_json(parser_envelope.dump(), parsed) == nv::Error::Ok &&
                 parsed.size() == 1);
            nv::X509CertChain chain;
            std::string identity;
            need(nv::X509CertChain::create_from_cert_chain_str(
                nv::CertificateChainType::GPU_DEVICE_IDENTITY, ocsp::production_roots::DEVICE_ROOT_CERT,
                parsed[0]->get_attestation_cert_chain(), chain) == nv::Error::Ok &&
                chain.get_end_entity_serial(identity) == nv::Error::Ok &&
                devices.insert(identity).second);
            // Observed identities are only diagnostic expectations, never enrollment.
            input.devices = {identity};
            const auto now = std::time(nullptr);
            input.time = {now-1, now+1, now+180};
            Findings result;
            try { local(input, config, result); }
            catch (const Failure& failure) { result.code = failure.code; }
            if (result.checks.at("signature") == "pass" &&
                result.checks.at("chain") == "pass" && result.checks.at("nonce") == "pass")
                ++report_authenticated;
            for (const auto& reference : result.references)
                if (reference.at("code") == "verified") ++rims_authenticated;
            if (result.full_local_verification_attempted) ++sdk_attempted;
            Request wrong_nonce = input;
            wrong_nonce.nonce = std::string(64, 'f');
            auto omitted = record;
            omitted.erase("nonce");
            wrong_nonce.evidence = Json::array({omitted}).dump();
            Findings rejected;
            try { local(wrong_nonce, config, rejected); need(false); }
            catch (const Failure& failure) { need(std::string(failure.code) == "nonce_mismatch"); }
            need(rejected.checks.at("signature") == "unknown");
            std::cout << "device=" << devices.size() << " code=" << result.code
                      << " authenticated_report=" << (result.checks.at("signature") == "pass")
                      << " authenticated_rims=" << result.references.size()
                      << " sdk_ocsp_calls=" << result.ocsp_calls
                      << " cc_on=unknown devtools_disabled=unknown admission=false\n";
        }
        nv::shutdown();
        std::cout << "devices=" << devices.size() << " authenticated_reports=" << report_authenticated
                  << " authenticated_rims=" << rims_authenticated << " sdk_attempted=" << sdk_attempted
                  << " scope=private_capture_offline_diagnostic admission=false\n";
        return report_authenticated == 4 && rims_authenticated == 8 ? 0 : 1;
    } catch (...) {
        std::cout << "private_capture_offline_diagnostic=failed admission=false\n";
        return 1;
    }
}
