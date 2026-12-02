// SPDX-License-Identifier: AGPL-3.0-or-later
#include <algorithm>
#include <ctime>
#include <fstream>
#include <iostream>
#include <iterator>
#include <stdexcept>
#include <nlohmann/json.hpp>
#include <libxml/xmlerror.h>
#include <xmlsec/xmlsec.h>
#include <xmlsec/errors.h>
#include "nv_attestation/gpu/evidence.h"
#include "nv_attestation/init.h"
#include "nv_attestation/rim.h"
#include "nv_attestation/utils.h"

namespace nv = nvattestation;
namespace {
constexpr size_t max_bytes = 8 * 1024 * 1024;
constexpr const char* rim_id = "NV_GPU_VBIOS_G520_0200_885_9600A50001";
constexpr const char* xml_sha = "f30d5c5d3626ea63ed63721e15dd643b973e74fc697c61d5c5f0b39fece04068";
unsigned checks = 0;
void require(bool ok) {
    if (!ok) throw std::runtime_error("qualification check");
    ++checks;
}
class Silent final : public nv::ILogger {
public:
    bool should_log(nv::LogLevel, const std::string&, const std::string&, int) override {
        return false;
    }
    void log(nv::LogLevel, const std::string&, const std::string&,
             const std::string&, int) override {}
    void flush() override {}
};
std::string read(const std::string& path) {
    std::ifstream file(path, std::ios::binary);
    if (!file) throw std::runtime_error("fixture missing");
    std::string value;
    char block[4096];
    while (file.read(block, sizeof(block)) || file.gcount()) {
        value.append(block, static_cast<size_t>(file.gcount()));
        if (value.size() > max_bytes) throw std::runtime_error("fixture bound");
    }
    if (!file.eof()) throw std::runtime_error("fixture read");
    return value;
}
std::string digest(const std::string& data) {
    unsigned char hash[32];
    unsigned size = 0;
    if (EVP_Digest(data.data(), data.size(), hash, &size, EVP_sha256(), nullptr) != 1 ||
        size != sizeof(hash)) throw std::runtime_error("digest");
    std::string result;
    for (auto byte : hash) {
        result += "0123456789abcdef"[byte >> 4];
        result += "0123456789abcdef"[byte & 15];
    }
    return result;
}
// Fixture envelope checks are integrity/provenance checks, not workload policy.
std::string decode(const std::string& raw) {
    if (raw.size() > max_bytes) throw std::runtime_error("response bound");
    const auto response = nlohmann::json::parse(raw);
    if (response.at("id") != rim_id || response.at("rim_format") != "TCG")
        throw std::runtime_error("response identity");
    const auto encoded = response.at("rim").get<std::string>();
    if (encoded.size() > max_bytes) throw std::runtime_error("encoded bound");
    std::string xml;
    if (nv::decode_base64(encoded, xml) != nv::Error::Ok || xml.empty() ||
        xml.size() > max_bytes || xml.find('\0') != std::string::npos)
        throw std::runtime_error("XML framing");
    if (response.at("sha256") != digest(xml)) throw std::runtime_error("provider digest");
    return xml;
}
template<class F> void rejects(F action) {
    bool rejected = false;
    try { action(); } catch (...) { rejected = true; }
    require(rejected);
}
int64_t seconds(const ASN1_TIME* value) {
    std::tm tm{};
    if (!value || ASN1_TIME_to_tm(value, &tm) != 1)
        throw std::runtime_error("certificate time");
    return static_cast<int64_t>(timegm(&tm));
}
struct Window { int64_t before, after; };
struct Interval { int64_t lower, upper, lease_end; };
bool covers(const std::vector<Window>& path, Interval interval) {
    if (path.empty() || interval.lower < 0 || interval.upper < interval.lower ||
        interval.upper - interval.lower > 60 || interval.lease_end <= interval.upper ||
        interval.lease_end - interval.upper > 180) return false;
    return std::all_of(path.begin(), path.end(), [&](Window cert) {
        return cert.before <= interval.lower && interval.lease_end < cert.after;
    });
}
void silent_xml(void*, const char*, ...) {}
void silent_xmlsec(const char*, int, const char*, const char*, const char*, int, const char*) {}
} // namespace

int main(int argc, char** argv) {
    try {
        if (argc != 4) return 1;
        require(std::string(OpenSSL_version(OPENSSL_VERSION)).find("OpenSSL 3.6.4 ") == 0);
        auto options = std::make_shared<nv::SdkOptions>();
        options->logger = std::make_shared<Silent>();
        require(nv::init(options) == nv::Error::Ok);
        // Negative parser/signature tests must not print XML or library diagnostics.
        xmlSetGenericErrorFunc(nullptr, silent_xml);
        xmlSecErrorsSetCallback(silent_xmlsec);
        const auto raw = read(argv[1]);
        require(raw.size() == 28088);
        require(digest(raw) == "d56597ef51ae24d1a9991cfff7c9aa8a23b05fe0e47ef18ab6d93b01f07fc63d");
        const auto xml = decode(raw);
        require(xml.size() == 20882 && digest(xml) == xml_sha);
        require(xml == read(argv[2]));
        const auto fixture = read(argv[3]);
        require(digest(fixture) == "81f93aaa4774bca5c773146cd3e189bc061eb0088fc801d7921cc8fb04dc42c1");
        std::vector<std::shared_ptr<nv::GpuEvidence>> evidence;
        require(nv::GpuEvidence::collection_from_json(fixture, evidence) == nv::Error::Ok);
        require(evidence.size() == 1);
        nv::GpuEvidence::AttestationReport report;
        require(evidence[0]->get_parsed_attestation_report(report) == nv::Error::Ok);
        std::string driver, vbios;
        require(report.get_driver_rim_id(evidence[0]->get_gpu_architecture(), driver) == nv::Error::Ok);
        require(report.get_vbios_rim_id(vbios) == nv::Error::Ok);
        require(driver == "NV_GPU_DRIVER_GH100_590.12" && vbios == rim_id);

        nv::RimDocument rim;
        require(nv::RimDocument::create_from_rim_data(xml, rim) == nv::Error::Ok);
        require(rim.verify_signature() == nv::Error::Ok);
        nv::X509CertChain chain;
        require(rim.get_cert_chain(chain) == nv::Error::Ok);
        std::vector<nv::nv_unique_ptr<X509>> verified_path;
        // SDK get_cert_chain selects RIM_ROOT_CERT; no caller-supplied root.
        require(chain.verify(verified_path) == nv::Error::Ok);
        require(verified_path.size() == 4);
        std::vector<Window> path;
        for (const auto& cert : verified_path)
            path.push_back({seconds(X509_get0_notBefore(cert.get())),
                            seconds(X509_get0_notAfter(cert.get()))});
        const std::vector<Window> expected{
            {1773358969, 1836430969}, {1762473600, 2078092799},
            {1683763200, 1999468799}, {1678981054, 2625061054}};
        for (size_t i = 0; i < path.size(); ++i)
            require(path[i].before == expected[i].before && path[i].after == expected[i].after);
        // Historical diagnostic only: one second after the latest authenticated notBefore.
        const auto latest = std::max_element(path.begin(), path.end(),
            [](Window a, Window b) { return a.before < b.before; })->before;
        require(latest + 1 == 1773358970);
        const Interval historical{1773358970, 1773359030, 1773359210};
        require(covers(path, historical));
        require(!covers({}, historical));
        require(!covers(path, {historical.lower, historical.lower - 1, historical.lease_end}));
        require(!covers(path, {historical.lower, historical.upper + 1, historical.lease_end}));
        require(!covers(path, {historical.lower, historical.upper, historical.upper}));
        require(!covers(path, {historical.lower, historical.upper, historical.lease_end + 1}));
        // Isolate each real path certificate, including the root, at both boundaries.
        for (auto cert : path) {
            require(covers({cert}, {cert.before, cert.before + 60, cert.before + 240}));
            require(!covers({cert}, {cert.before - 1, cert.before + 59, cert.before + 239}));
            require(covers({cert}, {cert.after - 241, cert.after - 181, cert.after - 1}));
            require(!covers({cert}, {cert.after - 240, cert.after - 180, cert.after}));
            require(!covers({cert}, {cert.after - 239, cert.after - 179, cert.after + 1}));
        }
        const auto earliest_expiry = std::min_element(path.begin(), path.end(),
            [](Window a, Window b) { return a.after < b.after; })->after;
        require(!covers(path, {earliest_expiry - 240, earliest_expiry - 180, earliest_expiry}));
        require(!covers(path, {earliest_expiry - 239, earliest_expiry - 179, earliest_expiry + 1}));
        nv::Measurements parsed;
        require(rim.get_measurements(parsed) == nv::Error::Ok && parsed.size() == 12);
        std::string report_version, rim_version;
        require(report.get_vbios_version(report_version) == nv::Error::Ok);
        require(rim.get_version(rim_version) == nv::Error::Ok);
        require(report_version == rim_version); // Version equality is not measurement matching.

        auto response = nlohmann::json::parse(raw);
        auto changed = response;
        changed["id"] = "NV_GPU_VBIOS_wrong";
        rejects([&] { decode(changed.dump()); });
        changed = response; changed.erase("id");
        rejects([&] { decode(changed.dump()); });
        changed = response; changed.erase("rim");
        rejects([&] { decode(changed.dump()); });
        changed = response; changed["rim"] = "";
        rejects([&] { decode(changed.dump()); });
        changed = response; changed["sha256"] = std::string(64, '0');
        rejects([&] { decode(changed.dump()); });
        rejects([&] { decode(raw + "garbage"); });
        rejects([&] { decode(raw.substr(0, raw.size()/2)); });
        rejects([&] { read(std::string(argv[2]) + ".missing"); });
        nv::RimDocument missing;
        require(nv::RimDocument::create_from_file(std::string(argv[2]) + ".missing", missing)
                != nv::Error::Ok);
        // Signed content mutation remains well-formed XML and must fail XMLSec.
        auto mutated = xml;
        const auto version = mutated.find("96.00.A5.00.01");
        require(version != std::string::npos);
        mutated[version] = '8';
        nv::RimDocument bad;
        require(nv::RimDocument::create_from_rim_data(mutated, bad) == nv::Error::Ok);
        require(bad.verify_signature() != nv::Error::Ok);
        require(nv::RimDocument::create_from_rim_data("", bad) != nv::Error::Ok);
        require(nv::RimDocument::create_from_rim_data(xml + "<extra/>", bad) != nv::Error::Ok);
        require(nv::RimDocument::create_from_rim_data(xml.substr(0, xml.size()/2), bad) != nv::Error::Ok);
        nv::shutdown();
        std::cout << "PASS checks=" << checks
                  << " scope=vbios_signature_production_path_historical_interval"
                  << " parsed_measurements=12 report_measurement_match=not_tested"
                  << " ocsp=not_tested admission=not_tested\n";
        return 0;
    } catch (...) {
        std::cout << "FAIL vbios_partial_qualification\n";
        return 1;
    }
}
