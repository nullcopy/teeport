// SPDX-License-Identifier: AGPL-3.0-or-later
#include "ocsp_cache.hpp"
#ifdef TEEPORT_OCSP_CACHE_TESTING
#error "Production checks must not expose the test factory"
#endif
#include <openssl/pem.h>
#include <nlohmann/json.hpp>
#include <fstream>
#include <iostream>
#include <stdexcept>

namespace nv = nvattestation;
namespace oc = teeport_nvidia::ocsp;
static std::string bytes(const std::string& path) {
    std::ifstream file(path, std::ios::binary);
    if (!file) throw std::runtime_error("fixture open");
    return std::string(std::istreambuf_iterator<char>(file), {});
}
static std::string digest(const std::string& input) {
    unsigned char hash[32]; unsigned int size = 0;
    if (EVP_Digest(input.data(), input.size(), hash, &size, EVP_sha256(), nullptr) != 1 || size != 32)
        throw std::runtime_error("digest");
    std::string result;
    for (unsigned char c : hash) {
        result += "0123456789abcdef"[c >> 4];
        result += "0123456789abcdef"[c & 15];
    }
    return result;
}
static nv::nv_unique_ptr<X509> certificate(const std::string& path) {
    nv::nv_unique_ptr<BIO> bio(BIO_new_file(path.c_str(), "r"));
    nv::nv_unique_ptr<X509> cert(bio ? PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr) : nullptr);
    if (!cert) throw std::runtime_error("certificate");
    return cert;
}
int main(int argc, char** argv) {
    const char* stage = "setup";
    try {
        if (argc != 2) return 1;
        const std::string directory = argv[1];
        const auto times = nlohmann::json::parse(bytes(directory + "/operation.json"));
        oc::Operation op{std::string(64,'1'), std::string(64,'2'), std::string(64,'3'), "",
            times.at("lower").get<int64_t>(), times.at("upper").get<int64_t>(),
            times.at("lease_end").get<int64_t>(), std::string(64,'5')};
        int checks = 0;
        auto check = [&](bool ok) {
            if (!ok) throw std::runtime_error("production check");
            ++checks;
        };
        auto load = [&](const std::string& name) {
            const auto path = directory + "/" + name;
            op.manifest_sha256 = digest(bytes(path));
            return oc::Cache::load(path, op);
        };
        stage = "load pinned test bundle";
        auto cache = load("manifest.json");
        const auto manifest_path = directory + "/manifest.json";
        const auto manifest_sha = digest(bytes(manifest_path));
        const auto raw_bytes = bytes(manifest_path).size() + bytes(directory + "/request.der").size() +
            bytes(directory + "/response.der").size();
        auto prepared = oc::Cache::prepare(manifest_path, manifest_sha, raw_bytes);
        check(oc::Cache::artifact_bytes(*prepared) == raw_bytes);
        bool budget_rejected = false;
        try { oc::Cache::prepare(manifest_path, manifest_sha, raw_bytes-1); }
        catch (...) { budget_rejected = true; }
        check(budget_rejected);
        auto wrong_operation = op;
        wrong_operation.manifest_sha256 = std::string(64, 'a');
        bool binding_rejected = false;
        try { oc::Cache::bind(prepared, wrong_operation); }
        catch (...) { binding_rejected = true; }
        check(binding_rejected);
        cache = oc::Cache::bind(prepared, op);
        stage = "read test certificates";
        auto subject = certificate(directory + "/leaf.pem");
        auto issuer = certificate(directory + "/issuer.pem");
        auto root = certificate(directory + "/root.pem");
        nv::nv_unique_ptr<STACK_OF(X509)> intermediates(sk_X509_new_null());
        nv::nv_unique_ptr<X509_STORE> sdk_store(X509_STORE_new());
        stage = "populate ignored SDK trust";
        check(sdk_store && X509_STORE_add_cert(sdk_store.get(), root.get()) == 1);
        // An SDK store that explicitly trusts the TESTONLY root cannot admit it.
        nv::NvOcspResponse out{};
        out.response_valid = true; out.nonce_matches = true; out.status = V_OCSP_CERTSTATUS_GOOD;
        stage = "deny foreign root";
        check(cache->get_ocsp_response(subject, issuer, intermediates, sdk_store, out) != nv::Error::Ok &&
            cache->last_failure() == oc::Failure::trust_path &&
            !out.response_valid && !out.nonce_matches && out.status == V_OCSP_CERTSTATUS_UNKNOWN);
        stage = "load empty manifest";
        auto empty = load("empty.json");
        check(empty->get_ocsp_response(subject, issuer, intermediates, sdk_store, out) != nv::Error::Ok &&
            empty->last_failure() == oc::Failure::cache_miss);
        for (const auto* name : {"duplicate.json", "unknown.json", "bad-pin.json", "alias.json"}) {
            stage = name;
            bool rejected = false;
            try { load(name); } catch (...) { rejected = true; }
            check(rejected);
        }
        stage = "manifest pin mismatch";
        bool rejected = false;
        op.manifest_sha256 = std::string(64,'a');
        try { oc::Cache::load(directory + "/manifest.json", op); } catch (...) { rejected = true; }
        check(rejected);
        std::cout << "production_ocsp_cache_checks=" << checks << " admission=false\n";
        return 0;
    } catch (const oc::Rejection& error) {
        std::cerr << "production cache rejection: " << stage << " reason="
                  << int(error.reason) << "\n"; return 1;
    } catch (...) { std::cerr << "production cache check failed: " << stage << "\n"; return 1; }
}
