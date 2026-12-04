// SPDX-License-Identifier: AGPL-3.0-or-later
#include "ocsp_cache.hpp"
#include <openssl/pem.h>
#include <openssl/err.h>
#include <functional>
#include <iostream>
#include <stdexcept>
#include <ctime>
#include <fstream>
#include <nlohmann/json.hpp>

namespace nv = nvattestation;
namespace oc = teeport_nvidia::ocsp;
template<class T> using Ptr = nv::nv_unique_ptr<T>;
static int checks = 0;
static void require(bool ok) { if (!ok) throw std::runtime_error("fixture construction failed"); }
static void check(bool ok, const char* name) {
    if (!ok) throw std::runtime_error(name);
    ++checks;
}
static std::string digest(const std::string& data) {
    unsigned char out[32]; unsigned int len = 0;
    require(EVP_Digest(data.data(), data.size(), out, &len, EVP_sha256(), nullptr) == 1 && len == 32);
    std::string result;
    for (unsigned char c : out) {
        result += "0123456789abcdef"[c >> 4];
        result += "0123456789abcdef"[c & 15];
    }
    return result;
}
template<class T> static std::string der(T* value, int (*encode)(const T*, unsigned char**)) {
    int len = encode(value, nullptr); require(len > 0);
    std::string bytes(size_t(len), '\0');
    auto* p = reinterpret_cast<unsigned char*>(&bytes[0]);
    require(encode(value, &p) == len);
    return bytes;
}
static std::string pem(X509* cert) {
    Ptr<BIO> bio(BIO_new(BIO_s_mem()));
    require(bio && PEM_write_bio_X509(bio.get(), cert) == 1);
    char* bytes = nullptr; long size = BIO_get_mem_data(bio.get(), &bytes);
    require(size > 0); return std::string(bytes, size_t(size));
}
static Ptr<EVP_PKEY> key(const char* name) {
    Ptr<BIO> bio(BIO_new_file((std::string(OCSP_TEST_KEYS) + "/" + name).c_str(), "r"));
    Ptr<EVP_PKEY> result(bio ? PEM_read_bio_PrivateKey(bio.get(), nullptr, nullptr, nullptr) : nullptr);
    require(bool(result)); return result;
}
static void extension(X509* cert, int nid, const char* value) {
    X509V3_CTX context;
    X509V3_set_ctx(&context, cert, cert, nullptr, nullptr, 0);
    Ptr<X509_EXTENSION> ext(X509V3_EXT_conf_nid(nullptr, &context, nid, value));
    require(ext && X509_add_ext(cert, ext.get(), -1) == 1);
}
static Ptr<X509> certificate(EVP_PKEY* public_key, X509* issuer, EVP_PKEY* signing_key,
    int serial, const char* role, time_t start, time_t end, bool nocheck = true) {
    Ptr<X509> cert(X509_new());
    require(cert && X509_set_version(cert.get(), 2) == 1 &&
        ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), serial) == 1 &&
        X509_set_pubkey(cert.get(), public_key) == 1);
    const auto name = std::string("TESTONLY-") + role + std::to_string(serial);
    auto* subject = X509_get_subject_name(cert.get());
    require(X509_NAME_add_entry_by_txt(subject, "CN", MBSTRING_ASC,
        reinterpret_cast<const unsigned char*>(name.c_str()), -1, -1, 0) == 1);
    require(X509_set_issuer_name(cert.get(), issuer ? X509_get_subject_name(issuer) : subject) == 1 &&
        ASN1_TIME_set(X509_getm_notBefore(cert.get()), start) &&
        ASN1_TIME_set(X509_getm_notAfter(cert.get()), end));
    const bool ca = std::string(role) == "ca";
    extension(cert.get(), NID_basic_constraints, ca ? "critical,CA:TRUE" : "critical,CA:FALSE");
    extension(cert.get(), NID_key_usage, ca ? "critical,keyCertSign,cRLSign,digitalSignature" :
        std::string(role) == "badku" ? "critical,keyEncipherment" : "critical,digitalSignature");
    extension(cert.get(), NID_subject_key_identifier, "hash");
    if (std::string(role) == "responder" || std::string(role) == "badku")
        extension(cert.get(), NID_ext_key_usage, "OCSPSigning");
    if (nocheck && !ca) extension(cert.get(), NID_id_pkix_OCSP_noCheck, "ignored");
    require(X509_sign(cert.get(), signing_key, EVP_sha384()) > 0);
    return cert;
}
struct Options {
    const EVP_MD* md = EVP_sha256();
    int status = V_OCSP_CERTSTATUS_GOOD;
    int nonce_size = 32;
    char nonce_byte = 'N';
    bool request_nonce = true, response_nonce = true, wrong_nonce = false;
    bool duplicate_request = false, duplicate_status = false, duplicate_nonce = false;
    bool next = true, corrupt_signature = false;
    bool wrong_response_id = false, duplicate_embedded = false;
    bool malformed_nonce = false, trailing_nonce = false;
    int produced_delta = 0;
    int update_delta = -10, next_delta = 1000;
};
struct Fixture {
    time_t now = std::time(nullptr);
    Ptr<EVP_PKEY> root_key = key("root-key.pem");
    Ptr<EVP_PKEY> issuer_key = key("intermediate-key.pem");
    Ptr<EVP_PKEY> leaf_key = key("server-key.pem");
    Ptr<X509> root = certificate(root_key.get(), nullptr, root_key.get(), 1, "ca", now-10000, now+10000);
    Ptr<X509> issuer = certificate(issuer_key.get(), root.get(), root_key.get(), 2, "ca", now-9000, now+9000);
    Ptr<X509> leaf = certificate(leaf_key.get(), issuer.get(), issuer_key.get(), 3, "leaf", now-8000, now+8000);
    Ptr<X509> responder = certificate(leaf_key.get(), issuer.get(), issuer_key.get(), 4, "responder", now-7000, now+7000);
    oc::Operation operation() const {
        return {std::string(64,'1'), std::string(64,'2'), std::string(64,'3'), std::string(64,'4'),
            now+30, now+31, now+180, std::string(64,'5')};
    }
    oc::Cache::TestPair pair(const Options& options = {}, X509* signer = nullptr, EVP_PKEY* signing_key = nullptr) {
        if (!signer) signer = issuer.get();
        if (!signing_key) signing_key = issuer_key.get();
        Ptr<OCSP_REQUEST> request(OCSP_REQUEST_new());
        auto* id = OCSP_cert_to_id(options.md, leaf.get(), issuer.get());
        require(request && id && OCSP_request_add0_id(request.get(), id));
        if (options.duplicate_request)
            require(OCSP_request_add0_id(request.get(), OCSP_CERTID_dup(id)));
        std::string nonce(size_t(options.nonce_size), options.nonce_byte);
        if (options.request_nonce)
            require(OCSP_request_add1_nonce(request.get(),
                reinterpret_cast<unsigned char*>(&nonce[0]), options.nonce_size) == 1);
        Ptr<OCSP_BASICRESP> basic(OCSP_BASICRESP_new());
        std::unique_ptr<ASN1_TIME, decltype(&ASN1_TIME_free)> updated(ASN1_TIME_set(nullptr, now+options.update_delta), ASN1_TIME_free);
        std::unique_ptr<ASN1_TIME, decltype(&ASN1_TIME_free)> next(ASN1_TIME_set(nullptr, now+options.next_delta), ASN1_TIME_free);
        std::unique_ptr<ASN1_TIME, decltype(&ASN1_TIME_free)> revoked(ASN1_TIME_set(nullptr, now-100), ASN1_TIME_free);
        require(basic && updated && next && revoked);
        auto add = [&] {
            Ptr<OCSP_CERTID> other(options.wrong_response_id ?
                OCSP_cert_to_id(options.md, issuer.get(), root.get()) : nullptr);
            require(OCSP_basic_add1_status(basic.get(), other ? other.get() : id, options.status,
                options.status == V_OCSP_CERTSTATUS_REVOKED ? OCSP_REVOKED_STATUS_KEYCOMPROMISE : -1,
                options.status == V_OCSP_CERTSTATUS_REVOKED ? revoked.get() : nullptr,
                updated.get(), options.next ? next.get() : nullptr));
        };
        add(); if (options.duplicate_status) add();
        if (options.response_nonce) {
            if (options.wrong_nonce) nonce[0] = 'X';
            require(OCSP_basic_add1_nonce(basic.get(),
                reinterpret_cast<unsigned char*>(&nonce[0]), options.nonce_size) == 1);
            if (options.malformed_nonce || options.trailing_nonce) {
                auto* data = X509_EXTENSION_get_data(OCSP_BASICRESP_get_ext(basic.get(), 0));
                std::string encoded(reinterpret_cast<const char*>(ASN1_STRING_get0_data(data)),
                    size_t(ASN1_STRING_length(data)));
                if (options.malformed_nonce) encoded = nonce;
                if (options.trailing_nonce) encoded += '\0';
                require(ASN1_OCTET_STRING_set(data,
                    reinterpret_cast<const unsigned char*>(encoded.data()), int(encoded.size())) == 1);
            }
        }
        if (options.duplicate_nonce) {
            auto* ext = OCSP_BASICRESP_get_ext(basic.get(), 0);
            require(ext && OCSP_BASICRESP_add_ext(basic.get(), ext, -1) == 1);
        }
        require(OCSP_basic_sign(basic.get(), signer, signing_key, EVP_sha384(), nullptr, 0) == 1);
        if (options.produced_delta) {
            require(ASN1_GENERALIZEDTIME_set(
                const_cast<ASN1_GENERALIZEDTIME*>(OCSP_resp_get0_produced_at(basic.get())),
                now+options.produced_delta));
            require(OCSP_basic_sign(basic.get(), signer, signing_key, EVP_sha384(), nullptr,
                OCSP_NOTIME | OCSP_NOCERTS) == 1);
        }
        if (options.duplicate_embedded) require(OCSP_basic_add1_cert(basic.get(), signer) == 1);
        if (options.corrupt_signature) {
            auto* signature = const_cast<ASN1_OCTET_STRING*>(OCSP_resp_get0_signature(basic.get()));
            require(signature && ASN1_STRING_length(signature) > 0);
            auto bytes = std::string(reinterpret_cast<const char*>(ASN1_STRING_get0_data(signature)),
                size_t(ASN1_STRING_length(signature)));
            bytes.back() ^= 1;
            require(ASN1_OCTET_STRING_set(signature,
                reinterpret_cast<const unsigned char*>(bytes.data()), int(bytes.size())) == 1);
        }
        Ptr<OCSP_RESPONSE> response(OCSP_response_create(OCSP_RESPONSE_STATUS_SUCCESSFUL, basic.get()));
        require(bool(response));
        return {digest(der(leaf.get(), i2d_X509)), digest(der(issuer.get(), i2d_X509)),
            digest(std::string(size_t(options.nonce_size), options.nonce_byte)),
            der(request.get(), i2d_OCSP_REQUEST), der(response.get(), i2d_OCSP_RESPONSE),
            now-1, now+29};
    }
    bool run(const oc::Cache::TestPair& pair, oc::Operation op, const std::vector<std::string>& roots,
        oc::Failure* reason = nullptr, const std::string& crl = "") {
        std::vector<std::pair<std::string, std::string>> proofs;
        if (!crl.empty()) proofs.emplace_back(digest(der(issuer.get(), i2d_X509)), crl);
        auto cache = oc::Cache::for_tests(op, {pair}, roots, proofs);
        Ptr<STACK_OF(X509)> intermediates(sk_X509_new_null());
        Ptr<X509_STORE> sdk_store(X509_STORE_new());
        // SDK trust is deliberately attacker-controlled and must not be inherited.
        require(X509_STORE_add_cert(sdk_store.get(), root.get()) == 1);
        nv::NvOcspResponse out{};
        out.status = V_OCSP_CERTSTATUS_GOOD; out.response_valid = true; out.nonce_matches = true;
        out.thisupd = out.nextupd = out.producedat = 123;
        const auto result = cache->get_ocsp_response(leaf, issuer, intermediates, sdk_store, out);
        if (reason) *reason = cache->last_failure();
        if (result != nv::Error::Ok) {
            require(!out.response_valid && !out.nonce_matches &&
                out.status == V_OCSP_CERTSTATUS_UNKNOWN && out.thisupd == 0 &&
                out.nextupd == 0 && out.producedat == 0 && !out.skipped);
            return false;
        }
        require(out.response_valid && out.nonce_matches && out.status == V_OCSP_CERTSTATUS_GOOD &&
            out.nextupd > op.lease_end && out.thisupd <= op.lower && out.producedat <= op.lower);
        return true;
    }
    bool run(const oc::Cache::TestPair& p) { return run(p, operation(), {pem(root.get())}); }
    std::string crl(X509* revoked = nullptr, int start = -10, int end = 1000,
        X509* signer = nullptr, EVP_PKEY* signing_key = nullptr, bool scoped = false) {
        if (!signer) signer = issuer.get();
        if (!signing_key) signing_key = issuer_key.get();
        std::unique_ptr<X509_CRL, decltype(&X509_CRL_free)> result(X509_CRL_new(), X509_CRL_free);
        std::unique_ptr<ASN1_TIME, decltype(&ASN1_TIME_free)> from(
            ASN1_TIME_set(nullptr, now+start), ASN1_TIME_free);
        std::unique_ptr<ASN1_TIME, decltype(&ASN1_TIME_free)> until(
            ASN1_TIME_set(nullptr, now+end), ASN1_TIME_free);
        require(result && from && until && X509_CRL_set_version(result.get(), 1) == 1 &&
            X509_CRL_set_issuer_name(result.get(), X509_get_subject_name(signer)) == 1 &&
            X509_CRL_set1_lastUpdate(result.get(), from.get()) == 1 &&
            X509_CRL_set1_nextUpdate(result.get(), until.get()) == 1);
        X509V3_CTX context;
        X509V3_set_ctx(&context, signer, nullptr, nullptr, result.get(), 0);
        Ptr<X509_EXTENSION> authority(X509V3_EXT_conf_nid(nullptr, &context,
            NID_authority_key_identifier, "keyid:always"));
        require(authority && X509_CRL_add_ext(result.get(), authority.get(), -1) == 1);
        if (scoped) {
            Ptr<X509_EXTENSION> scope(X509V3_EXT_conf_nid(nullptr, &context,
                NID_issuing_distribution_point, "critical,onlyuser:TRUE"));
            require(scope && X509_CRL_add_ext(result.get(), scope.get(), -1) == 1);
        }
        if (revoked) {
            auto* entry = X509_REVOKED_new();
            require(entry &&
                X509_REVOKED_set_serialNumber(entry, X509_get_serialNumber(revoked)) == 1 &&
                X509_REVOKED_set_revocationDate(entry, from.get()) == 1 &&
                X509_CRL_add0_revoked(result.get(), entry) == 1);
        }
        require(X509_CRL_sort(result.get()) == 1 &&
            X509_CRL_sign(result.get(), signing_key, EVP_sha384()) > 0);
        return der(result.get(), i2d_X509_CRL);
    }
};
int main(int argc, char** argv) {
    try {
        Fixture f;
        const auto positive = f.pair();
        check(f.run(positive), "issuer-signed positive");
        Options o; o.md = EVP_sha384();
        check(f.run(f.pair(o)), "SHA384 positive");
        check(f.run(f.pair({}, f.responder.get(), f.leaf_key.get())), "delegated positive");
        o = {}; o.nonce_size = 16;
        check(f.run(f.pair(o)), "16-byte nonce positive");
        auto negative = [&](const char* name, const std::function<void(Options&)>& change) {
            Options options; change(options); check(!f.run(f.pair(options)), name);
        };
        negative("SHA1", [](Options& x) { x.md = EVP_sha1(); });
        negative("revoked", [](Options& x) { x.status = V_OCSP_CERTSTATUS_REVOKED; });
        negative("unknown", [](Options& x) { x.status = V_OCSP_CERTSTATUS_UNKNOWN; });
        negative("missing request nonce", [](Options& x) { x.request_nonce = false; });
        negative("missing response nonce", [](Options& x) { x.response_nonce = false; });
        negative("both nonces absent", [](Options& x) { x.request_nonce = x.response_nonce = false; });
        negative("wrong nonce", [](Options& x) { x.wrong_nonce = true; });
        negative("short nonce", [](Options& x) { x.nonce_size = 15; });
        negative("long nonce", [](Options& x) { x.nonce_size = 33; });
        negative("duplicate request", [](Options& x) { x.duplicate_request = true; });
        negative("duplicate status", [](Options& x) { x.duplicate_status = true; });
        negative("duplicate nonce", [](Options& x) { x.duplicate_nonce = true; });
        negative("missing nextUpdate", [](Options& x) { x.next = false; });
        negative("expired nextUpdate", [](Options& x) { x.next_delta = 20; });
        negative("lease expiry equality", [](Options& x) { x.next_delta = 180; });
        negative("future thisUpdate", [](Options& x) { x.update_delta = 100; });
        negative("old thisUpdate", [](Options& x) { x.update_delta = -3601; });
        negative("thisUpdate age lease equality", [](Options& x) { x.update_delta = -3420; });
        o = {}; o.update_delta = -3419;
        check(f.run(f.pair(o)), "thisUpdate age lease just inside");
        negative("future producedAt", [](Options& x) { x.produced_delta = 100; });
        negative("old producedAt", [](Options& x) { x.produced_delta = -3601; });
        negative("bad signature", [](Options& x) { x.corrupt_signature = true; });
        negative("raw nonce without inner DER", [](Options& x) { x.malformed_nonce = true; });
        negative("nonce inner DER trailing bytes", [](Options& x) { x.trailing_nonce = true; });
        negative("wrong response CertID", [](Options& x) { x.wrong_response_id = true; });
        negative("duplicate embedded certificate", [](Options& x) { x.duplicate_embedded = true; });
        auto changed = positive; changed.request_der += '\0';
        check(!f.run(changed), "request trailing bytes");
        changed = positive; changed.response_der += '\0';
        check(!f.run(changed), "response trailing bytes");
        changed = positive; changed.request_der = "invalid";
        check(!f.run(changed), "malformed request");
        changed = positive; changed.response_der = "invalid";
        check(!f.run(changed), "malformed response");
        auto overlong = [](std::string bytes) {
            require(bytes.size() > 4 && (static_cast<unsigned char>(bytes[1]) & 0x80));
            bytes[1] = char(static_cast<unsigned char>(bytes[1]) + 1);
            bytes.insert(2, 1, '\0');
            return bytes;
        };
        changed = positive; changed.request_der = overlong(changed.request_der);
        check(!f.run(changed), "noncanonical request length");
        changed = positive; changed.response_der = overlong(changed.response_der);
        check(!f.run(changed), "noncanonical response length");
        changed = positive; changed.acquired_lower = f.now+15;
        check(!f.run(changed), "produced before acquisition");
        changed = positive; changed.acquired_lower = f.now-2; changed.acquired_upper = f.now-1;
        check(!f.run(changed), "produced after acquisition");
        {
            auto original = std::move(f.leaf);
            f.leaf = certificate(f.leaf_key.get(), f.issuer.get(), f.issuer_key.get(),
                33, "leaf", f.now-1000, f.now+1000);
            changed = f.pair();
            f.leaf = std::move(original);
            changed.subject_sha256 = positive.subject_sha256;
            check(!f.run(changed), "wrong request subject CertID");
        }
        changed = positive; changed.subject_sha256 = std::string(64, 'a');
        oc::Failure reason;
        check(!f.run(changed, f.operation(), {pem(f.root.get())}, &reason) &&
            reason == oc::Failure::cache_miss, "cache miss");
        changed = positive; changed.nonce_sha256 = std::string(64,'a');
        check(!f.run(changed), "pinned nonce mismatch");
        auto foreign = certificate(f.root_key.get(), nullptr, f.root_key.get(), 999, "ca", f.now-1000, f.now+1000);
        check(!f.run(positive, f.operation(), {pem(foreign.get())}), "foreign roots ignore SDK store");
        auto noeku = certificate(f.leaf_key.get(), f.issuer.get(), f.issuer_key.get(), 10, "leaf", f.now-1000, f.now+1000);
        check(!f.run(f.pair({}, noeku.get(), f.leaf_key.get())), "missing responder EKU");
        auto badku = certificate(f.leaf_key.get(), f.issuer.get(), f.issuer_key.get(), 11, "badku", f.now-1000, f.now+1000);
        check(!f.run(f.pair({}, badku.get(), f.leaf_key.get())), "missing digitalSignature");
        auto nonocheck = certificate(f.leaf_key.get(), f.issuer.get(), f.issuer_key.get(), 12, "responder", f.now-1000, f.now+1000, false);
        check(!f.run(f.pair({}, nonocheck.get(), f.leaf_key.get())), "missing responder nocheck");
        const auto delegated = f.pair({}, nonocheck.get(), f.leaf_key.get());
        {
            const auto build_proof = [&](X509* signer, EVP_PKEY* signing_key, Options proof_options = {}) {
                auto original = std::move(f.leaf);
                require(X509_up_ref(nonocheck.get()) == 1);
                f.leaf = Ptr<X509>(nonocheck.get());
                proof_options.nonce_byte = 'R';
                const auto proof = f.pair(proof_options, signer, signing_key);
                f.leaf = std::move(original);
                return proof;
            };
            const auto issuer_proof = build_proof(f.issuer.get(), f.issuer_key.get());
            const auto self_proof = build_proof(nonocheck.get(), f.leaf_key.get());
            auto run_proof = [&](const oc::Cache::TestPair& proof, time_t* expiry = nullptr) {
                auto cache = oc::Cache::for_tests(f.operation(), {delegated, proof}, {pem(f.root.get())});
                Ptr<STACK_OF(X509)> extra(sk_X509_new_null());
                Ptr<X509_STORE> ignored;
                nv::NvOcspResponse out{};
                const auto ok = cache->get_ocsp_response(f.leaf, f.issuer, extra, ignored, out) == nv::Error::Ok;
                if (expiry) *expiry = out.nextupd;
                return ok;
            };
            check(run_proof(issuer_proof), "independent issuer-signed responder OCSP proof");
            check(!run_proof(self_proof), "self-signed responder status is circular");
            Options options; options.corrupt_signature = true;
            const auto corrupt = build_proof(f.issuer.get(), f.issuer_key.get(), options);
            check(!run_proof(corrupt), "corrupt responder OCSP proof");
            options = {}; options.status = V_OCSP_CERTSTATUS_UNKNOWN;
            check(!run_proof(build_proof(f.issuer.get(), f.issuer_key.get(), options)),
                  "unknown independent responder status denies");
            options.status = V_OCSP_CERTSTATUS_REVOKED;
            check(!run_proof(build_proof(f.issuer.get(), f.issuer_key.get(), options)),
                  "revoked independent responder status denies");
            options = {}; options.wrong_nonce = true;
            check(!run_proof(build_proof(f.issuer.get(), f.issuer_key.get(), options)),
                  "independent responder proof nonce mismatch denies");
            options = {}; options.next_delta = 180;
            check(!run_proof(build_proof(f.issuer.get(), f.issuer_key.get(), options)),
                  "independent responder proof lease equality denies");
            options.next_delta = 300;
            time_t expiry = 0;
            check(run_proof(build_proof(f.issuer.get(), f.issuer_key.get(), options), &expiry) &&
                  expiry == f.now + 300, "independent responder proof limits enclosing expiry");
        }
        const auto crl = f.crl();
        auto with_crl = [&](const std::string& proof) {
            return f.run(delegated, f.operation(), {pem(f.root.get())}, nullptr, proof);
        };
        check(with_crl(crl), "delegated responder applicable signed complete CRL");
        check(!with_crl(f.crl(nonocheck.get())), "revoked responder CRL");
        check(!with_crl(f.crl(nullptr, -10, 180)), "CRL whole-lease equality");
        check(!with_crl(f.crl(nullptr, 31, 1000)), "CRL uncertainty notBefore");
        check(with_crl(f.crl(nullptr, -3601, 1000)), "signed CRL interval is not OCSP cache age");
        check(!with_crl(f.crl(nullptr, -3601, 20)), "expired signed CRL interval");
        check(!with_crl(f.crl(nullptr, -10, 1000, f.root.get(), f.root_key.get())), "CRL wrong issuer");
        check(!with_crl(f.crl(nullptr, -10, 1000, nullptr, f.root_key.get())), "CRL wrong signing key");
        check(!with_crl(f.crl(nullptr, -10, 1000, nullptr, nullptr, true)), "unsupported scoped CRL");
        check(!with_crl(crl + '\0'), "CRL trailing bytes");
        check(!with_crl(crl.substr(0, crl.size()/2)), "truncated CRL");
        auto expired = certificate(f.leaf_key.get(), f.issuer.get(), f.issuer_key.get(), 13, "responder", f.now-1000, f.now+180);
        check(!f.run(f.pair({}, expired.get(), f.leaf_key.get())), "responder lease boundary");
        auto future = certificate(f.leaf_key.get(), f.issuer.get(), f.issuer_key.get(), 14, "responder", f.now+31, f.now+1000);
        check(!f.run(f.pair({}, future.get(), f.leaf_key.get())), "responder uncertainty boundary");
        auto other_responder = certificate(f.leaf_key.get(), f.root.get(), f.root_key.get(),
            15, "responder", f.now-1000, f.now+1000);
        check(!f.run(f.pair({}, other_responder.get(), f.leaf_key.get())), "responder wrong issuer");
        auto root_boundary = certificate(f.root_key.get(), nullptr, f.root_key.get(), 1,
            "ca", f.now-1000, f.now+180);
        check(!f.run(positive, f.operation(), {pem(root_boundary.get())}), "root lease expiry boundary");
        auto root_future = certificate(f.root_key.get(), nullptr, f.root_key.get(), 1,
            "ca", f.now+31, f.now+1000);
        check(!f.run(positive, f.operation(), {pem(root_future.get())}), "root uncertainty start boundary");
        {
            auto original = std::move(f.leaf);
            f.leaf = certificate(f.leaf_key.get(), f.issuer.get(), f.issuer_key.get(), 3,
                "leaf", f.now-1000, f.now+180);
            check(!f.run(f.pair()), "subject lease expiry boundary");
            f.leaf = std::move(original);
        }
        {
            auto original = std::move(f.issuer);
            f.issuer = certificate(f.issuer_key.get(), f.root.get(), f.root_key.get(), 2,
                "ca", f.now-1000, f.now+180);
            check(!f.run(f.pair()), "issuer lease expiry boundary");
            f.issuer = std::move(original);
        }
        auto rejects = [&](const char* name, const std::function<void()>& action) {
            bool rejected = false; try { action(); } catch (...) { rejected = true; }
            check(rejected, name);
        };
        rejects("duplicate pair", [&] { oc::Cache::for_tests(f.operation(), {positive, positive}, {pem(f.root.get())}); });
        rejects("future acquisition", [&] {
            auto p = positive; p.acquired_upper = f.now+31;
            oc::Cache::for_tests(f.operation(), {p}, {pem(f.root.get())});
        });
        rejects("stale acquisition", [&] {
            auto p = positive; p.acquired_lower = f.now-3601; p.acquired_upper = f.now-3600;
            oc::Cache::for_tests(f.operation(), {p}, {pem(f.root.get())});
        });
        rejects("wide uncertainty", [&] {
            auto op = f.operation(); op.lower = op.upper-61;
            oc::Cache::for_tests(op, {positive}, {pem(f.root.get())});
        });
        rejects("oversize object", [&] {
            auto p = positive; p.request_der.assign(8*1024*1024+1, 'x');
            oc::Cache::for_tests(f.operation(), {p}, {pem(f.root.get())});
        });
        rejects("pair count bound", [&] {
            oc::Cache::for_tests(f.operation(), std::vector<oc::Cache::TestPair>(17, positive), {pem(f.root.get())});
        });
        rejects("aggregate bound", [&] {
            auto p = positive; auto q = positive;
            p.request_der.assign(8*1024*1024, 'x');
            p.response_der.assign(8*1024*1024, 'y');
            q.subject_sha256 = std::string(64, 'a');
            oc::Cache::for_tests(f.operation(), {p, q}, {pem(f.root.get())});
        });
        rejects("duplicate request across pairs", [&] {
            auto p = positive; p.subject_sha256 = std::string(64, 'a');
            p.response_der += '\0'; p.nonce_sha256 = std::string(64, 'b');
            oc::Cache::for_tests(f.operation(), {positive, p}, {pem(f.root.get())});
        });
        rejects("duplicate response across pairs", [&] {
            auto p = positive; p.subject_sha256 = std::string(64, 'a');
            p.request_der += '\0'; p.nonce_sha256 = std::string(64, 'b');
            oc::Cache::for_tests(f.operation(), {positive, p}, {pem(f.root.get())});
        });
        rejects("duplicate nonce across pairs", [&] {
            auto p = positive; p.subject_sha256 = std::string(64, 'a');
            p.request_der += '\0'; p.response_der += '\0';
            oc::Cache::for_tests(f.operation(), {positive, p}, {pem(f.root.get())});
        });
        rejects("lease too long", [&] {
            auto op = f.operation(); op.lease_end = op.upper+181;
            oc::Cache::for_tests(op, {positive}, {pem(f.root.get())});
        });
        rejects("missing operation binding", [&] {
            auto op = f.operation(); op.helper_sha256.clear();
            oc::Cache::for_tests(op, {positive}, {pem(f.root.get())});
        });
        rejects("mutable manifest path", [&] { oc::Cache::load("/tmp/ocsp-cache.json", f.operation()); });
        const auto first = oc::Cache::for_tests(f.operation(), {positive}, {pem(f.root.get())});
        auto op = f.operation(); op.request_sha256 = std::string(64, 'a');
        const auto second = oc::Cache::for_tests(op, {positive}, {pem(f.root.get())});
        check(first->operation_fingerprint() != second->operation_fingerprint(), "operation binding");
        op = f.operation(); op.config_sha256 = std::string(64, 'a');
        const auto third = oc::Cache::for_tests(op, {positive}, {pem(f.root.get())});
        check(first->operation_fingerprint() != third->operation_fingerprint(), "configuration binding");
        rejects("missing configuration binding", [&] {
            auto invalid = f.operation(); invalid.config_sha256.clear();
            oc::Cache::for_tests(invalid, {positive}, {pem(f.root.get())});
        });
        if (argc == 2) {
            const std::string directory = argv[1];
            auto write = [&](const std::string& name, const std::string& bytes) {
                std::ofstream file(directory + "/" + name, std::ios::binary);
                file.write(bytes.data(), std::streamsize(bytes.size()));
                require(bool(file));
            };
            auto descriptor = [&](const std::string& name, const std::string& bytes) {
                write(name, bytes);
                return nlohmann::json{{"path", directory + "/" + name}, {"sha256", digest(bytes)}};
            };
            nlohmann::json manifest = {
                {"schema", "teeport.nvidia.ocsp-cache.v1"},
                {"pairs", nlohmann::json::array({{
                    {"subject_sha256", positive.subject_sha256},
                    {"issuer_sha256", positive.issuer_sha256},
                    {"nonce_sha256", positive.nonce_sha256},
                    {"acquired_lower", positive.acquired_lower},
                    {"acquired_upper", positive.acquired_upper},
                    {"request", descriptor("request.der", positive.request_der)},
                    {"response", descriptor("response.der", positive.response_der)}
                }})}
            };
            write("manifest.json", manifest.dump());
            write("leaf.pem", pem(f.leaf.get()));
            write("issuer.pem", pem(f.issuer.get()));
            write("root.pem", pem(f.root.get()));
            const auto operation = f.operation();
            write("operation.json", nlohmann::json{
                {"lower", operation.lower}, {"upper", operation.upper},
                {"lease_end", operation.lease_end}}.dump());
            write("empty.json", R"({"schema":"teeport.nvidia.ocsp-cache.v1","pairs":[]})");
            write("duplicate.json", R"({"schema":"teeport.nvidia.ocsp-cache.v1","schema":"teeport.nvidia.ocsp-cache.v1","pairs":[]})");
            write("unknown.json", R"({"schema":"teeport.nvidia.ocsp-cache.v1","pairs":[],"roots":[]})");
            manifest["pairs"][0]["request"]["sha256"] = std::string(64, 'a');
            write("bad-pin.json", manifest.dump());
        }
        std::cout << "authenticated_ocsp_cache_checks=" << checks << " admission=false\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "test failure: " << error.what() << "\n"; return 1;
    } catch (...) { std::cerr << "unexpected fixture rejection\n"; return 1; }
}
