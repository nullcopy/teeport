// SPDX-License-Identifier: AGPL-3.0-or-later
#include "ocsp_cache.hpp"
#include <algorithm>
#include <array>
#include <cerrno>
#include <climits>
#include <ctime>
#include <fcntl.h>
#include <map>
#include <mutex>
#include <set>
#include <stdexcept>
#include <sys/stat.h>
#include <unistd.h>
#include <nlohmann/json.hpp>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>
#include "ocsp_production_roots.hpp"

#if OPENSSL_VERSION_MAJOR != 3 || OPENSSL_VERSION_MINOR != 6 || OPENSSL_VERSION_PATCH != 4
#error "The OCSP cache adapter requires the qualified OpenSSL 3.6.4 headers"
#endif

namespace teeport_nvidia { namespace ocsp {
namespace {
namespace nv = nvattestation;
using Json = nlohmann::json;
constexpr size_t OBJECT_LIMIT = 8 * 1024 * 1024;
constexpr size_t TOTAL_LIMIT = 16 * 1024 * 1024;
constexpr int64_t UTC_LIMIT = 4102444800LL;
constexpr int64_t MAX_AGE = 3600;
using Rejected = Rejection;
void need(bool ok, Failure reason) { if (!ok) throw Rejected{reason}; }
template<class T, void (*Free)(T*)> using Owned = std::unique_ptr<T, decltype(Free)>;
using Req = Owned<OCSP_REQUEST, OCSP_REQUEST_free>;
using Resp = Owned<OCSP_RESPONSE, OCSP_RESPONSE_free>;
using Basic = Owned<OCSP_BASICRESP, OCSP_BASICRESP_free>;
using Id = Owned<OCSP_CERTID, OCSP_CERTID_free>;
using Store = Owned<X509_STORE, X509_STORE_free>;
using Context = Owned<X509_STORE_CTX, X509_STORE_CTX_free>;
using Cert = Owned<X509, X509_free>;
using Octets = Owned<ASN1_OCTET_STRING, ASN1_OCTET_STRING_free>;
struct StackFree { void operator()(STACK_OF(X509)* p) const { sk_X509_pop_free(p, X509_free); } };
using Certs = std::unique_ptr<STACK_OF(X509), StackFree>;

std::string hex_bytes(const unsigned char* bytes, size_t size) {
    const char* digits = "0123456789abcdef";
    std::string result;
    result.reserve(size * 2);
    for (size_t i = 0; i < size; ++i) {
        result += digits[bytes[i] >> 4];
        result += digits[bytes[i] & 15];
    }
    return result;
}
std::string sha(const std::string& bytes) {
    unsigned char output[EVP_MAX_MD_SIZE]; unsigned int size = 0;
    need(EVP_Digest(bytes.data(), bytes.size(), output, &size, EVP_sha256(), nullptr) == 1 &&
         size == 32, Failure::internal);
    return hex_bytes(output, size);
}
bool hash(const std::string& value) {
    return value.size() == 64 && value != std::string(64, '0') &&
           value.find_first_not_of("0123456789abcdef") == std::string::npos;
}
std::string cert_hash(X509* cert) {
    unsigned char output[EVP_MAX_MD_SIZE]; unsigned int size = 0;
    need(cert && X509_digest(cert, EVP_sha256(), output, &size) == 1 && size == 32,
         Failure::encoding);
    return hex_bytes(output, size);
}
template<class T> std::string encode(const T* value, int (*i2d)(const T*, unsigned char**)) {
    const int length = i2d(value, nullptr);
    need(length > 0 && size_t(length) <= OBJECT_LIMIT, Failure::encoding);
    std::string result(size_t(length), '\0');
    auto* cursor = reinterpret_cast<unsigned char*>(&result[0]);
    need(i2d(value, &cursor) == length &&
         cursor == reinterpret_cast<unsigned char*>(&result[0]) + length, Failure::encoding);
    return result;
}
int64_t timestamp(const ASN1_TIME* time) {
    struct tm utc {};
    need(time && ASN1_TIME_to_tm(time, &utc) == 1, Failure::validity);
    const auto seconds = timegm(&utc);
    need(seconds >= 0 && int64_t(seconds) <= 253402300799LL, Failure::validity);
    Owned<ASN1_TIME, ASN1_TIME_free> canonical(
        ASN1_STRING_type(time) == V_ASN1_GENERALIZEDTIME ?
            ASN1_GENERALIZEDTIME_set(nullptr, seconds) :
            ASN1_STRING_type(time) == V_ASN1_UTCTIME ?
                ASN1_UTCTIME_set(nullptr, seconds) : nullptr,
        ASN1_TIME_free);
    need(canonical && ASN1_STRING_cmp(time, canonical.get()) == 0, Failure::encoding);
    return int64_t(seconds);
}
void covers(const Operation& op, int64_t start, int64_t end) {
    need(start < end && op.lower >= start && op.upper < end && op.lease_end < end,
         Failure::validity);
}
void validate_operation(const Operation& op) {
    need(hash(op.request_sha256) && hash(op.policy_sha256) && hash(op.helper_sha256) &&
         hash(op.manifest_sha256) && hash(op.config_sha256), Failure::configuration);
    need(op.lower >= 0 && op.upper >= op.lower && op.upper <= UTC_LIMIT &&
         op.upper - op.lower <= 60 && op.lease_end > op.upper &&
         op.lease_end <= UTC_LIMIT && op.lease_end - op.upper <= 180, Failure::configuration);
}
std::string fingerprint(const Operation& op) {
    return sha("teeport.nvidia.ocsp.operation.v2|" + op.config_sha256 + "|" + op.request_sha256 + "|" +
        op.policy_sha256 + "|" + op.helper_sha256 + "|" + op.manifest_sha256 + "|" +
        std::to_string(op.lower) + "|" + std::to_string(op.upper) + "|" + std::to_string(op.lease_end));
}
void fields(const Json& object, const std::set<std::string>& expected) {
    need(object.is_object() && object.size() == expected.size(), Failure::configuration);
    for (auto i = object.begin(); i != object.end(); ++i)
        need(expected.count(i.key()), Failure::configuration);
}
std::string string(const Json& value, size_t bound) {
    need(value.is_string(), Failure::configuration);
    const auto text = value.get<std::string>();
    need(!text.empty() && text.size() <= bound, Failure::configuration);
    return text;
}
int64_t number(const Json& value) {
    need(value.is_number_integer(), Failure::configuration);
    if (value.is_number_unsigned()) need(value.get<uint64_t>() <= uint64_t(UTC_LIMIT), Failure::configuration);
    const auto result = value.get<int64_t>();
    need(result >= 0 && result <= UTC_LIMIT, Failure::configuration);
    return result;
}
std::string immutable(const std::string& path, size_t limit) {
    need(path.size() > 44 && path.compare(0, 11, "/nix/store/") == 0 &&
         path[43] == '-' && path[44] != '/' &&
         path.substr(11, 32).find_first_not_of("0123456789abcdfghijklmnpqrsvwxyz") ==
             std::string::npos, Failure::configuration);
    char canonical[PATH_MAX];
    need(realpath(path.c_str(), canonical) && path == canonical, Failure::configuration);
    const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    need(fd >= 0, Failure::configuration);
    try {
        struct stat status {};
        need(fstat(fd, &status) == 0 && S_ISREG(status.st_mode) && status.st_uid == 0 &&
             !(status.st_mode & 0222) && status.st_size > 0 &&
             uint64_t(status.st_size) <= limit, Failure::resource);
        std::string result(size_t(status.st_size), '\0');
        size_t offset = 0;
        while (offset < result.size()) {
            auto n = read(fd, &result[offset], result.size() - offset);
            if (n < 0 && errno == EINTR) continue;
            need(n > 0, Failure::configuration);
            offset += size_t(n);
        }
        char extra;
        need(read(fd, &extra, 1) == 0, Failure::configuration);
        close(fd);
        return result;
    } catch (...) { close(fd); throw; }
}
std::string artifact(const Json& value, size_t& budget) {
    fields(value, {"path", "sha256"});
    const auto expected = string(value.at("sha256"), 64);
    need(hash(expected), Failure::configuration);
    auto bytes = immutable(string(value.at("path"), PATH_MAX - 1), std::min(OBJECT_LIMIT, budget));
    need(sha(bytes) == expected, Failure::configuration);
    budget -= bytes.size();
    return bytes;
}
std::string nonce_value(X509_EXTENSION* extension) {
    need(extension && !X509_EXTENSION_get_critical(extension), Failure::nonce);
    auto* data = X509_EXTENSION_get_data(extension);
    need(data && ASN1_STRING_length(data) > 0, Failure::nonce);
    const auto* begin = ASN1_STRING_get0_data(data);
    const auto* cursor = begin;
    const auto size = ASN1_STRING_length(data);
    Octets nonce(d2i_ASN1_OCTET_STRING(nullptr, &cursor, size), ASN1_OCTET_STRING_free);
    need(nonce && cursor == begin + size &&
         encode(nonce.get(), i2d_ASN1_OCTET_STRING) ==
             std::string(reinterpret_cast<const char*>(begin), size), Failure::nonce);
    need(ASN1_STRING_length(nonce.get()) >= 16 && ASN1_STRING_length(nonce.get()) <= 32,
         Failure::nonce);
    return std::string(reinterpret_cast<const char*>(ASN1_STRING_get0_data(nonce.get())),
                       size_t(ASN1_STRING_length(nonce.get())));
}
struct Pair {
    std::string subject, issuer, nonce, request, response;
    int64_t acquired_lower = 0, acquired_upper = 0;
};
void validate_pair_metadata(const Pair& pair) {
    need(hash(pair.subject) && hash(pair.issuer) && hash(pair.nonce), Failure::configuration);
    need(pair.acquired_lower >= 0 && pair.acquired_lower <= pair.acquired_upper &&
         pair.acquired_upper <= UTC_LIMIT && pair.acquired_upper - pair.acquired_lower <= 60,
         Failure::configuration);
}
void validate_pair_time(const Pair& pair, const Operation& op) {
    validate_pair_metadata(pair);
    need(pair.acquired_upper <= op.lower, Failure::validity);
    covers(op, pair.acquired_upper, pair.acquired_lower + MAX_AGE);
}
Store trust_store(const std::vector<std::string>& roots, const Operation& op) {
    Store store(X509_STORE_new(), X509_STORE_free);
    need(bool(store), Failure::internal);
    for (const auto& pem : roots) {
        std::unique_ptr<BIO, decltype(&BIO_free)> input(
            BIO_new_mem_buf(pem.data(), int(pem.size())), BIO_free);
        Cert root(input ? PEM_read_bio_X509(input.get(), nullptr, nullptr, nullptr) : nullptr,
                  X509_free);
        need(root && X509_STORE_add_cert(store.get(), root.get()) == 1, Failure::configuration);
    }
    auto* parameters = X509_STORE_get0_param(store.get());
    need(parameters, Failure::internal);
    X509_VERIFY_PARAM_set_time(parameters, time_t(op.upper));
    X509_VERIFY_PARAM_set_depth(parameters, 7);
    X509_VERIFY_PARAM_set_auth_level(parameters, 3);
    return store;
}
void add_cert(Certs& stack, X509* certificate, std::set<std::string>& present) {
    need(certificate, Failure::encoding);
    if (!present.insert(cert_hash(certificate)).second) return;
    need(present.size() <= 8, Failure::resource);
    need(X509_up_ref(certificate) == 1, Failure::internal);
    if (!sk_X509_push(stack.get(), certificate)) {
        X509_free(certificate);
        throw Rejected{Failure::internal};
    }
}
Certs verify_path(X509* leaf, STACK_OF(X509)* untrusted, X509_STORE* roots,
                  const Operation& op, int64_t& earliest) {
    Context ctx(X509_STORE_CTX_new(), X509_STORE_CTX_free);
    need(ctx && X509_STORE_CTX_init(ctx.get(), roots, leaf, untrusted) == 1,
         Failure::internal);
    // A fresh store/context is used; no SDK NO_CHECK_TIME/partial-chain flags
    // or verify callbacks are inherited.
    need(X509_verify_cert(ctx.get()) == 1, Failure::trust_path);
    Certs path(X509_STORE_CTX_get1_chain(ctx.get()));
    need(path && sk_X509_num(path.get()) > 0 && sk_X509_num(path.get()) <= 8, Failure::trust_path);
    for (int i = 0; i < sk_X509_num(path.get()); ++i) {
        auto* certificate = sk_X509_value(path.get(), i);
        const auto end = timestamp(X509_get0_notAfter(certificate));
        covers(op, timestamp(X509_get0_notBefore(certificate)), end);
        earliest = std::min(earliest, end);
    }
    return path;
}
bool delegated_no_check(X509* signer) {
    need((X509_get_extended_key_usage(signer) & XKU_OCSP_SIGN) &&
         (X509_get_extension_flags(signer) & EXFLAG_KUSAGE) &&
         (X509_get_key_usage(signer) & KU_DIGITAL_SIGNATURE), Failure::responder);
    const int position = X509_get_ext_by_NID(signer, NID_id_pkix_OCSP_noCheck, -1);
    if (position < 0) return false;
    need(X509_get_ext_by_NID(signer, NID_id_pkix_OCSP_noCheck, position) < 0,
         Failure::responder);
    auto* extension = X509_get_ext(signer, position);
    need(extension && !X509_EXTENSION_get_critical(extension), Failure::responder);
    const auto* data = X509_EXTENSION_get_data(extension);
    const auto* begin = ASN1_STRING_get0_data(data);
    const auto* cursor = begin;
    Owned<ASN1_NULL, ASN1_NULL_free> decoded(
        d2i_ASN1_NULL(nullptr, &cursor, ASN1_STRING_length(data)), ASN1_NULL_free);
    need(decoded && cursor == begin + ASN1_STRING_length(data) &&
         encode(decoded.get(), i2d_ASN1_NULL) ==
             std::string(reinterpret_cast<const char*>(begin), ASN1_STRING_length(data)),
          Failure::responder);
    return true;
}
// Only a complete, directly issued, unscoped CRL is supported. Delta,
// indirect and distribution-point-scoped CRLs require a separate appraisal.
void responder_crl(const std::string& bytes, X509* signer, X509* issuer,
                   const Operation& operation, int64_t& expires) {
    const auto* begin = reinterpret_cast<const unsigned char*>(bytes.data());
    const auto* cursor = begin;
    Owned<X509_CRL, X509_CRL_free> crl(
        d2i_X509_CRL(nullptr, &cursor, long(bytes.size())), X509_CRL_free);
    need(crl && cursor == begin + bytes.size() &&
         i2d_re_X509_CRL_tbs(crl.get(), nullptr) > 0 &&
         encode(crl.get(), i2d_X509_CRL) == bytes, Failure::encoding);
    need(X509_CRL_get_version(crl.get()) == 1 &&
         X509_NAME_cmp(X509_CRL_get_issuer(crl.get()), X509_get_subject_name(issuer)) == 0 &&
         X509_check_ca(issuer) > 0 &&
         (X509_get_extension_flags(issuer) & EXFLAG_KUSAGE) &&
         (X509_get_key_usage(issuer) & KU_CRL_SIGN), Failure::responder);
    std::set<int> extensions;
    for (int i = 0; i < X509_CRL_get_ext_count(crl.get()); ++i) {
        auto* ext = X509_CRL_get_ext(crl.get(), i);
        const int nid = OBJ_obj2nid(X509_EXTENSION_get_object(ext));
        need(extensions.insert(nid).second &&
             (nid == NID_authority_key_identifier || nid == NID_crl_number) &&
             !X509_EXTENSION_get_critical(ext), Failure::responder);
    }
    int critical = -1;
    Owned<AUTHORITY_KEYID, AUTHORITY_KEYID_free> authority(
        static_cast<AUTHORITY_KEYID*>(X509_CRL_get_ext_d2i(
            crl.get(), NID_authority_key_identifier, &critical, nullptr)),
        AUTHORITY_KEYID_free);
    need(authority && critical == 0 &&
         X509_check_akid(issuer, authority.get()) == X509_V_OK, Failure::responder);
    const ASN1_BIT_STRING* signature = nullptr;
    const X509_ALGOR* algorithm = nullptr;
    X509_CRL_get0_signature(crl.get(), &signature, &algorithm);
    need(signature && algorithm &&
         X509_ALGOR_cmp(algorithm, X509_CRL_get0_tbs_sigalg(crl.get())) == 0,
         Failure::encoding);
    Owned<EVP_PKEY, EVP_PKEY_free> key(X509_get_pubkey(issuer), EVP_PKEY_free);
    // Security level 3 mirrors the certificate paths (no SHA1/weak signing key).
    int mdnid = NID_undef, pknid = NID_undef;
    need(OBJ_find_sigid_algs(X509_CRL_get_signature_nid(crl.get()), &mdnid, &pknid) == 1 &&
         (mdnid == NID_sha256 || mdnid == NID_sha384 || mdnid == NID_sha512) &&
         key && EVP_PKEY_security_bits(key.get()) >= 128 &&
         X509_CRL_verify(crl.get(), key.get()) == 1, Failure::signature);
    const auto start = timestamp(X509_CRL_get0_lastUpdate(crl.get()));
    const auto end = timestamp(X509_CRL_get0_nextUpdate(crl.get()));
    // A complete issuer CRL has its own signed publication interval. The
    // nonce-bound OCSP cache acquisition-age policy does not redefine it.
    covers(operation, start, end);
    expires = std::min(expires, end);
    auto* revoked = X509_CRL_get_REVOKED(crl.get());
    need(!revoked || sk_X509_REVOKED_num(revoked) <= 65536, Failure::resource);
    for (int i = 0; revoked && i < sk_X509_REVOKED_num(revoked); ++i) {
        auto* entry = sk_X509_REVOKED_value(revoked, i);
        for (int j = 0; j < X509_REVOKED_get_ext_count(entry); ++j) {
            auto* ext = X509_REVOKED_get_ext(entry, j);
            const int nid = OBJ_obj2nid(X509_EXTENSION_get_object(ext));
            need(!X509_EXTENSION_get_critical(ext) &&
                 (nid == NID_crl_reason || nid == NID_invalidity_date), Failure::responder);
        }
    }
    X509_REVOKED* entry = nullptr;
    // removeFromCRL is not interpreted as good in this complete-CRL profile.
    need(X509_CRL_get0_by_cert(crl.get(), &entry, signer) == 0 && !entry, Failure::status);
}
} // namespace

struct Cache::Artifacts {
    std::map<std::string, Pair> pairs;
    std::map<std::string, std::string> crls;
    std::string sha;
    size_t bytes = 0;
};
struct Cache::Impl {
    Operation operation;
    std::string fingerprint;
    std::shared_ptr<const Artifacts> artifacts;
    std::map<std::string, Pair> pairs;
    std::map<std::string, std::string> crls;
    std::vector<std::string> roots;
    mutable std::mutex mutex;
    Failure failure = Failure::none;
    void insert(Pair pair, size_t& budget, std::set<std::string>& requests,
                std::set<std::string>& responses, std::set<std::string>& nonces) {
        validate_pair_metadata(pair);
        need(!pair.request.empty() && !pair.response.empty() &&
             pair.request.size() <= OBJECT_LIMIT && pair.response.size() <= OBJECT_LIMIT &&
             pair.request.size() <= budget && pair.response.size() <= budget - pair.request.size(),
             Failure::resource);
        budget -= pair.request.size() + pair.response.size();
        need(requests.insert(sha(pair.request)).second && responses.insert(sha(pair.response)).second &&
             nonces.insert(pair.nonce).second, Failure::configuration);
        const auto key = pair.subject + ":" + pair.issuer;
        need(pairs.emplace(key, std::move(pair)).second, Failure::configuration);
    }
    nv::NvOcspResponse verify(const Pair& pair, X509* subject, X509* issuer,
                             STACK_OF(X509)* sdk_intermediates,
                             std::set<std::string>& visiting) {
        const auto proof_key = pair.subject + ":" + pair.issuer;
        need(visiting.size() < 3 && visiting.insert(proof_key).second, Failure::responder);
        struct Visit {
            std::set<std::string>& set;
            std::string key;
            ~Visit() { set.erase(key); }
        } visit{visiting, proof_key};
        const auto* request_cursor = reinterpret_cast<const unsigned char*>(pair.request.data());
        const auto* request_end = request_cursor + pair.request.size();
        Req request(d2i_OCSP_REQUEST(nullptr, &request_cursor, long(pair.request.size())), OCSP_REQUEST_free);
        need(request && request_cursor == request_end &&
             encode(request.get(), i2d_OCSP_REQUEST) == pair.request, Failure::encoding);
        need(!OCSP_request_is_signed(request.get()) && OCSP_request_onereq_count(request.get()) == 1 &&
             OCSP_REQUEST_get_ext_count(request.get()) == 1, Failure::encoding);
        auto* single_request = OCSP_request_onereq_get0(request.get(), 0);
        need(single_request && OCSP_ONEREQ_get_ext_count(single_request) == 0, Failure::encoding);
        const int request_nonce = OCSP_REQUEST_get_ext_by_NID(request.get(), NID_id_pkix_OCSP_Nonce, -1);
        need(request_nonce >= 0 && sha(nonce_value(OCSP_REQUEST_get_ext(request.get(), request_nonce))) ==
             pair.nonce, Failure::nonce);
        auto* request_id = OCSP_onereq_get0_id(single_request);
        ASN1_OBJECT* algorithm = nullptr;
        need(request_id && OCSP_id_get0_info(nullptr, &algorithm, nullptr, nullptr, request_id) == 1,
             Failure::cert_id);
        const int nid = OBJ_obj2nid(algorithm);
        need(nid == NID_sha256 || nid == NID_sha384, Failure::cert_id);
        Id expected(OCSP_cert_to_id(nid == NID_sha256 ? EVP_sha256() : EVP_sha384(),
                                   subject, issuer), OCSP_CERTID_free);
        need(expected && OCSP_id_cmp(request_id, expected.get()) == 0 &&
             encode(request_id, i2d_OCSP_CERTID) == encode(expected.get(), i2d_OCSP_CERTID),
             Failure::cert_id);
        const auto* response_cursor = reinterpret_cast<const unsigned char*>(pair.response.data());
        const auto* response_end = response_cursor + pair.response.size();
        Resp response(d2i_OCSP_RESPONSE(nullptr, &response_cursor, long(pair.response.size())), OCSP_RESPONSE_free);
        need(response && response_cursor == response_end &&
             encode(response.get(), i2d_OCSP_RESPONSE) == pair.response, Failure::encoding);
        need(OCSP_response_status(response.get()) == OCSP_RESPONSE_STATUS_SUCCESSFUL, Failure::status);
        Basic basic(OCSP_response_get1_basic(response.get()), OCSP_BASICRESP_free);
        need(basic && OCSP_resp_count(basic.get()) == 1 &&
             OCSP_BASICRESP_get_ext_count(basic.get()) == 1, Failure::encoding);
        const auto* embedded = OCSP_resp_get0_certs(basic.get());
        need(!embedded || sk_X509_num(embedded) <= 8, Failure::resource);
        // X509 retains its decoded TBS encoding. Refresh that cache through
        // OpenSSL before comparing the reconstructed response with pinned DER.
        for (int i = 0; embedded && i < sk_X509_num(embedded); ++i)
            need(i2d_re_X509_tbs(sk_X509_value(embedded, i), nullptr) > 0, Failure::encoding);
        // Repacking with the official helper rejects trailing/noncanonical
        // BasicOCSPResponse octets hidden inside the outer response OCTET STRING.
        Resp repacked(OCSP_response_create(OCSP_RESPONSE_STATUS_SUCCESSFUL, basic.get()), OCSP_RESPONSE_free);
        need(repacked && encode(repacked.get(), i2d_OCSP_RESPONSE) == pair.response, Failure::encoding);
        auto* single = OCSP_resp_get0(basic.get(), 0);
        need(single && OCSP_SINGLERESP_get_ext_count(single) == 0 &&
             OCSP_id_cmp(OCSP_SINGLERESP_get0_id(single), expected.get()) == 0 &&
             encode(OCSP_SINGLERESP_get0_id(single), i2d_OCSP_CERTID) ==
                 encode(expected.get(), i2d_OCSP_CERTID), Failure::cert_id);
        const int response_nonce = OCSP_BASICRESP_get_ext_by_NID(basic.get(), NID_id_pkix_OCSP_Nonce, -1);
        need(response_nonce >= 0 &&
             sha(nonce_value(OCSP_BASICRESP_get_ext(basic.get(), response_nonce))) == pair.nonce &&
             OCSP_check_nonce(request.get(), basic.get()) == 1, Failure::nonce);
        auto store = trust_store(roots, operation);
        Certs extra(sk_X509_new_null());
        need(bool(extra), Failure::internal);
        std::set<std::string> present;
        add_cert(extra, issuer, present);
        need(!sdk_intermediates || sk_X509_num(sdk_intermediates) <= 8, Failure::resource);
        for (int i = 0; sdk_intermediates && i < sk_X509_num(sdk_intermediates); ++i)
            add_cert(extra, sk_X509_value(sdk_intermediates, i), present);
        std::set<std::string> embedded_ids;
        for (int i = 0; embedded && i < sk_X509_num(embedded); ++i) {
            auto* certificate = sk_X509_value(embedded, i);
            need(embedded_ids.insert(cert_hash(certificate)).second, Failure::encoding);
            add_cert(extra, certificate, present);
        }
        int64_t expires = std::min(pair.acquired_lower + MAX_AGE, int64_t(253402300799LL));
        auto subject_path = verify_path(subject, extra.get(), store.get(), operation, expires);
        const int path_size = sk_X509_num(subject_path.get());
        need(X509_cmp(path_size == 1 ? sk_X509_value(subject_path.get(), 0) :
             sk_X509_value(subject_path.get(), 1), issuer) == 0, Failure::cert_id);
        // NOEXPLICIT disables the explicit-OCSP-trust-root fallback. Signature,
        // path and actual issuer/delegation checks remain mandatory.
        need(OCSP_basic_verify(basic.get(), extra.get(), store.get(), OCSP_NOEXPLICIT) == 1,
             Failure::signature);
        X509* signer = nullptr;
        need(OCSP_resp_get0_signer(basic.get(), &signer, extra.get()) == 1 && signer,
             Failure::responder);
        auto signer_path = verify_path(signer, extra.get(), store.get(), operation, expires);
        if (X509_cmp(signer, issuer) != 0) {
            const bool nocheck = delegated_no_check(signer);
            const int target_offset = path_size == 1 ? 0 : 1;
            need(sk_X509_num(signer_path.get()) == path_size - target_offset + 1,
                 Failure::responder);
            for (int i = target_offset; i < path_size; ++i)
                need(X509_cmp(sk_X509_value(subject_path.get(), i),
                      sk_X509_value(signer_path.get(), i - target_offset + 1)) == 0,
                      Failure::responder);
            if (!nocheck) {
                const auto& crls = artifacts ? artifacts->crls : this->crls;
                const auto proof = crls.find(cert_hash(issuer));
                if (proof != crls.end()) {
                    responder_crl(proof->second, signer, issuer, operation, expires);
                } else {
                    const auto& pairs = artifacts ? artifacts->pairs : this->pairs;
                    const auto response = pairs.find(cert_hash(signer) + ":" + cert_hash(issuer));
                    need(response != pairs.end(), Failure::responder);
                    // Every edge repeats complete signature/path/nonce/status/
                    // interval appraisal. Self-attestation and cycles deny.
                    const auto status = verify(response->second, signer, issuer, extra.get(), visiting);
                    need(status.response_valid && status.nonce_matches && !status.skipped &&
                         status.status == V_OCSP_CERTSTATUS_GOOD, Failure::responder);
                    expires = std::min(expires, int64_t(status.nextupd));
                }
            }
        }
        int status = -1, reason = -1;
        ASN1_GENERALIZEDTIME *revoked = nullptr, *updated = nullptr, *next = nullptr;
        need(OCSP_resp_find_status(basic.get(), expected.get(), &status, &reason,
                                  &revoked, &updated, &next) == 1 &&
             status == V_OCSP_CERTSTATUS_GOOD && !revoked, Failure::status);
        const auto produced = timestamp(OCSP_resp_get0_produced_at(basic.get()));
        const auto this_update = timestamp(updated);
        const auto next_update = timestamp(next);
        need(this_update <= produced && produced >= pair.acquired_lower &&
             produced <= pair.acquired_upper && produced <= operation.lower, Failure::validity);
        expires = std::min({expires, next_update, produced + MAX_AGE, this_update + MAX_AGE});
        covers(operation, std::max(this_update, produced), expires);
        nv::NvOcspResponse out {};
        out.thisupd = time_t(this_update);
        out.nextupd = time_t(expires);
        out.producedat = time_t(produced);
        out.reason = -1;
        out.status = V_OCSP_CERTSTATUS_GOOD;
        out.nonce_matches = true;
        out.response_valid = true;
        return out;
    }
};

Cache::Cache(std::unique_ptr<Impl> impl): impl_(std::move(impl)) {}
Cache::~Cache() = default;
std::shared_ptr<Cache> Cache::load(const std::string& path, const Operation& operation) {
    return bind(prepare(path, operation.manifest_sha256, TOTAL_LIMIT), operation);
}
size_t Cache::artifact_bytes(const Artifacts& artifacts) { return artifacts.bytes; }
std::shared_ptr<Cache> Cache::bind(std::shared_ptr<const Artifacts> artifacts,
                                 const Operation& operation) {
    validate_operation(operation);
    need(artifacts && artifacts->sha == operation.manifest_sha256, Failure::configuration);
    for (const auto& entry : artifacts->pairs) validate_pair_time(entry.second, operation);
    auto impl = std::unique_ptr<Impl>(new Impl);
    impl->operation = operation;
    impl->fingerprint = fingerprint(operation);
    impl->artifacts = std::move(artifacts);
    impl->roots = {production_roots::DEVICE_ROOT_CERT, production_roots::RIM_ROOT_CERT,
                   production_roots::RIM_ROOT_CERT_CA001};
    return std::shared_ptr<Cache>(new Cache(std::move(impl)));
}
std::shared_ptr<const Cache::Artifacts> Cache::prepare(const std::string& path,
    const std::string& expected_sha, size_t maximum_bytes) {
    need(hash(expected_sha), Failure::configuration);
    need(OpenSSL_version_num() == OPENSSL_VERSION_NUMBER, Failure::configuration);
    const size_t maximum = std::min(maximum_bytes, TOTAL_LIMIT);
    auto bytes = immutable(path, std::min(size_t(1024 * 1024), maximum));
    need(sha(bytes) == expected_sha, Failure::configuration);
    std::vector<std::set<std::string>> names;
    size_t events = 0;
    auto manifest = Json::parse(bytes, [&](int depth, Json::parse_event_t event, Json& value) {
        need(depth <= 12 && ++events <= 4096, Failure::resource);
        if (event == Json::parse_event_t::object_start) names.emplace_back();
        if (event == Json::parse_event_t::key)
            need(!names.empty() && names.back().insert(value.get<std::string>()).second,
                 Failure::configuration);
        if (event == Json::parse_event_t::object_end) names.pop_back();
        return true;
    });
    const bool with_crls = manifest.at("schema") == "teeport.nvidia.ocsp-cache.v2";
    if (with_crls) fields(manifest, {"schema", "pairs", "responder_crls"});
    else fields(manifest, {"schema", "pairs"});
    need((with_crls || manifest.at("schema") == "teeport.nvidia.ocsp-cache.v1") &&
         manifest.at("pairs").is_array() && manifest.at("pairs").size() <= 16, Failure::configuration);
    auto impl = std::unique_ptr<Impl>(new Impl);
    size_t read_budget = maximum - bytes.size(), pair_budget = read_budget;
    std::set<std::string> requests, responses, nonces;
    for (const auto& record : manifest.at("pairs")) {
        fields(record, {"subject_sha256", "issuer_sha256", "nonce_sha256",
                        "request", "response", "acquired_lower", "acquired_upper"});
        Pair pair;
        pair.subject = string(record.at("subject_sha256"), 64);
        pair.issuer = string(record.at("issuer_sha256"), 64);
        pair.nonce = string(record.at("nonce_sha256"), 64);
        pair.acquired_lower = number(record.at("acquired_lower"));
        pair.acquired_upper = number(record.at("acquired_upper"));
        pair.request = artifact(record.at("request"), read_budget);
        pair.response = artifact(record.at("response"), read_budget);
        impl->insert(std::move(pair), pair_budget, requests, responses, nonces);
    }
    if (with_crls) {
        const auto& crls = manifest.at("responder_crls");
        need(crls.is_array() && crls.size() <= 16, Failure::configuration);
        for (const auto& record : crls) {
            fields(record, {"issuer_sha256", "crl"});
            const auto issuer = string(record.at("issuer_sha256"), 64);
            need(hash(issuer) &&
                 impl->crls.emplace(issuer, artifact(record.at("crl"), read_budget)).second,
                 Failure::configuration);
        }
    }
    auto artifacts = std::make_shared<Artifacts>();
    artifacts->sha = expected_sha;
    artifacts->bytes = maximum - read_budget;
    artifacts->pairs = std::move(impl->pairs);
    artifacts->crls = std::move(impl->crls);
    return artifacts;
}
nv::Error Cache::get_ocsp_response(const nv::nv_unique_ptr<X509>& subject,
    const nv::nv_unique_ptr<X509>& issuer, const nv::nv_unique_ptr<stack_st_X509>& intermediates,
    const nv::nv_unique_ptr<X509_STORE>&, nv::NvOcspResponse& out) {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    out = nv::NvOcspResponse{};
    out.reason = -1;
    out.status = V_OCSP_CERTSTATUS_UNKNOWN;
    impl_->failure = Failure::none;
    ERR_clear_error();
    try {
        const auto key = cert_hash(subject.get()) + ":" + cert_hash(issuer.get());
        const auto& pairs = impl_->artifacts ? impl_->artifacts->pairs : impl_->pairs;
        const auto found = pairs.find(key);
        need(found != pairs.end(), Failure::cache_miss);
        std::set<std::string> visiting;
        out = impl_->verify(found->second, subject.get(), issuer.get(), intermediates.get(), visiting);
        ERR_clear_error();
        return nv::Error::Ok;
    } catch (const Rejected& rejected) { impl_->failure = rejected.reason; }
      catch (...) { impl_->failure = Failure::internal; }
    ERR_clear_error();
    return nv::Error::OcspInvalidResponse;
}
Failure Cache::last_failure() const {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    return impl_->failure;
}
const std::string& Cache::operation_fingerprint() const { return impl_->fingerprint; }

#ifdef TEEPORT_OCSP_CACHE_TESTING
std::shared_ptr<Cache> Cache::for_tests(const Operation& operation,
    const std::vector<TestPair>& pairs, const std::vector<std::string>& roots,
    const std::vector<std::pair<std::string, std::string>>& issuer_crls) {
    validate_operation(operation);
    need(!roots.empty() && roots.size() <= 3 && pairs.size() <= 16, Failure::configuration);
    auto impl = std::unique_ptr<Impl>(new Impl);
    impl->operation = operation;
    impl->fingerprint = fingerprint(operation);
    impl->roots = roots;
    size_t budget = TOTAL_LIMIT;
    std::set<std::string> requests, responses, nonces;
    for (const auto& pair : pairs) {
        validate_pair_time({pair.subject_sha256, pair.issuer_sha256, pair.nonce_sha256,
                      pair.request_der, pair.response_der, pair.acquired_lower, pair.acquired_upper}, operation);
        impl->insert({pair.subject_sha256, pair.issuer_sha256, pair.nonce_sha256,
                      pair.request_der, pair.response_der, pair.acquired_lower, pair.acquired_upper},
                     budget, requests, responses, nonces);
    }
    need(issuer_crls.size() <= 16, Failure::resource);
    for (const auto& record : issuer_crls) {
        need(hash(record.first) && !record.second.empty() && record.second.size() <= budget &&
             record.second.size() <= OBJECT_LIMIT &&
             impl->crls.emplace(record.first, record.second).second, Failure::configuration);
        budget -= record.second.size();
    }
    return std::shared_ptr<Cache>(new Cache(std::move(impl)));
}
#endif
}} // namespace teeport_nvidia::ocsp
