// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
#include <cstdint>
#include <memory>
#include <string>
#include <utility>
#include <vector>
#include "nv_attestation/nv_ocsp.h"

namespace teeport_nvidia { namespace ocsp {
// Supplied only by the trusted one-shot appraiser, after clock/context checks.
struct Operation {
    std::string request_sha256, policy_sha256, helper_sha256, manifest_sha256;
    int64_t lower = 0, upper = 0, lease_end = 0;
    std::string config_sha256;
};
enum class Failure {
    none, configuration, resource, cache_miss, encoding, cert_id, nonce,
    trust_path, responder, signature, status, validity, internal
};
// Factory rejection carries only a coarse reason, never evidence or paths.
struct Rejection { Failure reason; };

class Cache final : public nvattestation::IOcspHttpClient {
public:
    // Canonical immutable /nix/store manifest and raw DER files only.
    // Trust anchors are compiled NVIDIA production roots, never manifest input.
    static std::shared_ptr<Cache> load(const std::string& manifest_path,
                                       const Operation& operation);
    struct Artifacts;
    static std::shared_ptr<const Artifacts> prepare(const std::string& manifest_path,
        const std::string& manifest_sha256, size_t maximum_bytes);
    static size_t artifact_bytes(const Artifacts&);
    static std::shared_ptr<Cache> bind(std::shared_ptr<const Artifacts>, const Operation&);
    nvattestation::Error get_ocsp_response(
        const nvattestation::nv_unique_ptr<X509>& subject,
        const nvattestation::nv_unique_ptr<X509>& issuer,
        const nvattestation::nv_unique_ptr<stack_st_X509>& intermediates,
        const nvattestation::nv_unique_ptr<X509_STORE>& sdk_store,
        nvattestation::NvOcspResponse& out) override;
    Failure last_failure() const;
    const std::string& operation_fingerprint() const;
    ~Cache() override;

#ifdef TEEPORT_OCSP_CACHE_TESTING
    // Absent from the production object/header surface. No test-root field
    // exists in the production manifest or production factory.
    struct TestPair {
        std::string subject_sha256, issuer_sha256, nonce_sha256;
        std::string request_der, response_der;
        int64_t acquired_lower = 0, acquired_upper = 0;
    };
    static std::shared_ptr<Cache> for_tests(const Operation& operation,
        const std::vector<TestPair>& pairs, const std::vector<std::string>& test_roots,
        const std::vector<std::pair<std::string, std::string>>& issuer_crls = {});
#endif

private:
    struct Impl;
    explicit Cache(std::unique_ptr<Impl>);
    std::unique_ptr<Impl> impl_;
};
}} // namespace teeport_nvidia::ocsp
