# 0001: Separate evidence verification from route admission

Status: accepted design; implementation and live route qualification pending.

Scope: the strict `legacy-confidential-v1` profile. The separate limited profile
and independent implementation sequence are defined by
[decision 0006](0006-limited-assurance-operating-contract.md); they do not relax
this profile's required attachment or serving-path evidence.

## Context

Teeport is a loopback Rust Venice legacy-E2EE relay beside OpenCode server.
Both are inside the same plaintext trust boundary. Legacy assumes Venice does
not actively tamper; it does not authenticate the client reply recipient or an
entire request/response exchange. Independent hardware checks are nevertheless
mandatory. A provider's `verified:true`, model catalog flag, valid quote for a
gateway, or separate CPU and GPU successes cannot authorize a serving route.

## Decision

1. Protocol handling acquires bounded untrusted evidence. Established pinned,
   unmodified verifiers authenticate it into scoped claims. Policy alone
   appraises those claims and constructs a private, request-local single-use
   `AdmittedRoute`. Diagnostics cannot construct that type.
2. Freeze the minimum `legacy-confidential-v1` profile in
   [attestation-policy.md](../attestation-policy.md): independently valid fresh
   non-debug/up-to-date Intel evidence, exact legacy encryption-key/challenge
   binding, independently approved measured workload/custody/confidential
   forwarding path, authentic fresh NVIDIA device appraisal, and an evidenced
   CPU/GPU relationship. Unknown required properties deny before inference.
3. Permit reviewed boot-bound GPU attachment evidence as the minimum relationship
   scope when its underlying evidence/device set and measured OS enforcement
   are established and fresh GPU evidence matches that set. Label it boot-bound,
   never runtime serving proof. A standalone runtime NRAS success is not the
   missing relationship.
4. Do not require exact model-weight provenance or authenticated per-request
   full GPU execution provenance. Retain these permitted unknowns visibly.
   They cannot excuse unknown required custody or attachment/forwarding links.
5. Select an explicit route-specific legacy REPORTDATA layout. Derive the
   address from the actual secp256k1 encryption key; do not substitute canonical
   ACI keys. A canonical binding failure does not invalidate a genuine Intel
   quote; it also does not establish legacy admission.
6. Enroll routes only from reviewed versioned administrator policy. No automatic
   catalog/model/measurement enrollment, stale-TCB bypass, plaintext fallback,
   skipped GPU verification or diagnostic-to-production conversion is allowed.

## Alternatives not selected

- **Trust provider booleans or TLS alone:** does not independently establish
  hardware authenticity, required state, nonce or key binding (ATT-01/02/06).
- **Require exact weights and request-specific complete execution receipts:**
  exceeds the chosen MVP requirement and would confuse stronger provenance with
  the minimum confidential serving boundary. Such a stronger profile may be
  added explicitly without silently redefining this one.
- **Accept unrelated valid CPU and GPU reports:** leaves the required serving
  relationship unknown, contrary to ATT-06/07.
- **Treat boot measurement as continuous runtime proof:** misstates evidence
  scope. Accept its reviewed limited scope or deny; do not relabel it.
- **Call fail-closed diagnostics a usable MVP:** violates ATT-08. An empty
  allowlist is safe during design, not a successful functional release.
- **Implement a permissive custom attestation verifier:** substitutes unreviewed
  cryptography for established libraries and violates dependency policy.

## Consequences and validation

The adapter can send only with an exact key/route/credential/policy/deadline
handle. Verifier and policy changes invalidate relevant handles and caches.
Unavailable collateral, time, verifier or required bindings can reduce
availability but cannot reduce security requirements.

No current route has been established as satisfying this contract. That is an
explicit validation gate, not a general assertion that legacy admission is
impossible. At least one reviewed admitted route plus the mandatory offline
and authorized live tests is required for release. The
[security test matrix](../attestation-policy.md#required-adversarial-acceptance-tests)
traces this decision to ATT-01–ATT-08, PROTO-01/05, CRED-01–03 and QUAL-01–03.
