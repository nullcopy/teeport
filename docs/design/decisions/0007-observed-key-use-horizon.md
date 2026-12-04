# 0007: Bound limited-profile local key use without claiming remote key age

Status: accepted limited-profile contract; candidate implementation and
independent qualification remain separate.

## Scope and evidence

The adopted [legacy bindings](../attestation-policy.md#exact-legacy-binding)
commit the exact encryption-key identity and fresh challenge, with an optional
SPKI commitment. They do not encode authenticated key issuance or rotation
time. A fresh quote binding the same public key is a fresh observation, not
proof that the private key is newly generated or has a newly reset remote age.
The [legacy threat model](../threat-model.md#legacy-cryptographic-limits)
does not promise forward secrecy.

The limited profile therefore uses an explicitly local authorization horizon.
It does not invent an issuance timestamp, silently reinterpret strict custody
policy, or add any GPU-state concession.

## Versioned artifact

Under `legacy-operator-trusted-route-v1`, `key_custody_profile_sha256` may
resolve to a closed `teeport.key-custody-profile.v2` artifact with exactly:

| Field | Required meaning |
| --- | --- |
| `schema` | Exactly `teeport.key-custody-profile.v2` |
| `id` | Bounded policy identifier |
| `custody_review_sha256` | Nonzero digest of an independent `approval` artifact reviewing the pinned workload/key-provider source, declared release/no-export design, local use bound and unknown complete-runtime enforcement |
| `maximum_observed_key_use_seconds` | Integer 1–3600; maximum local post-observation use horizon for each authorization |
| `allowed_kms_roots` | Unique array of real reviewed `trust-bundle` digests, at most 256; may be empty only when no KMS-root-authenticated runtime-path claim is used to satisfy admission |

The artifact retains inventory kind `key-custody-profile`. It is accepted only
by the limited assurance profile. The closed record rejects the old
`maximum_key_lifetime_seconds` field; there is no alias, automatic migration or
fallback to a differently named custody-review schema.

Independent source/custody approval remains mandatory. This local horizon is
not proof of private-key confinement, remote issuance/age, remaining remote
key age, rotation or forward secrecy. An artifact version of two also does not
satisfy the separate `legacy-address-spki-nonce-v2` attested-channel requirement.

## Authorization lifetime

Let `H` be `maximum_observed_key_use_seconds`. Anchor the authorization to its
fresh challenge's trusted local acquisition start, using conservative UTC and
monotonic observations. Starting the bound before receipt of the quote is
conservative. Do not reset it at dispatch, parse completion, cache lookup or
release. Compute the local UTC cutoff from the start's earliest trusted UTC
plus `H`, and enforce the corresponding monotonic elapsed bound. Arithmetic
overflow, unhealthy time or missing trustworthy acquisition context denies.

The entire chosen in-flight execution/release lease, including clock
uncertainty, must fit inside this local horizon and every other required
artifact, policy and actual authenticated key-validity bound. The horizon
does not extend any certificate, collateral, GPU appraisal, revocation or
signed key expiry. Do not shorten an explicitly requested execution budget
silently merely to obtain admission.

Each new request still needs fresh evidence and a single-use admission.
An old cached quote cannot satisfy a new challenge. A new authenticated quote
for the same long-lived key may support a new local authorization horizon;
it does not create a cryptographically new key or establish remote rotation.
It cannot extend an existing in-flight lease or erase a known expiry/revocation.
Diagnostics must distinguish observation time and local authorization cutoff
from unknown remote issuance/age/rotation.

## Strict profile unchanged

`legacy-confidential-v1` retains `teeport.key-custody.v1`, its
`maximum_key_lifetime_seconds` field and all existing strict custody/serving
requirements. It rejects the limited-only artifact above. A local challenge
timestamp must not be substituted for a strict remote issuance or remaining
validity claim. Such a claim needs authenticated issuance/expiry evidence or
an independently reviewed enforced rotation/remaining-validity guarantee
applicable to the exact admitted workload and key. An unresolved genuine
strict requirement remains a denial, not a passing local-time calculation.

## Traceability and verification

ATT-02/03/05/07, PROTO-02, QUAL-03 and DOC-01/02 retain their stable IDs.
This decision distinguishes evidence/admission freshness from remote key age;
it does not modify CPU/GPU authenticity, workload review, encrypted-field,
full-buffer validation or no-retry requirements.

Required tests cover closed-schema/profile confusion, missing independent
approval, zero/overflowed horizons, full-lease expiry boundaries, clock rollback,
same-key fresh requotes, stale cached quotes, earlier authenticated key expiry
and known revocation. No test may report key issuance or rotation from a new
challenge. Strict remote-validity evidence and local limited-profile horizon
tests have different oracles; passing one cannot satisfy the other.
