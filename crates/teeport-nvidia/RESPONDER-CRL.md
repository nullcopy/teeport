# Delegated responder revocation

The OCSP adapter keeps the delegated responder EKU, digital-signature key
usage, signature, issuer/delegation path and whole-lease time checks mandatory.
An issuer-signed response does not need a delegated-responder certificate.
A delegated responder requires a canonical noncritical OCSP `nocheck`
extension, an applicable signed complete CRL, or an independently authenticated
OCSP proof for the responder certificate.

The immutable `teeport.nvidia.ocsp-cache.v2` manifest has exactly `schema`,
`pairs` (unchanged from v1) and `responder_crls`. Each CRL record has exactly
`issuer_sha256` (the DER SHA-256 of the actual issuer certificate) and `crl`
(`path` and exact-byte `sha256`). Roots cannot come from this manifest.
All objects share the 16 MiB artifact budget; each is at most 8 MiB and at most
16 issuer CRLs are allowed. Duplicate issuer records deny.

Supported CRLs are canonical DER v2, directly signed by the actual validated
issuer, with matching issuer DN and authority key identifier. The issuer must
be a CA with explicit `cRLSign`. The signature uses SHA-256/384/512 and at least
128-bit key security. The outer and TBS signature algorithms must agree.
Only noncritical authority-key-identifier and CRL-number extensions are
supported; delta, freshest, issuing-distribution-point and indirect CRLs deny.
Revoked entries permit only noncritical reason and invalidity-date extensions.
The complete CRL must omit the responder serial; `removeFromCRL` is not good.

`thisUpdate` must cover the earliest operation UTC. The mandatory signed
`nextUpdate` must strictly exceed the complete requested lease. CRLs use
their signed publication interval, not the nonce-bound OCSP acquisition-age
limit. Every responder/issuer/root path certificate must also cover it. The
earliest CRL/path/OCSP/age expiry is returned to the enclosing appraisal.
Unknown CRL scope or unsupported extensions deny; another certificate's CRL
locator is never inherited as proof.

Authentic NVIDIA responder CRLs are provisioned separately and must cover each
actual issuer and delegated signer. Missing applicable collateral still denies.
Test-generated roots/CRLs exist only behind
the compile-time test factory and do not enter the production trust store.
Synthetic tests qualify this primitive, not a positive NVIDIA revocation result.

An independent responder OCSP proof uses another original request/response pair
in the same immutable manifest, keyed by the exact responder/issuer DER digests.
Every proof repeats complete canonical DER, CertID, nonce, signature, trust,
status and interval appraisal. Its expiry reduces the enclosing response's
expiry. An active-path set rejects self-attestation and cycles; at most three
response nodes can occur on a proof path. An invalid supplied CRL is not hidden
by an alternate response. A response signed by the same unchecked responder is
not independent revocation evidence.
