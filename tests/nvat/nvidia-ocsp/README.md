# Public NVIDIA OCSP collateral investigation

## Result

One bounded acquisition on 2026-12-02 made **six OCSP POSTs**: two HTTP
certificate-AIA requests, then four HTTPS SDK-default requests. All six returned
HTTP 200, successful OCSP status, one advertised GOOD status and an exact
32-byte nonce match. HTTP plaintext received totaled 8,789 bytes; original DER
response bodies totaled 6,103 bytes. The longest attempt took 0.275 seconds.
There were no redirects, retries, authentication headers or proxy use.

**Production cache positives: zero.** All six deny with
`ocsp::Failure::responder` (8). Each embedded delegated signer has explicit
digitalSignature KU and OCSP-signing EKU, but **zero**
`id-pkix-ocsp-nocheck` extensions.

The unchanged production adapter reaches this denial after its mandatory
`OCSP_basic_verify(..., OCSP_NOEXPLICIT)` signature/path/issuer authorization
check and explicit subject/signer path validity checks. Responder path-tail
equality and final response status/time policy checks are not reached.
No responder revocation status is inferred
from this signature success. The adapter currently supports delegated signers
only with canonical, noncritical `nocheck`; independently authenticated responder
revocation evidence would need separate reviewed support. The six-request
authorization is exhausted. A separate [two-GET CRL phase](../nvidia-crl/README.md)
returned only denied redirects and retained no DER or responder revocation proof.

This is **not** a missing-nonce or non-GOOD-status result. It is not complete
OCSP admission, current revocation assurance, GPU appraisal or inference.
Production checks, roots, pins and freshness rules are unchanged.

## Exact request ledger

| Request | Source | CertID digest | HTTP | OCSP | Advertised status | Nonce match | Cache failure |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | Signed certificate AIA | SHA-256 | 200 | 0 | GOOD | 1 | responder (8) |
| 2 | Signed certificate AIA | SHA-256 | 200 | 0 | GOOD | 1 | responder (8) |
| 3 | Pinned SDK default | SHA-384 | 200 | 0 | GOOD | 1 | responder (8) |
| 4 | Pinned SDK default | SHA-384 | 200 | 0 | GOOD | 1 | responder (8) |
| 5 | Pinned SDK default; no certificate OCSP AIA | SHA-256 | 200 | 0 | GOOD | 1 | responder (8) |
| 6 | Pinned SDK default; no certificate OCSP AIA | SHA-384 | 200 | 0 | GOOD | 1 | responder (8) |

`corpus/ledger.json` records the exact source revision, public fixture digest,
certificate/request/response/nonce SHA-256 values, allowlisted source, byte
counts, acquisition uncertainty bounds and observed verification contexts.
The six raw responses and six raw requests are original, unmodified captures.
The six PEM files encode four distinct public path certificates, not new trust
anchors.

## Allowlist and public-data review

Only the public fixture
`nv-attestation-sdk-cpp/unit-tests/testdata/evidence_hopper_590_12.json`
from unmodified NVAT revision
`14ac893d93b2a9e233bbade7971d51750ffeadd8` supplies certificates. Its exact bytes
are pinned by SHA-256 in the preparation tool and ledger. The preparation tool
verifies the returned NVIDIA-rooted path and every path certificate's validity
before deriving AIA URLs.

Two checked certificates authenticate the AIA URI
`http://ocsp.ndis.nvidia.com`; the third has no OCSP AIA. The same pinned SDK's
`include/nv_attestation/nv_ocsp.h:105` specifies
`https://ocsp.ndis.nvidia.com` as its default.

The only allowlisted origins are those two NVIDIA-controlled origins; the
only request target is `/` (the HTTP representation of their empty URI path).
No query, alternative path, userinfo, redirect destination or arbitrary URL is
accepted. HTTP AIA requests precede HTTPS; an HTTPS failure never downgrades
to HTTP. HTTPS validates the peer certificate and hostname against the explicit
CA bundle. Only globally routable resolved IP addresses are permitted.

The corpus contains public fixture path certificates, public responder
certificates embedded in OCSP responses, certificate hashes/serial identifiers,
new nonces and signed status/timestamp material. It contains no operational
hardware evidence, GPU report body, credentials, request headers, response
headers, peer addresses or environment values. Raw kernel/elapsed-clock
observations remain private; only their hashes, UTC bounds and assessment
results are retained in the public provenance.

## Time and operation binding

`clock.rs` uses the existing foundation `sample_clock` / `assess` implementation
without changing the clock. Each acquisition is enclosed by healthy read-only
host samples with continuity assessment against the preceding sample. The
foundation source digest and hashes of the private observations are recorded.
Production-cache verification also used fresh healthy samples before and after
each call, with an interval enclosing execution and a 180-second lease beyond
its upper bound. Every actual native result is recorded in the ledger.

The SDK callback accepts subject/issuer certificates, not a newly generated
SDK nonce. These tests authenticate the nonce of the pinned original raw OCSP
request/response pair. The production operation fingerprint additionally binds
the diagnostic request, policy, configuration, verifier binary and manifest
hashes and UTC interval/lease. This is not the historical GPU report nonce,
nor proof that a new SDK challenge was answered.

The corpus's historical verification intervals are observations, not reusable
claims of current healthy time. `replay.nix` builds immutable administrator-pinned
manifests and replays those recorded intervals through the production adapter
in a network-denied VM. It changes no clocks and injects no helper clock.
The replay asserts all six responder-policy denials and verifies the clear
failure outputs plus the advertised GOOD/nonce/KU/EKU/missing-nocheck diagnostics.
The contained, network-denied replay passed all six cases. No fresh revocation
or clock-health claim is made by replay.

```sh
nix build --impure --no-link --print-out-paths \
  --file tests/nvat/nvidia-ocsp/replay.nix --argstr native "$NVAT_NATIVE"
```

`acquire.py` is a manual, authorization-required investigation tool, never a
build/test hook or production fetch path. It reserves an exclusive ledger
before any fetch, makes at most six one-shot requests, enforces a 14-second
worker deadline and a 1 MiB total HTTP plaintext read limit per response
(6 MiB aggregate). Error bodies are discarded. The acquisition recorded here
must not be repeated without new authorization.
