# Blackwell raw-collateral appraisal

This is a sanitized execution record, not a trusted input to admission.
Original requests/responses, CRLs, path certificates and raw capture remain
private; only public-collateral fingerprints and fixed status metadata are
published. No device identities, keys, credentials or conversation data are
included.

## Acquisition and source roles

The pinned SDK's `NvHttpOcspClient::DEFAULT_BASE_URL` is
`https://ocsp.ndis.nvidia.com` (`nv_ocsp.h:105` at the recorded revision).
The authenticated certificate AIA values are retained separately in the private
plan. Ten unique applicable device-intermediate/RIM-non-root pairs and the
remaining delegated responder certificate were queried once each with fresh
32-byte request nonces and SHA-384 CertIDs. All returned HTTP 200 original DER.
Every original request/response nonce matches. No device-leaf query, retry, credentials, inference,
Venice GET or automatic plaintext fallback occurred.

The source certificate CRL distribution points supplied candidate locators:

| Locator | HTTP | Disposition |
| --- | --- | --- |
| `http://crl.ndis.nvidia.com/crl/l2-gb100.crl` | 301 | Body discarded; HTTPS locator retained only as a locator |
| `http://crl.ndis.nvidia.com/crl/l1-root.crl` | 301 | Body discarded; HTTPS locator retained only as a locator |
| `https://crl.ndis.nvidia.com/crl/l2-gb100.crl` | 200 | Original DER retained; actual issuer signature/applicability checked |
| `https://crl.ndis.nvidia.com/crl/l1-root.crl` | 200 | Original DER retained; actual issuer signature/applicability checked |
| `https://crl.ndis.nvidia.com/crl/l3-gb100.crl` | 403 | Non-authoritative locator hypothesis; error body discarded |
| `https://crl.ndis.nvidia.com/crl/l3-gb110.crl` | 403 | Non-authoritative locator hypothesis; error body discarded |

Redirects and locator hypotheses confer no certificate-status authority.
The CRL issuer DN/key, signature, authority key identifier, complete unscoped
base-CRL structure, certificate serial coverage and signed interval determine
applicability. Another certificate's distribution point is not inherited.

The CRL signed intervals are Nov 16, 2026 20:14:12 UTC–Jan 15, 2027 20:14:12 UTC
and Feb 6, 2026 17:32:39 UTC–Feb 6, 2028 17:32:39 UTC.
CRLs use their signed `thisUpdate`/mandatory
`nextUpdate` interval. OCSP separately retains its one-hour acquisition,
`producedAt`/`thisUpdate` age bounds, exact request/response nonce, canonical DER
and full-lease checks. Actual foundation clock sampling/continuity assessment
was healthy before and after every request; no clock state was changed.

The collector permits at most 16 OCSP POSTs and 12 CRL GETs, at most 1 MiB read
per response and a 14-second subprocess deadline per request. This execution
used 11 POSTs and 6 GETs. Endpoints are restricted to the two explicit public
NVIDIA hosts, public resolved unicast addresses and fixed resource roles.
Exclusive per-phase ledgers prevent silent phase replay.

## Authenticated coverage and remaining proof

The production-root OpenSSL cache authenticates **6 of 10** required pairs.
Two of those successes require and use genuine signed responder CRLs. Each
success covers the actual sampled UTC interval and the whole 180-second lease;
the earliest authenticated expiry is recorded in `summary.json`.

The remaining four pairs share responder certificate DER SHA-256
`91af2eda75b33095fb190bf341bdb92be2d29a554379b9c3be9b5ea6fdb9e0f2`,
issued by certificate DER SHA-256
`e7fa32b7ed0bda3c5833055b4bcda09e4c357196d00c949f4956776c728e15c0`.
The responder has no `nocheck` and no CRL distribution point. Neither retained
CRL is issued by that actual issuer. An applicable authentic complete CRL from
that issuer, an issuer-authenticated revocation result with independently
reviewed non-circular coverage, or a separately reviewed vendor proof is needed.
The two 403 results do not establish global nonexistence of such proof.

The separate responder-certificate query returned original DER encoding
`UNKNOWN`, signed by that same unchecked responder. Its nonce matches, but
this is circular rather than independent revocation evidence. The adapter's
bounded proof graph rejects it. It is not promoted to an authenticated status.

The helper with this immutable cache advances through three real OCSP calls
per GPU and then denies `chain_untrusted`; it does not emit a whole-GPU validity
or skip the missing responder check. All four report signatures/chains/signed
nonces and eight RIM signatures/paths/intervals authenticate independently.
Wrong-challenge, report-chain and signed-RIM mutations remain denials.

The source feature enum is signed SPT metadata, not an approved independent
CC-On/DevTools-off mapping. Full SDK measurement results remain unestablished
because required device revocation appraisal fails first. These separate gaps
prevent a complete GPU handle and route admission in both assurance profiles.

## Reproduction and immutable packaging

`tests/nvat/provision-capture.cpp` prepares only cryptographically checked
capture/RIM paths. `acquire-capture-collateral.py` performs the explicitly invoked
bounded acquisition. The `verify` mode uses the production-root cache adapter.
`check-capture-collateral.py` mutates genuine retained signed OCSP DER and its
request nonce; it does not introduce test roots or positive synthetic findings.

The packaged `nix/nvat/collateral-provisioner.nix` exposes `provision-capture`,
`collateral-clock` and `acquire-nvidia-collateral`. Preparation takes a private
output directory, the retained capture, exact driver/VBIOS response files,
a healthy clock JSON file and the original caller-owned nonce sidecar:

```sh
provision-capture prepare PRIVATE_DIR CAPTURE DRIVER_JSON VBIOS_JSON CLOCK_JSON NONCE_FILE
```

The nonce sidecar must be retained from acquisition; deriving an expected nonce
from the report echo alone does not establish challenge binding. Acquisition
requires an explicit administrator invocation and phase. It is never an
evaluation/build hook or worker action. Cache `verify` takes the private
directory, immutable manifest store path and a fresh healthy-clock JSON file.

Use `nix/nvat/ocsp-cache.nix` to retain every original DER artifact in the Nix
closure and compute the exact canonical manifest digest. Pass that descriptor
to `nix/nvat/local-appraiser.nix`, with independently approved expected device
IDs and policy digest. The offline helper neither fetches collateral nor
refreshes its own pins. Cache rotation rebuilds the immutable helper/config and
enrollment pins coherently and invalidates affected prior appraisal.
