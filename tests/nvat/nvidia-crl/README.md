# Bounded public NVIDIA CRL acquisition

## Observed result

The separately authorized two-GET phase on 2026-12-02 is complete:

| Request | Exact authorized URL | HTTP | Result |
| --- | --- | --- | --- |
| 1 | `http://crl.ndis.nvidia.com/crl/l1-root.crl` | 301 | Redirect denied; body discarded |
| 2 | `http://crl.ndis.nvidia.com/crl/l2-gh100.crl` | 301 | Redirect denied; body discarded |

**Retained CRL DER: zero. S1/S2 revocation proofs: zero.** The HTTP plaintext
read counter totaled 1,159 bytes; the longest attempt took 0.130 seconds.
The counter includes buffered response data that was discarded, not retained
CRL body bytes. No redirect destination, response headers or peer addresses
were retained. No retries, HTTPS fallback, guessed URL, additional OCSP query,
serving operation or inference occurred.

HTTP redirect responses are not authenticated signed collateral. They do not
establish NVIDIA CRL contents, availability at another URL, revocation status,
or the correct final destination. No response-body fingerprint is fabricated:
`response_sha256` is null because no permitted DER body was retained.

## Provenance and boundaries

These two locators originate in authenticated public fixture certificates from
unmodified NVAT revision `14ac893d93b2a9e233bbade7971d51750ffeadd8`:

- `3-subject.pem` (C3), issued by pinned root R, supplies `l1-root.crl`.
- `2-subject.pem` (C2), issued by C3, supplies `l2-gh100.crl`.

Those distribution points concern the certificates containing them. They are
only candidate locations for investigating issuer-applicable responder CRLs,
not inherited distribution points or proof of coverage for S1/S2. Neither
retained signer has its own CRL distribution point. S3 still has no authoritative
revocation proof/location in the retained material.

`acquire.py` reserves a new exclusive ledger in a new private directory. It
permits only the two exact GETs, at most one each, globally routable unicast
resolved addresses, no redirect/retry/proxy/authentication, a 14-second worker
deadline and at most 1 MiB total HTTP plaintext read per response (2 MiB total).
It never runs from a build or test hook.

Before and after each acquisition, the existing foundation read-only
`sample_clock` / `assess` implementation samples the actual host clock and checks
continuity against the preceding observation. An unhealthy sample aborts further
GETs. Both request attempts had healthy observations. Raw kernel/elapsed observations
remain private; `ledger.json` retains their hashes, UTC bounds and assessment
results. No clock or host configuration was changed.

The completed six-POST OCSP ledger is separate and unchanged. Both request
budgets are exhausted; another acquisition requires new explicit authorization.

## Authentication and coverage remain unevaluated

Because there is no CRL DER, the ledger explicitly records
`not_evaluated_no_crl_der` for every mandatory CRL check:

- Exact complete DER and original bytes.
- CRL issuer DN, AKI and signature bound to the actual R/C3 issuer.
- Authorized issuer key usage including `cRLSign`.
- All critical extensions.
- Complete base CRL; no unsupported delta or indirect CRL.
- IDP distribution-point, CA/user and reason scope applicable to S1/S2 without
  inheriting another certificate's locator.
- `thisUpdate` no later than earliest UTC; mandatory `nextUpdate` strictly
  beyond the uncertainty interval and full 180-second lease.
- Entire issuer certificate path validity through that lease.
- Actual responder serial absence only after complete applicable-CRL validation.

No missing check is treated as passing. No signature-only or absent-serial-only
GOOD status is emitted. S1, S2 and S3 remain unproven; complete GPU appraisal and
admission remain blocked.

The next input must be original signed CRL DER supplied offline, or an
independently established and separately authorized final CRL endpoint. No final
URL or HTTPS upgrade is inferred from an unauthenticated 301. Only after genuine
applicable proof objects exist should bounded offline CRL cache support be
separately reviewed. Production adapter, roots, profiles, helper, resource
ceilings, clock checks and root flake are unchanged.

## Offline audit and publication

Run `python3 tests/nvat/nvidia-crl/check_ledger.py` to audit the two fixed
transport outcomes. This is not a CRL authentication or revocation-coverage test.

Only new collector/audit source and sanitized status/provenance metadata are
published. There are no response bodies, raw headers, peer addresses, credentials,
private keys, operational hardware evidence, new trust roots or synthetic CRL
fixtures here. Public endpoint/date/fingerprint facts and technical privacy
review do not establish copyright or license clearance for upstream material.
