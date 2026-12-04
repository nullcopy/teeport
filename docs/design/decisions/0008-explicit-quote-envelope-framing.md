# 0008: Select exact outer quote framing without changing Intel verification

Status: accepted wrapper-compatibility contract; candidate tests and route
approval remain separate.

## Decision

Policy selects `routes[].quote_framing` before processing evidence. The closed
enum has exactly two values:

| Value | Required interpretation |
| --- | --- |
| `exact` | Default. The original decoded quote bytes are the entire canonical quote; no trailing bytes are accepted |
| `venice-zero70-v1` | Only v4 TDX TD10. The unchanged quote decoder determines the complete inner quote boundary from declared structure/authentication-data lengths; exactly 70 zero bytes must follow it |

The alternate is an outer wire representation, not a new attestation assurance
profile. Both `legacy-confidential-v1` and `legacy-operator-trusted-route-v1`
retain their independent hardware checks. No provider annotation, quote alias
or failed parse can select or change the route's framing mode.

## Exact alternate-mode handling

1. Bound the decoded envelope before parsing. Decode with the pinned unchanged
   quote decoder. Require v4 TDX TD10, checked length arithmetic and a complete
   original inner slice; do not hardcode a captured 4,936-byte quote length.
2. Require exactly 70 remaining bytes, all zero. Reject 69, 71 or 140 bytes,
   nonzero bytes, truncation, unsupported quote types/versions and a bare
   unwrapped quote in this mode.
3. Require strict decode/re-encode equality with the **original inner bytes**.
   This requirement applies inside nested authentication/certification data as
   well: accepted outer zeros do not excuse nested padding or ignored junk.
   Never repair or replace input with a serialized quote to make it valid.
4. Pass that original inner slice to the unchanged strict CPU verifier and
   production-root QVL. Signatures, trust chains, revocation, collateral time,
   TCB/debug appraisal and exact challenge/key binding all remain required.
5. Give CPU and full boot/replay verification the same canonical inner quote.
   Every accepted quote alias/location must satisfy the selected representation
   and consistency rules, or the request denies. Do not ignore a malformed or
   conflicting alias because another one passes.

There is no arbitrary zero trimming, alternate-length search, format trial,
fallback to `exact`, plaintext downgrade or inference retry. A provider framing
change requires a separately reviewed policy update, not adaptive acceptance.

## Digest and claim scope

Retain distinct SHA-256 identities for the original decoded quote envelope and
the canonical original inner quote. `VerifiedCpu.envelope_sha256` identifies
the quote envelope, not the entire HTTP/JSON acquisition body;
`quote_sha256` identifies the exact inner quote supplied to CPU/boot verification.
Under `exact` they coincide. Under the 70-zero mode they differ. A separately
recorded acquisition-body digest must not be confused with either.

The 70-byte outer tail is not part of the signed quote format and must not be
reported as signed, authenticated hardware state or serving-route proof.
Deterministic wrapper validation establishes only the accepted representation.
Authentic inner quote claims have only their independently verified scope.

The framing choice is part of the reviewed route/policy identity. Policy
epoch/digest changes invalidate affected admission and cached derived state;
neither digest nor an old mode's success authorizes reuse under another mode.

## Basis and acceptance

The bounded public observation summary
`teeport.public-enrollment-observation.v1`, SHA-256
`da3e2c0756c1d9ca85ac382090fba30b6cdcb639c667735841d37692b07b1686`,
records six 5,006-byte envelopes with a declared 4,936-byte complete quote and
70 zero tail bytes. Those are unverified observations, not CPU authentication
or approved routes. Stored fixture [notices](../../../crates/teeport-attestation/fixtures/NOTICE.md)
also distinguish source wrapper bytes from verifier inputs.

ATT-01/02/04/05/07, PROTO-05 and DOC-01/02 retain their stable IDs. V02 tests both
explicit modes, nested padding, all tail/length/type failures, alias conflicts,
unchanged inner QVL negatives and the separate digest identities. V03 checks
that CPU/replay/key binding use the same inner quote, policy changes invalidate
mode-bound state and pre-admission failures send zero inference requests.
Passing framing tests does not approve workload/custody, GPU state or a live
route.
