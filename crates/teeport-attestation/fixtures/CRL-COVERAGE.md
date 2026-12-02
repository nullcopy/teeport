# Stored CRL coverage

The source is the pinned, unmodified `dcap-qvl 0.7.1` archive identified in
`NOTICE.md`. `SHA256SUMS` fixes each stored file. Tests use the production Intel
root and official ring backend. There are no generated signing keys, replacement
trust anchors, custom signature checks or verifier patches.

Four authentic quote/collateral pairs supply controls:

- `tdx_quote_exact` with `tdx_quote_collateral.json`.
- `dstack_legacy_quote_exact` with `tdx_quote_outdated_collateral.json`.
- `sgx_quote` with `sgx_quote_collateral.json`: signature provenance only;
  its non-current TCB status is not accepted by the CPU profile.
- `tdx_quote_td15ex` with its corresponding collateral: QVL primitive coverage
  only; TD15ex is not an accepted helper CPU format.

The PCK CRLs in the two supported-profile controls contain 44 and 57 genuine
revocation entries. Neither list contains its supplied quote's PCK serial.
The stored root CRLs do not contain matching revoked root/intermediate entries.

## Requirement map

The 11 tests in `src/cpu/crl_tests.rs` include 27 rejection contexts. QVL
primitive rejection and Teeport application-policy rejection are distinct:

| Required property | Exact available check | Result boundary |
| --- | --- | --- |
| Authenticate both CRLs | Two supported-profile controls authenticate with their original CRLs; nonempty PCK revocation lists are preserved | Actual QVL and CPU wrapper |
| Invalid root/PCK CRL signatures | Two mutations change a signature bit while keeping the decoded TBS identical | QVL and wrapper deny |
| Missing coverage | Root missing, PCK missing, both missing: three cases | QVL and wrapper deny |
| Malformed or incomplete DER | Malformed, truncated, and trailing-byte DER for each CRL: six cases | QVL and wrapper deny |
| Wrong issuer | Two current root/PCK role swaps and one current Intel Processor-CA CRL substituted for Platform-CA coverage | QVL and wrapper deny |
| Future CRLs | Future root/PCK CRLs on the TDX control, plus a future root CRL on the real dstack control: three cases | QVL strict returns authenticated claims; Teeport rejects `latest_issue_date > utc_lower` |
| Expired CRLs | Unchanged authentic PCK CRL evaluated after expiry; unchanged authentic expired root CRL substituted into the otherwise-valid later TD15ex bundle | Actual QVL denies; the root case is primitive-only, not helper-format acceptance |
| Complete uncertainty coverage and exclusive expiry | Valid interval ending before PCK expiry; three denials crossing expiry, at expiry, and after expiry | Teeport requires `utc_upper < earliest_expiration_date` |
| Missing required next-update | Remove each CRL's next-update using the established DER encoder without regenerating its signature | Wrapper shape check denies; not an authentically signed missing-expiry fixture |
| Unsigned revocation-list changes | Empty the PCK list, inject its target PCK serial, or inject its intermediate serial into the root list; original signatures are retained | QVL and wrapper deny; not genuine signed target-revocation coverage |
| Authentically signed revoked root | No matching signed fixture | Unavailable; no completion claim |
| Authentically signed revoked intermediate | No matching signed fixture | Unavailable; no completion claim |
| Authentically signed revoked PCK | No matching signed fixture | Unavailable; no completion claim |

Historical clocks are fixed test inputs, not current deployment time. A
cryptographically authentic CRL, accepted TCB status, or successful QVL call is
not an admission decision. In particular, QVL strict does not replace Teeport's
authenticated latest-issue and whole-uncertainty-interval checks.

This corpus does not complete the full revocation qualification gate.
