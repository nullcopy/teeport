# Fixture provenance

Intel quote/collateral files are from the unmodified `dcap-qvl 0.7.1`
crates.io archive, SHA-256
`c5f6e38c49510fd608390d02882bb1872d309c31325a120de1eed6c7160ba7e2`,
under `sample/`. Their license is MIT; see `LICENSE.dcap-qvl`.

`tdx_quote_exact` is the first 4936 bytes of upstream `sample/tdx_quote`.
It is exactly the pinned official decoder's consumed quote and encoder's output.
The original 5006-byte `tdx_quote` includes 70 trailing bytes and is a rejection
fixture. No signed field or signature differs in the exact prefix.

`dstack_legacy_quote_exact` is the first 4936 bytes of the hex-decoded `quote`
field in `quote-report.json`. It also matches the official encoder's output;
the source field includes 70 trailing bytes. Its signatures and current TCB
authenticate against the stored `tdx_quote_outdated_collateral.json` at fixed
UTC second `1771500000`. The collateral filename is upstream's name, not an
appraisal of this different quote.

`quote-report.json` and `tdx-lite-getquote.json` are byte-exact files from
`Dstack-TEE/dstack@dad8326f89a76e60e5d4b61c424a3329c92f60e9`,
`dstack/verifier/fixtures/`. The source repository license is Apache-2.0;
see `LICENSE.dstack`. Its Rust package metadata separately declares MIT.
These published fixtures establish replay and measurement vectors, not
independent approval of their OS, workload, keys, or serving path.

Historical collateral is exercised only at explicitly fixed fixture times.
It is not current deployment collateral.

`sgx_quote`, `sgx_quote_collateral.json`, `tdx_quote_td15ex`, and
`tdx_quote_td15ex_collateral.json` are byte-exact additional files from the same
archive's `sample/` directory. Their CRLs supply authentic issuer/time-window
regression inputs. The SGX and TD15ex vectors do not expand the helper's supported
CPU profile. `CRL-COVERAGE.md` separates implemented rejection cases from
unavailable matching signed revocation cases.
