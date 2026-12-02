# Offline fixture validation

`offline-fixture-check.json` records trusted baseline/reference tests only.
Every baseline must fail a regression assertion; every source-only reference
patch must pass. It records the actual temporary working directories, fixed
argv, compiler versions, timeouts, environment digests, UTC times and counts.
Temporary directories are removed after each check.

Reproduction from `/home/nullcopy/src/nullcopy/teeport/qualify-workflows`:

```sh
nix develop /home/nullcopy/src/nullcopy/teeport/main --command python3 -m unittest discover -s tests/workflows -p 'test_*.py'
nix develop /home/nullcopy/src/nullcopy/teeport/main --command python3 tests/workflows/check_suite.py --verify-rust --runner-json '["cargo"]' --report tests/workflows/evidence/offline-fixture-check.json
```

The development environment pins nixpkgs
`1ec21f6ee4970c41e0824c539c52a50e91fab898`, rust-overlay
`5543c39be2dcdd4e126736a764789e7ed7af4f74` and Rust 1.88.0.
The actual compiler version is checked for every baseline and reference.

There are zero model workflows, zero integration executions, no live requests
and no approved spend in this record. Independent review is not performed by
this checker. Temporary directories and environment filtering are not a
sandbox and do not authorize execution of model-generated Rust.
