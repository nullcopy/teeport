# GPU appraisal qualification scope

## Executed component results

- Rust broker: 13 unit tests and 5 compile-fail API tests pass. Five opt-in
  real-worker/healthy-clock containment tests remain unrun in this execution.
  `cargo clippy -p teeport-nvidia-broker --all-targets -- -D warnings` passes.
- Native OpenSSL/OCSP adapter: 78 checks pass, including an applicable signed
  complete-CRL test for a delegated responder without `nocheck`, revoked
  responder denial, wrong issuer/key, unsupported scope, malformed/trailing DER,
  age, uncertainty and strict lease boundaries. These generated CRLs use only
  the compile-time test trust factory, not NVIDIA production roots.
- Real pinned SDK policy/RIM tests: 74 checks pass with the exact public Hopper
  VBIOS XML. The parser selects driver GH100 590.12, not the unrelated configured
  550.144.03 document. The VBIOS signature/path/time is authenticated independently
  while the missing driver remains a denial. Lease-expiry equality denies.
- Private offline Blackwell capture: four actual report signature/path/signed
  nonce checks and eight matching driver/VBIOS RIM signature/path/time checks
  pass. Each device reaches the real SDK local verifier and returns `ocsp_missing`
  on its first applicable certificate status request. Missing per-device JSON
  nonce handling retains the signed-nonce check; wrong challenges deny.
- NVIDIA source inventory tests (4), documentation checks and `git diff --check`
  pass. New Nix expressions parse.

The native tests use the existing explicit unmodified NVAT 2.1.0 build tree
and its OpenSSL 3.6.4/native dependencies. A direct primitive test constructs a
test request interval; it does not qualify the production broker's kernel
clock sampling, production confinement, live challenge freshness or route
admission. Raw captures, keys, device identities and evidence are not committed.
Only sanitized fixed summaries are emitted.

## Reproduction

Use the pinned development shell for Rust commands:

```sh
nix develop --offline --no-update-lock-file --command \
  cargo test --offline --locked -p teeport-nvidia-broker
nix develop --offline --no-update-lock-file --command \
  cargo clippy --offline --locked -p teeport-nvidia-broker --all-targets -- -D warnings
```

For an explicit existing SDK build:

```sh
nix develop --offline --no-update-lock-file --command \
  python3 tests/nvat/run-appraisal-native.py \
  --sources /tmp/opencode/teeport-nvat-native/sources \
  --native-build /tmp/opencode/teeport-nvat-native/build-attempt-1/build \
  --assets /nix/store/lnaf1nwnh5iip5kkp9hz6dlba0f447nk-teeport-nvidia-offline-qualification-assets \
  --vbios-xml /tmp/opencode/teeport-rim-followup/vbios.xml \
  --output /tmp/opencode/teeport-gpu-native-tests
```

The optional private capture arguments are `--capture`,
`--driver-rim-response` and `--vbios-rim-response`. They read already acquired
local files only. Public response/XML fingerprints and exact RIM IDs are pinned
in `nix/nvat/public-blackwell-rims.nix`; those artifacts are not route approval.

## Build/qualification blockers

The clean offline Nix helper/OCSP derivations fail in their missing
`stage0-posix-1.9.1-source` bootstrap dependency before compiling this component.
No dependency or lock pin is changed to bypass that blocker. The new composed
`nix/check-gpu-appraisal.nix` and updated framed-helper VM regression are
therefore packaged but not claimed executed.

The six retained authentic historical NVIDIA OCSP responses still lack
delegated-responder `nocheck`, and no authentic applicable responder CRLs are
retained. Their status is not promoted. The Blackwell offline capture lacks the
required immutable raw OCSP request/response cache and matching responder proof.
Full SDK measurement/security-state results have not been obtained for it.

Neither the 590.12 fixture nor the 595.91.07 RIM/report pair supplies an approved
independent CC-On/DevTools-off semantic mapping. Scoped NVIDIA release-document
implications need exact architecture/version/reference coverage and independent
review. Appraisal v2 rejects invented favorable mappings. A complete GPU handle,
usable-route readiness, live inference qualification and deployment are not
established by these tests.
