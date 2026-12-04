# GPU appraisal qualification scope

## Executed component results

The following native/broker results are the revision-scoped checkpoint at
`4888a798d53e70448e22f23665181aa311852ec2`, not a current integrated GPU VM grade.

- Rust broker: 16 unit tests and 5 compile-fail API tests pass. Six opt-in
  real-worker/healthy-clock containment tests remain unrun in this execution.
  `cargo clippy -p teeport-nvidia-broker --all-targets -- -D warnings` passes.
- Native OpenSSL/OCSP adapter: 87 complete-CRL and independent responder-OCSP
  checks pass, covering an applicable signed
  complete-CRL test for a delegated responder without `nocheck`, revoked
  responder denial, wrong issuer/key, unsupported scope, malformed/trailing DER,
  signed publication intervals, uncertainty and strict lease boundaries.
  Self-attestation/cyclic responder proofs deny. These generated CRLs use only
  the compile-time test trust factory, not NVIDIA production roots.
- Real pinned SDK policy/RIM tests: 74 checks pass with the exact public Hopper
  VBIOS XML. The parser selects driver GH100 590.12, not the unrelated configured
  550.144.03 document. The VBIOS signature/path/time is authenticated independently
  while the missing driver remains a denial. Lease-expiry equality denies.
- Private offline Blackwell capture: four actual report signature/path/signed
  nonce checks and eight matching driver/VBIOS RIM signature/path/time checks
  pass. Without collateral each device returns `ocsp_missing`. With the genuine
  provisioned cache, each reaches three SDK OCSP calls and denies `chain_untrusted`
  for missing independent responder revocation proof. Missing per-device JSON
  nonce handling retains the signed-nonce check. Wrong challenges, actual
  report-chain mutations and signed-RIM mutations deny.
- Genuine collateral: 11 bounded fresh-nonce OCSP POSTs and 6 CRL GETs retain
  original DER. Six of ten required pairs authenticate under production roots,
  including two using authentic signed responder CRLs. Four device-intermediate
  pairs share a responder with no `nocheck`/CDP. Its separate OCSP query encodes
  UNKNOWN and is signed by itself; this circular proof denies. See
  [the sanitized record](../../tests/nvat/nvidia-blackwell-collateral/README.md).
- NVIDIA source inventory tests (4), documentation checks and `git diff --check`
  pass. New Nix expressions parse.

The native tests use the existing explicit unmodified NVAT 2.1.0 build tree
and its OpenSSL 3.6.4/native dependencies. A direct primitive test constructs a
test request interval; it does not qualify the production broker's kernel
clock sampling, production confinement, live challenge freshness or route
admission. Raw captures, keys, device identities and evidence are not committed.
Only sanitized fixed summaries are emitted.

The raw-report service bridge is implemented through the policy-selected enrolled
local appraiser, with no automatic signed-NRAS fallback. Current
`teeport.nvidia.appraisal.v2` rejects CC-On/DevTools-off passes and
`gpu_requirements_established:true`; accepted partial findings cannot construct
`AuthenticatedGpu` or `VerifiedGpu`. Complete appraisal requires a reviewed
protocol revision, independently approved authoritative semantics, authentic
matching fixtures and complete required revocation/state findings. Supplying
only a mapping approval does not enable completion. No usable route or new
integrated GPU VM pass is established by this record.

## Reproduction

Use the pinned development shell for Rust commands:

The committed workspace already includes the broker dependency, local raw-report
service branch and pinned `libc` lock entry. The isolated-workspace socket/
enrollment tests and Clippy result remain historical component evidence, not a
fresh execution against the current integrated candidate.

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
`--driver-rim-response`, `--vbios-rim-response` and `--ocsp-manifest`.
The original caller-owned nonce sidecar is required; it defaults to the capture
filename with `.nonce` suffix, or `--challenge-nonce-file` selects it explicitly.
The expected challenge never comes solely from the report's JSON echo.
These arguments read already acquired
local files only. Public response/XML fingerprints and exact RIM IDs are pinned
in `nix/nvat/public-blackwell-rims.nix`; those artifacts are not route approval.

## Build/qualification blockers

The clean offline Nix helper/OCSP derivations fail in their missing
`stage0-posix-1.9.1-source` bootstrap dependency before compiling this component.
No dependency or lock pin is changed to bypass that blocker. The new composed
`nix/check-gpu-appraisal.nix`, updated framed-helper VM regression and real-native
socket VM regression are
therefore packaged but not claimed executed.

The historical Hopper corpus remains incomplete. The genuine Blackwell cache
includes authentic root/L2 responder CRLs but lacks independent revocation
coverage for the exact L3 responder identified in the sanitized record. Its
self-signed UNKNOWN response is not promoted. Full SDK measurement/security-state
results remain unestablished because device revocation appraisal fails first.

Neither the 590.12 fixture nor the 595.91.07 RIM/report pair supplies an approved
independent CC-On/DevTools-off semantic mapping. Scoped NVIDIA release-document
implications need exact architecture/version/reference coverage and independent
review. Appraisal v2 rejects invented favorable mappings. A complete GPU handle,
usable-route readiness, live inference qualification and deployment are not
established by these tests.
