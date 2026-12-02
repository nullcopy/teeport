# NVAT native qualification

## Executed offline results

| Surface | Result |
| --- | --- |
| Twelve native source archives | SHA-256 verified; `sources.json` |
| Regorus Rust closure | Rust 1.88.0, 194 checksummed registry packages plus two pinned path packages; 163 active Linux packages |
| Official ExternalProject native build | `libnvat.so.2.1.0` built and installed, no source patches or system crypto substitution |
| Nix native build | Passed in the Nix build sandbox; exact upstream tarballs supplied through supported `USE_SYSTEM_DEPS=ON` |
| Native negative API probe | 65 checks passed |
| Dynamic access trace | Zero network syscalls, zero NVIDIA library/device opens, zero native stderr bytes |
| Source/closure tests | Four Python tests passed |
| Unmodified launcher compatibility | Passed with AS=1 GiB, CPU=10 s, NOFILE=64, CORE=0, no-new-privileges, closed ambient FDs and stripped environment |
| NixOS systemd containment VM | Passed with PrivateNetwork/PrivateDevices, read-only filesystem, empty capabilities, cgroup limits and the unchanged launcher syscall filter |

The probe exercises malformed JSON, wrong supplied nonce, empty device sets,
five synthetic malformed reports, an official frozen historical GPU signature
and its one-byte signature mutation, zero-leeway expired/future JWT failures,
wrong issuer, tampered signature, HMAC/public-key confusion, `alg=none`, missing
`kid`, typed OCSP-field default behavior, and the official cold Regorus overall
policy on empty/missing/failed claims. It uses ephemeral JWT test signers, not
NVIDIA test credentials or synthetic positive NRAS appraisals.

The historical Hopper fixture comes only from the pinned upstream source.
Its SHA-256 is
`81f93aaa4774bca5c773146cd3e189bc061eb0088fc801d7921cc8fb04dc42c1`.
The signature-only baseline does **not** establish current certificate, OCSP,
RIM, nonce, GPU-state or route validity.

Two important regressions are recorded rather than hidden:

```text
expiry_equality=accepted_requires_policy_rejection
missing_ocsp_fields=defaulted_true_requires_presence_rejection
PASS checks=65 admission=not_tested
PASS network_syscalls=0 gpu_library_device_opens=0 native_stderr_bytes=0
```

Zero leeway is selected only through the official options structure. No custom
JWT/SPDM signature validator, dependency patch or compiler upgrade is used.
See [constraints](constraints.md) for exact signed-field mapping and required
presence/time/transport policy.

## Immutable identities

* NVAT: `14ac893d93b2a9e233bbade7971d51750ffeadd8`, version 2.1.0.
* Regorus FFI lock SHA-256:
  `d7a659bd4bc06b1dd34b9f12b2d56c088f94f2ca50540af75249767fb362ccd5`.
* Nix-built `libnvat.so.2.1.0` SHA-256:
  `2c52f95b9f20243b29ae9ea938eb5bbc6e8a92ff561ce93d01604c7ea45539bd`.
* Native Nix output:
  `/nix/store/gf7nwrr9v27b6aibqyr0qlz674lj25jq-teeport-nvat-native-2.1.0`.
* Host ExternalProject library SHA-256:
  `c1d6f249e1420385148948ca5289b3f21489d4adb780cdaa2b0fb5dcea127f0a`.
* Negative-probe package:
  `/nix/store/lql1drfg7rgk9afdqbipy4828h7ygqlp-teeport-nvat-native-negative-tests-2.1.0`.
* Private framed probe SHA-256:
  `3d89580efc806a7dcd2b6d52d8d6571821ab1a888c1b129b2253f30350d16968`.
* Parent launcher: Teeport `eac515cba3fc201fd7304e7048fe876c85fb4c03`,
  source SHA-256 `553ebcfd0fe98ee7b08997a9ca77197e2aed3fe4944667adc35c5000060218ad`,
  binary SHA-256 `a3a698148e7437e8526e7a41b147f17bc93b311b23294045150a934ac7f064d9`.
* Passing VM output:
  `/nix/store/inkjjkqc92prxzfba66q9ln8crvm9i0i-vm-test-run-teeport-nvat-supplied-evidence-containment`.

The Nix native library was independently built by two derivations with identical
library bytes. This does not claim reproducibility of every tool or NAR in the
complete closure. Its ELF dependencies are ZLIB, libstdc++/libgcc and glibc
components, not host OpenSSL/curl/xmlsec/NVML. The cryptographic/attestation
dependency sources and registry checksums are frozen in the owned manifests;
compiler/ZLIB/system closure comes from the existing flake lock.

## Commands and retained content-free logs

```sh
nix develop --command python3 nix/nvat/prefetch.py \
  --output /tmp/opencode/teeport-nvat-native/verified-archives.json
nix develop --command python3 -m unittest discover \
  -s tests/nvat -p 'test_*.py'
nix build --impure --no-link --print-out-paths \
  --file nix/nvat/standalone.nix
nix build --impure --no-link --print-out-paths \
  --file nix/nvat/standalone.nix --arg containment true \
  --argstr launcher \
  /nix/store/agn1abnlzpqym8gr4fapspv70h8vnvnv-teeport-helper-launcher-eac515c/bin/teeport-helper-launcher
```

The explicit native environment and ExternalProject command are in
[README](README.md). Executed native trace command:

```sh
python3 tests/nvat/run-native-probe.py \
  --work /tmp/opencode/teeport-nvat-native/build-attempt-1
```

Logs under `/tmp/opencode/teeport-nvat-native/`:
`native-build-final.log`, `native-install.log`, `native-probe-full.log`,
`build-attempt-1/native-probe.trace`, `nix-native-check-qualified.log`,
`nix-containment-closure.log`, `containment-vm-qualified.log`,
`native-runtime-closure.json`. These contain public build identities or
content-free test results, not live evidence or service responses.

The VM reports:

```text
native SDK supplied-evidence compatibility passed; checks=65 admission=false
```

It also rejects empty, truncated, oversized and trailing-byte request frames
without any response or diagnostic bytes. No ioctl, io_uring, signal, namespace,
group-change or NVML exception is added to the parent launcher. This checks
actual supplied-evidence SDK and Regorus compatibility, not just a generic
transport/cache fixture. The fixed-operation worker is a negative qualification
probe, not a production appraisal helper or claim-authentication service.

## Remaining admission gates

This is native build and offline negative qualification, not full DEPS-NVIDIA
or route admission. No serving GET, NRAS POST, credential or inference is used.
Positive signed NRAS historical verification, historical signing-key material,
full revocation/RIM adversarial coverage, authenticated CC/DevTools mapping,
signed mandatory time/OCSP-field presence, complete bounded fetch-broker
integration, and complete closure license/advisory review remain required.
The official Rust safe/sys bindings are not part of the selected C++ test
interface and are not claimed qualified. Missing claims or broker support must
deny, not weaken the minimum profile.
