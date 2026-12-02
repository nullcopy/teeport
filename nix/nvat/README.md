# NVAT native qualification inputs

`sources.json` pins the unmodified NVAT 2.1.0 source and its native CMake
dependencies. Hashes are flat SHA-256 of downloaded archives, not NAR hashes.
The four release-tarball hashes also match the official NVAT CMake declarations.
Tag names record provenance only; downloads use peeled immutable commits.

```sh
nix develop --command python3 nix/nvat/prefetch.py \
  --output /tmp/opencode/nvat-source-paths.json
```

`sources.nix` exposes the same archives as Nix fixed-output fetches. No runtime
service or evidence acquisition is performed by either prefetch interface.

The license fields identify the inspected top-level notices, not a complete
linked-closure license/advisory clearance. Retain the source notices, including
per-file exceptions, bundled third-party notices, JSON's `LICENSES` directory,
and xmlsec's `Copyright` (its `COPYING` only points there). fmt's notice includes
an optional exception for embedded executable portions. Rust registry
dependencies and build tools require their own inventory.

These inputs alone do not qualify a build, signed appraisal, GPU state,
CPU/GPU relationship or production route.

## Standalone native build/check

The standalone expression uses the root flake's locked packages and Rust 1.88
toolchain without adding root build wiring:

```sh
nix build --impure --no-link --print-out-paths \
  --file nix/nvat/standalone.nix
```

`default.nix` uses upstream `USE_SYSTEM_DEPS=ON`, but all four supplied
dependencies are built from the same exact official release archives in
`native-deps.nix`, with no nixpkgs crypto substitutions, patches or shebang
rewrites. Interpreters are invoked explicitly. Curl documentation generation is
disabled through its supported `--disable-docs` switch. This is a build-only
option, not a protocol or verification change. The four unmodified static
dependencies and CMake dependencies are distinct from host ZLIB/compiler/tools,
which are pinned by the existing flake lock.

The default upstream ExternalProject build is also reproducible with
`native-build.py`, the prefetched archive-path JSON, and `shell.nix`. It seeds
the documented download cache and uses supported `FETCHCONTENT_SOURCE_DIR_*`
overrides. It requires a fresh work directory:

```sh
nix develop --impure --expr '
  let f = builtins.getFlake (toString ./.);
      pkgs = import f.inputs.nixpkgs { system = "x86_64-linux"; };
  in import ./nix/nvat/shell.nix {
    inherit pkgs; baseShell = f.devShells.x86_64-linux.default;
  }' --command env CARGO_HOME=/tmp/opencode/teeport-cargo \
  python3 nix/nvat/native-build.py \
    --archives /tmp/opencode/nvat-source-paths.json \
    --work /tmp/opencode/nvat-native-fresh --jobs 2
```

Prefetch the locked Regorus registry archives first with
`cargo fetch --locked --manifest-path <regorus>/bindings/ffi/Cargo.toml`,
using `regorus-ffi.Cargo.lock` copied beside that unmodified manifest. Build
execution sets Cargo offline and verifies that CMake/Cargo did not rewrite
the lock. Nix instead supplies `importCargoLock`'s checksum-verified vendor tree
and its normal networkless build sandbox.

`regorus-packages.json` records the 163-package active x86_64 Linux graph,
including selected features, build scripts, checksums, declared MSRVs and
license metadata. The lock also includes other target dependencies. Regorus
has a license-file rather than SPDX metadata; Regorus FFI has neither field.
The repository's inspected MIT notice is retained without inventing package
metadata. Its `opa-runtime` build script invokes `git rev-parse HEAD` but ignores
the command's exit status; source archives have no Git metadata and produce an
empty OPA runtime revision string. The archive/hash manifest, not that string,
identifies the pinned verifier input.

The native test uses synthetic negative evidence, ephemeral JWT primitive test
signers, and an exact frozen upstream GPU signature fixture plus its mutation.
It does not contact NRAS, collect GPU evidence or produce an admitted route.
See [constraints](constraints.md) for the exact remaining time, claim and
transport interfaces.

## Existing launcher compatibility

`check-containment.nix` consumes the parent-owned unmodified launcher and the
native probe output. It neither implements nor relaxes the launcher's filter.
The probe worker has no arguments, reads one private u32-big-endian frame,
uses a fixed immutable `TEEPORT_HELPER_CONFIG`, discards native diagnostics,
and returns one framed diagnostic with `admission:false`. It accepts only a
fixed test operation, not general appraisal requests.

```sh
nix build --impure --no-link --print-out-paths \
  --file nix/nvat/standalone.nix --arg containment true \
  --argstr launcher \
  /nix/store/agn1abnlzpqym8gr4fapspv70h8vnvnv-teeport-helper-launcher-eac515c/bin/teeport-helper-launcher
```

That launcher is from Teeport `eac515cba3fc201fd7304e7048fe876c85fb4c03`;
its binary SHA-256 is
`a3a698148e7437e8526e7a41b147f17bc93b311b23294045150a934ac7f064d9`.
Other integrations supply the parent build's immutable launcher output directly.
The standalone `--argstr` interface restores its Nix store reference context so
the VM receives the executable and its runtime closure.

The child checks its actual AS=1 GiB, CPU=10 s, NOFILE=64, CORE=0,
no-new-privileges and environment constraints before SDK initialization. The VM
adds the mandatory no-network, private-device, read-only, capability-free
systemd/cgroup controls. The official supplied-evidence parser, GPU signature
mutation, cold Regorus engine and zero-leeway JWT primitive all run inside that
boundary. No NVML/device privilege or syscall-filter exception is selected.
