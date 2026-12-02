# Pinned upstream notice material

This directory records and collects original third-party notice material. It
does not grant legal clearance, approve an advisory exception, or qualify a
deployment. Copied upstream files retain their original licenses; they are not
relicensed under Teeport's AGPL-3.0-or-later declaration.

## Scope and provenance

`manifest.json` pins 504 unique registry archives, the twelve native NVAT source
archives, and selected files from dstack commit
`dad8326f89a76e60e5d4b61c424a3329c92f60e9`. Its 524 package records cover the
Linux workspace all-feature normal/build/dev graph and the separately locked
Regorus FFI graph. Features and the resolution fingerprints are retained.
Local Teeport packages are not third-party packages.

The root flake's notice bundle validates the current all-feature dependency
inventory and records its exact lock digest in `receipt.json`. A standalone
collector without `--inventory` records no candidate-lock binding.

The root inventory at revision
`062cca0e8b876aa0dc6852477b13298365a023bb` has 492 packages: 479 third-party
and 13 local packages, including `teeport-nvidia-broker`. Its lock SHA-256 is
`b7cdfc61fa238c87ddca01598df17fe6c761767ffd6e4ac6a7b28535e61d1a84`.
The root rustix 1.1.6 feature set is exactly
`alloc, default, fs, std, stdio`; the native Regorus feature set remains
`alloc, default, fs, std`. Measured-boot worker output redirection uses
`rustix::stdio::dup2_stdout` and `dup2_stderr`. In the pinned rustix archive,
`stdio = []` enables the stdio module without additional dependencies.
All 479 third-party package identities, archive hashes, license metadata and
other feature sets match the pinned records. The rustix archive SHA-256 remains
`e5e76742e5294153d4dde1207dbec5bdd81eef6fabdc0d2118babadabfd858aa`;
all source and notice pins are unchanged. Inventory acceptance still requires
exact feature equality, not arbitrary extra features.

Every source has an exact digest. Each selected notice has its original path,
length and flat SHA-256. Supplemental files under `notices/` are byte-exact
public upstream files, fetched by full commit rather than a branch or release
tag. Their mappings retain the published crate archive's `.cargo_vcs_info.json`
commit, path-in-repository and repository URL.

The thirteen root-closure archives without packaged license files are:

- `asn1-rs-impl 0.2.0`;
- `binrw` and `binrw_derive 0.15.2`;
- `impl-trait-for-tuples 0.2.3`;
- `jsonschema-macros`, `jsonschema-macros-core`, `jsonschema-regex` and
  `jsonschema-value 0.64.0`;
- `parity-scale-codec-derive 3.7.5`, `scale-info-derive 2.11.6`;
- `uuid-simd` and `vsimd 0.8.0`;
- `yasna 0.5.2`.

The native build graph additionally needs `csbindgen 1.9.3`. These fourteen
packages map to eleven original supplemental files at nine exact repository
revisions. Proc-macro or build-time use is recorded, not used as an excuse to
omit notices.

### Source-specific interpretations

- **impl-trait-for-tuples:** its pinned repository has no standalone LICENSE.
  The exact README explicitly grants Apache-2.0 or MIT. It is preserved as a
  *license declaration*, not renamed to LICENSE or represented as an invented
  copyright notice. Complete Apache-2.0 terms are also present in the bundle's
  unchanged upstream Apache license files. Distribution must document the
  applicable option and satisfy its terms; the missing standalone upstream file
  remains visible.
- **dstack:** `dstack/Cargo.toml` declares workspace MIT, while repository LICENSE
  and source SPDX headers declare Apache-2.0. `qemu-acpi` explicitly declares
  Apache-2.0 in its package manifest. The manifest preserves both sets of
  declarations, including every selected package manifest and specific
  `src/lib.rs` headers such as `dstack/dstack-mr/src/lib.rs` and
  `dstack/verifier/src/lib.rs`. Neither declaration silently replaces the other.
  Per-file SPDX observations retain their original paths.
- **Regorus FFI:** its Cargo metadata omits a license, but
  `bindings/ffi/src/lib.rs` explicitly says “Copyright (c) Microsoft Corporation”
  and “Licensed under the MIT License.” That original header, both package
  declarations and the project MIT license are preserved.
- **AWS-LC and ring:** compound declarations are not collapsed to a convenient
  alternative. Bundled license files, nested Fiat/once_cell notices and leading
  source copyright/license comments retain BoringSSL, ISC, Apache and other
  original attributions.
- **Native sources:** the twelve top-level notice pins do not describe the
  complete notice set. Nested license/notice/author files are included too.
  OpenSSL's bundled `external/perl/Text-Template-1.56/LICENSE` explicitly
  provides Perl-style GPL-1.0-or-later/Artistic terms; it is not relabeled
  Apache-2.0. XMLSec's `COPYING` points to its retained `Copyright`; curl's
  contributor references retain `THANKS`. Build-tool and linked-library
  obligations must be distinguished.
- **MPL-2.0:** runtime `option-ext` and build-time `cbindgen` retain their full
  terms. Build-only use does not automatically remove obligations when that
  build closure is redistributed. No secondary-license election or AGPL
  compatibility decision is automated.

## Remaining distribution review

The manifest's `open_items` and `legal_clearance: false` are intentional.
Collecting SPDX strings or successfully building the bundle cannot approve a
license. Leading-comment collection is supplemental evidence, not a proof that
every copyright or exception occurs at the beginning of a file.

The release/distribution maintainer owns review of the final linked and shipped
closure, original copyright notices, license choices, copyleft/source-offer
conditions, and Teeport's AGPL obligations. This dataset does not cover the
complete Nix stdenv, Rust compiler/standard-library distribution, GCC/libstdc++,
glibc, binutils, CMake, Perl, Python, or deployment runtime notices. Those
components remain tied to the root flake/toolchain pins and need a separate
final-closure inventory. A compiler/build-tool license is not automatically the
license of its output, nor is build-time use a blanket redistribution exemption.

No dependency source, Cargo manifest, lockfile, cryptographic check or
attestation requirement is patched by this notice work.

## Offline collection

The collector performs no HTTP requests and imports no Cargo dependencies.
Provide already verified archives and the pinned dstack checkout:

```sh
python3 nix/licenses/collect.py \
  --archives "$CARGO_HOME/registry/cache/$REGISTRY" \
  --archives "$TMPDIR/verified-native-archives" \
  --checkout "dstack=$TMPDIR/dstack-source" \
  --inventory "$TMPDIR/dependency-inventory.json" \
  --output "$TMPDIR/teeport-upstream-notices"
```

`--archives` can be repeated. `--archive-map` alternatively accepts a private
JSON object mapping manifest source IDs to local archive files. `--file-map`
accepts `source-id:original-path` keys for individually fetched, digest-pinned
git files. Neither private input map is copied into the public bundle.

The optional inventory is the portable root dependency inventory:
`target`, `features: "workspace-all-features"`, `lock_sha256`, and `packages`
with `name`, `version`, `source`, `archive_sha256`, `declared_license`, and
`features`. Local `teeport-*` packages use `source: "workspace"` or null.
All external packages and feature sets must match; a new package, changed byte
identity, missing package or changed feature selection requires manifest review.
The receipt records the checked inventory's lock fingerprint separately from
the manifest's source snapshot, so a local-package-only lock update does not
pretend to be the original resolution.

Source files are acquired through descriptor-relative opens that reject
symlinks in every path component and parent traversal. Only regular files are
accepted. Reads produce bounded in-memory snapshots (256 MiB per archive,
16 MiB per git file or supplement). File identity, size and modification/change
timestamps must remain stable during acquisition. The exact snapshot bytes are
hashed and consumed; archive parsing never reopens the source path.

Archive hashes are checked before reading members. Selected notice hashes,
original crate VCS/repository declarations, package license metadata and git
file hashes are checked again. Symlink/nonregular tar members, duplicate paths,
path escapes, missing inputs, altered supplements and provenance mismatches
deny. A failed collection leaves no completed output directory, and an existing
output is not overwritten.

The bundle contains original notice files, exact leading source comments,
original provenance declarations, the manifest, and a per-file receipt with
source and output hashes. The receipt always states `legal_clearance: false`
and retains the open review items. There is no SPDX allowlist that turns
materialization into approval.

Run the synthetic offline tests:

```sh
python3 -m unittest discover -s tests/licenses -p 'test_*.py'
```

The standalone Nix derivation obtains only fixed-hash archive/file inputs and
then runs these tests and the collector in the build sandbox:

```sh
nix build --impure --no-link --file nix/licenses/standalone.nix
```

Its output is a pinned-notice bundle only, not a Teeport package, a complete
deployment notice inventory, or a legal qualification check.

## Executed materialization qualification

The 29 offline tests and the standalone Nix build pass, including exact root
rustix stdio feature acceptance
and rejection of missing or additional unreviewed features. The current
492-package inventory passes validation. All 28 snapshot collector tests are
preserved. Tests include
same-length source replacements after verification through git, supplemental
and archive materialization paths, plus mutation, symlink, traversal,
nonregular-file and size-limit rejection. The full
cached-input run also checked an all-feature dependency inventory. Nix and
that offline run produced identical bytes for all 9,764 notice, declaration and
header files (11,318,632 bytes). The receipts differ only in whether a separate
inventory lock fingerprint was supplied.

The source/notice material is unchanged by inventory reconciliation; manifest
and receipt resolution metadata reflect the root snapshot above.
It includes 38 exact ring Perl source headers and the complete 18,412-byte
OpenSSL Text-Template license, rather than only package-level SPDX labels.
These are reproducible materialization results, not compatibility, advisory,
source-offer, or deployment clearance.
