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
- **dstack:** Cargo workspace/package metadata declares MIT, while repository
  LICENSE and source SPDX headers declare Apache-2.0. The manifest preserves
  both, including original package manifests and specific `src/lib.rs` headers
  for each selected package. Neither declaration silently replaces the other.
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
