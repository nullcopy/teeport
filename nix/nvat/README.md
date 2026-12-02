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
