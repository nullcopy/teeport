# Raw OCSP cache qualification

Pinned dependencies: unmodified NVAT 2.1.0 revision
`14ac893d93b2a9e233bbade7971d51750ffeadd8`, and OpenSSL 3.6.4 from
`nix/nvat/sources.json`. Qualification date: 2026-12-02.

| Executed check | Result |
| --- | --- |
| Standard-authentication harness | 68 checks pass |
| Production-factory checks in contained NixOS VM | 11 checks pass |
| Production object trust constants | Exactly the three selected SDK production PEMs present; SDK development PEM absent |
| Production test factory | `Cache::for_tests` symbol absent |
| Helper integration | Explicit immutable administrator configuration only; launcher unchanged |
| NVIDIA-rooted OCSP positive | Unestablished; authentic raw bundle unavailable |

The authentication harness uses official OpenSSL test private keys and
OpenSSL-built TESTONLY certificates and signed responses. Five positive
cases cover issuer signing, delegated signing, SHA-256/SHA-384 CertID,
16/32-byte nonces, and an age bound just inside the lease boundary.
No test root qualifies NVIDIA admission.

Negatives cover revoked/unknown status, absent/mismatched/invalid-size
nonces, malformed and trailing nonce DER, duplicate requests/statuses/
extensions/embedded certificates, malformed/trailing/noncanonical outer
DER, wrong request and response CertIDs, invalid signatures, foreign
roots, wrong responder issuer, missing responder EKU/KU/nocheck, subject/
issuer/root/responder validity boundaries, future/stale timestamps,
acquisition provenance, lease equality, cache misses, resource bounds,
cross-pair uniqueness, and operation binding. Failed callbacks are checked
for cleared status, timestamps, validity, nonce and skip outputs.

The production VM loads administrator-pinned, root-owned, non-writable
store files. Its production-compiled binary rejects an otherwise valid
signed TESTONLY bundle even with that root in the SDK store. It also
checks empty-cache denial, duplicate JSON keys, unknown fields, mismatched
artifact and manifest pins, and a noncanonical symlink path.
It checks exact aggregate artifact-byte accounting, denial with a budget one
byte short, and manifest-binding mismatch. Operation fingerprints additionally
bind the configuration hash.

The VM service uses a dynamic user, private network and devices, read-only
system, empty capabilities, syscall restrictions, and cgroup/resource
limits. This check does **not** invoke the framed helper or its launcher.
The production loader's strict root-ownership gate is preserved; the VM
avoids the Nix build sandbox's ownership remapping.

Reproduce:

```sh
nix build --impure --no-link --print-out-paths \
  --file nix/nvat/ocsp-cache-qualification.nix \
  --argstr native /nix/store/…-teeport-nvat-native-2.1.0
```

For the authentication harness and production-object build without the VM,
add `--arg vm false`. Native output contains
`share/teeport-nvidia/ocsp-cache-tests.log`; the second line below is emitted
by the production VM service:

```text
authenticated_ocsp_cache_checks=68 admission=false
production_ocsp_cache_checks=11 admission=false
```

Complete GPU appraisal, NVIDIA OCSP positive qualification, matching
driver/VBIOS RIMs, and authenticated CC-on/DevTools-off interpretation remain
outside this result. There are no inference, online OCSP, serving GET, or
NRAS POST operations in these tests.
