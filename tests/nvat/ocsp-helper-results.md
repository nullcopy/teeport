# Configured offline OCSP helper qualification

Pinned, unmodified NVAT 2.1.0 and OpenSSL 3.6.4. Qualification date:
2026-12-02. No dependency patches, verification bypasses, network cache
fetches, NRAS requests, credentials or inference operations are used.

| Executed check | Result |
| --- | --- |
| Native helper policy/RIM tests | 61 pass |
| Original framed helper cases, unchanged launcher and contained VM | 26 pass in each of two frozen-clock runs |
| Configured production cache, framed helper and contained VM | 10 pass in each of two frozen-clock runs |
| Cached-artifact delay regression | Pass; identical immutable artifacts and two expired-clock controls |
| Raw OCSP authentication harness | 68 pass |
| Production cache loader, contained VM | 11 pass |
| Production adapter object | Exact three SDK production PEMs present; development PEM absent |
| Production helper executable | Test-root factory symbol absent |

The optional closed administrator field is `ocsp_cache: {path,sha256}`.
Omission preserves the full `LocalGpuVerifier::verify_evidence` invocation
and missing-cache denial. Explicit `null` is invalid. No path or trust anchor
can be selected by a request.

Configuration, key/RIM bytes, OCSP manifest/raw bytes and evidence share
one 16 MiB ceiling. Cache files are loaded and pinned before IPC. Request-time
binding shares the immutable loaded bytes without rereading files. Its
fingerprint binds exact request, configuration, policy, helper and manifest
hashes and all UTC interval/lease bounds. OCSP and RIM call counts saturate at
64; excess calls deny.

## Untrusted static fixture clock

This dedicated negative-cache VM uses the untrusted historical epoch
2026-12-02 08:00:00 UTC. Acquisition bounds, `thisUpdate`, `nextUpdate` and signed
`producedAt` derive only from that explicit epoch, never the artifact build
clock. OpenSSL's signing-only `OCSP_NOTIME` flag preserves the explicitly set
`producedAt`; production verification flags and freshness checks are unchanged.

The root VM driver disables time synchronization and sets the real guest clock
to epoch +60 seconds before starting the contained service. Requests use actual
guest `time.time()` and the helper uses actual guest `std::time`. The test checks
a bounded 60-second execution window and reply appraisal timestamps. There is
no helper clock injection.

The VM runs three phases against the same prebuilt immutable files:

1. **Fresh fixture clock:** all 26 original and 10 configured cases execute.
2. **Two-hour delay:** advance the guest clock by 7200 seconds. The foreign
   signature and malformed DER cases must now deny with `collateral_expired`,
   zero OCSP callbacks and no full SDK invocation. Report signature/path/time
   checks still pass, so certificate expiry cannot substitute for cache expiry.
3. **Cached fixture clock:** restore epoch +60 seconds and repeat all 26 + 10
   cases without regenerating or modifying artifacts. Foreign signatures and
   malformed DER must again reach their intended verification gates.

These are 74 framed invocations: 52 original, 20 configured and two expired
controls. Manifest acquisition bounds are checked against each actual request:
fresh entries must cover its full lease, stale entries must already be expired,
and the future-acquisition entry must lie beyond its upper bound.

This clock is not healthy or trusted. These tests establish static negative DER,
signature and freshness behavior only, not current revocation, clock health or
admission. The healthy broker VM and production clock handling are outside this
test's clock setup.

## Configured cases

The ten configured cases are:

1. Empty cache: full SDK invocation and cache-miss denial.
2. Wrong subject pair: full SDK invocation and cache-miss denial.
3. A foreign OpenSSL TESTONLY root signs a response naming the actual NVIDIA
   target/issuer. The matching cache entry reaches production OCSP verification
   and denies with `signature_invalid`; it is not a cache-miss substitute.
4. Malformed response DER: full SDK invocation and fixed invalid-result denial.
5. Stale acquisition interval: request-time binding denies the complete lease,
   before full SDK invocation.
6. Malformed pinned manifest: configuration denial without protocol output.
7. Wrong manifest SHA-256: configuration denial without protocol output.
8. Explicit `null`: configuration denial without protocol output.
9. Individually bounded RIM/cache objects exceeding the combined budget:
   configuration denial without protocol output.
10. Future acquisition interval: request-time binding denies before full SDK
    invocation, distinctly from the stale-acquisition case.

TESTONLY signing uses an official key/certificate from the pinned OpenSSL
archive. It does not create NVIDIA-authorized OCSP material or add a production
trust anchor. The independent production-loader tests also reject a complete
standard-authentication TESTONLY bundle when its root is supplied through the
SDK trust store.

All valid framed replies retain `teeport.nvidia.findings.v1`,
`gpu_requirements_established:false`, `cpu_gpu_relationship:unknown`, and
`admission:false`. No OCSP/RIM/state finding is promoted. The original 26
framed cases continue to prove real NVIDIA-rooted report signature/path,
signed nonce, device set and report-chain lease checks, followed by the
actual full SDK missing-OCSP denial.

The integration entry point accepts `pkgs`, the qualified native derivation,
and the unchanged launcher file with Nix string context for pure parent
wiring. The root flake is not modified here. Standalone invocation uses
reviewed immutable store inputs:

```sh
nix build --impure --no-link --print-out-paths \
  --file nix/nvat/ocsp-helper-integration.nix \
  --argstr native "$NVAT_NATIVE" --argstr launcher "$TEEPORT_LAUNCHER"
```

The contained service uses the same private-network/device, read-only system, dynamic
user, empty-capability, syscall, cgroup and time restrictions as the existing
framed-helper VM. Authentic NVIDIA positive OCSP bundles and complete GPU
admission remain unestablished.
