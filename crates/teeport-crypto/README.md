# teeport-crypto

Pure, bounded Venice legacy field cryptography. No network, evidence
verification, admission handles, credential handling, or inference is provided.

- `CanonicalPublicKey` accepts only valid raw-64 or uncompressed SEC1-65 keys,
  including strict unprefixed inbound hex. Explicit `to_hex` is lowercase.
- `ReplyKey::generate` obtains a request-local scalar from the OS. Drop it when
  the generation completes, fails, or is cancelled. Private scalar import and
  deterministic randomness are not exposed by the public API.
- `seal_field` uses fresh independent OS scalar and nonce for each field.
  Its recipient is a public key, **not** an admission token. The caller must
  enforce exact admitted-key agreement and the dispatch policy.
- `open_field` authenticates the tag and strictly decodes UTF-8 before returning
  an `OpenedField`. The caller sets the hex-size bound with `FieldLimits`.
  Share one bounded `EnvelopeSet` across all content/reasoning fields of a
  generation. Every error must fail that entire generation.
- `OpenedField` provides borrowed plaintext and the public `(E,N)` identity.
  It is not a validated completion: callers still buffer and validate the
  complete transcript and transport before release.
- `LegacyBinding` computes typed v1/v2 expected REPORTDATA bytes only. It does
  not verify a quote or establish the v2 attested TLS channel/key custody.
  `SpkiSha256` is the raw digest of leaf SPKI DER, not a certificate digest.

Keys and owned plaintext have no `Debug`, `Display`, or serialization
implementations. Secret scalars/shared secrets use k256's drop zeroization;
owned PRK/key/plaintext buffers use `zeroize`. The enabled AES-GCM `zeroize`
feature clears its temporary GHASH key. The selected HKDF/HMAC and AES/GHASH
APIs do not expose clearing of all internal state/key schedules. Library
copies, borrowed input, allocator copies, registers and the OS prevent absolute
erasure guarantees. Disable core dumps and never log content or keys.

Legacy fields do not authenticate sender identity, field order, stream finality,
or reply-key headers. Bounded duplicate-pair detection is only generation-local
anomaly detection, not cross-request replay protection or admission.

## Independent synthetic vectors

`tests/vectors.txt` freezes full intermediate and envelope bytes from
`tests/reference.py`, using Python/OpenSSL EC and AES-GCM, Python stdlib HMAC
for HKDF, and PyCryptodome Keccak. The generator's header pins its Nix source
and reference versions. No production Rust code generates expected bytes.

Vectors include request and independently keyed reply directions, empty/ASCII/
multibyte/escaped-JSON plaintext, leading-zero ECDH x, raw key starting `04`,
authenticated invalid UTF-8, and incorrect HKDF info/salt/AAD.
They establish byte-level construction compatibility, not deployed-route
interoperability, workload approval, or full dependency qualification.
