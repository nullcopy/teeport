"""Synthetic frozen-vector generator; no Teeport/Rust implementation is called.

Run with Python 3.14, cryptography 50.0.0 (OpenSSL EC/AES-GCM), and
pycryptodome 3.23.0 (Keccak) from nixpkgs
1ec21f6ee4970c41e0824c539c52a50e91fab898:
  nix shell --expr 'let pkgs = (builtins.getFlake
    "github:NixOS/nixpkgs/1ec21f6ee4970c41e0824c539c52a50e91fab898"
    ).legacyPackages.x86_64-linux; in
    pkgs.python3.withPackages (p: [p.cryptography p.pycryptodome])' \
    --command python3 crates/teeport-crypto/tests/reference.py

HKDF is independently constructed using Python stdlib HMAC, with explicit
32-byte zero salt and a one-block expand. All scalars/plaintexts are synthetic.
"""

import hashlib
import hmac

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from Crypto.Hash import keccak


def private(value):
    return ec.derive_private_key(value, ec.SECP256K1())


def public(value):
    return private(value).public_key().public_bytes(
        Encoding.X962, PublicFormat.UncompressedPoint
    )


leading_zero = next(
    e for e in range(1, 10000)
    if private(e).exchange(ec.ECDH(), private(2).public_key())[0] == 0
)
raw_starts_04 = next(r for r in range(1, 10000) if public(r)[1] == 4)
cases = [
    ("request-empty", 2, 1, b""),
    ("request-ascii", 2, 3, b"synthetic hello"),
    ("request-unicode", 2, 4, "snow: 雪; face: 😀; é".encode()),
    ("request-json", 2, 5, b'{"text":"line\\nquote\\"","tools":[]}'),
    ("response", 11, 7, b"synthetic response"),
    ("leading-zero-shared-x", 2, leading_zero, b"zero"),
    ("raw-key-starts-04", raw_starts_04, 13, b"raw"),
    ("invalid-utf8", 2, 17, b"\xff\xc0\xaf"),
    ("wrong-info", 2, 19, b"wrong info"),
    ("wrong-salt", 2, 23, b"wrong salt"),
    ("wrong-aad", 2, 29, b"wrong aad"),
]
for index, (name, r, e, plaintext) in enumerate(cases):
    if index:
        print()
    nonce = bytes(range(index, index + 12))
    recipient, sender = public(r), public(e)
    shared = private(e).exchange(ec.ECDH(), private(r).public_key())
    assert len(shared) == 32
    salt = bytes([1] * 32) if name == "wrong-salt" else bytes(32)
    info = b"incorrect" if name == "wrong-info" else b"ecdsa_encryption"
    aad = b"unexpected" if name == "wrong-aad" else b""
    prk = hmac.digest(salt, shared, "sha256")
    key = hmac.digest(prk, info + b"\x01", "sha256")
    ciphertext_tag = AESGCM(key).encrypt(nonce, plaintext, aad)
    assert AESGCM(key).decrypt(nonce, ciphertext_tag, aad) == plaintext
    address = keccak.new(digest_bits=256, data=recipient[1:]).digest()[12:]
    challenge, spki = bytes(range(32)), bytes(range(32, 64))
    fields = {
        "name": name,
        "recipient_scalar": r.to_bytes(32, "big"),
        "recipient_public": recipient,
        "sender_scalar": e.to_bytes(32, "big"),
        "sender_public": sender,
        "shared_x": shared,
        "prk": prk,
        "key": key,
        "nonce": nonce,
        "plaintext": plaintext,
        "ciphertext": ciphertext_tag[:-16],
        "tag": ciphertext_tag[-16:],
        "wire": sender + nonce + ciphertext_tag,
        "address": address,
        "report_v1": address + bytes(12) + challenge,
        "report_v2": hashlib.sha256(address + spki).digest() + challenge,
    }
    for field, value in fields.items():
        print(f"{field}={value if isinstance(value, str) else value.hex()}")
