use std::collections::BTreeMap;

use k256::{ecdh::diffie_hellman, SecretKey};
use rand_core::{CryptoRng, RngCore};
use sha2::{Digest, Sha256};

use crate::{
    field::{derive_key, seal_with_material, seal_with_rng},
    key::fresh_secret,
    *,
};

// Frozen expected bytes are produced by tests/reference.py using independent
// Python/OpenSSL EC+AES, stdlib HMAC HKDF, and PyCryptodome Keccak, not Rust.
fn vectors() -> Vec<BTreeMap<&'static str, &'static str>> {
    include_str!("../tests/vectors.txt")
        .trim_end()
        .split("\n\n")
        .map(|record| {
            record
                .lines()
                .map(|line| line.split_once('=').unwrap())
                .collect()
        })
        .collect()
}

fn decode(value: &str) -> Vec<u8> {
    hex::decode(value).unwrap()
}

fn secret(value: &str) -> SecretKey {
    SecretKey::from_slice(&decode(value)).unwrap()
}

fn open(key: &ReplyKey, wire: &str) -> Result<OpenedField, CryptoError> {
    open_field(
        key,
        wire,
        FieldLimits::new(4096).unwrap(),
        &mut EnvelopeSet::new(100).unwrap(),
    )
}

#[test]
fn independent_known_answers_both_directions_and_derivation() {
    for vector in vectors().into_iter().take(7) {
        let recipient = ReplyKey(secret(vector["recipient_scalar"]));
        let sender = secret(vector["sender_scalar"]);
        let public = recipient.public_key();
        assert_eq!(public.to_hex(), vector["recipient_public"]);
        assert_eq!(
            CanonicalPublicKey::from_point(sender.public_key()).to_hex(),
            vector["sender_public"]
        );
        let shared = diffie_hellman(sender.to_nonzero_scalar(), public.point.as_affine());
        assert_eq!(hex::encode(shared.raw_secret_bytes()), vector["shared_x"]);
        let (prk, _) = hkdf::Hkdf::<Sha256>::extract(None, shared.raw_secret_bytes());
        assert_eq!(hex::encode(prk), vector["prk"]);
        assert_eq!(
            hex::encode(derive_key(&sender, &public).unwrap().as_ref()),
            vector["key"]
        );
        let nonce = decode(vector["nonce"]).try_into().unwrap();
        let wire =
            seal_with_material(&public, &decode(vector["plaintext"]), &sender, nonce).unwrap();
        assert_eq!(wire, vector["wire"]);
        let bytes = decode(&wire);
        assert_eq!(
            hex::encode(&bytes[77..bytes.len() - 16]),
            vector["ciphertext"]
        );
        assert_eq!(hex::encode(&bytes[bytes.len() - 16..]), vector["tag"]);
        let opened = open(&recipient, vector["wire"]).unwrap();
        assert_eq!(opened.plaintext().as_bytes(), decode(vector["plaintext"]));
        assert_eq!(
            hex::encode(opened.identity().ephemeral_bytes()),
            vector["sender_public"]
        );
        assert_eq!(hex::encode(opened.identity().nonce()), vector["nonce"]);
        assert_eq!(
            open(&recipient, &wire.to_uppercase()).unwrap().plaintext(),
            opened.plaintext()
        );
    }
    assert!(vectors()[5]["shared_x"].starts_with("00"));
}

#[test]
fn exact_normalization_and_ethereum_binding_layouts() {
    for vector in vectors().into_iter().take(7) {
        let encoded = vector["recipient_public"];
        let public = CanonicalPublicKey::from_hex(encoded).unwrap();
        assert!(CanonicalPublicKey::from_hex(&encoded[2..]).unwrap() == public);
        assert!(CanonicalPublicKey::from_hex(&encoded.to_uppercase()).unwrap() == public);
        assert_eq!(public.to_hex(), encoded);
        assert_eq!(hex::encode(public.ethereum_address()), vector["address"]);
        let sha3 = sha3::Sha3_256::digest(&public.as_bytes()[1..]);
        assert_ne!(&sha3[12..], public.ethereum_address());
        let challenge = Challenge(std::array::from_fn(|i| i as u8));
        let v1 = LegacyBinding::AddressNonceV1.expected_report_data(&public, challenge);
        let v2 = LegacyBinding::AddressSpkiNonceV2 {
            spki_sha256: SpkiSha256(std::array::from_fn(|i| i as u8 + 32)),
        }
        .expected_report_data(&public, challenge);
        assert_eq!(hex::encode(v1.as_bytes()), vector["report_v1"]);
        assert_eq!(hex::encode(v2.as_bytes()), vector["report_v2"]);
        assert_eq!(&v1.as_bytes()[20..32], &[0; 12]);
        assert_eq!(&v2.as_bytes()[32..], &challenge.0);
        let changed =
            LegacyBinding::AddressNonceV1.expected_report_data(&public, Challenge([255; 32]));
        assert!(changed != v1);
    }
    let vector = &vectors()[6];
    assert!(vector["recipient_public"][2..].starts_with("04"));
    // Scalar 1 has the widely published Ethereum generator address.
    let sender = CanonicalPublicKey::from_hex(vectors()[0]["sender_public"]).unwrap();
    assert_eq!(
        hex::encode(sender.ethereum_address()),
        "7e5f4552091a69125d5dfcb7b8c2659029395bdf"
    );
}

#[test]
fn reject_noncanonical_key_encodings_and_invalid_points() {
    let public = decode(vectors()[0]["recipient_public"]);
    for length in [0, 1, 32, 33, 63, 66, 128] {
        assert!(CanonicalPublicKey::from_bytes(&vec![0; length]).is_err());
    }
    for prefix in [0, 2, 3, 5, 6, 7, 255] {
        let mut invalid = public.clone();
        invalid[0] = prefix;
        assert!(CanonicalPublicKey::from_bytes(&invalid).is_err());
    }
    let mut off_curve = public.clone();
    off_curve[64] ^= 1;
    assert!(CanonicalPublicKey::from_bytes(&off_curve).is_err());
    let mut out_of_field = public.clone();
    out_of_field[1..33].fill(255);
    assert!(CanonicalPublicKey::from_bytes(&out_of_field).is_err());
    assert!(CanonicalPublicKey::from_bytes(&[0; 64]).is_err());
    for invalid in [
        format!("0x{}", hex::encode(&public)),
        format!(" {}", hex::encode(&public)),
        format!("{} ", hex::encode(&public)),
        "g".repeat(130),
        "é".repeat(65),
        "0".repeat(129),
    ] {
        assert!(CanonicalPublicKey::from_hex(&invalid).is_err());
    }
}

#[test]
fn field_encoding_and_length_bounds() {
    let vector = &vectors()[1];
    let recipient = ReplyKey(secret(vector["recipient_scalar"]));
    let wire = vector["wire"];
    for invalid in [
        "".to_owned(),
        "00".repeat(92),
        wire[..wire.len() - 1].to_owned(),
        format!("0x{wire}"),
        format!("{wire} "),
        format!(" {wire}"),
        "g".repeat(wire.len()),
        "é".repeat(wire.len() / 2),
    ] {
        assert!(open(&recipient, &invalid).is_err());
    }
    let mut seen = EnvelopeSet::new(1).unwrap();
    let at = FieldLimits::new(wire.len()).unwrap();
    assert!(open_field(&recipient, wire, at, &mut seen).is_ok());
    let below = FieldLimits::new(wire.len() - 1).unwrap();
    assert!(matches!(
        open_field(&recipient, wire, below, &mut seen),
        Err(CryptoError::FieldLimit)
    ));
    assert!(FieldLimits::new(185).is_err());
    assert!(EnvelopeSet::new(0).is_err());
    assert!(seal_field(&recipient.public_key(), "a", FieldLimits::new(186).unwrap()).is_err());
}

#[test]
fn arbitrary_single_byte_envelope_mutations_reject_and_wrong_recipient() {
    let vector = &vectors()[1];
    let recipient = ReplyKey(secret(vector["recipient_scalar"]));
    let bytes = decode(vector["wire"]);
    for i in 0..bytes.len() {
        for mask in [1, 0x80, 0xff] {
            let mut changed = bytes.clone();
            changed[i] ^= mask;
            assert!(open(&recipient, &hex::encode(changed)).is_err(), "byte {i}");
        }
    }
    let other = ReplyKey(secret(vectors()[4]["recipient_scalar"]));
    assert!(matches!(
        open(&other, vector["wire"]),
        Err(CryptoError::Authentication)
    ));
    for removed in [1, 8, 15, 16] {
        assert!(open(&recipient, &hex::encode(&bytes[..bytes.len() - removed])).is_err());
    }
    for vector in vectors().into_iter().skip(8) {
        assert!(matches!(
            open(&recipient, vector["wire"]),
            Err(CryptoError::Authentication)
        ));
    }
}

#[test]
fn strict_utf8_after_authentication_and_bounded_duplicate_pair_tracking() {
    let all = vectors();
    let recipient = ReplyKey(secret(all[0]["recipient_scalar"]));
    assert!(matches!(
        open(&recipient, all[7]["wire"]),
        Err(CryptoError::PlaintextEncoding)
    ));
    let mut seen = EnvelopeSet::new(2).unwrap();
    let limits = FieldLimits::new(4096).unwrap();
    let wire = all[1]["wire"];
    open_field(&recipient, wire, limits, &mut seen).unwrap();
    assert!(matches!(
        open_field(&recipient, &wire.to_uppercase(), limits, &mut seen),
        Err(CryptoError::RepeatedEnvelope)
    ));
    // Same E with a new nonce is permitted: the tracked identity is the pair.
    let sender = secret(all[1]["sender_scalar"]);
    let different_nonce =
        seal_with_material(&recipient.public_key(), b"new nonce", &sender, [99; 12]).unwrap();
    open_field(&recipient, &different_nonce, limits, &mut seen).unwrap();
    assert!(matches!(
        open_field(&recipient, all[2]["wire"], limits, &mut seen),
        Err(CryptoError::EnvelopeLimit)
    ));
}

struct FailingRng;
impl CryptoRng for FailingRng {}
impl RngCore for FailingRng {
    fn next_u32(&mut self) -> u32 {
        panic!("must use fallible RNG")
    }
    fn next_u64(&mut self) -> u64 {
        panic!("must use fallible RNG")
    }
    fn fill_bytes(&mut self, _: &mut [u8]) {
        panic!("must use fallible RNG")
    }
    fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), rand_core::Error> {
        Err(rand_core::Error::from(
            std::num::NonZeroU32::new(rand_core::Error::CUSTOM_START).unwrap(),
        ))
    }
}

struct NonceFailingRng;
impl CryptoRng for NonceFailingRng {}
impl RngCore for NonceFailingRng {
    fn next_u32(&mut self) -> u32 {
        panic!("must use fallible RNG")
    }
    fn next_u64(&mut self) -> u64 {
        panic!("must use fallible RNG")
    }
    fn fill_bytes(&mut self, _: &mut [u8]) {
        panic!("must use fallible RNG")
    }
    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), rand_core::Error> {
        if out.len() == 32 {
            out.fill(0);
            out[31] = 1;
            Ok(())
        } else {
            FailingRng.try_fill_bytes(out)
        }
    }
}

struct InvalidScalarRng(usize);
impl CryptoRng for InvalidScalarRng {}
impl RngCore for InvalidScalarRng {
    fn next_u32(&mut self) -> u32 {
        panic!("must use fallible RNG")
    }
    fn next_u64(&mut self) -> u64 {
        panic!("must use fallible RNG")
    }
    fn fill_bytes(&mut self, _: &mut [u8]) {
        panic!("must use fallible RNG")
    }
    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), rand_core::Error> {
        self.0 += 1;
        out.fill(0xff);
        Ok(())
    }
}

#[test]
fn os_randomness_failures_are_propagated_without_panics() {
    assert!(matches!(
        fresh_secret(&mut FailingRng),
        Err(CryptoError::Randomness)
    ));
    let public = CanonicalPublicKey::from_hex(vectors()[0]["recipient_public"]).unwrap();
    assert!(matches!(
        seal_with_rng(
            &public,
            b"x",
            FieldLimits::new(4096).unwrap(),
            &mut FailingRng
        ),
        Err(CryptoError::Randomness)
    ));
    assert!(matches!(
        seal_with_rng(
            &public,
            b"x",
            FieldLimits::new(4096).unwrap(),
            &mut NonceFailingRng
        ),
        Err(CryptoError::Randomness)
    ));
    let mut invalid = InvalidScalarRng(0);
    assert!(matches!(
        fresh_secret(&mut invalid),
        Err(CryptoError::Randomness)
    ));
    assert_eq!(invalid.0, 128);
}

#[test]
fn fresh_production_keys_and_fields() {
    let a = ReplyKey::generate().unwrap();
    let b = ReplyKey::generate().unwrap();
    assert!(a.public_key() != b.public_key());
    let limits = FieldLimits::new(4096).unwrap();
    let first = seal_field(&a.public_key(), "synthetic", limits).unwrap();
    let second = seal_field(&a.public_key(), "synthetic", limits).unwrap();
    assert_ne!(first, second);
    assert_ne!(&first[..130], &second[..130]);
    assert_ne!(&first[130..154], &second[130..154]);
    assert_eq!(open(&a, &first).unwrap().plaintext(), "synthetic");
}
