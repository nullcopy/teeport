use std::collections::BTreeSet;

use aes_gcm::{
    aead::{AeadInPlace, KeyInit},
    Aes256Gcm, Nonce, Tag,
};
use hkdf::Hkdf;
use k256::{ecdh::diffie_hellman, SecretKey};
use rand_core::{CryptoRng, OsRng, RngCore};
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use crate::{key::fresh_secret, CanonicalPublicKey, CryptoError, ReplyKey};

const OVERHEAD: usize = 65 + 12 + 16;
const INFO: &[u8] = b"ecdsa_encryption";

/// Caller-selected enclosing field limit, in ASCII hex characters.
#[derive(Clone, Copy)]
pub struct FieldLimits {
    max_hex_chars: usize,
}

impl FieldLimits {
    pub fn new(max_hex_chars: usize) -> Result<Self, CryptoError> {
        if max_hex_chars < OVERHEAD * 2 {
            return Err(CryptoError::InvalidLimit);
        }
        Ok(Self { max_hex_chars })
    }

    fn check_plaintext(self, len: usize) -> Result<(), CryptoError> {
        let hex_len = len
            .checked_add(OVERHEAD)
            .and_then(|n| n.checked_mul(2))
            .ok_or(CryptoError::FieldLimit)?;
        if hex_len > self.max_hex_chars {
            return Err(CryptoError::FieldLimit);
        }
        Ok(())
    }
}

/// Public envelope `(E,N)` identity. The point alone need not be unique.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct EnvelopeIdentity {
    ephemeral: [u8; 65],
    nonce: [u8; 12],
}

impl EnvelopeIdentity {
    pub fn ephemeral_bytes(&self) -> &[u8; 65] {
        &self.ephemeral
    }

    pub fn nonce(&self) -> &[u8; 12] {
        &self.nonce
    }
}

/// Bounded, generation-local anomaly detection across every response channel.
/// This does not authenticate senders or prevent replay across generations.
pub struct EnvelopeSet {
    max_entries: usize,
    seen: BTreeSet<EnvelopeIdentity>,
}

impl EnvelopeSet {
    pub fn new(max_entries: usize) -> Result<Self, CryptoError> {
        if max_entries == 0 {
            return Err(CryptoError::InvalidLimit);
        }
        Ok(Self {
            max_entries,
            seen: BTreeSet::new(),
        })
    }

    fn record(&mut self, identity: &EnvelopeIdentity) -> Result<(), CryptoError> {
        if self.seen.contains(identity) {
            return Err(CryptoError::RepeatedEnvelope);
        }
        if self.seen.len() >= self.max_entries {
            return Err(CryptoError::EnvelopeLimit);
        }
        self.seen.insert(identity.clone());
        Ok(())
    }
}

/// Authenticated UTF-8 field, not a validated completion or authenticated origin.
/// Plaintext is cleared on drop; callers must protect any copies they create.
pub struct OpenedField {
    plaintext: Zeroizing<String>,
    identity: EnvelopeIdentity,
}

impl OpenedField {
    pub fn plaintext(&self) -> &str {
        &self.plaintext
    }

    pub fn identity(&self) -> &EnvelopeIdentity {
        &self.identity
    }
}

/// Seal one UTF-8 field with independent fresh OS scalar and nonce.
/// The caller, not this pure function, must enforce the exact admitted recipient.
pub fn seal_field(
    recipient: &CanonicalPublicKey,
    plaintext: &str,
    limits: FieldLimits,
) -> Result<String, CryptoError> {
    seal_with_rng(recipient, plaintext.as_bytes(), limits, &mut OsRng)
}

pub(crate) fn seal_with_rng<R: RngCore + CryptoRng>(
    recipient: &CanonicalPublicKey,
    plaintext: &[u8],
    limits: FieldLimits,
    rng: &mut R,
) -> Result<String, CryptoError> {
    limits.check_plaintext(plaintext.len())?;
    let secret = fresh_secret(rng)?;
    let point = CanonicalPublicKey::from_point(secret.public_key());
    let key = derive_key(&secret, recipient)?;
    drop(secret);
    let mut nonce = [0; 12];
    rng.try_fill_bytes(&mut nonce)
        .map_err(|_| CryptoError::Randomness)?;
    encrypt_payload(&point, plaintext, key, nonce)
}

pub(crate) fn derive_key(
    secret: &SecretKey,
    point: &CanonicalPublicKey,
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    // k256 SharedSecret clears its x-coordinate on drop.
    let shared = diffie_hellman(secret.to_nonzero_scalar(), point.point.as_affine());
    let mut key = Zeroizing::new([0; 32]);
    // None is RFC 5869's HashLen zero-byte salt. HKDF's internal HMAC state
    // cannot be explicitly cleared through the selected library's public API.
    let (mut extracted, _) = Hkdf::<Sha256>::extract(None, shared.raw_secret_bytes());
    let mut prk = Zeroizing::new([0; 32]);
    prk.copy_from_slice(&extracted);
    extracted.as_mut_slice().zeroize();
    drop(shared);
    let hkdf = Hkdf::<Sha256>::from_prk(prk.as_ref()).map_err(|_| CryptoError::KeyDerivation)?;
    drop(prk);
    hkdf.expand(INFO, key.as_mut())
        .map_err(|_| CryptoError::KeyDerivation)?;
    Ok(key)
}

#[cfg(test)]
pub(crate) fn seal_with_material(
    recipient: &CanonicalPublicKey,
    plaintext: &[u8],
    secret: &SecretKey,
    nonce: [u8; 12],
) -> Result<String, CryptoError> {
    let key = derive_key(secret, recipient)?;
    let point = CanonicalPublicKey::from_point(secret.public_key());
    encrypt_payload(&point, plaintext, key, nonce)
}

fn encrypt_payload(
    point: &CanonicalPublicKey,
    plaintext: &[u8],
    key: Zeroizing<[u8; 32]>,
    nonce: [u8; 12],
) -> Result<String, CryptoError> {
    let cipher = Aes256Gcm::new_from_slice(key.as_ref()).map_err(|_| CryptoError::KeyDerivation)?;
    drop(key);
    let mut ciphertext = Zeroizing::new(plaintext.to_vec());
    let tag = cipher
        .encrypt_in_place_detached(Nonce::from_slice(&nonce), b"", &mut ciphertext)
        .map_err(|_| CryptoError::Authentication)?;
    let mut wire = Vec::with_capacity(OVERHEAD + ciphertext.len());
    wire.extend_from_slice(point.as_bytes());
    wire.extend_from_slice(&nonce);
    wire.extend_from_slice(&ciphertext);
    wire.extend_from_slice(&tag);
    Ok(hex::encode(wire))
}

/// Open one complete envelope, checking its bound before allocation/cryptography.
/// Share `seen` across content and reasoning for one generation, and treat every
/// error as fatal to that generation. No plaintext is returned before tag, UTF-8,
/// and duplicate checks pass. Inbound uppercase hex is accepted.
pub fn open_field(
    recipient: &ReplyKey,
    wire: &str,
    limits: FieldLimits,
    seen: &mut EnvelopeSet,
) -> Result<OpenedField, CryptoError> {
    if wire.len() > limits.max_hex_chars {
        return Err(CryptoError::FieldLimit);
    }
    if wire.len() < OVERHEAD * 2
        || wire.len() % 2 != 0
        || !wire.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(CryptoError::FieldEncoding);
    }
    // Validate fixed-size sender bytes before allocating the variable payload.
    let mut ephemeral = [0; 65];
    hex::decode_to_slice(&wire[..130], &mut ephemeral).map_err(|_| CryptoError::FieldEncoding)?;
    let point = CanonicalPublicKey::from_bytes(&ephemeral)?;
    let mut nonce = [0; 12];
    hex::decode_to_slice(&wire[130..154], &mut nonce).map_err(|_| CryptoError::FieldEncoding)?;
    let mut payload =
        Zeroizing::new(hex::decode(&wire[154..]).map_err(|_| CryptoError::FieldEncoding)?);
    let tag_offset = payload.len() - 16;
    let mut tag = [0; 16];
    tag.copy_from_slice(&payload[tag_offset..]);
    payload.truncate(tag_offset);
    let key = derive_key(&recipient.0, &point)?;
    let cipher = Aes256Gcm::new_from_slice(key.as_ref()).map_err(|_| CryptoError::KeyDerivation)?;
    drop(key);
    cipher
        .decrypt_in_place_detached(
            Nonce::from_slice(&nonce),
            b"",
            &mut payload,
            Tag::from_slice(&tag),
        )
        .map_err(|_| CryptoError::Authentication)?;
    let text = std::str::from_utf8(&payload).map_err(|_| CryptoError::PlaintextEncoding)?;
    let identity = EnvelopeIdentity { ephemeral, nonce };
    seen.record(&identity)?;
    Ok(OpenedField {
        plaintext: Zeroizing::new(text.to_owned()),
        identity,
    })
}
