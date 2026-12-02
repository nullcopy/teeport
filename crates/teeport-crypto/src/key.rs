use k256::{elliptic_curve::sec1::ToEncodedPoint, PublicKey, SecretKey};
use rand_core::{CryptoRng, OsRng, RngCore};
use zeroize::Zeroizing;

use crate::CryptoError;

/// A finite secp256k1 point in canonical uncompressed SEC1 form.
/// Parsing a key does not authenticate it or approve its use for inference.
#[derive(Clone, PartialEq, Eq)]
pub struct CanonicalPublicKey {
    pub(crate) point: PublicKey,
    bytes: [u8; 65],
}

impl CanonicalPublicKey {
    /// Accept only raw `x || y` (64 bytes) or `04 || x || y` (65 bytes).
    /// Length, not the first byte of a raw x coordinate, selects the format.
    pub fn from_bytes(input: &[u8]) -> Result<Self, CryptoError> {
        let mut canonical = [0; 65];
        match input.len() {
            64 => {
                canonical[0] = 4;
                canonical[1..].copy_from_slice(input);
            }
            65 if input[0] == 4 => canonical.copy_from_slice(input),
            _ => return Err(CryptoError::KeyEncoding),
        }
        let point =
            PublicKey::from_sec1_bytes(&canonical).map_err(|_| CryptoError::InvalidPoint)?;
        Ok(Self {
            point,
            bytes: canonical,
        })
    }

    /// Strict ASCII hex without a prefix, separators, or whitespace.
    pub fn from_hex(input: &str) -> Result<Self, CryptoError> {
        if !matches!(input.len(), 128 | 130) || !input.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(CryptoError::KeyEncoding);
        }
        let mut bytes = [0; 65];
        let len = input.len() / 2;
        hex::decode_to_slice(input, &mut bytes[..len]).map_err(|_| CryptoError::KeyEncoding)?;
        Self::from_bytes(&bytes[..len])
    }

    pub fn as_bytes(&self) -> &[u8; 65] {
        &self.bytes
    }

    /// Explicit public-wire encoding; keys deliberately have no Debug/Display.
    pub fn to_hex(&self) -> String {
        hex::encode(self.bytes)
    }

    pub(crate) fn from_point(point: PublicKey) -> Self {
        let mut bytes = [0; 65];
        bytes.copy_from_slice(point.to_encoded_point(false).as_bytes());
        Self { point, bytes }
    }
}

/// Request-local reply scalar. Not cloneable, serializable, or formattable.
/// Drop this value on completion, cancellation, or failure of the generation.
pub struct ReplyKey(pub(crate) SecretKey);

impl ReplyKey {
    /// Obtain a new independent reply key from the operating system CSPRNG.
    pub fn generate() -> Result<Self, CryptoError> {
        Ok(Self(fresh_secret(&mut OsRng)?))
    }

    pub fn public_key(&self) -> CanonicalPublicKey {
        CanonicalPublicKey::from_point(self.0.public_key())
    }
}

pub(crate) fn fresh_secret<R: RngCore + CryptoRng>(rng: &mut R) -> Result<SecretKey, CryptoError> {
    // Rejection sampling is unbiased; a broken source cannot spin indefinitely.
    let mut candidate = Zeroizing::new([0; 32]);
    for _ in 0..128 {
        rng.try_fill_bytes(candidate.as_mut())
            .map_err(|_| CryptoError::Randomness)?;
        if let Ok(secret) = SecretKey::from_slice(candidate.as_ref()) {
            return Ok(secret);
        }
    }
    Err(CryptoError::Randomness)
}
