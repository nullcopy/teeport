//! Pure Venice legacy field cryptography, not attestation, admission, or transport.
//!
//! Legacy fields do not authenticate their sender or stream order/finality.
//! A caller must enforce policy and buffer/validate the complete generation.
//! Private scalars, shared secrets, derived-key buffers, and owned plaintext use
//! supported zeroization. Primitive-internal state, registers, allocator copies,
//! borrowed input, and the OS prevent an absolute erasure guarantee; deployments
//! must disable core dumps. Never log keys or decrypted content.
//!
//! Secret and public key types deliberately have no formatting implementations:
//! ```compile_fail
//! # use teeport_crypto::ReplyKey;
//! let key = ReplyKey::generate().unwrap();
//! let accidental_log = format!("{key:?}");
//! ```
//! ```compile_fail
//! # use teeport_crypto::ReplyKey;
//! let public = ReplyKey::generate().unwrap().public_key();
//! let accidental_log = format!("{public}");
//! ```

#![forbid(unsafe_code)]

mod binding;
mod field;
mod key;

pub use binding::{Challenge, LegacyBinding, ReportData, SpkiSha256};
pub use field::{open_field, seal_field, EnvelopeIdentity, EnvelopeSet, FieldLimits, OpenedField};
pub use key::{CanonicalPublicKey, ReplyKey};

/// Fixed, content-free categories. Map these to a single caller-facing crypto
/// failure rather than exposing a decryption oracle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CryptoError {
    #[error("invalid key encoding")]
    KeyEncoding,
    #[error("invalid curve point")]
    InvalidPoint,
    #[error("invalid field encoding")]
    FieldEncoding,
    #[error("cryptographic field limit exceeded")]
    FieldLimit,
    #[error("invalid cryptographic limit")]
    InvalidLimit,
    #[error("operating system randomness failed")]
    Randomness,
    #[error("field authentication failed")]
    Authentication,
    #[error("invalid plaintext encoding")]
    PlaintextEncoding,
    #[error("repeated envelope identity")]
    RepeatedEnvelope,
    #[error("envelope identity limit exceeded")]
    EnvelopeLimit,
    #[error("key derivation failed")]
    KeyDerivation,
}

#[cfg(test)]
mod tests;
