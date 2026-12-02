use sha2::{Digest, Sha256};
use sha3::Keccak256;

use crate::CanonicalPublicKey;

/// Raw locally generated evidence challenge, not an echoed provider claim.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Challenge(pub [u8; 32]);

/// SHA-256 of leaf certificate SubjectPublicKeyInfo DER, not the certificate.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SpkiSha256(pub [u8; 32]);

/// A route-selected binding layout, never guessed from untrusted evidence.
pub enum LegacyBinding {
    AddressNonceV1,
    /// Computing this layout does not establish the required attested TLS channel
    /// or key custody. The evidence verifier and policy must establish those.
    AddressSpkiNonceV2 {
        spki_sha256: SpkiSha256,
    },
}

/// Expected bytes only; this is neither verified evidence nor an admission token.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ReportData([u8; 64]);

impl ReportData {
    pub fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }
}

impl CanonicalPublicKey {
    /// Ethereum's 160-bit address commitment uses Keccak-256, not SHA3-256.
    pub fn ethereum_address(&self) -> [u8; 20] {
        let hash = Keccak256::digest(&self.as_bytes()[1..]);
        let mut address = [0; 20];
        address.copy_from_slice(&hash[12..]);
        address
    }
}

impl LegacyBinding {
    /// Compute all 64 expected REPORTDATA bytes. No verification is performed.
    pub fn expected_report_data(
        &self,
        key: &CanonicalPublicKey,
        challenge: Challenge,
    ) -> ReportData {
        let address = key.ethereum_address();
        let mut bytes = [0; 64];
        match self {
            Self::AddressNonceV1 => bytes[..20].copy_from_slice(&address),
            Self::AddressSpkiNonceV2 { spki_sha256 } => {
                let mut hash = Sha256::new();
                hash.update(address);
                hash.update(spki_sha256.0);
                bytes[..32].copy_from_slice(&hash.finalize());
            }
        }
        bytes[32..].copy_from_slice(&challenge.0);
        ReportData(bytes)
    }
}
