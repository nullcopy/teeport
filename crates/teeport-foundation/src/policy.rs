//! Exact-byte public policy identities and deployment floor values.

use std::{fmt, num::NonZeroU64, str::FromStr};

use serde::{de, Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use thiserror::Error;

pub const MAX_POLICY_BYTES: usize = 1_048_576;

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum PolicyError {
    #[error("policy_digest_invalid")]
    DigestInvalid,
    #[error("policy_digest_mismatch")]
    DigestMismatch,
    #[error("policy_size_exceeded")]
    SizeExceeded,
    #[error("policy_epoch_invalid")]
    EpochInvalid,
    #[error("policy_rollback")]
    Rollback,
    #[error("policy_floor_mismatch")]
    FloorMismatch,
}

/// A nonzero SHA-256 digest, encoded as exactly 64 lowercase hexadecimal bytes.
#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub struct PolicyDigest([u8; 32]);

impl PolicyDigest {
    pub fn hash(bytes: &[u8]) -> Result<Self, PolicyError> {
        Self::hash_artifact(bytes, MAX_POLICY_BYTES)
    }

    /// Hash an exact public artifact under its separately enforced byte limit.
    /// Policy documents retain the fixed bound imposed by `hash`.
    pub fn hash_artifact(bytes: &[u8], maximum_bytes: usize) -> Result<Self, PolicyError> {
        if bytes.len() > maximum_bytes {
            return Err(PolicyError::SizeExceeded);
        }
        Self::from_bytes(Sha256::digest(bytes).into())
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self, PolicyError> {
        if bytes == [0; 32] {
            return Err(PolicyError::DigestInvalid);
        }
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn verify_bytes(&self, bytes: &[u8]) -> Result<(), PolicyError> {
        self.verify_artifact_bytes(bytes, MAX_POLICY_BYTES)
    }

    /// Verify an artifact identity without substituting the policy-document cap.
    pub fn verify_artifact_bytes(
        &self,
        bytes: &[u8],
        maximum_bytes: usize,
    ) -> Result<(), PolicyError> {
        if Self::hash_artifact(bytes, maximum_bytes)? != *self {
            return Err(PolicyError::DigestMismatch);
        }
        Ok(())
    }
}

impl FromStr for PolicyDigest {
    type Err = PolicyError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value.len() != 64 {
            return Err(PolicyError::DigestInvalid);
        }
        fn digit(byte: u8) -> Result<u8, PolicyError> {
            match byte {
                b'0'..=b'9' => Ok(byte - b'0'),
                b'a'..=b'f' => Ok(byte - b'a' + 10),
                _ => Err(PolicyError::DigestInvalid),
            }
        }
        let mut bytes = [0; 32];
        for (out, pair) in bytes.iter_mut().zip(value.as_bytes().chunks_exact(2)) {
            *out = (digit(pair[0])? << 4) | digit(pair[1])?;
        }
        Self::from_bytes(bytes)
    }
}

impl fmt::Display for PolicyDigest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(formatter, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for PolicyDigest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("PolicyDigest")
    }
}

impl Serialize for PolicyDigest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for PolicyDigest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(de::Error::custom)
    }
}

/// The only supported public configuration/floor schema version.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SchemaVersion;

impl Serialize for SchemaVersion {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u8(1)
    }
}

impl<'de> Deserialize<'de> for SchemaVersion {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if u64::deserialize(deserializer)? != 1 {
            return Err(de::Error::custom("schema_version_invalid"));
        }
        Ok(Self)
    }
}

/// Closed floor record data, not proof of trusted ownership or durable storage.
///
/// Deserializers must preserve duplicate-member rejection. Derived struct
/// deserialization rejects repeated known fields and every unknown field.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyFloorRecord {
    pub schema_version: SchemaVersion,
    pub epoch: NonZeroU64,
    pub policy_sha256: PolicyDigest,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FloorUpdate {
    Unchanged,
    Advance,
}

impl PolicyFloorRecord {
    pub fn new(epoch: u64, policy_sha256: PolicyDigest) -> Result<Self, PolicyError> {
        Ok(Self {
            schema_version: SchemaVersion,
            epoch: NonZeroU64::new(epoch).ok_or(PolicyError::EpochInvalid)?,
            policy_sha256,
        })
    }

    pub fn check_matches(&self, epoch: u64, digest: PolicyDigest) -> Result<(), PolicyError> {
        if epoch < self.epoch.get() {
            return Err(PolicyError::Rollback);
        }
        if epoch != self.epoch.get() || digest != self.policy_sha256 {
            return Err(PolicyError::FloorMismatch);
        }
        Ok(())
    }

    /// Computes an update decision; it does not lock, read, or write any file.
    pub fn check_update(&self, candidate: &Self) -> Result<FloorUpdate, PolicyError> {
        match candidate.epoch.cmp(&self.epoch) {
            std::cmp::Ordering::Less => Err(PolicyError::Rollback),
            std::cmp::Ordering::Equal => {
                self.check_matches(candidate.epoch.get(), candidate.policy_sha256)?;
                Ok(FloorUpdate::Unchanged)
            }
            std::cmp::Ordering::Greater => Ok(FloorUpdate::Advance),
        }
    }
}
