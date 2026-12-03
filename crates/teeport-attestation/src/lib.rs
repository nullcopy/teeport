//! Offline CPU authentication and measured-boot findings, not route admission.
#![forbid(unsafe_code)]

mod artifact;
mod cpu;
pub mod gpu;

/// Bounded, duplicate-rejecting acquisition envelope parsing, not authentication.
pub fn parse_evidence_json(bytes: &[u8]) -> Result<serde_json::Value, Error> {
    if bytes.len() > MAX_OBJECT {
        return Err(Error::ResourceLimit);
    }
    let (mut depth, mut string, mut escaped) = (0u32, false, false);
    for &b in bytes {
        if string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                string = false;
            }
        } else {
            match b {
                b'"' => string = true,
                b'{' | b'[' => {
                    depth += 1;
                    if depth > 32 {
                        return Err(Error::ResourceLimit);
                    }
                }
                b'}' | b']' => depth = depth.checked_sub(1).ok_or(Error::ArtifactInvalid)?,
                _ => (),
            }
        }
    }
    json::unique_members(bytes)?;
    serde_json::from_slice(bytes).map_err(|_| Error::ArtifactInvalid)
}
mod json;

#[cfg(feature = "measured-boot")]
pub mod boot;
#[cfg(feature = "measured-boot")]
pub mod broker;

#[cfg(feature = "measured-boot")]
pub mod worker;

pub use artifact::ImmutableArtifact;
pub use cpu::{OfflineCpuVerifier, QuoteFraming, VerifiedCpu};

/// Fixed errors never include source artifacts or upstream diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    ArtifactMissing,
    ArtifactInvalid,
    ResourceLimit,
    TimeInvalid,
    QuoteInvalid,
    FormatUnsupported,
    EventLogInvalid,
    ImageMissing,
    MeasurementInvalid,
    RequiredClaimMissing,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for Error {}

pub(crate) const MAX_OBJECT: usize = 8 * 1024 * 1024;
