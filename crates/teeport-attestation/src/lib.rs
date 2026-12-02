//! Offline CPU authentication and measured-boot findings, not route admission.
#![forbid(unsafe_code)]

mod artifact;
mod cpu;
mod json;

#[cfg(feature = "measured-boot")]
pub mod boot;

#[cfg(feature = "measured-boot")]
pub mod worker;

pub use artifact::ImmutableArtifact;
pub use cpu::{OfflineCpuVerifier, VerifiedCpu};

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
