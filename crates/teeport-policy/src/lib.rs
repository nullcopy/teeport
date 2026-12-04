//! Closed policy validation and administrator-owned policy snapshots.
//!
//! Structural approval records are not authenticated hardware claims. This crate
//! constructs inference capabilities only from actual authenticated evidence.
//!
//! ```compile_fail
//! let _: teeport_policy::AdmittedRoute = serde_json::from_str("{}").unwrap();
//! ```
//! ```compile_fail
//! use teeport_policy::VerifiedEvidence;
//! ```
//! ```compile_fail
//! use teeport_policy::lifecycle::test_evidence;
//! ```
//! ```compile_fail
//! let policy: teeport_policy::Policy = serde_json::from_str("{}").unwrap();
//! ```

mod admission;
mod gpu;
pub use gpu::{GpuAdapter, GpuVerifierSpec};
mod cpu;
mod diagnostic;
mod files;
pub mod floor;
#[cfg(test)]
mod lifecycle;
mod profiles;
mod resources;
pub use resources::VerificationLimits;
mod schema;
mod timestamp;
pub mod timing;
#[cfg(test)]
mod vm_fixture;

pub use admission::{
    AdmissionChallenge, AdmissionEvidence, AdmittedRoute, DispatchObservation, InFlightLease,
    RoutePlan, SealedAdmission, VerifierExecution, WorkerManifest,
};
pub use cpu::{
    CpuBindingFindings, CpuBindingLayout, CpuPolicyError, CpuPolicyFindings, CpuPolicyGap,
};
pub use diagnostic::{DiagnosticReport, MissingProperty};
pub use files::{ArtifactKind, ArtifactReference, InstalledPolicy};
pub use profiles::{validate_profile, ProfileKind};
pub use schema::{Policy, Purpose};
pub use teeport_foundation::policy::PolicyDigest;

/// Fixed errors omit policy bytes, paths, identities and verifier diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum Error {
    #[error("policy_invalid")]
    Invalid,
    #[error("policy_rollback")]
    Rollback,
    #[error("policy_floor_mismatch")]
    FloorMismatch,
    #[error("policy_digest_mismatch")]
    DigestMismatch,
    #[error("policy_file_untrusted")]
    FileUntrusted,
    #[error("resource_limit")]
    ResourceLimit,
    #[error("time_untrusted")]
    TimeUntrusted,
    #[error("admission_expired")]
    Expired,
    #[error("credential_scope_mismatch")]
    ContextMismatch,
    #[error("cancelled")]
    Cancelled,
    #[error("binding_missing")]
    BindingMissing,
}

impl From<teeport_foundation::policy::PolicyError> for Error {
    fn from(value: teeport_foundation::policy::PolicyError) -> Self {
        use teeport_foundation::policy::PolicyError;
        match value {
            PolicyError::Rollback => Self::Rollback,
            PolicyError::FloorMismatch => Self::FloorMismatch,
            PolicyError::DigestMismatch => Self::DigestMismatch,
            PolicyError::SizeExceeded => Self::ResourceLimit,
            _ => Self::Invalid,
        }
    }
}

/// Bounds nesting before allocation/deserialization, without changing numeric
/// representation. Typed records reject duplicate decoded names and unknowns;
/// direct u64 deserialization preserves the complete integer domain, not JCS/f64.
fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, Error> {
    if bytes.len() > teeport_foundation::policy::MAX_POLICY_BYTES {
        return Err(Error::ResourceLimit);
    }
    let (mut depth, mut string, mut escaped) = (0_u32, false, false);
    for &byte in bytes {
        if string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                string = false;
            }
        } else {
            match byte {
                b'"' => string = true,
                b'{' | b'[' => {
                    depth += 1;
                    if depth > 32 {
                        return Err(Error::ResourceLimit);
                    }
                }
                b'}' | b']' => depth = depth.checked_sub(1).ok_or(Error::Invalid)?,
                _ => {}
            }
        }
    }
    serde_json::from_slice(bytes).map_err(|_| Error::Invalid)
}
