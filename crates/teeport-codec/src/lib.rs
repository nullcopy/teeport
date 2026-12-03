//! Strict serial transcript normalization. This crate does not dispatch or execute tools.
//!
//! Completion validation requires a complete, decrypted wire generation. It does
//! not replace admission-lease or local release checks.
//!
//! Sensitive containers do not implement formatting:
//! ```compile_fail
//! # use teeport_codec::{ValidatedRequest, Limits};
//! let r = ValidatedRequest::parse(b"{}", Limits::default());
//! println!("{r:?}");
//! ```
//! A raw plaintext string cannot become a completion:
//! ```compile_fail
//! # use teeport_codec::ProtectedTranscript;
//! fn release(request: ProtectedTranscript) {
//!     request.validate(r#"{"kind":"text","text":"untrusted"}"#);
//! }
//! ```
//! There is no public unchecked completion constructor:
//! ```compile_fail
//! # use teeport_codec::ValidatedCompletion;
//! let result = ValidatedCompletion::new("unchecked");
//! ```
#![forbid(unsafe_code)]

mod input;
mod json;
mod output;
#[cfg(test)]
mod tests;

pub use input::{
    LocalOptions, ProtectedTranscript, PublicControls, RequestBinding, ValidatedRequest,
};
pub use output::{AssistantResult, ValidatedCompletion};
pub use teeport_foundation::limits::Limits;

pub const VERSION: &str = "teeport.transcript/1";
pub const SYSTEM_INSTRUCTION: &str = include_str!("../fixtures/system.txt");

/// Stable, content-free failures. No nested engine, JSON, or operating-system
/// error is retained, formatted, or exposed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("invalid request")]
    Request,
    #[error("unsupported field")]
    Field,
    #[error("invalid conversation")]
    Conversation,
    #[error("resource limit exceeded")]
    Limit,
    #[error("schema rejected")]
    Schema,
    #[error("invalid completion")]
    Completion,
    #[error("local randomness unavailable")]
    Randomness,
}

impl From<teeport_schema::Error> for Error {
    fn from(_: teeport_schema::Error) -> Self {
        Self::Schema
    }
}
