//! Offline local HTTP contract preparation, not a server or admission mechanism.
//!
//! Audit the original HTTP/1.1 head with [`validate_head`] **before** an HTTP
//! engine normalizes headers. Feed it exactly the bytes through the first CRLF
//! CRLF, with no body. The caller bounds incremental reception and deadlines,
//! matches the audited framing to the engine, and forbids unconsumed/pipelined
//! bytes from becoming another request without a new audit. A normalized
//! `HeaderMap` cannot establish absence of duplicate headers.
//!
//! [`encode_completion`] accepts only the codec's actual validated type. It
//! prepares every byte before returning; it does not send headers or content.
//! The runtime retains its request permit and admission lease through replay,
//! rechecks policy/floor/clock/lease immediately before release, bounds writes,
//! and closes on write failure. Encoding success is not permission to release.
//!
//! Secret-bearing types intentionally have no `Debug` or `Display`.
//! ```compile_fail
//! # use teeport_api::Credential;
//! fn accidental_log(key: Credential) { println!("{key:?}"); }
//! ```
//! ```compile_fail
//! # use teeport_api::RequestBody;
//! fn accidental_log(body: RequestBody) { println!("{body:?}"); }
//! ```
//! ```compile_fail
//! # use teeport_api::PrivateBody;
//! fn accidental_log(body: PrivateBody) { println!("{body:?}"); }
//! ```
//! ```compile_fail
//! # use teeport_api::encode_completion;
//! encode_completion("unchecked", false, false, &Default::default());
//! ```
#![forbid(unsafe_code)]

mod boundary;
mod encode;
mod error;

pub use boundary::{validate_head, AuditedHead, Credential, Endpoint, ModelAliases, RequestBody};
pub use encode::{encode_completion, PreparedResponse, PrivateBody, RequestId};
pub use error::Error;
pub use teeport_foundation::limits::Limits;
