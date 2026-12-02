//! Bounded public configuration interfaces.
//!
//! These interfaces do not authenticate policy files, approve routes, or authorize
//! inference. Filesystem trust and evidence appraisal belong to their callers.

pub mod config;
pub mod limits;
pub mod policy;
