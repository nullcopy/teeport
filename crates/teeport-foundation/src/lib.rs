//! Bounded public configuration and host clock-health interfaces.
//!
//! These interfaces do not authenticate policy files, approve routes, or authorize
//! inference. Filesystem trust and evidence appraisal belong to their callers.

pub mod clock;
pub mod config;
pub mod limits;
pub mod policy;
pub mod tokens;
