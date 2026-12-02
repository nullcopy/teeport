//! Bounded JSON and schema preflight for the transcript's Draft 2020-12 dialect.
//!
//! This crate performs no I/O. Semantic work charges are not engine fuel or CPU
//! instruction counts. Production admission additionally requires a qualified
//! compiler resource reservation for the selected engine and built-in meta-schema.

mod json;
mod schema;

pub use json::{parse, JsonLimits, ParsedJson};
pub use schema::{
    check_aggregate, preflight, BoundedValidator, Charges, PreparedSchema, SchemaLimits,
};

/// Content-free failures; library errors and input excerpts are never retained.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Json,
    DuplicateMember,
    Limit,
    NumberDomain,
    Schema,
    Reference,
    Cycle,
    Work,
    Engine,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for Error {}
