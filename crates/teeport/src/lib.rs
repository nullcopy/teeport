//! Loopback-only local service. Admission and transport remain separate owners.
#![forbid(unsafe_code)]
mod evidence;
pub mod inventory;
mod server;
pub use server::{serve, Service};
