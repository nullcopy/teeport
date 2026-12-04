//! Loopback HTTP service. Only policy-owned single-use capabilities reach the
//! production inference transport. Legacy protection assumes honest Venice.
pub mod cli;
mod config;
mod production;
mod release;
mod server;

pub use server::serve;

#[cfg(test)]
mod socket_fixture;
