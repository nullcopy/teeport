// Compile the transport with its private tests: production constructors retain
// mandatory immutable-store path checks, including in debug builds.
#[path = "../src/lib.rs"]
pub mod transport;
