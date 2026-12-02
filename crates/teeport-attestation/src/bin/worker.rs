#![forbid(unsafe_code)]

fn main() -> std::process::ExitCode {
    teeport_attestation::worker::run()
}
