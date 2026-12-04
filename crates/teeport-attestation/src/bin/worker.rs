#![forbid(unsafe_code)]

fn main() -> std::process::ExitCode {
    std::panic::set_hook(Box::new(|_| {}));
    if teeport_helper::harden_process().is_err() {
        return std::process::ExitCode::from(teeport_helper::HARDENING_FAILURE_EXIT as u8);
    }
    teeport_attestation::worker::run()
}
