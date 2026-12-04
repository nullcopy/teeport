fn main() {
    // Never expose dependency panic payloads, paths or input excerpts.
    std::panic::set_hook(Box::new(|_| {}));
    if teeport_helper::harden_process().is_err() {
        eprintln!("process_hardening_unavailable");
        std::process::exit(teeport_helper::HARDENING_FAILURE_EXIT);
    }
    std::process::exit(teeport::cli::run(std::env::args_os().skip(1).collect()));
}
