fn main() {
    // Never expose dependency panic payloads, paths or input excerpts.
    std::panic::set_hook(Box::new(|_| {}));
    std::process::exit(teeport::cli::run(std::env::args_os().skip(1).collect()));
}
