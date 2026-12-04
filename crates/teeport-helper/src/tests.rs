use super::*;
use std::sync::OnceLock;
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn binaries() -> &'static (PathBuf, PathBuf) {
    static BINARIES: OnceLock<(PathBuf, PathBuf)> = OnceLock::new();
    BINARIES.get_or_init(|| {
        // Private test build, using the same compiler/environment as Cargo.
        let dir = std::env::temp_dir().join(format!("teeport-helper-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let worker = dir.join("worker");
        let status = Command::new("rustc")
            .arg("--edition=2021")
            .arg(root.join("tests/support/worker.rs"))
            .arg("-o")
            .arg(&worker)
            .status()
            .unwrap();
        assert!(status.success());
        let launcher = option_env!("CARGO_BIN_EXE_teeport-helper-launcher")
            .map(PathBuf::from)
            .unwrap_or_else(|| root.join("../../target/debug/teeport-helper-launcher"));
        (launcher, worker)
    })
}

fn runner(time: Duration) -> Runner {
    let (launcher, worker) = binaries();
    // Only unit tests bypass immutable-store path validation.
    Runner {
        launcher: launcher.clone(),
        worker: worker.clone(),
        config: None,
        limits: Limits {
            request_bytes: 4096,
            reply_bytes: 4096,
            time,
        },
    }
}

#[test]
fn immutable_paths_and_limit_configuration() {
    let _serial = SERIAL.lock().unwrap();
    let good = PathBuf::from("/nix/store/00000000000000000000000000000000-helper/bin/worker");
    assert!(store_path(&good));
    assert!(matches!(
        Runner::for_worker(good.clone(), good.clone(), Limits::default()),
        Err(Error::Configuration)
    ));
    for bad in [
        "/bin/sh",
        "/nix/store/../bin/sh",
        "/nix/store/not-a-pin/bin/sh",
    ] {
        assert!(matches!(
            Runner::for_worker(good.clone(), bad.into(), Limits::default()),
            Err(Error::Configuration)
        ));
    }
    assert!(matches!(
        Runner::for_worker(
            good.clone(),
            good,
            Limits {
                time: Duration::ZERO,
                ..Limits::default()
            }
        ),
        Err(Error::Configuration)
    ));
}

#[test]
fn framed_success_suppresses_diagnostics_and_clears_environment() {
    let _serial = SERIAL.lock().unwrap();
    assert_eq!(
        runner(Duration::from_secs(2)).run(b"hello").unwrap(),
        b"hello"
    );
    assert_eq!(
        runner(Duration::from_secs(2))
            .run(&vec![b'h'; 4096])
            .unwrap()
            .len(),
        4096
    );
}

#[test]
fn request_and_reply_limits_and_malformed_frames() {
    let _serial = SERIAL.lock().unwrap();
    let runner = runner(Duration::from_secs(2));
    assert_eq!(runner.run(&[]), Err(Error::RequestLimit));
    assert_eq!(runner.run(&vec![0; 4097]), Err(Error::RequestLimit));
    assert_eq!(runner.run(b"o"), Err(Error::ReplyLimit));
    for request in [b"s", b"z", b"b", b"x"] {
        assert_eq!(runner.run(request), Err(Error::Protocol));
    }
    let mut bounded = runner;
    bounded.limits.reply_bytes = 4;
    assert_eq!(bounded.run(b"hhhh").unwrap(), b"hhhh");
    assert_eq!(bounded.run(b"hhhhh"), Err(Error::ReplyLimit));
    bounded.launcher = "/does-not-exist".into();
    assert_eq!(bounded.run(&vec![0; 4097]), Err(Error::RequestLimit));
    assert_eq!(bounded.run(b"h"), Err(Error::Unavailable));
}

#[test]
fn exit_crash_timeout_and_descendant_cleanup() {
    let _serial = SERIAL.lock().unwrap();
    let runner = runner(Duration::from_millis(100));
    assert!(runner.run(b"e").is_err());
    assert!(runner.run(b"c").is_err());
    let start = Instant::now();
    assert_eq!(runner.run(b"t"), Err(Error::Deadline));
    assert!(start.elapsed() < Duration::from_secs(2));
    let start = Instant::now();
    let reply = runner.run(b"d").unwrap();
    let pid = i32::from_be_bytes(reply.try_into().unwrap());
    assert_eq!(unsafe { libc::kill(pid, 0) }, -1);
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::ESRCH)
    );
    assert!(start.elapsed() < Duration::from_secs(2));
}

#[test]
fn notification_authority_is_denied_and_supervisor_reaps_descendants() {
    let _serial = SERIAL.lock().unwrap();
    let reply = runner(Duration::from_secs(2)).run(b"a").unwrap();
    let pid = i32::from_be_bytes(reply.try_into().unwrap());
    assert_eq!(unsafe { libc::kill(pid, 0) }, -1);
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::ESRCH)
    );
}

#[test]
fn cancellation_before_spawn_and_during_exchange_suppresses_reply() {
    let _serial = SERIAL.lock().unwrap();
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };
    let mut unavailable = runner(Duration::from_secs(2));
    unavailable.launcher = "/does-not-exist".into();
    assert_eq!(
        unavailable.run_cancellable(b"h", &AtomicBool::new(true)),
        Err(Error::Cancelled)
    );
    let cancelled = Arc::new(AtomicBool::new(false));
    let signal = cancelled.clone();
    let thread = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(30));
        signal.store(true, Ordering::Release);
    });
    let start = Instant::now();
    assert_eq!(
        runner(Duration::from_secs(2)).run_cancellable(b"t", &cancelled),
        Err(Error::Cancelled)
    );
    thread.join().unwrap();
    assert!(start.elapsed() < Duration::from_secs(1));
}

#[test]
fn shared_helper_slot_is_held_through_cancellation_cleanup() {
    let _serial = SERIAL.lock().unwrap();
    use std::sync::Arc;
    let first = runner(Duration::from_secs(2));
    let second = runner(Duration::from_secs(2));
    let cancelled = Arc::new(AtomicBool::new(false));
    let flag = cancelled.clone();
    let marker = binaries().1.with_file_name("shared-slot-ready");
    let mut request = b"t".to_vec();
    request.extend_from_slice(marker.as_os_str().as_encoded_bytes());
    let job = std::thread::spawn(move || first.run_cancellable(&request, &flag));
    let deadline = Instant::now() + Duration::from_secs(1);
    while !marker.exists() {
        assert!(Instant::now() < deadline);
        std::thread::yield_now();
    }
    assert!(ACTIVE_HELPER.load(Ordering::Acquire));
    assert_eq!(second.run(b"h"), Err(Error::Unavailable));
    cancelled.store(true, Ordering::Release);
    assert_eq!(job.join().unwrap(), Err(Error::Cancelled));
    assert!(!ACTIVE_HELPER.load(Ordering::Acquire));
    assert_eq!(second.run(b"h").unwrap(), b"h");
    std::fs::remove_file(marker).unwrap();
}

#[test]
fn uncertain_supervisor_exits_quarantine_the_actual_helper_slot() {
    const CHILD: &str = "TEEPORT_TEST_UNCERTAIN_HELPER_CLEANUP_CHILD";
    let Some(mode) = std::env::var_os(CHILD) else {
        let test = std::thread::current().name().unwrap().to_owned();
        for mode in ["u", "v"] {
            assert!(Command::new(std::env::current_exe().unwrap())
                .args(["--exact", &test, "--nocapture"])
                .env(CHILD, mode)
                .status()
                .unwrap()
                .success());
        }
        return;
    };
    let _serial = SERIAL.lock().unwrap();
    let runner = runner(Duration::from_secs(2));
    let request = mode.as_encoded_bytes();
    let result = runner.run(request);
    assert_eq!(
        result,
        Err(if request == b"u" {
            Error::ChildFailed
        } else {
            Error::Protocol
        })
    );
    assert!(ACTIVE_HELPER.load(Ordering::Acquire));
    assert_eq!(runner.run(b"h"), Err(Error::Unavailable));
}
