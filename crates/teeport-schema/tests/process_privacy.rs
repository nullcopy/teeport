#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

#[path = "../../teeport-helper/tests/support/process_privacy.rs"]
mod support;

#[test]
fn actual_schema_executable_hardens_after_exec_before_arguments_or_frames() {
    support::assert_hardening_failures(
        env!("CARGO_BIN_EXE_teeport-schema-worker"),
        &["public-synthetic-unread-argument"],
        b"",
    );
}

#[test]
fn live_post_exec_schema_has_root_owned_sensitive_proc_entries_and_zero_core_limits() {
    use std::os::unix::{fs::MetadataExt, process::CommandExt};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    struct Child(std::process::Child);
    impl Drop for Child {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let mut command = Command::new(env!("CARGO_BIN_EXE_teeport-schema-worker"));
    command
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // SAFETY: one scalar syscall in the forked child before exec. Exec resets
    // dumpability; the worker must independently re-establish the protection.
    unsafe {
        command.pre_exec(|| {
            if libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = Child(command.spawn().unwrap());
    let process = std::path::PathBuf::from(format!("/proc/{}", child.0.id()));
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        assert!(
            child.0.try_wait().unwrap().is_none(),
            "worker exited before input"
        );
        let protected = std::fs::metadata(process.join("environ")).unwrap().uid() == 0;
        let limits = std::fs::read_to_string(process.join("limits")).unwrap();
        let core_zero = limits
            .lines()
            .find(|line| line.starts_with("Max core file size"))
            .is_some_and(|line| {
                let words: Vec<_> = line.split_whitespace().collect();
                words.get(4) == Some(&"0") && words.get(5) == Some(&"0")
            });
        if protected && core_zero {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "post-exec process protections absent"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    if unsafe { libc::geteuid() } != 0 {
        assert_eq!(
            std::fs::read(process.join("environ")).unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied,
        );
    }
    // No request frame or secret input was supplied while observing protection.
    drop(child.0.stdin.take());
}
