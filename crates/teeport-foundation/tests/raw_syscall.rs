#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use std::process::Command;

use teeport_foundation::clock::{query_kernel_clock, sample_clock, ClockError};

// Filters affect only a freshly spawned test process, not the parent or host.
fn deny_syscall(number: libc::c_long) {
    let filter = [
        libc::sock_filter {
            code: (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16,
            jt: 0,
            jf: 0,
            k: 0, // seccomp_data.nr
        },
        libc::sock_filter {
            code: (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16,
            jt: 0,
            jf: 1,
            k: number as u32,
        },
        libc::sock_filter {
            code: (libc::BPF_RET | libc::BPF_K) as u16,
            jt: 0,
            jf: 0,
            k: libc::SECCOMP_RET_ERRNO | libc::EPERM as u32,
        },
        libc::sock_filter {
            code: (libc::BPF_RET | libc::BPF_K) as u16,
            jt: 0,
            jf: 0,
            k: libc::SECCOMP_RET_ALLOW,
        },
    ];
    let program = libc::sock_fprog {
        len: filter.len() as u16,
        filter: filter.as_ptr() as *mut libc::sock_filter,
    };
    // SAFETY: the program and filter are valid and live through the calls.
    // NO_NEW_PRIVS and the filter restrict this child process only.
    unsafe {
        assert_eq!(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), 0);
        assert_eq!(
            libc::prctl(
                libc::PR_SET_SECCOMP,
                libc::SECCOMP_MODE_FILTER,
                &program as *const libc::sock_fprog,
                0,
                0,
            ),
            0
        );
    }
}

fn child_process(test_name: &str) -> bool {
    if std::env::var_os("TEEPORT_CLOCK_TEST_CHILD").is_some() {
        return true;
    }
    let status = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test_name, "--nocapture"])
        .env("TEEPORT_CLOCK_TEST_CHILD", "1")
        .status()
        .unwrap();
    assert!(status.success());
    false
}

#[test]
fn clock_adjtime_denial_does_not_block_raw_adjtimex() {
    if !child_process("clock_adjtime_denial_does_not_block_raw_adjtimex") {
        return;
    }
    assert!(query_kernel_clock().is_ok());
    deny_syscall(libc::SYS_clock_adjtime);
    // This is also a read-only query. It demonstrates that the denied wrapper's
    // syscall path cannot masquerade as a successful raw adjtimex query.
    let mut query: libc::timex = unsafe { std::mem::zeroed() };
    query.modes = 0;
    // SAFETY: the timex is initialized and modes=0 never changes the clock.
    let result = unsafe {
        libc::syscall(
            libc::SYS_clock_adjtime,
            libc::CLOCK_REALTIME,
            &mut query as *mut libc::timex,
        )
    };
    assert_eq!(result, -1);
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EPERM)
    );
    // TIME_ERROR/unsynchronized state is returned as data and rejected by assess.
    assert!(query_kernel_clock().is_ok());
    let sample = sample_clock().unwrap();
    if sample.kernel.state == i64::from(libc::TIME_ERROR) {
        assert_eq!(sample.assess(None), Err(ClockError::StateUntrusted));
    } else if sample.kernel.flags & (libc::STA_UNSYNC | libc::STA_CLOCKERR) != 0 {
        assert_eq!(sample.assess(None), Err(ClockError::StatusUntrusted));
    }
}

#[test]
fn raw_adjtimex_denial_fails_without_wall_clock_fallback() {
    if !child_process("raw_adjtimex_denial_fails_without_wall_clock_fallback") {
        return;
    }
    deny_syscall(libc::SYS_adjtimex);
    assert_eq!(query_kernel_clock(), Err(ClockError::QueryFailed));
    assert_eq!(sample_clock(), Err(ClockError::QueryFailed));
}
