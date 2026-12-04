//! Actual-executable fault injection. The filter is installed only in children.

use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};

#[derive(Clone, Copy, Debug)]
enum Fault {
    SetDumpDenied,
    SetDumpNoop,
    GetDumpDenied,
    SetCoreDenied,
    GetCoreDenied,
}

fn statement(code: u16, k: u32) -> libc::sock_filter {
    libc::sock_filter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}
fn equal(k: u32, jt: u8, jf: u8) -> libc::sock_filter {
    libc::sock_filter {
        code: (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16,
        jt,
        jf,
        k,
    }
}

fn filter(fault: Fault) -> Vec<libc::sock_filter> {
    let load = (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16;
    let ret = (libc::BPF_RET | libc::BPF_K) as u16;
    let deny = libc::SECCOMP_RET_ERRNO | libc::EPERM as u32;
    let mut rules = vec![
        statement(load, 4),
        equal(0xc000003e, 1, 0),
        statement(ret, libc::SECCOMP_RET_KILL_PROCESS),
    ];
    let mut selected = |syscall, offset, value, result| {
        rules.extend([
            statement(load, 0),
            equal(syscall, 0, 3),
            statement(load, offset),
            equal(value, 0, 1),
            statement(ret, result),
        ]);
    };
    match fault {
        Fault::SetDumpDenied | Fault::SetDumpNoop => selected(
            libc::SYS_prctl as u32,
            16,
            libc::PR_SET_DUMPABLE as u32,
            if matches!(fault, Fault::SetDumpNoop) {
                libc::SECCOMP_RET_ERRNO
            } else {
                deny
            },
        ),
        Fault::GetDumpDenied => selected(
            libc::SYS_prctl as u32,
            16,
            libc::PR_GET_DUMPABLE as u32,
            deny,
        ),
        Fault::SetCoreDenied => {
            selected(libc::SYS_setrlimit as u32, 16, libc::RLIMIT_CORE, deny);
            selected(libc::SYS_prlimit64 as u32, 24, libc::RLIMIT_CORE, deny);
        }
        Fault::GetCoreDenied => {
            selected(libc::SYS_getrlimit as u32, 16, libc::RLIMIT_CORE, deny);
            rules.extend([
                statement(load, 0),
                equal(libc::SYS_prlimit64 as u32, 0, 7),
                statement(load, 24), // resource
                equal(libc::RLIMIT_CORE, 0, 5),
                statement(load, 32), // new_limit pointer, low word
                equal(0, 0, 3),
                statement(load, 36), // new_limit pointer, high word
                equal(0, 0, 1),
                statement(ret, deny),
            ]);
        }
    }
    rules.push(statement(ret, libc::SECCOMP_RET_ALLOW));
    rules
}

pub fn assert_hardening_failures(binary: &str, args: &[&str], stderr: &[u8]) {
    for fault in [
        Fault::SetDumpDenied,
        Fault::SetDumpNoop,
        Fault::GetDumpDenied,
        Fault::SetCoreDenied,
        Fault::GetCoreDenied,
    ] {
        let mut rules = filter(fault);
        let mut command = Command::new(binary);
        command
            .args(args)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        // SAFETY: only scalar syscalls and preallocated BPF storage are used
        // between fork and exec. No parent state or host settings are changed.
        unsafe {
            command.pre_exec(move || {
                if libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0
                    || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
                {
                    return Err(std::io::Error::last_os_error());
                }
                let program = libc::sock_fprog {
                    len: rules.len() as u16,
                    filter: rules.as_mut_ptr(),
                };
                if libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER, &program) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let output = command.output().unwrap();
        assert_eq!(
            output.status.code(),
            Some(teeport_helper::HARDENING_FAILURE_EXIT),
            "{fault:?}"
        );
        assert!(output.stdout.is_empty(), "{fault:?}");
        assert_eq!(output.stderr, stderr, "{fault:?}");
    }
}
