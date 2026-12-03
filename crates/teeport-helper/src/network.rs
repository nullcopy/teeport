//! Irreversible process-local network denial for offline verifier workers.
use super::Error;

/// Install before reading input or creating a runtime. Inherited by all worker
/// threads/children. Private stdin/stdout pipes do not need network syscalls.
pub fn deny_network() -> Result<(), Error> {
    #[cfg(not(target_arch = "x86_64"))]
    return Err(Error::Configuration);
    #[cfg(target_arch = "x86_64")]
    {
        fn stmt(code: u16, k: u32) -> libc::sock_filter {
            libc::sock_filter {
                code,
                jt: 0,
                jf: 0,
                k,
            }
        }
        let load = (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16;
        let ret = (libc::BPF_RET | libc::BPF_K) as u16;
        let jump = |k, jt, jf| libc::sock_filter {
            code: (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16,
            k,
            jt,
            jf,
        };
        let mut filter = vec![
            stmt(load, 4),
            jump(0xc000003e, 1, 0),
            stmt(ret, libc::SECCOMP_RET_KILL_PROCESS),
            stmt(load, 0),
            libc::sock_filter {
                code: (libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K) as u16,
                k: 0x40000000,
                jt: 0,
                jf: 1,
            },
            stmt(ret, libc::SECCOMP_RET_KILL_PROCESS),
        ];
        for call in [
            libc::SYS_socket,
            libc::SYS_socketpair,
            libc::SYS_connect,
            libc::SYS_bind,
            libc::SYS_listen,
            libc::SYS_accept,
            libc::SYS_accept4,
            libc::SYS_sendto,
            libc::SYS_recvfrom,
            libc::SYS_sendmsg,
            libc::SYS_recvmsg,
            libc::SYS_sendmmsg,
            libc::SYS_recvmmsg,
            libc::SYS_shutdown,
            libc::SYS_io_uring_setup,
            libc::SYS_io_uring_enter,
            libc::SYS_io_uring_register,
        ] {
            filter.push(jump(call as u32, 0, 1));
            filter.push(stmt(ret, libc::SECCOMP_RET_ERRNO | libc::EPERM as u32));
        }
        filter.push(stmt(ret, libc::SECCOMP_RET_ALLOW));
        let program = libc::sock_fprog {
            len: filter.len() as u16,
            filter: filter.as_mut_ptr(),
        };
        // SAFETY: initialized scalar prctl inputs and a live bounded BPF program.
        if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0
            || unsafe { libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER, &program) }
                != 0
        {
            return Err(Error::Unavailable);
        }
        Ok(())
    }
}

/// Bound the one globally reserved production boot worker before any input.
pub fn bound_boot_worker() -> Result<(), Error> {
    deny_network()?;
    let limit = libc::rlimit {
        rlim_cur: 1024 * 1024 * 1024,
        rlim_max: 1024 * 1024 * 1024,
    };
    // SAFETY: initialized rlimit, tightening only the current process.
    if unsafe { libc::setrlimit(libc::RLIMIT_AS, &limit) } != 0 {
        return Err(Error::Unavailable);
    }
    Ok(())
}
