//! Single-threaded Linux supervisor. No request bytes are parsed here.
#![cfg(target_os = "linux")]

use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

static STOP: AtomicBool = AtomicBool::new(false);
extern "C" fn stop(_: libc::c_int) {
    STOP.store(true, Ordering::Relaxed);
}

fn main() {
    // No panic or OS diagnostic is permitted on the private protocol channel.
    std::panic::set_hook(Box::new(|_| {}));
    // A normal worker status is returned only after the tree has been reaped.
    // The reserved failure code cannot attest to that cleanup.
    std::process::exit(run().unwrap_or(teeport_helper::UNCERTAIN_CLEANUP_EXIT_CODE));
}

fn limit(resource: libc::__rlimit_resource_t, value: u64) -> Result<(), ()> {
    let limit = libc::rlimit {
        rlim_cur: value,
        rlim_max: value,
    };
    // SAFETY: initialized rlimit, only the current process is changed.
    if unsafe { libc::setrlimit(resource, &limit) } != 0 {
        return Err(());
    }
    Ok(())
}

fn run() -> Result<i32, ()> {
    // SAFETY: process-local mask, before forking or handling any input.
    unsafe {
        libc::umask(0o077);
    }
    let mut args = std::env::args_os().skip(1);
    let worker = args.next().ok_or(())?;
    let config = args.next();
    if args.next().is_some()
        || !std::path::Path::new(&worker).is_absolute()
        || config
            .as_ref()
            .is_some_and(|c| !std::path::Path::new(c).is_absolute())
    {
        return Err(());
    }
    // close_range must work: no fallback that silently leaves ambient FDs.
    // SAFETY: closing all descriptors above the three private standard streams.
    if unsafe { libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, 0u32) } != 0 {
        return Err(());
    }
    limit(libc::RLIMIT_CORE, 0)?;
    limit(libc::RLIMIT_AS, 1024 * 1024 * 1024)?;
    limit(libc::RLIMIT_CPU, 10)?;
    limit(libc::RLIMIT_FSIZE, 16 * 1024 * 1024)?;
    limit(libc::RLIMIT_NOFILE, 64)?;
    // NPROC is per real UID; systemd TasksMax is the per-invocation limit.
    limit(libc::RLIMIT_NPROC, 4096)?;
    // SAFETY: scalar prctl operations, no pointers.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0
        || unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) } != 0
        || unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0
    {
        return Err(());
    }
    // SAFETY: installed before forking, the handler only stores an atomic flag.
    unsafe {
        libc::signal(libc::SIGCHLD, libc::SIG_DFL);
        let mut mask: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut mask);
        if libc::sigprocmask(libc::SIG_SETMASK, &mask, std::ptr::null_mut()) != 0 {
            return Err(());
        }
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = stop as *const () as usize;
        libc::sigemptyset(&mut action.sa_mask);
        if libc::sigaction(libc::SIGTERM, &action, std::ptr::null_mut()) != 0 {
            return Err(());
        }
    }
    // This executable is single-threaded. No Rust Command::pre_exec hook and
    // no fork occur in the multithreaded caller.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(());
    }
    if pid == 0 {
        let result = worker_exec(worker, config);
        // Never unwind or flush inherited buffers after a failed exec.
        unsafe {
            libc::_exit(if result.is_err() { 126 } else { 125 });
        }
    }
    // Establish the group from both sides of fork, so cancellation cannot race
    // the child's group setup.
    unsafe {
        libc::setpgid(pid, pid);
    }
    // Close supervisor copies: only the worker owns the request/reply pipes.
    unsafe {
        libc::close(0);
        libc::close(1);
    }
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut result = None;
    let mut killing = false;
    loop {
        if !killing
            && (STOP.load(Ordering::Relaxed) || result.is_some() || Instant::now() >= deadline)
        {
            // Worker cannot change process group/session under its seccomp filter.
            unsafe {
                libc::kill(-pid, libc::SIGKILL);
            }
            killing = true;
        }
        let mut status = 0;
        let found = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) };
        if found == pid {
            result = Some(if libc::WIFEXITED(status) {
                libc::WEXITSTATUS(status)
            } else {
                124
            });
        } else if found < 0 {
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD) {
                return Ok(result.unwrap_or(124));
            }
            if std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
                return Err(());
            }
        } else if found == 0 {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

fn worker_exec(worker: std::ffi::OsString, config: Option<std::ffi::OsString>) -> Result<(), ()> {
    // SAFETY: this is the single-threaded post-fork child.
    if unsafe { libc::setpgid(0, 0) } != 0 {
        return Err(());
    }
    unsafe {
        libc::signal(libc::SIGTERM, libc::SIG_DFL);
    }
    deny_escape()?;
    let mut command = Command::new(worker);
    command.env_clear().env("LANG", "C").env("TZ", "UTC");
    if let Some(config) = config {
        command.env("TEEPORT_HELPER_CONFIG", config);
    }
    command
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::null());
    let _ = command.exec();
    Err(())
}

/// A small deny filter, not the no-network/filesystem sandbox. Disallow group
/// escape and attacks on the supervisor. It is inherited by all descendants.
fn deny_escape() -> Result<(), ()> {
    #[cfg(not(target_arch = "x86_64"))]
    return Err(());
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
        fn jump(k: u32, jt: u8, jf: u8) -> libc::sock_filter {
            libc::sock_filter {
                code: (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16,
                jt,
                jf,
                k,
            }
        }
        let load = (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16;
        let ret = (libc::BPF_RET | libc::BPF_K) as u16;
        let mut filter = vec![
            stmt(load, 4),          // seccomp_data.arch
            jump(0xc000003e, 1, 0), // AUDIT_ARCH_X86_64
            stmt(ret, libc::SECCOMP_RET_KILL_PROCESS),
            stmt(load, 0), // seccomp_data.nr
            // Reject x32 syscall numbers too.
            libc::sock_filter {
                code: (libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K) as u16,
                jt: 0,
                jf: 1,
                k: 0x40000000,
            },
            stmt(ret, libc::SECCOMP_RET_KILL_PROCESS),
        ];
        // clone3's flags are behind a pointer and cannot be inspected by classic
        // seccomp. ENOSYS permits libc's ordinary clone fallback for threads.
        filter.push(jump(libc::SYS_clone3 as u32, 0, 1));
        filter.push(stmt(ret, libc::SECCOMP_RET_ERRNO | libc::ENOSYS as u32));
        filter.push(jump(libc::SYS_clone as u32, 0, 4));
        filter.push(stmt(load, 16)); // low word of seccomp_data.args[0]
        filter.push(libc::sock_filter {
            code: (libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K) as u16,
            jt: 0,
            jf: 1,
            k: (libc::CLONE_NEWNS
                | libc::CLONE_NEWCGROUP
                | libc::CLONE_NEWUTS
                | libc::CLONE_NEWIPC
                | libc::CLONE_NEWUSER
                | libc::CLONE_NEWPID
                | libc::CLONE_NEWNET) as u32,
        });
        filter.push(stmt(ret, libc::SECCOMP_RET_ERRNO | libc::EPERM as u32));
        filter.push(stmt(load, 0));
        // File notification ownership is another signal authority. Prevent
        // asynchronous I/O notifications from targeting the supervisor.
        filter.push(jump(libc::SYS_fcntl as u32, 0, 12));
        filter.push(stmt(load, 24)); // seccomp_data.args[1]: command
                                     // Linux UAPI commands absent from the selected libc bindings.
        const F_SETOWN_EX: u32 = 15;
        const F_SETSIG: u32 = 10;
        for command in [libc::F_SETOWN as u32, F_SETOWN_EX, F_SETSIG] {
            filter.push(jump(command, 0, 1));
            filter.push(stmt(ret, libc::SECCOMP_RET_ERRNO | libc::EPERM as u32));
        }
        filter.push(jump(libc::F_SETFL as u32, 0, 3));
        filter.push(stmt(load, 32)); // seccomp_data.args[2]: flags
        filter.push(libc::sock_filter {
            code: (libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K) as u16,
            jt: 0,
            jf: 1,
            k: libc::O_ASYNC as u32,
        });
        filter.push(stmt(ret, libc::SECCOMP_RET_ERRNO | libc::EPERM as u32));
        filter.push(stmt(load, 0));
        for syscall in [
            libc::SYS_setsid,
            libc::SYS_setpgid,
            libc::SYS_kill,
            libc::SYS_tkill,
            libc::SYS_tgkill,
            libc::SYS_pidfd_send_signal,
            libc::SYS_ptrace,
            libc::SYS_process_vm_writev,
            libc::SYS_unshare,
            libc::SYS_setns,
            libc::SYS_rt_sigqueueinfo,
            libc::SYS_rt_tgsigqueueinfo,
            // ioctl notification-owner variants and asynchronous submission
            // interfaces cannot bypass the argument-checked fcntl boundary.
            libc::SYS_ioctl,
            libc::SYS_io_uring_setup,
            libc::SYS_io_uring_enter,
            libc::SYS_io_uring_register,
        ] {
            filter.push(jump(syscall as u32, 0, 1));
            filter.push(stmt(ret, libc::SECCOMP_RET_ERRNO | libc::EPERM as u32));
        }
        filter.push(stmt(ret, libc::SECCOMP_RET_ALLOW));
        let program = libc::sock_fprog {
            len: filter.len() as u16,
            filter: filter.as_mut_ptr(),
        };
        // SAFETY: live initialized BPF array, copied by the kernel.
        if unsafe { libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER, &program) } != 0 {
            return Err(());
        }
        Ok(())
    }
}
