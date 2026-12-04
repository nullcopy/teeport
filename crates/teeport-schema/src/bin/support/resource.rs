//! Hard per-process ceilings installed before reading untrusted input.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

pub const ALLOCATION_BYTES: usize = 64 * 1024 * 1024;
pub const ADDRESS_SPACE_BYTES: u64 = 256 * 1024 * 1024;
pub const CPU_SECONDS: u64 = 2;
static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);

pub struct BoundedAllocator;

fn charge(bytes: usize) {
    if ALLOCATIONS
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |old| {
            old.checked_add(bytes)
                .filter(|new| *new <= ALLOCATION_BYTES)
        })
        .is_err()
    {
        // No formatting, panic, allocator recursion, or partial success reply.
        unsafe { libc::_exit(70) }
    }
}

// The single-purpose worker never resets the counter or reuses a validator.
// Charge requested bytes cumulatively, including reallocations and cold statics.
unsafe impl GlobalAlloc for BoundedAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        charge(layout.size());
        System.alloc(layout)
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        charge(layout.size());
        System.alloc_zeroed(layout)
    }
    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        System.dealloc(pointer, layout);
    }
    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        charge(size);
        System.realloc(pointer, layout, size)
    }
}

pub fn allocated_bytes() -> usize {
    ALLOCATIONS.load(Ordering::Relaxed)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn confine() -> Result<(), ()> {
    teeport_helper::harden_process().map_err(|_| ())?;
    fn limit(resource: libc::__rlimit_resource_t, ceiling: u64) -> Result<(), ()> {
        let value = libc::rlimit {
            rlim_cur: ceiling,
            rlim_max: ceiling,
        };
        if unsafe { libc::setrlimit(resource, &value) } != 0 {
            return Err(());
        }
        Ok(())
    }
    limit(libc::RLIMIT_FSIZE, 0)?;
    limit(libc::RLIMIT_AS, ADDRESS_SPACE_BYTES)?;
    limit(libc::RLIMIT_CPU, CPU_SECONDS)?;
    limit(libc::RLIMIT_STACK, 8 * 1024 * 1024)?;
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(());
    }
    // A syscall allowlist denies file opens, network, exec, process/thread
    // creation, namespace changes, and time setters. No engine retrieval path
    // can escape this filter, including the built-in meta-schema cold path.
    let mut filter = Vec::new();
    let statement = |code, k| libc::sock_filter {
        code,
        jt: 0,
        jf: 0,
        k,
    };
    let jump = |k, jt, jf| libc::sock_filter {
        code: (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16,
        jt,
        jf,
        k,
    };
    let load = (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16;
    let ret = (libc::BPF_RET | libc::BPF_K) as u16;
    filter.push(statement(load, 4)); // seccomp_data.arch
    filter.push(jump(0xc000003e, 1, 0)); // AUDIT_ARCH_X86_64; x32 numbers deny below.
    filter.push(statement(ret, libc::SECCOMP_RET_KILL_PROCESS));
    filter.push(statement(load, 0)); // seccomp_data.nr
    for syscall in [
        libc::SYS_read,
        libc::SYS_write,
        libc::SYS_close,
        libc::SYS_brk,
        libc::SYS_mmap,
        libc::SYS_munmap,
        libc::SYS_mremap,
        libc::SYS_mprotect,
        libc::SYS_madvise,
        libc::SYS_futex,
        libc::SYS_rt_sigaction,
        libc::SYS_rt_sigprocmask,
        libc::SYS_rt_sigreturn,
        libc::SYS_sigaltstack,
        libc::SYS_getrandom,
        libc::SYS_clock_gettime,
        libc::SYS_getrusage,
        libc::SYS_getpid,
        libc::SYS_gettid,
        libc::SYS_sched_yield,
        libc::SYS_exit,
        libc::SYS_exit_group,
    ] {
        filter.push(jump(syscall as u32, 0, 1));
        filter.push(statement(ret, libc::SECCOMP_RET_ALLOW));
    }
    filter.push(statement(ret, libc::SECCOMP_RET_ERRNO | libc::EPERM as u32));
    let program = libc::sock_fprog {
        len: filter.len().try_into().map_err(|_| ())?,
        filter: filter.as_mut_ptr(),
    };
    if unsafe { libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER, &program) } != 0 {
        return Err(());
    }
    Ok(())
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
pub fn confine() -> Result<(), ()> {
    Err(())
}
