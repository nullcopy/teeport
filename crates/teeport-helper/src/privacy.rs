//! Process-local protections installed by each executable before input handling.

use super::Error;

pub const HARDENING_FAILURE_EXIT: i32 = 78;

/// Disable process dumps and verify both the kernel dumpability flag and soft/
/// hard core limits. Exec callers must also invoke this inside the new image.
/// No host-wide settings, filesystem permissions or policy state are changed.
pub fn harden_process() -> Result<(), Error> {
    // SAFETY: scalar process-local prctl operations, with no pointer arguments.
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0
        || unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) } != 0
    {
        return Err(Error::Unavailable);
    }
    let limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: initialized limit, changing only this process.
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) } != 0 {
        return Err(Error::Unavailable);
    }
    let mut actual = std::mem::MaybeUninit::<libc::rlimit>::uninit();
    // SAFETY: writable rlimit storage, read only after a successful syscall.
    if unsafe { libc::getrlimit(libc::RLIMIT_CORE, actual.as_mut_ptr()) } != 0 {
        return Err(Error::Unavailable);
    }
    // SAFETY: getrlimit succeeded and initialized the complete value.
    let actual = unsafe { actual.assume_init() };
    if actual.rlim_cur != 0 || actual.rlim_max != 0 {
        return Err(Error::Unavailable);
    }
    Ok(())
}
