//! Root-only offline deployment updates. The daemon loader never calls this API.
use crate::{files, Error};
use std::{
    ffi::{CStr, CString},
    fs::File,
    io::{self, Write},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{ffi::OsStrExt, fs::MetadataExt},
    },
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
};
use teeport_foundation::{
    config::Config,
    policy::{FloorUpdate, PolicyFloorRecord, MAX_POLICY_BYTES},
};

const LOCK_NAME: &CStr = c".teeport-policy-floor.lock";
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UpdateMode {
    /// Only an explicitly requested root deployment operation may create state.
    Initialize,
    /// An absent record is a denial, not implicit initialization.
    Advance,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UpdateOutcome {
    Initialized,
    Advanced,
    Unchanged,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum UpdateError {
    #[error("policy_floor_root_required")]
    RootRequired,
    #[error("policy_config_invalid")]
    ConfigInvalid,
    #[error("{0}")]
    Rejected(Error),
    #[error("policy_floor_not_initialized")]
    NotInitialized,
    #[error("policy_floor_already_initialized")]
    AlreadyInitialized,
    #[error("policy_floor_update_failed")]
    Io,
    /// The atomic replacement happened, but durability could not be confirmed.
    /// Never restore an older epoch after this result.
    #[error("policy_floor_durability_uncertain")]
    DurabilityUncertain,
}

impl From<Error> for UpdateError {
    fn from(value: Error) -> Self {
        Self::Rejected(value)
    }
}

/// Validates administrator-owned public configuration/policy and updates only
/// the existing persistent parent directory. It performs no network operation,
/// clock override, evidence appraisal, inference or service management.
pub fn update_policy_floor(
    config_path: &Path,
    mode: UpdateMode,
) -> Result<UpdateOutcome, UpdateError> {
    update(config_path, mode, CommitFault::None)
}

fn require_root() -> Result<(), UpdateError> {
    // SAFETY: getuid/geteuid have no pointer arguments or side effects.
    if unsafe { libc::getuid() } != 0 || unsafe { libc::geteuid() } != 0 {
        return Err(UpdateError::RootRequired);
    }
    Ok(())
}

fn update(
    config_path: &Path,
    mode: UpdateMode,
    fault: CommitFault,
) -> Result<UpdateOutcome, UpdateError> {
    require_root()?;
    let config_bytes = files::read_trusted(config_path, false, MAX_POLICY_BYTES)?;
    let config = Config::parse(&config_bytes).map_err(|_| UpdateError::ConfigInvalid)?;
    let policy_bytes = files::read_trusted(&config.policy_file, false, MAX_POLICY_BYTES)?;
    let policy = files::production_snapshot(&policy_bytes, config.policy_sha256)?;
    if config
        .routes
        .iter()
        .any(|r| !policy.route_ids().any(|id| id == r.policy_route.as_str()))
    {
        return Err(UpdateError::ConfigInvalid);
    }
    let candidate = PolicyFloorRecord::new(policy.epoch(), config.policy_sha256)
        .map_err(|e| UpdateError::Rejected(e.into()))?;
    let path = &config.policy_epoch_floor_file;
    if !path.starts_with("/var/lib") || path == Path::new("/var/lib") {
        return Err(Error::FileUntrusted.into());
    }
    let parent = path.parent().ok_or(Error::FileUntrusted)?;
    let name = CString::new(path.file_name().ok_or(Error::FileUntrusted)?.as_bytes())
        .map_err(|_| Error::FileUntrusted)?;
    // Reserved names cannot alias the stable lock or a preparation file.
    if name.to_bytes().starts_with(b".teeport-policy-floor.") {
        return Err(Error::FileUntrusted.into());
    }
    let dir = files::open_trusted(parent, true, true)?;
    let lock = match open_at(
        &dir,
        LOCK_NAME,
        libc::O_RDWR | libc::O_CREAT | libc::O_EXCL,
        0o600,
    ) {
        Ok(file) => {
            // SAFETY: this is the new stable lock descriptor, not existing state.
            if unsafe { libc::fchmod(file.as_raw_fd(), 0o600) } != 0 {
                return Err(UpdateError::Io);
            }
            file
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            open_at(&dir, LOCK_NAME, libc::O_RDWR, 0).map_err(|_| Error::FileUntrusted)?
        }
        Err(_) => return Err(Error::FileUntrusted.into()),
    };
    files::trusted_metadata(&lock.metadata().map_err(|_| UpdateError::Io)?, false, true)?;
    let metadata = lock.metadata().map_err(|_| UpdateError::Io)?;
    if metadata.mode() & 0o7777 != 0o600 || metadata.nlink() != 1 {
        return Err(Error::FileUntrusted.into());
    }
    loop {
        // SAFETY: lock owns an open regular-file descriptor for this call.
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } == 0 {
            break;
        }
        if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return Err(UpdateError::Io);
        }
    }
    // The stable lock is never removed. Separate open descriptions serialize
    // threads and processes through the entire read/check/replace/fsync sequence.
    let existing = match open_at(&dir, &name, libc::O_RDONLY, 0) {
        Ok(file) => {
            files::trusted_metadata(&file.metadata().map_err(|_| UpdateError::Io)?, false, true)?;
            let bytes = files::read_bounded(file, 4096)?;
            Some(crate::decode::<PolicyFloorRecord>(&bytes)?)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(_) => return Err(Error::FileUntrusted.into()),
    };
    let outcome = match (mode, existing) {
        (UpdateMode::Initialize, Some(_)) => return Err(UpdateError::AlreadyInitialized),
        (UpdateMode::Advance, None) => return Err(UpdateError::NotInitialized),
        (UpdateMode::Initialize, None) => UpdateOutcome::Initialized,
        (UpdateMode::Advance, Some(current)) => {
            match current.check_update(&candidate).map_err(Error::from)? {
                FloorUpdate::Unchanged => {
                    let file =
                        open_at(&dir, &name, libc::O_RDONLY, 0).map_err(|_| UpdateError::Io)?;
                    let metadata = file.metadata().map_err(|_| UpdateError::Io)?;
                    files::trusted_metadata(&metadata, false, true)?;
                    // Publishing public read-only state does not change the
                    // accepted epoch/digest. Normalize permissions by exclusive
                    // preparation and replacement, never chmod an existing inode.
                    if metadata.mode() & 0o7777 != 0o444 {
                        replace_record(&dir, &name, &candidate, fault)?;
                        return Ok(UpdateOutcome::Unchanged);
                    }
                    // Retrying an uncertain commit confirms the installed
                    // record's durability without rewriting or lowering it.
                    file.sync_all()
                        .map_err(|_| UpdateError::DurabilityUncertain)?;
                    dir.sync_all()
                        .map_err(|_| UpdateError::DurabilityUncertain)?;
                    return Ok(UpdateOutcome::Unchanged);
                }
                FloorUpdate::Advance => UpdateOutcome::Advanced,
            }
        }
    };
    replace_record(&dir, &name, &candidate, fault)?;
    Ok(outcome)
}

fn open_at(dir: &File, name: &CStr, flags: i32, mode: libc::mode_t) -> io::Result<File> {
    // SAFETY: name is NUL terminated, dir remains open and mode is provided for
    // O_CREAT. NOFOLLOW/NONBLOCK prevent symlink following and FIFO blocking.
    let raw = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK,
            mode,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: openat returned a new descriptor owned solely by this scope.
    Ok(File::from(unsafe { OwnedFd::from_raw_fd(raw) }))
}

struct PreparedFile<'a> {
    dir: &'a File,
    name: CString,
    armed: bool,
}
impl Drop for PreparedFile<'_> {
    fn drop(&mut self) {
        if self.armed {
            // SAFETY: this exact private file was exclusively created by this
            // transaction in dir. No recursive or arbitrary path removal occurs.
            unsafe {
                libc::unlinkat(self.dir.as_raw_fd(), self.name.as_ptr(), 0);
            }
        }
    }
}

#[derive(Clone, Copy)]
enum CommitFault {
    None,
    #[cfg(test)]
    AfterWrite,
    #[cfg(test)]
    BeforeRename,
    #[cfg(test)]
    AfterRename,
}

fn replace_record(
    dir: &File,
    destination: &CStr,
    candidate: &PolicyFloorRecord,
    fault: CommitFault,
) -> Result<(), UpdateError> {
    let mut prepared = None;
    for _ in 0..32 {
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let name = CString::new(format!(
            ".teeport-policy-floor.{}.{}.tmp",
            std::process::id(),
            sequence
        ))
        .map_err(|_| UpdateError::Io)?;
        match open_at(
            dir,
            &name,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
            0o600,
        ) {
            Ok(file) => {
                prepared = Some((
                    PreparedFile {
                        dir,
                        name,
                        armed: true,
                    },
                    file,
                ));
                break;
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(_) => return Err(UpdateError::Io),
        }
    }
    let (mut temporary, mut file) = prepared.ok_or(UpdateError::Io)?;
    // SAFETY: file is this transaction's new regular-file descriptor. Force
    // private permissions even when the privileged operator has a strict umask.
    if unsafe { libc::fchmod(file.as_raw_fd(), 0o600) } != 0 {
        return Err(UpdateError::Io);
    }
    let metadata = file.metadata().map_err(|_| UpdateError::Io)?;
    files::trusted_metadata(&metadata, false, true)?;
    if metadata.mode() & 0o7777 != 0o600 || metadata.nlink() != 1 {
        return Err(Error::FileUntrusted.into());
    }
    let mut bytes = serde_json::to_vec(candidate).map_err(|_| UpdateError::Io)?;
    bytes.push(b'\n');
    file.write_all(&bytes).map_err(|_| UpdateError::Io)?;
    #[cfg(test)]
    if matches!(fault, CommitFault::AfterWrite) {
        return Err(UpdateError::Io);
    }
    if crate::decode::<PolicyFloorRecord>(&bytes)? != *candidate {
        return Err(Error::Invalid.into());
    }
    // SAFETY: this descriptor still identifies the exclusively created,
    // root-owned preparation file whose complete bytes were written and parsed.
    // The record is public deployment state; no writer permission is published.
    if unsafe { libc::fchmod(file.as_raw_fd(), 0o444) } != 0 {
        return Err(UpdateError::Io);
    }
    let metadata = file.metadata().map_err(|_| UpdateError::Io)?;
    files::trusted_metadata(&metadata, false, false)?;
    if metadata.mode() & 0o7777 != 0o444 || metadata.nlink() != 1 {
        return Err(Error::FileUntrusted.into());
    }
    file.sync_all().map_err(|_| UpdateError::Io)?;
    #[cfg(test)]
    if matches!(fault, CommitFault::BeforeRename) {
        return Err(UpdateError::Io);
    }
    // SAFETY: both names refer to the same checked, still-open directory. The
    // destination is replaced atomically while the stable exclusive lock is held.
    if unsafe {
        libc::renameat(
            dir.as_raw_fd(),
            temporary.name.as_ptr(),
            dir.as_raw_fd(),
            destination.as_ptr(),
        )
    } != 0
    {
        return Err(UpdateError::Io);
    }
    temporary.armed = false;
    #[cfg(test)]
    if matches!(fault, CommitFault::AfterRename) {
        return Err(UpdateError::DurabilityUncertain);
    }
    let _ = fault;
    dir.sync_all()
        .map_err(|_| UpdateError::DurabilityUncertain)?;
    Ok(())
}

#[cfg(test)]
#[path = "floor/privileged_tests.rs"]
mod privileged_tests;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unprivileged_updater_cannot_read_or_initialize_any_state() {
        // Root-only filesystem positives are separately ignored VM tests.
        if unsafe { libc::getuid() } != 0 || unsafe { libc::geteuid() } != 0 {
            assert_eq!(
                update_policy_floor(Path::new("/does-not-exist"), UpdateMode::Initialize),
                Err(UpdateError::RootRequired)
            );
            assert_eq!(
                update_policy_floor(Path::new("/does-not-exist"), UpdateMode::Advance),
                Err(UpdateError::RootRequired)
            );
        }
    }
}
