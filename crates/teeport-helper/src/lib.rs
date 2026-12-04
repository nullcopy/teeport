//! Linux one-shot transport, not an attestation verifier.
//!
//! Deployment must put the runner in a dedicated no-network, read-only systemd
//! cgroup. See QUALIFICATION.md. Successful transport conveys no authenticated
//! claims and cannot construct an admission.
#![cfg(target_os = "linux")]
mod privacy;
pub use privacy::{harden_process, HARDENING_FAILURE_EXIT};
#[allow(dead_code)]
mod network;
#[allow(unused_imports)]
pub use network::{bound_boot_worker, deny_network};

use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

static ACTIVE_HELPER: AtomicBool = AtomicBool::new(false);
pub struct HelperSlot(std::sync::Arc<AtomicBool>);
impl HelperSlot {
    /// Reserve the process-wide worker budget through confirmed child cleanup.
    /// This is resource accounting, never evidence or admission authority.
    pub fn acquire() -> Result<Self, Error> {
        ACTIVE_HELPER
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| Self(std::sync::Arc::new(AtomicBool::new(true))))
            .map_err(|_| Error::Unavailable)
    }
    /// Uncertain cleanup permanently retains the reservation until process exit.
    pub fn retain_on_uncertain_cleanup(&self) {
        self.0.store(false, Ordering::Release);
    }
}
impl Drop for HelperSlot {
    fn drop(&mut self) {
        if std::sync::Arc::strong_count(&self.0) == 1 && self.0.load(Ordering::Acquire) {
            ACTIVE_HELPER.store(false, Ordering::Release);
        }
    }
}

pub const MAX_REQUEST_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_REPLY_BYTES: usize = 1024 * 1024;
pub const MAX_TIME: Duration = Duration::from_secs(30);
/// Trusted launchers reserve this exit for unconfirmed whole-tree cleanup.
pub const UNCERTAIN_CLEANUP_EXIT_CODE: i32 = 125;

/// Fixed errors never include OS diagnostics, input, paths or child output.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Configuration,
    RequestLimit,
    Unavailable,
    Deadline,
    Protocol,
    ReplyLimit,
    ChildFailed,
    Cancelled,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Configuration => "helper_configuration",
            Self::RequestLimit => "helper_request_limit",
            Self::Unavailable => "helper_unavailable",
            Self::Deadline => "helper_deadline",
            Self::Protocol => "helper_protocol",
            Self::ReplyLimit => "helper_reply_limit",
            Self::ChildFailed => "helper_child_failed",
            Self::Cancelled => "helper_cancelled",
        })
    }
}
impl std::error::Error for Error {}

#[derive(Clone, Copy)]
pub struct Limits {
    pub request_bytes: usize,
    pub reply_bytes: usize,
    pub time: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            request_bytes: MAX_REQUEST_BYTES,
            reply_bytes: MAX_REPLY_BYTES,
            time: MAX_TIME,
        }
    }
}

/// Immutable launch inputs. There are no caller-controlled arguments or env.
pub struct Runner {
    launcher: PathBuf,
    worker: PathBuf,
    config: Option<PathBuf>,
    limits: Limits,
}

fn store_path(path: &Path) -> bool {
    if path
        .components()
        .any(|c| !matches!(c, Component::RootDir | Component::Normal(_)))
    {
        return false;
    }
    let Some(text) = path.to_str() else {
        return false;
    };
    let Some(rest) = text.strip_prefix("/nix/store/") else {
        return false;
    };
    let item = rest.split('/').next().unwrap_or("");
    item.len() > 33
        && item.as_bytes()[32] == b'-'
        && item[..32]
            .bytes()
            .all(|b| b"0123456789abcdfghijklmnpqrsvwxyz".contains(&b))
}

fn immutable_file(path: PathBuf, executable: bool) -> Result<PathBuf, Error> {
    if !store_path(&path) {
        return Err(Error::Configuration);
    }
    let resolved = path.canonicalize().map_err(|_| Error::Configuration)?;
    let metadata = resolved.metadata().map_err(|_| Error::Configuration)?;
    let mode = metadata.permissions().mode();
    if !store_path(&resolved)
        || !metadata.is_file()
        || metadata.uid() != 0
        || mode & 0o222 != 0
        || (executable && mode & 0o111 == 0)
    {
        return Err(Error::Configuration);
    }
    Ok(resolved)
}

impl Runner {
    /// Paths and canonical referents must be root-owned, non-writable Nix store
    /// files. Deployment must also provide a trusted read-only Nix store.
    pub fn new(
        launcher: PathBuf,
        worker: PathBuf,
        config: PathBuf,
        limits: Limits,
    ) -> Result<Self, Error> {
        if ![&launcher, &worker, &config]
            .into_iter()
            .all(|p| store_path(p))
            || limits.request_bytes == 0
            || limits.request_bytes > MAX_REQUEST_BYTES
            || limits.reply_bytes == 0
            || limits.reply_bytes > MAX_REPLY_BYTES
            || limits.time.is_zero()
            || limits.time > MAX_TIME
        {
            return Err(Error::Configuration);
        }
        Ok(Self {
            launcher: immutable_file(launcher, true)?,
            worker: immutable_file(worker, true)?,
            config: Some(immutable_file(config, false)?),
            limits,
        })
    }

    pub fn for_worker(launcher: PathBuf, worker: PathBuf, limits: Limits) -> Result<Self, Error> {
        let mut runner = Self::new(launcher, worker.clone(), worker, limits)?;
        runner.config = None;
        Ok(runner)
    }

    /// Write exactly one u32-BE length-prefixed request, close its pipe, read
    /// exactly one frame and require EOF and a successful child exit.
    ///
    /// The returned bytes are untrusted: a versioned wrapper must independently
    /// check strict types, duplicates and the entire request/claim context.
    pub fn run(&self, request: &[u8]) -> Result<Vec<u8>, Error> {
        self.run_inner(request, None)
    }

    /// A cancellation signal is checked before spawn, during both pipe
    /// directions and before accepting a completed reply. Cleanup precedes return.
    /// Use a request-local flag that remains set once cancellation is requested.
    pub fn run_cancellable(
        &self,
        request: &[u8],
        cancelled: &AtomicBool,
    ) -> Result<Vec<u8>, Error> {
        self.run_inner(request, Some(cancelled))
    }

    fn run_inner(&self, request: &[u8], cancelled: Option<&AtomicBool>) -> Result<Vec<u8>, Error> {
        if request.is_empty() || request.len() > self.limits.request_bytes {
            return Err(Error::RequestLimit);
        }
        let check_cancelled = || {
            if cancelled.is_some_and(|flag| flag.load(Ordering::Acquire)) {
                Err(Error::Cancelled)
            } else {
                Ok(())
            }
        };
        check_cancelled()?;
        // One actual slot is shared by schema, full-boot and GPU workers. Child
        // cleanup guards are created after this guard and drop before it.
        let slot = HelperSlot::acquire()?;
        let deadline = Instant::now() + self.limits.time;
        let mut command = Command::new(&self.launcher);
        command.arg(&self.worker);
        if let Some(config) = &self.config {
            command.arg(config);
        }
        let child = command
            .current_dir("/")
            .env_clear()
            .env("LANG", "C")
            .env("TZ", "UTC")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
            .map_err(|_| Error::Unavailable)?;
        let mut child = Guard(child, false, HelperSlot(slot.0.clone()));
        let input = child.0.stdin.take().ok_or(Error::Unavailable)?;
        let mut output = child.0.stdout.take().ok_or(Error::Unavailable)?;
        nonblocking(input.as_raw_fd())?;
        nonblocking(output.as_raw_fd())?;
        let mut header = Vec::with_capacity(4);
        let mut reply = Vec::new();
        let mut expected = None;
        let mut written = 0;
        let prefix = (request.len() as u32).to_be_bytes();
        // Pump both directions: a worker writing early cannot deadlock input.
        let mut input = Some(input);
        let mut eof = false;
        loop {
            check_cancelled()?;
            if Instant::now() >= deadline {
                return Err(Error::Deadline);
            }
            if let Some(writer) = input.as_mut() {
                let bytes = if written < 4 {
                    &prefix[written..]
                } else {
                    &request[written - 4..]
                };
                match writer.write(bytes) {
                    Ok(0) => return Err(Error::Protocol),
                    Ok(n) => written += n,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => return Err(Error::Protocol),
                }
                if written == request.len() + 4 {
                    input = None;
                }
            }
            read_available(
                &mut output,
                &mut header,
                &mut reply,
                &mut expected,
                &mut eof,
                self.limits.reply_bytes,
            )?;
            if eof {
                if input.is_some() || expected != Some(reply.len()) {
                    return Err(Error::Protocol);
                }
                loop {
                    check_cancelled()?;
                    if Instant::now() >= deadline {
                        return Err(Error::Deadline);
                    }
                    match child.0.try_wait() {
                        Ok(Some(status)) => {
                            if status.code().is_none()
                                || status.code() == Some(UNCERTAIN_CLEANUP_EXIT_CODE)
                            {
                                child.2.retain_on_uncertain_cleanup();
                            }
                            child.1 = true;
                            check_cancelled()?;
                            return if status.success() {
                                Ok(reply)
                            } else {
                                Err(Error::ChildFailed)
                            };
                        }
                        Ok(None) => pause(deadline),
                        Err(_) => return Err(Error::Unavailable),
                    }
                }
            }
            pause(deadline);
        }
    }
}

fn nonblocking(fd: libc::c_int) -> Result<(), Error> {
    // SAFETY: fcntl operates on a live owned pipe descriptor.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(Error::Unavailable);
    }
    Ok(())
}

fn read_available(
    output: &mut impl Read,
    header: &mut Vec<u8>,
    reply: &mut Vec<u8>,
    expected: &mut Option<usize>,
    eof: &mut bool,
    limit: usize,
) -> Result<(), Error> {
    let mut buffer = [0; 8192];
    // One bounded read per iteration also bounds work under a flooding child.
    let n = match output.read(&mut buffer) {
        Ok(0) => {
            *eof = true;
            return Ok(());
        }
        Ok(n) => n,
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
            ) =>
        {
            return Ok(())
        }
        Err(_) => return Err(Error::Protocol),
    };
    for &byte in &buffer[..n] {
        if header.len() < 4 {
            header.push(byte);
            if header.len() == 4 {
                let size = u32::from_be_bytes(header[..].try_into().map_err(|_| Error::Protocol)?)
                    as usize;
                if size == 0 {
                    return Err(Error::Protocol);
                }
                if size > limit {
                    return Err(Error::ReplyLimit);
                }
                *expected = Some(size);
            }
        } else if reply.len() < expected.ok_or(Error::Protocol)? {
            reply.push(byte);
        } else {
            return Err(Error::Protocol);
        }
    }
    Ok(())
}

fn pause(deadline: Instant) {
    std::thread::sleep(
        Duration::from_millis(1).min(deadline.saturating_duration_since(Instant::now())),
    );
}

struct Guard(Child, bool, HelperSlot);
impl Drop for Guard {
    fn drop(&mut self) {
        if self.1 {
            return;
        }
        // Ask the trusted supervisor to kill and reap its descendant tree.
        unsafe {
            libc::kill(self.0.id() as libc::pid_t, libc::SIGTERM);
        }
        let end = Instant::now() + Duration::from_secs(1);
        loop {
            match self.0.try_wait() {
                Ok(Some(status)) => {
                    if status.code().is_none() || status.code() == Some(UNCERTAIN_CLEANUP_EXIT_CODE)
                    {
                        self.2.retain_on_uncertain_cleanup();
                    }
                    return;
                }
                Ok(None) if Instant::now() < end => std::thread::sleep(Duration::from_millis(1)),
                _ => break,
            }
        }
        // Cleanup is uncertain after losing the supervisor. Permanently retain
        // the global reservation; no later worker can evade the aggregate bound.
        self.2.retain_on_uncertain_cleanup();
        let _ = self.0.kill();
        let _ = self.0.wait();
        // A failed supervisor still requires systemd KillMode=control-group.
    }
}

#[cfg(test)]
mod tests;
