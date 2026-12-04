//! Private framed transport to a root-configured isolated worker socket unit.
use crate::{check_cancelled, Error, MAX_REPLY, PROCESSING_BUDGET};
use std::{
    io::{Read, Write},
    net::Shutdown,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{
            fs::{FileTypeExt, MetadataExt, PermissionsExt},
            net::UnixStream,
        },
    },
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

// The trusted socket unit has a <=10s wall deadline and <=2s kill/reap grace.
// Data arriving outside the broker's 10s clock envelope can never be accepted.
const CLEANUP_GRACE: Duration = Duration::from_secs(2);
pub(crate) struct SocketClient(PathBuf);
impl SocketClient {
    pub(crate) fn new(path: PathBuf) -> Result<Self, Error> {
        protected(&path)?;
        Ok(Self(path))
    }
    pub(crate) fn run(&self, request: &[u8], cancelled: &AtomicBool) -> Result<Vec<u8>, Error> {
        check_cancelled(cancelled)?;
        protected(&self.0)?;
        let end = Instant::now() + PROCESSING_BUDGET + CLEANUP_GRACE;
        // SAFETY: fixed Linux AF_UNIX arguments; successful fd is immediately owned.
        let fd = unsafe {
            libc::socket(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                0,
            )
        };
        if fd < 0 {
            return Err(Error::Unavailable);
        }
        // SAFETY: the syscall returned a new, uniquely owned descriptor.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        // SAFETY: zero is valid for all sockaddr_un fields.
        let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        address.sun_family = libc::AF_UNIX as libc::sa_family_t;
        let bytes = self.0.as_os_str().as_encoded_bytes();
        if bytes.len() >= address.sun_path.len() {
            return Err(Error::Configuration);
        }
        for (out, byte) in address.sun_path.iter_mut().zip(bytes) {
            *out = *byte as libc::c_char;
        }
        // SAFETY: the initialized sockaddr lives through the call, with no abstract name.
        let connected = unsafe {
            libc::connect(
                fd.as_raw_fd(),
                (&address as *const libc::sockaddr_un).cast(),
                std::mem::size_of_val(&address) as libc::socklen_t,
            )
        };
        if connected != 0 {
            if std::io::Error::last_os_error().raw_os_error() != Some(libc::EINPROGRESS) {
                return Err(Error::Unavailable);
            }
            ready(fd.as_raw_fd(), libc::POLLOUT, end)?;
            let mut error: libc::c_int = 0;
            let mut length = std::mem::size_of_val(&error) as libc::socklen_t;
            // SAFETY: valid writable scalar storage and its actual size.
            if unsafe {
                libc::getsockopt(
                    fd.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_ERROR,
                    (&mut error as *mut libc::c_int).cast(),
                    &mut length,
                )
            } != 0
                || error != 0
            {
                return Err(Error::Unavailable);
            }
        }
        let stream = UnixStream::from(fd);
        // The socket-activated listening endpoint belongs to systemd/root.
        // Worker identity/configuration is supplied only by that trusted unit.
        let mut peer: libc::ucred = unsafe { std::mem::zeroed() };
        let mut length = std::mem::size_of_val(&peer) as libc::socklen_t;
        // SAFETY: valid descriptor and initialized writable credential structure.
        if unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut peer as *mut libc::ucred).cast(),
                &mut length,
            )
        } != 0
            || length as usize != std::mem::size_of_val(&peer)
            || peer.uid != 0
        {
            return Err(Error::Configuration);
        }
        exchange(stream, request, cancelled, end)
    }
}
fn protected(path: &Path) -> Result<(), Error> {
    if !path.starts_with("/run/teeport-workers")
        || path.as_os_str().len() >= 108
        || path.canonicalize().map_err(|_| Error::Configuration)? != path
    {
        return Err(Error::Configuration);
    }
    let metadata = path.symlink_metadata().map_err(|_| Error::Configuration)?;
    if !metadata.file_type().is_socket()
        || metadata.uid() != 0
        || metadata.permissions().mode() & 0o007 != 0
    {
        return Err(Error::Configuration);
    }
    for parent in path.ancestors().skip(1) {
        let metadata = parent
            .symlink_metadata()
            .map_err(|_| Error::Configuration)?;
        if !metadata.is_dir() || metadata.uid() != 0 || metadata.permissions().mode() & 0o022 != 0 {
            return Err(Error::Configuration);
        }
    }
    Ok(())
}
fn ready(fd: libc::c_int, events: libc::c_short, end: Instant) -> Result<(), Error> {
    loop {
        if Instant::now() >= end {
            return Err(Error::Unavailable);
        }
        let mut descriptor = libc::pollfd {
            fd,
            events,
            revents: 0,
        };
        // SAFETY: one initialized pollfd remains live for the bounded syscall.
        let result = unsafe { libc::poll(&mut descriptor, 1, 10) };
        if result > 0 {
            if descriptor.revents & libc::POLLNVAL != 0 {
                return Err(Error::Unavailable);
            }
            return Ok(());
        }
        if result < 0 && std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
            return Err(Error::Unavailable);
        }
    }
}
fn transient(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
    )
}
fn exchange(
    mut stream: UnixStream,
    request: &[u8],
    cancelled: &AtomicBool,
    end: Instant,
) -> Result<Vec<u8>, Error> {
    if request.is_empty() || request.len() > teeport_helper::MAX_REQUEST_BYTES {
        return Err(Error::ResourceLimit);
    }
    stream
        .set_nonblocking(true)
        .map_err(|_| Error::Unavailable)?;
    let header = (request.len() as u32).to_be_bytes();
    for part in [&header[..], request] {
        let mut rest = part;
        while !rest.is_empty() {
            if cancelled.load(Ordering::Acquire) {
                let _ = stream.shutdown(Shutdown::Write);
                drain(&mut stream, end)?;
                return Err(Error::Cancelled);
            }
            match stream.write(rest) {
                Ok(0) => return Err(Error::Unavailable),
                Ok(count) => rest = &rest[count..],
                Err(error) if transient(&error) => ready(stream.as_raw_fd(), libc::POLLOUT, end)?,
                Err(_) => return Err(Error::Unavailable),
            }
        }
    }
    stream
        .shutdown(Shutdown::Write)
        .map_err(|_| Error::Unavailable)?;
    let read = |stream: &mut UnixStream, bytes: &mut [u8]| -> Result<(), Error> {
        let mut offset = 0;
        while offset < bytes.len() {
            match stream.read(&mut bytes[offset..]) {
                Ok(0) => return Err(Error::InvalidResult),
                Ok(count) => offset += count,
                Err(error) if transient(&error) => ready(stream.as_raw_fd(), libc::POLLIN, end)?,
                Err(_) => return Err(Error::Unavailable),
            }
        }
        Ok(())
    };
    let mut header = [0; 4];
    read(&mut stream, &mut header)?;
    let length = u32::from_be_bytes(header) as usize;
    if length == 0 || length > MAX_REPLY {
        return Err(Error::InvalidResult);
    }
    let mut reply = vec![0; length];
    read(&mut stream, &mut reply)?;
    let mut extra = [0; 1];
    loop {
        match stream.read(&mut extra) {
            Ok(0) => break,
            Ok(_) => return Err(Error::InvalidResult),
            Err(error) if transient(&error) => ready(stream.as_raw_fd(), libc::POLLIN, end)?,
            Err(_) => return Err(Error::Unavailable),
        }
    }
    check_cancelled(cancelled)?;
    Ok(reply)
}
fn drain(stream: &mut UnixStream, end: Instant) -> Result<(), Error> {
    let mut bytes = [0; 4096];
    let mut count = 0;
    loop {
        match stream.read(&mut bytes) {
            Ok(0) => return Ok(()),
            Ok(size) => {
                count += size;
                if count > MAX_REPLY + 4 {
                    return Err(Error::InvalidResult);
                }
            }
            Err(error) if transient(&error) => ready(stream.as_raw_fd(), libc::POLLIN, end)?,
            Err(_) => return Err(Error::Unavailable),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;
    #[test]
    fn real_socket_framing_eof_surplus_and_cancellation_are_bounded() {
        for (surplus, cancel) in [(false, false), (true, false), (false, true)] {
            let (client, mut worker) = UnixStream::pair().unwrap();
            let cancelled = AtomicBool::new(cancel);
            let server = thread::spawn(move || {
                let mut input = Vec::new();
                worker.read_to_end(&mut input).unwrap();
                if input.is_empty() {
                    return;
                }
                assert_eq!(&input[..4], &[0, 0, 0, 1]);
                assert_eq!(&input[4..], b"x");
                worker.write_all(&[0, 0, 0, 2, b'o', b'k']).unwrap();
                if surplus {
                    worker.write_all(b"x").unwrap();
                }
            });
            let result = exchange(
                client,
                b"x",
                &cancelled,
                Instant::now() + Duration::from_secs(2),
            );
            server.join().unwrap();
            if cancel {
                assert_eq!(result.unwrap_err(), Error::Cancelled);
            } else if surplus {
                assert_eq!(result.unwrap_err(), Error::InvalidResult);
            } else {
                assert_eq!(result.unwrap(), b"ok");
            }
        }
    }
    #[test]
    fn private_mutable_socket_names_and_stalled_workers_deny() {
        assert!(SocketClient::new(PathBuf::from("/tmp/socket")).is_err());
        let (client, _worker) = UnixStream::pair().unwrap();
        let start = Instant::now();
        assert!(exchange(
            client,
            b"x",
            &AtomicBool::new(false),
            start + Duration::from_millis(30)
        )
        .is_err());
        assert!(start.elapsed() < Duration::from_secs(1));
    }
    #[test]
    #[ignore = "requires packaged native helper and root-owned isolated socket unit; transport/primitive scope only"]
    fn isolated_socket_reaches_real_native_appraisal_without_clock_or_admission_claim() {
        use crate::{
            protocol::Time, AdminPins, DigestPin, Evidence, ExpectedDevices, Mode, Purpose,
        };
        let env = |name| std::env::var(name).unwrap();
        let worker = PathBuf::from(env("TEEPORT_TEST_NVIDIA_WORKER"));
        let config = PathBuf::from(env("TEEPORT_TEST_NVIDIA_CONFIG"));
        let assets = PathBuf::from(env("TEEPORT_TEST_NVIDIA_ASSETS"));
        let client = SocketClient::new(PathBuf::from(env("TEEPORT_TEST_NVIDIA_SOCKET"))).unwrap();
        let pins = AdminPins {
            worker: DigestPin::new(crate::hash_file(&worker, 64 * 1024 * 1024).unwrap()).unwrap(),
            config: DigestPin::new(crate::sha(&crate::read_config(&config).unwrap())).unwrap(),
            policy: DigestPin::new([0x11; 32]).unwrap(),
            purpose: Purpose::Qualification,
        };
        let metadata: serde_json::Value =
            serde_json::from_slice(&std::fs::read(assets.join("metadata.json")).unwrap()).unwrap();
        let evidence =
            Evidence::new(std::fs::read_to_string(assets.join("historical.json")).unwrap())
                .unwrap();
        let challenge = teeport_crypto::Challenge(
            hex::decode(metadata["fixture_nonce"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap(),
        );
        let devices = ExpectedDevices::new(vec![metadata["fixture_device_serial"]
            .as_str()
            .unwrap()
            .to_owned()])
        .unwrap();
        let mut parts =
            crate::prepare_parts(&pins, &evidence, &challenge, &devices, Mode::GpuLocalV4).unwrap();
        parts.fields.schema = "teeport.nvidia.appraisal-request.v2";
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let prepared = parts
            .seal(Time {
                lower: now - 2,
                upper: now + 5,
                lease_end: now + 180,
            })
            .unwrap();
        let reply = client
            .run(&prepared.bytes, &AtomicBool::new(false))
            .unwrap();
        let result =
            crate::appraisal::parse(&reply, &prepared.context, Purpose::Qualification, now + 5)
                .unwrap();
        assert!(result.complete().is_none());
        let device = result.devices().next().unwrap();
        assert_eq!(device.status(crate::Check::Signature), crate::Status::Pass);
        assert_eq!(device.status(crate::Check::Nonce), crate::Status::Pass);
        assert_eq!(device.status(crate::Check::CcOn), crate::Status::Unknown);
    }
}
