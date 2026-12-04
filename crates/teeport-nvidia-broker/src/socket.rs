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
    sync::atomic::AtomicBool,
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
        let end = Instant::now() + PROCESSING_BUDGET;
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
            ready(fd.as_raw_fd(), libc::POLLOUT, end, Some(cancelled))?;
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
fn ready(
    fd: libc::c_int,
    events: libc::c_short,
    end: Instant,
    cancelled: Option<&AtomicBool>,
) -> Result<(), Error> {
    loop {
        if let Some(cancelled) = cancelled {
            check_cancelled(cancelled)?;
        }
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
    let mut request_complete = false;
    let mut eof = false;
    let result = exchange_frame(
        &mut stream,
        request,
        cancelled,
        end,
        &mut request_complete,
        &mut eof,
    );
    if result.is_err() && !eof {
        // EOF is the trusted supervisor's cleanup barrier, not just frame
        // termination. Keep the read side alive while it kills/reaps workers.
        cancel_and_drain(&mut stream, request_complete, end + CLEANUP_GRACE)?;
    }
    result
}
fn exchange_frame(
    stream: &mut UnixStream,
    request: &[u8],
    cancelled: &AtomicBool,
    end: Instant,
    request_complete: &mut bool,
    eof: &mut bool,
) -> Result<Vec<u8>, Error> {
    let header = (request.len() as u32).to_be_bytes();
    for part in [&header[..], request] {
        let mut rest = part;
        while !rest.is_empty() {
            check_cancelled(cancelled)?;
            if Instant::now() >= end {
                return Err(Error::Unavailable);
            }
            match stream.write(rest) {
                Ok(0) => return Err(Error::Unavailable),
                Ok(count) => rest = &rest[count..],
                Err(error) if transient(&error) => {
                    ready(stream.as_raw_fd(), libc::POLLOUT, end, Some(cancelled))?
                }
                Err(_) => return Err(Error::Unavailable),
            }
        }
    }
    *request_complete = true;
    // The supervisor recognizes a request by its frame length. Any subsequent
    // readability, including a write-half EOF, means cancellation.
    let mut read = |stream: &mut UnixStream, bytes: &mut [u8]| -> Result<(), Error> {
        let mut offset = 0;
        while offset < bytes.len() {
            check_cancelled(cancelled)?;
            if Instant::now() >= end {
                return Err(Error::Unavailable);
            }
            match stream.read(&mut bytes[offset..]) {
                Ok(0) => {
                    *eof = true;
                    return Err(Error::InvalidResult);
                }
                Ok(count) => offset += count,
                Err(error) if transient(&error) => {
                    ready(stream.as_raw_fd(), libc::POLLIN, end, Some(cancelled))?
                }
                Err(_) => return Err(Error::Unavailable),
            }
        }
        Ok(())
    };
    let mut header = [0; 4];
    read(stream, &mut header)?;
    let length = u32::from_be_bytes(header) as usize;
    if length == 0 || length > MAX_REPLY {
        return Err(Error::InvalidResult);
    }
    let mut reply = vec![0; length];
    read(stream, &mut reply)?;
    let mut extra = [0; 1];
    loop {
        check_cancelled(cancelled)?;
        if Instant::now() >= end {
            return Err(Error::Unavailable);
        }
        match stream.read(&mut extra) {
            Ok(0) => {
                *eof = true;
                break;
            }
            Ok(_) => return Err(Error::InvalidResult),
            Err(error) if transient(&error) => {
                ready(stream.as_raw_fd(), libc::POLLIN, end, Some(cancelled))?
            }
            Err(_) => return Err(Error::Unavailable),
        }
    }
    check_cancelled(cancelled)?;
    Ok(reply)
}
fn cancel_and_drain(
    stream: &mut UnixStream,
    request_complete: bool,
    end: Instant,
) -> Result<(), Error> {
    if request_complete {
        // Match the packaged IPC client: a cancellation byte, never a
        // half-close after a complete request, preserves the cleanup channel.
        loop {
            if Instant::now() >= end {
                return Err(Error::Unavailable);
            }
            match stream.write(&[0]) {
                Ok(1) => break,
                Err(error) if transient(&error) => {
                    ready(stream.as_raw_fd(), libc::POLLOUT, end, None)?
                }
                _ => break, // The peer may already have closed; still require EOF.
            }
        }
    } else {
        // A truncated frame cannot launch a worker. Terminate only this
        // incomplete input, retaining the read side for the supervisor's EOF.
        let _ = stream.shutdown(Shutdown::Write);
    }
    let mut bytes = [0; 4096];
    let mut reset_seen = false;
    loop {
        if Instant::now() >= end {
            return Err(Error::Unavailable);
        }
        match stream.read(&mut bytes) {
            Ok(0) => return Ok(()),
            Ok(_) => {}
            Err(error) if transient(&error) => ready(stream.as_raw_fd(), libc::POLLIN, end, None)?,
            // The supervisor may close with the cancellation byte unread.
            // Observe the subsequent EOF as well; a reset alone is not proof
            // of cleanup and can never make a reply successful.
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset && !reset_seen => {
                reset_seen = true;
            }
            Err(_) => return Err(Error::Unavailable),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        sync::{atomic::Ordering, Arc},
        thread,
    };
    fn process_record(path: &Path, sequence: u8) -> Option<Vec<libc::pid_t>> {
        let bytes = std::fs::read_to_string(path).ok()?;
        let mut fields = bytes.split_whitespace();
        if fields.next()?.parse::<u8>().ok()? != sequence {
            return None;
        }
        let values: Vec<libc::pid_t> = fields.map(|v| v.parse().unwrap()).collect();
        assert!(values.len() >= 3 && values.iter().all(|&pid| pid > 1));
        Some(values)
    }
    fn assert_reaped(processes: &[libc::pid_t]) {
        for &pid in processes {
            // SAFETY: signal zero observes only existence/permission.
            assert_eq!(unsafe { libc::kill(pid, 0) }, -1, "live worker pid {pid}");
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::ESRCH),
                "worker pid {pid} was not reaped"
            );
        }
    }
    #[test]
    fn real_socket_framing_eof_surplus_and_cancellation_are_bounded() {
        for (surplus, cancel) in [(false, false), (true, false), (false, true)] {
            let (client, mut worker) = UnixStream::pair().unwrap();
            let cancelled = Arc::new(AtomicBool::new(false));
            let worker_cancelled = cancelled.clone();
            let cleanup = Arc::new(AtomicBool::new(false));
            let worker_cleanup = cleanup.clone();
            let server = thread::spawn(move || {
                let mut input = [0; 5];
                worker.read_exact(&mut input).unwrap();
                assert_eq!(&input[..4], &[0, 0, 0, 1]);
                assert_eq!(&input[4..], b"x");
                worker
                    .set_read_timeout(Some(Duration::from_millis(30)))
                    .unwrap();
                let mut extra = [0];
                assert!(matches!(worker.read(&mut extra),
                    Err(error) if transient(&error) || error.kind() == std::io::ErrorKind::TimedOut));
                worker.set_read_timeout(None).unwrap();
                if cancel {
                    worker_cancelled.store(true, Ordering::Release);
                } else {
                    worker.write_all(&[0, 0, 0, 2, b'o', b'k']).unwrap();
                    if surplus {
                        worker.write_all(b"x").unwrap();
                    }
                }
                if surplus || cancel {
                    worker.read_exact(&mut extra).unwrap();
                    assert_eq!(extra, [0]);
                    thread::sleep(Duration::from_millis(50));
                }
                worker_cleanup.store(true, Ordering::Release);
            });
            let result = exchange(
                client,
                b"x",
                &cancelled,
                Instant::now() + Duration::from_secs(2),
            );
            assert!(
                cleanup.load(Ordering::Acquire),
                "returned before cleanup EOF"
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
    fn cancellation_after_reply_frame_waits_for_supervisor_cleanup() {
        let (client, mut worker) = UnixStream::pair().unwrap();
        let cancelled = Arc::new(AtomicBool::new(false));
        let worker_cancelled = cancelled.clone();
        let cleanup = Arc::new(AtomicBool::new(false));
        let worker_cleanup = cleanup.clone();
        let server = thread::spawn(move || {
            let mut input = [0; 5];
            worker.read_exact(&mut input).unwrap();
            worker.write_all(&[0, 0, 0, 2, b'o', b'k']).unwrap();
            worker_cancelled.store(true, Ordering::Release);
            let mut cancel = [1];
            worker.read_exact(&mut cancel).unwrap();
            assert_eq!(cancel, [0]);
            thread::sleep(Duration::from_millis(50));
            worker_cleanup.store(true, Ordering::Release);
        });
        let result = exchange(
            client,
            b"x",
            &cancelled,
            Instant::now() + Duration::from_secs(2),
        );
        assert_eq!(result.unwrap_err(), Error::Cancelled);
        assert!(cleanup.load(Ordering::Acquire));
        server.join().unwrap();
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
        assert!(start.elapsed() >= CLEANUP_GRACE);
        assert!(start.elapsed() < Duration::from_secs(3));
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
        assert_eq!(
            device.status(crate::Check::DevtoolsDisabled),
            crate::Status::Unknown
        );
    }
    #[test]
    #[ignore = "requires packaged IPC supervisor, real launcher and isolated root-owned probe socket"]
    fn isolated_supervisor_retains_cleanup_barrier_until_descendants_are_reaped() {
        let client = SocketClient::new(PathBuf::from(
            std::env::var("TEEPORT_TEST_NVIDIA_PROBE_SOCKET").unwrap(),
        ))
        .unwrap();
        let pids = PathBuf::from(std::env::var("TEEPORT_TEST_NVIDIA_PROBE_PIDS").unwrap());
        let record = |sequence| process_record(&pids, sequence);
        // The real supervisor must reject a truncated frame without spawning
        // the launcher. This is the only write-half-close path.
        let mut truncated = UnixStream::connect(&client.0).unwrap();
        truncated.write_all(&[0, 0, 0, 2, b'q']).unwrap();
        truncated.set_nonblocking(true).unwrap();
        cancel_and_drain(&mut truncated, false, Instant::now() + CLEANUP_GRACE).unwrap();
        assert!(!pids.exists(), "truncated input launched a worker");
        // EOF already established cleanup; allow systemd to retire the accepted
        // connection before the next single-slot activation.
        thread::sleep(Duration::from_millis(30));
        for (index, mode) in [b'q', b'p', b's', b'd', b'f'].into_iter().enumerate() {
            let sequence = u8::try_from(index + 1).unwrap();
            let cancelled = AtomicBool::new(false);
            thread::scope(|scope| {
                let cancellation = scope.spawn(|| {
                    if mode != b'p' && mode != b's' {
                        return;
                    }
                    let end = Instant::now() + Duration::from_secs(5);
                    while record(sequence).is_none() {
                        assert!(Instant::now() < end, "isolated worker did not start");
                        thread::sleep(Duration::from_millis(1));
                    }
                    cancelled.store(true, Ordering::Release);
                });
                let start = Instant::now();
                let result = client.run(&[mode, sequence], &cancelled);
                // Returning the caller's processing slot must already imply
                // complete reaping, before joining the cancellation watcher.
                let processes = record(sequence).expect("missing worker process record");
                assert_reaped(&processes);
                match mode {
                    b'q' => assert_eq!(result.unwrap(), b"ok"),
                    b'p' | b's' => assert_eq!(result.unwrap_err(), Error::Cancelled),
                    b'd' => {
                        assert_eq!(result.unwrap_err(), Error::Unavailable);
                        assert!(start.elapsed() >= PROCESSING_BUDGET);
                    }
                    b'f' => assert!(result.is_err(), "failed worker reply escaped"),
                    _ => unreachable!(),
                }
                assert!(start.elapsed() < PROCESSING_BUDGET + CLEANUP_GRACE);
                cancellation.join().unwrap();
            });
            thread::sleep(Duration::from_millis(30));
        }
        // A write-half EOF after a buffered reply still means cancellation.
        // The supervisor must suppress the reply and reap the whole tree.
        let mut wrong = UnixStream::connect(&client.0).unwrap();
        wrong.write_all(&[0, 0, 0, 2, b'p', 6]).unwrap();
        let end = Instant::now() + Duration::from_secs(5);
        let processes = loop {
            if let Some(processes) = record(6) {
                break processes;
            }
            assert!(Instant::now() < end);
            thread::sleep(Duration::from_millis(1));
        };
        wrong.shutdown(Shutdown::Write).unwrap();
        wrong.set_read_timeout(Some(CLEANUP_GRACE)).unwrap();
        let mut reply = [0; 1];
        assert_eq!(
            wrong.read(&mut reply).unwrap(),
            0,
            "half-close released a reply"
        );
        assert_reaped(&processes);
    }
    #[test]
    #[ignore = "requires shared HelperSlot API, packaged schema/launcher/probe and isolated root socket"]
    fn isolated_gpu_socket_and_schema_runner_share_one_actual_helper_slot() {
        use teeport_helper::{HelperSlot, Limits, Runner};
        let env = |name| PathBuf::from(std::env::var(name).unwrap());
        let launcher = env("TEEPORT_TEST_NVIDIA_LAUNCHER");
        let schema = Runner::for_worker(
            launcher.clone(),
            env("TEEPORT_TEST_NVIDIA_SCHEMA_WORKER"),
            Limits::default(),
        )
        .unwrap();
        let cpu = Runner::for_worker(
            launcher,
            env("TEEPORT_TEST_NVIDIA_PROBE_WORKER"),
            Limits {
                time: PROCESSING_BUDGET,
                ..Limits::default()
            },
        )
        .unwrap();
        let client = SocketClient::new(env("TEEPORT_TEST_NVIDIA_PROBE_SOCKET")).unwrap();
        let path = env("TEEPORT_TEST_NVIDIA_PROBE_PIDS");
        let record = |sequence| process_record(&path, sequence);
        let wait = |sequence| {
            let end = Instant::now() + Duration::from_secs(5);
            loop {
                if let Some(processes) = record(sequence) {
                    break processes;
                }
                assert!(Instant::now() < end, "worker did not start");
                thread::sleep(Duration::from_millis(1));
            }
        };
        // Runner and enrolled GPU appraisal reserve the same actual slot.
        let cancelled = AtomicBool::new(false);
        thread::scope(|scope| {
            let running = scope.spawn(|| cpu.run_cancellable(&[b's', 21], &cancelled));
            let processes = wait(21);
            assert!(HelperSlot::acquire().is_err());
            cancelled.store(true, Ordering::Release);
            assert_eq!(
                running.join().unwrap().unwrap_err(),
                teeport_helper::Error::Cancelled
            );
            assert_reaped(&processes);
        });
        let mut schema_request = vec![1];
        schema_request.extend_from_slice(&100_000u32.to_be_bytes());
        schema_request.extend_from_slice(&17u32.to_be_bytes());
        schema_request.extend_from_slice(br#"{"type":"object"}"#);
        assert_eq!(schema.run(&schema_request).unwrap().len(), 18);

        // The reservation accounts resources, never authenticated state.
        let reservation = HelperSlot::acquire().unwrap();
        let cancelled = AtomicBool::new(false);
        thread::scope(|scope| {
            let running = scope.spawn(|| client.run(&[b'p', 22], &cancelled));
            let processes = wait(22);
            assert_eq!(
                schema.run(&schema_request).unwrap_err(),
                teeport_helper::Error::Unavailable
            );
            cancelled.store(true, Ordering::Release);
            while !running.is_finished() {
                assert_eq!(
                    schema.run(&schema_request).unwrap_err(),
                    teeport_helper::Error::Unavailable
                );
                thread::yield_now();
            }
            assert_eq!(running.join().unwrap().unwrap_err(), Error::Cancelled);
            assert_reaped(&processes);
        });
        // EnrolledBroker retains even confirmed cancelled exchanges until exit.
        reservation.retain_on_uncertain_cleanup();
        drop(reservation);
        assert_eq!(
            schema.run(&schema_request).unwrap_err(),
            teeport_helper::Error::Unavailable
        );
    }
}
