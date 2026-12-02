//! Synthetic confinement probe, not a production verifier.
use std::io::{Read, Write};
use std::os::fd::FromRawFd;
use std::path::PathBuf;
use teeport_helper::{Limits, Runner};

fn main() {
    if let Some(config) = std::env::var_os("TEEPORT_HELPER_CONFIG") {
        worker(PathBuf::from(config));
        return;
    }
    let paths: Vec<_> = std::env::args_os().skip(1).map(PathBuf::from).collect();
    assert_eq!(paths.len(), 3);
    // Deliberately inheritable ambient FD must be removed before worker entry.
    let fd = unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY) };
    assert!(fd >= 3);
    let _ambient = unsafe { std::fs::File::from_raw_fd(fd) };
    let runner = Runner::new(
        paths[0].clone(),
        paths[1].clone(),
        paths[2].clone(),
        Limits::default(),
    )
    .unwrap();
    assert_eq!(runner.run(b"synthetic").unwrap(), b"contained");
    println!("helper pre-input sandbox and offline cache probes passed");
}

fn worker(config: PathBuf) {
    // These checks precede reading any untrusted input or invoking a parser.
    assert_eq!(std::env::current_dir().unwrap(), std::path::Path::new("/"));
    assert_eq!(unsafe { libc::umask(0o077) }, 0o077);
    assert_eq!(
        unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) },
        1
    );
    for fd in 3..64 {
        assert_eq!(unsafe { libc::fcntl(fd, libc::F_GETFD) }, -1);
    }
    for (resource, expected) in [
        (libc::RLIMIT_CORE, 0),
        (libc::RLIMIT_AS, 1024 * 1024 * 1024),
        (libc::RLIMIT_CPU, 10),
        (libc::RLIMIT_FSIZE, 16 * 1024 * 1024),
        (libc::RLIMIT_NOFILE, 64),
    ] {
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        assert_eq!(unsafe { libc::getrlimit(resource, &mut limit) }, 0);
        assert_eq!(limit.rlim_cur, expected);
        assert_eq!(limit.rlim_max, expected);
    }
    for family in [libc::AF_INET, libc::AF_INET6] {
        assert_eq!(unsafe { libc::socket(family, libc::SOCK_STREAM, 0) }, -1);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EPERM)
        );
    }
    let mut notification_pipe = [0; 2];
    assert_eq!(unsafe { libc::pipe(notification_pipe.as_mut_ptr()) }, 0);
    for command in [libc::F_SETOWN, 15, 10] {
        // F_SETOWN_EX, F_SETSIG
        assert_eq!(
            unsafe { libc::fcntl(notification_pipe[0], command, libc::getppid()) },
            -1
        );
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EPERM)
        );
    }
    assert_eq!(
        unsafe { libc::fcntl(notification_pipe[0], libc::F_SETFL, libc::O_ASYNC) },
        -1
    );
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EPERM)
    );
    for fd in notification_pipe {
        unsafe {
            libc::close(fd);
        }
    }
    assert_eq!(unsafe { libc::setsid() }, -1);
    assert_eq!(unsafe { libc::setpgid(0, 0) }, -1);
    assert_eq!(
        unsafe { libc::syscall(libc::SYS_clone3, std::ptr::null::<u8>(), 0) },
        -1
    );
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::ENOSYS)
    );
    assert_eq!(
        unsafe {
            libc::syscall(
                libc::SYS_clone,
                libc::CLONE_NEWUSER | libc::SIGCHLD,
                0,
                0,
                0,
                0,
            )
        },
        -1
    );
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EPERM)
    );
    assert_eq!(
        std::fs::read(&config).unwrap(),
        b"immutable-synthetic-cache-hit\n"
    );
    assert!(std::fs::OpenOptions::new()
        .write(true)
        .open(&config)
        .is_err());
    assert!(std::fs::read(config.with_file_name("absent-cache-object")).is_err());
    // No miss can fall through to a network fetch in this unit.
    assert_eq!(
        unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) },
        -1
    );
    assert!(std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open("/etc/teeport-helper-must-not-exist")
        .is_err());
    assert_eq!(std::env::vars().count(), 3);
    assert!(std::env::var_os("HTTP_PROXY").is_none());
    let mut prefix = [0; 4];
    std::io::stdin().read_exact(&mut prefix).unwrap();
    assert_eq!(u32::from_be_bytes(prefix), 9);
    let mut payload = [0; 9];
    std::io::stdin().read_exact(&mut payload).unwrap();
    assert_eq!(&payload, b"synthetic");
    assert_eq!(std::io::stdin().read(&mut [0]).unwrap(), 0);
    eprintln!("SYNTHETIC_PRIVATE_WORKER_SENTINEL");
    std::io::stdout().write_all(&9u32.to_be_bytes()).unwrap();
    std::io::stdout().write_all(b"contained").unwrap();
}
