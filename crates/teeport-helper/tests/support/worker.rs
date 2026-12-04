// Compiled synthetic adversary; never linked to an attestation implementation.
use std::io::{Read, Write};
use std::time::Duration;

fn main() {
    let mut prefix = [0; 4];
    std::io::stdin().read_exact(&mut prefix).unwrap();
    let size = u32::from_be_bytes(prefix) as usize;
    assert!(size <= 8 * 1024 * 1024);
    let mut request = vec![0; size];
    std::io::stdin().read_exact(&mut request).unwrap();
    let mut tail = [0];
    assert_eq!(std::io::stdin().read(&mut tail).unwrap(), 0);
    match request[0] {
        b'a' => {
            unsafe extern "C" {
                fn pipe(fds: *mut i32) -> i32;
                fn fcntl(fd: i32, command: i32, ...) -> i32;
                fn ioctl(fd: i32, command: std::ffi::c_ulong, ...) -> i32;
                fn getppid() -> i32;
                fn fork() -> i32;
                fn __errno_location() -> *mut i32;
            }
            #[repr(C)]
            struct Owner { kind: i32, pid: i32 }
            let mut fds = [0; 2];
            unsafe {
                assert_eq!(pipe(fds.as_mut_ptr()), 0);
                let parent = getppid();
                let owner = Owner { kind: 1, pid: parent }; // F_OWNER_PID
                // These Linux ABI operations must fail individually. No
                // notification is triggered, even when testing an older filter.
                let denied = |result| {
                    assert_eq!(result, -1);
                    assert_eq!(*__errno_location(), 1);    // EPERM
                };
                denied(fcntl(fds[0], 8, parent));        // F_SETOWN
                denied(fcntl(fds[0], 15, &owner));       // F_SETOWN_EX
                denied(fcntl(fds[0], 10, 29));           // F_SETSIG, SIGIO
                denied(fcntl(fds[0], 4, 0o20000));       // F_SETFL, O_ASYNC
                denied(ioctl(fds[0], 0x8901, &parent));  // FIOSETOWN
                let child = fork();
                assert!(child >= 0);
                if child == 0 {
                    std::thread::sleep(Duration::from_secs(60));
                } else {
                    std::io::stdout().write_all(&4u32.to_be_bytes()).unwrap();
                    std::io::stdout().write_all(&child.to_be_bytes()).unwrap();
                }
            }
        }
        b'e' => std::process::exit(17),
        b'u' => {
            std::io::stdout().write_all(&[0, 0, 0, 1, b'u']).unwrap();
            std::process::exit(125);
        }
        b'v' => std::process::exit(125),
        b'c' => std::process::abort(),
        b't' => {
            if request.len() > 1 {
                let path = std::str::from_utf8(&request[1..]).unwrap();
                std::fs::write(path, b"ready").unwrap();
            }
            std::thread::sleep(Duration::from_secs(60));
        }
        b's' => {
            std::io::stdout().write_all(&[0, 0]).unwrap();
        }
        b'o' => {
            std::io::stdout()
                .write_all(&u32::MAX.to_be_bytes())
                .unwrap();
        }
        b'z' => {
            std::io::stdout().write_all(&0u32.to_be_bytes()).unwrap();
        }
        b'b' => {
            std::io::stdout().write_all(&[0, 0, 0, 5, 1]).unwrap();
        }
        b'x' => {
            std::io::stdout().write_all(&[0, 0, 0, 1, 1, 2]).unwrap();
        }
        b'd' => {
            // A grandchild retaining stdout must not keep the request alive.
            unsafe extern "C" {
                fn fork() -> i32;
            }
            let child = unsafe { fork() };
            assert!(child >= 0);
            if child == 0 {
                std::thread::sleep(Duration::from_secs(60));
            } else {
                std::io::stdout().write_all(&4u32.to_be_bytes()).unwrap();
                std::io::stdout().write_all(&child.to_be_bytes()).unwrap();
            }
        }
        _ => {
            // Raw diagnostics must never reach the caller or its journal.
            eprintln!("SYNTHETIC_PRIVATE_WORKER_SENTINEL");
            assert!(std::env::var_os("HOME").is_none());
            assert!(std::env::var_os("HTTP_PROXY").is_none());
            assert!(std::env::var_os("RUST_LOG").is_none());
            assert_eq!(std::env::current_dir().unwrap(), std::path::Path::new("/"));
            assert_eq!(std::thread::spawn(|| 7).join().unwrap(), 7);
            std::io::stdout()
                .write_all(&(size as u32).to_be_bytes())
                .unwrap();
            std::io::stdout().write_all(&request).unwrap();
        }
    }
}
