//! Synthetic checks of the exact worker confinement, never an admission path.

#[path = "../src/bin/support/resource.rs"]
mod resource;

#[global_allocator]
static ALLOCATOR: resource::BoundedAllocator = resource::BoundedAllocator;

fn main() {
    let mode = std::env::args().nth(1).expect("synthetic probe mode");
    resource::confine().expect("confinement unavailable");
    match mode.as_str() {
        "allocation" => {
            // Cumulative charging must catch allocate/free churn, not just RSS.
            for _ in 0..128 {
                std::hint::black_box(vec![0u8; 1024 * 1024]);
            }
            panic!("allocation ceiling did not stop churn");
        }
        "cpu" => loop {
            std::hint::black_box(1u64.wrapping_add(1));
        },
        "address-space" => {
            let memory = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    512 * 1024 * 1024,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            assert_eq!(memory, libc::MAP_FAILED);
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::ENOMEM)
            );
            assert!(resource::allocated_bytes() < resource::ALLOCATION_BYTES);
            println!("address-space reservation denied");
        }
        "limits" => {
            for (kind, expected) in [
                (libc::RLIMIT_CORE, 0),
                (libc::RLIMIT_FSIZE, 0),
                (libc::RLIMIT_CPU, resource::CPU_SECONDS),
                (libc::RLIMIT_AS, resource::ADDRESS_SPACE_BYTES),
                (libc::RLIMIT_STACK, 8 * 1024 * 1024),
            ] {
                // getrlimit is intentionally unavailable after confinement.
                // prlimit cannot inspect or raise limits either.
                let mut current = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                assert_eq!(unsafe { libc::getrlimit(kind, &mut current) }, -1);
                assert_eq!(
                    std::io::Error::last_os_error().raw_os_error(),
                    Some(libc::EPERM)
                );
                let raised = libc::rlimit {
                    rlim_cur: expected + 1,
                    rlim_max: expected + 1,
                };
                assert_eq!(unsafe { libc::setrlimit(kind, &raised) }, -1);
                assert_eq!(
                    std::io::Error::last_os_error().raw_os_error(),
                    Some(libc::EPERM)
                );
            }
            assert!(resource::allocated_bytes() < resource::ALLOCATION_BYTES);
            println!("resource-limit changes denied");
        }
        "network-and-files" => {
            assert!(std::net::TcpStream::connect("127.0.0.1:9").is_err());
            assert!(std::fs::read("/etc/passwd").is_err());
            assert!(std::process::Command::new("/bin/true").status().is_err());
            let arguments = [c"/bin/true".as_ptr(), std::ptr::null()];
            let environment = [std::ptr::null()];
            assert_eq!(
                unsafe {
                    libc::execve(
                        c"/bin/true".as_ptr(),
                        arguments.as_ptr(),
                        environment.as_ptr(),
                    )
                },
                -1
            );
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::EPERM)
            );
            assert!(resource::allocated_bytes() < resource::ALLOCATION_BYTES);
            println!("network, file opens and exec denied");
        }
        _ => panic!("unknown synthetic mode"),
    }
}
