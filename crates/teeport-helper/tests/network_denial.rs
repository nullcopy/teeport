use std::process::Command;

#[test]
fn offline_worker_network_filter_is_irreversible_and_kernel_enforced() {
    let result = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "network_denial_child", "--nocapture"])
        .env("TEEPORT_NETWORK_FILTER_CHILD", "1")
        .output()
        .unwrap();
    assert!(result.status.success());
}

#[test]
fn network_denial_child() {
    if std::env::var("TEEPORT_NETWORK_FILTER_CHILD").as_deref() != Ok("1") {
        return;
    }
    teeport_helper::deny_network().unwrap();
    for family in [libc::AF_INET, libc::AF_INET6, libc::AF_UNIX] {
        // SAFETY: scalar socket request; denied calls create no descriptor.
        assert_eq!(unsafe { libc::socket(family, libc::SOCK_STREAM, 0) }, -1);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EPERM)
        );
    }
    let mut sockets = [-1; 2];
    // SAFETY: initialized descriptor output array.
    assert_eq!(
        unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, sockets.as_mut_ptr()) },
        -1
    );
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EPERM)
    );
    // SAFETY: no io_uring state is read; denial precedes argument handling.
    assert_eq!(
        unsafe {
            libc::syscall(
                libc::SYS_io_uring_setup,
                1,
                std::ptr::null::<libc::c_void>(),
            )
        },
        -1
    );
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EPERM)
    );
}
