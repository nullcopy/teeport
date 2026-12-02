//! Ignored privileged tests require an explicit, provisioned disposable VM.
use std::{
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

const ROOT: &str = "/var/lib/teeport-policy-vm-tests";
const MARKER: &str = "/run/teeport-policy-vm-tests";
static NEXT: AtomicU64 = AtomicU64::new(0);

pub(crate) struct Sandbox {
    pub(crate) path: PathBuf,
}

impl Sandbox {
    pub(crate) fn new(prefix: &str) -> Self {
        // These are hard prerequisites, not permission/ownership bypasses.
        assert_eq!(unsafe { libc::getuid() }, 0, "root VM prerequisite missing");
        assert_eq!(
            unsafe { libc::geteuid() },
            0,
            "root VM prerequisite missing"
        );
        assert!(
            std::env::var("TEEPORT_POLICY_VM_TESTS").is_ok_and(|s| s == "1"),
            "VM opt-in prerequisite missing"
        );
        let marker = crate::files::read_trusted(Path::new(MARKER), false, 128)
            .expect("VM marker prerequisite missing");
        assert!(
            marker == b"teeport-policy-vm-tests-v1\n",
            "VM marker invalid"
        );
        crate::files::open_trusted(Path::new(ROOT), true, true)
            .expect("VM fixture directory untrusted");
        for _ in 0..32 {
            let path = Path::new(ROOT).join(format!(
                "{prefix}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => return Self { path },
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(_) => panic!("VM sandbox creation failed"),
            }
        }
        panic!("VM sandbox allocation exhausted");
    }
    pub(crate) fn write(&self, name: &str, bytes: &[u8], mode: u32) -> PathBuf {
        write_new(&self.path.join(name), bytes, mode)
    }
}
pub(crate) fn write_new(path: &Path, bytes: &[u8], mode: u32) -> PathBuf {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .expect("VM fixture file creation failed");
    file.write_all(bytes).expect("VM fixture write failed");
    file.set_permissions(fs::Permissions::from_mode(mode))
        .expect("VM fixture mode failed");
    file.sync_all().expect("VM fixture sync failed");
    path.to_owned()
}
pub(crate) fn store_fixture() -> PathBuf {
    let path = std::env::var_os("TEEPORT_POLICY_VM_STORE_FILE")
        .map(PathBuf::from)
        .expect("Nix store fixture prerequisite missing");
    assert!(
        path.to_str().is_some_and(crate::schema::store_path),
        "Nix store fixture path invalid"
    );
    path
}
