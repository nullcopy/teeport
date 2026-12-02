use super::*;
use crate::vm_fixture::{self, Sandbox};
use std::{
    fs,
    os::unix::{
        ffi::OsStrExt,
        fs::{symlink, PermissionsExt},
    },
    time::{Duration, Instant},
};

#[test]
#[ignore = "requires explicitly provisioned disposable root VM"]
fn vm_descriptor_relative_read_and_floor_positive() {
    let sandbox = Sandbox::new("trusted-read");
    let store = vm_fixture::store_fixture();
    let store_metadata = fs::metadata("/nix/store").unwrap();
    assert_eq!(store_metadata.uid(), 0);
    assert_eq!(
        store_metadata.mode() & 0o7777,
        0o1775,
        "ordinary sticky store prerequisite missing"
    );
    assert_eq!(
        read_trusted(&store, false, 4096).unwrap(),
        b"teeport-policy-vm-store-fixture-v1\n"
    );
    let policy_bytes = serde_json::to_vec(&crate::schema::tests::production_value()).unwrap();
    let policy_path = sandbox.write("policy.json", &policy_bytes, 0o444);
    let digest = PolicyDigest::hash(&policy_bytes).unwrap();
    let actual = read_trusted(&policy_path, false, 1_048_576).unwrap();
    let policy = production_snapshot(&actual, digest).unwrap();
    let floor = PolicyFloorRecord::new(policy.epoch(), digest).unwrap();
    let floor_path = sandbox.write("floor.json", &serde_json::to_vec(&floor).unwrap(), 0o600);
    assert_eq!(check_floor(&floor_path, &policy, digest).unwrap(), floor);
    assert!(matches!(
        production_snapshot(&actual, PolicyDigest::hash(b"wrong").unwrap()),
        Err(Error::DigestMismatch)
    ));
    assert!(matches!(
        check_floor(
            &floor_path,
            &policy,
            PolicyDigest::hash(b"replacement").unwrap()
        ),
        Err(Error::FloorMismatch)
    ));
    let newer_floor = PolicyFloorRecord::new(2, digest).unwrap();
    let newer_path = sandbox.write(
        "newer-floor.json",
        &serde_json::to_vec(&newer_floor).unwrap(),
        0o600,
    );
    assert!(matches!(
        check_floor(&newer_path, &policy, digest),
        Err(Error::Rollback)
    ));
    let mut newer_policy = crate::schema::tests::production_value();
    newer_policy["epoch"] = serde_json::json!(2);
    let newer_policy = Policy::parse(&serde_json::to_vec(&newer_policy).unwrap()).unwrap();
    assert!(matches!(
        check_floor(&floor_path, &newer_policy, digest),
        Err(Error::FloorMismatch)
    ));
}

#[test]
#[ignore = "requires explicitly provisioned disposable root VM"]
fn vm_sticky_store_exception_cannot_authorize_mutable_or_unowned_entries() {
    let sandbox = Sandbox::new("store-adversaries");
    let metadata = fs::metadata("/nix/store").unwrap();
    assert_eq!(metadata.uid(), 0);
    assert_eq!(metadata.mode() & 0o7777, 0o1775);
    // Only new entries belonging to this disposable VM test are modified.
    let name = format!(
        "00000000000000000000000000000000-teeport-policy-{}",
        sandbox.path.file_name().unwrap().to_str().unwrap()
    );
    let entry = Path::new("/nix/store").join(&name);
    fs::create_dir(&entry).unwrap();
    fs::set_permissions(&entry, fs::Permissions::from_mode(0o755)).unwrap();
    let child = entry.join("nested");
    fs::create_dir(&child).unwrap();
    let leaf = vm_fixture::write_new(&child.join("public"), b"fixture", 0o444);
    // A root-owned, but root-writable store entry is not immutable.
    assert!(read_trusted(&leaf, false, 4096).is_err());
    fs::set_permissions(&entry, fs::Permissions::from_mode(0o555)).unwrap();
    fs::set_permissions(&child, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(read_trusted(&leaf, false, 4096).is_err());
    fs::set_permissions(&child, fs::Permissions::from_mode(0o555)).unwrap();
    assert_eq!(read_trusted(&leaf, false, 4096).unwrap(), b"fixture");
    fs::set_permissions(&leaf, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(read_trusted(&leaf, false, 4096).is_err());
    fs::set_permissions(&leaf, fs::Permissions::from_mode(0o444)).unwrap();
    let centry = CString::new(entry.as_os_str().as_bytes()).unwrap();
    // SAFETY: this entry was exclusively allocated by this VM fixture.
    assert_eq!(unsafe { libc::chown(centry.as_ptr(), 65534, 65534) }, 0);
    assert!(read_trusted(&leaf, false, 4096).is_err());
    assert_eq!(unsafe { libc::chown(centry.as_ptr(), 0, 0) }, 0);
    let alias = Path::new("/nix/store").join(format!("{name}-link"));
    symlink(&entry, &alias).unwrap();
    assert!(read_trusted(&alias.join("nested/public"), false, 4096).is_err());
    // No generic sticky-directory exception exists under /var/lib.
    fs::set_permissions(&sandbox.path, fs::Permissions::from_mode(0o1775)).unwrap();
    assert!(open_trusted(&sandbox.path, true, true).is_err());
}

#[test]
#[ignore = "requires explicitly provisioned disposable root VM"]
fn vm_symlinks_permissions_ownership_and_nonregular_files_deny() {
    let sandbox = Sandbox::new("read-adversaries");
    let a = sandbox.path.join("a");
    let b = a.join("b");
    fs::create_dir(&a).unwrap();
    fs::create_dir(&b).unwrap();
    let file = vm_fixture::write_new(&b.join("public"), b"public", 0o444);
    assert_eq!(read_trusted(&file, false, 4096).unwrap(), b"public");
    // Substitute each successive component of a multi-component fixture path.
    symlink(&a, sandbox.path.join("a-link")).unwrap();
    symlink(&b, a.join("b-link")).unwrap();
    symlink(&file, b.join("file-link")).unwrap();
    for p in [
        sandbox.path.join("a-link/b/public"),
        a.join("b-link/public"),
        b.join("file-link"),
    ] {
        assert!(matches!(
            read_trusted(&p, false, 4096),
            Err(Error::FileUntrusted)
        ));
    }
    for mode in [0o644, 0o464, 0o446] {
        fs::set_permissions(&file, fs::Permissions::from_mode(mode)).unwrap();
        assert!(matches!(
            read_trusted(&file, false, 4096),
            Err(Error::FileUntrusted)
        ));
    }
    fs::set_permissions(&file, fs::Permissions::from_mode(0o444)).unwrap();
    for mode in [0o777, 0o775] {
        fs::set_permissions(&a, fs::Permissions::from_mode(mode)).unwrap();
        assert!(matches!(
            read_trusted(&file, false, 4096),
            Err(Error::FileUntrusted)
        ));
    }
    fs::set_permissions(&a, fs::Permissions::from_mode(0o755)).unwrap();
    let cfile = CString::new(file.as_os_str().as_bytes()).unwrap();
    // SAFETY: this is a newly created, isolated VM fixture path.
    assert_eq!(unsafe { libc::chown(cfile.as_ptr(), 65534, 65534) }, 0);
    assert!(matches!(
        read_trusted(&file, false, 4096),
        Err(Error::FileUntrusted)
    ));
    let fifo = CString::new(sandbox.path.join("fifo").as_os_str().as_bytes()).unwrap();
    // SAFETY: this new path is inside the isolated VM fixture directory.
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
    let start = Instant::now();
    assert!(matches!(
        read_trusted(&sandbox.path.join("fifo"), true, 4096),
        Err(Error::FileUntrusted)
    ));
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "FIFO rejection blocked"
    );
    assert!(matches!(
        read_trusted(&b, true, 4096),
        Err(Error::FileUntrusted)
    ));
    let floor = sandbox.write("floor.json", b"{}", 0o600);
    symlink(&floor, sandbox.path.join("floor-link")).unwrap();
    assert!(read_trusted(&sandbox.path.join("floor-link"), true, 4096).is_err());
    for mode in [0o620, 0o602] {
        fs::set_permissions(&floor, fs::Permissions::from_mode(mode)).unwrap();
        assert!(read_trusted(&floor, true, 4096).is_err());
    }
}
