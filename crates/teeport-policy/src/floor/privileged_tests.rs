use super::*;
use crate::{
    vm_fixture::{self, Sandbox},
    PolicyDigest,
};
use std::{
    fs,
    os::unix::fs::{symlink, PermissionsExt},
    path::PathBuf,
    sync::{Arc, Barrier},
};

struct Deployment {
    sandbox: Sandbox,
    floor: PathBuf,
}
impl Deployment {
    fn new() -> Self {
        let sandbox = Sandbox::new("updater");
        let floor = sandbox.path.join("floor.json");
        Self { sandbox, floor }
    }
    fn config(&self, epoch: u64, suffix: &str) -> PathBuf {
        self.config_with(epoch, suffix, |_, _| {})
    }
    fn config_with(
        &self,
        epoch: u64,
        suffix: &str,
        mutate: impl FnOnce(&mut serde_json::Value, &mut Vec<u8>),
    ) -> PathBuf {
        let mut policy = crate::schema::tests::production_value();
        policy["epoch"] = serde_json::json!(epoch);
        let mut trailing = Vec::new();
        mutate(&mut policy, &mut trailing);
        let mut bytes = serde_json::to_vec(&policy).unwrap();
        bytes.extend(trailing);
        let digest = PolicyDigest::hash(&bytes).unwrap();
        let policy_path = self
            .sandbox
            .write(&format!("policy-{suffix}.json"), &bytes, 0o444);
        let config = format!(
            "schema_version = 1\npolicy_file = \"{}\"\npolicy_sha256 = \"{}\"\npolicy_epoch_floor_file = \"{}\"\n",
            policy_path.to_str().unwrap(), digest, self.floor.to_str().unwrap());
        self.sandbox
            .write(&format!("config-{suffix}.toml"), config.as_bytes(), 0o444)
    }
    fn record(&self) -> PolicyFloorRecord {
        crate::decode(&files::read_trusted(&self.floor, true, 4096).unwrap()).unwrap()
    }
}

#[test]
#[ignore = "requires explicitly provisioned disposable root VM"]
fn vm_updater_initialization_rotation_rollback_and_substitution() {
    let mut d = Deployment::new();
    if let Some(path) = std::env::var_os("TEEPORT_POLICY_VM_PUBLIC_FLOOR") {
        const PUBLIC_FLOOR: &str = "/var/lib/teeport-policy-vm-tests/public-read/floor.json";
        assert!(
            Path::new(&path) == Path::new(PUBLIC_FLOOR),
            "public VM probe path invalid"
        );
        for directory in [
            "/var/lib/teeport-policy-vm-tests",
            "/var/lib/teeport-policy-vm-tests/public-read",
        ] {
            let file = files::open_trusted(Path::new(directory), true, true)
                .expect("public VM probe directory untrusted");
            assert_eq!(
                file.metadata().unwrap().mode() & 0o7777,
                0o755,
                "public VM probe directory must be searchable"
            );
        }
        d.floor = PathBuf::from(path);
    }
    let one = d.config(1, "one");
    assert_eq!(
        update_policy_floor(&one, UpdateMode::Advance),
        Err(UpdateError::NotInitialized)
    );
    assert!(!d.floor.exists());
    assert_eq!(
        update_policy_floor(&one, UpdateMode::Initialize),
        Ok(UpdateOutcome::Initialized)
    );
    let first = d.record();
    let meta = fs::metadata(&d.floor).unwrap();
    assert_eq!(meta.uid(), 0);
    assert_eq!(meta.mode() & 0o7777, 0o444);
    let lock_path = d.floor.parent().unwrap().join(LOCK_NAME.to_str().unwrap());
    let lock = fs::metadata(&lock_path).unwrap();
    assert_eq!(lock.uid(), 0);
    assert_eq!(lock.mode() & 0o7777, 0o600);
    assert_eq!(first.epoch.get(), 1);
    assert_eq!(
        update_policy_floor(&one, UpdateMode::Initialize),
        Err(UpdateError::AlreadyInitialized)
    );
    assert_eq!(
        update_policy_floor(&one, UpdateMode::Advance),
        Ok(UpdateOutcome::Unchanged)
    );
    assert_eq!(d.record(), first);
    // A root-only record remains a valid input. Explicit root advancement can
    // publish the same authorization as a new public read-only inode.
    let private_inode = fs::metadata(&d.floor).unwrap().ino();
    fs::set_permissions(&d.floor, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        update_policy_floor(&one, UpdateMode::Advance),
        Ok(UpdateOutcome::Unchanged)
    );
    let public = fs::metadata(&d.floor).unwrap();
    assert_eq!(public.mode() & 0o7777, 0o444);
    assert_ne!(public.ino(), private_inode);
    assert_eq!(d.record(), first);
    let two = d.config(2, "two");
    assert_eq!(
        update_policy_floor(&two, UpdateMode::Advance),
        Ok(UpdateOutcome::Advanced)
    );
    assert_eq!(d.record().epoch.get(), 2);
    assert_eq!(fs::metadata(&d.floor).unwrap().mode() & 0o7777, 0o444);
    assert_eq!(fs::metadata(&lock_path).unwrap().mode() & 0o7777, 0o600);
    let saved = fs::read(&d.floor).unwrap();
    assert_eq!(
        update_policy_floor(&one, UpdateMode::Advance),
        Err(UpdateError::Rejected(Error::Rollback))
    );
    let substitute = d.config_with(2, "substitute", |_, extra| extra.push(b'\n'));
    assert_eq!(
        update_policy_floor(&substitute, UpdateMode::Advance),
        Err(UpdateError::Rejected(Error::FloorMismatch))
    );
    assert_eq!(fs::read(&d.floor).unwrap(), saved);
}

#[test]
#[ignore = "requires explicitly provisioned disposable root VM"]
fn vm_updater_candidate_digest_purpose_and_file_permissions_fail_closed() {
    let d = Deployment::new();
    let fixture = d.config_with(1, "fixture", |policy, _| {
        policy["purpose"] = serde_json::json!("design-fixture")
    });
    assert_eq!(
        update_policy_floor(&fixture, UpdateMode::Initialize),
        Err(UpdateError::Rejected(Error::Invalid))
    );
    assert!(!d.floor.exists());
    let good = d.config(1, "good");
    let mut config = fs::read_to_string(&good).unwrap();
    let parsed = Config::parse(config.as_bytes()).unwrap();
    config = config.replace(&parsed.policy_sha256.to_string(), &"1".repeat(64));
    let bad = d
        .sandbox
        .write("wrong-digest.toml", config.as_bytes(), 0o444);
    assert_eq!(
        update_policy_floor(&bad, UpdateMode::Initialize),
        Err(UpdateError::Rejected(Error::DigestMismatch))
    );
    assert!(!d.floor.exists());
    fs::set_permissions(&parsed.policy_file, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(
        update_policy_floor(&good, UpdateMode::Initialize),
        Err(UpdateError::Rejected(Error::FileUntrusted))
    );
    fs::set_permissions(&parsed.policy_file, fs::Permissions::from_mode(0o444)).unwrap();
    fs::set_permissions(&good, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(
        update_policy_floor(&good, UpdateMode::Initialize),
        Err(UpdateError::Rejected(Error::FileUntrusted))
    );
    fs::set_permissions(&good, fs::Permissions::from_mode(0o444)).unwrap();
    fs::set_permissions(&d.sandbox.path, fs::Permissions::from_mode(0o777)).unwrap();
    assert_eq!(
        update_policy_floor(&good, UpdateMode::Initialize),
        Err(UpdateError::Rejected(Error::FileUntrusted))
    );
    fs::set_permissions(&d.sandbox.path, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(!d.floor.exists());
}

#[test]
#[ignore = "requires explicitly provisioned disposable root VM"]
fn vm_updater_floor_lock_symlinks_permissions_and_fifo_deny() {
    // An untrusted floor is never replaced, repaired or used to initialize.
    for adversary in 0..6 {
        let d = Deployment::new();
        let config = d.config(1, "candidate");
        let target = d.sandbox.write("target", b"unchanged", 0o600);
        match adversary {
            0 => symlink(&target, &d.floor).unwrap(),
            1 => {
                vm_fixture::write_new(&d.floor, b"{}", 0o622);
            }
            2 => symlink(&target, d.sandbox.path.join(LOCK_NAME.to_str().unwrap())).unwrap(),
            3 => {
                d.sandbox.write(LOCK_NAME.to_str().unwrap(), b"", 0o622);
            }
            4 => {
                let name = CString::new(d.floor.as_os_str().as_bytes()).unwrap();
                // SAFETY: this is an isolated, newly allocated VM fixture path.
                assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
            }
            _ => {
                let name = CString::new(
                    d.sandbox
                        .path
                        .join(LOCK_NAME.to_str().unwrap())
                        .as_os_str()
                        .as_bytes(),
                )
                .unwrap();
                // SAFETY: this is an isolated, newly allocated VM fixture path.
                assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
            }
        }
        let started = std::time::Instant::now();
        assert_eq!(
            update_policy_floor(&config, UpdateMode::Initialize),
            Err(UpdateError::Rejected(Error::FileUntrusted))
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "nonregular state blocked"
        );
        assert_eq!(fs::read(&target).unwrap(), b"unchanged");
    }
    let d = Deployment::new();
    let config = d.config(1, "malformed");
    vm_fixture::write_new(&d.floor, b"{", 0o600);
    assert_eq!(
        update_policy_floor(&config, UpdateMode::Advance),
        Err(UpdateError::Rejected(Error::Invalid))
    );
    assert_eq!(fs::read(&d.floor).unwrap(), b"{");
}

#[test]
#[ignore = "requires explicitly provisioned disposable root VM"]
fn vm_updater_serializes_competing_epochs_and_preserves_maximum() {
    let d = Deployment::new();
    let initial = d.config(1, "initial");
    update_policy_floor(&initial, UpdateMode::Initialize).unwrap();
    for high_epoch in [3, 5, 7, 9] {
        let low = d.config(high_epoch - 1, &format!("low-{high_epoch}"));
        let high = d.config(high_epoch, &format!("high-{high_epoch}"));
        let gate = Arc::new(Barrier::new(3));
        let workers = [low, high].map(|config| {
            let gate = gate.clone();
            std::thread::spawn(move || {
                gate.wait();
                update_policy_floor(&config, UpdateMode::Advance)
            })
        });
        gate.wait();
        let [low, high] = workers.map(|w| w.join().unwrap());
        assert!(matches!(
            low,
            Ok(UpdateOutcome::Advanced) | Err(UpdateError::Rejected(Error::Rollback))
        ));
        assert_eq!(high, Ok(UpdateOutcome::Advanced));
        assert_eq!(d.record().epoch.get(), high_epoch);
    }
}

#[test]
#[ignore = "requires explicitly provisioned disposable root VM"]
fn vm_updater_precommit_failures_preserve_floor_and_uncertain_commit_never_rolls_back() {
    let d = Deployment::new();
    let one = d.config(1, "one");
    let two = d.config(2, "two");
    update_policy_floor(&one, UpdateMode::Initialize).unwrap();
    let original = fs::read(&d.floor).unwrap();
    for fault in [CommitFault::AfterWrite, CommitFault::BeforeRename] {
        assert_eq!(
            update(&two, UpdateMode::Advance, fault),
            Err(UpdateError::Io)
        );
        assert_eq!(fs::read(&d.floor).unwrap(), original);
        assert!(!fs::read_dir(&d.sandbox.path).unwrap().any(|e| e
            .unwrap()
            .file_name()
            .to_string_lossy()
            .ends_with(".tmp")));
    }
    assert_eq!(
        update(&two, UpdateMode::Advance, CommitFault::AfterRename),
        Err(UpdateError::DurabilityUncertain)
    );
    assert_eq!(d.record().epoch.get(), 2);
    assert_eq!(
        update_policy_floor(&one, UpdateMode::Advance),
        Err(UpdateError::Rejected(Error::Rollback))
    );
    assert_eq!(
        update_policy_floor(&two, UpdateMode::Advance),
        Ok(UpdateOutcome::Unchanged)
    );
}

#[test]
#[ignore = "requires explicitly provisioned disposable root VM and immutable updater binary"]
fn vm_actual_cli_initialization_rotation_rollback_and_fixed_output() {
    use std::{
        ffi::OsStr,
        process::{Command, Output},
    };
    const CANARY: &str = "SYNTHETIC_POLICY_CLI_OUTPUT_CANARY";
    let d = Deployment::new();
    let updater = std::env::var_os("TEEPORT_POLICY_VM_UPDATER")
        .map(PathBuf::from)
        .expect("immutable VM updater prerequisite missing");
    assert!(
        updater.to_str().is_some_and(crate::schema::store_path),
        "immutable VM updater path invalid"
    );
    let binary =
        files::open_trusted(&updater, false, false).expect("immutable VM updater file untrusted");
    assert_ne!(
        binary.metadata().unwrap().mode() & 0o111,
        0,
        "VM updater is not executable"
    );
    let command = || {
        let mut command = Command::new(&updater);
        command.env_clear().env("LANG", "C").env("TZ", "UTC");
        command
    };
    let check = |result: Output, code: i32, stdout: &[u8], stderr: &[u8]| {
        for bytes in [&result.stdout, &result.stderr] {
            assert!(
                !bytes.windows(CANARY.len()).any(|w| w == CANARY.as_bytes()),
                "CLI emitted an output canary"
            );
        }
        assert_eq!(result.status.code(), Some(code));
        assert_eq!(result.stdout, stdout);
        assert_eq!(result.stderr, stderr);
    };
    let invoke = |mode: &str, config: &Path| {
        command()
            .args([OsStr::new(mode), OsStr::new("--config"), config.as_os_str()])
            .output()
            .expect("VM updater execution failed")
    };
    let one = d.config(1, "cli-one");
    let two = d.config(2, "cli-two");
    check(
        command()
            .args(["initialize", "--unknown", CANARY])
            .output()
            .unwrap(),
        2,
        b"",
        b"policy_floor_arguments_invalid\n",
    );
    assert!(!d.floor.exists());
    assert!(!d.sandbox.path.join(LOCK_NAME.to_str().unwrap()).exists());
    check(
        invoke("initialize", &one),
        0,
        b"policy_floor_initialized\n",
        b"",
    );
    assert_eq!(d.record().epoch.get(), 1);
    assert_eq!(fs::metadata(&d.floor).unwrap().mode() & 0o7777, 0o444);
    assert_eq!(
        fs::metadata(d.sandbox.path.join(LOCK_NAME.to_str().unwrap()))
            .unwrap()
            .mode()
            & 0o7777,
        0o600
    );
    check(invoke("advance", &one), 0, b"policy_floor_unchanged\n", b"");
    check(invoke("advance", &two), 0, b"policy_floor_advanced\n", b"");
    assert_eq!(d.record().epoch.get(), 2);
    let saved = fs::read(&d.floor).unwrap();
    check(invoke("advance", &one), 2, b"", b"policy_rollback\n");
    check(
        invoke("initialize", &two),
        2,
        b"",
        b"policy_floor_already_initialized\n",
    );
    let mut malformed = fs::read(&two).unwrap();
    malformed.extend(format!("\n{CANARY} = \"{CANARY}\"\n").as_bytes());
    let bad_config = d
        .sandbox
        .write("cli-unknown-config.toml", &malformed, 0o444);
    check(
        invoke("advance", &bad_config),
        2,
        b"",
        b"policy_config_invalid\n",
    );
    assert_eq!(fs::read(&d.floor).unwrap(), saved);
    assert_eq!(fs::metadata(&d.floor).unwrap().mode() & 0o7777, 0o444);
}
