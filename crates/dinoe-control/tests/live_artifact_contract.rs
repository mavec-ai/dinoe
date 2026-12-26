use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use dinoe_artifact::{ARTIFACT_MAGIC, encode, restore, validate};
use dinoe_control::{
    ControlError, MANIFEST_FILE, MAX_SESSION_ARTIFACT_BYTES, SANDBOXES_DIR, SESSION_FILE,
    SNAPSHOTS_DIR, SandboxStore,
};
use dinoe_core::{
    DEFAULT_SEED, FilesystemImage, NetworkPolicy, RunStatus, SNAPSHOT_MAGIC, Sandbox,
};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "dinoe-live-artifact-{tag}-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn fixture(name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../guest/fixtures")
        .join(format!("{name}.elf"));
    fs::read(&path).unwrap_or_else(|err| panic!("cannot read {}: {err}", path.display()))
}

fn pty_image() -> FilesystemImage {
    let mut image = FilesystemImage::new();
    image
        .add_file_with_mode("/bin/sh", &fixture("ptytool"), 0o755)
        .unwrap();
    image
}

fn env() -> Vec<(String, String)> {
    vec![
        ("PATH".to_string(), "/bin".to_string()),
        ("HOME".to_string(), "/tmp".to_string()),
    ]
}

fn start_pty_session(store: &SandboxStore, name: &str) -> Sandbox {
    let mut sandbox = store
        .build_session(name, "/bin/sh", &["-i".to_string()], &env(), 24, 80)
        .unwrap();
    assert_eq!(sandbox.run_steps(200_000).status, RunStatus::PtyWait);
    assert_eq!(sandbox.write_tty(b"hi\n").unwrap(), 3);
    assert_eq!(sandbox.run_steps(200_000).status, RunStatus::PtyWait);
    sandbox
}

fn paused_pty_artifact() -> Vec<u8> {
    let mut sandbox = Sandbox::builder()
        .program(fixture("ptytool"))
        .program_name("/bin/sh")
        .arg("-i")
        .env("PATH", "/bin")
        .env("HOME", "/tmp")
        .attach_tty(24, 80)
        .build()
        .unwrap();
    assert_eq!(sandbox.run_steps(200_000).status, RunStatus::PtyWait);
    assert_eq!(sandbox.write_tty(b"hi\n").unwrap(), 3);
    assert_eq!(sandbox.run_steps(200_000).status, RunStatus::PtyWait);
    encode(&sandbox).unwrap()
}

fn dir_entries(dir: &Path) -> Vec<String> {
    let mut names = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect::<Vec<_>>();
    names.sort();
    names
}

#[test]
fn session_artifact_roundtrip_migration_and_live_fork() {
    assert_eq!(
        MAX_SESSION_ARTIFACT_BYTES,
        dinoe_artifact::MAX_ARTIFACT_BYTES
    );
    let temp = TempDir::new("roundtrip");
    let store = SandboxStore::new(&temp.path);
    store.create("box", pty_image(), 7).unwrap();
    let sandbox = start_pty_session(&store, "box");
    store.save_session("box", &sandbox).unwrap();

    let box_dir = temp.path.join(SANDBOXES_DIR).join("box");
    let box_session = box_dir.join(SESSION_FILE);
    let artifact = fs::read(&box_session).unwrap();
    assert!(artifact.starts_with(ARTIFACT_MAGIC));
    let info = validate(&artifact).unwrap();
    assert_eq!(info.manifest.snapshot_version, 17);
    assert_eq!(store.export_live("box").unwrap(), artifact);

    let copy = store.import_live("copy", &artifact).unwrap();
    assert_eq!(copy.name, "copy");
    assert_eq!(copy.seed, DEFAULT_SEED);
    assert!(copy.snapshots.is_empty());
    let copy_dir = temp.path.join(SANDBOXES_DIR).join("copy");
    assert_eq!(fs::read(copy_dir.join(SESSION_FILE)).unwrap(), artifact);
    assert_eq!(
        fs::read(copy_dir.join(MANIFEST_FILE)).unwrap(),
        format!(
            "{{\"format\":2,\"name\":\"copy\",\"seed\":\"{DEFAULT_SEED}\",\"uid\":1000,\"gid\":1000,\"groups\":[]}}"
        )
        .into_bytes()
    );
    assert!(copy_dir.join("fs.dinoefs").is_file());
    assert!(copy_dir.join(SNAPSHOTS_DIR).is_dir());

    let forked = store.fork_live("box", "forked").unwrap();
    assert_eq!(forked.name, "forked");
    assert_eq!(forked.seed, DEFAULT_SEED);
    assert_eq!(fs::read(&box_session).unwrap(), artifact);
    let forked_dir = temp.path.join(SANDBOXES_DIR).join("forked");
    assert_eq!(fs::read(forked_dir.join(SESSION_FILE)).unwrap(), artifact);

    let expected_credentials = restore(&artifact).unwrap().init_credentials().unwrap();
    let mut resumed_copy = store.resume_session("copy").unwrap().unwrap();
    let mut resumed_fork = store.resume_session("forked").unwrap().unwrap();
    assert!(resumed_copy.has_tty());
    assert_eq!(
        resumed_copy.init_credentials().unwrap(),
        expected_credentials
    );
    assert_eq!(
        resumed_fork.init_credentials().unwrap(),
        expected_credentials
    );
    assert_eq!(
        (
            resumed_copy.init_credentials().unwrap().uid,
            resumed_copy.init_credentials().unwrap().gid
        ),
        (1000, 1000)
    );
    assert_eq!(resumed_copy.write_tty(b"copy\n").unwrap(), 5);
    assert_eq!(resumed_copy.run_steps(200_000).status, RunStatus::PtyWait);
    let copy_output = String::from_utf8_lossy(&resumed_copy.drain_tty_output()).into_owned();
    assert!(copy_output.contains("line:copy"), "{copy_output:?}");
    assert_eq!(resumed_fork.write_tty(b"fork\n").unwrap(), 5);
    assert_eq!(resumed_fork.run_steps(200_000).status, RunStatus::PtyWait);
    let fork_output = String::from_utf8_lossy(&resumed_fork.drain_tty_output()).into_owned();
    assert!(fork_output.contains("line:fork"), "{fork_output:?}");
    assert!(!copy_output.contains("line:fork"), "{copy_output:?}");
    assert!(!fork_output.contains("line:copy"), "{fork_output:?}");

    // Legacy raw v17 session bytes remain readable for doctor/resume/export.
    let legacy = restore(&artifact).unwrap().snapshot().unwrap();
    assert!(legacy.starts_with(SNAPSHOT_MAGIC));
    assert!(!legacy.starts_with(ARTIFACT_MAGIC));
    fs::write(&box_session, &legacy).unwrap();

    let resumed_box = store.resume_session("box").unwrap().unwrap();
    assert!(resumed_box.has_tty());
    assert_eq!(store.export_live("box").unwrap(), artifact);
    assert_eq!(
        fs::read(&box_session).unwrap(),
        legacy,
        "export must not mutate the stored legacy session"
    );

    // The next save rewrites the canonical wrapper.
    store.save_session("box", &resumed_box).unwrap();
    let migrated = fs::read(&box_session).unwrap();
    assert!(migrated.starts_with(ARTIFACT_MAGIC));
    assert_eq!(migrated, artifact);
    assert_eq!(store.export_live("box").unwrap(), artifact);
}

#[test]
fn live_import_and_fork_reject_bad_inputs_transactionally() {
    let temp = TempDir::new("reject");
    let store = SandboxStore::new(&temp.path);
    let sandboxes = temp.path.join(SANDBOXES_DIR);

    let echo = Sandbox::builder()
        .program(fixture("echo"))
        .stdin(b"hello\n".to_vec())
        .build()
        .unwrap();
    let non_tty = encode(&echo).unwrap();
    let err = store.import_live("plain", &non_tty).unwrap_err();
    assert!(
        matches!(&err, ControlError::InvalidArtifact(message) if message.contains("terminal")),
        "unexpected error: {err:?}"
    );
    assert!(err.to_string().contains("terminal"));
    assert!(!sandboxes.join("plain").exists());

    let pty_artifact = paused_pty_artifact();
    assert!(validate(&pty_artifact).is_ok());
    let mut corrupt = pty_artifact.clone();
    let last = corrupt.len() - 1;
    corrupt[last] ^= 0x01;
    for (label, bytes) in [
        ("corrupt", corrupt.as_slice()),
        ("truncated", &pty_artifact[..pty_artifact.len() - 1]),
        ("foreign", b"not a snapshot".as_slice()),
    ] {
        let err = store.import_live("bad", bytes).unwrap_err();
        assert!(
            matches!(err, ControlError::InvalidArtifact(_)),
            "{label}: {err:?}"
        );
        assert!(!sandboxes.join("bad").exists(), "{label} left a sandbox");
    }

    store.create("idle", pty_image(), 5).unwrap();
    let err = store.export_live("idle").unwrap_err();
    assert!(
        matches!(&err, ControlError::NoLiveSession(name) if name == "idle"),
        "{err:?}"
    );
    assert_eq!(
        err.to_string(),
        "sandbox \"idle\" has no detached live session"
    );
    assert!(!sandboxes.join("copy").exists());
    let err = store.fork_live("idle", "copy").unwrap_err();
    assert!(
        matches!(&err, ControlError::NoLiveSession(name) if name == "idle"),
        "{err:?}"
    );
    assert!(!sandboxes.join("copy").exists());

    let err = store.export_live("ghost").unwrap_err();
    assert!(
        matches!(&err, ControlError::NotFound(name) if name == "ghost"),
        "{err:?}"
    );
    let err = store.fork_live("ghost", "copy").unwrap_err();
    assert!(
        matches!(&err, ControlError::NotFound(name) if name == "ghost"),
        "{err:?}"
    );
    assert!(!sandboxes.join("copy").exists());
    assert!(matches!(
        store.export_live("Bad Name"),
        Err(ControlError::InvalidName { .. })
    ));
    assert!(matches!(
        store.import_live("Bad Name", &pty_artifact),
        Err(ControlError::InvalidName { .. })
    ));

    // A non-tty artifact manually placed in a session marker is corrupt.
    let idle_session = sandboxes.join("idle").join(SESSION_FILE);
    fs::write(&idle_session, &non_tty).unwrap();
    let err = store.resume_session("idle").unwrap_err();
    assert!(
        matches!(&err, ControlError::CorruptStore(message) if message.contains("has no host-attached terminal")),
        "{err:?}"
    );
    let err = store.export_live("idle").unwrap_err();
    assert!(
        matches!(&err, ControlError::CorruptStore(message) if message.contains("has no host-attached terminal")),
        "{err:?}"
    );
    fs::remove_file(&idle_session).unwrap();

    // Existing destinations are untouched on import/fork AlreadyExists.
    store.create("dest", pty_image(), 99).unwrap();
    let dest = sandboxes.join("dest");
    let meta_before = fs::read(dest.join(MANIFEST_FILE)).unwrap();
    let image_before = fs::read(dest.join("fs.dinoefs")).unwrap();
    let entries_before = dir_entries(&dest);
    let err = store.import_live("dest", &pty_artifact).unwrap_err();
    assert!(
        matches!(&err, ControlError::AlreadyExists(name) if name == "dest"),
        "{err:?}"
    );
    assert_eq!(fs::read(dest.join(MANIFEST_FILE)).unwrap(), meta_before);
    assert_eq!(fs::read(dest.join("fs.dinoefs")).unwrap(), image_before);
    assert!(!dest.join(SESSION_FILE).exists());
    assert_eq!(dir_entries(&dest), entries_before);

    store.create("src", pty_image(), 7).unwrap();
    let sandbox = start_pty_session(&store, "src");
    store.save_session("src", &sandbox).unwrap();
    let src_session = sandboxes.join("src").join(SESSION_FILE);
    let src_bytes = fs::read(&src_session).unwrap();
    let err = store.fork_live("src", "dest").unwrap_err();
    assert!(
        matches!(&err, ControlError::AlreadyExists(name) if name == "dest"),
        "{err:?}"
    );
    assert_eq!(fs::read(&src_session).unwrap(), src_bytes);
    assert_eq!(fs::read(dest.join(MANIFEST_FILE)).unwrap(), meta_before);
    assert_eq!(fs::read(dest.join("fs.dinoefs")).unwrap(), image_before);
    assert!(!dest.join(SESSION_FILE).exists());
    assert_eq!(dir_entries(&dest), entries_before);

    assert!(matches!(
        store.fork_live("src", "Bad Name"),
        Err(ControlError::InvalidName { .. })
    ));
    assert_eq!(fs::read(&src_session).unwrap(), src_bytes);

    // Corrupt stored sessions keep corrupt-store diagnostics for resume/export/fork.
    fs::write(&src_session, b"not-a-snapshot").unwrap();
    let err = store.export_live("src").unwrap_err();
    assert!(
        matches!(&err, ControlError::CorruptStore(message) if message.contains("invalid session snapshot for sandbox \"src\"")),
        "{err:?}"
    );
    assert!(store.resume_session("src").is_err());
    assert!(store.fork_live("src", "fresh").is_err());
    assert!(!sandboxes.join("fresh").exists());
}

#[test]
fn import_live_derives_manifest_identity_and_preserves_live_state() {
    let temp = TempDir::new("identity");
    let store = SandboxStore::new(&temp.path);
    let mut sandbox = Sandbox::builder()
        .filesystem_image(pty_image())
        .program(fixture("ptytool"))
        .program_name("/bin/sh")
        .arg("-i")
        .env("PATH", "/bin")
        .env("HOME", "/tmp")
        .attach_tty(24, 80)
        .max_steps(654_321)
        .uid(7)
        .gid(8)
        .groups([10, 9])
        .build()
        .unwrap();
    assert_eq!(sandbox.run_steps(200_000).status, RunStatus::PtyWait);
    assert_eq!(sandbox.write_tty(b"hi\n").unwrap(), 3);
    assert_eq!(sandbox.run_steps(200_000).status, RunStatus::PtyWait);
    let artifact = encode(&sandbox).unwrap();

    let info = store.import_live("ident", &artifact).unwrap();
    assert_eq!(info.name, "ident");
    assert_eq!(info.seed, DEFAULT_SEED);
    assert!(info.snapshots.is_empty());
    let dir = temp.path.join(SANDBOXES_DIR).join("ident");
    assert_eq!(
        fs::read(dir.join(MANIFEST_FILE)).unwrap(),
        format!(
            "{{\"format\":2,\"name\":\"ident\",\"seed\":\"{DEFAULT_SEED}\",\"uid\":7,\"gid\":8,\"groups\":[9,10]}}"
        )
        .into_bytes()
    );
    assert_eq!(fs::read(dir.join(SESSION_FILE)).unwrap(), artifact);
    let image = FilesystemImage::decode(&fs::read(dir.join("fs.dinoefs")).unwrap()).unwrap();
    assert_eq!(
        image.read_file("/bin/sh"),
        Some(fixture("ptytool")),
        "imported filesystem must match the restored machine"
    );

    let resumed = store.resume_session("ident").unwrap().unwrap();
    assert_eq!(resumed.step_limit(), 654_321);
    let credentials = resumed.init_credentials().unwrap();
    assert_eq!((credentials.uid, credentials.gid), (7, 8));
    assert_eq!(credentials.groups, vec![9, 10]);
    assert!(resumed.has_tty());
}

#[test]
fn save_session_maps_live_network_state_to_core_error_without_writing() {
    let temp = TempDir::new("network");
    let store = SandboxStore::new(&temp.path);
    store.create("box", pty_image(), 7).unwrap();
    let policy = NetworkPolicy::new()
        .allow_tcp("127.0.0.1".parse().unwrap(), 8080)
        .unwrap();
    let mut sandbox = Sandbox::builder()
        .program(fixture("netwait"))
        .program_name("/bin/netwait")
        .network_policy(policy)
        .build()
        .unwrap();
    let result = sandbox.run();
    assert_eq!(result.status, RunStatus::NetworkWait, "{result:?}");
    let err = store.save_session("box", &sandbox).unwrap_err();
    assert!(
        matches!(err, ControlError::Core(dinoe_core::Error::Snapshot(ref message)) if message.contains("live network")),
        "{err:?}"
    );
    let session = temp.path.join(SANDBOXES_DIR).join("box").join(SESSION_FILE);
    assert!(!session.exists());
}
