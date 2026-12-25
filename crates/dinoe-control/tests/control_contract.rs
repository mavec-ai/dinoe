use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use dinoe_control::{
    ControlError, ExecOptions, HostTree, IdentityOverrides, MANIFEST_FILE, NameKind, SANDBOXES_DIR,
    SNAPSHOTS_DIR, SandboxIdentity, SandboxStore, apply_image_extras_with_modes, build_image,
    build_image_with_modes, collect_rootfs, validate_name,
};
use dinoe_core::{FilesystemImage, Limits, RunStatus};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "dinoe-control-{tag}-{}-{}",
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

fn test_image() -> FilesystemImage {
    let mut image = FilesystemImage::new();
    image.add_dir("/bin").unwrap();
    image.add_file("/bin/echo", &fixture("echo")).unwrap();
    image.add_file("/bin/persist", &fixture("persist")).unwrap();
    image.add_file("/bin/abi", &fixture("abi")).unwrap();
    image.add_file("/bin/exit", &fixture("exit_code")).unwrap();
    image.add_file("/bin/fault", &fixture("fault")).unwrap();
    image.add_symlink("/bin/echo-link", "echo").unwrap();
    image.add_file("/etc/motd", b"host-motd\n").unwrap();
    image
}

fn simple_image() -> FilesystemImage {
    let mut image = FilesystemImage::new();
    image.add_file("/bin/echo", &fixture("echo")).unwrap();
    image.add_file("/bin/persist", &fixture("persist")).unwrap();
    image
}

fn cred_image() -> FilesystemImage {
    let mut image = FilesystemImage::new();
    image.add_file("/bin/cred", &fixture("cred")).unwrap();
    image
}

fn stdout(result: &dinoe_core::RunResult) -> String {
    String::from_utf8_lossy(&result.stdout).into_owned()
}

fn info_by_name<'a>(
    infos: &'a [dinoe_control::SandboxInfo],
    name: &str,
) -> &'a dinoe_control::SandboxInfo {
    infos
        .iter()
        .find(|info| info.name == name)
        .unwrap_or_else(|| panic!("missing info for {name}"))
}

#[test]
fn name_validation_is_strict_and_path_safe() {
    for name in ["a", "worker-1", "a_b", "0", "a".repeat(64).as_str(), "1abc"] {
        validate_name(NameKind::Sandbox, name).unwrap();
        validate_name(NameKind::Snapshot, name).unwrap();
    }
    let invalid = [
        String::new(),
        ".".to_string(),
        "..".to_string(),
        "../x".to_string(),
        "a/b".to_string(),
        "a\\b".to_string(),
        ".hidden".to_string(),
        "-bad".to_string(),
        "_bad".to_string(),
        "UPPER".to_string(),
        "with space".to_string(),
        "snap.dot".to_string(),
        "é".to_string(),
        "a".repeat(65),
    ];
    for name in invalid {
        assert!(
            matches!(
                validate_name(NameKind::Sandbox, &name),
                Err(ControlError::InvalidName { .. })
            ),
            "expected invalid sandbox name {name:?}"
        );
        assert!(
            matches!(
                validate_name(NameKind::Snapshot, &name),
                Err(ControlError::InvalidName { .. })
            ),
            "expected invalid snapshot name {name:?}"
        );
    }
}

#[test]
fn create_exec_persistence_snapshots_forks_and_rm() {
    let temp = TempDir::new("lifecycle");
    let store = SandboxStore::new(&temp.path);
    assert!(store.ls().unwrap().is_empty());

    let info = store.create("dev", test_image(), 7).unwrap();
    assert_eq!(info.name, "dev");
    assert_eq!(info.seed, 7);
    assert!(info.snapshots.is_empty());
    let dir = temp.path.join(SANDBOXES_DIR).join("dev");
    assert_eq!(
        fs::read(dir.join(MANIFEST_FILE)).unwrap(),
        b"{\"format\":2,\"name\":\"dev\",\"seed\":\"7\",\"uid\":1000,\"gid\":1000,\"groups\":[]}"
    );
    assert!(dir.join("fs.dinoefs").is_file());
    assert!(dir.join(SNAPSHOTS_DIR).is_dir());
    assert!(matches!(
        store.create("dev", test_image(), 8),
        Err(ControlError::AlreadyExists(_))
    ));
    let mut too_many = FilesystemImage::new();
    for i in 0..=Limits::default().max_files {
        too_many.add_file(&format!("/f{i}"), b"").unwrap();
    }
    assert!(matches!(
        store.create("too-big", too_many, 0),
        Err(ControlError::LimitExceeded(_))
    ));
    assert!(!temp.path.join(SANDBOXES_DIR).join("too-big").exists());

    let listed = store.ls().unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].name, "dev");
    assert_eq!(listed[0].seed, 7);
    assert!(listed[0].snapshots.is_empty());

    // Basic exec + stdin + symlink program resolution.
    let echo = store
        .exec(
            "dev",
            "/bin/echo",
            &ExecOptions {
                stdin: b"hi\n".to_vec(),
                ..ExecOptions::default()
            },
        )
        .unwrap();
    assert_eq!(echo.status, RunStatus::Exited(0));
    assert_eq!(echo.stdout, b"echo:hi\n");
    assert!(echo.stderr.is_empty());
    assert!(echo.unsupported_syscalls.is_empty());

    let echo_link = store
        .exec(
            "dev",
            "/bin/echo-link",
            &ExecOptions {
                stdin: b"via-link\n".to_vec(),
                ..ExecOptions::default()
            },
        )
        .unwrap();
    assert_eq!(echo_link.status, RunStatus::Exited(0));
    assert_eq!(echo_link.stdout, b"echo:via-link\n");

    // Filesystem writes persist across exec calls.
    let first = store
        .exec("dev", "/bin/persist", &ExecOptions::default())
        .unwrap();
    assert_eq!(first.status, RunStatus::Exited(0));
    assert_eq!(stdout(&first), "count=0\n");
    let second = store
        .exec("dev", "/bin/persist", &ExecOptions::default())
        .unwrap();
    assert_eq!(stdout(&second), "count=1\n");

    // Args/env/programName/seed work through the control plane.
    let abi = store
        .exec(
            "dev",
            "/bin/abi",
            &ExecOptions {
                args: vec!["--arg".to_string()],
                env: vec![("DINOE_TEST".to_string(), "yes".to_string())],
                stdin: b"abcde".to_vec(),
                seed: Some(9),
                ..ExecOptions::default()
            },
        )
        .unwrap();
    assert_eq!(abi.status, RunStatus::Exited(0), "{}", stdout(&abi));
    let abi_out = stdout(&abi);
    assert!(abi_out.contains("argv0=/bin/abi\n"), "{abi_out}");
    assert!(abi_out.contains("argv1=--arg\n"), "{abi_out}");
    assert!(abi_out.contains("env=DINOE_TEST=yes\n"), "{abi_out}");
    assert!(abi_out.contains("motd=host-motd\n"), "{abi_out}");

    // Guest nonzero exit and fault are data; state remains usable.
    let exit = store
        .exec(
            "dev",
            "/bin/exit",
            &ExecOptions {
                args: vec!["300".to_string()],
                ..ExecOptions::default()
            },
        )
        .unwrap();
    assert_eq!(exit.status, RunStatus::Exited(44));
    assert_eq!(exit.stdout, b"bye\n");
    assert_eq!(exit.stderr, b"err\n");
    let fault = store
        .exec(
            "dev",
            "/bin/fault",
            &ExecOptions {
                args: vec!["ill".to_string()],
                ..ExecOptions::default()
            },
        )
        .unwrap();
    assert!(matches!(fault.status, RunStatus::Fault(_)));

    // Writes made before step-limit/fault stops are persisted.
    let spin = store
        .exec(
            "dev",
            "/bin/persist",
            &ExecOptions {
                args: vec!["spin".to_string()],
                max_steps: 2_000,
                ..ExecOptions::default()
            },
        )
        .unwrap();
    assert_eq!(spin.status, RunStatus::StepLimit);
    assert_eq!(stdout(&spin), "count=2\n");
    let fault_write = store
        .exec(
            "dev",
            "/bin/persist",
            &ExecOptions {
                args: vec!["fault".to_string()],
                ..ExecOptions::default()
            },
        )
        .unwrap();
    assert!(matches!(fault_write.status, RunStatus::Fault(_)));
    assert_eq!(stdout(&fault_write), "count=3\n");

    // Missing program leaves the stored image unchanged.
    assert!(matches!(
        store.exec("dev", "/no/such/program", &ExecOptions::default()),
        Err(ControlError::ProgramNotFound { .. })
    ));
    let after_missing = store
        .exec("dev", "/bin/persist", &ExecOptions::default())
        .unwrap();
    assert_eq!(stdout(&after_missing), "count=4\n");

    // Snapshot after count file reaches 5; snapshot is immutable and forkable.
    let snap = store.snap("dev", "clean").unwrap();
    assert_eq!(snap.snapshots, vec!["clean".to_string()]);
    assert!(matches!(
        store.snap("dev", "clean"),
        Err(ControlError::SnapshotExists { .. })
    ));
    assert!(matches!(
        store.snap("dev", "Bad.Snapshot"),
        Err(ControlError::InvalidName { .. })
    ));
    assert_eq!(store.snapshots("dev").unwrap(), vec!["clean".to_string()]);

    let current = store
        .exec("dev", "/bin/persist", &ExecOptions::default())
        .unwrap();
    assert_eq!(stdout(&current), "count=5\n");

    let copy = store.fork("dev", "copy", Some("clean")).unwrap();
    assert_eq!(copy.name, "copy");
    assert_eq!(copy.seed, 7);
    assert!(copy.snapshots.is_empty());
    let copy_first = store
        .exec("copy", "/bin/persist", &ExecOptions::default())
        .unwrap();
    assert_eq!(stdout(&copy_first), "count=5\n");
    let copy_second = store
        .exec("copy", "/bin/persist", &ExecOptions::default())
        .unwrap();
    assert_eq!(stdout(&copy_second), "count=6\n");

    // Dev branch is independent (it had count=6 after snapshot).
    let dev_after = store
        .exec("dev", "/bin/persist", &ExecOptions::default())
        .unwrap();
    assert_eq!(stdout(&dev_after), "count=6\n");

    // Fork current state (no snapshot) and duplicate/missing errors.
    let copy2 = store.fork("dev", "copy2", None).unwrap();
    assert!(copy2.snapshots.is_empty());
    let copy2_first = store
        .exec("copy2", "/bin/persist", &ExecOptions::default())
        .unwrap();
    assert_eq!(stdout(&copy2_first), "count=7\n");
    assert!(matches!(
        store.fork("dev", "copy", None),
        Err(ControlError::AlreadyExists(_))
    ));
    assert!(matches!(
        store.fork("dev", "copy3", Some("missing")),
        Err(ControlError::SnapshotNotFound { .. })
    ));
    assert!(matches!(
        store.fork("missing", "copy3", None),
        Err(ControlError::NotFound(_))
    ));
    assert!(matches!(
        store.fork("dev", "Bad Name", None),
        Err(ControlError::InvalidName { .. })
    ));

    let listed = store.ls().unwrap();
    assert_eq!(
        listed.iter().map(|i| i.name.as_str()).collect::<Vec<_>>(),
        vec!["copy", "copy2", "dev"]
    );
    assert_eq!(info_by_name(&listed, "dev").snapshots, vec!["clean"]);
    assert!(info_by_name(&listed, "copy").snapshots.is_empty());

    store.rm("copy2").unwrap();
    assert!(matches!(store.rm("copy2"), Err(ControlError::NotFound(_))));
    store.rm("dev").unwrap();
    assert!(!temp.path.join(SANDBOXES_DIR).join("dev").exists());
    let listed = store.ls().unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].name, "copy");
    assert!(matches!(store.ls().unwrap()[0].seed, 7));
}

#[test]
fn exec_with_small_step_limit_keeps_store_valid() {
    let temp = TempDir::new("limits");
    let store = SandboxStore::new(&temp.path);
    store.create("dev", test_image(), 0).unwrap();
    let result = store
        .exec(
            "dev",
            "/bin/persist",
            &ExecOptions {
                max_steps: 20,
                ..ExecOptions::default()
            },
        )
        .unwrap();
    // 20 instructions are not enough to finish the program; the filesystem
    // write may or may not have happened yet, but the store stays valid.
    assert_eq!(result.status, RunStatus::StepLimit);
    let next = store
        .exec("dev", "/bin/persist", &ExecOptions::default())
        .unwrap();
    assert_eq!(next.status, RunStatus::Exited(0));
}

#[cfg(unix)]
#[test]
fn rootfs_collection_is_bounded_and_symlinks_are_not_followed() {
    let temp = TempDir::new("rootfs");
    let root = temp.path.join("root");
    fs::create_dir_all(root.join("bin")).unwrap();
    fs::create_dir_all(root.join("etc")).unwrap();
    fs::create_dir_all(root.join("var/empty")).unwrap();
    fs::write(root.join("bin/echo"), fixture("echo")).unwrap();
    fs::write(root.join("etc/motd"), b"host-motd\n").unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&root, fs::Permissions::from_mode(0o751)).unwrap();
        fs::set_permissions(root.join("bin"), fs::Permissions::from_mode(0o750)).unwrap();
        fs::set_permissions(root.join("bin/echo"), fs::Permissions::from_mode(0o4750)).unwrap();
        fs::set_permissions(root.join("etc/motd"), fs::Permissions::from_mode(0o640)).unwrap();
        fs::set_permissions(root.join("var/empty"), fs::Permissions::from_mode(0o700)).unwrap();
    }
    std::os::unix::fs::symlink("motd", root.join("etc/link")).unwrap();
    std::os::unix::fs::symlink("/etc/motd", root.join("etc/abs-link")).unwrap();
    std::os::unix::fs::symlink("/etc", root.join("etc-dir-link")).unwrap();

    let limits = Limits::default();
    let tree = collect_rootfs(&root, &limits).unwrap();
    assert_eq!(
        tree.files
            .iter()
            .map(|(path, _)| path.as_str())
            .collect::<Vec<_>>(),
        vec!["/bin/echo", "/etc/motd"]
    );
    assert_eq!(
        tree.symlinks,
        vec![
            ("/etc/abs-link".to_string(), "/etc/motd".to_string()),
            ("/etc/link".to_string(), "motd".to_string()),
            ("/etc-dir-link".to_string(), "/etc".to_string()),
        ]
    );
    assert!(tree.dirs.contains(&"/var/empty".to_string()));
    assert_eq!(tree.root_mode, Some(0o751));
    assert_eq!(tree.dir_modes.get("/bin"), Some(&0o750));
    assert_eq!(tree.dir_modes.get("/var/empty"), Some(&0o700));
    assert_eq!(tree.file_modes.get("/bin/echo"), Some(&0o4750));
    assert_eq!(tree.file_modes.get("/etc/motd"), Some(&0o640));

    let image = build_image(
        Some(&tree),
        &[("/etc/override".to_string(), b"extra".to_vec())],
        &["/new-empty".to_string()],
        &[("/etc/extra-link".to_string(), "motd".to_string())],
        &limits,
    )
    .unwrap();
    assert_eq!(image.read_file("/etc/link"), Some(b"host-motd\n".to_vec()));
    assert_eq!(
        image.read_file("/etc/abs-link"),
        Some(b"host-motd\n".to_vec())
    );
    assert_eq!(image.read_file("/etc/override"), Some(b"extra".to_vec()));
    assert_eq!(image.metadata("/").unwrap().mode, 0o751);
    assert_eq!(image.metadata("/bin").unwrap().mode, 0o750);
    assert_eq!(image.metadata("/bin/echo").unwrap().mode, 0o4750);
    assert_eq!(image.metadata("/etc/motd").unwrap().mode, 0o640);
    assert_eq!(image.metadata("/var/empty").unwrap().mode, 0o700);
    assert_eq!(image.metadata("/etc/override").unwrap().mode, 0o644);
    assert_eq!(image.metadata("/new-empty").unwrap().mode, 0o755);
    assert_eq!(
        image.symlink_metadata("/etc/extra-link").unwrap().mode,
        0o777
    );

    // Explicit modes for extra preloads (CLI/--file and TS parity path).
    let mut explicit = FilesystemImage::new();
    apply_image_extras_with_modes(
        &mut explicit,
        &[("/bin/tool".to_string(), b"x".to_vec(), 0o751)],
        &[("/private".to_string(), Some(0o700))],
        &[("/link".to_string(), "bin/tool".to_string())],
        &limits,
    )
    .unwrap();
    assert_eq!(explicit.metadata("/bin/tool").unwrap().mode, 0o751);
    assert_eq!(explicit.metadata("/private").unwrap().mode, 0o700);
    assert_eq!(explicit.symlink_metadata("/link").unwrap().mode, 0o777);
    let explicit_tree = build_image_with_modes(
        Some(&tree),
        &[("/etc/tool".to_string(), b"y".to_vec(), 0o600)],
        &[("/mode-dir".to_string(), Some(0o711))],
        &[],
        &limits,
    )
    .unwrap();
    assert_eq!(explicit_tree.metadata("/bin/echo").unwrap().mode, 0o4750);
    assert_eq!(explicit_tree.metadata("/etc/tool").unwrap().mode, 0o600);
    assert_eq!(explicit_tree.metadata("/mode-dir").unwrap().mode, 0o711);

    // Extra files replace rootfs files when the same path is provided.
    let mut root2 = root.clone();
    root2.push("etc/motd");
    let image2 = build_image(
        Some(&tree),
        &[("/etc/motd".to_string(), b"replaced\n".to_vec())],
        &[],
        &[],
        &limits,
    )
    .unwrap();
    assert_eq!(image2.read_file("/etc/motd"), Some(b"replaced\n".to_vec()));

    // Limit enforcement happens before reading unbounded data.
    let tiny_file = Limits {
        max_file_bytes: 4,
        ..Limits::default()
    };
    assert!(matches!(
        collect_rootfs(&root, &tiny_file),
        Err(ControlError::LimitExceeded(_))
    ));
    let tiny_total = Limits {
        max_fs_bytes: 4,
        ..Limits::default()
    };
    assert!(matches!(
        collect_rootfs(&root, &tiny_total),
        Err(ControlError::LimitExceeded(_))
    ));
    let tiny_entries = Limits {
        max_files: 2,
        ..Limits::default()
    };
    assert!(matches!(
        collect_rootfs(&root, &tiny_entries),
        Err(ControlError::LimitExceeded(_))
    ));

    // Non-regular host entries are rejected.
    let socket_dir = temp.path.join("socket-root");
    fs::create_dir_all(&socket_dir).unwrap();
    let _listener = std::os::unix::net::UnixListener::bind(socket_dir.join("sock")).unwrap();
    assert!(matches!(
        collect_rootfs(&socket_dir, &limits),
        Err(ControlError::HostEntry { .. })
    ));

    // A file rootfs is rejected.
    let file = temp.path.join("not-a-dir");
    fs::write(&file, b"x").unwrap();
    assert!(matches!(
        collect_rootfs(&file, &limits),
        Err(ControlError::HostEntry { .. })
    ));
    assert!(matches!(
        collect_rootfs(&temp.path.join("missing"), &limits),
        Err(ControlError::HostIo { .. })
    ));

    // Missing/extra build_image validation.
    let tree = HostTree::default();
    assert!(
        build_image(
            Some(&tree),
            &[("/".to_string(), b"x".to_vec())],
            &[],
            &[],
            &limits
        )
        .is_err()
    );
}

#[cfg(unix)]
#[test]
fn collect_rootfs_accepts_template_sized_userlands() {
    use std::io::Write;
    let temp = TempDir::new("template-rootfs");
    let root = temp.path.join("rootfs");
    fs::create_dir_all(root.join("usr/lib")).unwrap();
    fs::create_dir_all(root.join("bin")).unwrap();
    // Real distributions exceed the old 16 MiB / 8 MiB / 4096-entry limits.
    let big = root.join("usr/lib/libpython.so");
    let mut file = fs::File::create(&big).unwrap();
    file.set_len(20 * 1024 * 1024).unwrap();
    file.write_all(b"tail").unwrap();
    for i in 0..4200 {
        fs::write(root.join(format!("bin/tool-{i:04}")), b"x").unwrap();
    }
    let tree = collect_rootfs(&root, &Limits::default()).unwrap();
    assert!(
        tree.files
            .iter()
            .any(|(path, _)| path == "/usr/lib/libpython.so")
    );
    assert!(tree.files.iter().any(|(path, _)| path == "/bin/tool-4199"));
    let image = build_image_with_modes(Some(&tree), &[], &[], &[], &Limits::default()).unwrap();
    image.validate(&Limits::default()).unwrap();
}

#[test]
fn rootfs_root_symlink_bypass_with_dot_or_trailing_separator_is_rejected() {
    let temp = TempDir::new("rootfs-root-link");
    let root = temp.path.join("root");
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("motd"), b"hi\n").unwrap();
    let link = temp.path.join("root-link");
    std::os::unix::fs::symlink(&root, &link).unwrap();
    let limits = Limits::default();
    for raw in [
        link.clone(),
        PathBuf::from(format!("{}/", link.display())),
        link.join("."),
        PathBuf::from(format!("{}/./", link.display())),
    ] {
        let err = collect_rootfs(&raw, &limits).unwrap_err();
        assert!(
            err.to_string().contains("not a directory"),
            "unexpected error for {}: {err}",
            raw.display()
        );
    }
    // Normalizing a `.` suffix on a real directory still works.
    let tree = collect_rootfs(&root.join("."), &limits).unwrap();
    assert_eq!(tree.files.len(), 1);
}

#[test]
fn corrupt_store_and_manifest_data_is_rejected_without_panics() {
    let temp = TempDir::new("corrupt");
    let store = SandboxStore::new(&temp.path);
    store.create("dev", simple_image(), 42).unwrap();
    let dir = temp.path.join(SANDBOXES_DIR).join("dev");
    let meta_path = dir.join(MANIFEST_FILE);
    let image_path = dir.join("fs.dinoefs");
    let original_meta = fs::read(&meta_path).unwrap();
    let original_image = fs::read(&image_path).unwrap();

    // Manifest validation.
    fs::write(&meta_path, b"not json").unwrap();
    assert!(matches!(
        store.exec("dev", "/bin/echo", &ExecOptions::default()),
        Err(ControlError::InvalidManifest { .. })
    ));
    assert!(matches!(
        store.ls(),
        Err(ControlError::InvalidManifest { .. })
    ));
    let bad_cases: &[&[u8]] = &[
        b"{\"format\":3,\"name\":\"dev\",\"seed\":\"42\"}",
        b"{\"format\":2,\"name\":\"dev\",\"seed\":\"42\"}",
        b"{\"format\":2,\"name\":\"dev\",\"seed\":\"42\",\"uid\":1000,\"gid\":1000,\"groups\":[],\"extra\":1}",
        b"{\"format\":2,\"name\":\"dev\",\"seed\":\"42\",\"uid\":-1,\"gid\":1000,\"groups\":[]}",
        b"{\"format\":2,\"name\":\"dev\",\"seed\":\"42\",\"uid\":4294967296,\"gid\":1000,\"groups\":[]}",
        b"{\"format\":2,\"name\":\"dev\",\"seed\":\"42\",\"uid\":\"1\",\"gid\":1000,\"groups\":[]}",
        b"{\"format\":2,\"name\":\"dev\",\"seed\":\"42\",\"uid\":1000,\"gid\":1000,\"groups\":\"1\"}",
        b"{\"format\":2,\"name\":\"dev\",\"seed\":\"42\",\"uid\":1000,\"gid\":1000,\"groups\":[-1]}",
        b"{\"format\":2,\"name\":\"dev\",\"seed\":\"42\",\"uid\":1000,\"gid\":1000,\"groups\":[4294967295]}",
        b"{\"format\":2,\"name\":\"dev\",\"seed\":\"42\",\"uid\":1000,\"gid\":1000,\"groups\":[1,1.5]}",
        b"{\"format\":2,\"name\":\"dev\",\"seed\":\"42\",\"uid\":1000,\"gid\":1000,\"groups\":[1,2],\"uid\":1000}",
        b"{\"format\":2,\"name\":\"dev\",\"seed\":\"42\",\"uid\":1000,\"gid\":1000,\"groups\":[1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1]}",
        b"{\"format\":1,\"name\":\"other\",\"seed\":\"42\"}",
        b"{\"format\":1,\"name\":\"dev\",\"seed\":\"042\"}",
        b"{\"format\":1,\"name\":\"dev\",\"seed\":\"-1\"}",
        b"{\"format\":1,\"name\":\"dev\",\"seed\":\"18446744073709551616\"}",
        b"{\"format\":1,\"name\":\"dev\",\"seed\":\"abc\"}",
        b"{\"format\":1,\"name\":\"dev\",\"seed\":\"42\",\"extra\":1}",
        b"{\"format\":1,\"name\":\"dev\"}",
        b"\"str\"",
        b"{",
        b"",
    ];
    for raw in bad_cases {
        fs::write(&meta_path, raw).unwrap();
        assert!(
            matches!(
                store.snapshots("dev"),
                Err(ControlError::InvalidManifest { .. })
            ),
            "meta case {:?}",
            String::from_utf8_lossy(raw)
        );
    }
    fs::write(&meta_path, &original_meta).unwrap();
    assert!(store.snapshots("dev").unwrap().is_empty());

    // Corrupt image data.
    let mut bad = original_image.clone();
    let last = bad.len() - 1;
    bad[last] ^= 0xff;
    fs::write(&image_path, &bad).unwrap();
    assert!(matches!(
        store.exec("dev", "/bin/echo", &ExecOptions::default()),
        Err(ControlError::CorruptImage { .. })
    ));
    assert!(matches!(
        store.snap("dev", "s"),
        Err(ControlError::CorruptImage { .. })
    ));
    fs::write(&image_path, &original_image[..10]).unwrap();
    assert!(matches!(
        store.snap("dev", "s"),
        Err(ControlError::CorruptImage { .. })
    ));
    fs::write(&image_path, &original_image).unwrap();

    // Missing fs/meta and non-directory entries.
    fs::remove_file(&image_path).unwrap();
    assert!(matches!(
        store.exec("dev", "/bin/echo", &ExecOptions::default()),
        Err(ControlError::CorruptImage { .. })
    ));
    fs::write(&image_path, &original_image).unwrap();
    fs::remove_file(&meta_path).unwrap();
    assert!(matches!(
        store.ls(),
        Err(ControlError::InvalidManifest { .. })
    ));
    fs::write(&meta_path, &original_meta).unwrap();

    // Corrupt snapshot data.
    store.snap("dev", "good").unwrap();
    let snap_path = dir.join(SNAPSHOTS_DIR).join("good.dinoefs");
    let mut snap = fs::read(&snap_path).unwrap();
    let last = snap.len() - 1;
    snap[last] ^= 0xff;
    fs::write(&snap_path, snap).unwrap();
    assert!(matches!(
        store.fork("dev", "copy", Some("good")),
        Err(ControlError::CorruptImage { .. })
    ));

    // Unexpected entries in store directories and temp files.
    fs::create_dir_all(temp.path.join(SANDBOXES_DIR).join(".tmp-123")).unwrap();
    let listed = store.ls().unwrap();
    assert_eq!(listed.len(), 1);
    fs::create_dir_all(temp.path.join(SANDBOXES_DIR).join("Bad Name")).unwrap();
    assert!(matches!(store.ls(), Err(ControlError::CorruptStore(_))));
    fs::remove_dir_all(temp.path.join(SANDBOXES_DIR).join("Bad Name")).unwrap();
    fs::write(dir.join(SNAPSHOTS_DIR).join("unexpected.txt"), b"x").unwrap();
    assert!(matches!(
        store.snapshots("dev"),
        Err(ControlError::CorruptStore(_))
    ));
    fs::remove_file(dir.join(SNAPSHOTS_DIR).join("unexpected.txt")).unwrap();
    fs::remove_dir_all(temp.path.join(SANDBOXES_DIR).join(".tmp-123")).unwrap();

    // Symlinked manifest/image are not regular files.
    #[cfg(unix)]
    {
        let outside = temp.path.join("outside");
        fs::write(&outside, &original_meta).unwrap();
        fs::remove_file(&meta_path).unwrap();
        std::os::unix::fs::symlink(&outside, &meta_path).unwrap();
        assert!(matches!(
            store.ls(),
            Err(ControlError::InvalidManifest { .. })
        ));
        fs::remove_file(&meta_path).unwrap();
        fs::write(&meta_path, &original_meta).unwrap();
        let outside_img = temp.path.join("outside-img");
        fs::write(&outside_img, &original_image).unwrap();
        fs::remove_file(&image_path).unwrap();
        std::os::unix::fs::symlink(&outside_img, &image_path).unwrap();
        assert!(matches!(
            store.exec("dev", "/bin/echo", &ExecOptions::default()),
            Err(ControlError::CorruptImage { .. })
        ));
    }
}

#[cfg(unix)]
#[test]
fn store_symlinked_directories_and_sandbox_entries_are_rejected() {
    let temp = TempDir::new("dir-safety");
    let store = SandboxStore::new(&temp.path);
    store.create("real", simple_image(), 0).unwrap();

    // Symlinked sandbox entry itself is rejected.
    let outside = TempDir::new("outside");
    fs::create_dir_all(outside.path.join("victim")).unwrap();
    let link = temp.path.join(SANDBOXES_DIR).join("link");
    std::os::unix::fs::symlink(outside.path.join("victim"), &link).unwrap();
    assert!(matches!(
        store.ls(),
        Err(ControlError::InvalidManifest { .. })
    ));
    assert!(matches!(
        store.rm("link"),
        Err(ControlError::CorruptStore(_))
    ));
    assert!(outside.path.join("victim").is_dir());
    fs::remove_file(&link).unwrap();

    // Symlinked snapshots/ directory is never followed for reads or writes.
    let snapshots = temp.path.join(SANDBOXES_DIR).join("real/snapshots");
    fs::remove_dir(&snapshots).unwrap();
    let snap_outside = TempDir::new("snap-outside");
    std::os::unix::fs::symlink(&snap_outside.path, &snapshots).unwrap();
    assert!(matches!(
        store.snapshots("real"),
        Err(ControlError::CorruptStore(_))
    ));
    assert!(matches!(store.ls(), Err(ControlError::CorruptStore(_))));
    assert!(matches!(
        store.snap("real", "s"),
        Err(ControlError::CorruptStore(_))
    ));
    assert!(matches!(
        store.fork("real", "copy", Some("s")),
        Err(ControlError::CorruptStore(_))
    ));
    assert!(fs::read_dir(&snap_outside.path).unwrap().next().is_none());
    fs::remove_file(&snapshots).unwrap();
    fs::create_dir(&snapshots).unwrap();
    store.rm("real").unwrap();

    // Symlinked sandboxes/ directory is rejected for every operation.
    let temp2 = TempDir::new("store-root-symlink");
    fs::create_dir_all(temp2.path.join("store")).unwrap();
    let outside_sandboxes = TempDir::new("outside-sandboxes");
    std::os::unix::fs::symlink(
        &outside_sandboxes.path,
        temp2.path.join("store").join(SANDBOXES_DIR),
    )
    .unwrap();
    let store2 = SandboxStore::new(temp2.path.join("store"));
    assert!(matches!(store2.ls(), Err(ControlError::CorruptStore(_))));
    assert!(matches!(
        store2.create("x", simple_image(), 0),
        Err(ControlError::CorruptStore(_))
    ));
    assert!(matches!(store2.rm("x"), Err(ControlError::CorruptStore(_))));
    assert!(matches!(
        store2.exec("x", "/bin/echo", &ExecOptions::default()),
        Err(ControlError::CorruptStore(_))
    ));
    assert!(
        fs::read_dir(&outside_sandboxes.path)
            .unwrap()
            .next()
            .is_none()
    );
}

#[test]
fn manifest_v2_identity_roundtrip_overrides_and_v1_compat() {
    let temp = TempDir::new("identity");
    let store = SandboxStore::new(&temp.path);
    let identity = SandboxIdentity::new(1234, 2345, vec![7, 8]);
    let info = store
        .create_with_identity("id", cred_image(), 9, &identity)
        .unwrap();
    assert_eq!(info.name, "id");
    assert_eq!(info.seed, 9);
    let meta_path = temp.path.join(SANDBOXES_DIR).join("id").join(MANIFEST_FILE);
    let manifest =
        b"{\"format\":2,\"name\":\"id\",\"seed\":\"9\",\"uid\":1234,\"gid\":2345,\"groups\":[7,8]}";
    assert_eq!(fs::read(&meta_path).unwrap(), manifest);

    let report = |result: &dinoe_core::RunResult| -> String {
        assert_eq!(result.status, RunStatus::Exited(0), "{}", stdout(result));
        stdout(result)
    };
    let first = store
        .exec("id", "/bin/cred", &ExecOptions::default())
        .unwrap();
    assert_eq!(
        report(&first),
        "uid=1234 euid=1234 gid=2345 egid=2345\n\
resuid=1234.1234.1234 resgid=2345.2345.2345\n\
groups=2 list=7,8\n\
auxv=1234.1234.2345.2345.0\n"
    );

    // Overrides apply per call and do not modify the manifest or identity.
    let all = store
        .exec_with_identity(
            "id",
            "/bin/cred",
            &ExecOptions::default(),
            &IdentityOverrides {
                uid: Some(0),
                gid: Some(0),
                groups: Some(vec![9]),
            },
        )
        .unwrap();
    assert_eq!(
        report(&all),
        "uid=0 euid=0 gid=0 egid=0\n\
resuid=0.0.0 resgid=0.0.0\n\
groups=1 list=9\n\
auxv=0.0.0.0.0\n"
    );
    let partial = store
        .exec_with_identity(
            "id",
            "/bin/cred",
            &ExecOptions::default(),
            &IdentityOverrides {
                uid: Some(2000),
                gid: None,
                groups: Some(Vec::new()),
            },
        )
        .unwrap();
    assert_eq!(
        report(&partial),
        "uid=2000 euid=2000 gid=2345 egid=2345\n\
resuid=2000.2000.2000 resgid=2345.2345.2345\n\
groups=0 list=\n\
auxv=2000.2000.2345.2345.0\n"
    );
    assert_eq!(fs::read(&meta_path).unwrap(), manifest);

    // Fork copies the persisted identity into a new format-2 manifest.
    store.fork("id", "copy", None).unwrap();
    let copy_meta = fs::read(
        temp.path
            .join(SANDBOXES_DIR)
            .join("copy")
            .join(MANIFEST_FILE),
    )
    .unwrap();
    assert_eq!(
        copy_meta,
        b"{\"format\":2,\"name\":\"copy\",\"seed\":\"9\",\"uid\":1234,\"gid\":2345,\"groups\":[7,8]}"
    );
    let copied = store
        .exec("copy", "/bin/cred", &ExecOptions::default())
        .unwrap();
    assert_eq!(report(&copied), report(&first));

    // Invalid identities are rejected before creating state or running.
    let too_many = vec![1; 65];
    assert!(matches!(
        store.create_with_identity(
            "bad",
            cred_image(),
            0,
            &SandboxIdentity::new(1000, 1000, too_many.clone())
        ),
        Err(ControlError::InvalidIdentity(_))
    ));
    assert!(!temp.path.join(SANDBOXES_DIR).join("bad").exists());
    let before = fs::read(store_image_path(&temp, "id")).unwrap();
    assert!(matches!(
        store.exec_with_identity(
            "id",
            "/bin/cred",
            &ExecOptions::default(),
            &IdentityOverrides {
                uid: None,
                gid: None,
                groups: Some(too_many),
            },
        ),
        Err(ControlError::InvalidIdentity(_))
    ));
    assert_eq!(fs::read(store_image_path(&temp, "id")).unwrap(), before);

    // Legacy format-1 manifests read with default identity.
    store.create("legacyid", cred_image(), 7).unwrap();
    let legacy_meta = temp
        .path
        .join(SANDBOXES_DIR)
        .join("legacyid")
        .join(MANIFEST_FILE);
    fs::write(
        &legacy_meta,
        b"{\"format\":1,\"name\":\"legacyid\",\"seed\":\"7\"}",
    )
    .unwrap();
    let listed = store.ls().unwrap();
    assert_eq!(info_by_name(&listed, "legacyid").seed, 7);
    let legacy = store
        .exec("legacyid", "/bin/cred", &ExecOptions::default())
        .unwrap();
    assert_eq!(
        report(&legacy),
        "uid=1000 euid=1000 gid=1000 egid=1000\n\
resuid=1000.1000.1000 resgid=1000.1000.1000\n\
groups=0 list=\n\
auxv=1000.1000.1000.1000.0\n"
    );
    store.fork("legacyid", "legacycopy", None).unwrap();
    let legacy_copy_meta = fs::read(
        temp.path
            .join(SANDBOXES_DIR)
            .join("legacycopy")
            .join(MANIFEST_FILE),
    )
    .unwrap();
    assert_eq!(
        legacy_copy_meta,
        b"{\"format\":2,\"name\":\"legacycopy\",\"seed\":\"7\",\"uid\":1000,\"gid\":1000,\"groups\":[]}"
    );

    // SandboxIdentity/Metadata conversion and validation.
    assert_eq!(SandboxIdentity::default().uid, 1000);
    assert_eq!(SandboxIdentity::default().gid, 1000);
    assert!(SandboxIdentity::default().groups.is_empty());
    assert_eq!(
        SandboxIdentity::default().to_credentials().unwrap(),
        dinoe_core::Credentials::new(1000, 1000, Vec::new())
    );
    assert!(SandboxIdentity::new(1, 2, vec![3; 65]).validate().is_err());
    assert!(
        SandboxIdentity::new(1, 2, vec![u32::MAX])
            .validate()
            .is_err()
    );
    let applied = IdentityOverrides {
        uid: Some(4),
        gid: Some(5),
        groups: Some(vec![6]),
    }
    .apply(&SandboxIdentity::default())
    .unwrap();
    assert_eq!(applied, SandboxIdentity::new(4, 5, vec![6]));
}

fn store_image_path(temp: &TempDir, name: &str) -> PathBuf {
    temp.path.join(SANDBOXES_DIR).join(name).join("fs.dinoefs")
}

fn meta_image() -> FilesystemImage {
    let mut image = FilesystemImage::new();
    image.add_file("/bin/meta", &fixture("meta")).unwrap();
    image
}

fn v1_echo_blob(echo: &[u8]) -> Vec<u8> {
    fn fnv1a64(bytes: &[u8]) -> u64 {
        let mut hash = 0xcbf2_9ce4_8422_2325u64;
        for byte in bytes {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        hash
    }
    let mut payload = Vec::new();
    payload.extend_from_slice(&1u32.to_le_bytes());
    payload.extend_from_slice(&4u32.to_le_bytes());
    payload.extend_from_slice(b"/bin");
    payload.extend_from_slice(&1u32.to_le_bytes());
    payload.extend_from_slice(&(b"/bin/echo".len() as u32).to_le_bytes());
    payload.extend_from_slice(b"/bin/echo");
    payload.extend_from_slice(&(echo.len() as u32).to_le_bytes());
    payload.extend_from_slice(echo);
    payload.extend_from_slice(&0u32.to_le_bytes());
    let mut blob = Vec::new();
    blob.extend_from_slice(b"DINOEFS\0");
    blob.extend_from_slice(&1u16.to_le_bytes());
    blob.extend_from_slice(&fnv1a64(&payload).to_le_bytes());
    blob.extend_from_slice(&payload);
    blob
}

#[test]
fn store_persists_metadata_hardlinks_and_loads_v1_images() {
    let temp = TempDir::new("meta");
    let store = SandboxStore::new(temp.path.join("store"));
    store
        .create_with_identity(
            "meta",
            meta_image(),
            5,
            &SandboxIdentity {
                uid: 0,
                gid: 0,
                groups: Vec::new(),
            },
        )
        .unwrap();
    let first = store
        .exec("meta", "/bin/meta", &ExecOptions::default())
        .unwrap();
    assert_eq!(first.status, RunStatus::Exited(0));
    let text = stdout(&first);
    assert!(
        text.contains("chmod mode=100600 nlink=2 uid=1234 gid=42 size=6"),
        "{text}"
    );
    assert!(
        text.contains("times=100.111:200.222:1700000005.0"),
        "{text}"
    );
    assert!(
        text.contains("symlink-link-ok=1 lstat-mode=120777"),
        "{text}"
    );
    assert!(text.contains("unlink=1 last=0 gone=-2"), "{text}");
    assert!(
        text.contains("mkdir mode=040755 nlink=2 uid=0 gid=0 size=0"),
        "{text}"
    );

    let image_path = temp.path.join("store/sandboxes/meta/fs.dinoefs");
    let raw = fs::read(&image_path).unwrap();
    assert_eq!(raw[8..10], 3u16.to_le_bytes());
    let image = FilesystemImage::decode(&raw).unwrap();
    assert_eq!(image.metadata("/tmp/a").unwrap().mode, 0o644);
    assert_eq!(image.metadata("/tmp/d").unwrap().mode, 0o755);
    assert_eq!(image.symlink_metadata("/tmp/s").unwrap().mode, 0o777);
    assert_eq!(image.read_file("/tmp/t"), Some(Vec::new()));

    let verify_opts = ExecOptions {
        args: vec!["verify".to_string()],
        ..ExecOptions::default()
    };
    let verified = store.exec("meta", "/bin/meta", &verify_opts).unwrap();
    assert_eq!(verified.status, RunStatus::Exited(0));
    assert_eq!(verified.stdout, b"verify-ok=1\n");
    store.snap("meta", "meta-snap").unwrap();
    store.fork("meta", "copy", Some("meta-snap")).unwrap();
    let copy_verified = store.exec("copy", "/bin/meta", &verify_opts).unwrap();
    assert_eq!(copy_verified.stdout, b"verify-ok=1\n");

    // A legacy v1 store image remains readable; exec re-encodes it as v3.
    store.create("legacy", simple_image(), 7).unwrap();
    let legacy_path = temp.path.join("store/sandboxes/legacy/fs.dinoefs");
    fs::write(&legacy_path, v1_echo_blob(&fixture("echo"))).unwrap();
    let legacy = store
        .exec(
            "legacy",
            "/bin/echo",
            &ExecOptions {
                stdin: b"legacy\n".to_vec(),
                ..ExecOptions::default()
            },
        )
        .unwrap();
    assert_eq!(legacy.status, RunStatus::Exited(0));
    assert_eq!(legacy.stdout, b"echo:legacy\n");
    let upgraded = fs::read(&legacy_path).unwrap();
    assert_eq!(upgraded[8..10], 3u16.to_le_bytes());
    assert_eq!(
        FilesystemImage::decode(&upgraded)
            .unwrap()
            .metadata("/bin/echo"),
        Some(dinoe_core::NodeMeta::file_default())
    );
}

#[cfg(unix)]
#[test]
fn rootfs_with_standard_dev_symlinks_builds_valid_image() {
    let temp = TempDir::new("rootfs-dev-links");
    let root = temp.path.join("root");
    fs::create_dir_all(root.join("bin")).unwrap();
    fs::create_dir_all(root.join("dev")).unwrap();
    fs::write(root.join("bin/echo"), fixture("echo")).unwrap();
    fs::write(root.join("dev/null"), b"host-null\n").unwrap();
    std::os::unix::fs::symlink("/proc/self/fd", root.join("dev/fd")).unwrap();
    std::os::unix::fs::symlink("/proc/self/fd/0", root.join("dev/stdin")).unwrap();
    std::os::unix::fs::symlink("/proc/self/fd/1", root.join("dev/stdout")).unwrap();
    std::os::unix::fs::symlink("/proc/self/fd/2", root.join("dev/stderr")).unwrap();

    let limits = Limits::default();
    let tree = collect_rootfs(&root, &limits).unwrap();
    assert_eq!(tree.symlinks.len(), 4);
    let image = build_image(Some(&tree), &[], &[], &[], &limits).unwrap();
    // Host rootfs symlinks are preserved and the preloaded /dev/null wins over
    // the built-in character device; missing defaults are still seeded.
    assert_eq!(image.read_file("/dev/null"), Some(b"host-null\n".to_vec()));
    assert_eq!(image.device_id("/dev/null"), None);
    assert_eq!(
        image.device_id("/dev/zero"),
        Some(dinoe_core::DeviceId::new(1, 5).unwrap())
    );
    assert_eq!(image.symlink_metadata("/dev/fd").unwrap().mode, 0o777);
    assert_eq!(image.symlink_metadata("/dev/stdin").unwrap().mode, 0o777);

    // Same tree goes through the store creation path used by the CLI/SDK.
    let store = SandboxStore::new(temp.path.join("store"));
    let image = build_image(Some(&tree), &[], &[], &[], &limits).unwrap();
    let info = store.create("with-dev-links", image, 1).unwrap();
    assert_eq!(info.name, "with-dev-links");
}

#[test]
fn hostfs_device_extras_and_default_devices_build_valid_images() {
    let limits = Limits::default();
    let image = dinoe_control::build_image_with_modes_and_devices(
        None,
        &[("/tmp/file".to_string(), b"x".to_vec(), 0o640)],
        &[("/tmp/dir".to_string(), Some(0o700))],
        &[("/tmp/dev".to_string(), 1, 3, 0o600)],
        &[("/tmp/link".to_string(), "/tmp/file".to_string())],
        &limits,
    )
    .unwrap();
    assert_eq!(
        image.device_id("/tmp/dev"),
        Some(dinoe_core::DeviceId::new(1, 3).unwrap())
    );
    assert_eq!(image.symlink_metadata("/tmp/dev").unwrap().mode, 0o600);
    assert_eq!(
        image.device_id("/dev/zero"),
        Some(dinoe_core::DeviceId::new(1, 5).unwrap())
    );
    image.validate(&limits).unwrap();

    let mut image2 = dinoe_core::FilesystemImage::new();
    dinoe_control::apply_image_extras_with_devices(
        &mut image2,
        &[],
        &[],
        &[("/extra/full".to_string(), 1, 7, 0o666)],
        &[],
        &limits,
    )
    .unwrap();
    assert_eq!(
        image2.device_id("/extra/full"),
        Some(dinoe_core::DeviceId::new(1, 7).unwrap())
    );
    assert!(
        dinoe_control::apply_image_extras_with_devices(
            &mut image2,
            &[],
            &[],
            &[("/extra/bad".to_string(), 0x1000, 0, 0o666)],
            &[],
            &limits,
        )
        .is_err()
    );
}
