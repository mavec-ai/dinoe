use dinoe_core::{DeviceId, Error, FilesystemImage, NodeMeta, RunStatus, Sandbox, Timestamp};

const PROCDEV: &[u8] = include_bytes!("../../../guest/fixtures/procdev.elf");

fn procdev_sandbox(args: &[&str]) -> Sandbox {
    let mut builder = Sandbox::builder()
        .program(PROCDEV)
        .program_name("/bin/procdev")
        .file_with_mode("/bin/procdev", PROCDEV.to_vec(), 0o755);
    for arg in args {
        builder = builder.arg(*arg);
    }
    builder.build().unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[test]
fn procdev_fixture_runs_deterministically_and_exports_default_devices() {
    let mut first = procdev_sandbox(&[]);
    let a = first.run();
    assert_eq!(
        a.status,
        RunStatus::Exited(0),
        "stdout: {}",
        text(&a.stdout)
    );
    assert!(
        a.unsupported_syscalls.is_empty(),
        "{:?}",
        a.unsupported_syscalls
    );
    let out = text(&a.stdout);
    for expected in [
        "dev_null_stat=1\n",
        "dev_null_io=1\n",
        "dev_zero_io=1\n",
        "dev_full_io=1\n",
        "dev_urandom_io=1\n",
        "dev_tty_open=1\n",
        "proc_fd_regular_open=1\n",
        "proc_version_stat=1\n",
        "proc_file_io=1\n",
        "proc_self_lstat=1\n",
        "proc_file_io=1\n",
        "proc_maps=1\n",
        "proc_getdents_root=1\n",
        "proc_getdents_fd=1\n",
        "proc_chdir_fd=1\n",
        "mknod_unprivileged=1\n",
        "done=1\n",
    ] {
        assert!(out.contains(expected), "missing {expected:?} in:\n{out}");
    }
    assert!(!out.contains("=0\n"), "failed checks in:\n{out}");
    assert!(out.contains("exe=/bin/procdev\n"), "{out}");
    assert!(out.contains("comm=procdev\n"), "{out}");

    let mut second = procdev_sandbox(&[]);
    let b = second.run();
    assert_eq!(a.status, b.status);
    assert_eq!(a.steps, b.steps);
    assert_eq!(a.stdout, b.stdout);
    assert_eq!(a.stderr, b.stderr);
    assert_eq!(a.unsupported_syscalls, b.unsupported_syscalls);

    let image = first.filesystem_image();
    assert_eq!(
        image.device_id("/dev/null"),
        Some(DeviceId::new(1, 3).unwrap())
    );
    assert_eq!(
        image.device_id("/dev/zero"),
        Some(DeviceId::new(1, 5).unwrap())
    );
    assert_eq!(
        image.device_id("/dev/full"),
        Some(DeviceId::new(1, 7).unwrap())
    );
    assert_eq!(
        image.device_id("/dev/random"),
        Some(DeviceId::new(1, 8).unwrap())
    );
    assert_eq!(
        image.device_id("/dev/urandom"),
        Some(DeviceId::new(1, 9).unwrap())
    );
    assert_eq!(
        image.device_id("/dev/tty"),
        Some(DeviceId::new(5, 0).unwrap())
    );
    let null_meta = image.symlink_metadata("/dev/null").unwrap();
    assert_eq!(null_meta, NodeMeta::new(0o666, 0, 0, Timestamp::INITIAL));
    let link_meta = image.symlink_metadata("/dev/fd").unwrap();
    assert_eq!(link_meta.mode, 0o777);
    let encoded = image.encode().unwrap();
    assert_eq!(&encoded[..8], b"DINOEFS\0");
    assert_eq!(encoded[8..10], 3u16.to_le_bytes());
    let decoded = FilesystemImage::decode(&encoded).unwrap();
    assert_eq!(decoded, image);
    assert_eq!(decoded.encode().unwrap(), encoded);
}

#[test]
fn procdev_root_and_preloaded_proc_shadow_and_device_extras() {
    let mut root = Sandbox::builder()
        .program(PROCDEV)
        .program_name("/bin/procdev")
        .uid(0)
        .gid(0)
        .file_with_mode("/bin/procdev", PROCDEV.to_vec(), 0o755)
        .build()
        .unwrap();
    let result = root.run();
    assert_eq!(
        result.status,
        RunStatus::Exited(0),
        "stdout: {}",
        text(&result.stdout)
    );
    let out = text(&result.stdout);
    assert!(out.contains("mknod_root_char=1\n"), "{out}");
    assert!(out.contains("done=1\n"), "{out}");
    let image = root.filesystem_image();
    assert_eq!(
        image.device_id("/dev/custom"),
        Some(DeviceId::new(1, 3).unwrap())
    );
    assert_eq!(
        image.device_id("/dev/unknown"),
        Some(DeviceId::new(0, 0xff).unwrap())
    );
    let custom_meta = image.metadata("/dev/custom").unwrap();
    assert_eq!(custom_meta.mode, 0o644);
    assert_eq!((custom_meta.uid, custom_meta.gid), (0, 0));

    // Preloaded content under /proc is shadowed at runtime yet preserved in
    // the exported filesystem image.
    let mut hidden = Sandbox::builder()
        .program(PROCDEV)
        .program_name("/bin/procdev")
        .file_with_mode("/bin/procdev", PROCDEV.to_vec(), 0o755)
        .file("/proc/version", b"FAKE\n")
        .file("/proc/hidden", b"secret\n")
        .build()
        .unwrap();
    let result = hidden.run();
    assert_eq!(
        result.status,
        RunStatus::Exited(0),
        "stdout: {}",
        text(&result.stdout)
    );
    assert!(text(&result.stdout).contains("done=1\n"));
    let image = hidden.filesystem_image();
    assert_eq!(image.read_file("/proc/version"), Some(b"FAKE\n".to_vec()));
    assert_eq!(image.read_file("/proc/hidden"), Some(b"secret\n".to_vec()));

    // Builder character-device extras validate and round-trip.
    let mut extras = Sandbox::builder()
        .program(PROCDEV)
        .program_name("/bin/procdev")
        .file_with_mode("/bin/procdev", PROCDEV.to_vec(), 0o755)
        .char_device("/extra/custom", 66, 77)
        .char_device_with_mode("/extra/private", 1, 3, 0o600)
        .build()
        .unwrap();
    let result = extras.run();
    assert_eq!(
        result.status,
        RunStatus::Exited(0),
        "stdout: {}",
        text(&result.stdout)
    );
    let image = extras.filesystem_image();
    assert_eq!(
        image.device_id("/extra/custom"),
        Some(DeviceId::new(66, 77).unwrap())
    );
    let meta = image.symlink_metadata("/extra/custom").unwrap();
    assert_eq!(meta.mode, 0o666);
    assert_eq!(meta.uid, 1000);
    assert_eq!(
        image.device_id("/extra/private"),
        Some(DeviceId::new(1, 3).unwrap())
    );
    assert_eq!(
        image.symlink_metadata("/extra/private").unwrap().mode,
        0o600
    );

    for bad in [
        Sandbox::builder()
            .program(PROCDEV)
            .char_device("/bad", 0x1000, 0)
            .build()
            .unwrap_err(),
        Sandbox::builder()
            .program(PROCDEV)
            .char_device("/bad", 1, 0x10_0000)
            .build()
            .unwrap_err(),
        Sandbox::builder()
            .program(PROCDEV)
            .char_device_with_mode("/bad", 1, 3, 0o10000)
            .build()
            .unwrap_err(),
    ] {
        assert!(matches!(bad, Error::InvalidArgument(_)), "{bad:?}");
    }
}

#[test]
fn staged_procdev_snapshot_split_restores_live_metadata_and_fds() {
    let mut baseline = procdev_sandbox(&["staged"]);
    let base = baseline.run();
    assert_eq!(
        base.status,
        RunStatus::Exited(0),
        "stdout: {}",
        text(&base.stdout)
    );
    let base_text = text(&base.stdout);
    assert!(base_text.contains("stage=start\n"));
    assert!(base_text.contains("staged_state=1\n"), "{base_text}");
    assert!(base_text.contains("stage=end\n"));

    let mut split = procdev_sandbox(&["staged"]);
    let first = split.run_steps(1500);
    assert_eq!(
        first.status,
        RunStatus::StepLimit,
        "stdout: {}",
        text(&first.stdout)
    );
    assert!(
        text(&first.stdout).contains("stage=start\n"),
        "first chunk too early: {}",
        text(&first.stdout)
    );
    assert!(!text(&first.stdout).contains("stage=end\n"));
    let blob = split.snapshot().unwrap();
    assert_eq!(&blob[..8], b"DINOESNP");
    assert_eq!(blob[8..10], dinoe_core::SNAPSHOT_VERSION.to_le_bytes());
    let mut restored = Sandbox::restore(&blob).unwrap();
    assert_eq!(restored.snapshot().unwrap(), blob);
    let second = restored.run();
    assert_eq!(second.status, base.status);
    assert_eq!(second.stdout, base.stdout);
    assert_eq!(second.stderr, base.stderr);
    assert_eq!(second.unsupported_syscalls, base.unsupported_syscalls);
    assert_eq!(
        first.steps + second.steps,
        base.steps,
        "split run should retire the same instructions"
    );
    // v9 snapshots are rejected.
    let mut old = blob.clone();
    old[8] = 9;
    old[9] = 0;
    assert!(matches!(Sandbox::restore(&old), Err(Error::Snapshot(_))));
}

#[test]
fn exec_shebang_updates_proc_metadata_atomically() {
    let mut sandbox = Sandbox::builder()
        .program(PROCDEV)
        .program_name("/bin/procdev")
        .file_with_mode("/bin/procdev", PROCDEV.to_vec(), 0o755)
        .file_with_mode(
            "/bin/script",
            b"#!/bin/procdev show-meta extra\n".to_vec(),
            0o755,
        )
        .arg("exec-script")
        .build()
        .unwrap();
    let result = sandbox.run();
    assert_eq!(
        result.status,
        RunStatus::Exited(0),
        "stdout: {}",
        text(&result.stdout)
    );
    assert!(result.unsupported_syscalls.is_empty());
    let out = text(&result.stdout);
    assert!(out.contains("exe=/bin/procdev\n"), "{out}");
    assert!(
        out.contains("cmdline=/bin/procdev\\0show-meta extra\\0/bin/script\\0arg-one\\0\n"),
        "{out}"
    );
    assert!(out.contains("comm=procdev\n"), "{out}");
    assert!(out.contains("show_status=1\n"), "{out}");
    assert!(!out.contains("exec_failed"), "{out}");
}

#[test]
fn exec_shebang_and_symlinks_reject_hidden_proc_programs() {
    // Direct execution through a preloaded /proc symlink is rejected.
    let mut direct = Sandbox::builder()
        .program(PROCDEV)
        .program_name("/bin/procdev")
        .file_with_mode("/bin/procdev", PROCDEV.to_vec(), 0o755)
        .file_with_mode("/proc/hidden", PROCDEV.to_vec(), 0o755)
        .symlink("/bin/script", "/proc/hidden")
        .arg("exec-script")
        .build()
        .unwrap();
    let direct_result = direct.run();
    assert_eq!(direct_result.status, RunStatus::Exited(9));
    let direct_out = text(&direct_result.stdout);
    assert!(direct_out.contains("exec_failed\n"), "{direct_out}");
    assert!(!direct_out.contains("done=1"), "{direct_out}");

    // A shebang interpreter reaching the same hidden executable through a
    // MemFs symlink is rejected by the loader guard as well.
    let mut script = Sandbox::builder()
        .program(PROCDEV)
        .program_name("/bin/procdev")
        .file_with_mode("/bin/procdev", PROCDEV.to_vec(), 0o755)
        .file_with_mode("/proc/hidden", PROCDEV.to_vec(), 0o755)
        .symlink("/bin/hidden-link", "/proc/hidden")
        .file_with_mode(
            "/bin/script",
            b"#!/bin/hidden-link show-meta extra\n".to_vec(),
            0o755,
        )
        .arg("exec-script")
        .build()
        .unwrap();
    let script_result = script.run();
    assert_eq!(script_result.status, RunStatus::Exited(9));
    let script_out = text(&script_result.stdout);
    assert!(script_out.contains("exec_failed\n"), "{script_out}");
    assert!(!script_out.contains("show_status=1"), "{script_out}");

    // Direct /proc interpreter names are rejected too.
    let mut absolute = Sandbox::builder()
        .program(PROCDEV)
        .program_name("/bin/procdev")
        .file_with_mode("/bin/procdev", PROCDEV.to_vec(), 0o755)
        .file_with_mode("/proc/hidden", PROCDEV.to_vec(), 0o755)
        .file_with_mode(
            "/bin/script",
            b"#!/proc/hidden show-meta extra\n".to_vec(),
            0o755,
        )
        .arg("exec-script")
        .build()
        .unwrap();
    let absolute_result = absolute.run();
    assert_eq!(absolute_result.status, RunStatus::Exited(9));
    assert!(text(&absolute_result.stdout).contains("exec_failed\n"));
}

#[test]
fn builder_defaults_yield_to_explicit_preloads() {
    let mut sandbox = Sandbox::builder()
        .program(PROCDEV)
        .program_name("/bin/procdev")
        .file_with_mode("/bin/procdev", PROCDEV.to_vec(), 0o755)
        .file("/dev/null", b"host-null\n".to_vec())
        .symlink("/dev/fd", "/custom/fd")
        .symlink("/dev/stdin", "/custom/stdin")
        .build()
        .unwrap();
    // Building must not fail with an existing-default collision, and the
    // explicit entries win over seeded defaults.
    let image = sandbox.filesystem_image();
    assert_eq!(image.read_file("/dev/null"), Some(b"host-null\n".to_vec()));
    assert_eq!(image.device_id("/dev/null"), None);
    assert_eq!(
        image.device_id("/dev/zero"),
        Some(DeviceId::new(1, 5).unwrap())
    );
    assert!(image.symlink_metadata("/dev/fd").is_some());
    assert!(image.symlink_metadata("/dev/stdin").is_some());
    // Keep the sandbox unused beyond inspecting its built image.
    let _ = &mut sandbox;
}
