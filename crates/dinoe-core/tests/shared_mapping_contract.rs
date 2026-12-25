use dinoe_core::{Error, RunStatus, Sandbox};

const SHARED: &[u8] = include_bytes!("../../../guest/fixtures/shared.elf");

fn shared_sandbox(args: &[&str]) -> Sandbox {
    let mut builder = Sandbox::builder()
        .program(SHARED)
        .program_name("/bin/shared")
        .file_with_mode("/bin/shared", SHARED.to_vec(), 0o755);
    for arg in args {
        builder = builder.arg(*arg);
    }
    builder.build().unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[test]
fn shared_fixture_runs_deterministically_and_exercises_writeback() {
    let mut first = shared_sandbox(&[]);
    let a = first.run();
    assert_eq!(
        a.status,
        RunStatus::Exited(0),
        "stdout: {}\nstderr: {}",
        text(&a.stdout),
        text(&a.stderr)
    );
    assert!(
        a.unsupported_syscalls.is_empty(),
        "{:?}",
        a.unsupported_syscalls
    );
    let out = text(&a.stdout);
    for expected in [
        "setup=1\n",
        "mmap_permissions=1\n",
        "file_map_init=1\n",
        "map_write_visible=1\n",
        "msync_rules=1\n",
        "map_alias=1\n",
        "file_write_visible=1\n",
        "ro_map_file_visible=1\n",
        "fork_shared_file=1\n",
        "fork_private_isolated=1\n",
        "fork_shared_anon=1\n",
        "fork_shared_zero=1\n",
        "proc_maps_shared=1\n",
        "truncate_refresh=1\n",
        "eof_writeback=1\n",
        "munmap_persist=1\n",
        "unlink_mapping=1\n",
        "rename_mapping=1\n",
        "open_trunc_refresh=1\n",
        "done=1\n",
    ] {
        assert!(out.contains(expected), "missing {expected:?} in:\n{out}");
    }
    assert!(!out.contains("=0\n"), "failed checks in:\n{out}");
    assert!(a.stderr.is_empty(), "stderr: {}", text(&a.stderr));

    let mut second = shared_sandbox(&[]);
    let b = second.run();
    assert_eq!(a.status, b.status);
    assert_eq!(a.steps, b.steps);
    assert_eq!(a.stdout, b.stdout);
    assert_eq!(a.stderr, b.stderr);
    assert_eq!(a.unsupported_syscalls, b.unsupported_syscalls);

    let image = first.filesystem_image();
    assert_eq!(
        image.read_file("/tmp/shared"),
        Some(b"MZPD\0\0\0\0\0\0\0\0".to_vec())
    );
    let encoded = image.encode().unwrap();
    assert_eq!(&encoded[..8], b"DINOEFS\0");
    assert_eq!(encoded[8..10], 3u16.to_le_bytes());
    assert_eq!(
        dinoe_core::FilesystemImage::decode(&encoded).unwrap(),
        image
    );
}

#[test]
fn staged_shared_snapshot_v11_preserves_fork_file_and_anonymous_aliases() {
    let mut baseline = shared_sandbox(&["staged"]);
    let base = baseline.run();
    assert_eq!(
        base.status,
        RunStatus::Exited(0),
        "stdout: {}\nstderr: {}",
        text(&base.stdout),
        text(&base.stderr)
    );
    let base_out = text(&base.stdout);
    assert!(base_out.contains("stage=start\n"), "{base_out}");
    assert!(base_out.contains("staged_shared=1\n"), "{base_out}");
    assert!(base_out.contains("stage=end\n"), "{base_out}");
    assert!(base.unsupported_syscalls.is_empty());

    let mut split = shared_sandbox(&["staged"]);
    let first = split.run_steps(3000);
    assert_eq!(
        first.status,
        RunStatus::StepLimit,
        "stdout: {}",
        text(&first.stdout)
    );
    let first_text = text(&first.stdout);
    assert!(
        first_text.contains("stage=start\n"),
        "first chunk too early: {first_text}"
    );
    assert!(!first_text.contains("stage=end\n"));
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
    let image = restored.filesystem_image();
    assert_eq!(
        image.read_file("/tmp/staged-shared"),
        Some(b"ABCdefgh".to_vec())
    );
    assert_eq!(image.read_file("/tmp/staged-gone"), None);

    // v9 snapshots are rejected.
    let mut old = blob.clone();
    old[8] = 9;
    old[9] = 0;
    assert!(matches!(Sandbox::restore(&old), Err(Error::Snapshot(_))));
}

#[test]
fn shared_fixture_chunked_run_steps_match_full_run_exactly() {
    let mut full = shared_sandbox(&[]);
    let expected = full.run();
    assert_eq!(expected.status, RunStatus::Exited(0));
    let mut chunked = shared_sandbox(&[]);
    let mut total_steps = 0u64;
    let result = loop {
        let piece = chunked.run_steps(333);
        total_steps += piece.steps;
        if piece.status != RunStatus::StepLimit {
            break piece;
        }
        assert!(total_steps < expected.steps, "chunked run overshot steps");
    };
    assert_eq!(total_steps, expected.steps);
    assert_eq!(result.status, expected.status);
    assert_eq!(result.stdout, expected.stdout);
    assert_eq!(result.stderr, expected.stderr);
    assert_eq!(result.unsupported_syscalls, expected.unsupported_syscalls);
}
