use dinoe_core::{Error, RunStatus, Sandbox};

const TIMER: &[u8] = include_bytes!("../../../guest/fixtures/timer.elf");

const EXPECTED_DEFAULT: &str = "timerfd_periodic=1\ntimerfd_readv=1\ntimerfd_blocking=1\n\
timerfd_poll=1\nposix_signal=1\nposix_none=1\nitimer_eintr=1\nitimer_periodic=1\n\
fork_timers=1\n";

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn timer_sandbox(args: &[&str]) -> Sandbox {
    let mut builder = Sandbox::builder()
        .program(TIMER)
        .program_name("/bin/timer")
        .file_with_mode("/bin/timer", TIMER.to_vec(), 0o755)
        .max_steps(2_000_000);
    for arg in args {
        builder = builder.arg(*arg);
    }
    builder.build().unwrap()
}

#[test]
fn timer_fixture_runs_timerfd_posix_itimer_sleep_and_fork_semantics() {
    let mut sb = timer_sandbox(&[]);
    let result = sb.run();
    assert_eq!(
        result.status,
        RunStatus::Exited(0),
        "stdout: {}\nstderr: {}",
        text(&result.stdout),
        text(&result.stderr)
    );
    assert_eq!(text(&result.stdout), EXPECTED_DEFAULT);
    assert!(result.stderr.is_empty());
    assert!(result.unsupported_syscalls.is_empty());
    assert!(result.steps > 100);
    assert_eq!(sb.exit_code(), Some(0));
}

#[test]
fn timer_fixture_exec_preserves_itimer_and_removes_posix_timers() {
    let mut sb = timer_sandbox(&["exec"]);
    let result = sb.run();
    assert_eq!(
        result.status,
        RunStatus::Exited(0),
        "stdout: {}\nstderr: {}",
        text(&result.stdout),
        text(&result.stderr)
    );
    assert_eq!(text(&result.stdout), "exec_check=1\nexec_parent=1\n");
    assert!(result.stderr.is_empty());
    assert!(result.unsupported_syscalls.is_empty());
}

#[test]
fn timer_fixture_cpu_timers_fire_during_instruction_execution() {
    let mut sb = timer_sandbox(&["cpu"]);
    let result = sb.run();
    assert_eq!(
        result.status,
        RunStatus::Exited(0),
        "stdout: {}\nstderr: {}",
        text(&result.stdout),
        text(&result.stderr)
    );
    assert_eq!(text(&result.stdout), "cpu=1\n");
    assert!(result.stderr.is_empty());
    assert!(result.unsupported_syscalls.is_empty());
}

#[test]
fn timer_fixture_is_deterministic_and_snapshot_version_is_v11() {
    let mut first = timer_sandbox(&[]);
    let a = first.run();
    let mut second = timer_sandbox(&[]);
    let b = second.run();
    assert_eq!(a.status, RunStatus::Exited(0));
    assert_eq!(a.status, b.status);
    assert_eq!(a.steps, b.steps);
    assert_eq!(a.stdout, b.stdout);
    assert_eq!(a.stderr, b.stderr);
    assert_eq!(a.unsupported_syscalls, b.unsupported_syscalls);
    // Initial snapshots are canonical and carry version 11.
    let mut initial = timer_sandbox(&[]);
    let blob = initial.snapshot().unwrap();
    assert_eq!(&blob[..8], b"DINOESNP");
    assert_eq!(blob[8..10], dinoe_core::SNAPSHOT_VERSION.to_le_bytes());
    let restored = Sandbox::restore(&blob).unwrap();
    assert_eq!(restored.snapshot().unwrap(), blob);
    // v10 snapshots are intentionally rejected.
    let mut old = blob.clone();
    old[8] = 10;
    old[9] = 0;
    assert!(matches!(Sandbox::restore(&old), Err(Error::Snapshot(_))));
    // Corrupt payload is rejected via checksum.
    let mut corrupt = blob;
    let last = corrupt.len() - 1;
    corrupt[last] ^= 1;
    assert!(matches!(
        Sandbox::restore(&corrupt),
        Err(Error::Snapshot(_))
    ));
    let _ = initial.run_steps(1);
}

#[test]
fn timer_fixture_snapshot_restore_and_fork_match_at_checkpoints() {
    let mut probe = timer_sandbox(&[]);
    let total = probe.run().steps;
    assert!(total > 500, "fixture should have substantial execution");
    for checkpoint in [
        1,
        total / 10,
        total / 4,
        total / 2,
        total * 3 / 4,
        total - 1,
    ] {
        let mut base = timer_sandbox(&[]);
        let partial = base.run_steps(checkpoint);
        assert_eq!(
            partial.status,
            RunStatus::StepLimit,
            "checkpoint {checkpoint}/{total}"
        );
        assert_eq!(partial.steps, checkpoint);
        let blob = base.snapshot().unwrap();
        let restored = Sandbox::restore(&blob).unwrap();
        assert_eq!(
            restored.snapshot().unwrap(),
            blob,
            "canonical at {checkpoint}"
        );
        let mut left = base.fork().unwrap();
        let mut right = restored.fork().unwrap();
        let mut original = base;
        let mut expected_steps = None;
        for (label, sandbox) in [
            ("left", &mut left),
            ("right", &mut right),
            ("original", &mut original),
        ] {
            let result = sandbox.run();
            assert_eq!(
                result.status,
                RunStatus::Exited(0),
                "{label} checkpoint {checkpoint}: stdout: {}\nstderr: {}",
                text(&result.stdout),
                text(&result.stderr)
            );
            assert_eq!(text(&result.stdout), EXPECTED_DEFAULT);
            assert!(result.stderr.is_empty());
            assert!(result.unsupported_syscalls.is_empty());
            match expected_steps {
                None => expected_steps = Some(result.steps),
                Some(steps) => assert_eq!(result.steps, steps, "{label} at {checkpoint}"),
            }
        }
    }
}

#[test]
fn timer_fixture_rearms_thread_targeted_timer_after_target_exit() {
    let mut sb = timer_sandbox(&["target-rearm"]);
    let result = sb.run();
    assert_eq!(
        result.status,
        RunStatus::Exited(0),
        "stdout: {}\nstderr: {}",
        text(&result.stdout),
        text(&result.stderr)
    );
    assert_eq!(text(&result.stdout), "target_rearmed=1\ntarget_stopped=1\n");
    assert!(result.stderr.is_empty());
    assert!(result.unsupported_syscalls.is_empty());
}

#[test]
fn timer_cpu_fixture_snapshot_restore_and_fork_mid_loop() {
    let mut probe = timer_sandbox(&["cpu"]);
    let total = probe.run().steps;
    assert!(total > 100);
    for checkpoint in [1, total / 3, total * 2 / 3, total - 1] {
        let mut base = timer_sandbox(&["cpu"]);
        let partial = base.run_steps(checkpoint);
        assert_eq!(partial.status, RunStatus::StepLimit);
        let blob = base.snapshot().unwrap();
        let restored = Sandbox::restore(&blob).unwrap();
        assert_eq!(restored.snapshot().unwrap(), blob);
        let mut fork = base.fork().unwrap();
        let mut restored_branch = restored.fork().unwrap();
        for (label, sandbox) in [("restored", &mut restored_branch), ("fork", &mut fork)] {
            let result = sandbox.run();
            assert_eq!(
                result.status,
                RunStatus::Exited(0),
                "{label} checkpoint {checkpoint}: stdout: {}",
                text(&result.stdout)
            );
            assert_eq!(text(&result.stdout), "cpu=1\n");
            assert!(result.stderr.is_empty());
            assert!(result.unsupported_syscalls.is_empty());
        }
    }
}

#[test]
fn cpu_timer_fixture_chunked_steps_match_full_run_exactly() {
    let mut full = timer_sandbox(&["cpu"]);
    let expected = full.run();
    assert_eq!(expected.status, RunStatus::Exited(0));
    assert_eq!(text(&expected.stdout), "cpu=1\n");
    let mut chunked = timer_sandbox(&["cpu"]);
    let mut total_steps = 0u64;
    let result = loop {
        let piece = chunked.run_steps(37);
        total_steps += piece.steps;
        if piece.status != RunStatus::StepLimit {
            break piece;
        }
        assert!(total_steps < expected.steps, "chunked timer run overshot");
    };
    assert_eq!(total_steps, expected.steps);
    assert_eq!(result.status, expected.status);
    assert_eq!(result.stdout, expected.stdout);
    assert_eq!(result.stderr, expected.stderr);
    assert_eq!(result.unsupported_syscalls, expected.unsupported_syscalls);
}
