use dinoe_core::{RunStatus, Sandbox};

const M2B1: &[u8] = include_bytes!("../../../guest/fixtures/m2b1.elf");
const FUTEX_DEADLOCK: &[u8] = include_bytes!("../../../guest/fixtures/futex_deadlock.elf");
const EPOLL_DEADLOCK: &[u8] = include_bytes!("../../../guest/fixtures/epoll_deadlock.elf");
const EVENTFD_DEADLOCK: &[u8] = include_bytes!("../../../guest/fixtures/eventfd_deadlock.elf");
const THREAD_EXEC: &[u8] = include_bytes!("../../../guest/fixtures/thread_exec.elf");
const RETRY_SIGNAL: &[u8] = include_bytes!("../../../guest/fixtures/retry_signal.elf");
const EXIT_CODE: &[u8] = include_bytes!("../../../guest/fixtures/exit_code.elf");

const EXPECTED_OUTPUT: &str =
    "clone=1\ntls=1\nshared=1\nclear_tid=1\nfutex=1\nsignal=1\neventfd=1\nepoll=1\n";

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn m2b1_sandbox() -> Sandbox {
    Sandbox::builder()
        .program(M2B1)
        .program_name("/bin/m2b1")
        .max_steps(1_000_000)
        .build()
        .unwrap()
}

#[test]
fn m2b1_fixture_exercises_threads_futex_eventfd_epoll_and_shared_signals() {
    let mut sb = m2b1_sandbox();
    let result = sb.run();
    assert_eq!(
        result.status,
        RunStatus::Exited(0),
        "stdout: {}\nstderr: {}",
        text(&result.stdout),
        text(&result.stderr)
    );
    assert_eq!(text(&result.stdout), EXPECTED_OUTPUT);
    assert!(result.stderr.is_empty());
    assert!(result.unsupported_syscalls.is_empty());
    assert!(result.steps > 0);
    assert_eq!(sb.exit_code(), Some(0));
}

#[test]
fn futex_wait_without_waker_is_a_deterministic_deadlock() {
    let mut sb = Sandbox::builder()
        .program(FUTEX_DEADLOCK)
        .max_steps(10_000)
        .build()
        .unwrap();
    let first = sb.run();
    assert_eq!(first.status, RunStatus::Deadlock);
    assert!(first.steps > 0);
    assert!(first.stdout.is_empty());
    assert!(first.unsupported_syscalls.is_empty());
    assert_eq!(sb.exit_code(), None);
    let again = sb.run();
    assert_eq!(again.status, RunStatus::Deadlock);
    assert_eq!(again.steps, 0);
    let blob = sb.snapshot().unwrap();
    let mut restored = Sandbox::restore(&blob).unwrap();
    assert_eq!(restored.status(), Some(&RunStatus::Deadlock));
    assert_eq!(restored.run().steps, 0);
}

#[test]
fn snapshot_restore_and_fork_preserve_multi_thread_progress() {
    for checkpoint in [12u64, 40, 120, 300, 600, 700] {
        let mut base = m2b1_sandbox();
        let partial = base.run_steps(checkpoint);
        assert_eq!(
            partial.status,
            RunStatus::StepLimit,
            "checkpoint {checkpoint}"
        );
        assert_eq!(partial.steps, checkpoint);

        let blob = base.snapshot().unwrap();
        let restored = Sandbox::restore(&blob).unwrap();
        assert_eq!(
            restored.snapshot().unwrap(),
            blob,
            "snapshot canonical at {checkpoint}"
        );

        let mut left = base.fork().unwrap();
        let mut right = restored.fork().unwrap();
        let mut original = base;
        let a = left.run();
        let b = right.run();
        let c = original.run();
        for result in [&a, &b, &c] {
            assert_eq!(
                result.status,
                RunStatus::Exited(0),
                "checkpoint {checkpoint}: stdout: {}\nstderr: {}",
                text(&result.stdout),
                text(&result.stderr)
            );
            assert_eq!(text(&result.stdout), EXPECTED_OUTPUT);
            assert!(result.stderr.is_empty());
            assert!(result.unsupported_syscalls.is_empty());
            assert_eq!(a.steps, result.steps);
        }
    }
}

#[test]
fn epoll_and_eventfd_blocked_states_deadlock_and_restore() {
    for fixture in [EPOLL_DEADLOCK, EVENTFD_DEADLOCK] {
        let mut sb = Sandbox::builder()
            .program(fixture)
            .max_steps(50_000)
            .build()
            .unwrap();
        let result = sb.run();
        assert_eq!(result.status, RunStatus::Deadlock);
        assert!(result.steps > 0);
        assert!(result.unsupported_syscalls.is_empty());
        let blob = sb.snapshot().unwrap();
        let mut restored = Sandbox::restore(&blob).unwrap();
        assert_eq!(restored.status(), Some(&RunStatus::Deadlock));
        assert_eq!(restored.run().status, RunStatus::Deadlock);
        assert_eq!(restored.run().steps, 0);
    }
}

#[test]
fn execve_from_a_non_leader_thread_rekeys_to_group_leader_and_kills_siblings() {
    let mut sb = Sandbox::builder()
        .program(THREAD_EXEC)
        .program_name("/bin/thread_exec")
        .file_with_mode("/bin/exec_child", EXIT_CODE.to_vec(), 0o755)
        .max_steps(100_000)
        .build()
        .unwrap();
    let result = sb.run();
    assert_eq!(
        result.status,
        RunStatus::Exited(66),
        "stdout: {}\nstderr: {}",
        text(&result.stdout),
        text(&result.stderr)
    );
    assert_eq!(result.stdout, b"bye\n");
    assert_eq!(result.stderr, b"err\n");
    assert!(result.unsupported_syscalls.is_empty());
    assert_eq!(sb.exit_code(), Some(66));
    // Running again is a no-op; snapshot of the terminal state restores.
    let blob = sb.snapshot().unwrap();
    let mut restored = Sandbox::restore(&blob).unwrap();
    assert_eq!(restored.run().status, RunStatus::Exited(66));
    assert_eq!(restored.run().steps, 0);
}

fn retry_signal_sandbox() -> Sandbox {
    Sandbox::builder()
        .program(RETRY_SIGNAL)
        .program_name("/bin/retry_signal")
        .max_steps(100_000)
        .build()
        .unwrap()
}

#[test]
fn woken_ppoll_timeout_completes_before_pending_signal_delivery() {
    let mut sb = retry_signal_sandbox();
    let result = sb.run();
    assert_eq!(
        result.status,
        RunStatus::Exited(0),
        "stdout: {}\nstderr: {}",
        text(&result.stdout),
        text(&result.stderr)
    );
    assert_eq!(result.stdout, b"retry=1\n");
    assert!(result.stderr.is_empty());
    assert!(result.unsupported_syscalls.is_empty());
    let total_steps = result.steps;
    assert!(total_steps > 10);

    let blob = sb.snapshot().unwrap();
    let mut restored = Sandbox::restore(&blob).unwrap();
    assert_eq!(restored.run().status, RunStatus::Exited(0));
    assert_eq!(restored.run().steps, 0);

    for checkpoint in [total_steps / 4, total_steps / 2, total_steps * 3 / 4] {
        let mut base = retry_signal_sandbox();
        let partial = base.run_steps(checkpoint);
        assert_eq!(
            partial.status,
            RunStatus::StepLimit,
            "checkpoint {checkpoint}"
        );
        assert_eq!(partial.steps, checkpoint);
        let blob = base.snapshot().unwrap();
        let restored = Sandbox::restore(&blob).unwrap();
        assert_eq!(restored.snapshot().unwrap(), blob);
        let mut left = base.fork().unwrap();
        let mut right = restored.fork().unwrap();
        let mut original = base;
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
            assert_eq!(result.stdout, b"retry=1\n");
            assert!(result.stderr.is_empty());
            assert!(result.unsupported_syscalls.is_empty());
        }
    }
}
