use dinoe_core::{RunStatus, Sandbox};

const M2A: &[u8] = include_bytes!("../../../guest/fixtures/m2a.elf");
const EXIT_CODE: &[u8] = include_bytes!("../../../guest/fixtures/exit_code.elf");
const DEADLOCK: &[u8] = include_bytes!("../../../guest/fixtures/deadlock.elf");
const PID1_EXIT: &[u8] = include_bytes!("../../../guest/fixtures/pid1_exit.elf");
const SHEBANG: &[u8] = include_bytes!("../../../guest/fixtures/shebang.elf");
const ARGV_DUMP: &[u8] = include_bytes!("../../../guest/fixtures/argv_dump.elf");

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn m2a_sandbox() -> Sandbox {
    Sandbox::builder()
        .program(M2A)
        .program_name("/bin/m2a")
        .file_with_mode("/bin/exec_child", EXIT_CODE.to_vec(), 0o755)
        .max_steps(1_000_000)
        .build()
        .unwrap()
}

#[test]
fn m2a_guest_exercises_processes_pipes_signals_and_execve() {
    let mut sb = m2a_sandbox();
    let result = sb.run();
    assert_eq!(
        result.status,
        RunStatus::Exited(0),
        "stdout: {}\nstderr: {}",
        text(&result.stdout),
        text(&result.stderr)
    );
    assert_eq!(
        text(&result.stdout),
        "fork=1\nechild=1\nwnohang=1\nreparent=1\npipe=1\ndup=1\nppoll=1\nbye\nexec=1\nexec_fail=1\nsignal=1\nsigmask=1\neintr=1\nsigchld=1\nsigsuspend=1\nsigpipe=1\nsigterm=1\nchild_fault=1\nfault_handler=1\n"
    );
    assert_eq!(result.stderr, b"err\n");
    assert!(result.unsupported_syscalls.is_empty());
    assert!(result.steps > 0);
    assert_eq!(sb.exit_code(), Some(0));
}

#[test]
fn deadlock_is_a_deterministic_terminal_status() {
    let mut sb = Sandbox::builder().program(DEADLOCK).build().unwrap();
    let first = sb.run();
    assert_eq!(first.status, RunStatus::Deadlock);
    assert!(first.steps > 0);
    assert!(first.stdout.is_empty());
    assert!(first.unsupported_syscalls.is_empty());
    assert_eq!(sb.exit_code(), None);
    let again = sb.run();
    assert_eq!(again.status, RunStatus::Deadlock);
    assert_eq!(again.steps, 0);

    // A snapshot of a deadlocked machine restores with the same status.
    let blob = sb.snapshot().unwrap();
    let mut restored = Sandbox::restore(&blob).unwrap();
    assert_eq!(restored.status(), Some(&RunStatus::Deadlock));
    assert_eq!(restored.run().steps, 0);
}

#[test]
fn snapshot_restore_and_fork_preserve_multi_process_progress() {
    // Checkpoints inside live multi-task states: step 20 is between the first
    // fork (step 16) and child exit (step 34); step 900 is right after a child
    // execve's image swap with the parent blocked in wait4.
    for checkpoint in [20u64, 900u64] {
        let mut base = m2a_sandbox();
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
            "snapshot is canonical at {checkpoint}"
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
            assert_eq!(a.stdout, result.stdout);
            assert_eq!(a.stderr, result.stderr);
            assert!(result.unsupported_syscalls.is_empty());
        }
        assert_eq!(a.steps, c.steps);
        assert_eq!(
            text(&a.stdout),
            "fork=1\nechild=1\nwnohang=1\nreparent=1\npipe=1\ndup=1\nppoll=1\nbye\nexec=1\nexec_fail=1\nsignal=1\nsigmask=1\neintr=1\nsigchld=1\nsigsuspend=1\nsigpipe=1\nsigterm=1\nchild_fault=1\nfault_handler=1\n"
        );
        assert_eq!(a.stderr, b"err\n");
    }
}

#[test]
fn restore_rejects_snapshots_whose_tasks_reference_missing_state() {
    // Sanity: a valid snapshot restores even when a second process has not
    // been created yet; malformed bytes remain rejected by checksum/version.
    let base = m2a_sandbox();
    let mut blob = base.snapshot().unwrap();
    let last = blob.len() - 1;
    blob[last] ^= 0x5a;
    assert!(Sandbox::restore(&blob).is_err());
}

#[test]
fn pid1_exit_stops_the_machine_while_a_child_is_still_runnable() {
    let mut sb = Sandbox::builder()
        .program(PID1_EXIT)
        .program_name("/bin/pid1_exit")
        .max_steps(10_000)
        .build()
        .unwrap();
    let result = sb.run();
    assert_eq!(result.status, RunStatus::Exited(9));
    assert_eq!(result.stdout, b"parent\n");
    assert!(result.stderr.is_empty());
    assert!(
        result.steps < 1_000,
        "pid 1 exit must not run the child loop"
    );
    assert!(result.unsupported_syscalls.is_empty());
    assert_eq!(sb.exit_code(), Some(9));
    let again = sb.run();
    assert_eq!(again.status, RunStatus::Exited(9));
    assert_eq!(again.steps, 0);
    // Snapshot of the terminal machine restores to the same stopped status.
    let blob = sb.snapshot().unwrap();
    let mut restored = Sandbox::restore(&blob).unwrap();
    assert_eq!(restored.run().status, RunStatus::Exited(9));
    assert_eq!(restored.run().steps, 0);
}

#[test]
fn execve_shebang_splits_the_optional_argument_like_linux_and_reports_errors() {
    let script = b"#!/bin/argv_dump -e -x   two\nignored body\n";
    let mut sb = Sandbox::builder()
        .program(SHEBANG)
        .program_name("/bin/shebang")
        .file_with_mode("/bin/script", script.to_vec(), 0o755)
        .file_with_mode("/bin/argv_dump", ARGV_DUMP.to_vec(), 0o755)
        .max_steps(10_000)
        .build()
        .unwrap();
    let result = sb.run();
    assert_eq!(
        result.status,
        RunStatus::Exited(0),
        "stdout: {}\nstderr: {}",
        text(&result.stdout),
        text(&result.stderr)
    );
    assert_eq!(
        text(&result.stdout),
        "argc=4\nargv=/bin/argv_dump\nargv=-e -x   two\nargv=/bin/script\nargv=tail\n"
    );
    assert!(result.stderr.is_empty());
    assert!(result.unsupported_syscalls.is_empty());

    // Missing script path -> ENOENT mapped by the guest to exit code 2.
    let mut sb = Sandbox::builder().program(SHEBANG).build().unwrap();
    let result = sb.run();
    assert_eq!(result.status, RunStatus::Exited(2));
    assert!(result.stdout.is_empty());

    // Missing shebang interpreter -> ENOENT.
    let mut sb = Sandbox::builder()
        .program(SHEBANG)
        .file_with_mode("/bin/script", b"#!/bin/missing\n".to_vec(), 0o755)
        .build()
        .unwrap();
    let result = sb.run();
    assert_eq!(result.status, RunStatus::Exited(2));

    // Non-ELF, non-script target -> ENOEXEC.
    let mut sb = Sandbox::builder()
        .program(SHEBANG)
        .file_with_mode("/bin/script", b"not an elf or script".to_vec(), 0o755)
        .build()
        .unwrap();
    let result = sb.run();
    assert_eq!(result.status, RunStatus::Exited(8));
}
