use dinoe_core::{RunStatus, Sandbox};

const SOCKET: &[u8] = include_bytes!("../../../guest/fixtures/socket.elf");

const EXPECTED: &[&str] = &[
    "stream_pair=1\n",
    "stream_shutdown=1\n",
    "pathname_stream=1\n",
    "abstract_autobind=1\n",
    "dgram=1\n",
    "seqpacket=1\n",
    "epoll_options_fd=1\n",
    "done=1\n",
];

fn socket_sandbox() -> Sandbox {
    Sandbox::builder()
        .program(SOCKET)
        .program_name("/bin/socket")
        .build()
        .unwrap()
}

#[test]
fn socket_fixture_runs_deterministically_without_unsupported_syscalls() {
    let mut first = socket_sandbox();
    let a = first.run();
    let mut second = socket_sandbox();
    let b = second.run();
    assert_eq!(
        a.status,
        RunStatus::Exited(0),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&a.stdout),
        String::from_utf8_lossy(&a.stderr)
    );
    assert_eq!(a.status, b.status);
    assert_eq!(a.steps, b.steps);
    assert_eq!(a.stdout, b.stdout);
    assert_eq!(a.stderr, b.stderr);
    assert_eq!(a.unsupported_syscalls, b.unsupported_syscalls);
    assert!(a.stderr.is_empty());
    assert!(
        a.unsupported_syscalls.is_empty(),
        "{:?}",
        a.unsupported_syscalls
    );
    let stdout = String::from_utf8(a.stdout.clone()).unwrap();
    for line in EXPECTED {
        assert!(stdout.contains(line), "missing {line:?} in {stdout:?}");
    }
    assert_eq!(stdout.lines().count(), EXPECTED.len());
    assert!(!stdout.contains("=0"));
}

#[test]
fn socket_fixture_snapshot_restore_and_fork_continue_identically() {
    let mut full = socket_sandbox();
    let complete = full.run();
    assert_eq!(complete.status, RunStatus::Exited(0));

    let mut split = socket_sandbox();
    let prefix = split.run_steps(100);
    assert_eq!(prefix.status, RunStatus::StepLimit);
    assert!(prefix.stdout.is_empty(), "snapshot taken mid-fixture");
    let blob = split.snapshot().unwrap();
    let restored = Sandbox::restore(&blob).unwrap();
    let forked = restored.fork().unwrap();
    assert_eq!(restored.snapshot().unwrap(), blob);
    assert_eq!(forked.snapshot().unwrap(), blob);

    let mut restored = restored;
    let suffix = restored.run();
    assert_eq!(suffix.status, RunStatus::Exited(0));
    let mut combined = prefix.stdout;
    combined.extend_from_slice(&suffix.stdout);
    assert_eq!(combined, complete.stdout);
    assert_eq!(suffix.stderr, complete.stderr);
    assert_eq!(suffix.unsupported_syscalls, complete.unsupported_syscalls);

    let mut forked = forked;
    let fork_result = forked.run();
    assert_eq!(fork_result.status, RunStatus::Exited(0));
    assert_eq!(fork_result.stdout, complete.stdout);
}
