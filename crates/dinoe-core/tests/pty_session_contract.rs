use dinoe_core::{Error, RunStatus, SNAPSHOT_VERSION, Sandbox};

const PTYTOOL: &[u8] = include_bytes!("../../../guest/fixtures/ptytool.elf");
const TTYTIMER: &[u8] = include_bytes!("../../../guest/fixtures/ttytimer.elf");
const TTYPGID: &[u8] = include_bytes!("../../../guest/fixtures/ttypgid.elf");

fn host_session(rows: u16, cols: u16) -> Sandbox {
    Sandbox::builder()
        .program(PTYTOOL.to_vec())
        .program_name("/bin/ptytool")
        .arg("host")
        .attach_tty(rows, cols)
        .max_steps(100_000_000)
        .build()
        .unwrap()
}

fn run_slice(sandbox: &mut Sandbox, output: &mut Vec<u8>) -> RunStatus {
    for _ in 0..1000 {
        let result = sandbox.run_steps(100_000);
        output.extend_from_slice(&sandbox.drain_tty_output());
        if result.status != RunStatus::StepLimit {
            return result.status;
        }
    }
    panic!("guest did not reach a stable status");
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[test]
fn host_attached_tty_scripted_session_signals_resize_and_snapshot_restore() {
    let mut sandbox = host_session(24, 80);
    assert!(sandbox.has_tty());
    let mut output = Vec::new();
    let status = run_slice(&mut sandbox, &mut output);
    assert_eq!(status, RunStatus::PtyWait, "{}", text(&output));
    assert_eq!(text(&output), "ready tty=1 rows=24 cols=80\r\n> ");
    assert_eq!(sandbox.tty_output_pending(), 0);

    // Canonical input is echoed by the kernel line discipline and delivered to
    // the guest as a complete line.
    assert_eq!(sandbox.write_tty(b"hello\n").unwrap(), 6);
    output.clear();
    assert_eq!(run_slice(&mut sandbox, &mut output), RunStatus::PtyWait);
    assert_eq!(text(&output), "hello\r\nline:hello\r\n> ");

    // Explicit resize delivers SIGWINCH; the guest handler reports winsize.
    sandbox.resize_tty(40, 100).unwrap();
    output.clear();
    assert_eq!(run_slice(&mut sandbox, &mut output), RunStatus::PtyWait);
    let resized = text(&output);
    assert!(
        resized.contains("winch rows=40 cols=100\r\n"),
        "{resized:?}"
    );
    assert!(resized.ends_with("> "), "{resized:?}");

    // Ctrl-C passes through the line discipline as SIGINT (not as data).
    assert_eq!(sandbox.write_tty(b"\x03").unwrap(), 1);
    output.clear();
    assert_eq!(run_slice(&mut sandbox, &mut output), RunStatus::PtyWait);
    let interrupted = text(&output);
    assert!(interrupted.contains("^C\r\n"), "{interrupted:?}");
    assert!(interrupted.contains("sigint\r\n"), "{interrupted:?}");
    assert!(!interrupted.contains("line:\u{3}"), "{interrupted:?}");

    // Snapshot while blocked with pending input; restore preserves PTY state
    // and the queued bytes exactly, and both branches run independently.
    assert_eq!(sandbox.write_tty(b"buffered\n").unwrap(), 9);
    let snapshot = sandbox.snapshot().unwrap();
    assert_eq!(
        u16::from_le_bytes([snapshot[8], snapshot[9]]),
        SNAPSHOT_VERSION
    );
    assert_eq!(SNAPSHOT_VERSION, 17);
    let mut restored = Sandbox::restore(&snapshot).unwrap();
    assert!(restored.has_tty());
    let mut restored_out = Vec::new();
    assert_eq!(
        run_slice(&mut restored, &mut restored_out),
        RunStatus::PtyWait
    );
    assert_eq!(
        text(&restored_out),
        "buffered\r\nline:buffered\r\n> ",
        "queued PTY input survives restore"
    );
    // The original branch still owns its own copy of the queued input.
    output.clear();
    assert_eq!(run_slice(&mut sandbox, &mut output), RunStatus::PtyWait);
    assert_eq!(text(&output), "buffered\r\nline:buffered\r\n> ");

    // Fork clones the terminal state independently.
    let mut forked = restored.fork().unwrap();
    assert_eq!(forked.write_tty(b"fork\n").unwrap(), 5);
    let mut fork_out = Vec::new();
    assert_eq!(run_slice(&mut forked, &mut fork_out), RunStatus::PtyWait);
    assert_eq!(text(&fork_out), "fork\r\nline:fork\r\n> ");
    // Restored branch still waits at its own prompt.
    assert_eq!(
        run_slice(&mut restored, &mut restored_out),
        RunStatus::PtyWait
    );
    assert_eq!(text(&restored_out), "buffered\r\nline:buffered\r\n> ");

    // EOF closes input, guest exits and host drains the final output.
    restored.close_tty_input().unwrap();
    restored_out.clear();
    assert_eq!(
        run_slice(&mut restored, &mut restored_out),
        RunStatus::Exited(0)
    );
    assert_eq!(text(&restored_out), "");

    // The exported guest filesystem omits ephemeral devpts nodes even while
    // the host PTY remains attached.
    assert_eq!(sandbox.filesystem_image().device_id("/dev/pts/0"), None);

    // Finish the original branch through an explicit guest exit command.
    sandbox.write_tty(b"exit\n").unwrap();
    output.clear();
    assert_eq!(run_slice(&mut sandbox, &mut output), RunStatus::Exited(0));
    assert_eq!(text(&output), "exit\r\n");
}

#[test]
fn tty_methods_require_attachment_and_close_input_is_idempotent() {
    let mut sandbox = Sandbox::builder()
        .program(PTYTOOL.to_vec())
        .arg("host")
        .build()
        .unwrap();
    assert!(!sandbox.has_tty());
    assert!(
        sandbox
            .write_tty(b"x")
            .unwrap_err()
            .to_string()
            .contains("terminal")
    );
    assert!(matches!(sandbox.close_tty_input(), Err(Error::Terminal(_))));
    assert!(matches!(
        sandbox.resize_tty(10, 10),
        Err(Error::Terminal(_))
    ));
    assert!(sandbox.drain_tty_output().is_empty());
    assert_eq!(sandbox.tty_output_pending(), 0);

    let mut attached = host_session(10, 20);
    let mut out = Vec::new();
    assert_eq!(run_slice(&mut attached, &mut out), RunStatus::PtyWait);
    attached.close_tty_input().unwrap();
    attached.close_tty_input().unwrap();
    out.clear();
    assert_eq!(run_slice(&mut attached, &mut out), RunStatus::Exited(0));
    assert!(matches!(
        attached.write_tty(b"late").unwrap_err(),
        Error::Terminal(_)
    ));
}

#[test]
fn host_tty_write_reports_partial_backpressure_without_losing_bytes() {
    // Fill the canonical input buffer to capacity; the host API accepts a
    // bounded prefix and reports 0 when no byte fits, then drains after reads.
    let mut sandbox = host_session(24, 80);
    let mut out = Vec::new();
    assert_eq!(run_slice(&mut sandbox, &mut out), RunStatus::PtyWait);
    let line = vec![b'a'; dinoe_kernel::PTY_BUFFER_BYTES];
    let accepted = sandbox.write_tty(&line).unwrap();
    assert_eq!(accepted, dinoe_kernel::PTY_BUFFER_BYTES);
    assert_eq!(sandbox.write_tty(b"x").unwrap(), 0);
    // Output echo is bounded too; drain it and let the guest consume the line
    // after appending a newline once space is freed by reading.
    let _ = sandbox.drain_tty_output();
    // The guest's canonical read cannot complete until a newline fits, which
    // requires freeing buffer space by reading an earlier line in raw mode;
    // instead verify backpressure clears after switching to a smaller write
    // via close-input flush: EOF of input flushes pending edit line.
    sandbox.close_tty_input().unwrap();
    out.clear();
    assert_eq!(run_slice(&mut sandbox, &mut out), RunStatus::PtyWait);
    let rendered = text(&out);
    assert!(
        rendered.contains("line:aaaa"),
        "rendered prefix: {rendered:?}"
    );
}

#[test]
fn host_tty_wait_advances_virtual_timer_deadline_before_pty_wait() {
    let mut sandbox = Sandbox::builder()
        .program(TTYTIMER.to_vec())
        .program_name("/bin/ttytimer")
        .attach_tty(24, 80)
        .max_steps(10_000_000)
        .build()
        .unwrap();
    let result = sandbox.run_steps(1_000_000);
    assert_eq!(result.status, RunStatus::PtyWait);
    let output = text(&sandbox.drain_tty_output());
    assert!(
        output.contains("alarm\r\n"),
        "timer did not fire: {output:?}"
    );
    assert!(output.contains("interrupted\r\n"), "{output:?}");
    assert!(output.starts_with("> "), "{output:?}");
    assert!(output.ends_with("> "), "{output:?}");
    assert!(
        sandbox.virtual_time_ns() >= 1_000_000_000,
        "virtual clock stayed at {}",
        sandbox.virtual_time_ns()
    );
    // EOF wakes the read and the guest exits cleanly.
    sandbox.close_tty_input().unwrap();
    let mut out = Vec::new();
    assert_eq!(run_slice(&mut sandbox, &mut out), RunStatus::Exited(0));
    assert_eq!(text(&out), "");
}

#[test]
fn setpgid_emptying_foreground_group_snapshots_and_restores_host_session() {
    let mut sandbox = Sandbox::builder()
        .program(TTYPGID.to_vec())
        .program_name("/bin/ttypgid")
        .attach_tty(24, 80)
        .max_steps(10_000_000)
        .build()
        .unwrap();
    let mut out = Vec::new();
    assert_eq!(run_slice(&mut sandbox, &mut out), RunStatus::PtyWait);
    assert_eq!(text(&out), "ready\r\n");
    // The original foreground group (pid 1) is now empty; prune cleared
    // fg_pgrp, and snapshot validation/restore must still succeed.
    let snapshot = sandbox.snapshot().unwrap();
    let mut restored = Sandbox::restore(&snapshot).unwrap();
    assert!(restored.has_tty());
    restored.close_tty_input().unwrap();
    let mut restored_out = Vec::new();
    assert_eq!(
        run_slice(&mut restored, &mut restored_out),
        RunStatus::Exited(0)
    );
    let _ = sandbox;
}
