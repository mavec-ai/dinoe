use dinoe_core::{Error, FaultKind, RunStatus, Sandbox, SandboxBuilder};
use dinoe_kernel::Limits;

const HELLO: &[u8] = include_bytes!("../../../guest/fixtures/hello.elf");
const ABI: &[u8] = include_bytes!("../../../guest/fixtures/abi.elf");
const ECHO: &[u8] = include_bytes!("../../../guest/fixtures/echo.elf");
const EXIT_CODE: &[u8] = include_bytes!("../../../guest/fixtures/exit_code.elf");
const FAULT: &[u8] = include_bytes!("../../../guest/fixtures/fault.elf");
const M1: &[u8] = include_bytes!("../../../guest/fixtures/m1.elf");

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn run_ok(sandbox: &mut Sandbox) -> dinoe_core::RunResult {
    let result = sandbox.run();
    assert_eq!(
        result.status,
        RunStatus::Exited(0),
        "stdout: {}",
        text(&result.stdout)
    );
    result
}

#[test]
fn hello_runs_in_the_sandbox() {
    let mut sb = Sandbox::builder().program(HELLO).build().unwrap();
    let result = run_ok(&mut sb);
    assert_eq!(result.stdout, b"hello from dinoe\n");
    assert!(result.stderr.is_empty());
    assert!(result.steps > 0);
    assert!(result.unsupported_syscalls.is_empty());
    assert_eq!(sb.exit_code(), Some(0));
    // Re-running an exited sandbox returns the terminal status without stepping.
    let again = sb.run();
    assert_eq!(again.status, RunStatus::Exited(0));
    assert_eq!(again.steps, 0);
}

#[test]
fn abi_guest_exercises_the_m0_linux_surface() {
    let mut sb = Sandbox::builder()
        .program(ABI)
        .program_name("/bin/abi")
        .arg("one")
        .arg("two")
        .env("DINOE_TEST", "yes")
        .env("OTHER", "skip")
        .stdin(b"abcde".to_vec())
        .file("/etc/motd", b"motd-ok\n".to_vec())
        .seed(7)
        .build()
        .unwrap();
    let result = run_ok(&mut sb);
    let out = text(&result.stdout);
    let expected_lines = [
        "argc=3",
        "argv0=/bin/abi",
        "argv1=one",
        "argv2=two",
        "env=DINOE_TEST=yes",
        "pid=1",
        "ppid=0",
        "tid=1",
        "uid=1000",
        "euid=1000",
        "gid=1000",
        "egid=1000",
        "tidaddr=1",
        "robust=0",
        "uname=0 Linux dinoe aarch64",
        "motd=motd-ok",
        "file=9:file-data",
        "appended=13:file-data-app",
        "dir-open=1",
        "missing-open=-2",
        "vec-ok",
        "writev=7",
        "readv=5 a=ab b=cde",
        "mmap=ok:M12E",
        "mprotect=0",
        "mprotect-wx=-13",
        "munmap=0",
        "mmap-wx=-13",
        "brk=1:HP",
        "sleep=0",
        "t0=0.000000000",
        "t1=1.250000000",
        "getres=0",
        "res-nsec=1",
        "getrandom=16",
        "enosys=-38",
    ];
    for needle in expected_lines {
        assert!(out.contains(needle), "missing {needle:?} in output:\n{out}");
    }
    assert!(
        !out.contains("OTHER"),
        "only DINOE_* env entries are printed"
    );
    let rnd_line = out.lines().find(|l| l.starts_with("rnd=")).unwrap();
    assert_eq!(rnd_line.len(), 4 + 32);
    assert!(result.unsupported_syscalls.contains(&999));
    assert_eq!(result.unsupported_syscalls, vec![999]);
    assert!(result.stderr.is_empty());
}

#[test]
fn deterministic_output_and_seed_sensitivity() {
    let build = |seed: u64| {
        Sandbox::builder()
            .program(ABI)
            .program_name("abi")
            .file("/etc/motd", b"m\n".to_vec())
            .stdin(b"abcde".to_vec())
            .seed(seed)
            .build()
            .unwrap()
    };
    let mut a = build(123);
    let mut b = build(123);
    let mut c = build(124);
    let ra = run_ok(&mut a);
    let rb = run_ok(&mut b);
    let rc = run_ok(&mut c);
    assert_eq!(
        ra.stdout, rb.stdout,
        "same seed must produce identical output"
    );
    assert_eq!(a.stdout(), b.stdout());
    let rnd = |bytes: &[u8]| -> String {
        text(bytes)
            .lines()
            .find(|l| l.starts_with("rnd="))
            .unwrap()
            .to_string()
    };
    assert_ne!(
        rnd(&ra.stdout),
        rnd(&rc.stdout),
        "different seed changes AT_RANDOM/getrandom"
    );
    // Only the rnd line differs.
    let strip = |bytes: &[u8]| -> Vec<String> {
        text(bytes)
            .lines()
            .filter(|l| !l.starts_with("rnd="))
            .map(str::to_string)
            .collect()
    };
    assert_eq!(strip(&ra.stdout), strip(&rc.stdout));
}

#[test]
fn echo_reads_stdin_and_handles_eof() {
    let mut sb = Sandbox::builder()
        .program(ECHO)
        .stdin(b"ping\n".to_vec())
        .build()
        .unwrap();
    let result = run_ok(&mut sb);
    assert_eq!(result.stdout, b"echo:ping\n");

    let mut empty = Sandbox::builder().program(ECHO).build().unwrap();
    let result = run_ok(&mut empty);
    assert_eq!(result.stdout, b"echo:\n");
}

#[test]
fn exit_status_is_truncated_to_eight_bits_and_stderr_is_captured() {
    let mut sb = Sandbox::builder()
        .program(EXIT_CODE)
        .arg("300")
        .build()
        .unwrap();
    let result = sb.run();
    assert_eq!(result.status, RunStatus::Exited(44));
    assert_eq!(result.stdout, b"bye\n");
    assert_eq!(result.stderr, b"err\n");
    assert_eq!(sb.exit_code(), Some(44));
    assert_eq!(sb.stdout(), b"bye\n");
    assert_eq!(sb.stderr(), b"err\n");

    let mut default = Sandbox::builder().program(EXIT_CODE).build().unwrap();
    assert_eq!(default.run().status, RunStatus::Exited(7));
    let mut neg = Sandbox::builder()
        .program(EXIT_CODE)
        .arg("-5")
        .build()
        .unwrap();
    assert_eq!(neg.run().status, RunStatus::Exited(251));
}

#[test]
fn guest_faults_are_reported_as_linux_signals_and_are_terminal() {
    let cases = [
        ("ill", FaultKind::IllegalInstruction, 4, None),
        ("bp", FaultKind::Breakpoint, 5, None),
        ("segv", FaultKind::MemoryAccess, 11, Some(0xdead_0000u64)),
        ("denied", FaultKind::MemoryAccess, 11, Some(0x40u64)),
    ];
    for (mode, kind, signal, address) in cases {
        let mut sb = Sandbox::builder().program(FAULT).arg(mode).build().unwrap();
        let result = sb.run();
        match &result.status {
            RunStatus::Fault(fault) => {
                assert_eq!(fault.kind, kind, "{mode}");
                assert_eq!(fault.signal, signal, "{mode}");
                if let Some(expected) = address {
                    assert_eq!(fault.address, Some(expected), "{mode}");
                }
                assert!(
                    fault.pc >= 0x100_0000 && fault.pc < 0x200_0000,
                    "pc={:#x}",
                    fault.pc
                );
            }
            other => panic!("{mode}: expected fault, got {other:?}"),
        }
        assert_ne!(result.status, RunStatus::Exited(0));
        assert!(sb.exit_code().is_none());
        let again = sb.run();
        assert_eq!(again.status, result.status);
        assert_eq!(again.steps, 0);
    }
}

#[test]
fn step_limit_is_resumable_and_fuel_accumulates() {
    let mut sb = Sandbox::builder()
        .program(ECHO)
        .stdin(b"xyz\n".to_vec())
        .build()
        .unwrap();
    let first = sb.run_steps(3);
    assert_eq!(first.status, RunStatus::StepLimit);
    assert_eq!(first.steps, 3);
    assert!(sb.status().is_none());

    let second = sb.run_steps(0);
    assert_eq!(second.status, RunStatus::StepLimit);
    assert_eq!(second.steps, 0);

    let mut total = 3u64;
    let final_result = loop {
        let result = sb.run_steps(5);
        total += result.steps;
        if result.status != RunStatus::StepLimit {
            break result;
        }
        assert!(total < 1_000_000, "guest failed to make progress");
    };
    assert_eq!(final_result.status, RunStatus::Exited(0));
    assert_eq!(final_result.stdout, b"echo:xyz\n");
    assert!(total > 3);
}

#[test]
fn infinite_guest_hits_step_limit() {
    let mut sb = Sandbox::builder()
        .program(FAULT)
        .arg("spin")
        .max_steps(500)
        .build()
        .unwrap();
    let result = sb.run();
    assert_eq!(result.status, RunStatus::StepLimit);
    assert_eq!(result.steps, 500);
}

#[test]
fn fork_branches_are_independent_and_get_their_own_stdin() {
    let mut base = Sandbox::builder()
        .program(ECHO)
        .stdin(b"base\n".to_vec())
        .build()
        .unwrap();
    let first = base.run_steps(5);
    assert_eq!(first.status, RunStatus::StepLimit);

    let mut left = base.fork().unwrap();
    let mut right = base.fork().unwrap();
    left.replace_stdin(b"left\n".to_vec());
    right.replace_stdin(b"right\n".to_vec());

    let mut original = base.fork().unwrap();
    let a = run_ok(&mut left);
    let b = run_ok(&mut right);
    let c = run_ok(&mut original);
    assert_eq!(a.stdout, b"echo:left\n");
    assert_eq!(b.stdout, b"echo:right\n");
    assert_eq!(c.stdout, b"echo:base\n");
    // The original was not advanced by its forked children.
    assert!(base.status().is_none());
}

#[test]
fn snapshot_restore_resumes_exactly_and_is_byte_deterministic() {
    let mut sb = Sandbox::builder()
        .program(ECHO)
        .stdin(b"snapshot\n".to_vec())
        .build()
        .unwrap();
    let partial = sb.run_steps(7);
    assert_eq!(partial.status, RunStatus::StepLimit);

    let blob = sb.snapshot().unwrap();
    let restored = Sandbox::restore(&blob).unwrap();
    assert_eq!(
        restored.snapshot().unwrap(),
        blob,
        "snapshot serialization is deterministic"
    );

    let original_result = sb.run();
    let mut restored = restored;
    let restored_result = restored.run();
    assert_eq!(original_result.status, RunStatus::Exited(0));
    assert_eq!(restored_result.status, original_result.status);
    assert_eq!(restored_result.stdout, original_result.stdout);
    assert_eq!(restored_result.stdout, b"echo:snapshot\n");
    assert_eq!(restored_result.stderr, original_result.stderr);
    assert_eq!(
        restored_result.unsupported_syscalls,
        original_result.unsupported_syscalls
    );

    // Restoring a snapshot of a finished machine preserves completion.
    let done_blob = sb.snapshot().unwrap();
    let mut done = Sandbox::restore(&done_blob).unwrap();
    let again = done.run();
    assert_eq!(again.status, RunStatus::Exited(0));
    assert_eq!(again.steps, 0);
    assert_eq!(again.stdout, b"echo:snapshot\n");
}

#[test]
fn snapshot_of_rich_machine_roundtrips_state_and_files() {
    let mut sb = Sandbox::builder()
        .program(ABI)
        .program_name("abi")
        .stdin(b"abcde".to_vec())
        .file("/etc/motd", b"m\n".to_vec())
        .seed(99)
        .build()
        .unwrap();
    let partial = sb.run_steps(250);
    assert_eq!(partial.status, RunStatus::StepLimit);
    let blob = sb.snapshot().unwrap();
    let mut restored = Sandbox::restore(&blob).unwrap();
    let a = sb.run();
    let b = restored.run();
    assert_eq!(a.status, RunStatus::Exited(0), "{}", text(&a.stdout));
    assert_eq!(a.status, b.status);
    assert_eq!(a.stdout, b.stdout);
    assert_eq!(a.stderr, b.stderr);
    assert_eq!(a.unsupported_syscalls, b.unsupported_syscalls);
    assert_eq!(sb.snapshot().unwrap(), restored.snapshot().unwrap());
}

#[test]
fn malformed_snapshots_are_rejected() {
    let mut sb = Sandbox::builder().program(HELLO).build().unwrap();
    let _ = sb.run();
    let blob = sb.snapshot().unwrap();

    assert!(matches!(Sandbox::restore(&[]), Err(Error::Snapshot(_))));
    assert!(matches!(
        Sandbox::restore(&blob[..10]),
        Err(Error::Snapshot(_))
    ));

    let mut bad_magic = blob.clone();
    bad_magic[0] ^= 0xff;
    assert!(
        matches!(Sandbox::restore(&bad_magic), Err(Error::Snapshot(msg)) if msg.contains("magic"))
    );

    let mut bad_version = blob.clone();
    bad_version[8] = 99;
    assert!(
        matches!(Sandbox::restore(&bad_version), Err(Error::Snapshot(msg)) if msg.contains("version"))
    );

    let mut flipped = blob.clone();
    let last = flipped.len() - 1;
    flipped[last] ^= 0x01;
    assert!(
        matches!(Sandbox::restore(&flipped), Err(Error::Snapshot(msg)) if msg.contains("checksum"))
    );

    let mut truncated = blob.clone();
    truncated.pop();
    // Truncation changes neither header nor checksum bytes: the checksum is
    // computed over the payload, so this must fail checksum verification.
    assert!(matches!(
        Sandbox::restore(&truncated),
        Err(Error::Snapshot(_))
    ));
}

#[test]
fn builder_validation_and_limits() {
    assert!(matches!(
        SandboxBuilder::new().build(),
        Err(Error::MissingProgram)
    ));
    assert!(matches!(
        Sandbox::builder().program(b"not an elf".to_vec()).build(),
        Err(Error::Elf(_))
    ));
    assert!(matches!(
        Sandbox::builder().program(HELLO).arg("bad\0arg").build(),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        Sandbox::builder().program(HELLO).program_name("").build(),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        Sandbox::builder().program(HELLO).env("A=B", "x").build(),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        Sandbox::builder().program(HELLO).env("", "x").build(),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        Sandbox::builder()
            .program(HELLO)
            .file("/etc", b"file".to_vec())
            .file("/etc/child", b"x".to_vec())
            .build(),
        Err(Error::Filesystem(_))
    ));

    let tiny_fs = Limits {
        max_fs_bytes: 4,
        ..Limits::default()
    };
    assert!(matches!(
        Sandbox::builder()
            .program(HELLO)
            .file("/a", b"12345".to_vec())
            .limits(tiny_fs)
            .build(),
        Err(Error::LimitExceeded(_))
    ));

    let tiny_files = Limits {
        max_files: 2,
        ..Limits::default()
    };
    assert!(matches!(
        Sandbox::builder()
            .program(HELLO)
            .file("/a", b"1".to_vec())
            .file("/b", b"2".to_vec())
            .limits(tiny_files)
            .build(),
        Err(Error::LimitExceeded(_))
    ));

    let tiny_mem = Limits {
        max_guest_pages: 2,
        ..Limits::default()
    };
    assert!(matches!(
        Sandbox::builder().program(HELLO).limits(tiny_mem).build(),
        Err(Error::LimitExceeded(_))
    ));

    let no_processes = Limits {
        max_processes: 0,
        ..Limits::default()
    };
    assert!(matches!(
        Sandbox::builder()
            .program(HELLO)
            .limits(no_processes)
            .build(),
        Err(Error::LimitExceeded(_))
    ));

    let no_threads = Limits {
        max_threads: 0,
        ..Limits::default()
    };
    assert!(matches!(
        Sandbox::builder().program(HELLO).limits(no_threads).build(),
        Err(Error::LimitExceeded(_))
    ));
}

#[test]
fn output_capture_respects_the_configured_budget() {
    let limits = Limits {
        max_output_bytes: 5,
        ..Limits::default()
    };
    let mut sb = Sandbox::builder()
        .program(HELLO)
        .limits(limits)
        .build()
        .unwrap();
    let result = run_ok(&mut sb);
    assert_eq!(result.stdout, b"hello");
}

#[test]
fn default_and_zero_step_limit_behaviour() {
    let mut sb = Sandbox::builder()
        .program(HELLO)
        .max_steps(0)
        .build()
        .unwrap();
    let result = sb.run();
    assert_eq!(result.status, RunStatus::StepLimit);
    assert_eq!(result.steps, 0);
    let result = sb.run_steps(100_000);
    assert_eq!(result.status, RunStatus::Exited(0));
    assert_eq!(result.stdout, b"hello from dinoe\n");
}

// Build a tiny AArch64 ELF with one RX PT_LOAD at `vaddr` (file offset 0,
// code at 0x80) and an optional PT_INTERP path stored at file offset 0x180.
fn synthetic_elf(e_type: u16, vaddr: u64, code: &[u32], interp: Option<&str>) -> Vec<u8> {
    let mut buf = vec![0u8; 0x200];
    buf[..4].copy_from_slice(b"\x7fELF");
    buf[4] = 2;
    buf[5] = 1;
    buf[6] = 1;
    buf[16..18].copy_from_slice(&e_type.to_le_bytes());
    buf[18..20].copy_from_slice(&183u16.to_le_bytes());
    buf[20..24].copy_from_slice(&1u32.to_le_bytes());
    buf[24..32].copy_from_slice(&(vaddr + 0x80).to_le_bytes());
    buf[32..40].copy_from_slice(&64u64.to_le_bytes());
    buf[52..54].copy_from_slice(&64u16.to_le_bytes());
    buf[54..56].copy_from_slice(&56u16.to_le_bytes());
    let phnum: u16 = if interp.is_some() { 2 } else { 1 };
    buf[56..58].copy_from_slice(&phnum.to_le_bytes());
    let ph = 64;
    buf[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes());
    buf[ph + 4..ph + 8].copy_from_slice(&5u32.to_le_bytes());
    buf[ph + 8..ph + 16].copy_from_slice(&0u64.to_le_bytes());
    buf[ph + 16..ph + 24].copy_from_slice(&vaddr.to_le_bytes());
    buf[ph + 24..ph + 32].copy_from_slice(&vaddr.to_le_bytes());
    buf[ph + 32..ph + 40].copy_from_slice(&0x100u64.to_le_bytes());
    buf[ph + 40..ph + 48].copy_from_slice(&0x100u64.to_le_bytes());
    buf[ph + 48..ph + 56].copy_from_slice(&0x1000u64.to_le_bytes());
    for (i, word) in code.iter().enumerate() {
        buf[0x80 + 4 * i..0x80 + 4 * i + 4].copy_from_slice(&word.to_le_bytes());
    }
    if let Some(path) = interp {
        let ph = 64 + 56;
        let bytes = path.as_bytes();
        buf[ph..ph + 4].copy_from_slice(&3u32.to_le_bytes());
        buf[ph + 4..ph + 8].copy_from_slice(&4u32.to_le_bytes());
        buf[ph + 8..ph + 16].copy_from_slice(&0x180u64.to_le_bytes());
        buf[ph + 32..ph + 40].copy_from_slice(&((bytes.len() + 1) as u64).to_le_bytes());
        buf[ph + 40..ph + 48].copy_from_slice(&((bytes.len() + 1) as u64).to_le_bytes());
        buf[ph + 48..ph + 56].copy_from_slice(&1u64.to_le_bytes());
        buf[0x180..0x180 + bytes.len()].copy_from_slice(bytes);
        buf[0x180 + bytes.len()] = 0;
    }
    buf
}

const CODE_EXIT_42: [u32; 3] = [0xd280_0540, 0xd280_0ba8, 0xd400_0001];
const CODE_EXIT_1: [u32; 3] = [0xd280_0020, 0xd280_0ba8, 0xd400_0001];
const CODE_EXIT_7: [u32; 3] = [0xd280_00e0, 0xd280_0ba8, 0xd400_0001];

#[test]
fn dynamic_exec_loads_the_interpreter_from_the_guest_rootfs() {
    let main = synthetic_elf(2, 0x0100_0000, &CODE_EXIT_1, Some("/lib/ld-test.so"));
    let interp = synthetic_elf(3, 0, &CODE_EXIT_42, None);
    let mut sb = Sandbox::builder()
        .program(main)
        .file("/lib/ld-test.so", interp.clone())
        .build()
        .unwrap();
    let result = run_ok_exit(&mut sb, 42);
    assert!(result.stdout.is_empty());
    assert!(result.stderr.is_empty());
    assert!(result.unsupported_syscalls.is_empty());
    assert_eq!(result.steps, 3);

    // PIE executable (ET_DYN) without an interpreter runs at PIE_BASE.
    let pie = synthetic_elf(3, 0, &CODE_EXIT_7, None);
    let mut sb = Sandbox::builder().program(pie).build().unwrap();
    let _ = run_ok_exit(&mut sb, 7);

    // Missing interpreter is a build error that names the path.
    let main = synthetic_elf(2, 0x0100_0000, &CODE_EXIT_1, Some("/lib/ld-test.so"));
    let err = Sandbox::builder().program(main).build().unwrap_err();
    assert!(matches!(err, Error::Interpreter(msg) if msg.contains("/lib/ld-test.so")));

    // An ET_EXEC image cannot serve as the interpreter.
    let main = synthetic_elf(2, 0x0100_0000, &CODE_EXIT_1, Some("/lib/ld-test.so"));
    let err = Sandbox::builder()
        .program(main)
        .file(
            "/lib/ld-test.so",
            synthetic_elf(2, 0x0100_0000, &CODE_EXIT_42, None),
        )
        .build()
        .unwrap_err();
    assert!(matches!(err, Error::Elf(_)));
}

#[test]
fn builder_preloads_dirs_and_symlinks_inside_guest_root() {
    let elf = synthetic_elf(3, 0, &CODE_EXIT_7, None);
    let mut sb = Sandbox::builder()
        .program(elf.clone())
        .dir("/var/empty")
        .file("/etc/motd", b"hi".to_vec())
        .symlink("/etc/alias", "motd")
        .build()
        .unwrap();
    let _ = run_ok_exit(&mut sb, 7);
    let err = Sandbox::builder()
        .program(elf.clone())
        .file("/etc/x", b"a".to_vec())
        .symlink("/etc/x", "y")
        .build()
        .unwrap_err();
    assert!(matches!(err, Error::Filesystem(_)));
    let err = Sandbox::builder()
        .program(elf)
        .file("/etc/x", b"a".to_vec())
        .dir("/etc/x")
        .build()
        .unwrap_err();
    assert!(matches!(err, Error::Filesystem(_)));
}

fn run_ok_exit(sandbox: &mut Sandbox, code: i32) -> dinoe_core::RunResult {
    let result = sandbox.run();
    assert_eq!(
        result.status,
        RunStatus::Exited(code),
        "stdout={} stderr={}",
        text(&result.stdout),
        text(&result.stderr)
    );
    result
}

#[test]
fn sandbox_exposes_snapshot_step_limit_and_init_credentials() {
    let sb = Sandbox::builder()
        .program(ECHO)
        .max_steps(123_456)
        .uid(7)
        .gid(8)
        .groups([10, 9])
        .build()
        .unwrap();
    assert_eq!(sb.step_limit(), 123_456);
    let creds = sb.init_credentials().unwrap();
    assert_eq!((creds.uid, creds.gid), (7, 8));
    assert_eq!(creds.groups, vec![9, 10]);

    let restored = Sandbox::restore(&sb.snapshot().unwrap()).unwrap();
    assert_eq!(restored.step_limit(), 123_456);
    let restored_creds = restored.init_credentials().unwrap();
    assert_eq!((restored_creds.uid, restored_creds.gid), (7, 8));
    assert_eq!(restored_creds.groups, vec![9, 10]);
}

#[test]
fn m1_guest_exercises_simd_fp_atomics_vfs_and_auxv() {
    let mut sb = Sandbox::builder()
        .program(M1)
        .program_name("/bin/m1")
        .file("/etc/motd", b"hello\n".to_vec())
        .symlink("/etc/link", "motd")
        .build()
        .unwrap();
    let result = run_ok(&mut sb);
    let out = text(&result.stdout);
    assert_eq!(
        out,
        "aux=1\ndents=1\nreadlink=1\nstat=1 lstat=1\nvfs=1\nmmap=1\nsimd=1\nfp=1\natom=1\n",
        "stdout was:\n{out}\nstderr: {}",
        text(&result.stderr)
    );
    assert!(result.stderr.is_empty());
    assert!(result.unsupported_syscalls.is_empty());
}
