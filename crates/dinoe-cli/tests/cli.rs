use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde_json::Value;

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../guest/fixtures")
        .join(name)
}

fn dinoe(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_dinoe"))
        .args(args)
        .output()
        .expect("failed to spawn dinoe")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn temp_file(tag: &str, data: &[u8]) -> PathBuf {
    let mut path = std::env::temp_dir();
    path.push(format!("dinoe-cli-test-{tag}-{}.txt", std::process::id()));
    fs::write(&path, data).unwrap();
    path
}

#[test]
fn run_hello_prints_program_output_and_succeeds() {
    let hello = fixture("hello.elf");
    let out = dinoe(&["run", hello.to_str().unwrap()]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), "hello from dinoe\n");
    assert_eq!(stderr(&out), "");
}

#[test]
fn guest_exit_status_and_streams_are_forwarded() {
    let prog = fixture("exit_code.elf");
    let out = dinoe(&["run", prog.to_str().unwrap(), "300"]);
    assert_eq!(out.status.code(), Some(44));
    assert_eq!(stdout(&out), "bye\n");
    assert_eq!(stderr(&out), "err\n");

    let out = dinoe(&["run", prog.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(7));
}

#[test]
fn shared_fixture_runs_default_and_staged() {
    let shared = fixture("shared.elf");
    let out = dinoe(&["run", shared.to_str().unwrap()]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("msync_rules=1\n"), "{text}");
    assert!(text.contains("done=1\n"), "{text}");
    let out = dinoe(&["run", shared.to_str().unwrap(), "--", "staged"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("stage=start\n"), "{text}");
    assert!(text.contains("staged_shared=1\n"), "{text}");
    assert!(text.contains("stage=end\n"), "{text}");
}

#[test]
fn stdin_flags_and_file_preloading_reach_the_guest() {
    let echo = fixture("echo.elf");
    let out = dinoe(&["run", echo.to_str().unwrap(), "--stdin", "ping\n"]);
    assert!(out.status.success());
    assert_eq!(stdout(&out), "echo:ping\n");

    let stdin_path = temp_file("stdin", b"from-file\n");
    let out = dinoe(&[
        "run",
        echo.to_str().unwrap(),
        "--stdin-file",
        stdin_path.to_str().unwrap(),
    ]);
    assert_eq!(stdout(&out), "echo:from-file\n");
    let _ = fs::remove_file(stdin_path);

    let motd = temp_file("motd", b"host-motd\n");
    let abi = fixture("abi.elf");
    let spec = format!("/etc/motd={}", motd.to_str().unwrap());
    let out = dinoe(&[
        "run",
        abi.to_str().unwrap(),
        "--file",
        &spec,
        "--env",
        "DINOE_TEST=yes",
        "--stdin",
        "abcde",
        "--",
        "--arg-not-a-flag",
    ]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("motd=host-motd\n"), "{text}");
    assert!(text.contains("env=DINOE_TEST=yes\n"), "{text}");
    assert!(text.contains("file=9:file-data\n"), "{text}");
    assert!(text.contains("argv1=--arg-not-a-flag\n"), "{text}");
    let _ = fs::remove_file(motd);
}

#[test]
fn json_report_is_complete_and_machine_readable() {
    let abi = fixture("abi.elf");
    let motd = temp_file("json-motd", b"json-motd\n");
    let spec = format!("/etc/motd={}", motd.to_str().unwrap());
    let out = dinoe(&[
        "run",
        abi.to_str().unwrap(),
        "--file",
        &spec,
        "--stdin",
        "abcde",
        "--json",
        "--seed",
        "7",
    ]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(
        stderr(&out),
        "",
        "JSON mode keeps stderr for diagnostics only"
    );
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["status"], "exited");
    assert_eq!(report["exitCode"], 0);
    assert!(report["steps"].as_u64().unwrap() > 100);
    assert_eq!(report["fault"], Value::Null);
    assert_eq!(report["unsupportedSyscalls"], serde_json::json!([999]));
    let decoded = BASE64.decode(report["stdout"].as_str().unwrap()).unwrap();
    let text = String::from_utf8(decoded).unwrap();
    assert!(text.contains("uname=0 Linux dinoe aarch64\n"), "{text}");
    assert!(text.contains("rnd="), "{text}");
    let decoded_err = BASE64.decode(report["stderr"].as_str().unwrap()).unwrap();
    assert!(decoded_err.is_empty());
    let _ = fs::remove_file(motd);
}

#[test]
fn faults_map_to_shell_style_exit_codes_and_clear_diagnostics() {
    let fault = fixture("fault.elf");
    let out = dinoe(&["run", fault.to_str().unwrap(), "ill"]);
    assert_eq!(out.status.code(), Some(132));
    assert_eq!(stdout(&out), "");
    let err = stderr(&out);
    assert!(err.contains("guest fault: illegal_instruction"), "{err}");
    assert!(err.contains("signal 4"), "{err}");

    let out = dinoe(&["run", fault.to_str().unwrap(), "segv"]);
    assert_eq!(out.status.code(), Some(139));
    assert!(stderr(&out).contains("memory_access"), "{}", stderr(&out));
    assert!(stderr(&out).contains("0xdead0000"), "{}", stderr(&out));

    let out = dinoe(&["run", fault.to_str().unwrap(), "bp"]);
    assert_eq!(out.status.code(), Some(133));

    let out = dinoe(&["run", fault.to_str().unwrap(), "spin", "--max-steps", "250"]);
    assert_eq!(out.status.code(), Some(124));
    let err = stderr(&out);
    assert!(err.contains("instruction budget after 250 steps"), "{err}");
}

#[test]
fn json_fault_report_and_step_limit_report() {
    let fault = fixture("fault.elf");
    let out = dinoe(&["run", fault.to_str().unwrap(), "ill", "--json"]);
    assert_eq!(out.status.code(), Some(132));
    assert!(stderr(&out).is_empty());
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["status"], "fault");
    assert_eq!(report["exitCode"], Value::Null);
    assert_eq!(report["fault"]["kind"], "illegal_instruction");
    assert_eq!(report["fault"]["signal"], 4);
    assert!(report["fault"]["pc"].as_u64().unwrap() >= 0x100_0000);
    assert_eq!(
        BASE64.decode(report["stdout"].as_str().unwrap()).unwrap(),
        b""
    );

    let out = dinoe(&[
        "run",
        fault.to_str().unwrap(),
        "spin",
        "--max-steps",
        "10",
        "--json",
    ]);
    assert_eq!(out.status.code(), Some(124));
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["status"], "step_limit");
    assert_eq!(report["steps"], 10);
    assert_eq!(report["fault"], Value::Null);
}

#[test]
fn invalid_inputs_fail_cleanly_with_exit_one() {
    let hello = fixture("hello.elf");
    let out = dinoe(&["run", "/definitely/not/here.elf"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("cannot read program"),
        "{}",
        stderr(&out)
    );

    let out = dinoe(&["run", hello.to_str().unwrap(), "--env", "NO_EQUALS"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("invalid --env"), "{}", stderr(&out));

    let out = dinoe(&["run", hello.to_str().unwrap(), "--file", "GUEST_ONLY"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("invalid --file"), "{}", stderr(&out));

    let out = dinoe(&[
        "run",
        hello.to_str().unwrap(),
        "--file",
        "/x=/no/such/host/file",
    ]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("cannot read --file"),
        "{}",
        stderr(&out)
    );

    let out = dinoe(&["run", hello.to_str().unwrap(), "--max-steps", "abc"]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "clap usage errors use exit code 2"
    );
    let out = dinoe(&[
        "run",
        hello.to_str().unwrap(),
        "--stdin",
        "a",
        "--stdin-file",
        "/x",
    ]);
    assert_eq!(out.status.code(), Some(2), "stdin flags conflict");
}

#[test]
fn version_and_help_are_available() {
    let out = dinoe(&["--version"]);
    assert!(out.status.success());
    assert_eq!(stdout(&out), "dinoe 0.20.0\n");
    let out = dinoe(&["run", "--help"]);
    assert!(out.status.success());
    let help = stdout(&out);
    assert!(help.contains("--stdin-file"), "{help}");
    assert!(help.contains("--max-output-bytes"), "{help}");
    assert!(help.contains("--rootfs"), "{help}");
}

#[test]
#[cfg(unix)]
fn rootfs_flag_preloads_tree_and_runs_m1_fixture() {
    let root = std::env::temp_dir().join(format!("dinoe-cli-rootfs-m1-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("etc")).unwrap();
    fs::create_dir_all(root.join("bin")).unwrap();
    fs::write(root.join("etc/motd"), b"hello\n").unwrap();
    std::os::unix::fs::symlink("motd", root.join("etc/link")).unwrap();
    fs::copy(fixture("m1.elf"), root.join("bin/m1")).unwrap();

    let m1 = root.join("bin/m1");
    let out = dinoe(&[
        "run",
        "--rootfs",
        root.to_str().unwrap(),
        m1.to_str().unwrap(),
    ]);
    let _ = fs::remove_dir_all(&root);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(
        stdout(&out),
        "aux=1\ndents=1\nreadlink=1\nstat=1 lstat=1\nvfs=1\nmmap=1\nsimd=1\nfp=1\natom=1\n"
    );
    assert_eq!(stderr(&out), "");
}

#[test]
fn rootfs_with_standard_dev_symlinks_runs() {
    let root =
        std::env::temp_dir().join(format!("dinoe-cli-rootfs-dev-links-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("dev")).unwrap();
    std::os::unix::fs::symlink("/proc/self/fd", root.join("dev/fd")).unwrap();
    std::os::unix::fs::symlink("/proc/self/fd/0", root.join("dev/stdin")).unwrap();
    std::os::unix::fs::symlink("/proc/self/fd/1", root.join("dev/stdout")).unwrap();
    std::os::unix::fs::symlink("/proc/self/fd/2", root.join("dev/stderr")).unwrap();
    let hello = fixture("hello.elf");
    let out = dinoe(&[
        "run",
        "--rootfs",
        root.to_str().unwrap(),
        hello.to_str().unwrap(),
    ]);
    let _ = fs::remove_dir_all(&root);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), "hello from dinoe\n");
}

#[test]
fn multi_process_fixture_runs_over_rootfs_and_deadlock_maps_to_125() {
    let root = std::env::temp_dir().join(format!("dinoe-cli-m2a-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("bin")).unwrap();
    fs::copy(fixture("m2a.elf"), root.join("bin/m2a")).unwrap();
    fs::copy(fixture("exit_code.elf"), root.join("bin/exec_child")).unwrap();
    let program = root.join("bin/m2a");
    let out = dinoe(&[
        "run",
        "--rootfs",
        root.to_str().unwrap(),
        "--json",
        program.to_str().unwrap(),
    ]);
    let _ = fs::remove_dir_all(&root);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stderr(&out), "");
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["status"], "exited");
    assert_eq!(report["exitCode"], 0);
    assert_eq!(report["unsupportedSyscalls"], serde_json::json!([]));
    let stdout_bytes = BASE64.decode(report["stdout"].as_str().unwrap()).unwrap();
    assert_eq!(
        String::from_utf8_lossy(&stdout_bytes),
        "fork=1\nechild=1\nwnohang=1\nreparent=1\npipe=1\ndup=1\nppoll=1\nbye\nexec=1\nexec_fail=1\nsignal=1\nsigmask=1\neintr=1\nsigchld=1\nsigsuspend=1\nsigpipe=1\nsigterm=1\nchild_fault=1\nfault_handler=1\n"
    );
    let stderr_bytes = BASE64.decode(report["stderr"].as_str().unwrap()).unwrap();
    assert_eq!(stderr_bytes, b"err\n");

    let deadlock = fixture("deadlock.elf");
    let out = dinoe(&["run", deadlock.to_str().unwrap(), "--json"]);
    assert_eq!(out.status.code(), Some(125));
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["status"], "deadlock");
    assert_eq!(report["exitCode"], Value::Null);
    assert_eq!(report["fault"], Value::Null);

    let out = dinoe(&["run", deadlock.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(125));
    assert!(stderr(&out).contains("deadlocked"), "{}", stderr(&out));
}

#[test]
fn m2b1_fixture_runs_threads_futex_eventfd_and_epoll_via_cli() {
    let m2b1 = fixture("m2b1.elf");
    let out = dinoe(&[
        "run",
        m2b1.to_str().unwrap(),
        "--json",
        "--max-steps",
        "1000000",
    ]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stderr(&out), "");
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["status"], "exited");
    assert_eq!(report["exitCode"], 0);
    assert_eq!(report["unsupportedSyscalls"], serde_json::json!([]));
    assert_eq!(report["fault"], Value::Null);
    let stdout = BASE64.decode(report["stdout"].as_str().unwrap()).unwrap();
    assert_eq!(
        String::from_utf8_lossy(&stdout),
        "clone=1\ntls=1\nshared=1\nclear_tid=1\nfutex=1\nsignal=1\neventfd=1\nepoll=1\n"
    );

    // Non-leader execve fixture with --file preloading /bin/exec_child.
    let thread_exec = fixture("thread_exec.elf");
    let exit_code = fixture("exit_code.elf");
    let mapping = format!("/bin/exec_child={}", exit_code.display());
    let out = dinoe(&[
        "run",
        thread_exec.to_str().unwrap(),
        "--file",
        &mapping,
        "--json",
    ]);
    assert_eq!(out.status.code(), Some(66), "stderr: {}", stderr(&out));
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["status"], "exited");
    assert_eq!(report["exitCode"], 66);
    assert_eq!(report["unsupportedSyscalls"], serde_json::json!([]));
    assert_eq!(
        BASE64.decode(report["stdout"].as_str().unwrap()).unwrap(),
        b"bye\n"
    );
    assert_eq!(
        BASE64.decode(report["stderr"].as_str().unwrap()).unwrap(),
        b"err\n"
    );
}

#[test]
fn run_device_flag_creates_safe_character_nodes() {
    let procdev = fixture("procdev.elf");
    let out = dinoe(&[
        "run",
        "--device",
        "/extra/null=1:3:0666",
        procdev.to_str().unwrap(),
        "check-extra",
        "/extra/null",
    ]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), "extra_device=1\n");
    assert_eq!(stderr(&out), "");

    let out = dinoe(&[
        "run",
        "--device",
        "/extra/zero=1:5:0600",
        procdev.to_str().unwrap(),
        "check-extra",
        "/extra/zero",
    ]);
    // /dev/zero reads zeros rather than EOF, so check-extra's EOF probe fails
    // cleanly while the device still opens and stats as a char node.
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), "extra_device=0\n");

    let out = dinoe(&["run", "--device", "/bad=4096:0", procdev.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("invalid --device"),
        "{}",
        stderr(&out)
    );
    let out = dinoe(&["run", "--device", "not-a-spec", procdev.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("invalid --device"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn socket_fixture_runs_local_ipc_paths() {
    let socket = fixture("socket.elf");
    let out = dinoe(&["run", socket.to_str().unwrap()]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stderr(&out), "");
    let text = stdout(&out);
    for expected in [
        "stream_pair=1\n",
        "stream_shutdown=1\n",
        "pathname_stream=1\n",
        "abstract_autobind=1\n",
        "dgram=1\n",
        "seqpacket=1\n",
        "epoll_options_fd=1\n",
        "done=1\n",
    ] {
        assert!(text.contains(expected), "missing {expected:?} in {text:?}");
    }
    assert!(!text.contains("=0"));
}

#[test]
fn host_program_and_stdin_file_reads_require_bounded_regular_files() {
    let hello = fixture("hello.elf");
    let rootfs = hello.parent().unwrap();
    let out = dinoe(&["run", rootfs.to_str().unwrap()]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("not a regular file"),
        "{}",
        stderr(&out)
    );

    #[cfg(unix)]
    {
        let out = dinoe(&["run", "/dev/null"]);
        assert!(!out.status.success());
        assert!(
            stderr(&out).contains("not a regular file"),
            "{}",
            stderr(&out)
        );
    }

    let over = temp_file("oversized", b"");
    {
        let file = fs::OpenOptions::new().write(true).open(&over).unwrap();
        file.set_len(64 * 1024 * 1024 + 1).unwrap();
    }
    let out = dinoe(&["run", over.to_str().unwrap()]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("exceeds"), "{}", stderr(&out));

    let out = dinoe(&[
        "run",
        hello.to_str().unwrap(),
        "--stdin-file",
        over.to_str().unwrap(),
    ]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("exceeds"), "{}", stderr(&out));
    let _ = fs::remove_file(over);
}

#[test]
fn flockfs_fixture_exercises_compat_syscalls() {
    const EXPECTED: &str = "flock_ex=0\n\
flock_sh=0\n\
flock_un=0\n\
flock_nb=0\n\
flock_bad_op=-22\n\
flock_bad_fd=-9\n\
fstatfs=0\n\
fstatfs_fields=1\n\
statfs_root=0\n\
statfs_fields=1\n\
statfs_file=0\n\
statfs_missing=-2\n\
statfs_fault=-14\n\
fstatfs_bad_fd=-9\n\
fstatfs_fault=-14\n";
    let fixture = fixture("flockfs.elf");
    let out = dinoe(&["run", fixture.to_str().unwrap()]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), EXPECTED);
    assert_eq!(stderr(&out), "");

    let out = dinoe(&["run", fixture.to_str().unwrap(), "--json"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stderr(&out), "");
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["status"], "exited");
    assert_eq!(report["exitCode"], 0);
    assert_eq!(report["unsupportedSyscalls"], serde_json::json!([]));
    assert_eq!(
        BASE64.decode(report["stdout"].as_str().unwrap()).unwrap(),
        EXPECTED.as_bytes()
    );
    assert_eq!(
        BASE64.decode(report["stderr"].as_str().unwrap()).unwrap(),
        b""
    );
}
