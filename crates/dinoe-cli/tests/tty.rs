use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Value;

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "dinoe-cli-tty-{tag}-{}-{}",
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

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../guest/fixtures")
        .join(format!("{name}.elf"))
}

fn make_rootfs(temp: &TempDir) -> PathBuf {
    let root = temp.path.join("rootfs");
    fs::create_dir_all(root.join("bin")).unwrap();
    fs::copy(fixture("ptytool"), root.join("bin/sh")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(root.join("bin/sh"), fs::Permissions::from_mode(0o755)).unwrap();
    }
    root
}

fn dinoe_with_store(store: &Path, args: &[&str], stdin: Option<&[u8]>) -> Output {
    let store_text = store.to_str().unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_dinoe"));
    command.arg("--store").arg(store_text).args(args);
    if let Some(bytes) = stdin {
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn().expect("spawn dinoe");
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(bytes)
            .expect("write stdin");
        return child.wait_with_output().expect("wait dinoe");
    }
    command.stdin(Stdio::null()).output().expect("run dinoe")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn assert_json_error(output: &Output, kind: &str, needle: &str) -> Value {
    assert_eq!(
        output.status.code(),
        Some(1),
        "stdout={:?} stderr={:?}",
        stdout(output),
        stderr(output)
    );
    assert_eq!(stderr(output), "");
    let value: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["status"], "error");
    assert_eq!(value["error"]["kind"], kind);
    assert!(
        value["error"]["message"].as_str().unwrap().contains(needle),
        "{value}"
    );
    assert!(value["error"]["hint"].is_string(), "{value}");
    value
}

#[test]
fn run_tty_scripted_streams_terminal_and_handles_resize_signal_and_exit() {
    let temp = TempDir::new("run");
    let store = temp.path.join("store");
    let tool = fixture("ptytool");
    let out = dinoe_with_store(
        &store,
        &[
            "run",
            "--tty",
            "--rows",
            "30",
            "--cols",
            "90",
            tool.to_str().unwrap(),
            "--",
            "host",
        ],
        Some(b"hello\nwinsize\nexit\n"),
    );
    assert!(out.status.success(), "stderr={}", stderr(&out));
    assert_eq!(stderr(&out), "");
    let text = stdout(&out);
    assert!(
        text.starts_with("ready tty=1 rows=30 cols=90\r\n> "),
        "{text:?}"
    );
    assert!(text.contains("line:hello\r\n"), "{text:?}");
    assert!(text.contains("winsize 30 90\r\n"), "{text:?}");
    assert!(text.ends_with("> exit\r\n"), "{text:?}");

    // Scripted --stdin feeds the same host-attached terminal.
    let out = dinoe_with_store(
        &store,
        &[
            "run",
            "--tty",
            "--stdin",
            "from-arg\n\x03exit\n",
            "--rows",
            "24",
            "--cols",
            "80",
            tool.to_str().unwrap(),
            "--",
            "host",
        ],
        None,
    );
    assert!(out.status.success(), "stderr={}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("line:from-arg\r\n"), "{text:?}");
    assert!(text.contains("sigint\r\n"), "{text:?}");
    assert!(stderr(&out).is_empty());
}

#[test]
fn run_tty_cached_image_default_shell_and_conflict_errors() {
    let temp = TempDir::new("image");
    let store = temp.path.join("store");
    let root = make_rootfs(&temp);
    let pull = dinoe_with_store(
        &store,
        &["pull", "tiny:1", "--rootfs", root.to_str().unwrap()],
        None,
    );
    assert!(pull.status.success(), "stderr={}", stderr(&pull));
    let out = dinoe_with_store(&store, &["run", "--tty", "tiny:1"], Some(b"cached\nexit\n"));
    assert!(out.status.success(), "stderr={}", stderr(&out));
    let text = stdout(&out);
    assert!(
        text.starts_with("ready tty=1 rows=24 cols=80\r\n> "),
        "{text:?}"
    );
    assert!(text.contains("line:cached\r\n"), "{text:?}");

    let out = dinoe_with_store(&store, &["run", "--tty", "--json", "tiny:1"], None);
    let value = assert_json_error(
        &out,
        "invalid_input",
        "--tty cannot be combined with --json",
    );
    assert!(
        value["error"]["hint"]
            .as_str()
            .unwrap()
            .contains("streamed")
    );
    let out = dinoe_with_store(&store, &["run", "--rows", "10", "--json", "tiny:1"], None);
    assert_json_error(&out, "invalid_input", "--rows/--cols require --tty");
    let out = dinoe_with_store(
        &store,
        &[
            "run",
            "--tty",
            "--max-output-bytes",
            "10",
            "--json",
            "tiny:1",
        ],
        None,
    );
    assert_json_error(&out, "invalid_input", "--max-output-bytes");
    let out = dinoe_with_store(
        &store,
        &[
            "run",
            "--tty",
            "--net-allow",
            "127.0.0.1:9",
            "--json",
            "tiny:1",
        ],
        None,
    );
    assert_json_error(&out, "invalid_input", "host network allowlist");
}

#[test]
fn shell_detach_resume_persists_filesystem_and_blocks_conflicting_operations() {
    let temp = TempDir::new("shell");
    let store = temp.path.join("store");
    let root = make_rootfs(&temp);
    let create = dinoe_with_store(
        &store,
        &["create", "box", "--rootfs", root.to_str().unwrap()],
        None,
    );
    assert!(create.status.success(), "stderr={}", stderr(&create));

    let session_file = store.join("sandboxes/box/session.dinoesnap");
    let first = dinoe_with_store(&store, &["shell", "box"], Some(b"hello\n\x1d"));
    assert!(first.status.success(), "stderr={}", stderr(&first));
    let first_out = stdout(&first);
    assert!(first_out.contains("line:hello\r\n"), "{first_out:?}");
    assert!(stderr(&first).contains("detached"), "{}", stderr(&first));
    assert!(session_file.is_file());
    assert!(!store.join("sandboxes/box/snapshots").join("x").exists());

    // Conflicting operations are rejected while the session is detached.
    let exec = dinoe_with_store(&store, &["exec", "box", "/bin/sh", "--", "host"], None);
    assert_eq!(exec.status.code(), Some(1));
    assert!(
        stderr(&exec).contains("detached session"),
        "{}",
        stderr(&exec)
    );
    assert!(
        stderr(&exec).contains("dinoe shell box"),
        "{}",
        stderr(&exec)
    );
    assert!(stdout(&exec).is_empty());
    let snap = dinoe_with_store(&store, &["snap", "box", "s1"], None);
    assert_eq!(snap.status.code(), Some(1));
    assert!(
        stderr(&snap).contains("detached session"),
        "{}",
        stderr(&snap)
    );
    let fork = dinoe_with_store(&store, &["fork", "box", "copy"], None);
    assert_eq!(fork.status.code(), Some(1));
    assert!(
        stderr(&fork).contains("detached session"),
        "{}",
        stderr(&fork)
    );
    let resume_opts = dinoe_with_store(&store, &["shell", "box", "--rows", "20"], None);
    assert_eq!(resume_opts.status.code(), Some(1));
    assert!(
        stderr(&resume_opts).contains("new-session options"),
        "{}",
        stderr(&resume_opts)
    );

    // Doctor reports the detached session and remains read-only.
    let doctor = dinoe_with_store(&store, &["doctor", "--json"], None);
    assert!(doctor.status.success(), "stderr={}", stderr(&doctor));
    let report: Value = serde_json::from_slice(&doctor.stdout).unwrap();
    assert_eq!(report["store"]["sessions"], 1);
    assert_eq!(report["ok"], true);

    // Resume, exit, persist the filesystem and remove the session snapshot.
    let second = dinoe_with_store(&store, &["shell", "box"], Some(b"second\nexit\n"));
    assert!(second.status.success(), "stderr={}", stderr(&second));
    let second_out = stdout(&second);
    assert!(second_out.contains("line:second\r\n"), "{second_out:?}");
    assert!(!session_file.exists());
    let exec = dinoe_with_store(
        &store,
        &["exec", "box", "/bin/sh", "--stdin", "plain\n"],
        None,
    );
    assert!(exec.status.success(), "stderr={}", stderr(&exec));
    assert_eq!(stdout(&exec), "ready\n> line:plain\n> "); // not a tty: captured pipes
}

#[test]
fn exec_tty_scripted_and_corrupt_session_recovery() {
    let temp = TempDir::new("exec");
    let store = temp.path.join("store");
    let root = make_rootfs(&temp);
    let create = dinoe_with_store(
        &store,
        &["create", "box", "--rootfs", root.to_str().unwrap()],
        None,
    );
    assert!(create.status.success(), "stderr={}", stderr(&create));
    let out = dinoe_with_store(
        &store,
        &[
            "exec", "--tty", "--rows", "10", "--cols", "40", "box", "/bin/sh", "--", "host",
        ],
        Some(b"exec-tty\nwinsize\nexit\n"),
    );
    assert!(out.status.success(), "stderr={}", stderr(&out));
    let text = stdout(&out);
    assert!(
        text.starts_with("ready tty=1 rows=10 cols=40\r\n> "),
        "{text:?}"
    );
    assert!(text.contains("line:exec-tty\r\n"), "{text:?}");
    assert!(text.contains("winsize 10 40\r\n"), "{text:?}");

    // A corrupt detached snapshot is reported by doctor and blocks resume,
    // while `rm` still recovers the sandbox.
    let session_file = store.join("sandboxes/box/session.dinoesnap");
    fs::write(&session_file, b"not-a-snapshot").unwrap();
    let doctor = dinoe_with_store(&store, &["doctor", "--json"], None);
    assert_eq!(doctor.status.code(), Some(1));
    let report: Value = serde_json::from_slice(&doctor.stdout).unwrap();
    assert_eq!(report["ok"], false);
    assert_eq!(report["issues"][0]["kind"], "corrupt_store");
    assert!(
        report["issues"][0]["message"]
            .as_str()
            .unwrap()
            .contains("invalid session snapshot"),
        "{report}"
    );
    let resume = dinoe_with_store(&store, &["shell", "box"], None);
    assert_eq!(resume.status.code(), Some(1));
    assert!(
        stderr(&resume).contains("invalid session snapshot"),
        "{}",
        stderr(&resume)
    );
    assert!(stdout(&resume).is_empty());
    let rm = dinoe_with_store(&store, &["rm", "box"], None);
    assert!(rm.status.success(), "stderr={}", stderr(&rm));
    assert!(!store.join("sandboxes/box").exists());
}
