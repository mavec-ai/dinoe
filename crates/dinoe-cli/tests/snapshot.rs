use std::fmt::Write as _;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use dinoe_artifact::{ARTIFACT_MAGIC, encode};
use dinoe_core::{DEFAULT_SEED, SNAPSHOT_MAGIC, Sandbox};
use serde_json::Value;
use sha2::{Digest, Sha256};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "dinoe-cli-snapshot-{tag}-{}-{}",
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

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(out, "{byte:02x}").unwrap();
    }
    out
}

fn dir_entries(dir: &Path) -> Vec<String> {
    let mut names = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect::<Vec<_>>();
    names.sort();
    names
}

#[test]
fn snapshot_export_inspect_import_fork_restore_and_overwrite() {
    let temp = TempDir::new("export");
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
    assert!(
        stdout(&first).contains("line:hello\r\n"),
        "{:?}",
        stdout(&first)
    );
    let session_bytes = fs::read(&session_file).unwrap();
    assert!(session_bytes.starts_with(ARTIFACT_MAGIC));

    let art = temp.path.join("art.dinoesnap");
    let art_str = art.to_str().unwrap();
    let out = dinoe_with_store(
        &store,
        &["snapshot", "export", "box", art_str, "--json"],
        None,
    );
    assert!(out.status.success(), "stderr={}", stderr(&out));
    assert_eq!(stderr(&out), "");
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    let artifact_bytes = fs::read(&art).unwrap();
    assert_eq!(artifact_bytes, session_bytes);
    assert_eq!(report["sandbox"], "box");
    assert_eq!(report["formatVersion"], 1);
    assert_eq!(report["kind"], "live-machine");
    assert_eq!(report["snapshotVersion"], 17);
    let info = dinoe_artifact::validate(&artifact_bytes).unwrap();
    assert_eq!(
        report["snapshotBytes"].as_u64().unwrap(),
        info.manifest.snapshot_bytes
    );
    assert_eq!(
        report["artifactBytes"].as_u64().unwrap() as usize,
        artifact_bytes.len()
    );
    let sha = report["sha256"].as_str().unwrap();
    assert_eq!(sha.len(), 64);
    assert_eq!(sha, hex(&info.sha256));
    let mut hasher = Sha256::new();
    hasher.update(&artifact_bytes[..artifact_bytes.len() - 32]);
    assert_eq!(sha, hex(&hasher.finalize()));

    // Human export success is quiet.
    let quiet = temp.path.join("quiet.dinoesnap");
    let out = dinoe_with_store(
        &store,
        &["snapshot", "export", "box", quiet.to_str().unwrap()],
        None,
    );
    assert!(out.status.success(), "stderr={}", stderr(&out));
    assert_eq!(stdout(&out), "");
    assert_eq!(stderr(&out), "");
    assert_eq!(fs::read(&quiet).unwrap(), artifact_bytes);

    // Existing destination without --force fails and leaves contents intact.
    let existing = temp.path.join("existing.dinoesnap");
    fs::write(&existing, b"sentinel").unwrap();
    let existing_str = existing.to_str().unwrap();
    let out = dinoe_with_store(
        &store,
        &["snapshot", "export", "box", existing_str, "--json"],
        None,
    );
    let value = assert_json_error(&out, "conflict", "already exists; pass --force");
    assert!(
        value["error"]["hint"].as_str().unwrap().contains("--force"),
        "{value}"
    );
    assert_eq!(fs::read(&existing).unwrap(), b"sentinel");

    // --force atomically replaces the destination.
    let out = dinoe_with_store(
        &store,
        &[
            "snapshot",
            "export",
            "box",
            existing_str,
            "--force",
            "--json",
        ],
        None,
    );
    assert!(out.status.success(), "stderr={}", stderr(&out));
    assert_eq!(fs::read(&existing).unwrap(), artifact_bytes);

    let out = dinoe_with_store(&store, &["snapshot", "inspect", art_str, "--json"], None);
    assert!(out.status.success(), "stderr={}", stderr(&out));
    assert_eq!(stderr(&out), "");
    let inspected: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(inspected["formatVersion"], 1);
    assert_eq!(inspected["kind"], "live-machine");
    assert_eq!(inspected["snapshotVersion"], 17);
    assert_eq!(inspected["snapshotBytes"], report["snapshotBytes"]);
    assert_eq!(inspected["artifactBytes"], report["artifactBytes"]);
    assert_eq!(inspected["sha256"], report["sha256"]);
    assert_eq!(inspected["authenticated"], false);
    assert!(inspected.get("sandbox").is_none(), "{inspected}");

    let out = dinoe_with_store(&store, &["snapshot", "inspect", art_str], None);
    assert!(out.status.success(), "stderr={}", stderr(&out));
    assert_eq!(stderr(&out), "");
    let human = stdout(&out);
    assert!(human.contains("unauthenticated"), "{human}");
    assert!(human.contains("snapshotVersion: 17"), "{human}");
    assert!(human.contains(sha), "{human}");

    // Restore is ephemeral and leaves the stored detached session untouched.
    let out = dinoe_with_store(
        &store,
        &["snapshot", "restore", art_str],
        Some(b"again\nexit\n"),
    );
    assert!(out.status.success(), "stderr={}", stderr(&out));
    assert!(stdout(&out).contains("line:again"), "{:?}", stdout(&out));
    assert_eq!(stderr(&out), "");
    assert!(session_file.is_file());
    assert_eq!(fs::read(&session_file).unwrap(), session_bytes);

    // Import creates an independent named sandbox with a paused tty session.
    let import = dinoe_with_store(
        &store,
        &["snapshot", "import", art_str, "copy", "--json"],
        None,
    );
    assert!(import.status.success(), "stderr={}", stderr(&import));
    assert_eq!(stderr(&import), "");
    let copy_info: Value = serde_json::from_slice(&import.stdout).unwrap();
    assert_eq!(copy_info["name"], "copy");
    assert_eq!(copy_info["seed"], DEFAULT_SEED.to_string());
    assert_eq!(copy_info["snapshots"], serde_json::json!([]));
    let ls = dinoe_with_store(&store, &["ls"], None);
    assert!(ls.status.success(), "stderr={}", stderr(&ls));
    assert!(
        stdout(&ls).lines().any(|line| line == "copy"),
        "{}",
        stdout(&ls)
    );
    let shell_copy = dinoe_with_store(&store, &["shell", "copy"], Some(b"third\nexit\n"));
    assert!(
        shell_copy.status.success(),
        "stderr={}",
        stderr(&shell_copy)
    );
    assert!(
        stdout(&shell_copy).contains("line:third"),
        "{:?}",
        stdout(&shell_copy)
    );
    assert!(!store.join("sandboxes/copy/session.dinoesnap").exists());
    assert_eq!(fs::read(&session_file).unwrap(), session_bytes);

    // Fork clones the detached session without disturbing the source.
    let fork = dinoe_with_store(
        &store,
        &["snapshot", "fork", "box", "forked", "--json"],
        None,
    );
    assert!(fork.status.success(), "stderr={}", stderr(&fork));
    assert_eq!(stderr(&fork), "");
    let fork_info: Value = serde_json::from_slice(&fork.stdout).unwrap();
    assert_eq!(fork_info["name"], "forked");
    assert_eq!(fork_info["seed"], DEFAULT_SEED.to_string());
    assert_eq!(fork_info["snapshots"], serde_json::json!([]));
    let shell_forked = dinoe_with_store(&store, &["shell", "forked"], Some(b"fourth\nexit\n"));
    assert!(
        shell_forked.status.success(),
        "stderr={}",
        stderr(&shell_forked)
    );
    assert!(
        stdout(&shell_forked).contains("line:fourth"),
        "{:?}",
        stdout(&shell_forked)
    );
    assert_eq!(fs::read(&session_file).unwrap(), session_bytes);
    assert!(session_file.is_file());

    // Corrupt, truncated and foreign files fail closed with typed errors.
    let corrupt_path = temp.path.join("corrupt.dinoesnap");
    let mut corrupt = artifact_bytes.clone();
    let last = corrupt.len() - 1;
    corrupt[last] ^= 0x01;
    fs::write(&corrupt_path, &corrupt).unwrap();
    let truncated_path = temp.path.join("truncated.dinoesnap");
    fs::write(&truncated_path, &artifact_bytes[..artifact_bytes.len() - 1]).unwrap();
    let foreign_path = temp.path.join("foreign.dinoesnap");
    fs::write(&foreign_path, b"not a dinoe snapshot artifact").unwrap();
    for path in [&corrupt_path, &truncated_path, &foreign_path] {
        let path_str = path.to_str().unwrap();
        for args in [
            vec!["snapshot", "inspect", path_str, "--json"],
            vec!["snapshot", "import", path_str, "bad", "--json"],
            vec!["snapshot", "restore", path_str, "--json"],
        ] {
            let out = dinoe_with_store(&store, &args, None);
            let value = assert_json_error(&out, "invalid_snapshot", "");
            assert!(
                value["error"]["hint"]
                    .as_str()
                    .unwrap()
                    .contains("trusted-local"),
                "{value}"
            );
        }
    }
    let ls = dinoe_with_store(&store, &["ls"], None);
    assert!(
        !stdout(&ls).lines().any(|line| line == "bad"),
        "{}",
        stdout(&ls)
    );
    assert_eq!(fs::read(&session_file).unwrap(), session_bytes);

    // Exporting a sandbox without a detached live session points to `shell`.
    let plain = dinoe_with_store(&store, &["create", "plain"], None);
    assert!(plain.status.success(), "stderr={}", stderr(&plain));
    let dest = temp.path.join("plain.dinoesnap");
    let out = dinoe_with_store(
        &store,
        &[
            "snapshot",
            "export",
            "plain",
            dest.to_str().unwrap(),
            "--json",
        ],
        None,
    );
    let value = assert_json_error(&out, "not_found", "no detached live session");
    assert!(
        value["error"]["hint"]
            .as_str()
            .unwrap()
            .contains("dinoe shell"),
        "{value}"
    );
    assert!(!dest.exists());
}

#[test]
fn snapshot_restore_non_tty_json_and_legacy_session_migration() {
    let temp = TempDir::new("restore");
    let store = temp.path.join("store");
    let echo = fs::read(fixture("echo")).unwrap();
    let non_tty_sandbox = Sandbox::builder()
        .program(echo)
        .stdin(b"hi\n".to_vec())
        .build()
        .unwrap();
    let non_tty = encode(&non_tty_sandbox).unwrap();
    let non_tty_path = temp.path.join("non-tty.dinoesnap");
    fs::write(&non_tty_path, &non_tty).unwrap();
    let non_tty_str = non_tty_path.to_str().unwrap();

    // Ephemeral non-tty restore emits the existing JSON run report.
    let out = dinoe_with_store(
        &store,
        &["snapshot", "restore", non_tty_str, "--json"],
        None,
    );
    assert!(
        out.status.success(),
        "stdout={} stderr={}",
        stdout(&out),
        stderr(&out)
    );
    assert_eq!(stderr(&out), "");
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["status"], "exited");
    assert_eq!(report["exitCode"], 0);
    assert_eq!(
        BASE64.decode(report["stdout"].as_str().unwrap()).unwrap(),
        b"echo:hi\n"
    );
    assert_eq!(
        BASE64.decode(report["stderr"].as_str().unwrap()).unwrap(),
        b""
    );
    assert!(report["steps"].as_u64().unwrap() > 0);
    assert_eq!(report["fault"], Value::Null);
    assert!(
        !store.exists(),
        "ephemeral restore must not create or mutate the store"
    );

    // --max-steps overrides the snapshot's stored budget.
    let out = dinoe_with_store(
        &store,
        &[
            "snapshot",
            "restore",
            non_tty_str,
            "--max-steps",
            "0",
            "--json",
        ],
        None,
    );
    assert_eq!(out.status.code(), Some(124));
    assert_eq!(stderr(&out), "");
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["status"], "step_limit");
    assert_eq!(report["steps"], 0);
    assert_eq!(report["exitCode"], Value::Null);
    assert!(!store.exists());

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
    let tty_artifact_path = temp.path.join("tty.dinoesnap");
    let export = dinoe_with_store(
        &store,
        &[
            "snapshot",
            "export",
            "box",
            tty_artifact_path.to_str().unwrap(),
            "--json",
        ],
        None,
    );
    assert!(export.status.success(), "stderr={}", stderr(&export));
    let tty_artifact = fs::read(&tty_artifact_path).unwrap();

    // JSON output is rejected for tty-attached artifacts.
    let out = dinoe_with_store(
        &store,
        &[
            "snapshot",
            "restore",
            tty_artifact_path.to_str().unwrap(),
            "--json",
        ],
        None,
    );
    let value = assert_json_error(&out, "invalid_input", "tty");
    assert!(
        value["error"]["hint"].as_str().unwrap().contains("tty"),
        "{value}"
    );

    // Legacy raw v17 session bytes resume, doctor cleanly, rewrap on detach,
    // and export as a canonical artifact.
    let legacy = dinoe_artifact::restore(&tty_artifact)
        .unwrap()
        .snapshot()
        .unwrap();
    assert!(legacy.starts_with(SNAPSHOT_MAGIC));
    assert!(!legacy.starts_with(ARTIFACT_MAGIC));
    fs::write(&session_file, &legacy).unwrap();
    let doctor = dinoe_with_store(&store, &["doctor", "--json"], None);
    assert!(doctor.status.success(), "stderr={}", stderr(&doctor));
    let report: Value = serde_json::from_slice(&doctor.stdout).unwrap();
    assert_eq!(report["ok"], true);
    assert_eq!(report["store"]["sessions"], 1);

    let resumed = dinoe_with_store(&store, &["shell", "box"], Some(b"legacy\n\x1d"));
    assert!(resumed.status.success(), "stderr={}", stderr(&resumed));
    assert!(
        stdout(&resumed).contains("line:legacy"),
        "{:?}",
        stdout(&resumed)
    );
    let rewrapped = fs::read(&session_file).unwrap();
    assert!(rewrapped.starts_with(ARTIFACT_MAGIC));
    assert!(!rewrapped.starts_with(SNAPSHOT_MAGIC));
    assert!(dinoe_artifact::validate(&rewrapped).is_ok());
    let exported_path = temp.path.join("exported.dinoesnap");
    let out = dinoe_with_store(
        &store,
        &[
            "snapshot",
            "export",
            "box",
            exported_path.to_str().unwrap(),
            "--json",
        ],
        None,
    );
    assert!(out.status.success(), "stderr={}", stderr(&out));
    let export_report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(export_report["sandbox"], "box");
    assert_eq!(export_report["snapshotVersion"], 17);
    assert_eq!(fs::read(&exported_path).unwrap(), rewrapped);

    // Non-tty artifacts cannot become durable named sessions.
    let out = dinoe_with_store(
        &store,
        &["snapshot", "import", non_tty_str, "plain", "--json"],
        None,
    );
    let value = assert_json_error(&out, "invalid_snapshot", "terminal");
    assert!(
        value["error"]["hint"]
            .as_str()
            .unwrap()
            .contains("trusted-local"),
        "{value}"
    );
    let ls = dinoe_with_store(&store, &["ls"], None);
    assert!(
        !stdout(&ls).lines().any(|line| line == "plain"),
        "{}",
        stdout(&ls)
    );

    // Importing over an existing target is a conflict and changes nothing.
    let box_dir = store.join("sandboxes/box");
    let meta_before = fs::read(box_dir.join("meta.json")).unwrap();
    let image_before = fs::read(box_dir.join("fs.dinoefs")).unwrap();
    let session_before = fs::read(box_dir.join("session.dinoesnap")).unwrap();
    let entries_before = dir_entries(&box_dir);
    let out = dinoe_with_store(
        &store,
        &[
            "snapshot",
            "import",
            tty_artifact_path.to_str().unwrap(),
            "box",
            "--json",
        ],
        None,
    );
    let value = assert_json_error(&out, "conflict", "already exists");
    assert!(
        value["error"]["hint"].as_str().unwrap().contains("rm"),
        "{value}"
    );
    assert_eq!(fs::read(box_dir.join("meta.json")).unwrap(), meta_before);
    assert_eq!(fs::read(box_dir.join("fs.dinoefs")).unwrap(), image_before);
    assert_eq!(
        fs::read(box_dir.join("session.dinoesnap")).unwrap(),
        session_before
    );
    assert_eq!(dir_entries(&box_dir), entries_before);
}
