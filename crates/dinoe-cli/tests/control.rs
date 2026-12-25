use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde_json::Value;

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "dinoe-cli-control-{tag}-{}-{}",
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

fn dinoe(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_dinoe"))
        .args(args)
        .output()
        .expect("failed to spawn dinoe")
}

fn dinoe_with_store(store: &Path, args: &[&str]) -> Output {
    let store = store.to_str().unwrap();
    let mut full = vec!["--store", store];
    full.extend_from_slice(args);
    dinoe(&full)
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn make_rootfs(temp: &TempDir) -> PathBuf {
    let root = temp.path.join("rootfs");
    fs::create_dir_all(root.join("bin")).unwrap();
    fs::create_dir_all(root.join("etc")).unwrap();
    fs::create_dir_all(root.join("var/empty")).unwrap();
    fs::copy(fixture("echo"), root.join("bin/echo")).unwrap();
    fs::copy(fixture("persist"), root.join("bin/persist")).unwrap();
    fs::copy(fixture("abi"), root.join("bin/abi")).unwrap();
    fs::copy(fixture("exit_code"), root.join("bin/fail")).unwrap();
    fs::copy(fixture("fault"), root.join("bin/fault")).unwrap();
    fs::copy(fixture("meta"), root.join("bin/meta")).unwrap();
    fs::write(root.join("etc/motd"), b"cli-motd\n").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("echo", root.join("bin/echo-link")).unwrap();
    root
}

fn json_stdout(output: &Output) -> Value {
    assert!(
        output.status.success() || output.status.code().is_some(),
        "stderr: {}",
        stderr(output)
    );
    serde_json::from_slice(&output.stdout).unwrap_or_else(|err| {
        panic!(
            "invalid JSON stdout ({err}): {:?} / stderr {:?}",
            stdout(output),
            stderr(output)
        )
    })
}

fn decode_stdout(report: &Value) -> String {
    String::from_utf8(BASE64.decode(report["stdout"].as_str().unwrap()).unwrap()).unwrap()
}

#[test]
fn control_lifecycle_via_cli_human_and_json() {
    let temp = TempDir::new("lifecycle");
    let store = temp.path.join("store");
    let root = make_rootfs(&temp);
    let root_str = root.to_str().unwrap();

    // Create JSON + human (silent on success).
    let out = dinoe_with_store(
        &store,
        &[
            "create",
            "dev",
            "--rootfs",
            root_str,
            "--file",
            &format!("/etc/extra={}", root.join("etc/motd").display()),
            "--dir",
            "/var/second",
            "--json",
        ],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stderr(&out), "");
    let info = json_stdout(&out);
    assert_eq!(info["name"], "dev");
    assert_eq!(info["seed"], "15105088951066558465");
    assert_eq!(info["snapshots"], serde_json::json!([]));

    let out = dinoe_with_store(&store, &["create", "empty", "--seed", "0x10"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), "");
    assert_eq!(stderr(&out), "");

    // Duplicate/invalid create errors and no partial state.
    let out = dinoe_with_store(&store, &["create", "dev", "--rootfs", root_str]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("already exists"), "{}", stderr(&out));
    for bad in ["Bad", "bad.name", "../bad", "a/b"] {
        let out = dinoe_with_store(&store, &["create", bad]);
        assert_eq!(out.status.code(), Some(1), "name {bad}");
        assert!(
            stderr(&out).contains("invalid sandbox name"),
            "{}",
            stderr(&out)
        );
    }
    let out = dinoe_with_store(&store, &["create", "badfile", "--file", "GUEST_ONLY"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("invalid --file"), "{}", stderr(&out));
    let out = dinoe_with_store(
        &store,
        &["create", "badfile", "--file", "/x=/no/such/host/file"],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("cannot read --file"),
        "{}",
        stderr(&out)
    );
    let out = dinoe_with_store(&store, &["create", "badsym", "--symlink", "NOEQUALS"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("invalid --symlink"),
        "{}",
        stderr(&out)
    );

    // ls human and JSON.
    let out = dinoe_with_store(&store, &["ls"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), "dev\nempty\n");
    let out = dinoe_with_store(&store, &["ls", "--json"]);
    let list = json_stdout(&out);
    let arr = list.as_array().unwrap();
    assert_eq!(arr.len(), 2);
    assert_eq!(arr[0]["name"], "dev");
    assert_eq!(arr[0]["seed"], "15105088951066558465");
    assert_eq!(arr[1]["name"], "empty");
    assert_eq!(arr[1]["seed"], "16");

    // Exec human (stdin + symlink program).
    let out = dinoe_with_store(&store, &["exec", "dev", "/bin/echo", "--stdin", "hi\n"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), "echo:hi\n");
    assert_eq!(stderr(&out), "");
    let out = dinoe_with_store(
        &store,
        &["exec", "dev", "/bin/echo-link", "--stdin", "link\n"],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), "echo:link\n");

    // Exec JSON + persistence.
    let out = dinoe_with_store(&store, &["exec", "dev", "/bin/persist", "--json"]);
    let report = json_stdout(&out);
    assert_eq!(report["status"], "exited");
    assert_eq!(report["exitCode"], 0);
    assert_eq!(decode_stdout(&report), "count=0\n");
    assert_eq!(report["stderr"], "");
    assert_eq!(report["fault"], Value::Null);
    let out = dinoe_with_store(&store, &["exec", "dev", "/bin/persist", "--json"]);
    let report = json_stdout(&out);
    assert_eq!(decode_stdout(&report), "count=1\n");

    // Args/env/stdin/seed flags reach the guest via control plane.
    let out = dinoe_with_store(
        &store,
        &[
            "exec",
            "dev",
            "/bin/abi",
            "--env",
            "DINOE_TEST=cli-env",
            "--stdin",
            "abcde",
            "--seed",
            "9",
            "--json",
            "--",
            "arg-one",
        ],
    );
    let report = json_stdout(&out);
    assert_eq!(report["status"], "exited");
    let abi_out = decode_stdout(&report);
    assert!(abi_out.contains("argv0=/bin/abi\n"), "{abi_out}");
    assert!(abi_out.contains("argv1=arg-one\n"), "{abi_out}");
    assert!(abi_out.contains("env=DINOE_TEST=cli-env\n"), "{abi_out}");
    assert!(abi_out.contains("motd=cli-motd\n"), "{abi_out}");

    // Missing guest program leaves state unchanged.
    let out = dinoe_with_store(&store, &["exec", "dev", "/no/such/program"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("guest program"), "{}", stderr(&out));
    let out = dinoe_with_store(&store, &["exec", "dev", "/bin/persist", "--json"]);
    let report = json_stdout(&out);
    assert_eq!(decode_stdout(&report), "count=2\n");

    // Guest nonzero exit forwards streams and status; state remains.
    let out = dinoe_with_store(&store, &["exec", "dev", "/bin/fail", "300"]);
    assert_eq!(out.status.code(), Some(44));
    assert_eq!(stdout(&out), "bye\n");
    assert_eq!(stderr(&out), "err\n");
    let out = dinoe_with_store(&store, &["exec", "dev", "/bin/fail", "300", "--json"]);
    assert_eq!(out.status.code(), Some(44));
    let report = json_stdout(&out);
    assert_eq!(report["status"], "exited");
    assert_eq!(report["exitCode"], 44);
    assert_eq!(decode_stdout(&report), "bye\n");
    assert_eq!(
        BASE64.decode(report["stderr"].as_str().unwrap()).unwrap(),
        b"err\n"
    );

    // Guest fault and step-limit exec outcomes use run-compatible codes/reports.
    let out = dinoe_with_store(&store, &["exec", "dev", "/bin/fault", "ill"]);
    assert_eq!(out.status.code(), Some(132));
    assert!(
        stderr(&out).contains("guest fault: illegal_instruction"),
        "{}",
        stderr(&out)
    );
    let out = dinoe_with_store(&store, &["exec", "dev", "/bin/fault", "ill", "--json"]);
    assert_eq!(out.status.code(), Some(132));
    let report = json_stdout(&out);
    assert_eq!(report["status"], "fault");
    assert_eq!(report["fault"]["kind"], "illegal_instruction");
    assert_eq!(report["fault"]["signal"], 4);
    let out = dinoe_with_store(
        &store,
        &[
            "exec",
            "dev",
            "/bin/fault",
            "spin",
            "--max-steps",
            "10",
            "--json",
        ],
    );
    assert_eq!(out.status.code(), Some(124));
    let report = json_stdout(&out);
    assert_eq!(report["status"], "step_limit");
    assert_eq!(report["steps"], 10);

    // Snapshot create/list, fork from snapshot/current, independence.
    let out = dinoe_with_store(&store, &["snap", "dev", "clean", "--json"]);
    let snap_info = json_stdout(&out);
    assert_eq!(snap_info["snapshots"], serde_json::json!(["clean"]));
    let out = dinoe_with_store(&store, &["snap", "dev", "clean"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("already exists"), "{}", stderr(&out));
    let out = dinoe_with_store(&store, &["snap", "dev", "--list"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), "clean\n");
    let out = dinoe_with_store(&store, &["snap", "dev", "--list", "--json"]);
    let snap_list = json_stdout(&out);
    assert_eq!(snap_list["name"], "dev");
    assert_eq!(snap_list["seed"], "15105088951066558465");
    assert_eq!(snap_list["snapshots"], serde_json::json!(["clean"]));
    let out = dinoe_with_store(&store, &["snap", "dev"]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "missing snapshot/list is clap error"
    );

    let out = dinoe_with_store(
        &store,
        &["fork", "dev", "copy", "--snapshot", "clean", "--json"],
    );
    let fork_info = json_stdout(&out);
    assert_eq!(fork_info["name"], "copy");
    assert_eq!(fork_info["snapshots"], serde_json::json!([]));
    let out = dinoe_with_store(&store, &["fork", "dev", "copy", "--snapshot", "clean"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("already exists"), "{}", stderr(&out));
    let out = dinoe_with_store(&store, &["fork", "dev", "nope", "--snapshot", "missing"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("not found"), "{}", stderr(&out));
    let out = dinoe_with_store(&store, &["fork", "missing", "nope"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("not found"), "{}", stderr(&out));

    let out = dinoe_with_store(&store, &["exec", "dev", "/bin/persist", "--json"]);
    assert_eq!(decode_stdout(&json_stdout(&out)), "count=3\n");
    let out = dinoe_with_store(&store, &["exec", "copy", "/bin/persist", "--json"]);
    assert_eq!(decode_stdout(&json_stdout(&out)), "count=3\n");
    let out = dinoe_with_store(&store, &["fork", "dev", "copy2"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let out = dinoe_with_store(&store, &["exec", "copy2", "/bin/persist", "--json"]);
    assert_eq!(decode_stdout(&json_stdout(&out)), "count=4\n");
    let out = dinoe_with_store(&store, &["exec", "dev", "/bin/persist", "--json"]);
    assert_eq!(decode_stdout(&json_stdout(&out)), "count=4\n");
    let out = dinoe_with_store(&store, &["exec", "copy", "/bin/persist", "--json"]);
    assert_eq!(decode_stdout(&json_stdout(&out)), "count=4\n");

    // rm and cleanup semantics.
    let out = dinoe_with_store(&store, &["rm", "copy2", "--json"]);
    let removed = json_stdout(&out);
    assert_eq!(removed["name"], "copy2");
    assert_eq!(removed["removed"], true);
    let out = dinoe_with_store(&store, &["rm", "copy2"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("not found"), "{}", stderr(&out));
    let out = dinoe_with_store(&store, &["ls"]);
    assert_eq!(stdout(&out), "copy\ndev\nempty\n");
    let out = dinoe_with_store(&store, &["rm", "dev"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let out = dinoe_with_store(&store, &["snap", "dev", "--list"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("not found"), "{}", stderr(&out));

    // Global --store works after the subcommand too.
    let out = Command::new(env!("CARGO_BIN_EXE_dinoe"))
        .args(["ls", "--store", store.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    let list = json_stdout(&out);
    assert_eq!(list.as_array().unwrap().len(), 2);
}

#[test]
fn store_env_fallback_and_error_modes() {
    let temp = TempDir::new("env");
    let store = temp.path.join("env-store");
    let root = make_rootfs(&temp);
    let out = Command::new(env!("CARGO_BIN_EXE_dinoe"))
        .env("DINOE_STORE", &store)
        .args(["create", "dev", "--rootfs", root.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let out = Command::new(env!("CARGO_BIN_EXE_dinoe"))
        .env("DINOE_STORE", &store)
        .args(["ls"])
        .output()
        .unwrap();
    assert_eq!(stdout(&out), "dev\n");
    assert_eq!(stderr(&out), "");

    // Corrupt manifest surfaces as clear error.
    let meta = store.join("sandboxes/dev/meta.json");
    fs::write(&meta, b"not json").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_dinoe"))
        .env("DINOE_STORE", &store)
        .args(["ls"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("invalid sandbox manifest"),
        "{}",
        stderr(&out)
    );
    fs::remove_file(&meta).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_dinoe"))
        .env("DINOE_STORE", &store)
        .args(["exec", "dev", "/bin/echo"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("invalid sandbox manifest"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn help_lists_control_verbs_and_store_flag() {
    let out = dinoe(&["--help"]);
    assert!(out.status.success());
    let help = stdout(&out);
    for needle in [
        "pull", "image", "doctor", "run", "create", "exec", "snap", "fork", "ls", "rm", "--store",
    ] {
        assert!(help.contains(needle), "missing {needle} in help:\n{help}");
    }
    for verb in [
        "pull", "image", "doctor", "create", "exec", "snap", "fork", "ls", "rm",
    ] {
        let out = dinoe(&[verb, "--help"]);
        assert!(out.status.success(), "help failed for {verb}");
    }
}

#[test]
fn mcp_stdio_server_smoke_via_cli() {
    use std::io::Write;
    use std::process::Stdio;

    let temp = TempDir::new("mcp");
    let store = temp.path.join("store");
    let root = make_rootfs(&temp);
    let out = dinoe_with_store(
        &store,
        &["create", "dev", "--rootfs", root.to_str().unwrap()],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));

    let mut child = Command::new(env!("CARGO_BIN_EXE_dinoe"))
        .args(["--store", store.to_str().unwrap(), "mcp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn dinoe mcp");
    let meta = serde_json::json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {},
        "io.modelcontextprotocol/clientInfo": {"name": "cli-test", "version": "1"}
    });
    let messages = [
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "server/discover",
            "params": {"_meta": meta}
        }),
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "sandbox_exec",
                "arguments": {"name": "dev", "program": "/bin/echo", "stdin": "mcp-cli\n"},
                "_meta": meta
            }
        }),
    ];
    {
        let mut stdin = child.stdin.take().unwrap();
        for message in &messages {
            writeln!(stdin, "{message}").unwrap();
        }
        drop(stdin);
    }
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stderr(&out), "");
    let text = stdout(&out);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2, "stdout: {text}");
    let discover: Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(discover["result"]["resultType"], "complete");
    assert_eq!(discover["result"]["supportedVersions"][0], "2026-07-28");
    let exec: Value = serde_json::from_str(lines[1]).unwrap();
    assert_eq!(exec["result"]["isError"], false);
    let structured = &exec["result"]["structuredContent"];
    assert_eq!(structured["status"], "exited");
    assert_eq!(structured["exitCode"], 0);
    assert_eq!(
        BASE64
            .decode(structured["stdout"].as_str().unwrap())
            .unwrap(),
        b"echo:mcp-cli\n"
    );
}

#[test]
fn control_verbs_preserve_metadata_and_hardlinks() {
    let temp = TempDir::new("meta");
    let store = temp.path.join("store");
    let root = make_rootfs(&temp);
    let root_str = root.to_str().unwrap();

    let out = dinoe_with_store(
        &store,
        &[
            "create", "dev", "--rootfs", root_str, "--uid", "0", "--gid", "0",
        ],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    let out = dinoe_with_store(&store, &["exec", "dev", "/bin/meta"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let text = stdout(&out);
    assert!(
        text.contains("symlink-link-ok=1 lstat-mode=120777"),
        "{text}"
    );
    assert!(
        text.contains("mkdir mode=040755 nlink=2 uid=0 gid=0 size=0"),
        "{text}"
    );
    assert!(
        text.contains("chmod mode=100600 nlink=2 uid=1234 gid=42 size=6"),
        "{text}"
    );

    let out = dinoe_with_store(&store, &["exec", "dev", "/bin/meta", "verify"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(stdout(&out), "verify-ok=1\n");

    let out = dinoe_with_store(&store, &["snap", "dev", "meta-snap", "--json"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let out = dinoe_with_store(
        &store,
        &["fork", "dev", "copy", "--snapshot", "meta-snap", "--json"],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    let out = dinoe_with_store(&store, &["exec", "copy", "/bin/meta", "verify"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(stdout(&out), "verify-ok=1\n");

    let image = fs::read(store.join("sandboxes/dev/fs.dinoefs")).unwrap();
    assert_eq!(image[8..10], 3u16.to_le_bytes());
}

#[test]
fn identity_flags_persist_override_and_validate() {
    let temp = TempDir::new("identity");
    let store = temp.path.join("store");
    let cred = fixture("cred");
    let mapping = format!("/bin/cred={}", cred.display());
    let out = dinoe_with_store(
        &store,
        &[
            "create", "ident", "--file", &mapping, "--uid", "1234", "--gid", "2345", "--group",
            "7", "--group", "8", "--seed", "5", "--json",
        ],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let info = json_stdout(&out);
    assert_eq!(info["name"], "ident");
    assert_eq!(info["seed"], "5");
    assert_eq!(info["snapshots"], serde_json::json!([]));
    let meta_path = store.join("sandboxes/ident/meta.json");
    assert_eq!(
        fs::read(&meta_path).unwrap(),
        b"{\"format\":2,\"name\":\"ident\",\"seed\":\"5\",\"uid\":1234,\"gid\":2345,\"groups\":[7,8]}"
    );

    let out = dinoe_with_store(&store, &["exec", "ident", "/bin/cred"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(
        stdout(&out),
        "uid=1234 euid=1234 gid=2345 egid=2345\n\
resuid=1234.1234.1234 resgid=2345.2345.2345\n\
groups=2 list=7,8\n\
auxv=1234.1234.2345.2345.0\n"
    );

    // Per-call overrides do not modify the stored manifest.
    let out = dinoe_with_store(
        &store,
        &[
            "exec",
            "ident",
            "/bin/cred",
            "--uid",
            "0",
            "--gid",
            "0",
            "--group",
            "9",
        ],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(
        stdout(&out),
        "uid=0 euid=0 gid=0 egid=0\n\
resuid=0.0.0 resgid=0.0.0\n\
groups=1 list=9\n\
auxv=0.0.0.0.0\n"
    );
    let out = dinoe_with_store(&store, &["exec", "ident", "/bin/cred", "--gid", "99"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(
        stdout(&out),
        "uid=1234 euid=1234 gid=99 egid=99\n\
resuid=1234.1234.1234 resgid=99.99.99\n\
groups=2 list=7,8\n\
auxv=1234.1234.99.99.0\n"
    );
    assert_eq!(
        fs::read(&meta_path).unwrap(),
        b"{\"format\":2,\"name\":\"ident\",\"seed\":\"5\",\"uid\":1234,\"gid\":2345,\"groups\":[7,8]}"
    );

    // Fork copies the manifest identity.
    let out = dinoe_with_store(&store, &["fork", "ident", "copy"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(
        fs::read(store.join("sandboxes/copy/meta.json")).unwrap(),
        b"{\"format\":2,\"name\":\"copy\",\"seed\":\"5\",\"uid\":1234,\"gid\":2345,\"groups\":[7,8]}"
    );
    let out = dinoe_with_store(&store, &["exec", "copy", "/bin/cred"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert!(stdout(&out).contains("uid=1234 euid=1234 gid=2345 egid=2345\n"));

    // Invalid group bound is rejected for create and exec without state changes.
    let mut args = vec!["create", "bad", "--uid", "1"];
    for _ in 0..65 {
        args.push("--group");
        args.push("7");
    }
    let out = dinoe_with_store(&store, &args);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("supplementary group"),
        "{}",
        stderr(&out)
    );
    assert!(!store.join("sandboxes/bad").exists());
    let mut args = vec!["exec", "ident", "/bin/cred"];
    for _ in 0..65 {
        args.push("--group");
        args.push("7");
    }
    let out = dinoe_with_store(&store, &args);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("supplementary group"),
        "{}",
        stderr(&out)
    );

    // Run flags configure the initial identity directly.
    let out = dinoe(&[
        "run",
        cred.to_str().unwrap(),
        "--uid",
        "321",
        "--gid",
        "654",
        "--group",
        "11",
        "--group",
        "12",
    ]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(
        stdout(&out),
        "uid=321 euid=321 gid=654 egid=654\n\
resuid=321.321.321 resgid=654.654.654\n\
groups=2 list=11,12\n\
auxv=321.321.654.654.0\n"
    );

    // --file preserves host mode bits for guest exec permission checks.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let host_copy = temp.path.join("host-cred");
        fs::copy(&cred, &host_copy).unwrap();
        fs::set_permissions(&host_copy, fs::Permissions::from_mode(0o644)).unwrap();
        let spec = format!("/target={}", host_copy.display());
        let out = dinoe(&[
            "run",
            cred.to_str().unwrap(),
            "--file",
            &spec,
            "--",
            "exec",
            "/target",
        ]);
        assert!(out.status.success(), "stderr: {}", stderr(&out));
        assert_eq!(stdout(&out), "exec-err=-13\n");
        fs::set_permissions(&host_copy, fs::Permissions::from_mode(0o700)).unwrap();
        let out = dinoe(&[
            "run",
            cred.to_str().unwrap(),
            "--file",
            &spec,
            "--",
            "exec",
            "/target",
        ]);
        assert!(out.status.success(), "stderr: {}", stderr(&out));
        assert!(stdout(&out).contains("uid=1000 euid=1000 gid=1000 egid=1000\n"));
    }

    for verb in ["run", "create", "exec"] {
        let out = dinoe(&[verb, "--help"]);
        assert!(out.status.success());
        let help = stdout(&out);
        assert!(help.contains("--uid"), "{verb} help missing --uid: {help}");
        assert!(help.contains("--gid"), "{verb} help missing --gid: {help}");
        assert!(
            help.contains("--group"),
            "{verb} help missing --group: {help}"
        );
    }
}

#[test]
fn create_device_flag_persists_character_nodes_and_rejects_bad_specs() {
    let temp = TempDir::new("devices");
    let store = temp.path.join("store");
    let out = dinoe_with_store(
        &store,
        &[
            "create",
            "devs",
            "--device",
            "/extra/null=1:3:0600",
            "--device",
            "/extra/zero=1:5",
        ],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let raw = fs::read(store.join("sandboxes/devs/fs.dinoefs")).unwrap();
    assert_eq!(raw[8..10], 3u16.to_le_bytes());
    let image = dinoe_core::FilesystemImage::decode(&raw).unwrap();
    assert_eq!(
        image.device_id("/extra/null"),
        Some(dinoe_core::DeviceId::new(1, 3).unwrap())
    );
    assert_eq!(image.symlink_metadata("/extra/null").unwrap().mode, 0o600);
    assert_eq!(
        image.device_id("/extra/zero"),
        Some(dinoe_core::DeviceId::new(1, 5).unwrap())
    );
    assert_eq!(image.symlink_metadata("/extra/zero").unwrap().mode, 0o666);
    assert_eq!(
        image.device_id("/dev/null"),
        Some(dinoe_core::DeviceId::new(1, 3).unwrap())
    );

    let out = dinoe_with_store(&store, &["create", "baddev", "--device", "/bad=1:1048576"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("invalid --device"),
        "{}",
        stderr(&out)
    );
    assert!(!store.join("sandboxes/baddev").exists());
}
