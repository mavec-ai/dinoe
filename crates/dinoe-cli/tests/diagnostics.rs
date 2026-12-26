use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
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
            "dinoe-cli-diag-{tag}-{}-{}",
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
    fs::copy(fixture("argv_dump"), root.join("bin/sh")).unwrap();
    root
}

fn json_stdout(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|err| {
        panic!(
            "invalid JSON stdout ({err}): {:?} / stderr {:?}",
            stdout(output),
            stderr(output)
        )
    })
}

fn assert_json_error(
    output: &Output,
    expected_kind: &str,
    message_needle: &str,
    hint_needle: &str,
) -> Value {
    assert_eq!(
        output.status.code(),
        Some(1),
        "stdout: {} / stderr: {}",
        stdout(output),
        stderr(output)
    );
    assert_eq!(stderr(output), "", "JSON error mode must not write stderr");
    let text = stdout(output);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 1, "expected one JSON line, got {text:?}");
    let value: Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(value["status"], "error");
    assert_eq!(value["error"]["kind"], expected_kind, "{value}");
    let message = value["error"]["message"].as_str().unwrap();
    assert!(
        message.contains(message_needle),
        "missing {message_needle:?} in {message:?}"
    );
    let hint = value["error"]["hint"].as_str().unwrap_or_else(|| {
        panic!("missing hint in {value}");
    });
    assert!(
        hint.contains(hint_needle),
        "missing {hint_needle:?} in hint {hint:?}"
    );
    value
}

#[test]
fn doctor_json_reports_honest_deterministic_capabilities() {
    let temp = TempDir::new("doctor");
    let store = temp.path.join("store");
    let out = dinoe_with_store(&store, &["doctor", "--json"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stderr(&out), "");
    assert!(!store.exists(), "doctor must be read-only");
    let report = json_stdout(&out);
    assert_eq!(report["ok"], true);
    let version = dinoe(&["--version"]);
    assert!(version.status.success());
    let expected_version = stdout(&version)
        .trim()
        .strip_prefix("dinoe ")
        .unwrap()
        .to_string();
    assert_eq!(report["version"], expected_version);
    assert_eq!(report["wasmAbi"], 11);
    assert_eq!(report["snapshotVersion"], 17);
    assert_eq!(report["syscalls"], 131);
    assert_eq!(
        report["limits"],
        serde_json::json!({
            "maxGuestPages": 32768,
            "maxOutputBytes": 4194304,
            "maxFsBytes": 134217728,
            "maxFileBytes": 33554432,
            "maxFiles": 16384,
            "maxProcesses": 64,
            "maxPipes": 64,
            "maxThreads": 256,
            "maxEventfds": 64,
            "maxEpolls": 64,
            "maxTimerfds": 64,
            "maxSockets": 64,
            "maxPosixTimers": 64,
            "maxPtys": 16
        })
    );
    assert_eq!(
        report["network"],
        serde_json::json!({
            "defaultPolicy": "deny",
            "hostMediated": true,
            "literalIpRules": ["tcp", "udp", "tcp-inbound", "udp-inbound"],
            "guestDns": false,
            "ambientProxy": false
        })
    );
    assert_eq!(
        report["pty"],
        serde_json::json!({
            "supported": true,
            "guestPty": true,
            "devPts": true,
            "termios": true,
            "persistentSessions": true,
            "reason": "bounded deterministic PTY subset: /dev/ptmx, /dev/pts/N, core termios/tty ioctls, host-attached sessions with detach/attach"
        })
    );
    assert_eq!(
        report["store"],
        serde_json::json!({"root": store.to_str().unwrap(), "sandboxes": 0, "sessions": 0})
    );
    assert_eq!(
        report["images"],
        serde_json::json!({"count": 0, "hasShell": false, "references": []})
    );
    assert_eq!(report["issues"], serde_json::json!([]));

    let again = dinoe_with_store(&store, &["doctor", "--json"]);
    assert!(again.status.success());
    assert_eq!(
        again.stdout, out.stdout,
        "doctor JSON must be deterministic"
    );
    assert!(!store.exists(), "doctor must not create store state");

    // Populate a cached image and sandbox, then re-check the report.
    let root = make_rootfs(&temp);
    let root_str = root.to_str().unwrap();
    let pull = dinoe_with_store(&store, &["pull", "docimg", "--rootfs", root_str, "--json"]);
    assert!(pull.status.success(), "stderr: {}", stderr(&pull));
    let image = json_stdout(&pull);
    let create = dinoe_with_store(&store, &["create", "sbx", "--rootfs", root_str]);
    assert!(create.status.success(), "stderr: {}", stderr(&create));

    let out = dinoe_with_store(&store, &["doctor", "--json"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stderr(&out), "");
    let report = json_stdout(&out);
    assert_eq!(report["ok"], true);
    assert_eq!(report["store"]["sandboxes"], 1);
    assert_eq!(report["images"]["count"], 1);
    assert_eq!(report["images"]["hasShell"], true);
    let reference = &report["images"]["references"][0];
    assert_eq!(reference["reference"], image["reference"]);
    assert_eq!(reference["manifestDigest"], image["manifestDigest"]);
    assert_eq!(reference["rootfsDigest"], image["rootfsDigest"]);
    assert_eq!(reference["hasShell"], true);
    assert_eq!(reference["provenance"], image["provenance"]);

    let human = dinoe_with_store(&store, &["doctor"]);
    assert!(human.status.success(), "stderr: {}", stderr(&human));
    assert_eq!(stderr(&human), "");
    let text = stdout(&human);
    for needle in [
        "dinoe ",
        "snapshot v17",
        "WASM ABI 11",
        "131 syscalls",
        "network:",
        "pty:",
        "images: 1",
        "issues: 0",
        "ok",
    ] {
        assert!(text.contains(needle), "missing {needle:?} in:\n{text}");
    }
}

#[test]
fn doctor_detects_corrupt_cache_and_store_with_issues() {
    let temp = TempDir::new("doctor-corrupt");
    let store = temp.path.join("store");
    let root = make_rootfs(&temp);
    let root_str = root.to_str().unwrap();
    let pull = dinoe_with_store(&store, &["pull", "docimg", "--rootfs", root_str, "--json"]);
    assert!(pull.status.success(), "stderr: {}", stderr(&pull));
    let image = json_stdout(&pull);
    let create = dinoe_with_store(&store, &["create", "zbx", "--rootfs", root_str]);
    assert!(create.status.success(), "stderr: {}", stderr(&create));
    let create = dinoe_with_store(&store, &["create", "sbx-a", "--rootfs", root_str]);
    assert!(create.status.success(), "stderr: {}", stderr(&create));

    let blob = store.join("images/blobs/sha256").join(
        image["rootfsDigest"]
            .as_str()
            .unwrap()
            .trim_start_matches("sha256:"),
    );
    let mut bytes = fs::read(&blob).unwrap();
    bytes[0] ^= 0xff;
    fs::write(&blob, bytes).unwrap();
    fs::write(store.join("sandboxes/zbx/meta.json"), b"not json").unwrap();
    fs::write(store.join("sandboxes/sbx-a/meta.json"), b"not json").unwrap();

    let out = dinoe_with_store(&store, &["doctor", "--json"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(stderr(&out), "");
    let report = json_stdout(&out);
    assert_eq!(report["ok"], false);
    let issues = report["issues"].as_array().unwrap();
    assert!(issues.len() >= 2, "{issues:?}");
    let sandbox_issue = issues
        .iter()
        .find(|issue| {
            issue["message"]
                .as_str()
                .is_some_and(|m| m.contains("invalid sandbox manifest"))
        })
        .unwrap_or_else(|| panic!("missing sandbox issue in {issues:?}"));
    assert_eq!(sandbox_issue["kind"], "corrupt_store");
    assert!(
        sandbox_issue["message"]
            .as_str()
            .unwrap()
            .contains("\"sbx-a\""),
        "sorted first corrupt sandbox must be deterministic: {sandbox_issue}"
    );
    assert!(sandbox_issue["hint"].as_str().unwrap().contains("dinoe ls"));
    let image_issue = issues
        .iter()
        .find(|issue| {
            issue["message"]
                .as_str()
                .is_some_and(|m| m.contains("blob digest mismatch"))
        })
        .unwrap_or_else(|| panic!("missing image issue in {issues:?}"));
    assert_eq!(image_issue["kind"], "corrupt_store");
    assert!(
        image_issue["hint"]
            .as_str()
            .unwrap()
            .contains("dinoe image rm")
    );
    assert_eq!(report["images"]["count"], 1);
    assert_eq!(report["images"]["references"][0]["hasShell"], false);
    assert_eq!(report["images"]["references"][0]["ok"], false);

    let again = dinoe_with_store(&store, &["doctor", "--json"]);
    assert_eq!(again.status.code(), Some(1));
    assert_eq!(
        again.stdout, out.stdout,
        "issue report must be deterministic"
    );

    let human = dinoe_with_store(&store, &["doctor"]);
    assert_eq!(human.status.code(), Some(1));
    assert_eq!(stderr(&human), "");
    let text = stdout(&human);
    assert!(text.contains("issues:"), "{text}");
    assert!(text.contains("blob digest mismatch"), "{text}");
    assert!(text.contains("invalid sandbox manifest"), "{text}");
    assert!(
        text.contains("hint: remove the affected image reference"),
        "{text}"
    );

    // A corrupt manifest also surfaces as a JSON error for `image ls --json`.
    let manifest = store.join("images/manifests/sha256").join(format!(
        "{}.json",
        image["manifestDigest"]
            .as_str()
            .unwrap()
            .trim_start_matches("sha256:")
    ));
    let mut manifest_bytes = fs::read(&manifest).unwrap();
    manifest_bytes[0] ^= 0xff;
    fs::write(&manifest, manifest_bytes).unwrap();
    let out = dinoe_with_store(&store, &["image", "ls", "--json"]);
    assert_json_error(
        &out,
        "corrupt_store",
        "corrupt image store",
        "dinoe doctor --json",
    );
}

#[test]
fn json_errors_are_single_objects_with_actionable_hints() {
    let temp = TempDir::new("json-errors");
    let store = temp.path.join("store");
    let hello = fixture("hello");
    let hello_str = hello.to_str().unwrap();

    // Host program missing: typed not_found plus the cached-image workflow hint.
    let out = dinoe_with_store(&store, &["run", "/definitely/not/here.elf", "--json"]);
    assert_json_error(&out, "not_found", "cannot read program", "dinoe image ls");

    // Missing cached image.
    let out = dinoe_with_store(&store, &["run", "--json", "missing-image", "--", "true"]);
    assert_json_error(
        &out,
        "not_found",
        "docker.io/library/missing-image:latest",
        "dinoe pull",
    );

    // Digest-pinned misses are registry-only; the hint must not suggest a
    // local --rootfs/--oci pull that would be rejected.
    let pinned = format!("missing@sha256:{}", "a".repeat(64));
    let out = dinoe_with_store(&store, &["run", "--json", &pinned, "--", "true"]);
    let value = assert_json_error(&out, "not_found", "not found in cache", "--registry-allow");
    let hint = value["error"]["hint"].as_str().unwrap();
    assert!(hint.contains("digest-pinned"), "{hint}");
    assert!(
        !hint.contains("--rootfs") && !hint.contains("--oci"),
        "{hint}"
    );

    // Missing cached image removal.
    let out = dinoe_with_store(&store, &["image", "rm", "--json", "missing"]);
    assert_json_error(&out, "not_found", "not found in cache", "dinoe image ls");

    // Missing named sandbox and snapshot.
    let out = dinoe_with_store(&store, &["exec", "--json", "nosuch", "/bin/true"]);
    assert_json_error(
        &out,
        "not_found",
        "sandbox \"nosuch\" not found",
        "dinoe ls",
    );
    let out = dinoe_with_store(&store, &["snap", "--json", "nosuch", "snap1"]);
    assert_json_error(
        &out,
        "not_found",
        "sandbox \"nosuch\" not found",
        "dinoe create",
    );
    let create = dinoe_with_store(&store, &["create", "dev"]);
    assert!(create.status.success(), "stderr: {}", stderr(&create));
    let out = dinoe_with_store(
        &store,
        &["fork", "--json", "dev", "copy", "--snapshot", "missing"],
    );
    assert_json_error(
        &out,
        "not_found",
        "snapshot \"missing\" not found",
        "--list",
    );

    // Invalid input errors keep their messages and gain a typed kind/hint.
    let out = dinoe_with_store(&store, &["create", "--json", "Bad"]);
    assert_json_error(&out, "invalid_input", "invalid sandbox name", "lowercase");
    let out = dinoe_with_store(&store, &["run", "--json", hello_str, "--env", "NO_EQUALS"]);
    let value = assert_json_error(&out, "invalid_input", "invalid --env", "KEY=VALUE");
    assert!(value["error"]["message"].is_string());

    // Registry policy errors are actionable policy errors.
    let out = dinoe_with_store(
        &store,
        &[
            "pull",
            "--json",
            "127.0.0.1:1/img:1",
            "--registry-allow-insecure-loopback-http",
            "--registry-loopback-http-endpoint",
        ],
    );
    assert_json_error(&out, "policy", "OCI registry policy", "--registry-allow");

    // Corrupt store surfaces consistently through existing verbs.
    fs::write(store.join("sandboxes/dev/meta.json"), b"not json").unwrap();
    let out = dinoe_with_store(&store, &["exec", "--json", "dev", "/bin/true"]);
    assert_json_error(
        &out,
        "corrupt_store",
        "invalid sandbox manifest",
        "dinoe doctor --json",
    );

    // Guest step-limit remains a normal run report with a hint, not an error object.
    let fault = fixture("fault");
    let out = dinoe_with_store(
        &store,
        &[
            "run",
            "--json",
            fault.to_str().unwrap(),
            "spin",
            "--max-steps",
            "10",
        ],
    );
    assert_eq!(out.status.code(), Some(124));
    assert_eq!(stderr(&out), "");
    let report = json_stdout(&out);
    assert_eq!(report["status"], "step_limit");
    assert!(
        report["hint"].as_str().unwrap().contains("--max-steps"),
        "{report}"
    );
    let human = dinoe_with_store(
        &store,
        &["run", fault.to_str().unwrap(), "spin", "--max-steps", "250"],
    );
    assert_eq!(human.status.code(), Some(124));
    let err = stderr(&human);
    assert!(err.contains("instruction budget after 250 steps"), "{err}");
    assert!(
        err.contains("dinoe: hint: rerun with a larger --max-steps"),
        "{err}"
    );

    // Human error format keeps the original line and adds one hint line.
    let out = dinoe_with_store(&store, &["run", "missing-image", "--", "true"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(stdout(&out), "");
    let err = stderr(&out);
    assert!(
        err.contains("dinoe: image \"docker.io/library/missing-image:latest\" not found in cache"),
        "{err}"
    );
    assert!(err.contains("dinoe: hint:"), "{err}");
    assert!(err.contains("dinoe pull"), "{err}");

    let out = dinoe_with_store(&store, &["run", "/definitely/not/here.elf"]);
    assert_eq!(out.status.code(), Some(1));
    let err = stderr(&out);
    assert!(
        err.contains("dinoe: cannot read program /definitely/not/here.elf:"),
        "{err}"
    );
    assert!(err.contains("dinoe: hint:"), "{err}");
    assert!(err.contains("dinoe image ls"), "{err}");

    let help = dinoe(&["doctor", "--help"]);
    assert!(help.status.success());
    assert!(stdout(&help).contains("--json"));
}

#[test]
fn doctor_reports_corrupt_manifest_ref_and_image_rm_recovers() {
    let temp = TempDir::new("doctor-recover");
    let store = temp.path.join("store");
    let root = make_rootfs(&temp);
    let root_str = root.to_str().unwrap();
    let one = dinoe_with_store(&store, &["pull", "one", "--rootfs", root_str, "--json"]);
    assert!(one.status.success(), "stderr: {}", stderr(&one));
    fs::write(root.join("marker"), b"two\n").unwrap();
    let two = dinoe_with_store(&store, &["pull", "two", "--rootfs", root_str, "--json"]);
    assert!(two.status.success(), "stderr: {}", stderr(&two));
    let two_info = json_stdout(&two);
    let manifest = store.join("images/manifests/sha256").join(format!(
        "{}.json",
        two_info["manifestDigest"]
            .as_str()
            .unwrap()
            .trim_start_matches("sha256:")
    ));
    let mut bytes = fs::read(&manifest).unwrap();
    bytes[0] ^= 0xff;
    fs::write(&manifest, bytes).unwrap();

    let out = dinoe_with_store(&store, &["doctor", "--json"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(stderr(&out), "");
    let report = json_stdout(&out);
    assert_eq!(report["ok"], false);
    assert_eq!(report["images"]["count"], 2);
    let refs = report["images"]["references"].as_array().unwrap();
    assert_eq!(refs[0]["reference"], "docker.io/library/one:latest");
    assert_eq!(refs[0]["ok"], true);
    assert_eq!(refs[0]["hasShell"], true);
    assert_eq!(refs[1]["reference"], "docker.io/library/two:latest");
    assert_eq!(refs[1]["ok"], false);
    assert_eq!(refs[1]["hasShell"], false);
    let issue = report["issues"]
        .as_array()
        .unwrap()
        .iter()
        .find(|issue| {
            issue["message"]
                .as_str()
                .is_some_and(|message| message.contains("manifest digest mismatch"))
        })
        .unwrap_or_else(|| panic!("missing manifest issue in {}", report["issues"]));
    assert_eq!(issue["kind"], "corrupt_store");
    assert!(
        issue["hint"]
            .as_str()
            .unwrap()
            .contains("dinoe image rm docker.io/library/two:latest")
    );

    let rm = dinoe_with_store(&store, &["image", "rm", "two", "--json"]);
    assert!(rm.status.success(), "stderr: {}", stderr(&rm));
    assert_eq!(
        json_stdout(&rm),
        serde_json::json!({"reference": "docker.io/library/two:latest", "removed": true})
    );
    let out = dinoe_with_store(&store, &["doctor", "--json"]);
    assert!(
        out.status.success(),
        "stdout: {} / stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let report = json_stdout(&out);
    assert_eq!(report["ok"], true);
    assert_eq!(report["images"]["count"], 1);
    assert_eq!(
        report["images"]["references"][0]["reference"],
        "docker.io/library/one:latest"
    );
    assert_eq!(report["images"]["references"][0]["ok"], true);
    assert_eq!(report["issues"], serde_json::json!([]));
    let listed = dinoe_with_store(&store, &["image", "ls", "--json"]);
    assert!(listed.status.success(), "stderr: {}", stderr(&listed));
    let list = json_stdout(&listed);
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert_eq!(list[0]["reference"], "docker.io/library/one:latest");
}
