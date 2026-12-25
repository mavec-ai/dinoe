use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use dinoe_oci::model::sha256_hex;
use serde_json::{Value, json};
use tar::{Builder, EntryType, Header};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "dinoe-cli-images-{tag}-{}-{}",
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

fn json_stdout(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|err| {
        panic!(
            "invalid JSON stdout ({err}): {:?} / stderr {:?}",
            stdout(output),
            stderr(output)
        )
    })
}

fn make_rootfs(temp: &TempDir) -> PathBuf {
    let root = temp.path.join("rootfs");
    fs::create_dir_all(root.join("bin")).unwrap();
    fs::create_dir_all(root.join("etc")).unwrap();
    fs::create_dir_all(root.join("opt/tools")).unwrap();
    fs::copy(fixture("argv_dump"), root.join("bin/sh")).unwrap();
    fs::copy(fixture("argv_dump"), root.join("opt/tools/probe")).unwrap();
    fs::copy(fixture("echo"), root.join("bin/echo")).unwrap();
    fs::copy(fixture("abi"), root.join("bin/abi")).unwrap();
    root
}

fn cached_paths(store: &Path, info: &Value) -> (PathBuf, PathBuf) {
    let manifest = info["manifestDigest"].as_str().unwrap();
    let rootfs = info["rootfsDigest"].as_str().unwrap();
    (
        store
            .join("images/manifests/sha256")
            .join(format!("{}.json", manifest.trim_start_matches("sha256:"))),
        store
            .join("images/blobs/sha256")
            .join(rootfs.trim_start_matches("sha256:")),
    )
}

fn assert_digest(value: &Value, name: &str) {
    let digest = value
        .as_str()
        .unwrap_or_else(|| panic!("{name} is not a string"));
    let hex = digest
        .strip_prefix("sha256:")
        .unwrap_or_else(|| panic!("{name} lacks sha256 prefix: {digest}"));
    assert_eq!(hex.len(), 64, "{name} must have 64 hex chars: {digest}");
    assert!(
        hex.bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
        "{name} must be lowercase hex: {digest}"
    );
}

#[test]
fn pull_rootfs_image_run_commands_and_rm_lifecycle() {
    let temp = TempDir::new("lifecycle");
    let store = temp.path.join("store");
    let root = make_rootfs(&temp);
    let root_str = root.to_str().unwrap();

    let out = dinoe_with_store(&store, &["pull", "testimg", "--rootfs", root_str, "--json"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stderr(&out), "");
    let info = json_stdout(&out);
    assert_eq!(info["reference"], "docker.io/library/testimg:latest");
    assert_eq!(info["architecture"], "linux/arm64");
    assert_digest(&info["manifestDigest"], "manifestDigest");
    assert_digest(&info["rootfsDigest"], "rootfsDigest");
    assert_eq!(info["provenance"], json!({"source": "rootfs"}));
    let (manifest_path, blob_path) = cached_paths(&store, &info);
    let manifest_before = fs::read(&manifest_path).unwrap();
    let blob_before = fs::read(&blob_path).unwrap();
    let refs_before = fs::read(store.join("images/refs.json")).unwrap();
    let manifest_json: Value = serde_json::from_slice(&manifest_before).unwrap();
    assert_eq!(manifest_json["format"], 1);
    assert_eq!(manifest_json["architecture"], "linux/arm64");
    assert_eq!(manifest_json["rootfs"], info["rootfsDigest"]);
    assert_eq!(
        sha256_hex(&blob_before),
        info["rootfsDigest"]
            .as_str()
            .unwrap()
            .trim_start_matches("sha256:")
    );
    assert_eq!(
        String::from_utf8(refs_before.clone()).unwrap(),
        format!(
            "{{\"format\":1,\"refs\":[{{\"reference\":\"docker.io/library/testimg:latest\",\"digest\":\"{}\"}}]}}",
            info["manifestDigest"].as_str().unwrap()
        )
    );

    // The cached blob is byte-identical to `create --rootfs` for the same tree.
    let create = dinoe_with_store(&store, &["create", "parity", "--rootfs", root_str]);
    assert!(create.status.success(), "stderr: {}", stderr(&create));
    assert_eq!(
        blob_before,
        fs::read(store.join("sandboxes/parity/fs.dinoefs")).unwrap()
    );

    // Human and JSON image listings.
    let out = dinoe_with_store(&store, &["image", "ls"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), "docker.io/library/testimg:latest\n");
    assert_eq!(stderr(&out), "");
    let out = dinoe_with_store(&store, &["image", "ls", "--json"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(json_stdout(&out), json!([info]));

    // Explicit command: PATH resolves `sh` in the cached image.
    let out = dinoe_with_store(&store, &["run", "testimg", "--", "sh", "-c", "echo ok"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(
        stdout(&out),
        "argc=3\nargv=/bin/sh\nargv=-c\nargv=echo ok\n"
    );
    assert_eq!(stderr(&out), "");

    // Canonical full reference also resolves from cache.
    let out = dinoe_with_store(
        &store,
        &[
            "run",
            "docker.io/library/testimg:latest",
            "--stdin",
            "full\n",
            "--",
            "echo",
        ],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), "echo:full\n");

    // No command defaults to /bin/sh.
    let out = dinoe_with_store(&store, &["run", "testimg"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), "argc=1\nargv=/bin/sh\n");

    // Stdin and explicit command arguments work.
    let out = dinoe_with_store(&store, &["run", "testimg", "--stdin", "hi\n", "--", "echo"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), "echo:hi\n");

    // Host PATH is never consulted for bare guest command lookup.
    let out = Command::new(env!("CARGO_BIN_EXE_dinoe"))
        .env("PATH", "/opt/tools")
        .args([
            "--store",
            store.to_str().unwrap(),
            "run",
            "testimg",
            "--",
            "probe",
            "--arg",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("probe")
            && stderr(&out).contains("PATH")
            && stderr(&out).contains("docker.io/library/testimg:latest"),
        "{}",
        stderr(&out)
    );

    // Explicit --env PATH is used for both lookup and guest environment.
    let out = dinoe_with_store(
        &store,
        &[
            "run",
            "testimg",
            "--env",
            "PATH=/opt/tools",
            "--",
            "probe",
            "--arg",
        ],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), "argc=2\nargv=/opt/tools/probe\nargv=--arg\n");

    // --file/--env extras apply on top of the cached image.
    let motd = temp.path.join("motd");
    fs::write(&motd, b"image-motd\n").unwrap();
    let spec = format!("/etc/motd={}", motd.display());
    let out = dinoe_with_store(
        &store,
        &[
            "run",
            "testimg",
            "--file",
            &spec,
            "--env",
            "DINOE_IMAGE=yes",
            "--",
            "abi",
            "--arg",
        ],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    for needle in [
        "argv0=/bin/abi\n",
        "argv1=--arg\n",
        "env=DINOE_IMAGE=yes\n",
        "motd=image-motd\n",
    ] {
        assert!(text.contains(needle), "missing {needle:?} in {text:?}");
    }

    // Image mode never mutates the cache.
    assert_eq!(fs::read(&manifest_path).unwrap(), manifest_before);
    assert_eq!(fs::read(&blob_path).unwrap(), blob_before);
    assert_eq!(
        fs::read(store.join("images/refs.json")).unwrap(),
        refs_before
    );

    // Remove by JSON and verify content is pruned.
    let out = dinoe_with_store(&store, &["image", "rm", "testimg", "--json"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stderr(&out), "");
    assert_eq!(
        json_stdout(&out),
        json!({"reference": "docker.io/library/testimg:latest", "removed": true})
    );
    assert_eq!(
        fs::read_to_string(store.join("images/refs.json")).unwrap(),
        "{\"format\":1,\"refs\":[]}"
    );
    assert_eq!(
        fs::read_dir(store.join("images/blobs/sha256"))
            .unwrap()
            .count(),
        0
    );
    assert_eq!(
        fs::read_dir(store.join("images/manifests/sha256"))
            .unwrap()
            .count(),
        0
    );

    let out = dinoe_with_store(&store, &["run", "testimg", "--", "sh"]);
    assert_eq!(out.status.code(), Some(1));
    let err = stderr(&out);
    assert!(err.contains("not found in cache"), "{err}");
    assert!(err.contains("dinoe pull"), "{err}");
    assert!(err.contains("dinoe image ls"), "{err}");

    let out = dinoe_with_store(&store, &["image", "rm", "testimg"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("not found in cache"),
        "{}",
        stderr(&out)
    );

    // Existing host-ELF run behavior is untouched.
    let hello = fixture("hello");
    let out = dinoe_with_store(&store, &["run", hello.to_str().unwrap()]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), "hello from dinoe\n");
}

fn header(entry_type: EntryType, mode: u32, mtime: u64) -> Header {
    let mut header = Header::new_gnu();
    header.set_entry_type(entry_type);
    header.set_mode(mode);
    header.set_uid(0);
    header.set_gid(0);
    header.set_mtime(mtime);
    header.set_size(0);
    header
}

fn make_oci_layout(root: &Path, echo_bytes: &[u8]) {
    fs::create_dir_all(root.join("blobs/sha256")).unwrap();
    fs::write(
        root.join("oci-layout"),
        br#"{"imageLayoutVersion":"1.0.0"}"#,
    )
    .unwrap();
    let mut builder = Builder::new(Vec::new());
    builder
        .append_data(&mut header(EntryType::Directory, 0o755, 10), "./", &[][..])
        .unwrap();
    builder
        .append_data(
            &mut header(EntryType::Directory, 0o755, 11),
            "bin/",
            &[][..],
        )
        .unwrap();
    let mut file = header(EntryType::Regular, 0o755, 12);
    file.set_size(echo_bytes.len() as u64);
    builder
        .append_data(&mut file, "bin/echo", echo_bytes)
        .unwrap();
    let layer = builder.into_inner().unwrap();
    let config = serde_json::to_vec(&json!({
        "architecture": "arm64",
        "os": "linux",
        "rootfs": {"type": "layers", "diff_ids": [format!("sha256:{}", sha256_hex(&layer))]}
    }))
    .unwrap();
    let manifest = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": format!("sha256:{}", sha256_hex(&config)),
            "size": config.len()
        },
        "layers": [{
            "mediaType": "application/vnd.oci.image.layer.v1.tar",
            "digest": format!("sha256:{}", sha256_hex(&layer)),
            "size": layer.len()
        }]
    }))
    .unwrap();
    for bytes in [&layer, &config, &manifest] {
        fs::write(root.join("blobs/sha256").join(sha256_hex(bytes)), bytes).unwrap();
    }
    let index = json!({
        "schemaVersion": 2,
        "manifests": [{
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "digest": format!("sha256:{}", sha256_hex(&manifest)),
            "size": manifest.len(),
            "annotations": {"org.opencontainers.image.ref.name": "demo"}
        }]
    });
    fs::write(root.join("index.json"), serde_json::to_vec(&index).unwrap()).unwrap();
}

#[test]
fn pull_oci_layout_image_matches_create_byte_for_byte() {
    let temp = TempDir::new("layout");
    let store = temp.path.join("store");
    let layout = temp.path.join("layout");
    make_oci_layout(&layout, &fs::read(fixture("echo")).unwrap());
    let layout_str = layout.to_str().unwrap();

    let out = dinoe_with_store(
        &store,
        &[
            "pull",
            "ociimg",
            "--oci",
            layout_str,
            "--oci-ref",
            "demo",
            "--license",
            "MIT",
            "--json",
        ],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stderr(&out), "");
    let info = json_stdout(&out);
    assert_eq!(info["reference"], "docker.io/library/ociimg:latest");
    assert_eq!(info["architecture"], "linux/arm64");
    assert_digest(&info["manifestDigest"], "manifestDigest");
    assert_digest(&info["rootfsDigest"], "rootfsDigest");
    assert_eq!(
        info["provenance"],
        json!({"source": "oci-layout", "reference": "demo", "license": "MIT"})
    );
    let (manifest_path, blob_path) = cached_paths(&store, &info);
    let blob = fs::read(&blob_path).unwrap();
    let manifest_bytes = fs::read(&manifest_path).unwrap();
    let refs_bytes = fs::read(store.join("images/refs.json")).unwrap();
    for bytes in [&manifest_bytes, &refs_bytes] {
        let text = String::from_utf8_lossy(bytes);
        assert!(
            !text.contains(layout_str) && !text.contains(temp.path.to_str().unwrap()),
            "cached metadata leaked host path: {text}"
        );
    }
    assert_eq!(
        sha256_hex(&blob),
        info["rootfsDigest"]
            .as_str()
            .unwrap()
            .trim_start_matches("sha256:")
    );

    let create = dinoe_with_store(
        &store,
        &["create", "local", "--oci", layout_str, "--oci-ref", "demo"],
    );
    assert!(create.status.success(), "stderr: {}", stderr(&create));
    assert_eq!(
        blob,
        fs::read(store.join("sandboxes/local/fs.dinoefs")).unwrap()
    );

    let out = dinoe_with_store(&store, &["run", "ociimg", "--stdin", "oci\n", "--", "echo"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), "echo:oci\n");
}

#[test]
fn pull_local_failures_leave_no_partial_cache_state() {
    let temp = TempDir::new("failures");
    let store = temp.path.join("store");
    let root = make_rootfs(&temp);
    let root_str = root.to_str().unwrap();
    let layout = temp.path.join("empty-layout");
    fs::create_dir_all(&layout).unwrap();
    let layout_str = layout.to_str().unwrap();

    let pinned = format!("local@sha256:{}", "a".repeat(64));
    for source in [["--rootfs", root_str], ["--oci", layout_str]] {
        let out = dinoe_with_store(&store, &["pull", &pinned, source[0], source[1]]);
        assert_eq!(out.status.code(), Some(1), "stdout: {}", stdout(&out));
        let err = stderr(&out);
        assert!(err.contains("digest-pinned"), "{err}");
        assert!(err.contains("oci-registry"), "{err}");
        assert!(!store.join("images").exists(), "digest pin must not write");
    }

    let cases: Vec<Vec<&str>> = vec![
        vec!["pull", "../evil", "--rootfs", root_str],
        vec!["pull", "missing", "--rootfs", "/definitely/not/here/rootfs"],
        vec!["pull", "broken", "--oci", layout_str],
        vec!["pull", "badlicense", "--rootfs", root_str, "--license", ""],
    ];
    for args in cases {
        let out = dinoe_with_store(&store, &args);
        assert_eq!(out.status.code(), Some(1), "args={args:?}");
        assert!(!stderr(&out).is_empty(), "args={args:?}");
        assert!(
            !store.join("images").exists(),
            "args={args:?} left cache state"
        );
    }

    let conflict_cases: Vec<Vec<&str>> = vec![
        vec![
            "pull",
            "x",
            "--rootfs",
            root_str,
            "--registry-allow",
            "127.0.0.1:1",
        ],
        vec!["pull", "x", "--oci-ref", "demo"],
        vec!["pull", "x", "--rootfs", root_str, "--oci", layout_str],
        vec![
            "pull",
            "x",
            "--rootfs",
            root_str,
            "--registry-loopback-http-endpoint",
        ],
    ];
    for args in conflict_cases {
        let out = dinoe_with_store(&store, &args);
        assert_eq!(out.status.code(), Some(2), "args={args:?}",);
        assert!(
            stderr(&out).contains("cannot be used with")
                || stderr(&out).contains("requires")
                || stderr(&out).contains("the following required"),
            "args={args:?}: {}",
            stderr(&out)
        );
    }
    assert!(!store.join("images").exists());

    // Human-mode pull success is silent.
    let out = dinoe_with_store(&store, &["pull", "quiet", "--rootfs", root_str]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), "");
    assert_eq!(stderr(&out), "");
    let _ = File::open(store.join("images/refs.json")).unwrap();
}
