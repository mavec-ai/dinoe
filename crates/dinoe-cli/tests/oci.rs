use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use dinoe_core::{FileKind, FilesystemImage, Limits, NodeMeta, Timestamp};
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
            "dinoe-cli-oci-{tag}-{}-{}",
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

fn fixture(name: &str) -> Vec<u8> {
    fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../guest/fixtures")
            .join(format!("{name}.elf")),
    )
    .unwrap()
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

fn header(entry_type: EntryType, mode: u32, uid: u32, gid: u32, mtime: u64) -> Header {
    let mut header = Header::new_gnu();
    header.set_entry_type(entry_type);
    header.set_mode(mode);
    header.set_uid(u64::from(uid));
    header.set_gid(u64::from(gid));
    header.set_mtime(mtime);
    header.set_size(0);
    header
}

fn add_file(
    b: &mut Builder<Vec<u8>>,
    path: &str,
    data: &[u8],
    mode: u32,
    uid: u32,
    gid: u32,
    mtime: u64,
) {
    let mut h = header(EntryType::Regular, mode, uid, gid, mtime);
    h.set_size(data.len() as u64);
    b.append_data(&mut h, path, data).unwrap();
}

fn add_dir(b: &mut Builder<Vec<u8>>, path: &str, mode: u32, uid: u32, gid: u32, mtime: u64) {
    let mut h = header(EntryType::Directory, mode, uid, gid, mtime);
    b.append_data(&mut h, path, &[][..]).unwrap();
}

fn add_link(
    b: &mut Builder<Vec<u8>>,
    entry_type: EntryType,
    path: &str,
    target: &str,
    mode: u32,
    mtime: u64,
) {
    let mut h = header(entry_type, mode, 0, 0, mtime);
    b.append_link(&mut h, path, target).unwrap();
}

fn finish(b: Builder<Vec<u8>>) -> Vec<u8> {
    b.into_inner().unwrap()
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

fn put_blob(layout: &Path, bytes: &[u8]) -> (String, u64) {
    let dir = layout.join("blobs/sha256");
    fs::create_dir_all(&dir).unwrap();
    let hex = sha256_hex(bytes);
    fs::write(dir.join(&hex), bytes).unwrap();
    (format!("sha256:{hex}"), bytes.len() as u64)
}

fn desc(media_type: &str, digest: &str, size: u64) -> Value {
    json!({"mediaType": media_type, "digest": digest, "size": size})
}

fn diff_id(tar: &[u8]) -> String {
    format!("sha256:{}", sha256_hex(tar))
}

fn make_oci_layout(root: &Path) -> String {
    fs::create_dir_all(root.join("blobs/sha256")).unwrap();
    fs::write(
        root.join("oci-layout"),
        br#"{"imageLayoutVersion":"1.0.0"}"#,
    )
    .unwrap();

    let mut base = Builder::new(Vec::new());
    add_dir(&mut base, "./", 0o755, 0, 0, 10);
    add_dir(&mut base, "bin/", 0o755, 0, 0, 11);
    add_file(&mut base, "bin/echo", &fixture("echo"), 0o755, 0, 0, 12);
    add_dir(&mut base, "etc/", 0o755, 0, 0, 13);
    add_file(&mut base, "etc/base", b"base\n", 0o640, 10, 20, 123);
    add_file(&mut base, "etc/old", b"old\n", 0o600, 10, 20, 124);
    add_file(&mut base, "hard1", b"hard\n", 0o644, 1, 2, 125);
    let base_tar = finish(base);
    let base_blob = gzip(&base_tar);

    let mut top = Builder::new(Vec::new());
    add_file(&mut top, "etc/.wh.old", b"", 0o644, 0, 0, 0);
    add_dir(&mut top, "etc/", 0o750, 3, 4, 789);
    add_file(&mut top, "etc/top", b"top\n", 0o600, 7, 8, 456);
    add_link(&mut top, EntryType::Link, "hard2", "hard1", 0o600, 457);
    add_file(&mut top, "removed-by-opq-old", b"x", 0o644, 0, 0, 1);
    let _ = &top;
    let top_tar = finish(top);
    let top_blob = top_tar.clone();

    let config = json!({
        "architecture": "arm64",
        "os": "linux",
        "rootfs": {"type": "layers", "diff_ids": [diff_id(&base_tar), diff_id(&top_tar)]},
        "config": {"Cmd": ["/bin/echo"], "Env": ["PATH=/bin"]},
        "unknown": true,
    });
    let config_bytes = serde_json::to_vec(&config).unwrap();
    let (config_digest, config_size) = put_blob(root, &config_bytes);
    let (base_digest, base_size) = put_blob(root, &base_blob);
    let (top_digest, top_size) = put_blob(root, &top_blob);
    let manifest = json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": desc("application/vnd.oci.image.config.v1+json", &config_digest, config_size),
        "layers": [
            desc("application/vnd.oci.image.layer.v1.tar+gzip", &base_digest, base_size),
            desc("application/vnd.oci.image.layer.v1.tar", &top_digest, top_size),
        ],
    });
    let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
    let (manifest_digest, manifest_size) = put_blob(root, &manifest_bytes);
    let arm64 = json!({
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "digest": manifest_digest,
        "size": manifest_size,
        "platform": {"os": "linux", "architecture": "arm64", "variant": "v8"},
    });
    let wrong = json!({
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "digest": manifest_digest,
        "size": manifest_size,
        "platform": {"os": "linux", "architecture": "amd64"},
    });
    let nested = json!({"schemaVersion": 2, "manifests": [wrong, arm64]});
    let nested_bytes = serde_json::to_vec(&nested).unwrap();
    let (nested_digest, nested_size) = put_blob(root, &nested_bytes);
    let nested_desc = json!({
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "digest": nested_digest,
        "size": nested_size,
        "annotations": {"org.opencontainers.image.ref.name": "demo"},
    });
    let index = json!({"schemaVersion": 2, "manifests": [nested_desc]});
    fs::write(root.join("index.json"), serde_json::to_vec(&index).unwrap()).unwrap();
    nested_digest
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn create_from_oci_layout_ref_selects_layers_extras_and_executes() {
    let temp = TempDir::new("create");
    let layout = temp.path.join("layout");
    let nested_digest = make_oci_layout(&layout);
    let host_extra = temp.path.join("host-extra.txt");
    fs::write(&host_extra, b"host-extra\n").unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&host_extra, fs::Permissions::from_mode(0o751)).unwrap();
    }
    let store = temp.path.join("store");

    let out = dinoe_with_store(
        &store,
        &[
            "create",
            "demo",
            "--oci",
            layout.to_str().unwrap(),
            "--oci-ref",
            "demo",
            "--file",
            &format!("/etc/base={}", host_extra.display()),
            "--file",
            &format!("/bin/run={}", temp.path.join("host-extra.txt").display()),
            "--dir",
            "/extra-dir",
            "--symlink",
            "/extra-link=etc/base",
            "--seed",
            "7",
            "--json",
        ],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stderr(&out), "");
    let info: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(info["name"], "demo");
    assert_eq!(info["seed"], "7");
    assert_eq!(info["snapshots"], json!([]));

    let sandbox_dir = store.join("sandboxes/demo");
    assert_eq!(
        fs::read_to_string(sandbox_dir.join("meta.json")).unwrap(),
        r#"{"format":2,"name":"demo","seed":"7","uid":1000,"gid":1000,"groups":[]}"#
    );
    assert!(sandbox_dir.join("snapshots").is_dir());
    let bytes = fs::read(sandbox_dir.join("fs.dinoefs")).unwrap();
    let image = FilesystemImage::decode(&bytes).unwrap();
    image.validate(&Limits::default()).unwrap();
    // Imported content and whiteout.
    assert_eq!(image.read_file("/etc/old"), None);
    assert_eq!(image.read_file("/etc/top"), Some(b"top\n".to_vec()));
    assert_eq!(image.read_file("/etc/base"), Some(b"host-extra\n".to_vec()));
    // Directory-over-directory metadata is preserved despite later children.
    assert_eq!(
        image.metadata("/etc"),
        Some(NodeMeta::new(0o750, 3, 4, Timestamp { sec: 789, nsec: 0 }))
    );
    assert_eq!(
        image.metadata("/etc/top"),
        Some(NodeMeta::new(0o600, 7, 8, Timestamp { sec: 456, nsec: 0 }))
    );
    assert_eq!(
        image.metadata("/"),
        Some(NodeMeta::new(0o755, 0, 0, Timestamp { sec: 10, nsec: 0 }))
    );
    assert_eq!(
        image.metadata("/bin/echo"),
        Some(NodeMeta::new(0o755, 0, 0, Timestamp { sec: 12, nsec: 0 }))
    );
    // Hardlink metadata applies to the shared inode and data is shared once.
    let hard_meta = NodeMeta::new(0o600, 0, 0, Timestamp { sec: 457, nsec: 0 });
    assert_eq!(image.metadata("/hard1"), Some(hard_meta));
    assert_eq!(image.metadata("/hard2"), Some(hard_meta));
    assert_eq!(image.read_file("/hard2"), Some(b"hard\n".to_vec()));
    assert_eq!(image.read_file("/removed-by-opq-old"), Some(b"x".to_vec()));
    // Extras applied after layers; host --file mode bits are preserved.
    assert_eq!(image.read_file("/bin/run"), Some(b"host-extra\n".to_vec()));
    assert_eq!(image.metadata("/bin/run").unwrap().mode, 0o751);
    assert_eq!(image.metadata("/extra-dir").unwrap().mode, 0o755);
    assert_eq!(image.entry_kind("/extra-dir"), Some(FileKind::Dir));
    assert_eq!(image.entry_kind("/extra-link"), Some(FileKind::Symlink));
    assert_eq!(
        image.symlink_metadata("/extra-link"),
        Some(NodeMeta::symlink_default())
    );

    // The imported echo ELF is executable inside the sandbox.
    let run = dinoe_with_store(
        &store,
        &["exec", "demo", "/bin/echo", "--stdin", "hi\n", "--json"],
    );
    assert!(run.status.success(), "stderr: {}", stderr(&run));
    let report: Value = serde_json::from_slice(&run.stdout).unwrap();
    let out =
        String::from_utf8(BASE64.decode(report["stdout"].as_str().unwrap()).unwrap()).unwrap();
    assert_eq!(out, "echo:hi\n");
    assert_eq!(report["exitCode"], json!(0));

    // Digest ref selects the same nested index arm64 manifest.
    let out = dinoe_with_store(
        &store,
        &[
            "create",
            "bydigest",
            "--oci",
            layout.to_str().unwrap(),
            "--oci-ref",
            &nested_digest,
        ],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let bytes = fs::read(store.join("sandboxes/bydigest/fs.dinoefs")).unwrap();
    let image = FilesystemImage::decode(&bytes).unwrap();
    assert_eq!(image.read_file("/etc/top"), Some(b"top\n".to_vec()));

    // Without a ref, platform selection still chooses the arm64 manifest.
    let out = dinoe_with_store(
        &store,
        &["create", "noref", "--oci", layout.to_str().unwrap()],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let bytes = fs::read(store.join("sandboxes/noref/fs.dinoefs")).unwrap();
    let image = FilesystemImage::decode(&bytes).unwrap();
    assert_eq!(image.read_file("/etc/top"), Some(b"top\n".to_vec()));
}

#[test]
fn create_oci_errors_usage_conflicts_and_no_partial_state() {
    let temp = TempDir::new("errors");
    let layout = temp.path.join("layout");
    make_oci_layout(&layout);
    let rootfs = temp.path.join("rootfs");
    fs::create_dir_all(&rootfs).unwrap();
    let store = temp.path.join("store");
    let layout_str = layout.to_str().unwrap();
    let rootfs_str = rootfs.to_str().unwrap();

    // --oci conflicts with --rootfs.
    let out = dinoe_with_store(
        &store,
        &[
            "create", "conflict", "--oci", layout_str, "--rootfs", rootfs_str,
        ],
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(
        stderr(&out).contains("cannot be used with"),
        "{}",
        stderr(&out)
    );

    // --oci-ref requires --oci.
    let out = dinoe_with_store(&store, &["create", "orphan", "--oci-ref", "demo"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("--oci"), "{}", stderr(&out));

    // Missing reference fails without creating a sandbox.
    let out = dinoe_with_store(
        &store,
        &[
            "create",
            "missingref",
            "--oci",
            layout_str,
            "--oci-ref",
            "nope",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("not found"), "{}", stderr(&out));
    assert!(!store.join("sandboxes/missingref").exists());

    // Invalid layout path fails cleanly.
    let out = dinoe_with_store(
        &store,
        &[
            "create",
            "badlayout",
            "--oci",
            temp.path.join("nope").to_str().unwrap(),
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(!store.join("sandboxes/badlayout").exists());

    // Corrupt a blob digest in a copied layout and verify clear rejection.
    let bad_layout = temp.path.join("bad-layout");
    copy_dir(&layout, &bad_layout);
    let blob = fs::read_dir(bad_layout.join("blobs/sha256"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| {
            let bytes = fs::read(p).unwrap();
            bytes.starts_with(&[0x1f, 0x8b]) // gzip base layer blob
        })
        .unwrap();
    let mut bytes = fs::read(&blob).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0xff;
    fs::write(&blob, bytes).unwrap();
    let out = dinoe_with_store(
        &store,
        &["create", "corrupt", "--oci", bad_layout.to_str().unwrap()],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("digest mismatch"), "{}", stderr(&out));
    assert!(!store.join("sandboxes/corrupt").exists());
    assert_eq!(stdout(&out), "");
}

fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).unwrap();
        }
    }
}
