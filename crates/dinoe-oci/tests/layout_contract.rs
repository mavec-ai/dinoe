use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use dinoe_core::{Limits, NodeMeta, Timestamp};
use dinoe_oci::model::{
    MEDIA_TYPE_CONFIG, MEDIA_TYPE_INDEX, MEDIA_TYPE_MANIFEST, REF_NAME_ANNOTATION, sha256_hex,
};
use dinoe_oci::{LayoutOptions, OciError, import_layout};
use serde_json::{Value, json};
use tar::{Builder, EntryType, Header};

const TAR: &str = "application/vnd.oci.image.layer.v1.tar";
const GZIP: &str = "application/vnd.oci.image.layer.v1.tar+gzip";
const ZSTD: &str = "application/vnd.oci.image.layer.v1.tar+zstd";
const NONDIST_GZIP: &str = "application/vnd.oci.image.layer.nondistributable.v1.tar+gzip";

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "dinoe-oci-layout-{tag}-{}-{}",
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

fn make_header(entry_type: EntryType, mode: u32, uid: u32, gid: u32, mtime: u64) -> Header {
    let mut header = Header::new_gnu();
    header.set_entry_type(entry_type);
    header.set_mode(mode);
    header.set_uid(u64::from(uid));
    header.set_gid(u64::from(gid));
    header.set_mtime(mtime);
    header.set_size(0);
    header
}

fn add_dir(b: &mut Builder<Vec<u8>>, path: &str, mode: u32, uid: u32, gid: u32, mtime: u64) {
    let mut h = make_header(EntryType::Directory, mode, uid, gid, mtime);
    b.append_data(&mut h, path, &[][..]).unwrap();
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
    let mut h = make_header(EntryType::Regular, mode, uid, gid, mtime);
    h.set_size(data.len() as u64);
    b.append_data(&mut h, path, data).unwrap();
}

fn finish(b: Builder<Vec<u8>>) -> Vec<u8> {
    b.into_inner().unwrap()
}

fn gzip(data: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

fn meta(mode: u32, uid: u32, gid: u32, sec: i64) -> NodeMeta {
    NodeMeta::new(mode, uid, gid, Timestamp { sec, nsec: 0 })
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

fn init_layout(layout: &Path) {
    fs::create_dir_all(layout).unwrap();
    fs::write(
        layout.join("oci-layout"),
        br#"{"imageLayoutVersion":"1.0.0"}"#,
    )
    .unwrap();
    fs::create_dir_all(layout.join("blobs/sha256")).unwrap();
}

fn write_index(layout: &Path, manifests: Value) {
    let index = json!({"schemaVersion": 2, "manifests": manifests});
    fs::write(
        layout.join("index.json"),
        serde_json::to_vec(&index).unwrap(),
    )
    .unwrap();
}

fn write_image(
    layout: &Path,
    layers: &[(&str, Vec<u8>, String)],
    config: Value,
) -> (Value, Vec<u8>) {
    let mut layer_descs = Vec::new();
    for (media_type, blob, _diff_id) in layers {
        let (digest, size) = put_blob(layout, blob);
        layer_descs.push(desc(media_type, &digest, size));
    }
    let config_bytes = serde_json::to_vec(&config).unwrap();
    let (config_digest, config_size) = put_blob(layout, &config_bytes);
    let manifest = json!({
        "schemaVersion": 2,
        "mediaType": MEDIA_TYPE_MANIFEST,
        "config": desc(MEDIA_TYPE_CONFIG, &config_digest, config_size),
        "layers": layer_descs,
    });
    let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
    let (digest, size) = put_blob(layout, &manifest_bytes);
    (desc(MEDIA_TYPE_MANIFEST, &digest, size), manifest_bytes)
}

fn config(architecture: &str, os: &str, rootfs_type: &str, diff_ids: &[String]) -> Value {
    json!({
        "architecture": architecture,
        "os": os,
        "rootfs": {"type": rootfs_type, "diff_ids": diff_ids},
        "created": "2026-01-01T00:00:00Z",
        "config": {"Env": ["PATH=/bin"], "Cmd": ["/bin/sh"], "WorkingDir": null, "User": null},
        "history": [{"created_by": "test"}],
        "unknownField": {"nested": [1, 2, 3]},
    })
}

fn diff(tar: &[u8]) -> String {
    format!("sha256:{}", sha256_hex(tar))
}

fn with_platform(
    mut descriptor: Value,
    os: &str,
    architecture: &str,
    variant: Option<&str>,
) -> Value {
    let mut platform = json!({"os": os, "architecture": architecture});
    if let Some(variant) = variant {
        platform["variant"] = json!(variant);
    }
    descriptor["platform"] = platform;
    descriptor
}

fn with_ref(mut descriptor: Value, reference: &str) -> Value {
    descriptor["annotations"] = json!({REF_NAME_ANNOTATION: reference});
    descriptor
}

#[test]
fn imports_layers_metadata_whiteouts_and_is_deterministic() {
    let temp = TempDir::new("import");
    let layout = temp.path.join("layout");
    init_layout(&layout);
    let mut base = Builder::new(Vec::new());
    add_dir(&mut base, "./", 0o755, 0, 0, 10);
    add_dir(&mut base, "etc/", 0o755, 0, 0, 11);
    add_file(&mut base, "etc/base.txt", b"base\n", 0o640, 10, 20, 12);
    add_file(
        &mut base,
        "etc/removed.txt",
        b"removed\n",
        0o600,
        10,
        20,
        13,
    );
    add_dir(&mut base, "olddir/", 0o700, 1, 2, 14);
    add_file(&mut base, "olddir/inside", b"inside", 0o644, 1, 2, 15);
    let base_tar = finish(base);
    let base_blob = gzip(&base_tar);

    let mut top = Builder::new(Vec::new());
    add_file(&mut top, "etc/.wh.removed.txt", b"", 0o644, 0, 0, 0);
    add_file(&mut top, "top/new.txt", b"top\n", 0o600, 30, 40, 20);
    add_file(&mut top, ".wh.olddir", b"", 0o644, 0, 0, 0);
    add_file(&mut top, "olddir", b"now file\n", 0o644, 5, 6, 21);
    let top_tar = finish(top);
    let top_blob = gzip(&top_tar);

    let config_value = config(
        "arm64",
        "linux",
        "layers",
        &[diff(&base_tar), diff(&top_tar)],
    );
    let (manifest_desc, _manifest_bytes) = write_image(
        &layout,
        &[
            (GZIP, base_blob.clone(), diff(&base_tar)),
            (GZIP, top_blob.clone(), diff(&top_tar)),
        ],
        config_value,
    );
    let arm64 = with_platform(manifest_desc.clone(), "linux", "arm64", Some("v8"));
    let ppc = with_platform(manifest_desc.clone(), "linux", "ppc64le", None);
    let v7 = with_platform(manifest_desc.clone(), "linux", "arm64", Some("v7"));
    let unknown = desc(
        "application/vnd.example.unknown",
        &format!("sha256:{}", "a".repeat(64)),
        1,
    );
    write_index(&layout, json!([unknown, ppc, v7, arm64]));

    let limits = Limits::default();
    let image = import_layout(&layout, &LayoutOptions::default(), &limits).unwrap();
    assert_eq!(image.read_file("/etc/base.txt"), Some(b"base\n".to_vec()));
    assert_eq!(image.read_file("/etc/removed.txt"), None);
    assert_eq!(image.read_file("/olddir"), Some(b"now file\n".to_vec()));
    assert_eq!(image.read_file("/olddir/inside"), None);
    assert_eq!(image.read_file("/top/new.txt"), Some(b"top\n".to_vec()));
    assert_eq!(
        image.metadata("/etc/base.txt"),
        Some(meta(0o640, 10, 20, 12))
    );
    assert_eq!(image.metadata("/etc"), Some(meta(0o755, 0, 0, 11)));
    assert_eq!(
        image.metadata("/top/new.txt"),
        Some(meta(0o600, 30, 40, 20))
    );
    assert_eq!(image.metadata("/olddir"), Some(meta(0o644, 5, 6, 21)));
    assert_eq!(image.metadata("/"), Some(meta(0o755, 0, 0, 10)));
    // Implicit /top keeps its default metadata even after adding a child.
    assert_eq!(image.metadata("/top"), Some(NodeMeta::dir_default()));

    let again = import_layout(&layout, &LayoutOptions::default(), &limits).unwrap();
    assert_eq!(image.encode().unwrap(), again.encode().unwrap());
    let decoded = dinoe_core::FilesystemImage::decode(&image.encode().unwrap()).unwrap();
    assert_eq!(decoded, image);
    assert_eq!(
        image.entry_kind("/etc/base.txt"),
        Some(dinoe_core::FileKind::File)
    );
}

#[test]
fn selects_nested_indexes_refs_digests_and_skips_unknown_or_incompatible() {
    let temp = TempDir::new("select");
    let layout = temp.path.join("layout");
    init_layout(&layout);

    let mut layer_a = Builder::new(Vec::new());
    add_file(&mut layer_a, "which", b"A", 0o644, 0, 0, 1);
    let tar_a = finish(layer_a);
    let (manifest_a, _) = write_image(
        &layout,
        &[(TAR, tar_a.clone(), diff(&tar_a))],
        config("arm64", "linux", "layers", &[diff(&tar_a)]),
    );
    let mut layer_b = Builder::new(Vec::new());
    add_file(&mut layer_b, "which", b"B", 0o644, 0, 0, 2);
    let tar_b = finish(layer_b);
    let (manifest_b, _) = write_image(
        &layout,
        &[(TAR, tar_b.clone(), diff(&tar_b))],
        config("arm64", "linux", "layers", &[diff(&tar_b)]),
    );

    // Nested index with no arm64 match.
    let wrong = with_platform(manifest_a.clone(), "linux", "amd64", None);
    let noplat_bytes =
        serde_json::to_vec(&json!({"schemaVersion": 2, "manifests": [wrong]})).unwrap();
    let (noplat_digest, noplat_size) = put_blob(&layout, &noplat_bytes);
    let noplat_desc = with_ref(
        desc(MEDIA_TYPE_INDEX, &noplat_digest, noplat_size),
        "noplat",
    );

    // Nested index with wrong-platform, unknown media, then arm64 A and B.
    let wrong_b = with_platform(manifest_b.clone(), "linux", "arm64", Some("v7"));
    let unknown = desc(
        "application/vnd.example.artifact",
        &format!("sha256:{}", "b".repeat(64)),
        7,
    );
    let nested_bytes = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "manifests": [wrong_b, unknown, with_platform(manifest_a.clone(), "linux", "arm64", Some("v8")), manifest_b.clone()],
    }))
    .unwrap();
    let (nested_digest, nested_size) = put_blob(&layout, &nested_bytes);
    let nested_desc = with_ref(
        desc(MEDIA_TYPE_INDEX, &nested_digest, nested_size),
        "nested",
    );

    let direct_a = with_ref(
        with_platform(manifest_a.clone(), "linux", "arm64", None),
        "direct-a",
    );
    let direct_b = with_ref(
        with_platform(manifest_b.clone(), "linux", "arm64", None),
        "direct-b",
    );
    write_index(
        &layout,
        json!([
            noplat_desc,
            nested_desc.clone(),
            direct_a,
            direct_b.clone(),
            desc(
                "application/vnd.example.other",
                &format!("sha256:{}", "c".repeat(64)),
                1
            ),
        ]),
    );

    let limits = Limits::default();
    // No ref: descriptor 0 has no compatible manifest; descriptor 1 nested
    // index yields manifest A (first compatible).
    let image = import_layout(&layout, &LayoutOptions::default(), &limits).unwrap();
    assert_eq!(image.read_file("/which"), Some(b"A".to_vec()));

    for reference in ["nested", nested_digest.as_str(), "direct-a"] {
        let options = LayoutOptions {
            reference: Some(reference.to_string()),
        };
        let image = import_layout(&layout, &options, &limits).unwrap();
        assert_eq!(
            image.read_file("/which"),
            Some(b"A".to_vec()),
            "ref {reference}"
        );
    }
    // Ref by direct descriptor digest and annotation both choose B.
    let digest_b = direct_b["digest"].as_str().unwrap().to_string();
    for reference in ["direct-b", digest_b.as_str()] {
        let options = LayoutOptions {
            reference: Some(reference.to_string()),
        };
        let image = import_layout(&layout, &options, &limits).unwrap();
        assert_eq!(
            image.read_file("/which"),
            Some(b"B".to_vec()),
            "ref {reference}"
        );
    }
    let options = LayoutOptions {
        reference: Some("noplat".to_string()),
    };
    let err = import_layout(&layout, &options, &limits).unwrap_err();
    assert!(matches!(err, OciError::Layout(_)), "{err}");
    let options = LayoutOptions {
        reference: Some("missing".to_string()),
    };
    let err = import_layout(&layout, &options, &limits).unwrap_err();
    assert!(err.to_string().contains("not found"), "{err}");
}

#[test]
fn validates_layout_blobs_manifest_and_config() {
    let limits = Limits::default();
    let temp = TempDir::new("errors");
    let mut layer = Builder::new(Vec::new());
    add_file(&mut layer, "f", b"data", 0o644, 0, 0, 1);
    let tar = finish(layer);
    let blob = gzip(&tar);

    let make = |name: &str| -> PathBuf {
        let layout = temp.path.join(name);
        init_layout(&layout);
        layout
    };
    let install_valid = |layout: &Path| {
        let (manifest, _) = write_image(
            layout,
            &[(GZIP, blob.clone(), diff(&tar))],
            config("arm64", "linux", "layers", &[diff(&tar)]),
        );
        write_index(
            layout,
            json!([with_platform(manifest, "linux", "arm64", None)]),
        );
    };

    // Valid baseline (with unknown config fields, optional nulls etc.).
    let valid = make("valid");
    install_valid(&valid);
    assert!(import_layout(&valid, &LayoutOptions::default(), &limits).is_ok());

    // Missing/invalid layout elements.
    let no_layout = make("no-layout");
    install_valid(&no_layout);
    fs::remove_file(no_layout.join("oci-layout")).unwrap();
    assert!(matches!(
        import_layout(&no_layout, &LayoutOptions::default(), &limits),
        Err(OciError::Layout(_))
    ));

    let bad_version = make("bad-version");
    install_valid(&bad_version);
    fs::write(
        bad_version.join("oci-layout"),
        br#"{"imageLayoutVersion":"2.0.0"}"#,
    )
    .unwrap();
    let err = import_layout(&bad_version, &LayoutOptions::default(), &limits).unwrap_err();
    assert!(err.to_string().contains("imageLayoutVersion"), "{err}");

    let layout_symlink = make("layout-symlink");
    install_valid(&layout_symlink);
    fs::remove_file(layout_symlink.join("oci-layout")).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(valid.join("oci-layout"), layout_symlink.join("oci-layout"))
        .unwrap();
    #[cfg(unix)]
    assert!(matches!(
        import_layout(&layout_symlink, &LayoutOptions::default(), &limits),
        Err(OciError::Layout(_))
    ));

    let bad_json = make("bad-json");
    install_valid(&bad_json);
    fs::write(bad_json.join("index.json"), b"{not json").unwrap();
    let err = import_layout(&bad_json, &LayoutOptions::default(), &limits).unwrap_err();
    assert!(err.to_string().contains("malformed JSON"), "{err}");

    let bad_index = make("bad-index");
    install_valid(&bad_index);
    fs::write(
        bad_index.join("index.json"),
        serde_json::to_vec(&json!({"schemaVersion": 1, "manifests": []})).unwrap(),
    )
    .unwrap();
    let err = import_layout(&bad_index, &LayoutOptions::default(), &limits).unwrap_err();
    assert!(err.to_string().contains("schemaVersion"), "{err}");

    let bad_media_index = make("bad-media-index");
    install_valid(&bad_media_index);
    fs::write(
        bad_media_index.join("index.json"),
        serde_json::to_vec(&json!({
            "schemaVersion": 2,
            "mediaType": MEDIA_TYPE_MANIFEST,
            "manifests": [],
        }))
        .unwrap(),
    )
    .unwrap();
    let err = import_layout(&bad_media_index, &LayoutOptions::default(), &limits).unwrap_err();
    assert!(err.to_string().contains("mediaType"), "{err}");

    // Descriptor digest validation and missing/corrupt blobs.
    let bad_digest = make("bad-digest");
    install_valid(&bad_digest);
    write_index(
        &bad_digest,
        json!([{
            "mediaType": MEDIA_TYPE_MANIFEST,
            "digest": "sha512:abc",
            "size": 1,
        }]),
    );
    let err = import_layout(&bad_digest, &LayoutOptions::default(), &limits).unwrap_err();
    assert!(err.to_string().contains("digest"), "{err}");

    let uppercase_digest = make("uppercase-digest");
    install_valid(&uppercase_digest);
    write_index(
        &uppercase_digest,
        json!([{
            "mediaType": MEDIA_TYPE_MANIFEST,
            "digest": format!("sha256:{}", "A".repeat(64)),
            "size": 1,
        }]),
    );
    let err = import_layout(&uppercase_digest, &LayoutOptions::default(), &limits).unwrap_err();
    assert!(err.to_string().contains("digest"), "{err}");

    let missing_blob = make("missing-blob");
    install_valid(&missing_blob);
    fs::remove_dir_all(missing_blob.join("blobs")).unwrap();
    let err = import_layout(&missing_blob, &LayoutOptions::default(), &limits).unwrap_err();
    assert!(
        err.to_string().contains("blobs") || err.to_string().contains("missing"),
        "{err}"
    );

    let bad_blob_dir = make("bad-blob-dir");
    install_valid(&bad_blob_dir);
    fs::remove_dir_all(bad_blob_dir.join("blobs")).unwrap();
    fs::write(bad_blob_dir.join("blobs"), b"not dir").unwrap();
    let err = import_layout(&bad_blob_dir, &LayoutOptions::default(), &limits).unwrap_err();
    assert!(err.to_string().contains("blobs"), "{err}");

    // Descriptor size > JSON limit is rejected before reading a blob.
    let huge_json_desc = make("huge-json-desc");
    install_valid(&huge_json_desc);
    // Point the index at a manifest descriptor claiming 4 MiB + 1 bytes.
    let fake = format!("sha256:{}", "d".repeat(64));
    write_index(
        &huge_json_desc,
        json!([desc(MEDIA_TYPE_MANIFEST, &fake, 4 * 1024 * 1024 + 1)]),
    );
    let err = import_layout(&huge_json_desc, &LayoutOptions::default(), &limits).unwrap_err();
    assert!(matches!(err, OciError::LimitExceeded(_)), "{err}");

    // Corrupt config/manifest fields by rewriting the image with a bad config.
    let bad_configs: Vec<(&str, Value, &str)> = vec![
        (
            "wrong-arch",
            config("amd64", "linux", "layers", &[diff(&tar)]),
            "architecture",
        ),
        (
            "wrong-os",
            config("arm64", "darwin", "layers", &[diff(&tar)]),
            "os",
        ),
        (
            "wrong-rootfs",
            config("arm64", "linux", "other", &[diff(&tar)]),
            "rootfs.type",
        ),
        (
            "diff-count",
            config("arm64", "linux", "layers", &[]),
            "diff_ids",
        ),
        (
            "bad-diff-id",
            config(
                "arm64",
                "linux",
                "layers",
                &[format!("sha256:{}", "0".repeat(64))],
            ),
            "diff_id",
        ),
    ];
    for (name, config_value, needle) in bad_configs {
        let layout = make(name);
        let (manifest, _) = write_image(&layout, &[(GZIP, blob.clone(), diff(&tar))], config_value);
        write_index(
            &layout,
            json!([with_platform(manifest, "linux", "arm64", None)]),
        );
        let err = import_layout(&layout, &LayoutOptions::default(), &limits).unwrap_err();
        assert!(
            matches!(err, OciError::Config(_) | OciError::Layer(_)),
            "case {name}: {err}"
        );
        assert!(err.to_string().contains(needle), "case {name}: {err}");
    }

    // Unknown layer media type is rejected clearly.
    let unknown_layer = make("unknown-layer");
    let (manifest, _) = write_image(
        &unknown_layer,
        &[("application/vnd.example.layer", blob.clone(), diff(&tar))],
        config("arm64", "linux", "layers", &[diff(&tar)]),
    );
    write_index(
        &unknown_layer,
        json!([with_platform(manifest, "linux", "arm64", None)]),
    );
    let err = import_layout(&unknown_layer, &LayoutOptions::default(), &limits).unwrap_err();
    assert!(matches!(err, OciError::UnsupportedMediaType(_)), "{err}");

    // Wrong manifest schema/mediaType/config mediaType.
    let wrong_manifest = make("wrong-manifest");
    let (_, manifest_bytes) = write_image(
        &wrong_manifest,
        &[(GZIP, blob.clone(), diff(&tar))],
        config("arm64", "linux", "layers", &[diff(&tar)]),
    );
    let mut manifest_value: Value = serde_json::from_slice(&manifest_bytes).unwrap();
    manifest_value["schemaVersion"] = json!(1);
    let bad_manifest_bytes = serde_json::to_vec(&manifest_value).unwrap();
    let (bad_digest, bad_size) = put_blob(&wrong_manifest, &bad_manifest_bytes);
    write_index(
        &wrong_manifest,
        json!([with_platform(
            desc(MEDIA_TYPE_MANIFEST, &bad_digest, bad_size),
            "linux",
            "arm64",
            None,
        )]),
    );
    let err = import_layout(&wrong_manifest, &LayoutOptions::default(), &limits).unwrap_err();
    assert!(matches!(err, OciError::Manifest(_)), "{err}");

    // Blob content that does not match its digest is rejected.
    let bad_blob = make("bad-blob");
    let (manifest, _) = write_image(
        &bad_blob,
        &[(GZIP, blob.clone(), diff(&tar))],
        config("arm64", "linux", "layers", &[diff(&tar)]),
    );
    write_index(
        &bad_blob,
        json!([with_platform(manifest, "linux", "arm64", None)]),
    );
    // Flip a byte in the first blob file on disk (index or manifest or layer).
    let mut entries: Vec<PathBuf> = fs::read_dir(bad_blob.join("blobs/sha256"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    entries.sort();
    // Find gzip layer blob by size and corrupt it.
    let layer_path = entries
        .iter()
        .find(|path| fs::read(path).unwrap() == blob)
        .unwrap()
        .clone();
    let mut corrupted = blob.clone();
    corrupted[0] ^= 0xff;
    fs::write(&layer_path, corrupted).unwrap();
    let err = import_layout(&bad_blob, &LayoutOptions::default(), &limits).unwrap_err();
    assert!(err.to_string().contains("digest mismatch"), "{err}");

    // Blob size mismatch (same content replaced with shorter file).
    let size_blob = make("size-blob");
    let (manifest, _) = write_image(
        &size_blob,
        &[(GZIP, blob.clone(), diff(&tar))],
        config("arm64", "linux", "layers", &[diff(&tar)]),
    );
    write_index(
        &size_blob,
        json!([with_platform(manifest, "linux", "arm64", None)]),
    );
    let layer_path = fs::read_dir(size_blob.join("blobs/sha256"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|path| fs::read(path).unwrap() == blob)
        .unwrap();
    fs::write(&layer_path, &blob[..blob.len() - 1]).unwrap();
    let err = import_layout(&size_blob, &LayoutOptions::default(), &limits).unwrap_err();
    assert!(err.to_string().contains("size mismatch"), "{err}");

    // Symlinked blob is rejected.
    #[cfg(unix)]
    {
        let symlink_blob = make("symlink-blob");
        let (manifest, _) = write_image(
            &symlink_blob,
            &[(GZIP, blob.clone(), diff(&tar))],
            config("arm64", "linux", "layers", &[diff(&tar)]),
        );
        write_index(
            &symlink_blob,
            json!([with_platform(manifest, "linux", "arm64", None)]),
        );
        let original = fs::read_dir(symlink_blob.join("blobs/sha256"))
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|path| fs::read(path).unwrap() == blob)
            .unwrap();
        let backup = temp.path.join("backup-blob");
        fs::rename(&original, &backup).unwrap();
        std::os::unix::fs::symlink(&backup, &original).unwrap();
        let err = import_layout(&symlink_blob, &LayoutOptions::default(), &limits).unwrap_err();
        assert!(err.to_string().contains("not a regular file"), "{err}");
    }

    // Unknown media type descriptor is skipped even when its blob is missing.
    let unknown_skip = make("unknown-skip");
    install_valid(&unknown_skip);
    let valid_index = fs::read(unknown_skip.join("index.json")).unwrap();
    let valid_value: Value = serde_json::from_slice(&valid_index).unwrap();
    let mut manifests = valid_value["manifests"].as_array().unwrap().clone();
    manifests.insert(
        0,
        desc(
            "application/vnd.example.missing",
            &format!("sha256:{}", "e".repeat(64)),
            99,
        ),
    );
    write_index(&unknown_skip, Value::Array(manifests));
    assert!(import_layout(&unknown_skip, &LayoutOptions::default(), &limits).is_ok());

    // A symlinked layout root is rejected even when addressed with a trailing
    // slash (which would otherwise make Unix lstat track the symlink target).
    #[cfg(unix)]
    {
        let root_link = temp.path.join("layout-root-link");
        std::os::unix::fs::symlink(&valid, &root_link).unwrap();
        let trailing = PathBuf::from(format!("{}/", root_link.display()));
        for path in [root_link.as_path(), trailing.as_path()] {
            let err = import_layout(path, &LayoutOptions::default(), &limits).unwrap_err();
            assert!(err.to_string().contains("not a directory"), "{err}");
        }
    }

    // Root path not a directory.
    let file_root = temp.path.join("not-dir");
    fs::write(&file_root, b"x").unwrap();
    let err = import_layout(&file_root, &LayoutOptions::default(), &limits).unwrap_err();
    assert!(matches!(err, OciError::Layout(_)), "{err}");
}

#[test]
fn supports_zstd_nondistributable_and_rejects_excessive_index_depth_and_descriptors() {
    let limits = Limits::default();
    let temp = TempDir::new("formats");

    // zstd fixture + nondistributable gzip layer.
    let fixture_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let zstd_tar = fs::read(fixture_dir.join("zstd_layer.tar")).unwrap();
    let zstd_blob = fs::read(fixture_dir.join("zstd_layer.tar.zstd")).unwrap();
    let layout = temp.path.join("zstd");
    init_layout(&layout);
    let mut second = Builder::new(Vec::new());
    add_file(&mut second, "nd.txt", b"nondist", 0o644, 0, 0, 5);
    let second_tar = finish(second);
    let second_blob = gzip(&second_tar);
    let (manifest, _) = write_image(
        &layout,
        &[
            (ZSTD, zstd_blob, diff(&zstd_tar)),
            (NONDIST_GZIP, second_blob, diff(&second_tar)),
        ],
        config(
            "arm64",
            "linux",
            "layers",
            &[diff(&zstd_tar), diff(&second_tar)],
        ),
    );
    write_index(
        &layout,
        json!([with_platform(manifest, "linux", "arm64", None)]),
    );
    let image = import_layout(&layout, &LayoutOptions::default(), &limits).unwrap();
    assert_eq!(image.read_file("/zstd.txt"), Some(b"zstd-layer\n".to_vec()));
    assert_eq!(image.read_file("/nd.txt"), Some(b"nondist".to_vec()));

    // Nested index depth exceeds 8.
    let depth_layout = temp.path.join("depth");
    init_layout(&depth_layout);
    let mut layer = Builder::new(Vec::new());
    add_file(&mut layer, "d", b"d", 0o644, 0, 0, 1);
    let tar = finish(layer);
    let (mut current, _) = write_image(
        &depth_layout,
        &[(TAR, tar.clone(), diff(&tar))],
        config("arm64", "linux", "layers", &[diff(&tar)]),
    );
    current["platform"] = json!({"os": "linux", "architecture": "arm64"});
    for _ in 0..9 {
        let bytes =
            serde_json::to_vec(&json!({"schemaVersion": 2, "manifests": [current]})).unwrap();
        let (digest, size) = put_blob(&depth_layout, &bytes);
        current = desc(MEDIA_TYPE_INDEX, &digest, size);
    }
    write_index(&depth_layout, json!([current]));
    let err = import_layout(&depth_layout, &LayoutOptions::default(), &limits).unwrap_err();
    assert!(err.to_string().contains("depth"), "{err}");

    // Descriptor count bound.
    let many_layout = temp.path.join("many");
    init_layout(&many_layout);
    let far_manifest = desc(
        MEDIA_TYPE_MANIFEST,
        &format!("sha256:{}", "f".repeat(64)),
        1,
    );
    let mut manifests = Vec::new();
    for _ in 0..=4096 {
        manifests.push(with_platform(far_manifest.clone(), "linux", "amd64", None));
    }
    write_index(&many_layout, Value::Array(manifests));
    let err = import_layout(&many_layout, &LayoutOptions::default(), &limits).unwrap_err();
    assert!(err.to_string().contains("descriptors"), "{err}");
}
