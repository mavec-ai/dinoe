use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use dinoe_control::{
    ControlError, IMAGE_ARCHITECTURE, IMAGE_BLOB_DIR, IMAGE_FORMAT, IMAGE_MANIFEST_DIR,
    IMAGE_REFS_FILE, IMAGES_DIR, ImageInfo, ImageProvenance, ImageSource, ImageStore,
    MAX_IMAGE_LICENSE_BYTES, MAX_IMAGE_MANIFEST_BYTES, MAX_IMAGE_REFS_BYTES,
};
use dinoe_core::{FilesystemImage, Limits};
use dinoe_oci::ImageReference;
use dinoe_oci::model::sha256_hex;
use serde_json::Value;

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "dinoe-control-images-{tag}-{}-{}",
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

fn sample_image(tag: &str) -> FilesystemImage {
    let mut image = FilesystemImage::new();
    image.add_dir("/etc").unwrap();
    image.add_dir("/bin").unwrap();
    image
        .add_file("/etc/tag", format!("tag={tag}\n").as_bytes())
        .unwrap();
    image.add_symlink("/bin/read-tag", "../etc/tag").unwrap();
    image
}

fn rootfs_provenance() -> ImageProvenance {
    ImageProvenance {
        source: ImageSource::Rootfs,
        reference: None,
        license: None,
    }
}

fn layout_provenance(reference: Option<&str>, license: Option<&str>) -> ImageProvenance {
    ImageProvenance {
        source: ImageSource::OciLayout,
        reference: reference.map(str::to_string),
        license: license.map(str::to_string),
    }
}

fn registry_ref(raw: &str) -> String {
    ImageReference::parse(raw).unwrap().canonical()
}

fn registry_provenance(reference: &str) -> ImageProvenance {
    ImageProvenance {
        source: ImageSource::OciRegistry,
        reference: Some(reference.to_string()),
        license: None,
    }
}

fn paths(root: &Path) -> (PathBuf, PathBuf, PathBuf) {
    (
        root.join(IMAGES_DIR).join(IMAGE_REFS_FILE),
        root.join(IMAGES_DIR).join(IMAGE_MANIFEST_DIR),
        root.join(IMAGES_DIR).join(IMAGE_BLOB_DIR),
    )
}

fn digest_hex(digest: &str) -> &str {
    digest
        .strip_prefix("sha256:")
        .expect("sha256 digest prefix")
}

fn manifest_path(root: &Path, info: &ImageInfo) -> PathBuf {
    paths(root)
        .1
        .join(format!("{}.json", digest_hex(&info.manifest_digest)))
}

fn blob_path(root: &Path, info: &ImageInfo) -> PathBuf {
    paths(root).2.join(digest_hex(&info.rootfs_digest))
}

/// Write a raw cache with one reference and arbitrary manifest/blob bytes,
/// using the digests of those bytes so only manifest semantic validation (or
/// deliberate tampering) can reject it.
fn write_raw_cache(root: &Path, manifest: &[u8], blob: &[u8]) -> ImageInfo {
    let (refs_path, manifests, blobs) = paths(root);
    fs::create_dir_all(&manifests).unwrap();
    fs::create_dir_all(&blobs).unwrap();
    let blob_hex = sha256_hex(blob);
    let manifest_hex = sha256_hex(manifest);
    fs::write(blobs.join(&blob_hex), blob).unwrap();
    fs::write(manifests.join(format!("{manifest_hex}.json")), manifest).unwrap();
    let reference = "docker.io/library/raw:latest".to_string();
    fs::write(
        refs_path,
        format!(
            "{{\"format\":1,\"refs\":[{{\"reference\":\"{reference}\",\"digest\":\"sha256:{manifest_hex}\"}}]}}"
        ),
    )
    .unwrap();
    ImageInfo {
        reference,
        manifest_digest: format!("sha256:{manifest_hex}"),
        rootfs_digest: format!("sha256:{blob_hex}"),
        architecture: IMAGE_ARCHITECTURE.to_string(),
        provenance: rootfs_provenance(),
    }
}

#[test]
fn image_cache_put_get_ls_rm_lifecycle_and_canonical_refs() {
    let temp = TempDir::new("lifecycle");
    let root = temp.path.join("store");
    let store = ImageStore::new(&root);
    assert_eq!(store.root(), root.as_path());
    assert!(store.ls().unwrap().is_empty());
    assert!(!root.join(IMAGES_DIR).exists(), "ls must not create state");

    let canonical = "docker.io/library/alpine:latest";
    assert!(matches!(
        store.get("alpine").unwrap_err(),
        ControlError::ImageNotFound(ref missing) if missing == canonical
    ));
    assert!(matches!(
        store.info("alpine").unwrap_err(),
        ControlError::ImageNotFound(ref missing) if missing == canonical
    ));
    assert!(matches!(
        store.rm("alpine").unwrap_err(),
        ControlError::ImageNotFound(ref missing) if missing == canonical
    ));
    assert!(!root.join(IMAGES_DIR).exists());

    let image = sample_image("latest");
    let info = store
        .put("alpine", image.clone(), rootfs_provenance())
        .unwrap();
    assert_eq!(info.reference, canonical);
    assert_eq!(info.architecture, IMAGE_ARCHITECTURE);
    let encoded = image.encode().unwrap();
    let blob_hex = sha256_hex(&encoded);
    assert_eq!(info.rootfs_digest, format!("sha256:{blob_hex}"));
    assert!(info.manifest_digest.starts_with("sha256:"));
    assert_eq!(info.manifest_digest.len(), 7 + 64);

    let (refs_path, manifests, blobs) = paths(&root);
    assert_eq!(
        String::from_utf8(fs::read(&refs_path).unwrap()).unwrap(),
        format!(
            "{{\"format\":1,\"refs\":[{{\"reference\":\"{canonical}\",\"digest\":\"{}\"}}]}}",
            info.manifest_digest
        )
    );
    let manifest_file = manifest_path(&root, &info);
    let manifest_bytes = fs::read(&manifest_file).unwrap();
    assert_eq!(
        sha256_hex(&manifest_bytes),
        digest_hex(&info.manifest_digest)
    );
    let manifest_json: Value = serde_json::from_slice(&manifest_bytes).unwrap();
    assert_eq!(manifest_json["format"], IMAGE_FORMAT);
    assert_eq!(manifest_json["architecture"], IMAGE_ARCHITECTURE);
    assert_eq!(manifest_json["rootfs"], info.rootfs_digest);
    assert_eq!(
        manifest_json["provenance"],
        serde_json::json!({"source": "rootfs"})
    );
    assert_eq!(fs::read(blob_path(&root, &info)).unwrap(), encoded);

    let cached = store.get("alpine").unwrap();
    assert_eq!(cached.info, info);
    assert_eq!(cached.image.encode().unwrap(), encoded);
    assert_eq!(store.info("alpine").unwrap(), info);

    // Re-putting identical content is idempotent.
    let again = store
        .put(canonical, image.clone(), rootfs_provenance())
        .unwrap();
    assert_eq!(again, info);

    // Same image with layout provenance under a distinct tag.
    let info_layout = store
        .put(
            "alpine:3.22",
            image.clone(),
            layout_provenance(Some("demo"), Some("MIT")),
        )
        .unwrap();
    assert_eq!(info_layout.reference, "docker.io/library/alpine:3.22");
    assert_ne!(info_layout.manifest_digest, info.manifest_digest);
    assert_eq!(info_layout.rootfs_digest, info.rootfs_digest);
    let json = serde_json::to_value(&info_layout).unwrap();
    assert_eq!(json["reference"], "docker.io/library/alpine:3.22");
    assert_eq!(json["manifestDigest"], info_layout.manifest_digest);
    assert_eq!(json["rootfsDigest"], info_layout.rootfs_digest);
    assert_eq!(
        json["provenance"],
        serde_json::json!({"source": "oci-layout", "reference": "demo", "license": "MIT"})
    );
    let json_root = serde_json::to_value(&info).unwrap();
    assert!(json_root["provenance"].get("reference").is_none());
    assert!(json_root["provenance"].get("license").is_none());

    let listed = store.ls().unwrap();
    assert_eq!(
        listed
            .iter()
            .map(|entry| entry.reference.as_str())
            .collect::<Vec<_>>(),
        vec!["docker.io/library/alpine:3.22", canonical]
    );
    assert_eq!(listed[1], info);

    // Removing one ref keeps shared content and the other ref usable.
    let removed = store.rm("alpine").unwrap();
    assert_eq!(removed, canonical);
    assert!(matches!(
        store.get("alpine").unwrap_err(),
        ControlError::ImageNotFound(_)
    ));
    assert_eq!(store.ls().unwrap(), vec![info_layout.clone()]);
    assert!(!manifest_file.exists(), "unreferenced manifest is pruned");
    assert!(manifest_path(&root, &info_layout).exists());
    assert!(blob_path(&root, &info_layout).exists());
    assert_eq!(store.get("alpine:3.22").unwrap().info, info_layout);

    let removed = store.rm("alpine:3.22").unwrap();
    assert_eq!(removed, "docker.io/library/alpine:3.22");
    assert!(store.ls().unwrap().is_empty());
    assert_eq!(
        fs::read_to_string(&refs_path).unwrap(),
        "{\"format\":1,\"refs\":[]}"
    );
    assert_eq!(fs::read_dir(&blobs).unwrap().count(), 0);
    assert_eq!(fs::read_dir(&manifests).unwrap().count(), 0);
}

#[test]
fn image_cache_is_content_addressed_deduplicates_and_gc_updates_tags() {
    let temp = TempDir::new("dedupe");
    let root = temp.path.join("store");
    let store = ImageStore::new(&root);
    let image = sample_image("shared");
    let encoded = image.encode().unwrap();
    let blob_hex = sha256_hex(&encoded);

    let a = store
        .put("app/a:1", image.clone(), layout_provenance(Some("a"), None))
        .unwrap();
    let b = store
        .put("app/b:1", image.clone(), layout_provenance(Some("b"), None))
        .unwrap();
    assert_eq!(a.rootfs_digest, format!("sha256:{blob_hex}"));
    assert_eq!(b.rootfs_digest, a.rootfs_digest);
    assert_ne!(a.manifest_digest, b.manifest_digest);
    let (_, manifests, blobs) = paths(&root);
    assert_eq!(fs::read_dir(&blobs).unwrap().count(), 1);
    assert_eq!(fs::read_dir(&manifests).unwrap().count(), 2);

    assert_eq!(store.rm("app/a:1").unwrap(), "docker.io/app/a:1");
    assert!(store.get("app/b:1").unwrap().info == b);
    assert_eq!(fs::read_dir(&blobs).unwrap().count(), 1);
    assert_eq!(fs::read_dir(&manifests).unwrap().count(), 1);

    // Updating the same tag replaces the mapping and prunes the old objects.
    let updated = sample_image("updated");
    let updated_encoded = updated.encode().unwrap();
    let updated_hex = sha256_hex(&updated_encoded);
    assert_ne!(updated_hex, blob_hex);
    let new_b = store
        .put("app/b:1", updated, layout_provenance(Some("b"), None))
        .unwrap();
    assert_eq!(new_b.reference, "docker.io/app/b:1");
    assert_eq!(new_b.rootfs_digest, format!("sha256:{updated_hex}"));
    assert_eq!(store.get("app/b:1").unwrap().info, new_b);
    assert!(!blob_path(&root, &b).exists());
    assert!(!manifest_path(&root, &b).exists());
    assert!(blob_path(&root, &new_b).exists());
    assert!(manifest_path(&root, &new_b).exists());
}

#[test]
fn image_cache_digest_pinned_registry_refs_are_immutable() {
    let temp = TempDir::new("pin");
    let root = temp.path.join("store");
    let store = ImageStore::new(&root);
    let raw = format!("alpine@sha256:{}", "a".repeat(64));
    let canonical = registry_ref(&raw);
    let image = sample_image("pinned");
    let info = store
        .put(&raw, image.clone(), registry_provenance(&canonical))
        .unwrap();
    assert_eq!(info.reference, canonical);
    let (refs_path, manifests, blobs) = paths(&root);
    let refs_before = fs::read(&refs_path).unwrap();
    let manifests_before = fs::read_dir(&manifests).unwrap().count();
    let blobs_before = fs::read_dir(&blobs).unwrap().count();

    let other = sample_image("other");
    let err = store
        .put(&raw, other, registry_provenance(&canonical))
        .unwrap_err();
    assert!(
        matches!(
            err,
            ControlError::ImagePinConflict {
                ref reference,
                ref existing,
                ref incoming
            } if reference == &canonical
                && existing == &info.manifest_digest
                && incoming != existing
        ),
        "unexpected error: {err:?}"
    );
    assert_eq!(fs::read(&refs_path).unwrap(), refs_before);
    assert_eq!(fs::read_dir(&manifests).unwrap().count(), manifests_before);
    assert_eq!(fs::read_dir(&blobs).unwrap().count(), blobs_before);
    assert_eq!(store.get(&canonical).unwrap().info, info);
}

#[test]
fn image_cache_rejects_tampered_content_and_symlinks() {
    let temp = TempDir::new("tamper");
    let root = temp.path.join("store");
    let store = ImageStore::new(&root);
    let info = store
        .put("tamper", sample_image("tamper"), rootfs_provenance())
        .unwrap();
    let blob = blob_path(&root, &info);
    let manifest = manifest_path(&root, &info);

    // Same-length content tamper is caught by the digest check on get.
    let original_blob = fs::read(&blob).unwrap();
    let mut mutated = original_blob.clone();
    mutated[0] ^= 0xff;
    fs::write(&blob, &mutated).unwrap();
    assert!(matches!(
        store.get("tamper").unwrap_err(),
        ControlError::CorruptImageStore(ref message) if message.contains("blob")
    ));
    fs::write(&blob, &original_blob).unwrap();
    assert_eq!(store.get("tamper").unwrap().info, info);

    // Missing or truncated blobs fail closed.
    fs::remove_file(&blob).unwrap();
    assert!(matches!(
        store.get("tamper").unwrap_err(),
        ControlError::CorruptImageStore(_)
    ));
    fs::write(&blob, &original_blob[..original_blob.len() / 2]).unwrap();
    assert!(matches!(
        store.get("tamper").unwrap_err(),
        ControlError::CorruptImageStore(_)
    ));
    fs::write(&blob, &original_blob).unwrap();

    // Tampered manifest bytes fail digest verification on ls/info/get.
    let original_manifest = fs::read(&manifest).unwrap();
    let mut mutated_manifest = original_manifest.clone();
    let last = mutated_manifest.len() - 2;
    mutated_manifest[last] ^= 0x01;
    fs::write(&manifest, &mutated_manifest).unwrap();
    assert!(matches!(
        store.ls().unwrap_err(),
        ControlError::CorruptImageStore(_)
    ));
    assert!(matches!(
        store.info("tamper").unwrap_err(),
        ControlError::CorruptImageStore(_)
    ));
    assert!(matches!(
        store.get("tamper").unwrap_err(),
        ControlError::CorruptImageStore(_)
    ));
    fs::write(&manifest, &original_manifest).unwrap();

    // Symlinked cache files and directories are never followed.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let outside = temp.path.join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("fs"), &original_blob).unwrap();

        fs::remove_file(&blob).unwrap();
        symlink(outside.join("fs"), &blob).unwrap();
        assert!(matches!(
            store.get("tamper").unwrap_err(),
            ControlError::CorruptImageStore(_)
        ));
        fs::remove_file(&blob).unwrap();
        fs::write(&blob, &original_blob).unwrap();

        fs::write(outside.join("manifest.json"), &original_manifest).unwrap();
        fs::remove_file(&manifest).unwrap();
        symlink(outside.join("manifest.json"), &manifest).unwrap();
        assert!(matches!(
            store.ls().unwrap_err(),
            ControlError::CorruptImageStore(_)
        ));
        fs::remove_file(&manifest).unwrap();
        fs::write(&manifest, &original_manifest).unwrap();

        let refs_path = paths(&root).0;
        let refs_bytes = fs::read(&refs_path).unwrap();
        fs::write(outside.join("refs"), &refs_bytes).unwrap();
        fs::remove_file(&refs_path).unwrap();
        symlink(outside.join("refs"), &refs_path).unwrap();
        assert!(matches!(
            store.ls().unwrap_err(),
            ControlError::CorruptImageStore(_)
        ));
        assert!(matches!(
            store.get("tamper").unwrap_err(),
            ControlError::CorruptImageStore(_)
        ));
        fs::remove_file(&refs_path).unwrap();
        fs::write(&refs_path, &refs_bytes).unwrap();

        // A symlinked images directory itself is rejected for every operation.
        let moved = temp.path.join("real-images");
        fs::rename(root.join(IMAGES_DIR), &moved).unwrap();
        symlink(&moved, root.join(IMAGES_DIR)).unwrap();
        assert!(matches!(
            store.ls().unwrap_err(),
            ControlError::CorruptImageStore(_)
        ));
        assert!(matches!(
            store.get("tamper").unwrap_err(),
            ControlError::CorruptImageStore(_)
        ));
        assert!(matches!(
            store
                .put("new", sample_image("new"), rootfs_provenance())
                .unwrap_err(),
            ControlError::CorruptImageStore(_)
        ));
        assert!(matches!(
            store.rm("tamper").unwrap_err(),
            ControlError::CorruptImageStore(_)
        ));
        fs::remove_file(root.join(IMAGES_DIR)).unwrap();
        fs::rename(&moved, root.join(IMAGES_DIR)).unwrap();

        // Symlinked subdirectories are rejected too.
        let blob_dir = paths(&root).2;
        fs::rename(&blob_dir, outside.join("blobs")).unwrap();
        fs::create_dir_all(outside.join("blobs")).unwrap();
        fs::write(
            outside.join("blobs").join(digest_hex(&info.rootfs_digest)),
            &original_blob,
        )
        .unwrap();
        symlink(outside.join("blobs"), &blob_dir).unwrap();
        assert!(matches!(
            store.get("tamper").unwrap_err(),
            ControlError::CorruptImageStore(_)
        ));
        fs::remove_file(&blob_dir).unwrap();
    }
}

#[test]
fn image_cache_rejects_bad_raw_refs_indexes_and_manifests() {
    let temp = TempDir::new("raw");
    let image = sample_image("raw");
    let blob = image.encode().unwrap();
    let blob_hex = sha256_hex(&blob);
    let valid_manifest = format!(
        "{{\"format\":1,\"architecture\":\"{IMAGE_ARCHITECTURE}\",\"rootfs\":\"sha256:{blob_hex}\",\"provenance\":{{\"source\":\"rootfs\"}}}}"
    );

    let bad_manifests = [
        format!(
            "{{\"format\":1,\"architecture\":\"{IMAGE_ARCHITECTURE}\",\"rootfs\":\"sha256:{blob_hex}\",\"provenance\":{{\"source\":\"rootfs\"}},\"extra\":1}}"
        ),
        format!(
            "{{\"format\":1,\"architecture\":\"linux/amd64\",\"rootfs\":\"sha256:{blob_hex}\",\"provenance\":{{\"source\":\"rootfs\"}}}}"
        ),
        format!(
            "{{\"format\":1,\"architecture\":\"{IMAGE_ARCHITECTURE}\",\"rootfs\":\"sha256:XYZ\",\"provenance\":{{\"source\":\"rootfs\"}}}}"
        ),
        format!(
            "{{\"format\":1,\"architecture\":\"{IMAGE_ARCHITECTURE}\",\"rootfs\":\"sha256:{blob_hex}\"}}"
        ),
        format!(
            "{{\"format\":2,\"architecture\":\"{IMAGE_ARCHITECTURE}\",\"rootfs\":\"sha256:{blob_hex}\",\"provenance\":{{\"source\":\"rootfs\"}}}}"
        ),
        format!(
            "{{\"format\":1,\"architecture\":\"{IMAGE_ARCHITECTURE}\",\"rootfs\":\"sha256:{blob_hex}\",\"provenance\":{{\"source\":\"elsewhere\"}}}}"
        ),
        "not json".to_string(),
        format!(
            "{{\"format\":1,\"architecture\":\"{IMAGE_ARCHITECTURE}\",\"rootfs\":\"sha256:{blob_hex}\",\"provenance\":{{\"source\":\"rootfs\",\"license\":\"bad\\nlicense\"}}}}"
        ),
    ];
    for (index, manifest) in bad_manifests.iter().enumerate() {
        let root = temp.path.join(format!("raw-{index}"));
        let store = ImageStore::new(&root);
        write_raw_cache(&root, manifest.as_bytes(), &blob);
        assert!(
            matches!(
                store.info("raw").unwrap_err(),
                ControlError::CorruptImageStore(_)
            ),
            "manifest case {index} was accepted: {manifest}"
        );
        assert!(matches!(
            store.get("raw").unwrap_err(),
            ControlError::CorruptImageStore(_)
        ));
    }

    // Missing blob is detected by info/get, and an oversized manifest is bounded.
    let root = temp.path.join("missing-blob");
    let store = ImageStore::new(&root);
    let info = write_raw_cache(&root, valid_manifest.as_bytes(), &blob);
    fs::remove_file(blob_path(&root, &info)).unwrap();
    assert!(matches!(
        store.info("raw").unwrap_err(),
        ControlError::CorruptImageStore(_)
    ));
    let root = temp.path.join("huge-manifest");
    let store = ImageStore::new(&root);
    let huge = vec![b' '; MAX_IMAGE_MANIFEST_BYTES + 1];
    write_raw_cache(&root, &huge, &blob);
    assert!(matches!(
        store.info("raw").unwrap_err(),
        ControlError::CorruptImageStore(_)
    ));

    // Ref index validation failures.
    let valid_refs = format!(
        "{{\"format\":1,\"refs\":[{{\"reference\":\"docker.io/library/raw:latest\",\"digest\":\"sha256:{}\"}}]}}",
        sha256_hex(valid_manifest.as_bytes())
    );
    let bad_refs = [
        "not json".to_string(),
        "{\"format\":1}".to_string(),
        "{\"format\":1,\"refs\":[],\"extra\":1}".to_string(),
        "{\"format\":2,\"refs\":[]}".to_string(),
        format!(
            "{{\"format\":1,\"refs\":[{{\"reference\":\"docker.io/library/b:latest\",\"digest\":\"sha256:{h}\"}},{{\"reference\":\"docker.io/library/a:latest\",\"digest\":\"sha256:{h}\"}}]}}",
            h = sha256_hex(valid_manifest.as_bytes())
        ),
        format!(
            "{{\"format\":1,\"refs\":[{{\"reference\":\"docker.io/library/a:latest\",\"digest\":\"sha256:{h}\"}},{{\"reference\":\"docker.io/library/a:latest\",\"digest\":\"sha256:{h}\"}}]}}",
            h = sha256_hex(valid_manifest.as_bytes())
        ),
        "{\"format\":1,\"refs\":[{\"reference\":\"alpine\",\"digest\":\"sha256:0000000000000000000000000000000000000000000000000000000000000000\"}]}".to_string(),
        "{\"format\":1,\"refs\":[{\"reference\":\"docker.io/library/a:latest\",\"digest\":\"sha256:XYZ\"}]}".to_string(),
    ];
    for (index, refs) in bad_refs.iter().enumerate() {
        let root = temp.path.join(format!("refs-{index}"));
        write_raw_cache(&root, valid_manifest.as_bytes(), &blob);
        fs::write(paths(&root).0, refs).unwrap();
        let store = ImageStore::new(&root);
        assert!(
            matches!(store.ls().unwrap_err(), ControlError::CorruptImageStore(_)),
            "refs case {index} was accepted: {refs}"
        );
    }
    let root = temp.path.join("refs-valid");
    write_raw_cache(&root, valid_manifest.as_bytes(), &blob);
    fs::write(paths(&root).0, &valid_refs).unwrap();
    assert_eq!(ImageStore::new(&root).ls().unwrap().len(), 1);

    let root = temp.path.join("refs-huge");
    write_raw_cache(&root, valid_manifest.as_bytes(), &blob);
    let huge_refs = vec![b' '; MAX_IMAGE_REFS_BYTES + 1];
    fs::write(paths(&root).0, huge_refs).unwrap();
    assert!(matches!(
        ImageStore::new(&root).ls().unwrap_err(),
        ControlError::CorruptImageStore(_)
    ));

    // Sparse oversized blob is rejected by bounded reads before allocation.
    let root = temp.path.join("blob-huge");
    write_raw_cache(&root, valid_manifest.as_bytes(), &blob);
    let huge_blob = blob_path(
        &root,
        &ImageInfo {
            reference: String::new(),
            manifest_digest: String::new(),
            rootfs_digest: format!("sha256:{blob_hex}"),
            architecture: String::new(),
            provenance: rootfs_provenance(),
        },
    );
    let file = File::options().write(true).open(&huge_blob).unwrap();
    file.set_len(dinoe_core::MAX_ENCODED_FILESYSTEM_BYTES as u64 + 1)
        .unwrap();
    assert!(matches!(
        ImageStore::new(&root).get("raw").unwrap_err(),
        ControlError::CorruptImageStore(_)
    ));
}

#[test]
fn image_cache_rejects_bad_refs_metadata_limits_and_preserves_no_partial_state() {
    let temp = TempDir::new("invalid");
    let root = temp.path.join("store");
    let store = ImageStore::new(&root);
    let image = sample_image("invalid");

    for bad in [
        "",
        "../x",
        "a/b/../c",
        "with space",
        "https://example.test/a",
        "UPPER/repo",
        "Bad",
        "alpine\\tag",
        "alpine:",
    ] {
        for result in [
            store.put(bad, image.clone(), rootfs_provenance()),
            store.get(bad).map(|_| unreachable!()),
            store.info(bad).map(|_| unreachable!()),
            store.rm(bad).map(|_| unreachable!()),
        ] {
            assert!(
                matches!(result, Err(ControlError::InvalidImageReference { .. })),
                "bad ref {bad:?} produced {result:?}"
            );
        }
    }
    assert!(
        !root.join(IMAGES_DIR).exists(),
        "invalid refs must not write state"
    );

    let digest = format!("alpine@sha256:{}", "b".repeat(64));
    for provenance in [rootfs_provenance(), layout_provenance(Some("demo"), None)] {
        let result = store.put(&digest, image.clone(), provenance);
        assert!(
            matches!(result, Err(ControlError::InvalidImageReference { .. })),
            "local digest pin produced {result:?}"
        );
    }
    assert!(!root.join(IMAGES_DIR).exists());

    let long_ref = "r".repeat(1025);
    let long_license = "l".repeat(MAX_IMAGE_LICENSE_BYTES + 1);
    let bad_metadata = [
        ("app:1", layout_provenance(Some(""), None)),
        ("app:1", layout_provenance(Some("bad\nref"), None)),
        ("app:1", layout_provenance(Some(&long_ref), None)),
        ("app:1", layout_provenance(Some("../escape"), None)),
        ("app:1", layout_provenance(Some("/Users/private"), None)),
        ("app:1", layout_provenance(Some("C:\\private"), None)),
        ("app:1", layout_provenance(Some("nested/path"), None)),
        (
            "app:1",
            layout_provenance(Some("https://example.test/x"), None),
        ),
        (
            "app:1",
            ImageProvenance {
                source: ImageSource::Rootfs,
                reference: Some("not-allowed".to_string()),
                license: None,
            },
        ),
        (
            "app:1",
            ImageProvenance {
                source: ImageSource::OciRegistry,
                reference: None,
                license: None,
            },
        ),
        (
            "app:1",
            ImageProvenance {
                source: ImageSource::OciRegistry,
                reference: Some("docker.io/library/other:latest".to_string()),
                license: None,
            },
        ),
        ("app:1", layout_provenance(None, Some(""))),
        ("app:1", layout_provenance(None, Some("bad\tlicense"))),
        ("app:1", layout_provenance(None, Some(&long_license))),
    ];
    for (reference, provenance) in bad_metadata {
        let result = store.put(reference, image.clone(), provenance);
        assert!(
            matches!(result, Err(ControlError::InvalidImageMetadata(_))),
            "bad metadata for {reference:?} produced {result:?}"
        );
    }
    assert!(!root.join(IMAGES_DIR).exists());

    // Valid unicode/printable license metadata is preserved verbatim.
    let licensed = store
        .put(
            "licensed:1",
            image.clone(),
            layout_provenance(None, Some("Apache-2.0 ©")),
        )
        .unwrap();
    assert_eq!(licensed.provenance.license.as_deref(), Some("Apache-2.0 ©"));
    let digest_ref = format!("sha256:{}", "c".repeat(64));
    let layout_digest = store
        .put(
            "layout-digest:1",
            image.clone(),
            layout_provenance(Some(&digest_ref), None),
        )
        .unwrap();
    assert_eq!(
        layout_digest.provenance.reference.as_deref(),
        Some(digest_ref.as_str())
    );

    // Engine limits are enforced before writing any image state.
    let root = temp.path.join("limits");
    let store = ImageStore::new(&root);
    let mut oversized = FilesystemImage::new();
    let max_file = Limits::default().max_file_bytes as usize;
    oversized
        .add_file("/too-big", &vec![0u8; max_file + 1])
        .unwrap();
    let result = store.put("big:1", oversized, rootfs_provenance());
    assert!(
        matches!(result, Err(ControlError::LimitExceeded(_))),
        "oversized image produced {result:?}"
    );
    assert!(!root.join(IMAGES_DIR).exists());
}

#[test]
fn image_cache_rejects_intermediate_directory_symlinks() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let temp = TempDir::new("symlink-mid");
        let root = temp.path.join("store");
        let store = ImageStore::new(&root);
        let keep = store
            .put("keep", sample_image("keep"), rootfs_provenance())
            .unwrap();
        let info = store
            .put("tamper", sample_image("tamper"), rootfs_provenance())
            .unwrap();
        let refs_path = paths(&root).0;
        let refs_before = fs::read(&refs_path).unwrap();
        let manifest = manifest_path(&root, &info);
        let blob = blob_path(&root, &keep);
        let _ = blob;

        // images/manifests itself is a symlink to a directory that contains a
        // real sha256 subdirectory with valid-looking content.
        let manifests = root.join(IMAGES_DIR).join("manifests");
        let moved_manifests = temp.path.join("moved-manifests");
        fs::rename(&manifests, &moved_manifests).unwrap();
        symlink(&moved_manifests, &manifests).unwrap();
        for result in [
            store.ls().map(|_| unreachable!()),
            store.info("tamper").map(|_| unreachable!()),
            store.get("tamper").map(|_| unreachable!()),
            store
                .put("new", sample_image("new"), rootfs_provenance())
                .map(|_| unreachable!()),
        ] {
            assert!(
                matches!(result, Err(ControlError::CorruptImageStore(_))),
                "intermediate manifests symlink produced {result:?}"
            );
        }
        assert_eq!(fs::read(&refs_path).unwrap(), refs_before);
        assert!(manifest.exists(), "outside cache content was modified");
        // Removing a ref itself stays possible and never touches the symlink target.
        assert_eq!(
            store.rm("tamper").unwrap(),
            "docker.io/library/tamper:latest"
        );
        assert!(manifest.exists());
        assert_eq!(store.references().unwrap().len(), 1);
        fs::remove_file(&manifests).unwrap();
        fs::rename(&moved_manifests, &manifests).unwrap();
        assert_eq!(store.get("keep").unwrap().info, keep);

        // Same for images/blobs.
        let blobs = root.join(IMAGES_DIR).join("blobs");
        let moved_blobs = temp.path.join("moved-blobs");
        fs::rename(&blobs, &moved_blobs).unwrap();
        symlink(&moved_blobs, &blobs).unwrap();
        for result in [
            store.ls().map(|_| unreachable!()),
            store.info("keep").map(|_| unreachable!()),
            store.get("keep").map(|_| unreachable!()),
            store
                .put("newblob", sample_image("newblob"), rootfs_provenance())
                .map(|_| unreachable!()),
        ] {
            assert!(
                matches!(result, Err(ControlError::CorruptImageStore(_))),
                "intermediate blobs symlink produced {result:?}"
            );
        }
        assert!(blob.exists(), "outside blob content was modified");
        assert_eq!(store.references().unwrap().len(), 1);
        fs::remove_file(&blobs).unwrap();
        fs::rename(&moved_blobs, &blobs).unwrap();
        assert_eq!(store.get("keep").unwrap().info, keep);
    }
}

#[test]
fn image_cache_rm_removes_corrupt_and_missing_manifest_refs() {
    let temp = TempDir::new("rm-corrupt");
    let root = temp.path.join("store");
    let store = ImageStore::new(&root);
    let good = store
        .put("good", sample_image("good"), rootfs_provenance())
        .unwrap();
    let bad = store
        .put("bad", sample_image("bad"), rootfs_provenance())
        .unwrap();
    let missing = store
        .put("missing", sample_image("missing"), rootfs_provenance())
        .unwrap();

    let bad_manifest = manifest_path(&root, &bad);
    let mut bytes = fs::read(&bad_manifest).unwrap();
    bytes[0] ^= 0xff;
    fs::write(&bad_manifest, bytes).unwrap();
    let missing_manifest = manifest_path(&root, &missing);
    fs::remove_file(&missing_manifest).unwrap();
    assert!(matches!(
        store.ls().unwrap_err(),
        ControlError::CorruptImageStore(_)
    ));

    let refs = store.references().unwrap();
    assert_eq!(
        refs.iter()
            .map(|(reference, _)| reference.as_str())
            .collect::<Vec<_>>(),
        vec![
            "docker.io/library/bad:latest",
            "docker.io/library/good:latest",
            "docker.io/library/missing:latest"
        ]
    );
    assert_eq!(store.rm("bad").unwrap(), "docker.io/library/bad:latest");
    assert!(store.ls().is_err(), "missing manifest still blocks ls");
    assert_eq!(
        store.rm("missing").unwrap(),
        "docker.io/library/missing:latest"
    );
    assert_eq!(store.get("good").unwrap().info, good);
    assert_eq!(store.ls().unwrap(), vec![good.clone()]);
    assert!(
        !bad_manifest.exists(),
        "unreferenced corrupt manifest pruned"
    );
    assert!(!missing_manifest.exists());
    assert!(matches!(
        store.rm("bad").unwrap_err(),
        ControlError::ImageNotFound(_)
    ));
}

#[test]
fn image_cache_committed_ref_survives_best_effort_prune_errors() {
    let temp = TempDir::new("prune-besteffort");
    let root = temp.path.join("store");
    let store = ImageStore::new(&root);
    let a = store
        .put("a:1", sample_image("a"), rootfs_provenance())
        .unwrap();
    let b = store
        .put("b:1", sample_image("b"), rootfs_provenance())
        .unwrap();
    let bad_manifest = manifest_path(&root, &b);
    let mut bytes = fs::read(&bad_manifest).unwrap();
    bytes[0] ^= 0xff;
    fs::write(&bad_manifest, bytes).unwrap();

    // Prune cannot load the corrupt live manifest b, but publishing c must
    // remain successful and c's content must stay intact.
    let c = store
        .put("c:1", sample_image("c"), rootfs_provenance())
        .unwrap();
    assert_eq!(store.get("c:1").unwrap().info, c);
    assert_eq!(store.references().unwrap().len(), 3);
    assert!(store.ls().is_err());

    // Removing the corrupt ref commits, after which prune can clean it up and
    // the remaining refs are healthy.
    assert_eq!(store.rm("b:1").unwrap(), "docker.io/library/b:1");
    assert_eq!(store.ls().unwrap(), vec![a, c.clone()]);
    assert_eq!(store.get("c:1").unwrap().info, c);
    assert!(!bad_manifest.exists());
}

fn v1_blob(echo: &[u8]) -> Vec<u8> {
    fn fnv1a64(bytes: &[u8]) -> u64 {
        let mut hash = 0xcbf2_9ce4_8422_2325u64;
        for byte in bytes {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        hash
    }
    let mut payload = Vec::new();
    payload.extend_from_slice(&1u32.to_le_bytes());
    payload.extend_from_slice(&4u32.to_le_bytes());
    payload.extend_from_slice(b"/bin");
    payload.extend_from_slice(&1u32.to_le_bytes());
    payload.extend_from_slice(&(b"/bin/echo".len() as u32).to_le_bytes());
    payload.extend_from_slice(b"/bin/echo");
    payload.extend_from_slice(&(echo.len() as u32).to_le_bytes());
    payload.extend_from_slice(echo);
    payload.extend_from_slice(&0u32.to_le_bytes());
    let mut blob = Vec::new();
    blob.extend_from_slice(b"DINOEFS\0");
    blob.extend_from_slice(&1u16.to_le_bytes());
    blob.extend_from_slice(&fnv1a64(&payload).to_le_bytes());
    blob.extend_from_slice(&payload);
    blob
}

#[test]
fn image_cache_rejects_legacy_noncanonical_blob_encodings() {
    let temp = TempDir::new("legacy-blob");
    let echo =
        fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../guest/fixtures/echo.elf"))
            .unwrap();
    let blob = v1_blob(&echo);
    let blob_hex = sha256_hex(&blob);
    let manifest = format!(
        "{{\"format\":1,\"architecture\":\"{IMAGE_ARCHITECTURE}\",\"rootfs\":\"sha256:{blob_hex}\",\"provenance\":{{\"source\":\"rootfs\"}}}}"
    );
    let root = temp.path.join("store");
    write_raw_cache(&root, manifest.as_bytes(), &blob);
    let err = ImageStore::new(&root).get("raw").unwrap_err();
    assert!(
        matches!(&err, ControlError::CorruptImageStore(message) if message.contains("canonical")),
        "legacy blob produced {err:?}"
    );
}
