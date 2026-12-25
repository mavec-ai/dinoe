//! Content-addressed host-side image cache.
//!
//! Cache entries are validated, canonical OCI references in `images/refs.json`
//! pointing at content-addressed manifests and filesystem blobs. References
//! are never used as host path components: only verified SHA-256 digests name
//! files under `images/manifests/sha256` and `images/blobs/sha256`. Every read
//! is bounded and ignores symlinks/non-regular files; writes are atomic and
//! idempotent so a failed operation never publishes a partial reference.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use dinoe_core::{FilesystemImage, Limits, MAX_ENCODED_FILESYSTEM_BYTES};
use dinoe_oci::ImageReference;
use dinoe_oci::model::sha256_hex;
use serde::{Deserialize, Serialize};

use crate::fsutil::{
    BoundedReadError, DirStateError, atomic_write_replace, dir_state, ensure_dir, exclusive_write,
    read_bounded,
};
use crate::{
    ControlError, IMAGE_ARCHITECTURE, IMAGE_BLOB_DIR, IMAGE_FORMAT, IMAGE_MANIFEST_DIR,
    IMAGE_REFS_FILE, IMAGES_DIR, MAX_IMAGE_LICENSE_BYTES, MAX_IMAGE_MANIFEST_BYTES,
    MAX_IMAGE_PROVENANCE_REFERENCE_BYTES, MAX_IMAGE_REFS, MAX_IMAGE_REFS_BYTES,
};

/// A cached image together with its validated metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedImage {
    /// Validated cache metadata.
    pub info: ImageInfo,
    /// Decoded and validated guest filesystem image.
    pub image: FilesystemImage,
}

/// Metadata for one cached image reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImageInfo {
    /// Canonical OCI-style cache reference.
    pub reference: String,
    /// `sha256:<hex>` digest of the content-addressed manifest bytes.
    pub manifest_digest: String,
    /// `sha256:<hex>` digest of the canonical encoded filesystem image bytes.
    pub rootfs_digest: String,
    /// Architecture recorded in the manifest (`linux/arm64`).
    pub architecture: String,
    /// Operator/source provenance metadata.
    pub provenance: ImageProvenance,
}

/// Where a cached image came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ImageSource {
    /// Imported through an allowlisted OCI registry pull.
    OciRegistry,
    /// Imported from a local OCI image layout directory.
    OciLayout,
    /// Built from a host rootfs directory.
    Rootfs,
}

/// Bounded, host-path-free provenance metadata stored in image manifests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ImageProvenance {
    /// Import source kind.
    pub source: ImageSource,
    /// Logical source reference (canonical registry reference or OCI layout ref);
    /// never a host filesystem path.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
    /// Operator-supplied license annotation (verbatim, bounded).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestFile {
    format: u32,
    architecture: String,
    rootfs: String,
    provenance: ImageProvenance,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RefsFile {
    format: u32,
    refs: Vec<RefRecord>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RefRecord {
    reference: String,
    digest: String,
}

/// Daemonless, content-addressed image cache rooted at a Dinoe store directory.
#[derive(Debug, Clone)]
pub struct ImageStore {
    root: PathBuf,
}

impl ImageStore {
    /// Create an image-store handle rooted at the Dinoe store directory.
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// Store root path.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn images_dir(&self) -> PathBuf {
        self.root.join(IMAGES_DIR)
    }

    fn read_refs_opt(&self) -> Result<Option<BTreeMap<String, String>>, ControlError> {
        let images = self.images_dir();
        if !image_dir_state(&images, "images directory")? {
            return Ok(None);
        }
        let path = images.join(IMAGE_REFS_FILE);
        let bytes = match read_bounded(&path, MAX_IMAGE_REFS_BYTES) {
            Ok(bytes) => bytes,
            Err(BoundedReadError::NotFound) => return Ok(None),
            Err(BoundedReadError::NotRegular) => {
                return Err(corrupt("images/refs.json is not a regular file"));
            }
            Err(BoundedReadError::TooLarge) => {
                return Err(corrupt(format!(
                    "images/refs.json exceeds {MAX_IMAGE_REFS_BYTES} bytes"
                )));
            }
            Err(BoundedReadError::Io(source)) => {
                return Err(ControlError::StoreIo { path, source });
            }
        };
        parse_refs(&bytes).map(Some)
    }

    fn refs_or_not_found(&self, canonical: &str) -> Result<BTreeMap<String, String>, ControlError> {
        self.read_refs_opt()?
            .ok_or_else(|| ControlError::ImageNotFound(canonical.to_string()))
    }

    fn load_manifest(
        &self,
        reference: &str,
        manifest_digest: &str,
    ) -> Result<(ImageInfo, ManifestFile), ControlError> {
        let hex = digest_hex(manifest_digest)
            .ok_or_else(|| corrupt(format!("invalid manifest digest {manifest_digest:?}")))?;
        let images = self.images_dir();
        if !image_dir_state(&images, "images directory")? {
            return Err(corrupt("images directory is missing"));
        }
        let manifests = images.join(IMAGE_MANIFEST_DIR);
        if !image_dir_state(&manifests, "image manifest directory")? {
            return Err(corrupt("image manifest directory is missing"));
        }
        let path = manifests.join(format!("{hex}.json"));
        let bytes = read_image_file(&path, MAX_IMAGE_MANIFEST_BYTES, "image manifest")?;
        let actual = sha256_hex(&bytes);
        if actual != hex {
            return Err(corrupt(format!(
                "manifest digest mismatch for {manifest_digest}: actual sha256:{actual}"
            )));
        }
        let manifest: ManifestFile = serde_json::from_slice(&bytes)
            .map_err(|err| corrupt(format!("malformed image manifest {manifest_digest}: {err}")))?;
        if manifest.format != IMAGE_FORMAT {
            return Err(corrupt(format!(
                "unsupported image manifest format {}, expected {IMAGE_FORMAT}",
                manifest.format
            )));
        }
        if manifest.architecture != IMAGE_ARCHITECTURE {
            return Err(corrupt(format!(
                "unsupported image architecture {:?}, expected {IMAGE_ARCHITECTURE:?}",
                manifest.architecture
            )));
        }
        if digest_hex(&manifest.rootfs).is_none() {
            return Err(corrupt(format!(
                "invalid rootfs digest {:?}",
                manifest.rootfs
            )));
        }
        let pinned = ImageReference::parse(reference).is_ok_and(|parsed| parsed.digest().is_some());
        validate_provenance(&manifest.provenance, reference, pinned)
            .map_err(|err| corrupt(format!("invalid manifest provenance: {err}")))?;
        let info = ImageInfo {
            reference: reference.to_string(),
            manifest_digest: manifest_digest.to_string(),
            rootfs_digest: manifest.rootfs.clone(),
            architecture: manifest.architecture.clone(),
            provenance: manifest.provenance.clone(),
        };
        Ok((info, manifest))
    }

    fn check_blob_metadata(&self, rootfs_digest: &str) -> Result<PathBuf, ControlError> {
        let hex = digest_hex(rootfs_digest)
            .ok_or_else(|| corrupt(format!("invalid rootfs digest {rootfs_digest:?}")))?;
        let images = self.images_dir();
        if !image_dir_state(&images, "images directory")? {
            return Err(corrupt("images directory is missing"));
        }
        let blobs = images.join(IMAGE_BLOB_DIR);
        if !image_dir_state(&blobs, "image blob directory")? {
            return Err(corrupt("image blob directory is missing"));
        }
        let path = blobs.join(hex);
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.is_file() => {
                if meta.len() > MAX_ENCODED_FILESYSTEM_BYTES as u64 {
                    return Err(corrupt(format!(
                        "image blob {rootfs_digest} exceeds {MAX_ENCODED_FILESYSTEM_BYTES} bytes"
                    )));
                }
                Ok(path)
            }
            Ok(_) => Err(corrupt(format!(
                "image blob {rootfs_digest} is not a regular file"
            ))),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                Err(corrupt(format!("image blob {rootfs_digest} is missing")))
            }
            Err(source) => Err(ControlError::StoreIo { path, source }),
        }
    }

    fn load_image(
        &self,
        reference: &str,
        manifest_digest: &str,
    ) -> Result<CachedImage, ControlError> {
        let (info, manifest) = self.load_manifest(reference, manifest_digest)?;
        let blob_path = self.check_blob_metadata(&manifest.rootfs)?;
        let expected = digest_hex(&manifest.rootfs)
            .ok_or_else(|| corrupt("invalid rootfs digest"))?
            .to_string();
        let bytes = read_image_file(&blob_path, MAX_ENCODED_FILESYSTEM_BYTES, "image blob")?;
        let actual = sha256_hex(&bytes);
        if actual != expected {
            return Err(corrupt(format!(
                "blob digest mismatch for {}: actual sha256:{actual}",
                manifest.rootfs
            )));
        }
        let image = FilesystemImage::decode(&bytes).map_err(|err| {
            corrupt(format!(
                "invalid filesystem image {}: {err}",
                manifest.rootfs
            ))
        })?;
        image.validate(&Limits::default()).map_err(|err| {
            corrupt(format!(
                "invalid filesystem image {}: {err}",
                manifest.rootfs
            ))
        })?;
        Ok(CachedImage { info, image })
    }

    /// Store a validated filesystem image under a canonical image reference.
    ///
    /// Re-putting identical content is idempotent. Updating a tag atomically
    /// replaces the ref and prunes unreferenced manifests/blobs. Digest-pinned
    /// references are immutable: mapping one to a different manifest digest
    /// fails before anything is written.
    ///
    /// # Errors
    ///
    /// Returns invalid-reference/metadata, limit, pin-conflict, corruption or
    /// store I/O errors.
    pub fn put(
        &self,
        reference: &str,
        image: FilesystemImage,
        provenance: ImageProvenance,
    ) -> Result<ImageInfo, ControlError> {
        let (canonical, pinned) = canonical_reference(reference)?;
        validate_provenance(&provenance, &canonical, pinned)?;
        image.validate(&Limits::default()).map_err(map_core)?;
        let encoded = image.encode().map_err(map_core)?;
        let rootfs_hex = sha256_hex(&encoded);
        let rootfs_digest = format!("sha256:{rootfs_hex}");
        let manifest = ManifestFile {
            format: IMAGE_FORMAT,
            architecture: IMAGE_ARCHITECTURE.to_string(),
            rootfs: rootfs_digest.clone(),
            provenance: provenance.clone(),
        };
        let manifest_bytes = serde_json::to_vec(&manifest)
            .map_err(|err| corrupt(format!("cannot encode image manifest: {err}")))?;
        if manifest_bytes.len() > MAX_IMAGE_MANIFEST_BYTES {
            return Err(ControlError::LimitExceeded(format!(
                "image manifest exceeds {MAX_IMAGE_MANIFEST_BYTES} bytes"
            )));
        }
        let manifest_hex = sha256_hex(&manifest_bytes);
        let manifest_digest = format!("sha256:{manifest_hex}");
        let mut refs = self.read_refs_opt()?.unwrap_or_default();
        if pinned {
            if let Some(existing) = refs.get(&canonical) {
                if existing != &manifest_digest {
                    return Err(ControlError::ImagePinConflict {
                        reference: canonical,
                        existing: existing.clone(),
                        incoming: manifest_digest,
                    });
                }
            }
        }
        if !refs.contains_key(&canonical) && refs.len() >= MAX_IMAGE_REFS {
            return Err(ControlError::LimitExceeded(format!(
                "image cache supports at most {MAX_IMAGE_REFS} references"
            )));
        }

        let images = self.images_dir();
        ensure_image_dir(&images, "images directory")?;
        let manifests = images.join(IMAGE_MANIFEST_DIR);
        ensure_image_dir(&manifests, "image manifest directory")?;
        let blobs = images.join(IMAGE_BLOB_DIR);
        ensure_image_dir(&blobs, "image blob directory")?;
        let blob_path = blobs.join(&rootfs_hex);
        let manifest_path = manifests.join(format!("{manifest_hex}.json"));
        let mut created = Vec::new();
        let result = (|| -> Result<(), ControlError> {
            if write_content_object(
                &blob_path,
                &encoded,
                &rootfs_hex,
                MAX_ENCODED_FILESYSTEM_BYTES,
                "image blob",
            )? {
                created.push(blob_path.clone());
            }
            if write_content_object(
                &manifest_path,
                &manifest_bytes,
                &manifest_hex,
                MAX_IMAGE_MANIFEST_BYTES,
                "image manifest",
            )? {
                created.push(manifest_path.clone());
            }
            refs.insert(canonical.clone(), manifest_digest.clone());
            let refs_bytes = serialize_refs(&refs)?;
            let refs_path = images.join(IMAGE_REFS_FILE);
            atomic_write_replace(&refs_path, &refs_bytes).map_err(|source| ControlError::StoreIo {
                path: refs_path,
                source,
            })
        })();
        if let Err(err) = result {
            for path in &created {
                let _ = fs::remove_file(path);
            }
            return Err(err);
        }
        self.prune_unreferenced(&refs)?;
        Ok(ImageInfo {
            reference: canonical,
            manifest_digest,
            rootfs_digest,
            architecture: IMAGE_ARCHITECTURE.to_string(),
            provenance,
        })
    }

    /// Load and fully verify a cached image and its filesystem blob.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::ImageNotFound`] or corruption/store I/O errors.
    pub fn get(&self, reference: &str) -> Result<CachedImage, ControlError> {
        let (canonical, _) = canonical_reference(reference)?;
        let refs = self.refs_or_not_found(&canonical)?;
        let digest = refs
            .get(&canonical)
            .ok_or_else(|| ControlError::ImageNotFound(canonical.clone()))?
            .clone();
        self.load_image(&canonical, &digest)
    }

    /// Return validated metadata for one cached image without decoding its blob.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::ImageNotFound`] or corruption/store I/O errors.
    pub fn info(&self, reference: &str) -> Result<ImageInfo, ControlError> {
        let (canonical, _) = canonical_reference(reference)?;
        let refs = self.refs_or_not_found(&canonical)?;
        let digest = refs
            .get(&canonical)
            .ok_or_else(|| ControlError::ImageNotFound(canonical.clone()))?;
        let (info, manifest) = self.load_manifest(&canonical, digest)?;
        let _ = self.check_blob_metadata(&manifest.rootfs)?;
        Ok(info)
    }

    /// List all cached image references in sorted order.
    ///
    /// # Errors
    ///
    /// Returns corruption/store I/O errors.
    pub fn ls(&self) -> Result<Vec<ImageInfo>, ControlError> {
        let Some(refs) = self.read_refs_opt()? else {
            return Ok(Vec::new());
        };
        let mut infos = Vec::with_capacity(refs.len());
        for (reference, digest) in &refs {
            let (info, manifest) = self.load_manifest(reference, digest)?;
            let _ = self.check_blob_metadata(&manifest.rootfs)?;
            infos.push(info);
        }
        Ok(infos)
    }

    /// Remove a cached reference and prune content no longer referenced.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::ImageNotFound`] or corruption/store I/O errors.
    pub fn rm(&self, reference: &str) -> Result<ImageInfo, ControlError> {
        let (canonical, _) = canonical_reference(reference)?;
        let mut refs = self.refs_or_not_found(&canonical)?;
        let digest = refs
            .get(&canonical)
            .cloned()
            .ok_or_else(|| ControlError::ImageNotFound(canonical.clone()))?;
        let (info, _) = self.load_manifest(&canonical, &digest)?;
        refs.remove(&canonical);
        let refs_bytes = serialize_refs(&refs)?;
        let refs_path = self.images_dir().join(IMAGE_REFS_FILE);
        atomic_write_replace(&refs_path, &refs_bytes).map_err(|source| ControlError::StoreIo {
            path: refs_path,
            source,
        })?;
        self.prune_unreferenced(&refs)?;
        Ok(info)
    }

    fn prune_unreferenced(&self, refs: &BTreeMap<String, String>) -> Result<(), ControlError> {
        let images = self.images_dir();
        let manifests = images.join(IMAGE_MANIFEST_DIR);
        let blobs = images.join(IMAGE_BLOB_DIR);
        let manifests_present = image_dir_state(&manifests, "image manifest directory")?;
        let blobs_present = image_dir_state(&blobs, "image blob directory")?;
        if refs.is_empty() && !manifests_present && !blobs_present {
            return Ok(());
        }

        let mut live_manifests = BTreeSet::new();
        let mut live_blobs = BTreeSet::new();
        for (reference, digest) in refs {
            let (_, manifest) = self.load_manifest(reference, digest)?;
            let manifest_hex = digest_hex(digest)
                .ok_or_else(|| corrupt("invalid manifest digest"))?
                .to_string();
            let blob_hex = digest_hex(&manifest.rootfs)
                .ok_or_else(|| corrupt("invalid rootfs digest"))?
                .to_string();
            live_manifests.insert(manifest_hex);
            live_blobs.insert(blob_hex);
        }

        if manifests_present {
            let entries = fs::read_dir(&manifests).map_err(|source| ControlError::StoreIo {
                path: manifests.clone(),
                source,
            })?;
            for entry in entries {
                let entry = entry.map_err(|source| ControlError::StoreIo {
                    path: manifests.clone(),
                    source,
                })?;
                let name = entry.file_name().into_string().map_err(|_| {
                    corrupt(format!(
                        "non-UTF-8 image manifest entry in {}",
                        manifests.display()
                    ))
                })?;
                if name.starts_with('.') {
                    continue;
                }
                let Some(hex) = name.strip_suffix(".json") else {
                    return Err(corrupt(format!("unexpected image manifest entry {name:?}")));
                };
                if !is_sha256_hex(hex) {
                    return Err(corrupt(format!("invalid image manifest entry {name:?}")));
                }
                let path = entry.path();
                let meta = fs::symlink_metadata(&path).map_err(|source| ControlError::StoreIo {
                    path: path.clone(),
                    source,
                })?;
                if !meta.is_file() {
                    return Err(corrupt(format!(
                        "image manifest {name:?} is not a regular file"
                    )));
                }
                if !live_manifests.contains(hex) {
                    fs::remove_file(&path)
                        .map_err(|source| ControlError::StoreIo { path, source })?;
                }
            }
        }

        if blobs_present {
            let entries = fs::read_dir(&blobs).map_err(|source| ControlError::StoreIo {
                path: blobs.clone(),
                source,
            })?;
            let mut present = BTreeSet::new();
            let mut paths = Vec::new();
            for entry in entries {
                let entry = entry.map_err(|source| ControlError::StoreIo {
                    path: blobs.clone(),
                    source,
                })?;
                let name = entry.file_name().into_string().map_err(|_| {
                    corrupt(format!("non-UTF-8 image blob entry in {}", blobs.display()))
                })?;
                if name.starts_with('.') {
                    continue;
                }
                if !is_sha256_hex(&name) {
                    return Err(corrupt(format!("invalid image blob entry {name:?}")));
                }
                let path = entry.path();
                let meta = fs::symlink_metadata(&path).map_err(|source| ControlError::StoreIo {
                    path: path.clone(),
                    source,
                })?;
                if !meta.is_file() {
                    return Err(corrupt(format!(
                        "image blob {name:?} is not a regular file"
                    )));
                }
                present.insert(name);
                paths.push(path);
            }
            for live in &live_blobs {
                if !present.contains(live.as_str()) {
                    return Err(corrupt(format!(
                        "referenced image blob sha256:{live} is missing"
                    )));
                }
            }
            for path in paths {
                let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
                    continue;
                };
                if !live_blobs.contains(name) {
                    fs::remove_file(&path)
                        .map_err(|source| ControlError::StoreIo { path, source })?;
                }
            }
        } else if !live_blobs.is_empty() {
            return Err(corrupt("image blob directory is missing"));
        }
        Ok(())
    }
}

fn corrupt(message: impl Into<String>) -> ControlError {
    ControlError::CorruptImageStore(message.into())
}

fn map_core(err: dinoe_core::Error) -> ControlError {
    match err {
        dinoe_core::Error::LimitExceeded(message) => ControlError::LimitExceeded(message),
        other => ControlError::Core(other),
    }
}

fn map_dir_state(err: DirStateError) -> ControlError {
    match err {
        DirStateError::NotDirectory { label, path } => corrupt(format!(
            "{label} {} is not a real directory",
            path.display()
        )),
        DirStateError::Io { path, source } => ControlError::StoreIo { path, source },
    }
}

fn image_dir_state(path: &Path, label: &str) -> Result<bool, ControlError> {
    dir_state(path, label).map_err(map_dir_state)
}

fn ensure_image_dir(path: &Path, label: &str) -> Result<(), ControlError> {
    ensure_dir(path, label).map_err(map_dir_state)
}

fn is_sha256_hex(hex: &str) -> bool {
    hex.len() == 64
        && hex
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn digest_hex(digest: &str) -> Option<&str> {
    let hex = digest.strip_prefix("sha256:")?;
    is_sha256_hex(hex).then_some(hex)
}

fn canonical_reference(raw: &str) -> Result<(String, bool), ControlError> {
    let parsed = ImageReference::parse(raw).map_err(|err| {
        let message = match err {
            dinoe_oci::OciError::Reference(message) => message,
            other => other.to_string(),
        };
        ControlError::InvalidImageReference {
            reference: raw.to_string(),
            message,
        }
    })?;
    let pinned = parsed.digest().is_some();
    Ok((parsed.canonical(), pinned))
}

fn validate_text_field(value: &str, what: &str, max_bytes: usize) -> Result<(), ControlError> {
    if value.is_empty() {
        return Err(ControlError::InvalidImageMetadata(format!(
            "{what} must not be empty"
        )));
    }
    if value.len() > max_bytes {
        return Err(ControlError::InvalidImageMetadata(format!(
            "{what} exceeds {max_bytes} bytes"
        )));
    }
    if value.chars().any(char::is_control) {
        return Err(ControlError::InvalidImageMetadata(format!(
            "{what} must not contain control characters"
        )));
    }
    Ok(())
}

fn validate_provenance(
    provenance: &ImageProvenance,
    canonical: &str,
    pinned: bool,
) -> Result<(), ControlError> {
    if pinned && provenance.source != ImageSource::OciRegistry {
        return Err(ControlError::InvalidImageReference {
            reference: canonical.to_string(),
            message: "digest-pinned cache references require the oci-registry source".to_string(),
        });
    }
    match provenance.source {
        ImageSource::OciRegistry => match &provenance.reference {
            Some(reference) if reference == canonical => {}
            Some(_) => {
                return Err(ControlError::InvalidImageMetadata(
                    "oci-registry provenance reference must equal the canonical image reference"
                        .to_string(),
                ));
            }
            None => {
                return Err(ControlError::InvalidImageMetadata(
                    "oci-registry provenance requires the canonical image reference".to_string(),
                ));
            }
        },
        ImageSource::OciLayout => {
            if let Some(reference) = &provenance.reference {
                validate_text_field(
                    reference,
                    "provenance reference",
                    MAX_IMAGE_PROVENANCE_REFERENCE_BYTES,
                )?;
            }
        }
        ImageSource::Rootfs => {
            if provenance.reference.is_some() {
                return Err(ControlError::InvalidImageMetadata(
                    "rootfs provenance must not include a reference".to_string(),
                ));
            }
        }
    }
    if let Some(license) = &provenance.license {
        validate_text_field(license, "license", MAX_IMAGE_LICENSE_BYTES)?;
    }
    Ok(())
}

fn parse_refs(bytes: &[u8]) -> Result<BTreeMap<String, String>, ControlError> {
    let parsed: RefsFile = serde_json::from_slice(bytes)
        .map_err(|err| corrupt(format!("malformed refs.json: {err}")))?;
    if parsed.format != IMAGE_FORMAT {
        return Err(corrupt(format!(
            "unsupported refs format {}, expected {IMAGE_FORMAT}",
            parsed.format
        )));
    }
    if parsed.refs.len() > MAX_IMAGE_REFS {
        return Err(corrupt(format!(
            "refs.json has {} references, limit is {MAX_IMAGE_REFS}",
            parsed.refs.len()
        )));
    }
    let mut map = BTreeMap::new();
    let mut previous: Option<String> = None;
    for record in parsed.refs {
        let (canonical, _) = canonical_reference(&record.reference).map_err(|err| {
            corrupt(format!(
                "invalid cached reference {:?}: {err}",
                record.reference
            ))
        })?;
        if canonical != record.reference {
            return Err(corrupt(format!(
                "cached reference {:?} is not canonical (expected {canonical:?})",
                record.reference
            )));
        }
        if let Some(prev) = &previous {
            if prev.as_str() >= record.reference.as_str() {
                return Err(corrupt(
                    "refs.json references are duplicate or not strictly sorted",
                ));
            }
        }
        if digest_hex(&record.digest).is_none() {
            return Err(corrupt(format!(
                "invalid manifest digest {:?} for reference {:?}",
                record.digest, record.reference
            )));
        }
        previous = Some(record.reference.clone());
        map.insert(record.reference, record.digest);
    }
    Ok(map)
}

fn serialize_refs(refs: &BTreeMap<String, String>) -> Result<Vec<u8>, ControlError> {
    if refs.len() > MAX_IMAGE_REFS {
        return Err(ControlError::LimitExceeded(format!(
            "image cache supports at most {MAX_IMAGE_REFS} references"
        )));
    }
    let file = RefsFile {
        format: IMAGE_FORMAT,
        refs: refs
            .iter()
            .map(|(reference, digest)| RefRecord {
                reference: reference.clone(),
                digest: digest.clone(),
            })
            .collect(),
    };
    let bytes = serde_json::to_vec(&file)
        .map_err(|err| corrupt(format!("cannot encode refs.json: {err}")))?;
    if bytes.len() > MAX_IMAGE_REFS_BYTES {
        return Err(ControlError::LimitExceeded(format!(
            "image refs index exceeds {MAX_IMAGE_REFS_BYTES} bytes"
        )));
    }
    Ok(bytes)
}

fn read_image_file(path: &Path, max: usize, what: &str) -> Result<Vec<u8>, ControlError> {
    match read_bounded(path, max) {
        Ok(bytes) => Ok(bytes),
        Err(BoundedReadError::NotFound) => {
            Err(corrupt(format!("{what} {} is missing", path.display())))
        }
        Err(BoundedReadError::NotRegular) => Err(corrupt(format!(
            "{what} {} is not a regular file",
            path.display()
        ))),
        Err(BoundedReadError::TooLarge) => Err(corrupt(format!(
            "{what} {} exceeds {max} bytes",
            path.display()
        ))),
        Err(BoundedReadError::Io(source)) => Err(ControlError::StoreIo {
            path: path.to_path_buf(),
            source,
        }),
    }
}

fn write_content_object(
    path: &Path,
    bytes: &[u8],
    expected_hex: &str,
    max: usize,
    what: &str,
) -> Result<bool, ControlError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if !meta.is_file() => Err(corrupt(format!(
            "{what} {} is not a regular file",
            path.display()
        ))),
        Ok(_) => {
            let existing = read_image_file(path, max, what)?;
            let actual = sha256_hex(&existing);
            if actual != expected_hex {
                return Err(corrupt(format!(
                    "{what} digest mismatch: expected sha256:{expected_hex}, actual sha256:{actual}"
                )));
            }
            Ok(false)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let created = exclusive_write(path, bytes).map_err(|source| ControlError::StoreIo {
                path: path.to_path_buf(),
                source,
            })?;
            if created {
                Ok(true)
            } else {
                let existing = read_image_file(path, max, what)?;
                let actual = sha256_hex(&existing);
                if actual != expected_hex {
                    return Err(corrupt(format!(
                        "{what} digest mismatch: expected sha256:{expected_hex}, actual sha256:{actual}"
                    )));
                }
                Ok(false)
            }
        }
        Err(source) => Err(ControlError::StoreIo {
            path: path.to_path_buf(),
            source,
        }),
    }
}
