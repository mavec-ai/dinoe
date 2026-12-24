//! Bounded local OCI image layout reader and importer.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use dinoe_core::{FilesystemImage, Limits};

use crate::importer::{BlobSource, apply_image_manifest, parse_json};
use crate::model::{
    Descriptor, ImageIndex, LayoutFile, MEDIA_TYPE_INDEX, MEDIA_TYPE_MANIFEST, parse_sha256_digest,
    sha256_hex,
};
use crate::{
    MAX_OCI_DESCRIPTORS, MAX_OCI_INDEX_DEPTH, MAX_OCI_INDEX_TOTAL_BYTES, MAX_OCI_JSON_BYTES,
    OciError,
};

const LAYOUT_VERSION: &str = "1.0.0";

/// Options for [`import_layout`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LayoutOptions {
    /// Optional `org.opencontainers.image.ref.name` annotation or descriptor
    /// digest selecting a top-level entry in `index.json`.
    pub reference: Option<String>,
}

struct LayoutReader<'a> {
    root: &'a Path,
    descriptors: usize,
    metadata_bytes: usize,
}

impl LayoutReader<'_> {
    fn bump_descriptor(&mut self) -> Result<(), OciError> {
        self.descriptors = self.descriptors.saturating_add(1);
        if self.descriptors > MAX_OCI_DESCRIPTORS {
            return Err(OciError::Layout(format!(
                "too many index descriptors examined (limit {MAX_OCI_DESCRIPTORS})"
            )));
        }
        Ok(())
    }
}

impl BlobSource for LayoutReader<'_> {
    fn charge_metadata(&mut self, bytes: usize) -> Result<(), OciError> {
        self.metadata_bytes = self.metadata_bytes.saturating_add(bytes);
        if self.metadata_bytes > MAX_OCI_INDEX_TOTAL_BYTES {
            return Err(OciError::LimitExceeded(format!(
                "layout metadata reads exceed {MAX_OCI_INDEX_TOTAL_BYTES} bytes"
            )));
        }
        Ok(())
    }

    fn read_blob(
        &mut self,
        descriptor: &Descriptor,
        max: usize,
        what: &str,
    ) -> Result<Vec<u8>, OciError> {
        let hex = parse_sha256_digest(&descriptor.digest)
            .map_err(|err| OciError::Layout(format!("invalid {what} descriptor: {err}")))?;
        if descriptor.size > max as u64 {
            return Err(OciError::LimitExceeded(format!(
                "{what} blob {} size {} exceeds limit {max} bytes",
                descriptor.digest, descriptor.size
            )));
        }
        let blobs = self.root.join("blobs");
        require_real_dir(&blobs, "blobs directory")?;
        let algorithm_dir = blobs.join("sha256");
        require_real_dir(&algorithm_dir, "blobs/sha256 directory")?;
        let path = algorithm_dir.join(hex);
        let bytes = read_regular_file(&path, max, &format!("{what} blob {}", descriptor.digest))?;
        if bytes.len() as u64 != descriptor.size {
            return Err(OciError::Layout(format!(
                "{what} blob {} size mismatch: descriptor {}, actual {}",
                descriptor.digest,
                descriptor.size,
                bytes.len()
            )));
        }
        let actual = sha256_hex(&bytes);
        if actual != hex {
            return Err(OciError::Layout(format!(
                "{what} blob {} digest mismatch: actual sha256:{actual}",
                descriptor.digest
            )));
        }
        Ok(bytes)
    }
}

fn require_real_dir(path: &Path, label: &str) -> Result<(), OciError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(OciError::Layout(format!(
                "missing {label} {}",
                path.display()
            )));
        }
        Err(err) => {
            return Err(OciError::Layout(format!(
                "cannot inspect {label} {}: {err}",
                path.display()
            )));
        }
    };
    if !meta.is_dir() {
        return Err(OciError::Layout(format!(
            "{label} {} is not a real directory",
            path.display()
        )));
    }
    Ok(())
}

fn read_regular_file(path: &Path, max: usize, what: &str) -> Result<Vec<u8>, OciError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(OciError::Layout(format!(
                "missing {what} at {}",
                path.display()
            )));
        }
        Err(err) => {
            return Err(OciError::Layout(format!(
                "cannot inspect {what} {}: {err}",
                path.display()
            )));
        }
    };
    if !meta.is_file() {
        return Err(OciError::Layout(format!(
            "{what} {} is not a regular file",
            path.display()
        )));
    }
    if meta.len() > max as u64 {
        return Err(OciError::LimitExceeded(format!(
            "{what} exceeds {max} bytes"
        )));
    }
    let file = fs::File::open(path)
        .map_err(|err| OciError::Layout(format!("cannot open {what} {}: {err}", path.display())))?;
    let file_meta = file.metadata().map_err(|err| {
        OciError::Layout(format!("cannot inspect {what} {}: {err}", path.display()))
    })?;
    if !file_meta.is_file() {
        return Err(OciError::Layout(format!(
            "{what} {} is not a regular file",
            path.display()
        )));
    }
    if file_meta.len() > max as u64 {
        return Err(OciError::LimitExceeded(format!(
            "{what} exceeds {max} bytes"
        )));
    }
    let mut data = Vec::with_capacity(usize::try_from(file_meta.len().min(64 * 1024)).unwrap_or(0));
    let mut limited = file.take((max as u64).saturating_add(1));
    limited
        .read_to_end(&mut data)
        .map_err(|err| OciError::Layout(format!("cannot read {what} {}: {err}", path.display())))?;
    if data.len() > max {
        return Err(OciError::LimitExceeded(format!(
            "{what} exceeds {max} bytes"
        )));
    }
    Ok(data)
}

fn search_nested_index(
    reader: &mut LayoutReader<'_>,
    descriptor: &Descriptor,
    depth: usize,
) -> Result<Option<Descriptor>, OciError> {
    if depth > MAX_OCI_INDEX_DEPTH {
        return Err(OciError::Layout(format!(
            "nested image index depth exceeds {MAX_OCI_INDEX_DEPTH}"
        )));
    }
    let bytes = reader.read_metadata_blob(descriptor, "nested image index")?;
    let index: ImageIndex = parse_json(&bytes, "nested image index").map_err(OciError::Layout)?;
    index.validate("nested image index")?;
    for child in &index.manifests {
        reader.bump_descriptor()?;
        match child.media_type.as_str() {
            MEDIA_TYPE_INDEX => {
                if let Some(found) = search_nested_index(reader, child, depth + 1)? {
                    return Ok(Some(found));
                }
            }
            MEDIA_TYPE_MANIFEST if child.platform_matches() => {
                return Ok(Some(child.clone()));
            }
            // Unknown media types MUST NOT cause an error while scanning.
            _ => {}
        }
    }
    Ok(None)
}

fn select_manifest(
    reader: &mut LayoutReader<'_>,
    index: &ImageIndex,
    reference: Option<&str>,
) -> Result<Descriptor, OciError> {
    if let Some(reference) = reference {
        for descriptor in &index.manifests {
            reader.bump_descriptor()?;
            let matches =
                descriptor.ref_name() == Some(reference) || descriptor.digest == reference;
            if !matches {
                continue;
            }
            return match descriptor.media_type.as_str() {
                MEDIA_TYPE_INDEX => match search_nested_index(reader, descriptor, 1)? {
                    Some(found) => Ok(found),
                    None => Err(OciError::Layout(format!(
                        "referenced index {reference:?} has no linux/arm64 manifest"
                    ))),
                },
                MEDIA_TYPE_MANIFEST => {
                    if descriptor.platform_matches() {
                        Ok(descriptor.clone())
                    } else {
                        Err(OciError::Layout(format!(
                            "referenced manifest {reference:?} is not compatible with linux/arm64"
                        )))
                    }
                }
                other => Err(OciError::UnsupportedMediaType(other.to_string())),
            };
        }
        return Err(OciError::Layout(format!(
            "reference {reference:?} not found in index.json"
        )));
    }
    for descriptor in &index.manifests {
        reader.bump_descriptor()?;
        match descriptor.media_type.as_str() {
            MEDIA_TYPE_INDEX => {
                if let Some(found) = search_nested_index(reader, descriptor, 1)? {
                    return Ok(found);
                }
            }
            MEDIA_TYPE_MANIFEST if descriptor.platform_matches() => {
                return Ok(descriptor.clone());
            }
            _ => {}
        }
    }
    Err(OciError::Layout(
        "no manifest compatible with linux/arm64 found".to_string(),
    ))
}

/// Import a local OCI image layout into a flattened [`FilesystemImage`].
///
/// The layout is verified strictly: `oci-layout` and `index.json` are parsed
/// with required field/type validation; descriptors are selected for
/// `linux/arm64` in index order (annotations are recorded on descriptors);
/// every blob's size and SHA-256 are verified; config architecture/os/rootfs
/// and DiffIDs are validated; layers are applied base-to-top with whiteouts,
/// metadata, symlinks and hard links. The returned image is validated against
/// `limits`. No network access is performed.
///
/// # Errors
///
/// Returns [`OciError`] for malformed/unsupported layout data, missing or
/// corrupt blobs, selection failures, layer errors, or limit violations.
pub fn import_layout(
    root: &Path,
    options: &LayoutOptions,
    limits: &Limits,
) -> Result<FilesystemImage, OciError> {
    import_layout_inner(root, options, limits, true)
}

/// Import a local OCI layout without seeding standard `/dev` entries, so
/// callers can apply explicit preloads before calling
/// [`dinoe_core::FilesystemImage::add_default_devices`].
///
/// # Errors
///
/// Returns the same validation/limit/IO errors as [`import_layout`].
pub fn import_layout_empty(
    root: &Path,
    options: &LayoutOptions,
    limits: &Limits,
) -> Result<FilesystemImage, OciError> {
    import_layout_inner(root, options, limits, false)
}

fn import_layout_inner(
    root: &Path,
    options: &LayoutOptions,
    limits: &Limits,
    add_defaults: bool,
) -> Result<FilesystemImage, OciError> {
    // Normalize away trailing separators before `symlink_metadata`: on Unix a
    // trailing slash makes lstat/stat follow a final symlink-to-directory,
    // which would bypass the real-directory check below.
    let normalized_root: PathBuf = root.components().collect();
    let root = normalized_root.as_path();
    let root_meta = fs::symlink_metadata(root).map_err(|err| {
        OciError::Layout(format!(
            "cannot inspect layout directory {}: {err}",
            root.display()
        ))
    })?;
    if !root_meta.is_dir() {
        return Err(OciError::Layout(format!(
            "layout path {} is not a directory",
            root.display()
        )));
    }
    let layout_bytes =
        read_regular_file(&root.join("oci-layout"), MAX_OCI_JSON_BYTES, "oci-layout")?;
    let layout: LayoutFile = parse_json(&layout_bytes, "oci-layout").map_err(OciError::Layout)?;
    if layout.image_layout_version != LAYOUT_VERSION {
        return Err(OciError::Layout(format!(
            "unsupported imageLayoutVersion {:?}, expected {LAYOUT_VERSION:?}",
            layout.image_layout_version
        )));
    }
    let index_bytes =
        read_regular_file(&root.join("index.json"), MAX_OCI_JSON_BYTES, "index.json")?;
    let index: ImageIndex = parse_json(&index_bytes, "index.json").map_err(OciError::Layout)?;
    index.validate("index.json")?;

    let mut reader = LayoutReader {
        root,
        descriptors: 0,
        metadata_bytes: 0,
    };
    reader.charge_metadata(index_bytes.len().saturating_add(layout_bytes.len()))?;
    let selected = select_manifest(&mut reader, &index, options.reference.as_deref())?;

    let manifest_bytes = reader.read_metadata_blob(&selected, "image manifest")?;
    let mut image = FilesystemImage::new_empty();
    apply_image_manifest(&mut reader, &manifest_bytes, &mut image, limits)?;
    if add_defaults {
        image.add_default_devices();
    }
    image.validate(limits).map_err(|err| match err {
        dinoe_core::Error::LimitExceeded(message) => OciError::LimitExceeded(message),
        other => OciError::Layer(format!("imported image is invalid: {other}")),
    })?;
    Ok(image)
}
