//! Shared bounded OCI manifest/config/layer validation and application.
//!
//! Both local layout import and registry import implement [`BlobSource`] and
//! call [`apply_image_manifest`], so content rules and error messages stay
//! identical across sources.

use dinoe_core::{FilesystemImage, Limits};
use serde::de::DeserializeOwned;

use crate::model::{
    Descriptor, ImageConfig, ImageManifest, TARGET_ARCHITECTURE, TARGET_OS, parse_layer_media_type,
    parse_sha256_digest,
};
use crate::{MAX_OCI_BLOB_BYTES, MAX_OCI_JSON_BYTES, OciError, apply_oci_layer};

/// A bounded source of OCI-descriptor-addressed blobs.
pub(crate) trait BlobSource {
    /// Read one blob after verifying its descriptor digest and size.
    fn read_blob(
        &mut self,
        descriptor: &Descriptor,
        max: usize,
        what: &str,
    ) -> Result<Vec<u8>, OciError>;

    /// Charge metadata bytes against the per-import cumulative JSON bound.
    fn charge_metadata(&mut self, bytes: usize) -> Result<(), OciError>;

    /// Read one JSON metadata blob (<= [`MAX_OCI_JSON_BYTES`]) and charge it.
    fn read_metadata_blob(
        &mut self,
        descriptor: &Descriptor,
        what: &str,
    ) -> Result<Vec<u8>, OciError> {
        let bytes = self.read_blob(descriptor, MAX_OCI_JSON_BYTES, what)?;
        self.charge_metadata(bytes.len())?;
        Ok(bytes)
    }
}

pub(crate) fn parse_json<T: DeserializeOwned>(bytes: &[u8], what: &str) -> Result<T, String> {
    serde_json::from_slice(bytes).map_err(|err| format!("malformed JSON in {what}: {err}"))
}

/// Validate an OCI image manifest and apply its config/layers to `image`.
///
/// The caller owns final default-device insertion and `FilesystemImage::validate`.
pub(crate) fn apply_image_manifest<S: BlobSource + ?Sized>(
    source: &mut S,
    manifest_bytes: &[u8],
    image: &mut FilesystemImage,
    limits: &Limits,
) -> Result<(), OciError> {
    let manifest: ImageManifest =
        parse_json(manifest_bytes, "image manifest").map_err(OciError::Manifest)?;
    if manifest.schema_version != 2 {
        return Err(OciError::Manifest(format!(
            "unsupported schemaVersion {}, expected 2",
            manifest.schema_version
        )));
    }
    if let Some(media_type) = &manifest.media_type {
        if media_type != crate::model::MEDIA_TYPE_MANIFEST {
            return Err(OciError::Manifest(format!(
                "unexpected mediaType {media_type:?}, expected {:?}",
                crate::model::MEDIA_TYPE_MANIFEST
            )));
        }
    }
    if manifest.config.media_type != crate::model::MEDIA_TYPE_CONFIG {
        return Err(OciError::Manifest(format!(
            "config mediaType {:?} is not {:?}",
            manifest.config.media_type,
            crate::model::MEDIA_TYPE_CONFIG
        )));
    }
    manifest
        .config
        .validate()
        .map_err(|err| OciError::Manifest(format!("invalid config descriptor: {err}")))?;
    if manifest.layers.len() > crate::MAX_OCI_LAYERS {
        return Err(OciError::LimitExceeded(format!(
            "image manifest has {} layers, limit is {}",
            manifest.layers.len(),
            crate::MAX_OCI_LAYERS
        )));
    }
    let mut total_layer_bytes = 0u64;
    for (index, layer) in manifest.layers.iter().enumerate() {
        layer.validate().map_err(|err| {
            OciError::Manifest(format!("invalid layer descriptor {index}: {err}"))
        })?;
        if parse_layer_media_type(&layer.media_type).is_none() {
            return Err(OciError::UnsupportedMediaType(layer.media_type.clone()));
        }
        total_layer_bytes = total_layer_bytes.checked_add(layer.size).ok_or_else(|| {
            OciError::LimitExceeded("total layer blob size overflows u64".to_string())
        })?;
        if total_layer_bytes > crate::MAX_OCI_TOTAL_LAYER_BYTES {
            return Err(OciError::LimitExceeded(format!(
                "total layer blob size {total_layer_bytes} exceeds limit {} bytes",
                crate::MAX_OCI_TOTAL_LAYER_BYTES
            )));
        }
    }
    let config_bytes = source.read_metadata_blob(&manifest.config, "image config")?;
    let config: ImageConfig =
        parse_json(&config_bytes, "image config").map_err(OciError::Config)?;
    if config.architecture != TARGET_ARCHITECTURE {
        return Err(OciError::Config(format!(
            "unsupported architecture {:?}, expected {TARGET_ARCHITECTURE:?}",
            config.architecture
        )));
    }
    if config.os != TARGET_OS {
        return Err(OciError::Config(format!(
            "unsupported os {:?}, expected {TARGET_OS:?}",
            config.os
        )));
    }
    if config.rootfs.kind != "layers" {
        return Err(OciError::Config(format!(
            "unsupported rootfs.type {:?}, expected \"layers\"",
            config.rootfs.kind
        )));
    }
    if config.rootfs.diff_ids.len() != manifest.layers.len() {
        return Err(OciError::Config(format!(
            "rootfs.diff_ids has {} entries but manifest has {} layers",
            config.rootfs.diff_ids.len(),
            manifest.layers.len()
        )));
    }
    for (index, diff_id) in config.rootfs.diff_ids.iter().enumerate() {
        parse_sha256_digest(diff_id)
            .map_err(|err| OciError::Config(format!("invalid rootfs.diff_ids[{index}]: {err}")))?;
    }
    for (index, (layer, diff_id)) in manifest
        .layers
        .iter()
        .zip(config.rootfs.diff_ids.iter())
        .enumerate()
    {
        let blob = source.read_blob(layer, MAX_OCI_BLOB_BYTES, &format!("layer {index}"))?;
        apply_oci_layer(image, &layer.media_type, &blob, diff_id, limits).map_err(
            |err| match err {
                OciError::Layer(message) => OciError::Layer(format!("layer {index}: {message}")),
                other => other,
            },
        )?;
    }
    Ok(())
}
