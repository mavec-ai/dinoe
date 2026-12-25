//! OCI JSON models, digest helpers, media types and platform selection rules.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::OciError;

/// OCI image index media type.
pub const MEDIA_TYPE_INDEX: &str = "application/vnd.oci.image.index.v1+json";
/// OCI image manifest media type.
pub const MEDIA_TYPE_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
/// OCI image config media type.
pub const MEDIA_TYPE_CONFIG: &str = "application/vnd.oci.image.config.v1+json";
/// Reference annotation used by `index.json`.
pub const REF_NAME_ANNOTATION: &str = "org.opencontainers.image.ref.name";
/// Target Linux architecture (AArch64).
pub const TARGET_ARCHITECTURE: &str = "arm64";
/// Target operating system.
pub const TARGET_OS: &str = "linux";

const LAYER_MEDIA_TYPES: [(&str, LayerCompression); 6] = [
    (
        "application/vnd.oci.image.layer.v1.tar",
        LayerCompression::Tar,
    ),
    (
        "application/vnd.oci.image.layer.v1.tar+gzip",
        LayerCompression::Gzip,
    ),
    (
        "application/vnd.oci.image.layer.v1.tar+zstd",
        LayerCompression::Zstd,
    ),
    (
        "application/vnd.oci.image.layer.nondistributable.v1.tar",
        LayerCompression::Tar,
    ),
    (
        "application/vnd.oci.image.layer.nondistributable.v1.tar+gzip",
        LayerCompression::Gzip,
    ),
    (
        "application/vnd.oci.image.layer.nondistributable.v1.tar+zstd",
        LayerCompression::Zstd,
    ),
];

/// Compression/encoding of an OCI filesystem layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayerCompression {
    /// Uncompressed tar.
    Tar,
    /// Gzip-compressed tar (possibly multiple members).
    Gzip,
    /// Zstd-compressed tar (one or more concatenated frames).
    Zstd,
}

/// Parse a supported OCI layer media type.
#[must_use]
pub fn parse_layer_media_type(media_type: &str) -> Option<LayerCompression> {
    LAYER_MEDIA_TYPES
        .iter()
        .find_map(|(name, compression)| (*name == media_type).then_some(*compression))
}

/// Validate a `sha256:<64 lowercase hex>` digest and return the hex portion.
///
/// # Errors
///
/// Returns [`OciError::Layout`] for other algorithms or malformed hex.
pub fn parse_sha256_digest(digest: &str) -> Result<&str, OciError> {
    let Some(hex) = digest.strip_prefix("sha256:") else {
        return Err(OciError::Layout(format!(
            "unsupported digest algorithm in {digest:?} (only sha256 is supported)"
        )));
    };
    if hex.len() != 64
        || !hex
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(OciError::Layout(format!(
            "invalid sha256 digest {digest:?}: expected 64 lowercase hex digits"
        )));
    }
    Ok(hex)
}

/// Compute lowercase hexadecimal SHA-256 of `data`.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(64);
    for byte in digest {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// The required `oci-layout` JSON document.
#[derive(Debug, Clone, Deserialize)]
pub struct LayoutFile {
    /// Layout version string (must be `"1.0.0"`).
    #[serde(rename = "imageLayoutVersion")]
    pub image_layout_version: String,
}

/// OCI content descriptor (unknown extra fields are ignored).
#[derive(Debug, Clone, Deserialize)]
pub struct Descriptor {
    /// Content media type.
    #[serde(rename = "mediaType")]
    pub media_type: String,
    /// Content digest (`sha256:<64 lowercase hex>`).
    pub digest: String,
    /// Uncompressed/content byte size.
    pub size: u64,
    /// Optional reference/metadata annotations.
    #[serde(default)]
    pub annotations: Option<BTreeMap<String, String>>,
    /// Optional platform for index manifest descriptors.
    #[serde(default)]
    pub platform: Option<Platform>,
}

/// Optional platform descriptor in an image index.
#[derive(Debug, Clone, Deserialize)]
pub struct Platform {
    /// CPU architecture (for example `arm64`).
    pub architecture: String,
    /// Operating system (for example `linux`).
    pub os: String,
    /// Optional architecture variant (for example `v8`).
    #[serde(default)]
    pub variant: Option<String>,
}

impl Descriptor {
    /// Validate the descriptor digest grammar.
    ///
    /// # Errors
    ///
    /// Returns an error for unsupported algorithms or malformed digests.
    pub fn validate(&self) -> Result<(), OciError> {
        parse_sha256_digest(&self.digest)?;
        Ok(())
    }

    /// True when this descriptor can run on Dinoe's `linux/arm64` (v8) engine.
    #[must_use]
    pub fn platform_matches(&self) -> bool {
        match &self.platform {
            None => true,
            Some(platform) => {
                platform.os == TARGET_OS
                    && platform.architecture == TARGET_ARCHITECTURE
                    && match &platform.variant {
                        None => true,
                        Some(variant) => variant == "v8",
                    }
            }
        }
    }

    /// The `org.opencontainers.image.ref.name` annotation, if present.
    #[must_use]
    pub fn ref_name(&self) -> Option<&str> {
        self.annotations
            .as_ref()
            .and_then(|annotations| annotations.get(REF_NAME_ANNOTATION))
            .map(String::as_str)
    }
}

/// OCI image index (`index.json` or nested index blob).
#[derive(Debug, Clone, Deserialize)]
pub struct ImageIndex {
    /// Schema version (must be `2`).
    #[serde(rename = "schemaVersion")]
    pub schema_version: u32,
    /// Optional index media type.
    #[serde(rename = "mediaType", default)]
    pub media_type: Option<String>,
    /// Manifest/index descriptors in order.
    pub manifests: Vec<Descriptor>,
    /// Optional annotations (validated string map; ignored by import).
    #[serde(default)]
    pub annotations: Option<BTreeMap<String, String>>,
}

impl ImageIndex {
    /// Validate required index envelope fields and descriptors.
    ///
    /// # Errors
    ///
    /// Returns [`OciError::Layout`] for malformed/unsupported fields.
    pub fn validate(&self, what: &str) -> Result<(), OciError> {
        if self.schema_version != 2 {
            return Err(OciError::Layout(format!(
                "{what} has unsupported schemaVersion {}, expected 2",
                self.schema_version
            )));
        }
        if let Some(media_type) = &self.media_type {
            if media_type != MEDIA_TYPE_INDEX {
                return Err(OciError::Layout(format!(
                    "{what} has unexpected mediaType {media_type:?}, expected {MEDIA_TYPE_INDEX:?}"
                )));
            }
        }
        for descriptor in &self.manifests {
            descriptor
                .validate()
                .map_err(|err| OciError::Layout(format!("{what} has invalid descriptor: {err}")))?;
        }
        Ok(())
    }
}

/// OCI image manifest.
#[derive(Debug, Clone, Deserialize)]
pub struct ImageManifest {
    /// Schema version (must be `2`).
    #[serde(rename = "schemaVersion")]
    pub schema_version: u32,
    /// Optional manifest media type.
    #[serde(rename = "mediaType", default)]
    pub media_type: Option<String>,
    /// Image configuration descriptor.
    pub config: Descriptor,
    /// Ordered layer descriptors (base to top).
    pub layers: Vec<Descriptor>,
    /// Optional annotations (validated string map; ignored by import).
    #[serde(default)]
    pub annotations: Option<BTreeMap<String, String>>,
}

/// OCI image configuration document's required envelope.
#[derive(Debug, Clone, Deserialize)]
pub struct ImageConfig {
    /// CPU architecture (must be `arm64`).
    pub architecture: String,
    /// Operating system (must be `linux`).
    pub os: String,
    /// Root filesystem layer metadata.
    pub rootfs: RootFs,
}

/// `rootfs` object in the OCI image configuration.
#[derive(Debug, Clone, Deserialize)]
pub struct RootFs {
    /// Rootfs type (must be `layers`).
    #[serde(rename = "type")]
    pub kind: String,
    /// Uncompressed layer DiffIDs in order.
    pub diff_ids: Vec<String>,
}
