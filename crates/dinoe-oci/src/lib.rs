//! Bounded OCI image import and layer application into DINOEFS.
//!
//! This crate is the shared Rust/WASM OCI engine: it verifies content
//! digests/DiffIDs, decompresses bounded tar layers, applies OCI whiteouts and
//! metadata/hard links to [`dinoe_core::FilesystemImage`], and (with the
//! default `layout`/`registry` features) imports a local OCI image layout or a
//! policy-gated pull-only OCI Distribution image. Registry networking is
//! provided only by an explicit [`RegistryTransport`] implementation (the
//! optional `ureq` feature supplies the native rustls transport); the WASM
//! build keeps those features disabled and imports nothing.

#![forbid(unsafe_code)]

#[cfg(any(feature = "layout", feature = "registry"))]
mod importer;
pub mod layer;
#[cfg(feature = "layout")]
pub mod layout;
pub mod model;
#[cfg(feature = "registry")]
pub mod reference;
#[cfg(feature = "registry")]
pub mod registry;

use thiserror::Error;

pub use layer::{apply_layer, apply_oci_layer};
#[cfg(feature = "layout")]
pub use layout::{LayoutOptions, import_layout, import_layout_empty};
#[cfg(feature = "registry")]
pub use reference::ImageReference;
#[cfg(feature = "registry")]
pub use registry::{
    RegistryPolicy, RegistryRequest, RegistryResponse, RegistryTransport, RegistryTransportError,
    import_registry, import_registry_empty,
};
#[cfg(feature = "ureq")]
mod ureq_transport;
#[cfg(feature = "ureq")]
pub use ureq_transport::UreqTransport;

/// Maximum size of an OCI JSON metadata document (oci-layout/index/manifest/config).
pub const MAX_OCI_JSON_BYTES: usize = 4 * 1024 * 1024;
/// Maximum size of a compressed OCI layer blob read from a layout or WASM ABI.
pub const MAX_OCI_BLOB_BYTES: usize = 64 * 1024 * 1024;
/// Maximum size of a decompressed OCI layer tar stream.
pub const MAX_OCI_LAYER_BYTES: usize = 64 * 1024 * 1024;
/// Hard structural cap on tar entries (including whiteout markers) in one layer.
pub const MAX_OCI_TAR_ENTRIES: usize = 65_536;
/// Maximum nested image-index depth below `index.json`.
pub const MAX_OCI_INDEX_DEPTH: usize = 8;
/// Maximum number of index descriptors examined during one import.
pub const MAX_OCI_DESCRIPTORS: usize = 4_096;
/// Maximum zstd window size accepted for a layer frame.
pub const MAX_ZSTD_WINDOW_BYTES: u64 = 32 * 1024 * 1024;
/// Maximum number of layers accepted in one image manifest.
pub const MAX_OCI_LAYERS: usize = 256;
/// Maximum cumulative compressed layer blob bytes declared by one manifest.
pub const MAX_OCI_TOTAL_LAYER_BYTES: u64 = 256 * 1024 * 1024;
/// Maximum cumulative JSON metadata bytes read during one layout import.
pub const MAX_OCI_INDEX_TOTAL_BYTES: usize = 64 * 1024 * 1024;
/// Maximum accepted bytes of an OCI image reference string.
pub const MAX_OCI_REFERENCE_BYTES: usize = 1024;

/// Errors returned by OCI layout import and layer application.
#[derive(Debug, Error)]
pub enum OciError {
    /// The local OCI image layout or one of its JSON documents is malformed.
    #[error("invalid OCI layout: {0}")]
    Layout(String),
    /// The selected image manifest is malformed or unsupported.
    #[error("invalid OCI manifest: {0}")]
    Manifest(String),
    /// The selected image configuration is malformed or incompatible.
    #[error("invalid OCI config: {0}")]
    Config(String),
    /// A layer archive, whiteout, entry, or diff_id is malformed.
    #[error("invalid OCI layer: {0}")]
    Layer(String),
    /// A media type is not supported by Dinoe.
    #[error("unsupported OCI media type: {0}")]
    UnsupportedMediaType(String),
    /// A configured resource bound was exceeded.
    #[error("OCI limit exceeded: {0}")]
    LimitExceeded(String),
    /// An OCI image reference is malformed or unsupported.
    #[error("invalid OCI image reference: {0}")]
    Reference(String),
    /// An explicit registry network policy rejected an operation.
    #[error("OCI registry policy: {0}")]
    Policy(String),
    /// A registry pull protocol/transport failure.
    #[error("OCI registry pull failed: {0}")]
    Registry(String),
    /// Underlying filesystem image error.
    #[error(transparent)]
    Core(#[from] dinoe_core::Error),
}
