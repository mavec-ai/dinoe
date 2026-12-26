//! Daemonless named-sandbox store and control plane.
//!
//! This crate owns host-side persistence only: the guest engine in
//! `dinoe-core` remains free of host filesystem access. Store operations are
//! atomic where practical, strictly validate names/manifests/images, and share
//! their on-disk layout with the TypeScript SDK control-plane module.

#![forbid(unsafe_code)]

mod fsutil;
mod hostfs;
mod image;
mod store;

use std::fmt;
use std::path::PathBuf;

use serde::Serialize;
use thiserror::Error;

pub use hostfs::{
    HostTree, apply_image_extras, apply_image_extras_with_devices, apply_image_extras_with_modes,
    build_image, build_image_with_modes, build_image_with_modes_and_devices, collect_rootfs,
};
pub use image::{CachedImage, ImageInfo, ImageProvenance, ImageSource, ImageStore};
pub use store::SandboxStore;

/// Maximum size of a sandbox manifest (`meta.json`).
pub const MAX_MANIFEST_BYTES: usize = 64 * 1024;
/// Current manifest format version.
pub const MANIFEST_FORMAT: u32 = 2;
/// Maximum supplementary groups accepted by a configured sandbox identity.
pub const MAX_SUPPLEMENTARY_GROUPS: usize = dinoe_core::MAX_SUPPLEMENTARY_GROUPS;
/// Maximum length of sandbox and snapshot names.
pub const MAX_NAME_LEN: usize = 64;
/// Bounded template execution budget used by CLI defaults, MCP cap/default and
/// TypeScript store default. Core/SDK defaults stay 10,000,000.
pub const TEMPLATE_DEFAULT_STEP_LIMIT: u64 = 500_000_000;
/// Directory under the store root holding named sandboxes.
pub const SANDBOXES_DIR: &str = "sandboxes";
/// Manifest file name inside each sandbox directory.
pub const MANIFEST_FILE: &str = "meta.json";
/// Current filesystem image file name.
pub const IMAGE_FILE: &str = "fs.dinoefs";
/// Snapshot directory name inside each sandbox directory.
pub const SNAPSHOTS_DIR: &str = "snapshots";
/// Detached live-session snapshot file name inside each sandbox directory.
pub const SESSION_FILE: &str = "session.dinoesnap";
/// Maximum bounded size of a detached live-session snapshot file.
///
/// Legacy raw v17 snapshots remain bounded by this raw payload limit; wrapped
/// session artifacts may additionally carry the bounded envelope overhead (see
/// [`MAX_SESSION_ARTIFACT_BYTES`]).
pub const MAX_SESSION_SNAPSHOT_BYTES: usize = 384 * 1024 * 1024;
/// Maximum bounded size of a detached live-session `.dinoesnap` artifact file.
pub const MAX_SESSION_ARTIFACT_BYTES: usize = dinoe_artifact::MAX_ARTIFACT_BYTES;
/// Directory under the store root holding cached images.
pub const IMAGES_DIR: &str = "images";
/// Image reference index file name inside the image store directory.
pub const IMAGE_REFS_FILE: &str = "refs.json";
/// Content-addressed manifest directory relative to the image store directory.
pub const IMAGE_MANIFEST_DIR: &str = "manifests/sha256";
/// Content-addressed filesystem blob directory relative to the image store directory.
pub const IMAGE_BLOB_DIR: &str = "blobs/sha256";
/// Current image manifest/index format version.
pub const IMAGE_FORMAT: u32 = 1;
/// Architecture string recorded in image manifests.
pub const IMAGE_ARCHITECTURE: &str = "linux/arm64";
/// Maximum number of cached image references in one index.
pub const MAX_IMAGE_REFS: usize = 1024;
/// Maximum size of `images/refs.json`.
pub const MAX_IMAGE_REFS_BYTES: usize = 512 * 1024;
/// Maximum size of one content-addressed image manifest.
pub const MAX_IMAGE_MANIFEST_BYTES: usize = 16 * 1024;
/// Maximum size of operator-supplied image license provenance.
pub const MAX_IMAGE_LICENSE_BYTES: usize = 256;
/// Maximum size of an operator-supplied layout provenance reference.
pub const MAX_IMAGE_PROVENANCE_REFERENCE_BYTES: usize = 1024;

/// Kind of name being validated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameKind {
    /// Sandbox name.
    Sandbox,
    /// Snapshot name.
    Snapshot,
}

impl fmt::Display for NameKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sandbox => f.write_str("sandbox"),
            Self::Snapshot => f.write_str("snapshot"),
        }
    }
}

/// Validate a sandbox or snapshot name: 1–64 lowercase ASCII letters, digits,
/// `-` or `_`, starting with a letter or digit. This is safe as a host path
/// component on case-insensitive filesystems and cannot traverse directories.
///
/// # Errors
///
/// Returns [`ControlError::InvalidName`] when the name violates the rule.
pub fn validate_name(kind: NameKind, name: &str) -> Result<(), ControlError> {
    let bytes = name.as_bytes();
    let valid_first = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    let valid_rest = |b: u8| valid_first(b) || b == b'-' || b == b'_';
    if bytes.is_empty()
        || bytes.len() > MAX_NAME_LEN
        || !valid_first(bytes[0])
        || !bytes[1..].iter().all(|b| valid_rest(*b))
    {
        return Err(ControlError::InvalidName {
            kind,
            name: name.to_string(),
        });
    }
    Ok(())
}

/// Errors returned by store and control-plane operations.
#[derive(Debug, Error)]
pub enum ControlError {
    /// Sandbox or snapshot name failed validation.
    #[error(
        "invalid {kind} name {name:?}: expected 1-64 lowercase ASCII letters, digits, '-' or '_', starting with a letter or digit"
    )]
    InvalidName {
        /// Which name kind was invalid.
        kind: NameKind,
        /// Rejected name.
        name: String,
    },
    /// A sandbox with this name already exists.
    #[error("sandbox {0:?} already exists")]
    AlreadyExists(String),
    /// Sandbox does not exist.
    #[error("sandbox {0:?} not found")]
    NotFound(String),
    /// Sandbox has a detached live session snapshot; attach or remove it first.
    #[error(
        "sandbox {0:?} has a detached session that must be resumed or removed before this operation"
    )]
    SessionActive(String),
    /// Sandbox does not have a detached live session snapshot.
    #[error("sandbox {0:?} has no detached live session")]
    NoLiveSession(String),
    /// Live snapshot artifact is malformed, incompatible, or cannot be
    /// imported into a named sandbox.
    #[error("invalid live snapshot artifact: {0}")]
    InvalidArtifact(String),
    /// Snapshot already exists.
    #[error("snapshot {snapshot:?} already exists in sandbox {sandbox:?}")]
    SnapshotExists {
        /// Sandbox name.
        sandbox: String,
        /// Snapshot name.
        snapshot: String,
    },
    /// Requested snapshot does not exist.
    #[error("snapshot {snapshot:?} not found in sandbox {sandbox:?}")]
    SnapshotNotFound {
        /// Sandbox name.
        sandbox: String,
        /// Snapshot name.
        snapshot: String,
    },
    /// A sandbox manifest is missing or malformed.
    #[error("invalid sandbox manifest for {sandbox:?}: {message}")]
    InvalidManifest {
        /// Sandbox name.
        sandbox: String,
        /// Why the manifest is invalid.
        message: String,
    },
    /// Configured sandbox identity is invalid (for example too many groups).
    #[error("invalid identity: {0}")]
    InvalidIdentity(String),
    /// Stored filesystem data is missing or malformed.
    #[error("invalid filesystem image in sandbox {sandbox:?}: {message}")]
    CorruptImage {
        /// Sandbox name.
        sandbox: String,
        /// Why the image is invalid.
        message: String,
    },
    /// Store structure contains an unexpected entry.
    #[error("corrupt store: {0}")]
    CorruptStore(String),
    /// Guest program path was not a readable regular file in the sandbox.
    #[error("guest program {path:?} not found or not a regular file in sandbox {sandbox:?}")]
    ProgramNotFound {
        /// Sandbox name.
        sandbox: String,
        /// Requested guest path.
        path: String,
    },
    /// Cached image reference was not found.
    #[error("image {0:?} not found in cache")]
    ImageNotFound(String),
    /// Image reference failed OCI validation or local-source pin rules.
    #[error("invalid image reference {reference:?}: {message}")]
    InvalidImageReference {
        /// Rejected reference.
        reference: String,
        /// Why the reference is invalid.
        message: String,
    },
    /// Image provenance metadata is invalid.
    #[error("invalid image metadata: {0}")]
    InvalidImageMetadata(String),
    /// A digest-pinned image reference would change its manifest mapping.
    #[error(
        "digest-pinned image {reference:?} already resolves to {existing}, refusing to replace with {incoming}"
    )]
    ImagePinConflict {
        /// Canonical digest-pinned reference.
        reference: String,
        /// Existing manifest digest.
        existing: String,
        /// Incoming manifest digest.
        incoming: String,
    },
    /// Image store files, indexes, manifests or blobs are malformed or unsafe.
    #[error("corrupt image store: {0}")]
    CorruptImageStore(String),
    /// Configured sandbox limits were exceeded.
    #[error("limit exceeded: {0}")]
    LimitExceeded(String),
    /// Host filesystem error while accessing a caller-supplied path.
    #[error("cannot {action} {}: {source}", path.display())]
    HostIo {
        /// Action description (for example `read rootfs dir`).
        action: &'static str,
        /// Host path.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// Host rootfs entry is unsupported or malformed.
    #[error("host path {}: {message}", path.display())]
    HostEntry {
        /// Host path.
        path: PathBuf,
        /// Validation message.
        message: String,
    },
    /// Store filesystem error.
    #[error("store I/O error at {}: {source}", path.display())]
    StoreIo {
        /// Store path involved.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// Engine error (invalid ELF, limits, arguments, ...).
    #[error(transparent)]
    Core(#[from] dinoe_core::Error),
}

/// Summary of a named sandbox. JSON serialization encodes `seed` as a decimal
/// string so it round-trips across JavaScript's 2^53 integer boundary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SandboxInfo {
    /// Sandbox name.
    pub name: String,
    /// Deterministic RNG seed stored in the manifest.
    #[serde(serialize_with = "serialize_seed")]
    pub seed: u64,
    /// Sorted snapshot names.
    pub snapshots: Vec<String>,
}

fn serialize_seed<S>(seed: &u64, serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    serializer.serialize_str(&seed.to_string())
}

/// Options for one `exec` invocation. Per-call `seed` overrides the stored
/// sandbox seed for that invocation only; host/config failures leave state
/// unchanged, while any terminal guest `RunStatus` persists filesystem writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecOptions {
    /// Arguments after argv[0].
    pub args: Vec<String>,
    /// Environment entries (`KEY`, `VALUE`).
    pub env: Vec<(String, String)>,
    /// Guest standard input bytes.
    pub stdin: Vec<u8>,
    /// Optional per-call RNG seed override.
    pub seed: Option<u64>,
    /// Instruction budget for the run.
    pub max_steps: u64,
    /// Optional per-call captured output budget override.
    pub max_output_bytes: Option<usize>,
}

impl Default for ExecOptions {
    fn default() -> Self {
        Self {
            args: Vec::new(),
            env: Vec::new(),
            stdin: Vec::new(),
            seed: None,
            max_steps: dinoe_core::DEFAULT_STEP_LIMIT,
            max_output_bytes: None,
        }
    }
}

/// Initial guest identity persisted in a sandbox manifest (format 2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxIdentity {
    /// Real/effective/saved/filesystem user ID applied to the initial task.
    pub uid: u32,
    /// Real/effective/saved/filesystem group ID applied to the initial task.
    pub gid: u32,
    /// Supplementary group IDs (bounded by [`MAX_SUPPLEMENTARY_GROUPS`]).
    pub groups: Vec<u32>,
}

impl Default for SandboxIdentity {
    fn default() -> Self {
        Self {
            uid: dinoe_core::GUEST_UID as u32,
            gid: dinoe_core::GUEST_GID as u32,
            groups: Vec::new(),
        }
    }
}

impl SandboxIdentity {
    /// Construct an identity (validate with [`SandboxIdentity::validate`]).
    #[must_use]
    pub fn new(uid: u32, gid: u32, groups: Vec<u32>) -> Self {
        Self { uid, gid, groups }
    }

    /// Validate the supplementary group bound.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidIdentity`] when too many groups are set.
    pub fn validate(&self) -> Result<(), ControlError> {
        if self.groups.len() > MAX_SUPPLEMENTARY_GROUPS {
            return Err(ControlError::InvalidIdentity(format!(
                "supplementary group count exceeds maximum of {MAX_SUPPLEMENTARY_GROUPS}"
            )));
        }
        if self.groups.contains(&u32::MAX) {
            return Err(ControlError::InvalidIdentity(
                "supplementary group IDs must be between 0 and 4294967294".to_string(),
            ));
        }
        Ok(())
    }

    /// Convert a validated identity into engine credentials.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidIdentity`] when the identity is invalid.
    pub fn to_credentials(&self) -> Result<dinoe_core::Credentials, ControlError> {
        self.validate()?;
        Ok(dinoe_core::Credentials::new(
            self.uid,
            self.gid,
            self.groups.clone(),
        ))
    }
}

/// Optional per-exec identity overrides; omitted fields use the stored
/// manifest identity. Supplying `groups` replaces the stored list entirely.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IdentityOverrides {
    /// Override user ID.
    pub uid: Option<u32>,
    /// Override group ID.
    pub gid: Option<u32>,
    /// Replace supplementary groups.
    pub groups: Option<Vec<u32>>,
}

impl IdentityOverrides {
    /// Apply overrides to a base identity and validate the result.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidIdentity`] when too many groups result.
    pub fn apply(&self, base: &SandboxIdentity) -> Result<SandboxIdentity, ControlError> {
        let identity = SandboxIdentity {
            uid: self.uid.unwrap_or(base.uid),
            gid: self.gid.unwrap_or(base.gid),
            groups: self.groups.clone().unwrap_or_else(|| base.groups.clone()),
        };
        identity.validate()?;
        Ok(identity)
    }
}
