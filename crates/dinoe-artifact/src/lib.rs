//! Versioned `.dinoesnap` live-machine artifact codec.
//!
//! An artifact is a deterministic binary envelope around an exact core
//! snapshot v17 blob: a `DINOSNAP` header, canonical compact JSON manifest,
//! raw snapshot payload, and a SHA-256 trailer over all preceding bytes.
//! Artifacts are unauthenticated trusted-local blobs; the digest detects
//! corruption and structural checks reject malformed input, but neither
//! authenticates origin.

#![forbid(unsafe_code)]

use dinoe_core::{Error, SNAPSHOT_MAGIC, SNAPSHOT_VERSION, Sandbox};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Artifact envelope magic bytes (`DINOSNAP`), distinct from raw snapshot magic.
pub const ARTIFACT_MAGIC: &[u8; 8] = b"DINOSNAP";
/// Artifact envelope format version.
pub const ARTIFACT_FORMAT_VERSION: u16 = 1;
/// Maximum canonical manifest length in bytes (64 KiB).
pub const MAX_MANIFEST_BYTES: usize = 64 * 1024;
/// Maximum raw core snapshot payload length in bytes (384 MiB).
pub const MAX_SNAPSHOT_BYTES: usize = 384 * 1024 * 1024;
/// Fixed envelope overhead: header (24) + maximum manifest (64 KiB) + trailer (32).
pub const ARTIFACT_OVERHEAD_BYTES: usize = 24 + MAX_MANIFEST_BYTES + 32;
/// Maximum complete artifact length in bytes.
pub const MAX_ARTIFACT_BYTES: usize = MAX_SNAPSHOT_BYTES + ARTIFACT_OVERHEAD_BYTES;

const HEADER_LEN: usize = 24;
const TRAILER_LEN: usize = 32;
const MIN_ARTIFACT_BYTES: usize = HEADER_LEN + TRAILER_LEN;
const MIN_SNAPSHOT_PREFIX_BYTES: usize = 8 + 2;

/// Kind of live state stored in an artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ArtifactKind {
    /// A complete live machine snapshot that restores to a runnable sandbox.
    LiveMachine,
}

/// Canonical artifact manifest.
///
/// Serialization order and field names are part of format version 1:
/// `{"format":1,"kind":"live-machine","snapshotVersion":17,"snapshotBytes":N}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ArtifactManifest {
    /// Artifact envelope format version.
    pub format: u16,
    /// Artifact payload kind.
    pub kind: ArtifactKind,
    /// Raw core snapshot wire version.
    pub snapshot_version: u16,
    /// Raw core snapshot payload length in bytes.
    pub snapshot_bytes: u64,
}

/// Validated metadata extracted from an artifact envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactInfo {
    /// Parsed canonical manifest.
    pub manifest: ArtifactManifest,
    /// Total artifact length in bytes, including header and SHA-256 trailer.
    pub artifact_bytes: usize,
    /// SHA-256 digest stored in the trailer over all preceding artifact bytes.
    pub sha256: [u8; 32],
}

/// Errors returned when encoding, inspecting, validating, or restoring artifacts.
#[derive(Debug, Error)]
pub enum ArtifactError {
    /// The artifact or its snapshot payload exceeds a format size limit.
    #[error("artifact exceeds maximum size")]
    TooLarge,
    /// The artifact ends before its declared header, manifest, payload, or trailer.
    #[error("artifact is truncated")]
    Truncated,
    /// The artifact contains bytes after its declared payload and trailer.
    #[error("artifact has trailing bytes")]
    TrailingBytes,
    /// The artifact magic bytes are not `DINOSNAP`.
    #[error("artifact magic must be DINOSNAP")]
    BadMagic,
    /// The artifact or manifest uses an unsupported format version.
    #[error("unsupported artifact format version {0}")]
    UnsupportedFormat(u16),
    /// The artifact envelope sets reserved flag bits.
    #[error("unsupported artifact flags {0}")]
    UnsupportedFlags(u16),
    /// The declared manifest length is zero or exceeds [`MAX_MANIFEST_BYTES`].
    #[error("invalid artifact manifest length {0}")]
    InvalidManifestLength(u32),
    /// The manifest is malformed, non-canonical, or inconsistent with the artifact.
    #[error("invalid artifact manifest: {0}")]
    InvalidManifest(String),
    /// The declared snapshot length is zero or exceeds [`MAX_SNAPSHOT_BYTES`].
    #[error("invalid artifact snapshot length {0}")]
    InvalidSnapshotLength(u64),
    /// The SHA-256 trailer does not match the preceding artifact bytes.
    #[error("artifact SHA-256 integrity check failed")]
    Integrity,
    /// The snapshot version in the manifest or payload is unsupported.
    #[error("unsupported snapshot version {found}, expected {expected}")]
    SnapshotVersion {
        /// Version found in the manifest or snapshot payload header.
        found: u16,
        /// Version supported by this codec.
        expected: u16,
    },
    /// Core snapshot serialization or restoration failed.
    #[error(transparent)]
    Snapshot(#[from] Error),
}

/// Encode a live sandbox as a deterministic `.dinoesnap` artifact.
///
/// # Errors
///
/// Returns [`ArtifactError::TooLarge`] when the raw snapshot exceeds
/// [`MAX_SNAPSHOT_BYTES`], or [`ArtifactError::Snapshot`] when the sandbox
/// cannot be snapshotted (for example, because it contains live network state).
pub fn encode(sandbox: &Sandbox) -> Result<Vec<u8>, ArtifactError> {
    let payload = sandbox.snapshot().map_err(|err| match err {
        Error::Snapshot(message)
            if message.contains("network") && !message.contains("live network") =>
        {
            ArtifactError::Snapshot(Error::Snapshot(format!("live network state: {message}")))
        }
        other => ArtifactError::Snapshot(other),
    })?;
    if payload.len() > MAX_SNAPSHOT_BYTES {
        return Err(ArtifactError::TooLarge);
    }
    let manifest = ArtifactManifest {
        format: ARTIFACT_FORMAT_VERSION,
        kind: ArtifactKind::LiveMachine,
        snapshot_version: SNAPSHOT_VERSION,
        snapshot_bytes: payload.len() as u64,
    };
    let manifest_bytes = serde_json::to_vec(&manifest)
        .map_err(|err| ArtifactError::InvalidManifest(err.to_string()))?;
    if manifest_bytes.len() > MAX_MANIFEST_BYTES {
        return Err(ArtifactError::TooLarge);
    }
    let manifest_len = u32::try_from(manifest_bytes.len()).map_err(|_| ArtifactError::TooLarge)?;
    let snapshot_len = u64::try_from(payload.len()).map_err(|_| ArtifactError::TooLarge)?;
    let total_len = HEADER_LEN
        .checked_add(manifest_bytes.len())
        .and_then(|len| len.checked_add(payload.len()))
        .and_then(|len| len.checked_add(TRAILER_LEN))
        .ok_or(ArtifactError::TooLarge)?;
    if total_len > MAX_ARTIFACT_BYTES {
        return Err(ArtifactError::TooLarge);
    }

    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(ARTIFACT_MAGIC);
    out.extend_from_slice(&ARTIFACT_FORMAT_VERSION.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&manifest_len.to_le_bytes());
    out.extend_from_slice(&snapshot_len.to_le_bytes());
    out.extend_from_slice(&manifest_bytes);
    out.extend_from_slice(&payload);
    let digest = sha256(&out);
    out.extend_from_slice(&digest);
    Ok(out)
}

/// Validate the artifact envelope and integrity trailer without restoring.
///
/// # Errors
///
/// Returns a typed [`ArtifactError`] for malformed, truncated, trailing,
/// non-canonical, unsupported, or corrupt artifacts.
pub fn inspect(bytes: &[u8]) -> Result<ArtifactInfo, ArtifactError> {
    decode(bytes).map(|(info, _)| info)
}

/// Validate the artifact envelope and fully restore it to check core state.
///
/// # Errors
///
/// Returns the same envelope errors as [`inspect`], plus
/// [`ArtifactError::Snapshot`] when core restoration rejects the payload.
pub fn validate(bytes: &[u8]) -> Result<ArtifactInfo, ArtifactError> {
    let (info, payload) = decode(bytes)?;
    Sandbox::restore(payload)?;
    Ok(info)
}

/// Restore a [`Sandbox`] from a `.dinoesnap` artifact.
///
/// # Errors
///
/// Returns the same envelope errors as [`inspect`], plus
/// [`ArtifactError::Snapshot`] when core restoration rejects the payload.
pub fn restore(bytes: &[u8]) -> Result<Sandbox, ArtifactError> {
    let (_, payload) = decode(bytes)?;
    Sandbox::restore(payload).map_err(ArtifactError::Snapshot)
}

fn decode(bytes: &[u8]) -> Result<(ArtifactInfo, &[u8]), ArtifactError> {
    let total_len = bytes.len();
    if total_len < MIN_ARTIFACT_BYTES {
        return Err(ArtifactError::Truncated);
    }
    if total_len > MAX_ARTIFACT_BYTES {
        return Err(ArtifactError::TooLarge);
    }
    if &bytes[..ARTIFACT_MAGIC.len()] != ARTIFACT_MAGIC {
        return Err(ArtifactError::BadMagic);
    }
    let format = u16::from_le_bytes([bytes[8], bytes[9]]);
    if format != ARTIFACT_FORMAT_VERSION {
        return Err(ArtifactError::UnsupportedFormat(format));
    }
    let flags = u16::from_le_bytes([bytes[10], bytes[11]]);
    if flags != 0 {
        return Err(ArtifactError::UnsupportedFlags(flags));
    }
    let declared_manifest_len = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
    if declared_manifest_len == 0 || declared_manifest_len > MAX_MANIFEST_BYTES as u32 {
        return Err(ArtifactError::InvalidManifestLength(declared_manifest_len));
    }
    let declared_snapshot_len = u64::from_le_bytes([
        bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
    ]);
    if declared_snapshot_len == 0 || declared_snapshot_len > MAX_SNAPSHOT_BYTES as u64 {
        return Err(ArtifactError::InvalidSnapshotLength(declared_snapshot_len));
    }

    let manifest_len = usize::try_from(declared_manifest_len)
        .map_err(|_| ArtifactError::InvalidManifestLength(declared_manifest_len))?;
    let snapshot_len = usize::try_from(declared_snapshot_len)
        .map_err(|_| ArtifactError::InvalidSnapshotLength(declared_snapshot_len))?;
    let expected_len = HEADER_LEN
        .checked_add(manifest_len)
        .and_then(|len| len.checked_add(snapshot_len))
        .and_then(|len| len.checked_add(TRAILER_LEN))
        .ok_or(ArtifactError::TooLarge)?;
    if total_len < expected_len {
        return Err(ArtifactError::Truncated);
    }
    if total_len > expected_len {
        return Err(ArtifactError::TrailingBytes);
    }

    let trailer_start = total_len - TRAILER_LEN;
    let computed = sha256(&bytes[..trailer_start]);
    if bytes[trailer_start..] != computed[..] {
        return Err(ArtifactError::Integrity);
    }

    let manifest_end = HEADER_LEN + manifest_len;
    let manifest_bytes = &bytes[HEADER_LEN..manifest_end];
    let payload = &bytes[manifest_end..trailer_start];
    let manifest: ArtifactManifest = serde_json::from_slice(manifest_bytes)
        .map_err(|err| ArtifactError::InvalidManifest(err.to_string()))?;
    let canonical = serde_json::to_vec(&manifest)
        .map_err(|err| ArtifactError::InvalidManifest(err.to_string()))?;
    if canonical.as_slice() != manifest_bytes {
        return Err(ArtifactError::InvalidManifest(
            "manifest is not canonical JSON".to_string(),
        ));
    }
    if manifest.format != ARTIFACT_FORMAT_VERSION {
        return Err(ArtifactError::UnsupportedFormat(manifest.format));
    }
    if manifest.kind != ArtifactKind::LiveMachine {
        return Err(ArtifactError::InvalidManifest(format!(
            "unsupported artifact kind {:?}",
            manifest.kind
        )));
    }
    if manifest.snapshot_version != SNAPSHOT_VERSION {
        return Err(ArtifactError::SnapshotVersion {
            found: manifest.snapshot_version,
            expected: SNAPSHOT_VERSION,
        });
    }
    if manifest.snapshot_bytes != declared_snapshot_len {
        return Err(ArtifactError::InvalidManifest(format!(
            "manifest snapshotBytes {} does not match snapshot length {declared_snapshot_len}",
            manifest.snapshot_bytes
        )));
    }

    if payload.len() < MIN_SNAPSHOT_PREFIX_BYTES {
        return Err(ArtifactError::Snapshot(Error::Snapshot(
            "blob is shorter than the header".to_string(),
        )));
    }
    if &payload[..8] != SNAPSHOT_MAGIC {
        return Err(ArtifactError::Snapshot(Error::Snapshot(
            "bad magic".to_string(),
        )));
    }
    let payload_version = u16::from_le_bytes([payload[8], payload[9]]);
    if payload_version != SNAPSHOT_VERSION || payload_version != manifest.snapshot_version {
        return Err(ArtifactError::SnapshotVersion {
            found: payload_version,
            expected: SNAPSHOT_VERSION,
        });
    }

    let info = ArtifactInfo {
        manifest,
        artifact_bytes: total_len,
        sha256: computed,
    };
    Ok((info, payload))
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest[..]);
    out
}
