//! Bounded OCI layer decompression, tar parsing and filesystem application.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::io::{Cursor, Read};

use dinoe_core::{DeviceId, FileKind, FilesystemImage, Limits, NodeMeta, Timestamp};
use dinoe_kernel::PATH_MAX;
use tar::{EntryType, Header};

use crate::model::{LayerCompression, parse_layer_media_type, parse_sha256_digest, sha256_hex};
use crate::{
    MAX_OCI_BLOB_BYTES, MAX_OCI_LAYER_BYTES, MAX_OCI_TAR_ENTRIES, MAX_ZSTD_WINDOW_BYTES, OciError,
};

const TAR_BLOCK: usize = 512;

/// A whiteout operation collected from one layer.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Whiteout {
    Explicit(String),
    Opaque(String),
}

/// Payload of an addition/modification entry.
#[derive(Debug, Clone, PartialEq, Eq)]
enum EntryBody {
    Dir,
    File(Vec<u8>),
    Symlink(String),
    HardLink(String),
    CharDevice(DeviceId),
}

/// One validated layer addition in tar order.
#[derive(Debug, Clone, PartialEq, Eq)]
struct LayerEntry {
    path: String,
    meta: NodeMeta,
    body: EntryBody,
}

/// Validated layer contents: all whiteouts and additions.
#[derive(Debug, Default)]
struct ParsedLayer {
    whiteouts: Vec<Whiteout>,
    entries: Vec<LayerEntry>,
}

/// Apply one OCI layer blob to `image` atomically.
///
/// `media_type` must be one of the six OCI tar/tar+gzip/tar+zstd layer media
/// types (distributable or deprecated nondistributable variants). `diff_id`
/// must be a `sha256:<64 lowercase hex>` digest of the uncompressed tar
/// stream. The image is cloned, the layer is applied, limits are validated,
/// and the clone replaces `image` only on success.
///
/// # Errors
///
/// Returns [`OciError`] for unsupported media types, decompression/diff_id
/// failures, malformed or unsupported tar entries, header/path/metadata
/// violations, resource limits, or resulting invalid filesystem images.
pub fn apply_oci_layer(
    image: &mut FilesystemImage,
    media_type: &str,
    blob: &[u8],
    diff_id: &str,
    limits: &Limits,
) -> Result<(), OciError> {
    let compression = parse_layer_media_type(media_type)
        .ok_or_else(|| OciError::UnsupportedMediaType(media_type.to_string()))?;
    if blob.len() > MAX_OCI_BLOB_BYTES {
        return Err(OciError::LimitExceeded(format!(
            "layer blob exceeds {MAX_OCI_BLOB_BYTES} bytes"
        )));
    }
    let expected_diff_id = parse_sha256_digest(diff_id)
        .map_err(|err| OciError::Layer(format!("invalid diff_id {diff_id:?}: {err}")))?;
    let tar = decompress_layer(compression, blob)?;
    if tar.len() > MAX_OCI_LAYER_BYTES {
        return Err(OciError::LimitExceeded(format!(
            "decompressed layer exceeds {MAX_OCI_LAYER_BYTES} bytes"
        )));
    }
    let actual = sha256_hex(&tar);
    if actual != expected_diff_id {
        return Err(OciError::Layer(format!(
            "diff_id mismatch: expected {diff_id}, got sha256:{actual}"
        )));
    }
    let parsed = parse_layer_tar(&tar, limits)?;
    let mut next = image.clone();
    apply_parsed_layer(&mut next, &parsed, limits)?;
    *image = next;
    Ok(())
}

fn map_fs_error(context: &str, err: dinoe_core::Error) -> OciError {
    match err {
        dinoe_core::Error::LimitExceeded(message) => {
            OciError::LimitExceeded(format!("{context}: {message}"))
        }
        other => OciError::Layer(format!("{context}: {other}")),
    }
}

fn decompress_layer(compression: LayerCompression, blob: &[u8]) -> Result<Cow<'_, [u8]>, OciError> {
    match compression {
        LayerCompression::Tar => Ok(Cow::Borrowed(blob)),
        LayerCompression::Gzip => Ok(Cow::Owned(decompress_gzip(blob)?)),
        LayerCompression::Zstd => Ok(Cow::Owned(decompress_zstd(blob)?)),
    }
}

fn decompress_gzip(blob: &[u8]) -> Result<Vec<u8>, OciError> {
    let mut decoder = flate2::read::MultiGzDecoder::new(blob);
    let mut out = Vec::new();
    let max = MAX_OCI_LAYER_BYTES.saturating_add(1) as u64;
    decoder
        .by_ref()
        .take(max)
        .read_to_end(&mut out)
        .map_err(|err| OciError::Layer(format!("gzip decompression failed: {err}")))?;
    if out.len() > MAX_OCI_LAYER_BYTES {
        return Err(OciError::LimitExceeded(format!(
            "decompressed gzip layer exceeds {MAX_OCI_LAYER_BYTES} bytes"
        )));
    }
    Ok(out)
}

fn decompress_zstd(blob: &[u8]) -> Result<Vec<u8>, OciError> {
    if blob.is_empty() {
        return Err(OciError::Layer("zstd layer is empty".to_string()));
    }
    let mut out = Vec::new();
    let mut offset = 0usize;
    let mut frames = 0usize;
    while offset < blob.len() {
        let remaining = &blob[offset..];
        let mut decoder = ruzstd::decoding::StreamingDecoder::new_with_max_window_size(
            Cursor::new(remaining),
            MAX_ZSTD_WINDOW_BYTES,
        )
        .map_err(|err| OciError::Layer(format!("zstd frame header error: {err}")))?;
        let mut buffer = [0u8; 32 * 1024];
        loop {
            let read = decoder
                .read(&mut buffer)
                .map_err(|err| OciError::Layer(format!("zstd decompression failed: {err}")))?;
            if read == 0 {
                break;
            }
            if out.len().saturating_add(read) > MAX_OCI_LAYER_BYTES {
                return Err(OciError::LimitExceeded(format!(
                    "decompressed zstd layer exceeds {MAX_OCI_LAYER_BYTES} bytes"
                )));
            }
            out.extend_from_slice(&buffer[..read]);
        }
        let cursor = decoder.into_inner();
        let consumed = usize::try_from(cursor.position())
            .map_err(|_| OciError::Layer("zstd frame position overflow".to_string()))?;
        if consumed == 0 {
            return Err(OciError::Layer(
                "zstd frame decoder made no progress".to_string(),
            ));
        }
        offset = offset
            .checked_add(consumed)
            .ok_or_else(|| OciError::Layer("zstd layer offset overflow".to_string()))?;
        if offset > blob.len() {
            return Err(OciError::Layer(
                "zstd frame consumed beyond layer blob".to_string(),
            ));
        }
        frames = frames
            .checked_add(1)
            .ok_or_else(|| OciError::Layer("zstd frame count overflow".to_string()))?;
    }
    if frames == 0 {
        return Err(OciError::Layer("zstd layer has no frames".to_string()));
    }
    Ok(out)
}

struct NormalizedPath {
    path: String,
    parent: String,
    name: Option<String>,
}

fn normalize_layer_path(raw: &[u8], what: &str) -> Result<NormalizedPath, OciError> {
    if raw.len() > PATH_MAX {
        return Err(OciError::Layer(format!(
            "{what} exceeds PATH_MAX ({PATH_MAX} bytes)"
        )));
    }
    let text = std::str::from_utf8(raw)
        .map_err(|_| OciError::Layer(format!("{what} is not valid UTF-8")))?;
    if text.contains('\0') {
        return Err(OciError::Layer(format!("{what} contains a NUL byte")));
    }
    if text.starts_with('/') {
        return Err(OciError::Layer(format!(
            "{what} {text:?} must be relative to the layer root"
        )));
    }
    let mut parts: Vec<&str> = Vec::new();
    for part in text.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                return Err(OciError::Layer(format!(
                    "{what} {text:?} contains a '..' component"
                )));
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        return Ok(NormalizedPath {
            path: "/".to_string(),
            parent: "/".to_string(),
            name: None,
        });
    }
    for part in parts.iter().take(parts.len().saturating_sub(1)) {
        if part.starts_with(".wh.") {
            return Err(OciError::Layer(format!(
                "{what} {text:?} has a .wh. marker in a non-leaf component"
            )));
        }
    }
    let name = parts
        .last()
        .ok_or_else(|| OciError::Layer(format!("{what} is empty")))?
        .to_string();
    let parent = if parts.len() == 1 {
        "/".to_string()
    } else {
        format!("/{}", parts[..parts.len() - 1].join("/"))
    };
    let path = format!("/{}", parts.join("/"));
    if path.len() > PATH_MAX {
        return Err(OciError::Layer(format!(
            "{what} exceeds PATH_MAX ({PATH_MAX} bytes)"
        )));
    }
    Ok(NormalizedPath {
        path,
        parent,
        name: Some(name),
    })
}

fn parse_pax_mtime(value: &str) -> Result<i64, OciError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(OciError::Layer("empty PAX mtime".to_string()));
    }
    let (negative, rest) = match trimmed.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, trimmed),
    };
    let (integer, fraction) = match rest.split_once('.') {
        Some((integer, fraction)) => (integer, Some(fraction)),
        None => (rest, None),
    };
    if integer.is_empty() || !integer.bytes().all(|b| b.is_ascii_digit()) {
        return Err(OciError::Layer(format!("malformed PAX mtime {value:?}")));
    }
    if let Some(fraction) = fraction {
        if fraction.is_empty() || !fraction.bytes().all(|b| b.is_ascii_digit()) {
            return Err(OciError::Layer(format!("malformed PAX mtime {value:?}")));
        }
    }
    let magnitude = integer
        .parse::<i64>()
        .map_err(|_| OciError::Layer(format!("PAX mtime {value:?} is out of range")))?;
    if negative {
        let has_fraction = fraction
            .map(|f| f.bytes().any(|b| b != b'0'))
            .unwrap_or(false);
        let whole = if has_fraction {
            magnitude
                .checked_add(1)
                .ok_or_else(|| OciError::Layer(format!("PAX mtime {value:?} is out of range")))?
        } else {
            magnitude
        };
        whole
            .checked_neg()
            .ok_or_else(|| OciError::Layer(format!("PAX mtime {value:?} is out of range")))
    } else {
        Ok(magnitude)
    }
}

fn entry_meta(header: &Header, pax_mtime: Option<i64>, path: &str) -> Result<NodeMeta, OciError> {
    let mode = header
        .mode()
        .map_err(|err| OciError::Layer(format!("{path}: invalid mode field: {err}")))?;
    if mode > 0o7777 {
        return Err(OciError::Layer(format!(
            "{path}: mode {mode:#o} has bits outside 07777"
        )));
    }
    let uid = u32::try_from(
        header
            .uid()
            .map_err(|err| OciError::Layer(format!("{path}: invalid uid field: {err}")))?,
    )
    .map_err(|_| OciError::Layer(format!("{path}: uid exceeds u32")))?;
    let gid = u32::try_from(
        header
            .gid()
            .map_err(|err| OciError::Layer(format!("{path}: invalid gid field: {err}")))?,
    )
    .map_err(|_| OciError::Layer(format!("{path}: gid exceeds u32")))?;
    let mtime = match pax_mtime {
        Some(seconds) => seconds,
        None => {
            let raw = header
                .mtime()
                .map_err(|err| OciError::Layer(format!("{path}: invalid mtime field: {err}")))?;
            i64::try_from(raw).map_err(|_| OciError::Layer(format!("{path}: mtime exceeds i64")))?
        }
    };
    let meta = NodeMeta::new(
        mode,
        uid,
        gid,
        Timestamp {
            sec: mtime,
            nsec: 0,
        },
    );
    if !meta.is_valid() {
        return Err(OciError::Layer(format!(
            "{path}: invalid metadata (mode or timestamp)"
        )));
    }
    Ok(meta)
}

fn parse_layer_tar(tar: &[u8], limits: &Limits) -> Result<ParsedLayer, OciError> {
    if tar.len() > MAX_OCI_LAYER_BYTES {
        return Err(OciError::LimitExceeded(format!(
            "layer tar exceeds {MAX_OCI_LAYER_BYTES} bytes"
        )));
    }
    if tar.len() < TAR_BLOCK * 2 || !tar.len().is_multiple_of(TAR_BLOCK) {
        return Err(OciError::Layer(
            "tar archive is truncated or not block-aligned".to_string(),
        ));
    }
    if !tar[tar.len() - TAR_BLOCK * 2..]
        .iter()
        .all(|byte| *byte == 0)
    {
        return Err(OciError::Layer(
            "tar archive is missing zero end-of-archive blocks".to_string(),
        ));
    }
    let mut archive = tar::Archive::new(Cursor::new(tar));
    let entries = archive
        .entries()
        .map_err(|err| OciError::Layer(format!("cannot read tar archive: {err}")))?;
    let mut parsed = ParsedLayer::default();
    let mut seen = BTreeSet::new();
    let mut entry_count = 0usize;
    for entry_result in entries {
        let mut entry =
            entry_result.map_err(|err| OciError::Layer(format!("malformed tar entry: {err}")))?;
        entry_count = entry_count.saturating_add(1);
        if entry_count > MAX_OCI_TAR_ENTRIES {
            return Err(OciError::LimitExceeded(format!(
                "tar layer exceeds {MAX_OCI_TAR_ENTRIES} entries"
            )));
        }
        let entry_type = entry.header().entry_type();
        let np = {
            let raw_path = entry.path_bytes();
            normalize_layer_path(&raw_path, "layer entry path")?
        };
        if !matches!(
            entry_type,
            EntryType::Regular
                | EntryType::Directory
                | EntryType::Symlink
                | EntryType::Link
                | EntryType::Char
        ) {
            return Err(OciError::Layer(format!(
                "unsupported tar entry type {:?} (0x{:02x}) for {}",
                entry_type,
                entry_type.as_byte(),
                np.path
            )));
        }
        let mut pax_mtime = None;
        if let Some(extensions) = entry
            .pax_extensions()
            .map_err(|err| OciError::Layer(format!("{}: malformed PAX header: {err}", np.path)))?
        {
            for extension in extensions {
                let extension = extension.map_err(|err| {
                    OciError::Layer(format!("{}: malformed PAX extension: {err}", np.path))
                })?;
                let key = std::str::from_utf8(extension.key_bytes()).map_err(|_| {
                    OciError::Layer(format!("{}: PAX key is not valid UTF-8", np.path))
                })?;
                if key.starts_with("GNU.sparse.") {
                    return Err(OciError::Layer(format!(
                        "{}: sparse tar entries are not supported",
                        np.path
                    )));
                }
                if key == "mtime" {
                    let value = std::str::from_utf8(extension.value_bytes()).map_err(|_| {
                        OciError::Layer(format!("{}: PAX mtime is not valid UTF-8", np.path))
                    })?;
                    pax_mtime = Some(parse_pax_mtime(value)?);
                } else if matches!(key, "size" | "uid" | "gid") {
                    let value = std::str::from_utf8(extension.value_bytes()).map_err(|_| {
                        OciError::Layer(format!("{}: PAX {key} is not valid UTF-8", np.path))
                    })?;
                    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                        return Err(OciError::Layer(format!(
                            "{}: malformed PAX {key} {value:?}",
                            np.path
                        )));
                    }
                    let parsed = value.parse::<u64>().map_err(|_| {
                        OciError::Layer(format!("{}: PAX {key} {value:?} is out of range", np.path))
                    })?;
                    if matches!(key, "uid" | "gid") && parsed > u64::from(u32::MAX) {
                        return Err(OciError::Layer(format!(
                            "{}: PAX {key} {value:?} exceeds u32",
                            np.path
                        )));
                    }
                }
            }
        }
        if !seen.insert(np.path.clone()) {
            return Err(OciError::Layer(format!(
                "duplicate tar entry path {}",
                np.path
            )));
        }
        if let Some(name) = &np.name {
            if name.starts_with(".wh.") {
                if entry_type != EntryType::Regular {
                    return Err(OciError::Layer(format!(
                        "whiteout marker {} must be a regular file",
                        np.path
                    )));
                }
                if entry.size() != 0 {
                    return Err(OciError::Layer(format!(
                        "whiteout marker {} must be empty (size is {})",
                        np.path,
                        entry.size()
                    )));
                }
                if name == ".wh." {
                    return Err(OciError::Layer(format!(
                        "invalid whiteout marker {}: empty target name",
                        np.path
                    )));
                }
                // Whiteout marker metadata is not stored, but its header fields
                // are still validated like any other entry.
                let _ = entry_meta(entry.header(), pax_mtime, &np.path)?;
                if name == ".wh..wh..opq" {
                    parsed.whiteouts.push(Whiteout::Opaque(np.parent.clone()));
                } else {
                    let target_name = name.strip_prefix(".wh.").unwrap_or("");
                    if target_name.is_empty()
                        || target_name == "."
                        || target_name == ".."
                        || target_name.starts_with(".wh.")
                    {
                        return Err(OciError::Layer(format!(
                            "invalid whiteout marker {}",
                            np.path
                        )));
                    }
                    let target = if np.parent == "/" {
                        format!("/{target_name}")
                    } else {
                        format!("{}/{target_name}", np.parent)
                    };
                    if target.len() > PATH_MAX {
                        return Err(OciError::Layer(format!(
                            "whiteout target {} exceeds PATH_MAX",
                            np.path
                        )));
                    }
                    parsed.whiteouts.push(Whiteout::Explicit(target));
                }
                continue;
            }
        }
        let meta = entry_meta(entry.header(), pax_mtime, &np.path)?;
        match entry_type {
            EntryType::Directory => {
                if entry.size() != 0 {
                    return Err(OciError::Layer(format!(
                        "directory entry {} has non-zero size {}",
                        np.path,
                        entry.size()
                    )));
                }
                parsed.entries.push(LayerEntry {
                    path: np.path,
                    meta,
                    body: EntryBody::Dir,
                });
            }
            EntryType::Regular => {
                if np.name.is_none() {
                    return Err(OciError::Layer(
                        "layer entry / must be a directory".to_string(),
                    ));
                }
                let size = entry.size();
                if size > limits.max_file_bytes {
                    return Err(OciError::LimitExceeded(format!(
                        "layer entry {} exceeds max_file_bytes {}",
                        np.path, limits.max_file_bytes
                    )));
                }
                let size_usize = usize::try_from(size).map_err(|_| {
                    OciError::LimitExceeded(format!("layer entry {} is too large", np.path))
                })?;
                let mut data = Vec::with_capacity(size_usize.min(64 * 1024));
                (&mut entry)
                    .take(size.saturating_add(1))
                    .read_to_end(&mut data)
                    .map_err(|err| {
                        OciError::Layer(format!("cannot read layer entry {}: {err}", np.path))
                    })?;
                if data.len() as u64 != size {
                    return Err(OciError::Layer(format!(
                        "truncated or oversized layer entry {}",
                        np.path
                    )));
                }
                parsed.entries.push(LayerEntry {
                    path: np.path,
                    meta,
                    body: EntryBody::File(data),
                });
            }
            EntryType::Symlink => {
                if np.name.is_none() {
                    return Err(OciError::Layer(
                        "symlink entry cannot be the layer root".to_string(),
                    ));
                }
                if entry.size() != 0 {
                    return Err(OciError::Layer(format!(
                        "symlink entry {} has non-zero size {}",
                        np.path,
                        entry.size()
                    )));
                }
                let raw_target = entry
                    .link_name_bytes()
                    .ok_or_else(|| OciError::Layer(format!("symlink {} has no target", np.path)))?;
                let target = std::str::from_utf8(&raw_target).map_err(|_| {
                    OciError::Layer(format!("symlink target for {} is not valid UTF-8", np.path))
                })?;
                if target.is_empty() || target.contains('\0') || target.len() > PATH_MAX {
                    return Err(OciError::Layer(format!(
                        "invalid symlink target for {}",
                        np.path
                    )));
                }
                parsed.entries.push(LayerEntry {
                    path: np.path,
                    meta,
                    body: EntryBody::Symlink(target.to_string()),
                });
            }
            EntryType::Link => {
                if np.name.is_none() {
                    return Err(OciError::Layer(
                        "hardlink entry cannot be the layer root".to_string(),
                    ));
                }
                if entry.size() != 0 {
                    return Err(OciError::Layer(format!(
                        "hardlink entry {} has non-zero size {}",
                        np.path,
                        entry.size()
                    )));
                }
                let raw_target = entry.link_name_bytes().ok_or_else(|| {
                    OciError::Layer(format!("hardlink {} has no target", np.path))
                })?;
                let target = normalize_layer_path(&raw_target, "hardlink target")?;
                if target.path == "/" {
                    return Err(OciError::Layer(format!(
                        "hardlink {} cannot target the layer root",
                        np.path
                    )));
                }
                if let Some(name) = &target.name {
                    if name.starts_with(".wh.") {
                        return Err(OciError::Layer(format!(
                            "hardlink {} targets a whiteout marker path",
                            np.path
                        )));
                    }
                }
                parsed.entries.push(LayerEntry {
                    path: np.path,
                    meta,
                    body: EntryBody::HardLink(target.path),
                });
            }
            EntryType::Char => {
                if np.name.is_none() {
                    return Err(OciError::Layer(
                        "character device cannot be the layer root".to_string(),
                    ));
                }
                if entry.size() != 0 {
                    return Err(OciError::Layer(format!(
                        "character device {} has non-zero size {}",
                        np.path,
                        entry.size()
                    )));
                }
                let major = entry
                    .header()
                    .device_major()
                    .map_err(|err| {
                        OciError::Layer(format!("{}: invalid device major: {err}", np.path))
                    })?
                    .ok_or_else(|| {
                        OciError::Layer(format!(
                            "{}: tar header does not encode a device major number",
                            np.path
                        ))
                    })?;
                let minor = entry
                    .header()
                    .device_minor()
                    .map_err(|err| {
                        OciError::Layer(format!("{}: invalid device minor: {err}", np.path))
                    })?
                    .ok_or_else(|| {
                        OciError::Layer(format!(
                            "{}: tar header does not encode a device minor number",
                            np.path
                        ))
                    })?;
                let device = DeviceId::new(major, minor).ok_or_else(|| {
                    OciError::Layer(format!(
                        "{}: invalid character device {major}:{minor} (major <= 4095, minor <= 1048575)",
                        np.path
                    ))
                })?;
                parsed.entries.push(LayerEntry {
                    path: np.path,
                    meta,
                    body: EntryBody::CharDevice(device),
                });
            }
            _ => {
                return Err(OciError::Layer(format!(
                    "unsupported tar entry type for {}",
                    np.path
                )));
            }
        }
    }
    let cursor = archive.into_inner();
    let consumed = usize::try_from(cursor.position())
        .map_err(|_| OciError::Layer("tar position overflow".to_string()))?;
    if consumed > tar.len() {
        return Err(OciError::Layer(
            "tar reader consumed beyond layer bytes".to_string(),
        ));
    }
    if tar[consumed..].iter().any(|byte| *byte != 0) {
        return Err(OciError::Layer(
            "non-zero trailing bytes after tar end-of-archive".to_string(),
        ));
    }
    Ok(parsed)
}

/// Returns `true` when all parent components of a canonical whiteout target
/// are existing directories (or the root). Returns `false` when the lower
/// filesystem lacks a directory at the target (missing or regular-file
/// ancestor), making the whiteout a no-op. Symlink ancestors are rejected
/// instead of followed.
fn whiteout_parents_are_directories(
    image: &FilesystemImage,
    target: &str,
    what: &str,
) -> Result<bool, OciError> {
    if target == "/" {
        return Ok(true);
    }
    let Some(rest) = target.strip_prefix('/') else {
        return Err(OciError::Layer(format!(
            "{what} target {target:?} is not absolute"
        )));
    };
    let components: Vec<&str> = rest.split('/').collect();
    let mut prefix = String::new();
    for part in components.iter().take(components.len().saturating_sub(1)) {
        prefix.push('/');
        prefix.push_str(part);
        match image.entry_kind(&prefix) {
            Some(FileKind::Dir) => {}
            Some(FileKind::Symlink) => {
                return Err(OciError::Layer(format!(
                    "{what} {target}: parent {prefix} is a symlink (not a directory, not followed)"
                )));
            }
            Some(FileKind::File) | Some(FileKind::CharDevice) | Some(FileKind::Socket) => {
                return Ok(false);
            }
            None => return Ok(false),
        }
    }
    Ok(true)
}

fn apply_parsed_layer(
    image: &mut FilesystemImage,
    layer: &ParsedLayer,
    limits: &Limits,
) -> Result<(), OciError> {
    for whiteout in &layer.whiteouts {
        match whiteout {
            Whiteout::Explicit(path) => {
                if !whiteout_parents_are_directories(image, path, "whiteout")? {
                    continue;
                }
                if image.entry_kind(path).is_some() {
                    image
                        .remove_path(path)
                        .map_err(|err| map_fs_error(&format!("whiteout {path}"), err))?;
                }
            }
            Whiteout::Opaque(path) => {
                if path != "/" && !whiteout_parents_are_directories(image, path, "opaque whiteout")?
                {
                    continue;
                }
                match image.entry_kind(path) {
                    None
                    | Some(FileKind::File)
                    | Some(FileKind::CharDevice)
                    | Some(FileKind::Socket) => {}
                    Some(FileKind::Symlink) => {
                        return Err(OciError::Layer(format!(
                            "opaque whiteout {path}: path is a symlink (not a directory)"
                        )));
                    }
                    Some(FileKind::Dir) => {
                        image
                            .clear_dir(path)
                            .map_err(|err| map_fs_error(&format!("opaque whiteout {path}"), err))?;
                    }
                }
            }
        }
    }
    for entry in &layer.entries {
        let existing = image.entry_kind(&entry.path);
        match &entry.body {
            EntryBody::Dir => {
                if let Some(kind) = existing {
                    if kind != FileKind::Dir {
                        image
                            .remove_path(&entry.path)
                            .map_err(|err| map_fs_error(&entry.path, err))?;
                    }
                }
                image
                    .add_dir_with_meta(&entry.path, entry.meta)
                    .map_err(|err| map_fs_error(&entry.path, err))?;
            }
            EntryBody::File(data) => {
                if existing.is_some() {
                    image
                        .remove_path(&entry.path)
                        .map_err(|err| map_fs_error(&entry.path, err))?;
                }
                image
                    .add_file_with_meta(&entry.path, data, entry.meta)
                    .map_err(|err| map_fs_error(&entry.path, err))?;
            }
            EntryBody::Symlink(target) => {
                if existing.is_some() {
                    image
                        .remove_path(&entry.path)
                        .map_err(|err| map_fs_error(&entry.path, err))?;
                }
                image
                    .add_symlink_with_meta(&entry.path, target, entry.meta)
                    .map_err(|err| map_fs_error(&entry.path, err))?;
            }
            EntryBody::HardLink(target) => {
                image
                    .add_hard_link_with_meta(target, &entry.path, entry.meta)
                    .map_err(|err| map_fs_error(&entry.path, err))?;
            }
            EntryBody::CharDevice(device) => {
                if existing.is_some() {
                    image
                        .remove_path(&entry.path)
                        .map_err(|err| map_fs_error(&entry.path, err))?;
                }
                image
                    .add_char_device_with_meta(&entry.path, device.major, device.minor, entry.meta)
                    .map_err(|err| map_fs_error(&entry.path, err))?;
            }
        }
    }
    image
        .validate(limits)
        .map_err(|err| map_fs_error("layer result", err))?;
    Ok(())
}

/// Alias for [`apply_oci_layer`].
pub use self::apply_oci_layer as apply_layer;
