//! Versioned, checksummed guest filesystem images used by the M2b2 control
//! plane and the WASM ABI.
//!
//! The wire format is deliberately small and validated before allocation:
//! magic `DINOEFS\0` (8 bytes), version `1` (`u16` LE), FNV-1a-64 checksum of
//! the payload (`u64` LE), then length-prefixed counts and entries:
//!
//! * directories: `u32 count`, then `u32 path_len + UTF-8 path` each
//! * files: `u32 count`, then `u32 path_len + path + u32 data_len + bytes` each
//! * symlinks: `u32 count`, then `u32 path_len + path + u32 target_len + target` each
//!
//! Paths are canonical absolute guest paths, sorted deterministically, with no
//! duplicates. The checksum detects corruption only; store data is trusted
//! local state, not authenticated network input.

use std::collections::BTreeSet;

use dinoe_kernel::PATH_MAX;
use dinoe_kernel::vfs::{FileKind, FsError, MemFs};

use crate::{Error, Limits};

/// Maximum size of an encoded filesystem image (header + payload).
pub const MAX_ENCODED_FILESYSTEM_BYTES: usize = 64 * 1024 * 1024;
/// Hard structural cap on entries in one decoded image (before `Limits`
/// validation). Large enough for custom limits while bounding malformed blobs.
pub const MAX_FILESYSTEM_IMAGE_ENTRIES: usize = 65_536;

const MAGIC: &[u8; 8] = b"DINOEFS\0";
const VERSION: u16 = 1;
const HEADER_LEN: usize = 8 + 2 + 8;

/// A persistent guest filesystem: files, directories and symlinks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilesystemImage {
    pub(crate) fs: MemFs,
}

impl Default for FilesystemImage {
    fn default() -> Self {
        Self::new()
    }
}

impl FilesystemImage {
    /// Create an empty image (contains only the implicit root and `/tmp`).
    #[must_use]
    pub fn new() -> Self {
        Self { fs: MemFs::new() }
    }

    pub(crate) fn from_memfs(fs: MemFs) -> Self {
        Self { fs }
    }

    pub(crate) fn into_memfs(self) -> MemFs {
        self.fs
    }

    /// Add or replace a regular file, creating parent directories as needed.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Filesystem`] for an invalid path or conflicting entry.
    pub fn add_file(&mut self, path: &str, data: &[u8]) -> Result<(), Error> {
        let path = normalize_guest_path(path)?;
        if path == "/" {
            return Err(Error::Filesystem("cannot add a file at /".to_string()));
        }
        self.fs
            .add_file(&path, data)
            .map_err(|err| fs_error(&path, err))
    }

    /// Create an empty directory (parents are created as needed).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Filesystem`] for an invalid path or conflicting entry.
    pub fn add_dir(&mut self, path: &str) -> Result<(), Error> {
        let path = normalize_guest_path(path)?;
        self.fs.add_dir(&path).map_err(|err| fs_error(&path, err))
    }

    /// Add a symbolic link at `path` with `target`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Filesystem`] for an invalid path/target or conflict.
    pub fn add_symlink(&mut self, path: &str, target: &str) -> Result<(), Error> {
        let path = normalize_guest_path(path)?;
        if target.is_empty() || target.contains('\0') || target.len() > PATH_MAX {
            return Err(Error::Filesystem(format!(
                "invalid symlink target for {path}"
            )));
        }
        if path == "/" {
            return Err(Error::Filesystem("cannot add a symlink at /".to_string()));
        }
        self.fs
            .add_symlink(&path, target)
            .map_err(|err| fs_error(&path, err))
    }

    /// Read a regular file, expanding symlinks and resolving relative paths
    /// against the guest root. Returns `None` when missing or not a regular file.
    #[must_use]
    pub fn read_file(&self, path: &str) -> Option<Vec<u8>> {
        if path.is_empty() || path.contains('\0') || path.len() > PATH_MAX {
            return None;
        }
        let canonical = self.fs.resolve_path("/", path, true).ok()?;
        if self.fs.kind_direct(&canonical) != Some(FileKind::File) {
            return None;
        }
        let len = self.fs.file_len(&canonical)?;
        let len = usize::try_from(len).ok()?;
        Some(self.fs.read_at(&canonical, 0, len)?.to_vec())
    }

    /// Number of filesystem entries (excluding the root).
    #[must_use]
    pub fn entry_count(&self) -> usize {
        self.fs.entry_count()
    }

    /// Total bytes stored in regular files.
    #[must_use]
    pub fn total_bytes(&self) -> u64 {
        self.fs.total_bytes()
    }

    /// Validate the image against configured sandbox limits.
    ///
    /// # Errors
    ///
    /// Returns [`Error::LimitExceeded`] when entry count, total bytes, or the
    /// largest file exceeds the corresponding limit.
    pub fn validate(&self, limits: &Limits) -> Result<(), Error> {
        if self.fs.total_bytes() > limits.max_fs_bytes {
            return Err(Error::LimitExceeded(
                "preloaded files exceed max_fs_bytes".to_string(),
            ));
        }
        if self.fs.entry_count() > limits.max_files {
            return Err(Error::LimitExceeded(
                "preloaded files exceed max_files".to_string(),
            ));
        }
        if self.fs.max_file_size() > limits.max_file_bytes {
            return Err(Error::LimitExceeded(
                "preloaded files exceed max_file_bytes".to_string(),
            ));
        }
        Ok(())
    }

    /// Encode the image into the canonical, checksummed wire format.
    ///
    /// # Errors
    ///
    /// Returns [`Error::FilesystemImage`] if the image exceeds bounds or cannot
    /// be traversed consistently.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut dirs = Vec::new();
        let mut files = Vec::new();
        let mut symlinks = Vec::new();
        self.collect("/", &mut dirs, &mut files, &mut symlinks)?;
        dirs.sort();
        files.sort_by(|a, b| a.0.cmp(&b.0));
        symlinks.sort_by(|a, b| a.0.cmp(&b.0));
        let entry_count = dirs
            .len()
            .saturating_add(files.len())
            .saturating_add(symlinks.len());
        if entry_count > MAX_FILESYSTEM_IMAGE_ENTRIES {
            return Err(Error::FilesystemImage(format!(
                "too many entries ({entry_count})"
            )));
        }
        let mut payload_len = 12usize;
        for dir in &dirs {
            payload_len = checked_len(payload_len, 4 + dir.len())?;
        }
        for (path, data) in &files {
            payload_len = checked_len(payload_len, 4 + path.len() + 4 + data.len())?;
        }
        for (path, target) in &symlinks {
            payload_len = checked_len(payload_len, 4 + path.len() + 4 + target.len())?;
        }
        if payload_len.saturating_add(HEADER_LEN) > MAX_ENCODED_FILESYSTEM_BYTES {
            return Err(Error::FilesystemImage(
                "encoded image exceeds size limit".to_string(),
            ));
        }
        let mut payload = Vec::with_capacity(payload_len);
        write_count(&mut payload, dirs.len())?;
        for dir in &dirs {
            write_str(&mut payload, dir)?;
        }
        write_count(&mut payload, files.len())?;
        for (path, data) in &files {
            write_str(&mut payload, path)?;
            write_bytes(&mut payload, data)?;
        }
        write_count(&mut payload, symlinks.len())?;
        for (path, target) in &symlinks {
            write_str(&mut payload, path)?;
            write_str(&mut payload, target)?;
        }
        let mut out = Vec::with_capacity(HEADER_LEN + payload.len());
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&VERSION.to_le_bytes());
        out.extend_from_slice(&crate::fnv1a64(&payload).to_le_bytes());
        out.extend_from_slice(&payload);
        Ok(out)
    }

    /// Decode and validate an image from [`FilesystemImage::encode`] bytes.
    ///
    /// # Errors
    ///
    /// Returns [`Error::FilesystemImage`] for bad magic/version/checksum,
    /// truncation, oversized claims, invalid UTF-8/paths, duplicates, or entry
    /// count beyond the structural cap.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_ENCODED_FILESYSTEM_BYTES {
            return Err(Error::FilesystemImage(
                "encoded image exceeds size limit".to_string(),
            ));
        }
        if bytes.len() < HEADER_LEN {
            return Err(Error::FilesystemImage(
                "image is shorter than the header".to_string(),
            ));
        }
        if &bytes[..8] != MAGIC {
            return Err(Error::FilesystemImage("bad image magic".to_string()));
        }
        let version = u16::from_le_bytes([bytes[8], bytes[9]]);
        if version != VERSION {
            return Err(Error::FilesystemImage(format!(
                "unsupported image version {version}, expected {VERSION}"
            )));
        }
        let expected = u64::from_le_bytes(
            bytes[10..18]
                .try_into()
                .map_err(|_| Error::FilesystemImage("truncated header".to_string()))?,
        );
        let payload = &bytes[HEADER_LEN..];
        if crate::fnv1a64(payload) != expected {
            return Err(Error::FilesystemImage("checksum mismatch".to_string()));
        }
        let mut reader = Reader::new(payload);
        let mut total_entries = 0usize;
        let dir_count = reader.read_count("directories")?;
        total_entries = add_decoded_count(total_entries, dir_count)?;
        let mut dirs = Vec::with_capacity(dir_count);
        for _ in 0..dir_count {
            dirs.push(reader.read_guest_path()?);
        }
        let file_count = reader.read_count("files")?;
        total_entries = add_decoded_count(total_entries, file_count)?;
        let mut files = Vec::with_capacity(file_count);
        for _ in 0..file_count {
            let path = reader.read_guest_path()?;
            let data = reader.read_blob()?;
            files.push((path, data));
        }
        let link_count = reader.read_count("symlinks")?;
        let _ = add_decoded_count(total_entries, link_count)?;
        let mut symlinks = Vec::with_capacity(link_count);
        for _ in 0..link_count {
            let path = reader.read_guest_path()?;
            let target = reader.read_str("symlink target")?;
            if target.is_empty() {
                return Err(Error::FilesystemImage("empty symlink target".to_string()));
            }
            symlinks.push((path, target));
        }
        if reader.remaining() != 0 {
            return Err(Error::FilesystemImage(
                "trailing bytes after image payload".to_string(),
            ));
        }

        let mut seen = BTreeSet::new();
        let mut fs = MemFs::new();
        for path in dirs {
            if path == "/" {
                return Err(Error::FilesystemImage(
                    "root directory must not be listed".to_string(),
                ));
            }
            if !seen.insert(path.clone()) {
                return Err(Error::FilesystemImage(format!(
                    "duplicate image entry {path}"
                )));
            }
            fs.add_dir(&path)
                .map_err(|err| image_fs_error(&path, err))?;
        }
        for (path, data) in files {
            if path == "/" {
                return Err(Error::FilesystemImage(
                    "file entry cannot be the root".to_string(),
                ));
            }
            if !seen.insert(path.clone()) {
                return Err(Error::FilesystemImage(format!(
                    "duplicate image entry {path}"
                )));
            }
            fs.add_file(&path, &data)
                .map_err(|err| image_fs_error(&path, err))?;
        }
        for (path, target) in symlinks {
            if path == "/" {
                return Err(Error::FilesystemImage(
                    "symlink entry cannot be the root".to_string(),
                ));
            }
            if !seen.insert(path.clone()) {
                return Err(Error::FilesystemImage(format!(
                    "duplicate image entry {path}"
                )));
            }
            fs.add_symlink(&path, &target)
                .map_err(|err| image_fs_error(&path, err))?;
        }
        Ok(Self { fs })
    }

    fn collect(
        &self,
        dir: &str,
        dirs: &mut Vec<String>,
        files: &mut Vec<(String, Vec<u8>)>,
        symlinks: &mut Vec<(String, String)>,
    ) -> Result<(), Error> {
        let entries = self
            .fs
            .list_dir(dir)
            .ok_or_else(|| Error::FilesystemImage(format!("cannot read image directory {dir}")))?;
        for (name, kind) in entries {
            let child = if dir == "/" {
                format!("/{name}")
            } else {
                format!("{dir}/{name}")
            };
            if child.len() > PATH_MAX || child.contains('\0') {
                return Err(Error::FilesystemImage(format!(
                    "image path exceeds PATH_MAX: {child}"
                )));
            }
            match kind {
                FileKind::Dir => {
                    dirs.push(child.clone());
                    self.collect(&child, dirs, files, symlinks)?;
                }
                FileKind::File => {
                    let len = self
                        .fs
                        .file_len(&child)
                        .ok_or_else(|| Error::FilesystemImage(format!("missing file {child}")))?;
                    let len = usize::try_from(len)
                        .map_err(|_| Error::FilesystemImage(format!("file too large: {child}")))?;
                    let data = self.fs.read_at(&child, 0, len).ok_or_else(|| {
                        Error::FilesystemImage(format!("cannot read file {child}"))
                    })?;
                    files.push((child, data.to_vec()));
                }
                FileKind::Symlink => {
                    let target = self
                        .fs
                        .read_link(&child)
                        .map_err(|err| fs_error(&child, err))?;
                    if target.is_empty() || target.len() > PATH_MAX || target.contains('\0') {
                        return Err(Error::FilesystemImage(format!(
                            "invalid symlink target for {child}"
                        )));
                    }
                    symlinks.push((child, target));
                }
            }
        }
        Ok(())
    }
}

fn normalize_guest_path(path: &str) -> Result<String, Error> {
    if path.is_empty() || path.contains('\0') || path.len() > PATH_MAX {
        return Err(Error::Filesystem(format!("invalid guest path {path:?}")));
    }
    let normalized = MemFs::normalize("/", path);
    if normalized.len() > PATH_MAX {
        return Err(Error::Filesystem(format!("guest path too long: {path:?}")));
    }
    Ok(normalized)
}

fn fs_error(path: &str, err: FsError) -> Error {
    Error::Filesystem(format!("{path}: {err}"))
}

fn image_fs_error(path: &str, err: FsError) -> Error {
    Error::FilesystemImage(format!("{path}: {err}"))
}

fn checked_len(current: usize, add: usize) -> Result<usize, Error> {
    let total = current
        .checked_add(add)
        .ok_or_else(|| Error::FilesystemImage("image size overflow".to_string()))?;
    if total.saturating_add(HEADER_LEN) > MAX_ENCODED_FILESYSTEM_BYTES {
        return Err(Error::FilesystemImage(
            "encoded image exceeds size limit".to_string(),
        ));
    }
    Ok(total)
}

fn write_count(out: &mut Vec<u8>, count: usize) -> Result<(), Error> {
    let count = u32::try_from(count)
        .map_err(|_| Error::FilesystemImage("entry count overflow".to_string()))?;
    out.extend_from_slice(&count.to_le_bytes());
    Ok(())
}

fn add_decoded_count(current: usize, add: usize) -> Result<usize, Error> {
    current
        .checked_add(add)
        .filter(|total| *total <= MAX_FILESYSTEM_IMAGE_ENTRIES)
        .ok_or_else(|| Error::FilesystemImage("entry count exceeds structural limit".to_string()))
}

fn write_str(out: &mut Vec<u8>, value: &str) -> Result<(), Error> {
    write_bytes(out, value.as_bytes())
}

fn write_bytes(out: &mut Vec<u8>, value: &[u8]) -> Result<(), Error> {
    let len = u32::try_from(value.len())
        .map_err(|_| Error::FilesystemImage("entry length overflow".to_string()))?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(value);
    Ok(())
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], Error> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| Error::FilesystemImage("truncated image".to_string()))?;
        if end > self.data.len() {
            return Err(Error::FilesystemImage("truncated image".to_string()));
        }
        let bytes = &self.data[self.pos..end];
        self.pos = end;
        Ok(bytes)
    }

    fn read_u32(&mut self) -> Result<u32, Error> {
        let raw = self.take(4)?;
        Ok(u32::from_le_bytes(raw.try_into().map_err(|_| {
            Error::FilesystemImage("truncated image".to_string())
        })?))
    }

    fn read_count(&mut self, what: &str) -> Result<usize, Error> {
        let count = usize::try_from(self.read_u32()?)
            .map_err(|_| Error::FilesystemImage(format!("invalid {what} count")))?;
        if count > MAX_FILESYSTEM_IMAGE_ENTRIES {
            return Err(Error::FilesystemImage(format!(
                "{what} count exceeds structural limit"
            )));
        }
        if count > self.remaining() {
            return Err(Error::FilesystemImage(format!(
                "{what} count exceeds remaining image bytes"
            )));
        }
        Ok(count)
    }

    fn read_str(&mut self, what: &str) -> Result<String, Error> {
        let len = usize::try_from(self.read_u32()?)
            .map_err(|_| Error::FilesystemImage(format!("invalid {what} length")))?;
        if len > PATH_MAX {
            return Err(Error::FilesystemImage(format!("{what} exceeds PATH_MAX")));
        }
        let bytes = self.take(len)?;
        let text = std::str::from_utf8(bytes)
            .map_err(|_| Error::FilesystemImage(format!("{what} is not valid UTF-8")))?;
        Ok(text.to_string())
    }

    fn read_guest_path(&mut self) -> Result<String, Error> {
        let path = self.read_str("path")?;
        if !path.starts_with('/') || path.contains('\0') || MemFs::normalize("/", &path) != path {
            return Err(Error::FilesystemImage(format!(
                "non-canonical guest path {path:?}"
            )));
        }
        Ok(path)
    }

    fn read_blob(&mut self) -> Result<Vec<u8>, Error> {
        let len = usize::try_from(self.read_u32()?)
            .map_err(|_| Error::FilesystemImage("invalid file length".to_string()))?;
        if len > self.remaining() {
            return Err(Error::FilesystemImage(
                "file length exceeds remaining image bytes".to_string(),
            ));
        }
        Ok(self.take(len)?.to_vec())
    }
}
