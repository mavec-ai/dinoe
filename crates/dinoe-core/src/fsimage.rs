//! Versioned, checksummed guest filesystem images used by the control plane
//! and the WASM ABI.
//!
//! Version 3 wire format:
//!
//! * magic `DINOEFS\0` (8 bytes), version `3` (`u16` LE), FNV-1a-64 checksum
//!   of the payload (`u64` LE)
//! * payload: 48-byte root metadata, then:
//!   * `u32 dir_count`, each `u32 path_len + UTF-8 path + 48-byte metadata`
//!   * `u32 file_group_count`, each `48-byte metadata + u32 path_count +
//!     path_count * (u32 path_len + path) + u32 data_len + data`
//!   * `u32 symlink_group_count`, each `48-byte metadata + u32 path_count +
//!     path_count * (u32 path_len + path) + u32 target_len + target`
//!   * `u32 char_group_count`, each `48-byte metadata + u32 major + u32 minor
//!     + u32 path_count + path_count * (u32 path_len + path)`
//!
//! A file/symlink/char group is one inode; multiple paths in a group are hard
//! links. Paths are canonical absolute guest paths, sorted deterministically:
//! directories by path, groups by their smallest path, and paths within a
//! group sorted. Metadata is `mode u32, uid u32, gid u32`, then `(sec i64,
//! nsec u32)` for atime, mtime and ctime (little-endian, no padding).
//!
//! Version 2 images (without character-device groups) and the legacy version 1
//! format (per-kind lists without metadata or inode groups) are still decoded;
//! new images are always encoded as version 3. New images contain the standard
//! runtime `/dev` character nodes and symlinks.

use std::collections::{BTreeMap, BTreeSet};

use dinoe_kernel::PATH_MAX;
use dinoe_kernel::vfs::{
    DeviceId, FileKind, FsError, InodeId, MemFs, NodeMeta, ROOT_INODE, Timestamp,
};

use crate::{Error, Limits};

/// Maximum size of an encoded filesystem image (header + payload).
///
/// This deliberately exceeds the default `max_fs_bytes` (128 MiB) by enough
/// headroom for worst-case directory/entry metadata, paths and symlink
/// targets so every filesystem accepted by default limits can be persisted.
pub const MAX_ENCODED_FILESYSTEM_BYTES: usize = 384 * 1024 * 1024;
/// Hard structural cap on entries in one decoded image (before `Limits`
/// validation). Large enough for custom limits while bounding malformed blobs.
pub const MAX_FILESYSTEM_IMAGE_ENTRIES: usize = 65_536;

const MAGIC: &[u8; 8] = b"DINOEFS\0";
const VERSION_V1: u16 = 1;
const VERSION_V2: u16 = 2;
const VERSION: u16 = 3;
const HEADER_LEN: usize = 8 + 2 + 8;
const META_LEN: usize = 48;

/// A persistent guest filesystem: inodes, metadata, hard links, directories
/// and symlinks.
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
    /// Create an empty image (root, `/tmp`, and the standard `/dev` nodes).
    #[must_use]
    pub fn new() -> Self {
        let mut image = Self::new_empty();
        image.add_default_devices();
        image
    }

    /// Create an image containing only the root directory and `/tmp` (no
    /// standard `/dev` entries). Used by import/build pipelines that add
    /// explicit preloads before seeding missing defaults.
    #[must_use]
    pub fn new_empty() -> Self {
        Self { fs: MemFs::new() }
    }

    /// Add missing standard `/dev` character nodes and symlinks with root
    /// ownership. Existing entries (including explicit preloads) are preserved.
    pub fn add_default_devices(&mut self) {
        self.fs.add_default_devices();
    }

    pub(crate) fn from_memfs(fs: MemFs) -> Self {
        Self { fs }
    }

    pub(crate) fn into_memfs(self) -> MemFs {
        self.fs
    }

    /// Add or replace a regular file with default metadata, creating parent
    /// directories as needed.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Filesystem`] for an invalid path or conflicting entry.
    pub fn add_file(&mut self, path: &str, data: &[u8]) -> Result<(), Error> {
        self.add_file_with_meta(path, data, NodeMeta::file_default())
    }

    /// Add or replace a regular file with explicit metadata. Replacing an
    /// existing non-directory detaches its old inode (other hard links keep
    /// their data and metadata).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Filesystem`] for invalid metadata/path or a directory
    /// conflict.
    pub fn add_file_with_meta(
        &mut self,
        path: &str,
        data: &[u8],
        meta: NodeMeta,
    ) -> Result<(), Error> {
        let path = normalize_guest_path(path)?;
        if path == "/" {
            return Err(Error::Filesystem("cannot add a file at /".to_string()));
        }
        validate_api_meta(&path, &meta)?;
        self.fs
            .add_file_with_meta(&path, data, meta)
            .map_err(|err| fs_error(&path, err))
    }

    /// Add or replace a regular file with an explicit permission mode
    /// (`mode <= 07777`) and default owner/group/timestamps.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Filesystem`] for an invalid mode/path or conflict.
    pub fn add_file_with_mode(&mut self, path: &str, data: &[u8], mode: u32) -> Result<(), Error> {
        if mode > 0o7777 {
            return Err(Error::Filesystem(format!(
                "{path}: file mode must be at most 07777"
            )));
        }
        let mut meta = NodeMeta::file_default();
        meta.mode = mode;
        self.add_file_with_meta(path, data, meta)
    }

    /// Add or replace a character device at `path` with an explicit
    /// `major`/`minor` and metadata. Existing non-directory entries are
    /// detached; other hard links keep their inode.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Filesystem`] for invalid metadata/path/device ids or a
    /// directory conflict.
    pub fn add_char_device_with_meta(
        &mut self,
        path: &str,
        major: u32,
        minor: u32,
        meta: NodeMeta,
    ) -> Result<(), Error> {
        let path = normalize_guest_path(path)?;
        if path == "/" {
            return Err(Error::Filesystem(
                "cannot add a character device at /".to_string(),
            ));
        }
        validate_api_meta(&path, &meta)?;
        let device = DeviceId::new(major, minor).ok_or_else(|| {
            Error::Filesystem(format!(
                "{path}: invalid character device {major}:{minor} (major <= 4095, minor <= 1048575)"
            ))
        })?;
        self.fs
            .add_char_device_with_meta(&path, device, meta)
            .map_err(|err| fs_error(&path, err))
    }

    /// Add or replace a character device with an explicit permission mode
    /// (`mode <= 07777`) and default owner/group/timestamps (mode 0666 when
    /// using [`FilesystemImage::add_char_device`]).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Filesystem`] for an invalid mode/path/device id or
    /// conflict.
    pub fn add_char_device_with_mode(
        &mut self,
        path: &str,
        major: u32,
        minor: u32,
        mode: u32,
    ) -> Result<(), Error> {
        if mode > 0o7777 {
            return Err(Error::Filesystem(format!(
                "{path}: character device mode must be at most 07777"
            )));
        }
        let mut meta = NodeMeta::char_default();
        meta.mode = mode;
        self.add_char_device_with_meta(path, major, minor, meta)
    }

    /// Add or replace a character device with default metadata (mode 0666).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Filesystem`] for an invalid path/device id or conflict.
    pub fn add_char_device(&mut self, path: &str, major: u32, minor: u32) -> Result<(), Error> {
        self.add_char_device_with_meta(path, major, minor, NodeMeta::char_default())
    }

    /// Create an empty directory (parents are created as needed). Existing
    /// directories are left untouched.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Filesystem`] for an invalid path or conflicting entry.
    pub fn add_dir(&mut self, path: &str) -> Result<(), Error> {
        let path = normalize_guest_path(path)?;
        self.fs.add_dir(&path).map_err(|err| fs_error(&path, err))
    }

    /// Create a directory or update an existing directory with an explicit
    /// permission mode (`mode <= 07777`) and default owner/group/timestamps.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Filesystem`] for an invalid mode/path or conflict.
    pub fn add_dir_with_mode(&mut self, path: &str, mode: u32) -> Result<(), Error> {
        if mode > 0o7777 {
            return Err(Error::Filesystem(format!(
                "{path}: directory mode must be at most 07777"
            )));
        }
        let mut meta = NodeMeta::dir_default();
        meta.mode = mode;
        self.add_dir_with_meta(path, meta)
    }

    /// Create a directory or update the metadata of an existing directory.
    /// Parents are created with default directory metadata.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Filesystem`] for invalid metadata/path or a
    /// non-directory conflict.
    pub fn add_dir_with_meta(&mut self, path: &str, meta: NodeMeta) -> Result<(), Error> {
        let path = normalize_guest_path(path)?;
        validate_api_meta(&path, &meta)?;
        self.fs
            .add_dir_with_meta(&path, meta)
            .map_err(|err| fs_error(&path, err))
    }

    /// Add a symbolic link with default metadata, creating parent directories
    /// as needed.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Filesystem`] for an invalid path/target or conflict.
    pub fn add_symlink(&mut self, path: &str, target: &str) -> Result<(), Error> {
        self.add_symlink_with_meta(path, target, NodeMeta::symlink_default())
    }

    /// Add a symbolic link with explicit metadata.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Filesystem`] for invalid metadata/path/target or
    /// conflict.
    pub fn add_symlink_with_meta(
        &mut self,
        path: &str,
        target: &str,
        meta: NodeMeta,
    ) -> Result<(), Error> {
        let path = normalize_guest_path(path)?;
        if target.is_empty() || target.contains('\0') || target.len() > PATH_MAX {
            return Err(Error::Filesystem(format!(
                "invalid symlink target for {path}"
            )));
        }
        if path == "/" {
            return Err(Error::Filesystem("cannot add a symlink at /".to_string()));
        }
        validate_api_meta(&path, &meta)?;
        self.fs
            .add_symlink_with_meta(&path, target, meta)
            .map_err(|err| fs_error(&path, err))
    }

    /// Add a hard link at `new_path` to the non-directory at `existing`,
    /// creating parent directories as needed. The linked inode keeps its
    /// metadata and data.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Filesystem`] for invalid paths, a missing/directory
    /// source or an existing destination.
    pub fn add_hard_link(&mut self, existing: &str, new_path: &str) -> Result<(), Error> {
        let existing = normalize_guest_path(existing)?;
        let new_path = normalize_guest_path(new_path)?;
        if existing == "/" || new_path == "/" {
            return Err(Error::Filesystem(
                "cannot hard-link the root directory".to_string(),
            ));
        }
        self.fs
            .add_hard_link(&existing, &new_path)
            .map_err(|err| fs_error(&new_path, err))
    }

    /// Create or replace a hard link at `new_path` to the non-directory at
    /// `existing`, applying `meta` to the shared inode and recursively
    /// replacing an existing destination (including a directory). Missing
    /// destination parents are created with default directory metadata;
    /// existing parent metadata is preserved.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Filesystem`] for invalid metadata/paths, a
    /// missing/directory source, or a non-directory parent.
    pub fn add_hard_link_with_meta(
        &mut self,
        existing: &str,
        new_path: &str,
        meta: NodeMeta,
    ) -> Result<(), Error> {
        let existing = normalize_guest_path(existing)?;
        let new_path = normalize_guest_path(new_path)?;
        if existing == "/" || new_path == "/" {
            return Err(Error::Filesystem(
                "cannot hard-link the root directory".to_string(),
            ));
        }
        validate_api_meta(&new_path, &meta)?;
        self.fs
            .add_hard_link_with_meta(&existing, &new_path, meta)
            .map_err(|err| fs_error(&new_path, err))
    }

    /// Look up the exact entry kind at `path` without following a final
    /// symlink or traversing symlink parents. Returns `None` when missing or
    /// when a parent component is not a directory.
    #[must_use]
    pub fn entry_kind(&self, path: &str) -> Option<FileKind> {
        if path.is_empty() || path.contains('\0') || path.len() > PATH_MAX {
            return None;
        }
        let normalized = MemFs::normalize("/", path);
        if normalized.len() > PATH_MAX {
            return None;
        }
        self.fs.kind_direct(&normalized)
    }

    /// Character-device identity at `path` without following a final
    /// symlink, or `None` when missing/not a character device.
    #[must_use]
    pub fn device_id(&self, path: &str) -> Option<DeviceId> {
        if path.is_empty() || path.contains('\0') || path.len() > PATH_MAX {
            return None;
        }
        let normalized = MemFs::normalize("/", path);
        if normalized.len() > PATH_MAX {
            return None;
        }
        self.fs.node_info(&normalized)?.device
    }

    /// Recursively remove the entry at `path` (including a directory subtree)
    /// without updating parent metadata. Returns `false` when the path is
    /// already absent. Symlink parents are rejected rather than followed.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Filesystem`] for an invalid path, `/`, or a
    /// non-directory/symlink parent component.
    pub fn remove_path(&mut self, path: &str) -> Result<bool, Error> {
        let path = normalize_guest_path(path)?;
        self.fs
            .remove_path_structural(&path)
            .map_err(|err| fs_error(&path, err))
    }

    /// Remove every child of the existing directory at `path` without
    /// changing its metadata (opaque whiteout). Missing paths are a no-op.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Filesystem`] for an invalid path or an existing
    /// non-directory/symlink component.
    pub fn clear_dir(&mut self, path: &str) -> Result<usize, Error> {
        let path = normalize_guest_path(path)?;
        self.fs
            .clear_dir_structural(&path)
            .map_err(|err| fs_error(&path, err))
    }

    /// Replace the metadata of an existing inode (following no symlinks and
    /// preserving hard-link sharing) without touching parents or siblings.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Filesystem`] for an invalid metadata value or a
    /// missing/non-directory path component.
    pub fn set_metadata(&mut self, path: &str, meta: NodeMeta) -> Result<(), Error> {
        let path = normalize_guest_path(path)?;
        validate_api_meta(&path, &meta)?;
        self.fs
            .set_meta(&path, meta)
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

    /// Metadata for `path`, following a final symbolic link (`stat` semantics).
    #[must_use]
    pub fn metadata(&self, path: &str) -> Option<NodeMeta> {
        if path.is_empty() || path.contains('\0') || path.len() > PATH_MAX {
            return None;
        }
        let canonical = self.fs.resolve_path("/", path, true).ok()?;
        self.fs.metadata(&canonical)
    }

    /// Metadata for `path` without following a final symbolic link (`lstat`
    /// semantics).
    #[must_use]
    pub fn symlink_metadata(&self, path: &str) -> Option<NodeMeta> {
        if path.is_empty() || path.contains('\0') || path.len() > PATH_MAX {
            return None;
        }
        let canonical = self.fs.resolve_path("/", path, false).ok()?;
        self.fs.metadata(&canonical)
    }

    /// Number of filesystem entries (excluding the root; hard links count per
    /// directory entry).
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
    /// largest file exceeds the corresponding limit, or
    /// [`Error::FilesystemImage`] for an internally inconsistent inode graph.
    pub fn validate(&self, limits: &Limits) -> Result<(), Error> {
        self.fs.validate().map_err(Error::FilesystemImage)?;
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

    /// Encode the image into the canonical, checksummed version-3 wire format.
    ///
    /// # Errors
    ///
    /// Returns [`Error::FilesystemImage`] if the image exceeds bounds or cannot
    /// be traversed consistently.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.fs.validate().map_err(Error::FilesystemImage)?;
        let root = self
            .fs
            .metadata("/")
            .ok_or_else(|| Error::FilesystemImage("root inode is missing".to_string()))?;
        validate_wire_meta(&root)?;
        let mut dirs: Vec<(String, NodeMeta)> = Vec::new();
        let mut files: BTreeMap<InodeId, FileGroup> = BTreeMap::new();
        let mut symlinks: BTreeMap<InodeId, SymlinkGroup> = BTreeMap::new();
        let mut chars: BTreeMap<InodeId, CharGroup> = BTreeMap::new();
        let mut visited_dirs = BTreeSet::new();
        visited_dirs.insert(ROOT_INODE);
        self.collect(
            "/",
            &mut visited_dirs,
            &mut dirs,
            &mut files,
            &mut symlinks,
            &mut chars,
        )?;

        dirs.sort_by(|a, b| a.0.cmp(&b.0));
        let mut file_groups: Vec<FileGroup> = files.into_values().collect();
        for group in &mut file_groups {
            group.paths.sort();
        }
        file_groups.sort_by(|a, b| a.paths[0].cmp(&b.paths[0]));
        let mut symlink_groups: Vec<SymlinkGroup> = symlinks.into_values().collect();
        for group in &mut symlink_groups {
            group.paths.sort();
        }
        symlink_groups.sort_by(|a, b| a.paths[0].cmp(&b.paths[0]));
        let mut char_groups: Vec<CharGroup> = chars.into_values().collect();
        for group in &mut char_groups {
            group.paths.sort();
        }
        char_groups.sort_by(|a, b| a.paths[0].cmp(&b.paths[0]));

        let mut entry_count = dirs.len();
        for group in &file_groups {
            entry_count = entry_count.saturating_add(group.paths.len());
        }
        for group in &symlink_groups {
            entry_count = entry_count.saturating_add(group.paths.len());
        }
        for group in &char_groups {
            entry_count = entry_count.saturating_add(group.paths.len());
        }
        if entry_count > MAX_FILESYSTEM_IMAGE_ENTRIES {
            return Err(Error::FilesystemImage(format!(
                "too many entries ({entry_count})"
            )));
        }

        let mut payload_len = META_LEN + 16usize;
        for (path, _) in &dirs {
            payload_len = checked_len(payload_len, 4 + path.len() + META_LEN)?;
        }
        for group in &file_groups {
            validate_wire_meta(&group.meta)?;
            let mut size = META_LEN + 4 + 4 + group.data.len();
            for path in &group.paths {
                size = checked_len(size, 4 + path.len())?;
            }
            payload_len = checked_len(payload_len, size)?;
        }
        for group in &symlink_groups {
            validate_wire_meta(&group.meta)?;
            let mut size = META_LEN + 4 + 4 + group.target.len();
            for path in &group.paths {
                size = checked_len(size, 4 + path.len())?;
            }
            payload_len = checked_len(payload_len, size)?;
        }
        for group in &char_groups {
            validate_wire_meta(&group.meta)?;
            if !group.device.is_valid() {
                return Err(Error::FilesystemImage(
                    "invalid character device id".to_string(),
                ));
            }
            let mut size = META_LEN + 4 + 4 + 4;
            for path in &group.paths {
                size = checked_len(size, 4 + path.len())?;
            }
            payload_len = checked_len(payload_len, size)?;
        }
        if payload_len.saturating_add(HEADER_LEN) > MAX_ENCODED_FILESYSTEM_BYTES {
            return Err(Error::FilesystemImage(
                "encoded image exceeds size limit".to_string(),
            ));
        }

        let mut payload = Vec::with_capacity(payload_len);
        write_meta(&mut payload, &root);
        write_count(&mut payload, dirs.len())?;
        for (path, meta) in &dirs {
            write_str(&mut payload, path)?;
            write_meta(&mut payload, meta);
        }
        write_count(&mut payload, file_groups.len())?;
        for group in &file_groups {
            write_meta(&mut payload, &group.meta);
            write_count(&mut payload, group.paths.len())?;
            for path in &group.paths {
                write_str(&mut payload, path)?;
            }
            write_bytes(&mut payload, &group.data)?;
        }
        write_count(&mut payload, symlink_groups.len())?;
        for group in &symlink_groups {
            write_meta(&mut payload, &group.meta);
            write_count(&mut payload, group.paths.len())?;
            for path in &group.paths {
                write_str(&mut payload, path)?;
            }
            write_bytes(&mut payload, group.target.as_bytes())?;
        }
        write_count(&mut payload, char_groups.len())?;
        for group in &char_groups {
            write_meta(&mut payload, &group.meta);
            payload.extend_from_slice(&group.device.major.to_le_bytes());
            payload.extend_from_slice(&group.device.minor.to_le_bytes());
            write_count(&mut payload, group.paths.len())?;
            for path in &group.paths {
                write_str(&mut payload, path)?;
            }
        }
        let mut out = Vec::with_capacity(HEADER_LEN + payload.len());
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&VERSION.to_le_bytes());
        out.extend_from_slice(&crate::fnv1a64(&payload).to_le_bytes());
        out.extend_from_slice(&payload);
        Ok(out)
    }

    /// Decode and validate an image from [`FilesystemImage::encode`] (v3) or
    /// the legacy v2/v1 formats.
    ///
    /// # Errors
    ///
    /// Returns [`Error::FilesystemImage`] for bad magic/version/checksum,
    /// truncation, oversized claims, invalid UTF-8/paths/metadata, duplicates,
    /// missing parents, or entry count beyond the structural cap.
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
        if version != VERSION_V1 && version != VERSION_V2 && version != VERSION {
            return Err(Error::FilesystemImage(format!(
                "unsupported image version {version}, expected {VERSION_V1}, {VERSION_V2} or {VERSION}"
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
        let fs = if version == VERSION_V1 {
            decode_v1(&mut reader)?
        } else {
            decode_v2_v3(&mut reader, version)?
        };
        if reader.remaining() != 0 {
            return Err(Error::FilesystemImage(
                "trailing bytes after image payload".to_string(),
            ));
        }
        Ok(Self { fs })
    }

    fn collect(
        &self,
        dir: &str,
        visited_dirs: &mut BTreeSet<InodeId>,
        dirs: &mut Vec<(String, NodeMeta)>,
        files: &mut BTreeMap<InodeId, FileGroup>,
        symlinks: &mut BTreeMap<InodeId, SymlinkGroup>,
        chars: &mut BTreeMap<InodeId, CharGroup>,
    ) -> Result<(), Error> {
        let entries = self
            .fs
            .list_dir_with_ino(dir)
            .ok_or_else(|| Error::FilesystemImage(format!("cannot read image directory {dir}")))?;
        for (name, kind, ino) in entries {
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
            let info = self
                .fs
                .node_info(&child)
                .ok_or_else(|| Error::FilesystemImage(format!("missing inode for {child}")))?;
            let meta = NodeMeta {
                mode: info.mode,
                uid: info.uid,
                gid: info.gid,
                atime: info.atime,
                mtime: info.mtime,
                ctime: info.ctime,
            };
            validate_wire_meta(&meta)?;
            match kind {
                FileKind::Dir => {
                    if !visited_dirs.insert(ino) {
                        return Err(Error::FilesystemImage(format!(
                            "directory inode {ino} is reachable more than once"
                        )));
                    }
                    dirs.push((child.clone(), meta));
                    self.collect(&child, visited_dirs, dirs, files, symlinks, chars)?;
                }
                FileKind::File => {
                    if let Some(group) = files.get_mut(&ino) {
                        group.paths.push(child);
                    } else {
                        let len = self.fs.file_len(&child).ok_or_else(|| {
                            Error::FilesystemImage(format!("missing file {child}"))
                        })?;
                        let len = usize::try_from(len).map_err(|_| {
                            Error::FilesystemImage(format!("file too large: {child}"))
                        })?;
                        let data = self
                            .fs
                            .read_at(&child, 0, len)
                            .ok_or_else(|| {
                                Error::FilesystemImage(format!("cannot read file {child}"))
                            })?
                            .to_vec();
                        files.insert(
                            ino,
                            FileGroup {
                                meta,
                                paths: vec![child],
                                data,
                            },
                        );
                    }
                }
                FileKind::Symlink => {
                    if let Some(group) = symlinks.get_mut(&ino) {
                        group.paths.push(child);
                    } else {
                        let target = self
                            .fs
                            .read_link(&child)
                            .map_err(|err| image_fs_error(&child, err))?;
                        if target.is_empty() || target.len() > PATH_MAX || target.contains('\0') {
                            return Err(Error::FilesystemImage(format!(
                                "invalid symlink target for {child}"
                            )));
                        }
                        symlinks.insert(
                            ino,
                            SymlinkGroup {
                                meta,
                                paths: vec![child],
                                target,
                            },
                        );
                    }
                }
                FileKind::Socket => {
                    return Err(Error::FilesystemImage(format!(
                        "socket node cannot be encoded in filesystem image: {child}"
                    )));
                }
                FileKind::CharDevice => {
                    if let Some(group) = chars.get_mut(&ino) {
                        group.paths.push(child);
                    } else {
                        let device = info.device.ok_or_else(|| {
                            Error::FilesystemImage(format!(
                                "missing character device id for {child}"
                            ))
                        })?;
                        if !device.is_valid() {
                            return Err(Error::FilesystemImage(format!(
                                "invalid character device id for {child}"
                            )));
                        }
                        chars.insert(
                            ino,
                            CharGroup {
                                meta,
                                paths: vec![child],
                                device,
                            },
                        );
                    }
                }
            }
        }
        Ok(())
    }
}

struct FileGroup {
    meta: NodeMeta,
    paths: Vec<String>,
    data: Vec<u8>,
}

struct SymlinkGroup {
    meta: NodeMeta,
    paths: Vec<String>,
    target: String,
}

struct CharGroup {
    meta: NodeMeta,
    paths: Vec<String>,
    device: DeviceId,
}

fn decode_v1(reader: &mut Reader<'_>) -> Result<MemFs, Error> {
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
        require_parent_dir(&fs, &path)?;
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
        require_parent_dir(&fs, &path)?;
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
        require_parent_dir(&fs, &path)?;
        fs.add_symlink(&path, &target)
            .map_err(|err| image_fs_error(&path, err))?;
    }
    Ok(fs)
}

fn decode_v2_v3(reader: &mut Reader<'_>, version: u16) -> Result<MemFs, Error> {
    let root_meta = reader.read_meta("root metadata")?;
    let mut total_entries = 0usize;
    let dir_count = reader.read_count("directories")?;
    total_entries = add_decoded_count(total_entries, dir_count)?;
    let mut dirs = Vec::with_capacity(dir_count);
    for _ in 0..dir_count {
        let path = reader.read_guest_path()?;
        let meta = reader.read_meta("directory metadata")?;
        dirs.push((path, meta));
    }
    let file_group_count = reader.read_count("file groups")?;
    let mut file_groups = Vec::with_capacity(file_group_count);
    for _ in 0..file_group_count {
        let meta = reader.read_meta("file metadata")?;
        let path_count = reader.read_count("file paths")?;
        if path_count == 0 {
            return Err(Error::FilesystemImage(
                "file group has no paths".to_string(),
            ));
        }
        total_entries = add_decoded_count(total_entries, path_count)?;
        let mut paths = Vec::with_capacity(path_count);
        for _ in 0..path_count {
            paths.push(reader.read_guest_path()?);
        }
        let data = reader.read_blob()?;
        file_groups.push((meta, paths, data));
    }
    let symlink_group_count = reader.read_count("symlink groups")?;
    let mut symlink_groups = Vec::with_capacity(symlink_group_count);
    for _ in 0..symlink_group_count {
        let meta = reader.read_meta("symlink metadata")?;
        let path_count = reader.read_count("symlink paths")?;
        if path_count == 0 {
            return Err(Error::FilesystemImage(
                "symlink group has no paths".to_string(),
            ));
        }
        total_entries = add_decoded_count(total_entries, path_count)?;
        let mut paths = Vec::with_capacity(path_count);
        for _ in 0..path_count {
            paths.push(reader.read_guest_path()?);
        }
        let target = reader.read_str("symlink target")?;
        if target.is_empty() {
            return Err(Error::FilesystemImage("empty symlink target".to_string()));
        }
        symlink_groups.push((meta, paths, target));
    }
    let mut char_groups = Vec::new();
    if version >= VERSION {
        let char_group_count = reader.read_count("character device groups")?;
        char_groups.reserve(char_group_count);
        for _ in 0..char_group_count {
            let meta = reader.read_meta("character device metadata")?;
            let major = reader.read_u32()?;
            let minor = reader.read_u32()?;
            let device = DeviceId::new(major, minor).ok_or_else(|| {
                Error::FilesystemImage(format!("invalid character device id {major}:{minor}"))
            })?;
            let path_count = reader.read_count("character device paths")?;
            if path_count == 0 {
                return Err(Error::FilesystemImage(
                    "character device group has no paths".to_string(),
                ));
            }
            total_entries = add_decoded_count(total_entries, path_count)?;
            let mut paths = Vec::with_capacity(path_count);
            for _ in 0..path_count {
                paths.push(reader.read_guest_path()?);
            }
            char_groups.push((meta, paths, device));
        }
    }
    let _ = total_entries;

    let mut seen = BTreeSet::new();
    let mut fs = MemFs::new();
    // Metadata is applied after the whole tree exists so parent mtime/ctime
    // updates from adding children cannot overwrite layer attributes.
    let mut exact_meta: Vec<(String, NodeMeta)> = Vec::new();
    exact_meta.push(("/".to_string(), root_meta));
    dirs.sort_by(|a, b| a.0.cmp(&b.0));
    for (path, meta) in dirs {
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
        require_parent_dir(&fs, &path)?;
        fs.add_dir(&path)
            .map_err(|err| image_fs_error(&path, err))?;
        exact_meta.push((path, meta));
    }
    for (meta, paths, data) in file_groups {
        let mut iter = paths.into_iter();
        let first = iter
            .next()
            .ok_or_else(|| Error::FilesystemImage("file group has no paths".to_string()))?;
        require_file_path(&mut seen, &first)?;
        require_parent_dir(&fs, &first)?;
        fs.add_file(&first, &data)
            .map_err(|err| image_fs_error(&first, err))?;
        exact_meta.push((first.clone(), meta));
        for path in iter {
            require_file_path(&mut seen, &path)?;
            require_parent_dir(&fs, &path)?;
            fs.add_hard_link(&first, &path)
                .map_err(|err| image_fs_error(&path, err))?;
        }
    }
    for (meta, paths, target) in symlink_groups {
        let mut iter = paths.into_iter();
        let first = iter
            .next()
            .ok_or_else(|| Error::FilesystemImage("symlink group has no paths".to_string()))?;
        require_file_path(&mut seen, &first)?;
        require_parent_dir(&fs, &first)?;
        fs.add_symlink(&first, &target)
            .map_err(|err| image_fs_error(&first, err))?;
        exact_meta.push((first.clone(), meta));
        for path in iter {
            require_file_path(&mut seen, &path)?;
            require_parent_dir(&fs, &path)?;
            fs.add_hard_link(&first, &path)
                .map_err(|err| image_fs_error(&path, err))?;
        }
    }
    for (meta, paths, device) in char_groups {
        let mut iter = paths.into_iter();
        let first = iter.next().ok_or_else(|| {
            Error::FilesystemImage("character device group has no paths".to_string())
        })?;
        require_file_path(&mut seen, &first)?;
        require_parent_dir(&fs, &first)?;
        fs.add_char_device_with_meta(&first, device, meta)
            .map_err(|err| image_fs_error(&first, err))?;
        for path in iter {
            require_file_path(&mut seen, &path)?;
            require_parent_dir(&fs, &path)?;
            fs.add_hard_link(&first, &path)
                .map_err(|err| image_fs_error(&path, err))?;
        }
    }
    for (path, meta) in exact_meta {
        fs.set_meta(&path, meta)
            .map_err(|err| image_fs_error(&path, err))?;
    }
    Ok(fs)
}

fn require_file_path(seen: &mut BTreeSet<String>, path: &str) -> Result<(), Error> {
    if path == "/" {
        return Err(Error::FilesystemImage(
            "inode entry cannot be the root".to_string(),
        ));
    }
    if !seen.insert(path.to_string()) {
        return Err(Error::FilesystemImage(format!(
            "duplicate image entry {path}"
        )));
    }
    Ok(())
}

fn require_parent_dir(fs: &MemFs, path: &str) -> Result<(), Error> {
    let parent = parent_guest_path(path);
    match fs.kind_direct(parent) {
        Some(FileKind::Dir) => Ok(()),
        Some(_) => Err(Error::FilesystemImage(format!(
            "parent of {path} is not a directory"
        ))),
        None => Err(Error::FilesystemImage(format!(
            "missing parent directory for {path}"
        ))),
    }
}

fn parent_guest_path(path: &str) -> &str {
    match path.rfind('/') {
        Some(0) | None => "/",
        Some(idx) => &path[..idx],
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

fn validate_api_meta(path: &str, meta: &NodeMeta) -> Result<(), Error> {
    if meta.is_valid() {
        Ok(())
    } else {
        Err(Error::Filesystem(format!(
            "invalid metadata for {path} (mode {:#o}, nsec)",
            meta.mode
        )))
    }
}

fn validate_wire_meta(meta: &NodeMeta) -> Result<(), Error> {
    if meta.is_valid() {
        Ok(())
    } else {
        Err(Error::FilesystemImage(
            "invalid metadata (mode or timestamp out of range)".to_string(),
        ))
    }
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

fn write_meta(out: &mut Vec<u8>, meta: &NodeMeta) {
    out.extend_from_slice(&meta.mode.to_le_bytes());
    out.extend_from_slice(&meta.uid.to_le_bytes());
    out.extend_from_slice(&meta.gid.to_le_bytes());
    write_timestamp(out, meta.atime);
    write_timestamp(out, meta.mtime);
    write_timestamp(out, meta.ctime);
}

fn write_timestamp(out: &mut Vec<u8>, ts: Timestamp) {
    out.extend_from_slice(&ts.sec.to_le_bytes());
    out.extend_from_slice(&ts.nsec.to_le_bytes());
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

    fn read_i64(&mut self) -> Result<i64, Error> {
        let raw = self.take(8)?;
        Ok(i64::from_le_bytes(raw.try_into().map_err(|_| {
            Error::FilesystemImage("truncated image".to_string())
        })?))
    }

    fn read_timestamp(&mut self, what: &str) -> Result<Timestamp, Error> {
        let sec = self.read_i64()?;
        let nsec = self.read_u32()?;
        if nsec >= 1_000_000_000 {
            return Err(Error::FilesystemImage(format!(
                "{what} has out-of-range nanoseconds"
            )));
        }
        Ok(Timestamp { sec, nsec })
    }

    fn read_meta(&mut self, what: &str) -> Result<NodeMeta, Error> {
        let mode = self.read_u32()?;
        if mode > dinoe_kernel::vfs::MODE_MASK {
            return Err(Error::FilesystemImage(format!(
                "{what} has out-of-range mode {mode:#o}"
            )));
        }
        let uid = self.read_u32()?;
        let gid = self.read_u32()?;
        let atime = self.read_timestamp(what)?;
        let mtime = self.read_timestamp(what)?;
        let ctime = self.read_timestamp(what)?;
        let meta = NodeMeta {
            mode,
            uid,
            gid,
            atime,
            mtime,
            ctime,
        };
        validate_wire_meta(&meta)?;
        Ok(meta)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn meta_shape_is_forty_eight_bytes() {
        let mut out = Vec::new();
        write_meta(&mut out, &NodeMeta::file_default());
        assert_eq!(out.len(), META_LEN);
        assert_eq!(out.len(), 4 + 4 + 4 + 3 * (8 + 4));
    }

    #[test]
    fn socket_nodes_validate_in_memory_and_fail_wire_export() {
        let mut image = FilesystemImage::new();
        let meta = NodeMeta::new(0o755, 0, 0, Timestamp::INITIAL);
        image
            .fs
            .create_socket_at("/runtime.sock", meta, Timestamp::INITIAL, Some(9))
            .unwrap();
        assert!(image.validate(&Limits::default()).is_ok());
        let err = image.encode().unwrap_err();
        assert!(err.to_string().contains("socket node"), "{err}");
    }
}
