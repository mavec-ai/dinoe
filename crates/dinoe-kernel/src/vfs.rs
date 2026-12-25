//! In-memory, inode-based filesystem for Dinoe's user-space kernel.
//!
//! There is no host passthrough: every guest file lives inside this tree, so a
//! guest cannot name a host path, follow a host symlink, or race the host
//! filesystem. Paths are normalized (`..` clamps at root), symlinks are
//! resolved inside the tree with a bounded expansion count, and every byte
//! written by a guest is charged against the sandbox's limits.
//!
//! Inodes carry mode/ownership/timestamp metadata and a link count. Hard links
//! are multiple directory entries pointing at one non-directory inode, so all
//! names share data and metadata. Directories are singly linked; their link
//! count follows Linux (`2 + child directories`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use dinoe_abi::time::REALTIME_EPOCH_NS;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum number of symlinks expanded while resolving one path.
pub const MAX_SYMLINK_DEPTH: usize = 40;
/// Largest Linux character-device major (`new_encode_dev` 12 bits).
pub const MAX_DEVICE_MAJOR: u32 = 0x0fff;
/// Largest Linux character-device minor (`new_encode_dev` 20 bits).
pub const MAX_DEVICE_MINOR: u32 = 0x000f_ffff;
/// Mask of the mode bits stored per inode (permission and special bits).
pub const MODE_MASK: u32 = 0o7777;
/// Default permission mode for files created without an explicit mode.
pub const DEFAULT_FILE_MODE: u32 = 0o644;
/// Default permission mode for directories created without an explicit mode.
pub const DEFAULT_DIR_MODE: u32 = 0o755;
/// Default permission mode for symlinks.
pub const DEFAULT_SYMLINK_MODE: u32 = 0o777;
/// Inode identifier inside one [`MemFs`]. The root is always inode 1.
pub type InodeId = u64;
/// Fixed inode id of the root directory.
pub const ROOT_INODE: InodeId = 1;

const ONE_BILLION: u32 = 1_000_000_000;

/// A timestamp stored per inode (seconds and nanoseconds since the Unix epoch).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Timestamp {
    /// Seconds since the Unix epoch.
    pub sec: i64,
    /// Nanoseconds within the second (`0..1_000_000_000`).
    pub nsec: u32,
}

impl Timestamp {
    /// The fixed virtual realtime epoch used for default image metadata
    /// (`2023-11-14T22:13:20Z`, matching `REALTIME_EPOCH_NS`).
    pub const INITIAL: Self = Self::from_unix_ns(REALTIME_EPOCH_NS);

    /// Convert nanoseconds since the Unix epoch into a timestamp.
    #[must_use]
    pub const fn from_unix_ns(ns: u64) -> Self {
        Self {
            sec: (ns / 1_000_000_000) as i64,
            nsec: (ns % 1_000_000_000) as u32,
        }
    }

    /// Build a timestamp, rejecting an out-of-range nanosecond field.
    #[must_use]
    pub const fn from_parts(sec: i64, nsec: i64) -> Option<Self> {
        if nsec < 0 || nsec >= ONE_BILLION as i64 {
            None
        } else {
            Some(Self {
                sec,
                nsec: nsec as u32,
            })
        }
    }

    /// True when the nanosecond field is in range.
    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.nsec < ONE_BILLION
    }
}

impl Default for Timestamp {
    fn default() -> Self {
        Self::INITIAL
    }
}

/// Metadata stored per inode. `mode` contains only the 12 mode bits
/// (`07777`); the file type comes from the node kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeMeta {
    /// Permission and special bits (`mode & 07777`).
    pub mode: u32,
    /// Owner user id.
    pub uid: u32,
    /// Owner group id.
    pub gid: u32,
    /// Last access time (stored; reads do not auto-update it).
    pub atime: Timestamp,
    /// Last modification time.
    pub mtime: Timestamp,
    /// Last status-change time.
    pub ctime: Timestamp,
}

impl NodeMeta {
    /// Default metadata for a regular file.
    #[must_use]
    pub const fn file_default() -> Self {
        Self {
            mode: DEFAULT_FILE_MODE,
            uid: crate::GUEST_UID as u32,
            gid: crate::GUEST_GID as u32,
            atime: Timestamp::INITIAL,
            mtime: Timestamp::INITIAL,
            ctime: Timestamp::INITIAL,
        }
    }

    /// Default metadata for a directory.
    #[must_use]
    pub const fn dir_default() -> Self {
        Self {
            mode: DEFAULT_DIR_MODE,
            uid: crate::GUEST_UID as u32,
            gid: crate::GUEST_GID as u32,
            atime: Timestamp::INITIAL,
            mtime: Timestamp::INITIAL,
            ctime: Timestamp::INITIAL,
        }
    }

    /// Default metadata for a symbolic link.
    #[must_use]
    pub const fn symlink_default() -> Self {
        Self {
            mode: DEFAULT_SYMLINK_MODE,
            uid: crate::GUEST_UID as u32,
            gid: crate::GUEST_GID as u32,
            atime: Timestamp::INITIAL,
            mtime: Timestamp::INITIAL,
            ctime: Timestamp::INITIAL,
        }
    }

    /// Default metadata for a character device.
    #[must_use]
    pub const fn char_default() -> Self {
        Self {
            mode: 0o666,
            uid: crate::GUEST_UID as u32,
            gid: crate::GUEST_GID as u32,
            atime: Timestamp::INITIAL,
            mtime: Timestamp::INITIAL,
            ctime: Timestamp::INITIAL,
        }
    }

    /// Build metadata with all three timestamps equal to `mtime`.
    #[must_use]
    pub const fn new(mode: u32, uid: u32, gid: u32, mtime: Timestamp) -> Self {
        Self {
            mode,
            uid,
            gid,
            atime: mtime,
            mtime,
            ctime: mtime,
        }
    }

    /// Return this metadata with explicit timestamps.
    #[must_use]
    pub const fn with_times(
        mut self,
        atime: Timestamp,
        mtime: Timestamp,
        ctime: Timestamp,
    ) -> Self {
        self.atime = atime;
        self.mtime = mtime;
        self.ctime = ctime;
        self
    }

    /// True when the mode has no bits outside `07777` and timestamps are valid.
    #[must_use]
    pub const fn is_valid(&self) -> bool {
        self.mode & !MODE_MASK == 0
            && self.atime.is_valid()
            && self.mtime.is_valid()
            && self.ctime.is_valid()
    }
}

/// Linux character-device identity (12-bit major, 20-bit minor).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DeviceId {
    /// Device major number (`<= 0x0fff`).
    pub major: u32,
    /// Device minor number (`<= 0x000f_ffff`).
    pub minor: u32,
}

/// Modeled character-device behaviors. Other valid device ids are metadata
/// only and open with `ENXIO` (matching a device with no driver).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CharDeviceKind {
    /// `/dev/null` (1:3): read EOF, write discarded.
    Null,
    /// `/dev/zero` (1:5): read zeroes, write discarded, private mmap zeroes.
    Zero,
    /// `/dev/full` (1:7): read zeroes, write ENOSPC.
    Full,
    /// `/dev/random` (1:8): deterministic entropy stream.
    Random,
    /// `/dev/urandom` (1:9): deterministic entropy stream.
    Urandom,
    /// `/dev/tty` (5:0): no controlling terminal, open ENXIO.
    Tty,
}

impl DeviceId {
    /// Build an in-range device id.
    #[must_use]
    pub const fn new(major: u32, minor: u32) -> Option<Self> {
        if major <= MAX_DEVICE_MAJOR && minor <= MAX_DEVICE_MINOR {
            Some(Self { major, minor })
        } else {
            None
        }
    }

    /// True when both ids fit Linux `new_encode_dev`.
    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.major <= MAX_DEVICE_MAJOR && self.minor <= MAX_DEVICE_MINOR
    }

    /// Decode the low 32 bits of Linux `dev_t` using `new_decode_dev`.
    #[must_use]
    pub const fn decode_rdev(rdev: u32) -> Self {
        let major = (rdev >> 8) & MAX_DEVICE_MAJOR;
        let minor = (rdev & 0xff) | ((rdev >> 12) & 0x000f_ff00);
        Self { major, minor }
    }

    /// Encode in Linux `new_encode_dev` form (stored in `st_rdev`).
    #[must_use]
    pub const fn encode_rdev(self) -> u32 {
        (self.minor & 0xff) | ((self.major & MAX_DEVICE_MAJOR) << 8) | ((self.minor & !0xff) << 12)
    }

    /// Modeled behavior for this device id, if any.
    #[must_use]
    pub const fn kind(self) -> Option<CharDeviceKind> {
        match (self.major, self.minor) {
            (1, 3) => Some(CharDeviceKind::Null),
            (1, 5) => Some(CharDeviceKind::Zero),
            (1, 7) => Some(CharDeviceKind::Full),
            (1, 8) => Some(CharDeviceKind::Random),
            (1, 9) => Some(CharDeviceKind::Urandom),
            (5, 0) => Some(CharDeviceKind::Tty),
            _ => None,
        }
    }
}

/// Standard runtime `/dev` character nodes seeded into new images/sandboxes.
pub const DEFAULT_CHAR_DEVICES: &[(&str, u32, u32)] = &[
    ("/dev/null", 1, 3),
    ("/dev/zero", 1, 5),
    ("/dev/full", 1, 7),
    ("/dev/random", 1, 8),
    ("/dev/urandom", 1, 9),
    ("/dev/tty", 5, 0),
    ("/dev/ptmx", 5, 2),
];

/// Standard runtime `/dev` symlinks seeded into new images/sandboxes.
pub const DEFAULT_DEV_SYMLINKS: &[(&str, &str)] = &[
    ("/dev/fd", "/proc/self/fd"),
    ("/dev/stdin", "/proc/self/fd/0"),
    ("/dev/stdout", "/proc/self/fd/1"),
    ("/dev/stderr", "/proc/self/fd/2"),
];

/// A node payload inside an inode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Node {
    /// Regular file contents.
    File(Vec<u8>),
    /// Directory entries keyed by name, pointing at inode ids.
    Dir(BTreeMap<String, InodeId>),
    /// Symbolic link target (stored verbatim, relative or absolute).
    Symlink(String),
    /// Character device node identity.
    CharDevice(DeviceId),
    /// AF_UNIX socket node; `Some(socket_id)` while bound to a live socket,
    /// `None` for a stale pathname node left after the socket closed.
    Socket(Option<u64>),
}

/// One inode: metadata, payload and hard-link count.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Inode {
    /// Mode/ownership/timestamp metadata.
    pub meta: NodeMeta,
    /// File, directory or symlink payload.
    pub node: Node,
    /// Number of directory entries referring to this inode. Directories use
    /// the Linux `2 + child directories` convention.
    pub links: u32,
}

/// Kind of filesystem entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    /// Regular file.
    File,
    /// Directory.
    Dir,
    /// Symbolic link.
    Symlink,
    /// Character device node.
    CharDevice,
    /// AF_UNIX socket node.
    Socket,
}

/// Filesystem errors mapped to Linux errno by the syscall layer.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum FsError {
    /// A file or directory already exists at the path.
    #[error("path already exists")]
    Exists,
    /// A path component does not exist.
    #[error("path does not exist")]
    NotFound,
    /// A path component was expected to be a directory but was a file.
    #[error("not a directory")]
    NotDir,
    /// The operation targeted a directory as if it were a file.
    #[error("is a directory")]
    IsDir,
    /// The sandbox's total filesystem budget would be exceeded.
    #[error("filesystem is full")]
    NoSpace,
    /// The per-file size limit would be exceeded.
    #[error("file is too large")]
    TooBig,
    /// The path was empty or otherwise invalid.
    #[error("invalid path")]
    InvalidPath,
    /// Too many symlinks were expanded while resolving the path.
    #[error("too many symbolic links")]
    SymlinkLoop,
    /// A directory was not empty.
    #[error("directory not empty")]
    NotEmpty,
    /// The target was not a symbolic link.
    #[error("not a symbolic link")]
    NotSymlink,
    /// The resolved path exceeds `PATH_MAX`.
    #[error("path too long")]
    NameTooLong,
    /// The operation is not permitted for this entry (for example a hard link
    /// to a directory).
    #[error("operation not permitted")]
    Perm,
    /// Access was denied by filesystem permissions.
    #[error("permission denied")]
    Access,
    /// The operation requires a regular file.
    #[error("not a regular file")]
    NotFile,
}

/// Metadata for one filesystem node (used to build `struct stat`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodeInfo {
    /// Entry kind.
    pub kind: FileKind,
    /// Size in bytes (file length, or symlink target length).
    pub size: u64,
    /// Inode number.
    pub ino: InodeId,
    /// Mode bits (`07777`).
    pub mode: u32,
    /// Owner user id.
    pub uid: u32,
    /// Owner group id.
    pub gid: u32,
    /// Hard-link count.
    pub nlink: u32,
    /// Last access time.
    pub atime: Timestamp,
    /// Last modification time.
    pub mtime: Timestamp,
    /// Last status-change time.
    pub ctime: Timestamp,
    /// Character-device identity for character nodes.
    pub device: Option<DeviceId>,
}

/// An in-memory filesystem tree stored as an inode table.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemFs {
    root: InodeId,
    inodes: BTreeMap<InodeId, Inode>,
    next_inode: InodeId,
}

impl Default for MemFs {
    fn default() -> Self {
        Self::new()
    }
}

impl MemFs {
    /// Create a filesystem containing the root directory and an empty,
    /// writable `/tmp` directory (the only directory guaranteed to exist).
    #[must_use]
    pub fn new() -> Self {
        let mut root_children = BTreeMap::new();
        root_children.insert("tmp".to_string(), 2);
        let mut inodes = BTreeMap::new();
        inodes.insert(
            ROOT_INODE,
            Inode {
                meta: NodeMeta::dir_default(),
                node: Node::Dir(root_children),
                links: 3,
            },
        );
        inodes.insert(
            2,
            Inode {
                meta: NodeMeta::dir_default(),
                node: Node::Dir(BTreeMap::new()),
                links: 2,
            },
        );
        Self {
            root: ROOT_INODE,
            inodes,
            next_inode: 3,
        }
    }

    /// Create a filesystem with the standard runtime `/dev` nodes seeded.
    /// Existing entries are never replaced.
    #[must_use]
    pub fn with_default_devices() -> Self {
        let mut fs = Self::new();
        fs.add_default_devices();
        fs
    }

    /// Add missing standard `/dev` nodes and symlinks using root ownership.
    /// Existing entries (including explicit preloads) are preserved.
    pub fn add_default_devices(&mut self) {
        let root_dir = NodeMeta::new(0o755, 0, 0, Timestamp::INITIAL);
        if self.node_info("/dev").is_none() {
            let _ = self.add_dir_with_meta("/dev", root_dir);
        } else if self.kind_direct("/dev") != Some(FileKind::Dir) {
            return;
        }
        let pts_dir = NodeMeta::new(0o755, 0, 0, Timestamp::INITIAL);
        if self.node_info("/dev/pts").is_none() {
            let _ = self.add_dir_with_meta("/dev/pts", pts_dir);
        }
        let root_dev = NodeMeta::new(0o666, 0, 0, Timestamp::INITIAL);
        for &(path, major, minor) in DEFAULT_CHAR_DEVICES {
            if self.node_info(path).is_none() {
                if let Some(device) = DeviceId::new(major, minor) {
                    let _ = self.add_char_device_with_meta(path, device, root_dev);
                }
            }
        }
        let root_link = NodeMeta::new(0o777, 0, 0, Timestamp::INITIAL);
        for &(path, target) in DEFAULT_DEV_SYMLINKS {
            if self.node_info(path).is_none() {
                let _ = self.add_symlink_with_meta(path, target, root_link);
            }
        }
    }

    /// Normalize `raw` against `cwd` into an absolute path.
    ///
    /// `.` components are removed and `..` pops the previous component, clamped
    /// at the root. The result always starts with `/`; `/` itself is returned
    /// for the root. This is pure lexical normalization; use
    /// [`MemFs::resolve_path`] when symlinks should be expanded.
    #[must_use]
    pub fn normalize(cwd: &str, raw: &str) -> String {
        let mut components: Vec<&str> = Vec::new();
        if !raw.starts_with('/') {
            for part in cwd.split('/') {
                if !part.is_empty() && part != "." && part != ".." {
                    components.push(part);
                }
            }
        }
        for part in raw.split('/') {
            match part {
                "" | "." => {}
                ".." => {
                    components.pop();
                }
                other => components.push(other),
            }
        }
        let mut out = String::from("/");
        out.push_str(&components.join("/"));
        out
    }

    /// Resolve `raw` against `cwd`, expanding symlinks inside the tree.
    ///
    /// When `follow_final` is false, a symlink in the last component is left
    /// unexpanded (`readlinkat`, `lstat`, `O_NOFOLLOW`). The returned path is
    /// canonical and absolute, and may name a nonexistent entry (for example a
    /// dangling symlink target or a path about to be created). Intermediate
    /// components that are not directories yield [`FsError::NotDir`].
    pub fn resolve_path(
        &self,
        cwd: &str,
        raw: &str,
        follow_final: bool,
    ) -> Result<String, FsError> {
        self.resolve_path_with(cwd, raw, follow_final, |_| Ok(()))
    }

    /// Resolve a path like [`MemFs::resolve_path`], invoking `check_dir` for
    /// every directory whose entries are consulted (including root and the
    /// current directory for `.`/`..`). Used by the kernel to enforce
    /// directory search/execute permission without teaching VFS about
    /// credentials.
    pub fn resolve_path_with<F>(
        &self,
        cwd: &str,
        raw: &str,
        follow_final: bool,
        mut check_dir: F,
    ) -> Result<String, FsError>
    where
        F: FnMut(&NodeInfo) -> Result<(), FsError>,
    {
        if raw.is_empty() || raw.contains('\0') {
            return Err(FsError::InvalidPath);
        }
        let mut stack: Vec<String> = Vec::new();
        let mut pending: VecDeque<String> = VecDeque::new();
        if raw.starts_with('/') {
            // Absolute path: start from the root.
        } else {
            for part in cwd.split('/') {
                if !part.is_empty() && part != "." && part != ".." {
                    stack.push(part.to_string());
                }
            }
        }
        for part in raw.split('/') {
            if !part.is_empty() {
                pending.push_back(part.to_string());
            }
        }
        let mut links = 0usize;
        while let Some(part) = pending.pop_front() {
            let mut cursor = self.root;
            for comp in &stack {
                let Some(inode) = self.inodes.get(&cursor) else {
                    return Err(FsError::NotFound);
                };
                let Node::Dir(children) = &inode.node else {
                    return Err(FsError::NotDir);
                };
                let info = self.node_info_by_id(cursor).ok_or(FsError::NotFound)?;
                check_dir(&info)?;
                cursor = *children.get(comp).ok_or(FsError::NotFound)?;
            }
            let info = self.node_info_by_id(cursor).ok_or(FsError::NotFound)?;
            if info.kind != FileKind::Dir {
                return Err(FsError::NotDir);
            }
            check_dir(&info)?;
            match part.as_str() {
                "." => continue,
                ".." => {
                    stack.pop();
                    continue;
                }
                _ => {}
            }
            let Some(inode) = self.inodes.get(&cursor) else {
                return Err(FsError::NotFound);
            };
            let Node::Dir(children) = &inode.node else {
                return Err(FsError::NotDir);
            };
            let is_last = pending.is_empty();
            match children.get(&part) {
                Some(&child_id) => {
                    let Some(child) = self.inodes.get(&child_id) else {
                        return Err(FsError::NotFound);
                    };
                    if let Node::Symlink(target) = &child.node {
                        if follow_final || !is_last {
                            links += 1;
                            if links > MAX_SYMLINK_DEPTH {
                                return Err(FsError::SymlinkLoop);
                            }
                            if target.is_empty() || target.contains('\0') {
                                return Err(FsError::InvalidPath);
                            }
                            if target.starts_with('/') {
                                stack.clear();
                            }
                            let parts: Vec<String> = target
                                .split('/')
                                .filter(|p| !p.is_empty())
                                .map(str::to_string)
                                .collect();
                            for p in parts.into_iter().rev() {
                                pending.push_front(p);
                            }
                        } else {
                            stack.push(part);
                        }
                    } else {
                        stack.push(part);
                    }
                }
                None => {
                    if pending.is_empty() {
                        stack.push(part);
                    } else {
                        return Err(FsError::NotFound);
                    }
                }
            }
        }
        let mut out = String::from("/");
        out.push_str(&stack.join("/"));
        if out.len() > crate::PATH_MAX {
            return Err(FsError::NameTooLong);
        }
        Ok(out)
    }

    /// Add or replace a regular file with default metadata, creating parent
    /// directories as needed.
    pub fn add_file(&mut self, path: &str, data: &[u8]) -> Result<(), FsError> {
        self.add_file_with_meta(path, data, NodeMeta::file_default())
    }

    /// Add or replace a regular file with explicit metadata. Existing
    /// non-directory entries are detached (other hard links keep their inode);
    /// replacing a directory fails with [`FsError::IsDir`].
    pub fn add_file_with_meta(
        &mut self,
        path: &str,
        data: &[u8],
        meta: NodeMeta,
    ) -> Result<(), FsError> {
        validate_meta(&meta)?;
        let normalized = Self::normalize("/", path);
        let parts = split_absolute(&normalized).ok_or(FsError::InvalidPath)?;
        if parts.is_empty() {
            return Err(FsError::IsDir);
        }
        let (leaf, parents) = parts.split_last().ok_or(FsError::IsDir)?;
        let parent = self.ensure_parent_dirs(parents)?;
        let existing = self.dir_child(parent, leaf)?;
        if let Some(existing_id) = existing {
            let Some(inode) = self.inodes.get(&existing_id) else {
                return Err(FsError::NotFound);
            };
            if matches!(inode.node, Node::Dir(_)) {
                return Err(FsError::IsDir);
            }
            self.detach_entry_structural(parent, leaf, existing_id, false)?;
        }
        let new_id = self.insert_inode(meta, Node::File(data.to_vec()), 1)?;
        self.insert_dir_entry_structural(parent, leaf.to_string(), new_id)?;
        Ok(())
    }

    /// Add or replace a character-device node with explicit metadata,
    /// creating missing parent directories. Existing non-directory entries are
    /// detached (other hard links keep their inode); replacing a directory
    /// fails with [`FsError::IsDir`].
    pub fn add_char_device_with_meta(
        &mut self,
        path: &str,
        device: DeviceId,
        meta: NodeMeta,
    ) -> Result<(), FsError> {
        validate_meta(&meta)?;
        if !device.is_valid() {
            return Err(FsError::InvalidPath);
        }
        let normalized = Self::normalize("/", path);
        let parts = split_absolute(&normalized).ok_or(FsError::InvalidPath)?;
        if parts.is_empty() {
            return Err(FsError::IsDir);
        }
        let (leaf, parents) = parts.split_last().ok_or(FsError::IsDir)?;
        let parent = self.ensure_parent_dirs(parents)?;
        if let Some(existing_id) = self.dir_child(parent, leaf)? {
            let Some(inode) = self.inodes.get(&existing_id) else {
                return Err(FsError::NotFound);
            };
            if matches!(inode.node, Node::Dir(_)) {
                return Err(FsError::IsDir);
            }
            self.detach_entry_structural(parent, leaf, existing_id, false)?;
        }
        let new_id = self.insert_inode(meta, Node::CharDevice(device), 1)?;
        self.insert_dir_entry_structural(parent, leaf.to_string(), new_id)?;
        Ok(())
    }

    /// Create a character-device node with explicit metadata at a canonical
    /// path. Fails if an entry already exists or a parent is missing.
    pub fn create_char_device_at(
        &mut self,
        path: &str,
        device: DeviceId,
        meta: NodeMeta,
        now: Timestamp,
    ) -> Result<(), FsError> {
        validate_meta(&meta)?;
        if !device.is_valid() {
            return Err(FsError::InvalidPath);
        }
        let parts = split_absolute(path).ok_or(FsError::InvalidPath)?;
        let (leaf, parents) = parts.split_last().ok_or(FsError::IsDir)?;
        let parent = self.resolve_dir_direct(parents)?;
        if self.dir_child(parent, leaf)?.is_some() {
            return Err(FsError::Exists);
        }
        let id = self.insert_inode(meta, Node::CharDevice(device), 1)?;
        self.insert_dir_entry(parent, leaf.to_string(), id, now)
    }

    /// Create a directory (and missing parent directories). Existing
    /// directories are left untouched.
    pub fn add_dir(&mut self, path: &str) -> Result<(), FsError> {
        let normalized = Self::normalize("/", path);
        let parts = split_absolute(&normalized).ok_or(FsError::InvalidPath)?;
        if parts.is_empty() {
            return Ok(());
        }
        let (leaf, parents) = parts.split_last().ok_or(FsError::InvalidPath)?;
        let parent = self.ensure_parent_dirs(parents)?;
        match self.dir_child(parent, leaf)? {
            Some(id) => match self.inodes.get(&id).map(|inode| &inode.node) {
                Some(Node::Dir(_)) => Ok(()),
                Some(_) => Err(FsError::NotDir),
                None => Err(FsError::NotFound),
            },
            None => {
                let id =
                    self.insert_inode(NodeMeta::dir_default(), Node::Dir(BTreeMap::new()), 2)?;
                self.insert_dir_entry_structural(parent, leaf.to_string(), id)
            }
        }
    }

    /// Create a directory or update the metadata of an existing directory.
    pub fn add_dir_with_meta(&mut self, path: &str, meta: NodeMeta) -> Result<(), FsError> {
        validate_meta(&meta)?;
        let normalized = Self::normalize("/", path);
        let parts = split_absolute(&normalized).ok_or(FsError::InvalidPath)?;
        if parts.is_empty() {
            let root = self.inodes.get_mut(&self.root).ok_or(FsError::NotFound)?;
            root.meta = meta;
            return Ok(());
        }
        let (leaf, parents) = parts.split_last().ok_or(FsError::InvalidPath)?;
        let parent = self.ensure_parent_dirs(parents)?;
        match self.dir_child(parent, leaf)? {
            Some(id) => {
                let Some(inode) = self.inodes.get_mut(&id) else {
                    return Err(FsError::NotFound);
                };
                if !matches!(inode.node, Node::Dir(_)) {
                    return Err(FsError::NotDir);
                }
                inode.meta = meta;
                Ok(())
            }
            None => {
                let id = self.insert_inode(meta, Node::Dir(BTreeMap::new()), 2)?;
                self.insert_dir_entry_structural(parent, leaf.to_string(), id)
            }
        }
    }

    /// Add a symbolic link with default metadata, creating parent directories
    /// as needed.
    pub fn add_symlink(&mut self, path: &str, target: &str) -> Result<(), FsError> {
        self.add_symlink_with_meta(path, target, NodeMeta::symlink_default())
    }

    /// Add a symbolic link with explicit metadata.
    pub fn add_symlink_with_meta(
        &mut self,
        path: &str,
        target: &str,
        meta: NodeMeta,
    ) -> Result<(), FsError> {
        validate_meta(&meta)?;
        if target.is_empty() || target.contains('\0') {
            return Err(FsError::InvalidPath);
        }
        let normalized = Self::normalize("/", path);
        let parts = split_absolute(&normalized).ok_or(FsError::InvalidPath)?;
        if parts.is_empty() {
            return Err(FsError::IsDir);
        }
        let (leaf, parents) = parts.split_last().ok_or(FsError::IsDir)?;
        let parent = self.ensure_parent_dirs(parents)?;
        if self.dir_child(parent, leaf)?.is_some() {
            return Err(FsError::Exists);
        }
        let id = self.insert_inode(meta, Node::Symlink(target.to_string()), 1)?;
        self.insert_dir_entry_structural(parent, leaf.to_string(), id)?;
        Ok(())
    }

    /// Add a hard link to an existing non-directory inode (builder helper).
    /// Missing parent directories are created with default metadata. The
    /// target inode's metadata and timestamps are preserved.
    pub fn add_hard_link(&mut self, existing: &str, new_path: &str) -> Result<(), FsError> {
        let source_path = self.resolve_path("/", existing, false)?;
        let source_id = self
            .resolve_ino_direct(&source_path)
            .ok_or(FsError::NotFound)?;
        let source = self.inodes.get(&source_id).ok_or(FsError::NotFound)?;
        if matches!(source.node, Node::Dir(_)) {
            return Err(FsError::Perm);
        }
        let links = source.links.checked_add(1).ok_or(FsError::NoSpace)?;
        let normalized = Self::normalize("/", new_path);
        let parts = split_absolute(&normalized).ok_or(FsError::InvalidPath)?;
        if parts.is_empty() {
            return Err(FsError::Exists);
        }
        let (leaf, parents) = parts.split_last().ok_or(FsError::InvalidPath)?;
        let parent = self.ensure_parent_dirs(parents)?;
        if self.dir_child(parent, leaf)?.is_some() {
            return Err(FsError::Exists);
        }
        let Some(source) = self.inodes.get_mut(&source_id) else {
            return Err(FsError::NotFound);
        };
        source.links = links;
        self.insert_dir_entry_structural(parent, leaf.to_string(), source_id)
    }

    /// Remove synthetic `/dev/pts/<n>` slave nodes (char major 136) while
    /// keeping the directory and any non-devpts entries. Used when exporting
    /// a persisted filesystem image from a live session.
    pub fn strip_devpts_nodes(&mut self) {
        let Some(pts_id) = self.resolve_ino_direct("/dev/pts") else {
            return;
        };
        let names: Vec<String> = match self.inodes.get(&pts_id).map(|inode| &inode.node) {
            Some(Node::Dir(children)) => children
                .iter()
                .filter_map(|(name, id)| {
                    let inode = self.inodes.get(id)?;
                    match &inode.node {
                        Node::CharDevice(device) if device.major == crate::pty::PTY_PTS_MAJOR => {
                            Some(name.clone())
                        }
                        _ => None,
                    }
                })
                .collect(),
            _ => return,
        };
        for name in names {
            let _ = self.remove_path_structural(&format!("/dev/pts/{name}"));
        }
    }

    /// Structural recursive removal used by image builders: remove the entry
    /// at `path` (including a whole subtree) without updating parent
    /// timestamps. Returns `false` if the path does not exist; a missing
    /// parent is treated as missing, while a non-directory/symlink parent is
    /// rejected (`NotDir`) rather than followed.
    pub fn remove_path_structural(&mut self, path: &str) -> Result<bool, FsError> {
        let parts = split_absolute(path).ok_or(FsError::InvalidPath)?;
        if parts.is_empty() {
            return Err(FsError::IsDir);
        }
        let (leaf, parents) = parts.split_last().ok_or(FsError::IsDir)?;
        let mut dir_id = self.root;
        for part in parents {
            let inode = self.inodes.get(&dir_id).ok_or(FsError::NotFound)?;
            let Node::Dir(children) = &inode.node else {
                return Err(FsError::NotDir);
            };
            let Some(&child_id) = children.get(*part) else {
                return Ok(false);
            };
            let child = self.inodes.get(&child_id).ok_or(FsError::NotFound)?;
            if !matches!(child.node, Node::Dir(_)) {
                return Err(FsError::NotDir);
            }
            dir_id = child_id;
        }
        let Some(target) = self.dir_child(dir_id, leaf)? else {
            return Ok(false);
        };
        let is_dir = matches!(
            self.inodes.get(&target).map(|inode| &inode.node),
            Some(Node::Dir(_))
        );
        let removed = self.remove_dir_entry_raw(dir_id, leaf)?;
        if removed != target {
            return Err(FsError::NotFound);
        }
        if is_dir {
            self.adjust_dir_links(dir_id, false)?;
            self.remove_dir_subtree(target)?;
        } else {
            self.drop_link(target, None)?;
        }
        Ok(true)
    }

    /// Structural opaque-whiteout helper: remove every child of the existing
    /// directory at `path` without touching its metadata. Returns the number
    /// of removed direct children. A missing path or missing ancestor is a
    /// no-op; an existing non-directory component (including a symlink) is
    /// rejected with [`FsError::NotDir`] rather than followed.
    pub fn clear_dir_structural(&mut self, path: &str) -> Result<usize, FsError> {
        let parts = split_absolute(path).ok_or(FsError::InvalidPath)?;
        let mut dir_id = self.root;
        for part in &parts {
            let inode = self.inodes.get(&dir_id).ok_or(FsError::NotFound)?;
            let Node::Dir(children) = &inode.node else {
                return Err(FsError::NotDir);
            };
            let Some(&child_id) = children.get(*part) else {
                return Ok(0);
            };
            let child = self.inodes.get(&child_id).ok_or(FsError::NotFound)?;
            if !matches!(child.node, Node::Dir(_)) {
                return Err(FsError::NotDir);
            }
            dir_id = child_id;
        }
        let children: Vec<(String, InodeId)> = {
            let inode = self.inodes.get(&dir_id).ok_or(FsError::NotFound)?;
            let Node::Dir(children) = &inode.node else {
                return Err(FsError::NotDir);
            };
            children
                .iter()
                .map(|(name, id)| (name.clone(), *id))
                .collect()
        };
        let mut removed = 0usize;
        for (name, child_id) in children {
            let _ = self.remove_dir_entry_raw(dir_id, &name)?;
            let is_dir = matches!(
                self.inodes.get(&child_id).map(|inode| &inode.node),
                Some(Node::Dir(_))
            );
            if is_dir {
                self.adjust_dir_links(dir_id, false)?;
                self.remove_dir_subtree(child_id)?;
            } else {
                self.drop_link(child_id, None)?;
            }
            removed = removed.saturating_add(1);
        }
        Ok(removed)
    }

    /// Structural hard-link builder used by image layer application: create
    /// or replace the destination entry (recursively if it is a directory)
    /// with a hard link to the existing non-directory at `existing`, applying
    /// `meta` to the shared inode. Missing destination parents are created
    /// with default directory metadata; existing parent metadata is preserved.
    pub fn add_hard_link_with_meta(
        &mut self,
        existing: &str,
        new_path: &str,
        meta: NodeMeta,
    ) -> Result<(), FsError> {
        validate_meta(&meta)?;
        let initial_id = self.resolve_ino_direct(existing).ok_or(FsError::NotFound)?;
        let initial = self.inodes.get(&initial_id).ok_or(FsError::NotFound)?;
        if matches!(initial.node, Node::Dir(_)) {
            return Err(FsError::Perm);
        }
        let parts = split_absolute(new_path).ok_or(FsError::InvalidPath)?;
        if parts.is_empty() {
            return Err(FsError::Exists);
        }
        let (leaf, parents) = parts.split_last().ok_or(FsError::InvalidPath)?;
        let parent = self.ensure_parent_dirs(parents)?;
        if existing == new_path {
            let inode = self.inodes.get_mut(&initial_id).ok_or(FsError::NotFound)?;
            inode.meta = meta;
            return Ok(());
        }
        if let Some(existing_dest) = self.dir_child(parent, leaf)? {
            let is_dir = matches!(
                self.inodes.get(&existing_dest).map(|i| &i.node),
                Some(Node::Dir(_))
            );
            let _ = self.remove_dir_entry_raw(parent, leaf)?;
            if is_dir {
                self.adjust_dir_links(parent, false)?;
                self.remove_dir_subtree(existing_dest)?;
            } else {
                self.drop_link(existing_dest, None)?;
            }
        }
        let source_id = self.resolve_ino_direct(existing).ok_or(FsError::NotFound)?;
        let source = self.inodes.get(&source_id).ok_or(FsError::NotFound)?;
        if matches!(source.node, Node::Dir(_)) {
            return Err(FsError::Perm);
        }
        let links = source.links.checked_add(1).ok_or(FsError::NoSpace)?;
        let source = self.inodes.get_mut(&source_id).ok_or(FsError::NotFound)?;
        source.links = links;
        source.meta = meta;
        self.insert_dir_entry_structural(parent, leaf.to_string(), source_id)?;
        Ok(())
    }

    /// Look up the kind of entry at a canonical absolute path, following a
    /// final symlink.
    #[must_use]
    pub fn kind(&self, path: &str) -> Option<FileKind> {
        let resolved = self.resolve_path("/", path, true).ok()?;
        self.kind_direct(&resolved)
    }

    /// Look up the kind of the entry itself at a canonical absolute path
    /// without following a final symlink.
    #[must_use]
    pub fn kind_direct(&self, path: &str) -> Option<FileKind> {
        let id = self.resolve_ino_direct(path)?;
        self.inodes.get(&id).map(|inode| node_kind(&inode.node))
    }

    /// Metadata for a canonical absolute path without following a final
    /// symlink.
    #[must_use]
    pub fn metadata(&self, path: &str) -> Option<NodeMeta> {
        let id = self.resolve_ino_direct(path)?;
        self.inodes.get(&id).map(|inode| inode.meta)
    }

    /// Metadata and kind for a canonical absolute path without following a
    /// final symlink.
    #[must_use]
    pub fn node_info(&self, path: &str) -> Option<NodeInfo> {
        let id = self.resolve_ino_direct(path)?;
        self.node_info_by_id(id)
    }

    /// Metadata and kind for an inode id, if it is still live. Shared mappings
    /// use stable inode ids so rename and hard links stay coherent.
    #[must_use]
    pub fn inode_info(&self, id: InodeId) -> Option<NodeInfo> {
        self.node_info_by_id(id)
    }

    fn node_info_by_id(&self, id: InodeId) -> Option<NodeInfo> {
        let inode = self.inodes.get(&id)?;
        let (size, device) = match &inode.node {
            Node::File(data) => (data.len() as u64, None),
            Node::Dir(_) => (0, None),
            Node::Symlink(target) => (target.len() as u64, None),
            Node::CharDevice(device) => (0, Some(*device)),
            Node::Socket(_) => (0, None),
        };
        Some(NodeInfo {
            kind: node_kind(&inode.node),
            size,
            ino: id,
            mode: inode.meta.mode,
            uid: inode.meta.uid,
            gid: inode.meta.gid,
            nlink: inode.links,
            atime: inode.meta.atime,
            mtime: inode.meta.mtime,
            ctime: inode.meta.ctime,
            device,
        })
    }

    /// Read a symbolic link target at a canonical absolute path.
    pub fn read_link(&self, path: &str) -> Result<String, FsError> {
        if path == "/" {
            return Err(FsError::NotSymlink);
        }
        let id = self.resolve_ino_direct(path).ok_or(FsError::NotFound)?;
        match self.inodes.get(&id).map(|inode| &inode.node) {
            Some(Node::Symlink(target)) => Ok(target.clone()),
            Some(_) => Err(FsError::NotSymlink),
            None => Err(FsError::NotFound),
        }
    }

    /// Length in bytes of a regular file.
    #[must_use]
    pub fn file_len(&self, path: &str) -> Option<u64> {
        let id = self.resolve_ino_direct(path)?;
        match self.inodes.get(&id).map(|inode| &inode.node) {
            Some(Node::File(data)) => Some(data.len() as u64),
            _ => None,
        }
    }

    /// Read up to `max` bytes at `offset` from a regular file. Returns `Some(&[])`
    /// at or past EOF and `None` if missing or not a regular file.
    #[must_use]
    pub fn read_at(&self, path: &str, offset: u64, max: usize) -> Option<&[u8]> {
        let id = self.resolve_ino_direct(path)?;
        self.read_inode_at(id, offset, max)
    }

    /// Read up to `max` bytes at `offset` from a live regular-file inode.
    /// Returns `Some(&[])` at or past EOF and `None` if the inode is missing
    /// or not a regular file.
    #[must_use]
    pub fn read_inode_at(&self, id: InodeId, offset: u64, max: usize) -> Option<&[u8]> {
        let Node::File(data) = &self.inodes.get(&id)?.node else {
            return None;
        };
        let len = data.len() as u64;
        if offset >= len {
            return Some(&[]);
        }
        let start = usize::try_from(offset).ok()?;
        let available = data.len().saturating_sub(start);
        let end = start.saturating_add(max.min(available));
        Some(&data[start..end])
    }

    /// Create a new empty regular file with default metadata. Fails if it
    /// already exists or if a parent component is missing or not a directory.
    pub fn create_file(&mut self, path: &str) -> Result<(), FsError> {
        self.create_file_at(path, NodeMeta::file_default(), Timestamp::INITIAL)
    }

    /// Create a new empty regular file with explicit metadata and timestamps.
    pub fn create_file_at(
        &mut self,
        path: &str,
        meta: NodeMeta,
        now: Timestamp,
    ) -> Result<(), FsError> {
        validate_meta(&meta)?;
        let parts = split_absolute(path).ok_or(FsError::InvalidPath)?;
        let (leaf, parents) = parts.split_last().ok_or(FsError::IsDir)?;
        let parent = self.resolve_dir_direct(parents)?;
        if self.dir_child(parent, leaf)?.is_some() {
            return Err(FsError::Exists);
        }
        let id = self.insert_inode(meta, Node::File(Vec::new()), 1)?;
        self.insert_dir_entry(parent, leaf.to_string(), id, now)
    }

    /// Create a new empty directory with default metadata.
    pub fn create_dir(&mut self, path: &str) -> Result<(), FsError> {
        self.create_dir_at(path, NodeMeta::dir_default(), Timestamp::INITIAL)
    }

    /// Create a new empty directory with explicit metadata and timestamps.
    pub fn create_dir_at(
        &mut self,
        path: &str,
        meta: NodeMeta,
        now: Timestamp,
    ) -> Result<(), FsError> {
        validate_meta(&meta)?;
        let parts = split_absolute(path).ok_or(FsError::InvalidPath)?;
        if parts.is_empty() {
            return Err(FsError::Exists);
        }
        let (leaf, parents) = parts.split_last().ok_or(FsError::InvalidPath)?;
        let parent = self.resolve_dir_direct(parents)?;
        if self.dir_child(parent, leaf)?.is_some() {
            return Err(FsError::Exists);
        }
        let id = self.insert_inode(meta, Node::Dir(BTreeMap::new()), 2)?;
        self.insert_dir_entry(parent, leaf.to_string(), id, now)
    }

    /// Create a new symbolic link with default metadata at a canonical path.
    pub fn create_symlink(&mut self, path: &str, target: &str) -> Result<(), FsError> {
        self.create_symlink_at(
            path,
            target,
            NodeMeta::symlink_default(),
            Timestamp::INITIAL,
        )
    }

    /// Create a new symbolic link with explicit metadata and timestamps.
    pub fn create_symlink_at(
        &mut self,
        path: &str,
        target: &str,
        meta: NodeMeta,
        now: Timestamp,
    ) -> Result<(), FsError> {
        validate_meta(&meta)?;
        if target.is_empty() || target.contains('\0') {
            return Err(FsError::InvalidPath);
        }
        let parts = split_absolute(path).ok_or(FsError::InvalidPath)?;
        let (leaf, parents) = parts.split_last().ok_or(FsError::IsDir)?;
        let parent = self.resolve_dir_direct(parents)?;
        if self.dir_child(parent, leaf)?.is_some() {
            return Err(FsError::Exists);
        }
        let id = self.insert_inode(meta, Node::Symlink(target.to_string()), 1)?;
        self.insert_dir_entry(parent, leaf.to_string(), id, now)
    }

    /// Create a new AF_UNIX socket node with explicit metadata and initial
    /// owning kernel socket id.
    pub fn create_socket_at(
        &mut self,
        path: &str,
        meta: NodeMeta,
        now: Timestamp,
        owner: Option<u64>,
    ) -> Result<InodeId, FsError> {
        validate_meta(&meta)?;
        let parts = split_absolute(path).ok_or(FsError::InvalidPath)?;
        let (leaf, parents) = parts.split_last().ok_or(FsError::IsDir)?;
        let parent = self.resolve_dir_direct(parents)?;
        if self.dir_child(parent, leaf)?.is_some() {
            return Err(FsError::Exists);
        }
        let id = self.insert_inode(meta, Node::Socket(owner), 1)?;
        self.insert_dir_entry(parent, leaf.to_string(), id, now)?;
        Ok(id)
    }

    /// Owning socket id for an inode if it is a socket node. Returns `None`
    /// when the inode is missing or not a socket, `Some(None)` for a stale node.
    #[must_use]
    pub fn socket_owner_by_inode(&self, id: InodeId) -> Option<Option<u64>> {
        match &self.inodes.get(&id)?.node {
            Node::Socket(owner) => Some(*owner),
            _ => None,
        }
    }

    /// Owning socket id for a canonical pathname socket node.
    #[must_use]
    pub fn socket_owner(&self, path: &str) -> Option<Option<u64>> {
        let id = self.resolve_ino_direct(path)?;
        self.socket_owner_by_inode(id)
    }

    /// All socket nodes `(inode_id, owner_socket_id)` sorted by inode id,
    /// used by snapshot validation to cross-check bindings.
    #[must_use]
    pub fn socket_bindings(&self) -> Vec<(InodeId, Option<u64>)> {
        self.inodes
            .iter()
            .filter_map(|(id, inode)| match &inode.node {
                Node::Socket(owner) => Some((*id, *owner)),
                _ => None,
            })
            .collect()
    }

    /// Set or clear a socket node's owning kernel socket id. Returns true when
    /// a live socket inode changed owner. Updates ctime.
    pub fn set_socket_owner_by_inode(
        &mut self,
        id: InodeId,
        owner: Option<u64>,
        now: Timestamp,
    ) -> bool {
        let Some(inode) = self.inodes.get_mut(&id) else {
            return false;
        };
        let Node::Socket(current) = &mut inode.node else {
            return false;
        };
        if *current == owner {
            return false;
        }
        *current = owner;
        inode.meta.ctime = now;
        true
    }

    /// Rename `old` to `new` (both canonical absolute paths) with the default
    /// epoch timestamp.
    pub fn rename(&mut self, old: &str, new: &str, noreplace: bool) -> Result<(), FsError> {
        self.rename_at(old, new, noreplace, Timestamp::INITIAL)
    }

    /// Rename `old` to `new` (both canonical absolute paths). When `noreplace`
    /// is true an existing destination fails with [`FsError::Exists`];
    /// otherwise a file/symlink (or an empty directory) at `new` is replaced.
    pub fn rename_at(
        &mut self,
        old: &str,
        new: &str,
        noreplace: bool,
        now: Timestamp,
    ) -> Result<(), FsError> {
        if old == new {
            if self.resolve_ino_direct(old).is_none() {
                return Err(FsError::NotFound);
            }
            if noreplace {
                return Err(FsError::Exists);
            }
            return Ok(());
        }
        if old == "/" || old == "/tmp" || new == "/" {
            return Err(FsError::InvalidPath);
        }
        let old_prefix = format!("{old}/");
        if new.starts_with(&old_prefix) {
            return Err(FsError::InvalidPath);
        }
        let old_parts = split_absolute(old).ok_or(FsError::InvalidPath)?;
        let (old_leaf, old_parents) = old_parts.split_last().ok_or(FsError::IsDir)?;
        let new_parts = split_absolute(new).ok_or(FsError::InvalidPath)?;
        let (new_leaf, new_parents) = new_parts.split_last().ok_or(FsError::IsDir)?;

        let old_parent_id = self.resolve_dir_direct(old_parents)?;
        let old_id = self
            .dir_child(old_parent_id, old_leaf)?
            .ok_or(FsError::NotFound)?;
        let old_is_dir = match self.inodes.get(&old_id).map(|inode| &inode.node) {
            Some(Node::Dir(_)) => true,
            Some(_) => false,
            None => return Err(FsError::NotFound),
        };
        let new_parent_id = self.resolve_dir_direct(new_parents)?;
        let existing_id = self.dir_child(new_parent_id, new_leaf)?;
        let mut remove_existing = false;
        if let Some(existing) = existing_id {
            if noreplace {
                return Err(FsError::Exists);
            }
            if existing == old_id {
                // Renaming one hard link over another link of the same inode is
                // a successful no-op on Linux (without RENAME_NOREPLACE).
                return Ok(());
            }
            let Some(existing_inode) = self.inodes.get(&existing) else {
                return Err(FsError::NotFound);
            };
            match (old_is_dir, &existing_inode.node) {
                (true, Node::Dir(children)) if !children.is_empty() => {
                    return Err(FsError::NotEmpty);
                }
                (true, Node::Dir(_)) => {}
                (true, _) => return Err(FsError::NotDir),
                (false, Node::Dir(_)) => return Err(FsError::IsDir),
                (false, _) => {}
            }
            remove_existing = true;
        }

        // Detach the old directory entry without dropping its inode.
        let removed_old = self.remove_dir_entry_raw(old_parent_id, old_leaf)?;
        if removed_old != old_id {
            return Err(FsError::NotFound);
        }
        if old_is_dir {
            self.adjust_dir_links(old_parent_id, false)?;
        }
        if remove_existing {
            if let Some(existing) = existing_id {
                let _ = self.remove_dir_entry_raw(new_parent_id, new_leaf)?;
                if old_is_dir {
                    self.adjust_dir_links(new_parent_id, false)?;
                    self.remove_inode(existing);
                } else {
                    self.drop_link(existing, Some(now))?;
                }
            }
        }
        self.insert_dir_entry_raw(new_parent_id, new_leaf.to_string(), old_id)?;
        if old_is_dir {
            self.adjust_dir_links(new_parent_id, true)?;
        }
        self.touch_inode_ctime(old_id, now);
        self.touch_dir(old_parent_id, now);
        if new_parent_id != old_parent_id {
            self.touch_dir(new_parent_id, now);
        }
        Ok(())
    }

    /// Remove a non-directory entry (regular file or symlink).
    pub fn unlink_file(&mut self, path: &str) -> Result<(), FsError> {
        self.unlink_file_at(path, Timestamp::INITIAL)
    }

    /// Remove a non-directory entry with explicit timestamps.
    pub fn unlink_file_at(&mut self, path: &str, now: Timestamp) -> Result<(), FsError> {
        let parts = split_absolute(path).ok_or(FsError::InvalidPath)?;
        let (leaf, parents) = parts.split_last().ok_or(FsError::IsDir)?;
        let parent = self.resolve_dir_direct(parents)?;
        let Some(id) = self.dir_child(parent, leaf)? else {
            return Err(FsError::NotFound);
        };
        let Some(inode) = self.inodes.get(&id) else {
            return Err(FsError::NotFound);
        };
        if matches!(inode.node, Node::Dir(_)) {
            return Err(FsError::IsDir);
        }
        let _ = self.remove_dir_entry_raw(parent, leaf)?;
        self.drop_link(id, Some(now))?;
        self.touch_dir(parent, now);
        Ok(())
    }

    /// Remove an empty directory.
    pub fn remove_dir(&mut self, path: &str) -> Result<(), FsError> {
        self.remove_dir_at(path, Timestamp::INITIAL)
    }

    /// Remove an empty directory with explicit timestamps.
    pub fn remove_dir_at(&mut self, path: &str, now: Timestamp) -> Result<(), FsError> {
        let parts = split_absolute(path).ok_or(FsError::InvalidPath)?;
        let (leaf, parents) = parts.split_last().ok_or(FsError::IsDir)?;
        let parent = self.resolve_dir_direct(parents)?;
        let Some(id) = self.dir_child(parent, leaf)? else {
            return Err(FsError::NotFound);
        };
        let Some(inode) = self.inodes.get(&id) else {
            return Err(FsError::NotFound);
        };
        match &inode.node {
            Node::Dir(children) if children.is_empty() => {}
            Node::Dir(_) => return Err(FsError::NotEmpty),
            Node::File(_) | Node::Symlink(_) | Node::CharDevice(_) | Node::Socket(_) => {
                return Err(FsError::NotDir);
            }
        }
        let _ = self.remove_dir_entry_raw(parent, leaf)?;
        self.adjust_dir_links(parent, false)?;
        self.remove_inode(id);
        self.touch_dir(parent, now);
        Ok(())
    }

    /// Create a hard link at canonical `new_path` to non-directory inode at
    /// canonical `existing`. Parents of `new_path` must exist. Updates ctime of
    /// the linked inode and mtime/ctime of the new parent directory.
    pub fn link(&mut self, existing: &str, new_path: &str, now: Timestamp) -> Result<(), FsError> {
        let source_id = self.resolve_ino_direct(existing).ok_or(FsError::NotFound)?;
        let source = self.inodes.get(&source_id).ok_or(FsError::NotFound)?;
        if matches!(source.node, Node::Dir(_)) {
            return Err(FsError::Perm);
        }
        let new_parts = split_absolute(new_path).ok_or(FsError::InvalidPath)?;
        let (leaf, parents) = new_parts.split_last().ok_or(FsError::Exists)?;
        let parent = self.resolve_dir_direct(parents)?;
        if self.dir_child(parent, leaf)?.is_some() {
            return Err(FsError::Exists);
        }
        let links = source.links.checked_add(1).ok_or(FsError::NoSpace)?;
        if let Some(source) = self.inodes.get_mut(&source_id) {
            source.links = links;
            source.meta.ctime = now;
        }
        self.insert_dir_entry(parent, leaf.to_string(), source_id, now)
    }

    /// List a directory in sorted name order. Returns `None` if the path is
    /// missing or not a directory.
    #[must_use]
    pub fn list_dir(&self, path: &str) -> Option<Vec<(String, FileKind)>> {
        let entries = self.list_dir_with_ino(path)?;
        Some(
            entries
                .into_iter()
                .map(|(name, kind, _)| (name, kind))
                .collect(),
        )
    }

    /// List a directory with inode numbers, in sorted name order.
    #[must_use]
    pub fn list_dir_with_ino(&self, path: &str) -> Option<Vec<(String, FileKind, InodeId)>> {
        let dir_id = self.resolve_ino_direct(path)?;
        let inode = self.inodes.get(&dir_id)?;
        let Node::Dir(children) = &inode.node else {
            return None;
        };
        let mut out = Vec::with_capacity(children.len());
        for (name, child_id) in children {
            let child = self.inodes.get(child_id)?;
            out.push((name.clone(), node_kind(&child.node), *child_id));
        }
        Some(out)
    }

    /// Truncate a regular file to zero bytes.
    pub fn truncate(&mut self, path: &str) -> Result<(), FsError> {
        self.truncate_at(path, Timestamp::INITIAL)
    }

    /// Truncate a regular file to zero bytes with explicit timestamps.
    pub fn truncate_at(&mut self, path: &str, now: Timestamp) -> Result<(), FsError> {
        let id = self.resolve_ino_direct(path).ok_or(FsError::NotFound)?;
        let Some(inode) = self.inodes.get_mut(&id) else {
            return Err(FsError::NotFound);
        };
        match &mut inode.node {
            Node::File(data) => {
                data.clear();
                inode.meta.mtime = now;
                inode.meta.ctime = now;
                Ok(())
            }
            Node::Dir(_) => Err(FsError::IsDir),
            Node::CharDevice(_) | Node::Socket(_) => Err(FsError::NotFile),
            Node::Symlink(_) => Err(FsError::NotSymlink),
        }
    }

    /// Replace the metadata of an existing inode with exact values without
    /// touching parent directories or ctime. Used by image decoders/builders
    /// after constructing the tree.
    pub fn set_meta(&mut self, path: &str, meta: NodeMeta) -> Result<(), FsError> {
        validate_meta(&meta)?;
        let id = self.resolve_ino_direct(path).ok_or(FsError::NotFound)?;
        let Some(inode) = self.inodes.get_mut(&id) else {
            return Err(FsError::NotFound);
        };
        inode.meta = meta;
        Ok(())
    }

    /// Change mode bits (`mode & 07777`) and update ctime.
    pub fn set_mode(&mut self, path: &str, mode: u32, now: Timestamp) -> Result<(), FsError> {
        let id = self.resolve_ino_direct(path).ok_or(FsError::NotFound)?;
        self.set_inode_mode(id, mode, now)
    }

    /// Change mode bits (`mode & 07777`) of a live inode id and update ctime.
    pub fn set_inode_mode(
        &mut self,
        id: InodeId,
        mode: u32,
        now: Timestamp,
    ) -> Result<(), FsError> {
        let Some(inode) = self.inodes.get_mut(&id) else {
            return Err(FsError::NotFound);
        };
        inode.meta.mode = mode & MODE_MASK;
        inode.meta.ctime = now;
        Ok(())
    }

    /// Change owner/group fields (`None` leaves a field unchanged) and update
    /// ctime when a field changes.
    pub fn set_owner(
        &mut self,
        path: &str,
        uid: Option<u32>,
        gid: Option<u32>,
        now: Timestamp,
    ) -> Result<(), FsError> {
        let id = self.resolve_ino_direct(path).ok_or(FsError::NotFound)?;
        let Some(inode) = self.inodes.get_mut(&id) else {
            return Err(FsError::NotFound);
        };
        if let Some(uid) = uid {
            inode.meta.uid = uid;
        }
        if let Some(gid) = gid {
            inode.meta.gid = gid;
        }
        // Linux's chown_common marks ATTR_CTIME even when the IDs are unchanged
        // (including fchown(fd, -1, -1)).
        inode.meta.ctime = now;
        Ok(())
    }

    /// Set atime and/or mtime (`None` leaves that stamp unchanged); updates
    /// ctime when at least one stamp is set. Both `None` is a no-op.
    pub fn set_times(
        &mut self,
        path: &str,
        atime: Option<Timestamp>,
        mtime: Option<Timestamp>,
        now: Timestamp,
    ) -> Result<(), FsError> {
        if atime.is_none() && mtime.is_none() {
            return self.metadata(path).map(|_| ()).ok_or(FsError::NotFound);
        }
        let id = self.resolve_ino_direct(path).ok_or(FsError::NotFound)?;
        let Some(inode) = self.inodes.get_mut(&id) else {
            return Err(FsError::NotFound);
        };
        if let Some(atime) = atime {
            inode.meta.atime = atime;
        }
        if let Some(mtime) = mtime {
            inode.meta.mtime = mtime;
        }
        inode.meta.ctime = now;
        Ok(())
    }

    /// Number of directory entries reachable from the root (hard links count
    /// once per directory entry; the root itself is not counted).
    #[must_use]
    pub fn entry_count(&self) -> usize {
        let mut total = 0usize;
        let mut seen_dirs = BTreeSet::new();
        let mut stack = vec![self.root];
        while let Some(dir_id) = stack.pop() {
            if !seen_dirs.insert(dir_id) {
                continue;
            }
            let Some(inode) = self.inodes.get(&dir_id) else {
                continue;
            };
            let Node::Dir(children) = &inode.node else {
                continue;
            };
            total = total.saturating_add(children.len());
            for child_id in children.values() {
                if let Some(child) = self.inodes.get(child_id) {
                    if matches!(child.node, Node::Dir(_)) {
                        stack.push(*child_id);
                    }
                }
            }
        }
        total
    }

    /// One past the highest inode id allocated in this filesystem.
    #[must_use]
    pub fn next_inode(&self) -> InodeId {
        self.next_inode
    }

    /// Total bytes stored in reachable regular files (each inode counted once).
    #[must_use]
    pub fn total_bytes(&self) -> u64 {
        let mut total = 0u64;
        let mut seen = BTreeSet::new();
        let mut stack = vec![self.root];
        while let Some(id) = stack.pop() {
            if !seen.insert(id) {
                continue;
            }
            let Some(inode) = self.inodes.get(&id) else {
                continue;
            };
            match &inode.node {
                Node::File(data) => total = total.saturating_add(data.len() as u64),
                Node::Dir(children) => stack.extend(children.values().copied()),
                Node::Symlink(_) | Node::CharDevice(_) | Node::Socket(_) => {}
            }
        }
        total
    }

    /// Size in bytes of the largest reachable regular file.
    #[must_use]
    pub fn max_file_size(&self) -> u64 {
        let mut max = 0u64;
        let mut seen = BTreeSet::new();
        let mut stack = vec![self.root];
        while let Some(id) = stack.pop() {
            if !seen.insert(id) {
                continue;
            }
            let Some(inode) = self.inodes.get(&id) else {
                continue;
            };
            match &inode.node {
                Node::File(data) => max = max.max(data.len() as u64),
                Node::Dir(children) => stack.extend(children.values().copied()),
                Node::Symlink(_) | Node::CharDevice(_) | Node::Socket(_) => {}
            }
        }
        max
    }

    /// Change the length of a regular file (`ftruncate`), zero-filling any
    /// extension and enforcing the per-file and total filesystem limits.
    pub fn set_len(
        &mut self,
        path: &str,
        len: u64,
        max_file_bytes: u64,
        max_total_bytes: u64,
    ) -> Result<(), FsError> {
        self.set_len_at(
            path,
            len,
            max_file_bytes,
            max_total_bytes,
            Timestamp::INITIAL,
        )
    }

    /// Time-aware [`MemFs::set_len`] used by syscalls.
    pub fn set_len_at(
        &mut self,
        path: &str,
        len: u64,
        max_file_bytes: u64,
        max_total_bytes: u64,
        now: Timestamp,
    ) -> Result<(), FsError> {
        if len > max_file_bytes {
            return Err(FsError::TooBig);
        }
        let len = usize::try_from(len).map_err(|_| FsError::TooBig)?;
        let total_before = self.total_bytes();
        let id = self.resolve_ino_direct(path).ok_or(FsError::NotFound)?;
        let Some(inode) = self.inodes.get_mut(&id) else {
            return Err(FsError::NotFound);
        };
        let Node::File(file) = &mut inode.node else {
            return Err(match &inode.node {
                Node::Dir(_) => FsError::IsDir,
                Node::CharDevice(_) | Node::Socket(_) => FsError::NotFile,
                _ => FsError::NotSymlink,
            });
        };
        if len > file.len() {
            let growth = (len - file.len()) as u64;
            if total_before.saturating_add(growth) > max_total_bytes {
                return Err(FsError::NoSpace);
            }
            file.resize(len, 0);
        } else {
            file.truncate(len);
        }
        inode.meta.mtime = now;
        inode.meta.ctime = now;
        Ok(())
    }

    /// Write `data` at `offset` into an existing regular file, zero-filling any
    /// gap. Enforces per-file and total filesystem limits before modifying the
    /// file. Returns the number of bytes written.
    pub fn write_at(
        &mut self,
        path: &str,
        offset: u64,
        data: &[u8],
        max_file_bytes: u64,
        max_total_bytes: u64,
    ) -> Result<usize, FsError> {
        self.write_at_time(
            path,
            offset,
            data,
            max_file_bytes,
            max_total_bytes,
            Timestamp::INITIAL,
        )
    }

    /// Time-aware [`MemFs::write_at`] used by syscalls.
    pub fn write_at_time(
        &mut self,
        path: &str,
        offset: u64,
        data: &[u8],
        max_file_bytes: u64,
        max_total_bytes: u64,
        now: Timestamp,
    ) -> Result<usize, FsError> {
        let total_before = self.total_bytes();
        let id = self.resolve_ino_direct(path).ok_or(FsError::NotFound)?;
        let Some(inode) = self.inodes.get_mut(&id) else {
            return Err(FsError::NotFound);
        };
        let Node::File(file) = &mut inode.node else {
            return Err(match &inode.node {
                Node::Dir(_) => FsError::IsDir,
                Node::CharDevice(_) | Node::Socket(_) => FsError::NotFile,
                _ => FsError::NotSymlink,
            });
        };
        let offset_usize = usize::try_from(offset).map_err(|_| FsError::TooBig)?;
        let end = offset_usize
            .checked_add(data.len())
            .ok_or(FsError::TooBig)?;
        if end as u64 > max_file_bytes {
            return Err(FsError::TooBig);
        }
        let old_len = file.len();
        let new_len = old_len.max(end);
        let growth = (new_len - old_len) as u64;
        if growth > 0 && total_before.saturating_add(growth) > max_total_bytes {
            return Err(FsError::NoSpace);
        }
        if new_len > old_len {
            file.resize(new_len, 0);
        }
        file[offset_usize..offset_usize + data.len()].copy_from_slice(data);
        if !data.is_empty() {
            inode.meta.mtime = now;
            inode.meta.ctime = now;
        }
        Ok(data.len())
    }

    /// Copy `data` into an existing regular-file inode at `offset`, clamped to
    /// the file's current length. This is the shared-mapping write-back helper:
    /// it never extends or allocates, updates mtime/ctime when bytes change,
    /// and returns `NotFound` for a removed/detached inode or `NotFile` for
    /// non-regular inodes.
    pub fn write_inode_existing_at(
        &mut self,
        id: InodeId,
        offset: u64,
        data: &[u8],
        now: Timestamp,
    ) -> Result<(), FsError> {
        let Some(inode) = self.inodes.get_mut(&id) else {
            return Err(FsError::NotFound);
        };
        let Node::File(file) = &mut inode.node else {
            return Err(match &inode.node {
                Node::Dir(_) => FsError::IsDir,
                Node::CharDevice(_) | Node::Socket(_) => FsError::NotFile,
                _ => FsError::NotSymlink,
            });
        };
        if data.is_empty() || offset >= file.len() as u64 {
            return Ok(());
        }
        let start = usize::try_from(offset).map_err(|_| FsError::TooBig)?;
        let take = (file.len() - start).min(data.len());
        file[start..start + take].copy_from_slice(&data[..take]);
        inode.meta.mtime = now;
        inode.meta.ctime = now;
        Ok(())
    }

    /// Validate the inode graph and metadata: root exists as a directory,
    /// every directory entry references an existing inode, directories have a
    /// single parent and no cycles, no unreachable inodes exist, names/paths are
    /// valid, metadata is valid and stored link counts match the graph.
    ///
    /// # Errors
    ///
    /// Returns a description of the first corruption found.
    pub fn validate(&self) -> Result<(), String> {
        if self.next_inode == 0 {
            return Err("next inode id is zero".to_string());
        }
        if self.root != ROOT_INODE {
            return Err("root inode id must be 1".to_string());
        }
        let root = self
            .inodes
            .get(&self.root)
            .ok_or_else(|| "root inode is missing".to_string())?;
        if !matches!(root.node, Node::Dir(_)) {
            return Err("root inode is not a directory".to_string());
        }
        for (&id, inode) in &self.inodes {
            if id == 0 {
                return Err("inode id 0 is invalid".to_string());
            }
            if id >= self.next_inode {
                return Err(format!("inode {id} is not below next_inode"));
            }
            if !inode.meta.is_valid() {
                return Err(format!("inode {id} has invalid metadata"));
            }
            if inode.links == 0 {
                return Err(format!("inode {id} has invalid link count"));
            }
            if let Node::Symlink(target) = &inode.node {
                if target.is_empty() || target.contains('\0') || target.len() > crate::PATH_MAX {
                    return Err(format!("inode {id} has an invalid symlink target"));
                }
            }
            if let Node::CharDevice(device) = &inode.node {
                if !device.is_valid() {
                    return Err(format!("inode {id} has an invalid character device id"));
                }
            }
            if let Node::Socket(Some(0)) = &inode.node {
                return Err(format!("inode {id} has socket owner id zero"));
            }
        }
        let mut visited_dirs = BTreeSet::new();
        let mut linked: BTreeMap<InodeId, u32> = BTreeMap::new();
        // Stack entries are (directory inode id, path), processed iteratively.
        let mut stack: Vec<(InodeId, String)> = vec![(self.root, "/".to_string())];
        while let Some((dir_id, path)) = stack.pop() {
            if !visited_dirs.insert(dir_id) {
                return Err(format!(
                    "directory inode {dir_id} is reachable more than once"
                ));
            }
            let Some(inode) = self.inodes.get(&dir_id) else {
                return Err(format!("directory inode {dir_id} is missing"));
            };
            let Node::Dir(children) = &inode.node else {
                return Err(format!("inode {dir_id} is not a directory"));
            };
            let mut child_dirs = 0u32;
            for (name, &child_id) in children {
                if name.is_empty()
                    || name == "."
                    || name == ".."
                    || name.contains('/')
                    || name.contains('\0')
                {
                    return Err(format!(
                        "directory inode {dir_id} has invalid entry {name:?}"
                    ));
                }
                let child_path = if path == "/" {
                    format!("/{name}")
                } else {
                    format!("{path}/{name}")
                };
                if child_path.len() > crate::PATH_MAX {
                    return Err("filesystem path exceeds PATH_MAX".to_string());
                }
                let Some(child) = self.inodes.get(&child_id) else {
                    return Err(format!("entry {child_path} references a missing inode"));
                };
                match &child.node {
                    Node::Dir(_) => {
                        child_dirs = child_dirs
                            .checked_add(1)
                            .ok_or_else(|| "directory link count overflow".to_string())?;
                        stack.push((child_id, child_path));
                    }
                    Node::File(_) | Node::Symlink(_) | Node::CharDevice(_) | Node::Socket(_) => {
                        let count = linked.entry(child_id).or_insert(0);
                        *count = count
                            .checked_add(1)
                            .ok_or_else(|| "link count overflow".to_string())?;
                    }
                }
            }
            let expected = 2u32
                .checked_add(child_dirs)
                .ok_or_else(|| "directory link count overflow".to_string())?;
            if inode.links != expected {
                return Err(format!(
                    "directory inode {dir_id} has link count {}, expected {expected}",
                    inode.links
                ));
            }
        }
        for (&id, inode) in &self.inodes {
            if matches!(inode.node, Node::Dir(_)) {
                continue;
            }
            let count = linked.get(&id).copied().unwrap_or(0);
            if count == 0 {
                return Err(format!("non-directory inode {id} is unreachable"));
            }
            if inode.links != count {
                return Err(format!(
                    "inode {id} has link count {}, expected {count}",
                    inode.links
                ));
            }
        }
        let reachable = visited_dirs.len() + linked.len();
        if reachable != self.inodes.len() {
            return Err("filesystem contains unreachable inodes".to_string());
        }
        Ok(())
    }

    fn resolve_ino_direct(&self, path: &str) -> Option<InodeId> {
        let parts = split_absolute(path)?;
        let mut id = self.root;
        for part in parts {
            let inode = self.inodes.get(&id)?;
            let Node::Dir(children) = &inode.node else {
                return None;
            };
            id = *children.get(part)?;
        }
        Some(id)
    }

    fn resolve_dir_direct(&self, parents: &[&str]) -> Result<InodeId, FsError> {
        let mut id = self.root;
        for part in parents {
            let inode = self.inodes.get(&id).ok_or(FsError::NotFound)?;
            let Node::Dir(children) = &inode.node else {
                return Err(FsError::NotDir);
            };
            id = *children.get(*part).ok_or(FsError::NotFound)?;
            let child = self.inodes.get(&id).ok_or(FsError::NotFound)?;
            if !matches!(child.node, Node::Dir(_)) {
                return Err(FsError::NotDir);
            }
        }
        Ok(id)
    }

    fn ensure_parent_dirs(&mut self, parents: &[&str]) -> Result<InodeId, FsError> {
        let mut id = self.root;
        for part in parents {
            let Some(inode) = self.inodes.get(&id) else {
                return Err(FsError::NotFound);
            };
            let Node::Dir(children) = &inode.node else {
                return Err(FsError::NotDir);
            };
            if let Some(&child_id) = children.get(*part) {
                let Some(child) = self.inodes.get(&child_id) else {
                    return Err(FsError::NotFound);
                };
                if !matches!(child.node, Node::Dir(_)) {
                    return Err(FsError::NotDir);
                }
                id = child_id;
            } else {
                let child_id =
                    self.insert_inode(NodeMeta::dir_default(), Node::Dir(BTreeMap::new()), 2)?;
                self.insert_dir_entry_structural(id, (*part).to_string(), child_id)?;
                id = child_id;
            }
        }
        Ok(id)
    }

    fn dir_child(&self, parent: InodeId, leaf: &str) -> Result<Option<InodeId>, FsError> {
        let inode = self.inodes.get(&parent).ok_or(FsError::NotFound)?;
        let Node::Dir(children) = &inode.node else {
            return Err(FsError::NotDir);
        };
        Ok(children.get(leaf).copied())
    }

    fn insert_inode(&mut self, meta: NodeMeta, node: Node, links: u32) -> Result<InodeId, FsError> {
        validate_meta(&meta)?;
        let id = self.next_inode;
        let next = id.checked_add(1).ok_or(FsError::NoSpace)?;
        if id == 0 {
            return Err(FsError::NoSpace);
        }
        self.next_inode = next;
        self.inodes.insert(id, Inode { meta, node, links });
        Ok(id)
    }

    fn insert_dir_entry(
        &mut self,
        parent: InodeId,
        name: String,
        child: InodeId,
        now: Timestamp,
    ) -> Result<(), FsError> {
        self.insert_dir_entry_structural(parent, name, child)?;
        self.touch_dir(parent, now);
        Ok(())
    }

    fn insert_dir_entry_structural(
        &mut self,
        parent: InodeId,
        name: String,
        child: InodeId,
    ) -> Result<(), FsError> {
        let child_is_dir = self
            .inodes
            .get(&child)
            .map(|inode| matches!(inode.node, Node::Dir(_)))
            .ok_or(FsError::NotFound)?;
        self.insert_dir_entry_raw(parent, name, child)?;
        if child_is_dir {
            self.adjust_dir_links(parent, true)?;
        }
        Ok(())
    }

    fn insert_dir_entry_raw(
        &mut self,
        parent: InodeId,
        name: String,
        child: InodeId,
    ) -> Result<(), FsError> {
        let Some(inode) = self.inodes.get_mut(&parent) else {
            return Err(FsError::NotFound);
        };
        let Node::Dir(children) = &mut inode.node else {
            return Err(FsError::NotDir);
        };
        if children.contains_key(&name) {
            return Err(FsError::Exists);
        }
        children.insert(name, child);
        Ok(())
    }

    fn remove_dir_entry_raw(&mut self, parent: InodeId, name: &str) -> Result<InodeId, FsError> {
        let Some(inode) = self.inodes.get_mut(&parent) else {
            return Err(FsError::NotFound);
        };
        let Node::Dir(children) = &mut inode.node else {
            return Err(FsError::NotDir);
        };
        children.remove(name).ok_or(FsError::NotFound)
    }

    fn detach_entry_structural(
        &mut self,
        parent: InodeId,
        name: &str,
        child: InodeId,
        is_dir: bool,
    ) -> Result<(), FsError> {
        let _ = self.remove_dir_entry_raw(parent, name)?;
        if is_dir {
            self.adjust_dir_links(parent, false)?;
            self.remove_inode(child);
        } else {
            self.drop_link(child, None)?;
        }
        Ok(())
    }

    fn remove_dir_subtree(&mut self, dir_id: InodeId) -> Result<(), FsError> {
        let children: Vec<(String, InodeId)> = {
            let inode = self.inodes.get(&dir_id).ok_or(FsError::NotFound)?;
            let Node::Dir(children) = &inode.node else {
                return Err(FsError::NotDir);
            };
            children
                .iter()
                .map(|(name, id)| (name.clone(), *id))
                .collect()
        };
        for (_, child) in children {
            let is_dir = matches!(
                self.inodes.get(&child).map(|inode| &inode.node),
                Some(Node::Dir(_))
            );
            if is_dir {
                self.remove_dir_subtree(child)?;
            } else {
                self.drop_link(child, None)?;
            }
        }
        self.remove_inode(dir_id);
        Ok(())
    }

    fn adjust_dir_links(&mut self, dir: InodeId, add: bool) -> Result<(), FsError> {
        let Some(inode) = self.inodes.get_mut(&dir) else {
            return Err(FsError::NotFound);
        };
        if add {
            inode.links = inode.links.checked_add(1).ok_or(FsError::NoSpace)?;
        } else {
            let next = inode.links.checked_sub(1).ok_or(FsError::NotFound)?;
            if next < 2 {
                return Err(FsError::NotFound);
            }
            inode.links = next;
        }
        Ok(())
    }

    fn drop_link(&mut self, id: InodeId, now: Option<Timestamp>) -> Result<(), FsError> {
        let next = {
            let Some(inode) = self.inodes.get_mut(&id) else {
                return Err(FsError::NotFound);
            };
            let next = inode.links.checked_sub(1).ok_or(FsError::NotFound)?;
            inode.links = next;
            if next > 0 {
                if let Some(now) = now {
                    inode.meta.ctime = now;
                }
            }
            next
        };
        if next == 0 {
            self.inodes.remove(&id);
        }
        Ok(())
    }

    fn remove_inode(&mut self, id: InodeId) {
        self.inodes.remove(&id);
    }

    fn touch_dir(&mut self, id: InodeId, now: Timestamp) {
        if let Some(inode) = self.inodes.get_mut(&id) {
            inode.meta.mtime = now;
            inode.meta.ctime = now;
        }
    }

    fn touch_inode_ctime(&mut self, id: InodeId, now: Timestamp) {
        if let Some(inode) = self.inodes.get_mut(&id) {
            inode.meta.ctime = now;
        }
    }
}

impl PartialEq for MemFs {
    fn eq(&self, other: &Self) -> bool {
        // Semantic equality: same tree, metadata, hardlink grouping and link
        // counts, independent of internal inode ids and allocation order.
        let mut map: BTreeMap<InodeId, InodeId> = BTreeMap::new();
        let mut reverse: BTreeMap<InodeId, InodeId> = BTreeMap::new();
        fn walk(
            a: &MemFs,
            b: &MemFs,
            a_id: InodeId,
            b_id: InodeId,
            map: &mut BTreeMap<InodeId, InodeId>,
            reverse: &mut BTreeMap<InodeId, InodeId>,
        ) -> bool {
            if let Some(&mapped) = map.get(&a_id) {
                return mapped == b_id;
            }
            if let Some(&mapped) = reverse.get(&b_id) {
                return mapped == a_id;
            }
            map.insert(a_id, b_id);
            reverse.insert(b_id, a_id);
            let (Some(ai), Some(bi)) = (a.inodes.get(&a_id), b.inodes.get(&b_id)) else {
                return false;
            };
            if ai.meta != bi.meta || ai.links != bi.links {
                return false;
            }
            match (&ai.node, &bi.node) {
                (Node::File(a_data), Node::File(b_data)) => a_data == b_data,
                (Node::Symlink(a_target), Node::Symlink(b_target)) => a_target == b_target,
                (Node::CharDevice(a_device), Node::CharDevice(b_device)) => a_device == b_device,
                (Node::Socket(a_owner), Node::Socket(b_owner)) => a_owner == b_owner,
                (Node::Dir(a_children), Node::Dir(b_children)) => {
                    if a_children.len() != b_children.len() {
                        return false;
                    }
                    a_children.iter().zip(b_children.iter()).all(
                        |((a_name, &a_child), (b_name, &b_child))| {
                            a_name == b_name && walk(a, b, a_child, b_child, map, reverse)
                        },
                    )
                }
                _ => false,
            }
        }
        walk(self, other, self.root, other.root, &mut map, &mut reverse)
    }
}

impl Eq for MemFs {}

fn validate_meta(meta: &NodeMeta) -> Result<(), FsError> {
    if meta.is_valid() {
        Ok(())
    } else {
        Err(FsError::InvalidPath)
    }
}

fn node_kind(node: &Node) -> FileKind {
    match node {
        Node::File(_) => FileKind::File,
        Node::Dir(_) => FileKind::Dir,
        Node::Symlink(_) => FileKind::Symlink,
        Node::CharDevice(_) => FileKind::CharDevice,
        Node::Socket(_) => FileKind::Socket,
    }
}

fn split_absolute(path: &str) -> Option<Vec<&str>> {
    if !path.starts_with('/') || path.contains('\0') {
        return None;
    }
    let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
    Some(parts)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file_inode(data: &[u8], links: u32) -> Inode {
        Inode {
            meta: NodeMeta::file_default(),
            node: Node::File(data.to_vec()),
            links,
        }
    }

    #[test]
    fn validate_rejects_corrupt_inode_graphs() {
        let mut fs = MemFs::new();
        fs.add_file("/a", b"x").unwrap();
        fs.add_hard_link("/a", "/b").unwrap();
        fs.add_dir("/d").unwrap();
        assert_eq!(fs.validate(), Ok(()));

        // Directory cycle.
        if let Node::Dir(children) = &mut fs.inodes.get_mut(&ROOT_INODE).unwrap().node {
            children.insert("cycle".to_string(), ROOT_INODE);
        }
        fs.inodes.get_mut(&ROOT_INODE).unwrap().links = 5;
        assert!(fs.validate().unwrap_err().contains("more than once"));
        fs.inodes.get_mut(&ROOT_INODE).unwrap().links = 4;
        // entry_count is cycle-safe.
        assert!(fs.entry_count() >= 3);
        if let Node::Dir(children) = &mut fs.inodes.get_mut(&ROOT_INODE).unwrap().node {
            children.remove("cycle");
        }
        assert_eq!(fs.validate(), Ok(()));

        // Missing child reference.
        if let Node::Dir(children) = &mut fs.inodes.get_mut(&ROOT_INODE).unwrap().node {
            children.insert("missing".to_string(), 99);
        }
        assert!(fs.validate().unwrap_err().contains("missing inode"));
        if let Node::Dir(children) = &mut fs.inodes.get_mut(&ROOT_INODE).unwrap().node {
            children.remove("missing");
        }
        assert_eq!(fs.validate(), Ok(()));

        // Invalid metadata: mode bits, nanoseconds, bad symlink target.
        fs.inodes.get_mut(&3).unwrap().meta.mode = 0o10000;
        assert!(fs.validate().unwrap_err().contains("invalid metadata"));
        fs.inodes.get_mut(&3).unwrap().meta.mode = 0o644;
        fs.inodes.get_mut(&3).unwrap().meta.mtime.nsec = 1_000_000_000;
        assert!(fs.validate().unwrap_err().contains("invalid metadata"));
        fs.inodes.get_mut(&3).unwrap().meta.mtime.nsec = 0;
        fs.inodes.insert(
            50,
            Inode {
                meta: NodeMeta::symlink_default(),
                node: Node::Symlink(String::new()),
                links: 1,
            },
        );
        fs.next_inode = 51;
        assert!(fs.validate().unwrap_err().contains("symlink target"));
        fs.inodes.remove(&50);
        fs.next_inode = 5;
        assert_eq!(fs.validate(), Ok(()));

        // Invalid entry names.
        if let Node::Dir(children) = &mut fs.inodes.get_mut(&ROOT_INODE).unwrap().node {
            children.insert("bad/name".to_string(), 3);
        }
        assert!(fs.validate().unwrap_err().contains("invalid entry"));
        if let Node::Dir(children) = &mut fs.inodes.get_mut(&ROOT_INODE).unwrap().node {
            children.remove("bad/name");
        }

        // Wrong link count for a hard-linked file and for a directory.
        fs.inodes.get_mut(&3).unwrap().links = 3;
        assert!(fs.validate().unwrap_err().contains("link count"));
        fs.inodes.get_mut(&3).unwrap().links = 2;
        fs.inodes.get_mut(&4).unwrap().links = 3;
        assert!(fs.validate().unwrap_err().contains("link count"));
        fs.inodes.get_mut(&4).unwrap().links = 2;
        assert_eq!(fs.validate(), Ok(()));

        // Unreachable inode and unreachable directory.
        fs.inodes.insert(60, file_inode(b"orphan", 1));
        fs.next_inode = 61;
        assert!(fs.validate().unwrap_err().contains("unreachable"));
        fs.inodes.remove(&60);
        fs.next_inode = 5;
        let mut orphan_dir = Inode {
            meta: NodeMeta::dir_default(),
            node: Node::Dir(BTreeMap::new()),
            links: 2,
        };
        assert_eq!(fs.validate(), Ok(()));
        orphan_dir.links = 2;
        fs.inodes.insert(70, orphan_dir);
        fs.next_inode = 71;
        assert!(fs.validate().unwrap_err().contains("unreachable"));
        fs.inodes.remove(&70);
        fs.next_inode = 5;

        // Unreachable non-directory inode also breaks equality/validation.
        fs.root = 2;
        assert!(fs.validate().unwrap_err().contains("root inode"));
        fs.root = ROOT_INODE;
        assert_eq!(fs.validate(), Ok(()));
    }

    #[test]
    fn socket_nodes_carry_owner_metadata_and_follow_links() {
        let mut fs = MemFs::with_default_devices();
        let meta = NodeMeta::new(0o750, 123, 456, Timestamp::INITIAL);
        let id = fs
            .create_socket_at("/run.sock", meta, Timestamp::INITIAL, Some(7))
            .unwrap();
        assert_eq!(fs.node_info("/run.sock").unwrap().kind, FileKind::Socket);
        assert_eq!(fs.node_info("/run.sock").unwrap().mode, 0o750);
        assert_eq!(fs.node_info("/run.sock").unwrap().size, 0);
        assert_eq!(fs.socket_owner("/run.sock"), Some(Some(7)));
        assert_eq!(fs.socket_owner_by_inode(id), Some(Some(7)));
        assert_eq!(fs.kind("/run.sock"), Some(FileKind::Socket));
        assert!(
            fs.create_socket_at("/run.sock", meta, Timestamp::INITIAL, Some(8))
                .is_err()
        );
        fs.add_hard_link("/run.sock", "/run-link.sock").unwrap();
        fs.rename("/run-link.sock", "/renamed.sock", false).unwrap();
        assert_eq!(fs.socket_owner("/renamed.sock"), Some(Some(7)));
        assert!(fs.set_socket_owner_by_inode(id, None, Timestamp::INITIAL));
        assert_eq!(fs.socket_owner("/run.sock"), Some(None));
        assert_eq!(fs.socket_owner("/renamed.sock"), Some(None));
        assert!(!fs.set_socket_owner_by_inode(2, Some(1), Timestamp::INITIAL));
        assert_eq!(
            fs.write_inode_existing_at(id, 0, b"x", Timestamp::INITIAL),
            Err(FsError::NotFile)
        );
        assert_eq!(fs.validate(), Ok(()));
        assert_eq!(crate::Limits::default().max_sockets, 64);
    }

    #[test]
    fn inode_helpers_follow_rename_hardlinks_and_clamp_write_back() {
        let mut fs = MemFs::new();
        assert_eq!(fs.next_inode(), 3);
        fs.add_file("/a", b"abcdef").unwrap();
        assert_eq!(fs.next_inode(), 4);
        let info = fs.node_info("/a").unwrap();
        let id = info.ino;
        fs.add_hard_link("/a", "/b").unwrap();
        fs.rename("/a", "/c", false).unwrap();
        assert_eq!(fs.inode_info(id).unwrap().kind, FileKind::File);
        assert_eq!(fs.read_inode_at(id, 0, 10).unwrap(), b"abcdef");
        assert_eq!(fs.read_inode_at(id, 2, 2).unwrap(), b"cd");
        assert_eq!(fs.read_inode_at(id, 6, 4).unwrap(), b"");
        assert_eq!(fs.read_inode_at(id, u64::MAX, 4).unwrap(), b"");
        assert_eq!(fs.read_inode_at(999, 0, 4), None);

        // Write-back copies only within current file length and never grows.
        let earlier = Timestamp { sec: 10, nsec: 0 };
        let now = Timestamp { sec: 20, nsec: 0 };
        fs.set_meta(
            "/b",
            NodeMeta {
                mtime: earlier,
                ctime: earlier,
                ..NodeMeta::file_default()
            },
        )
        .unwrap();
        fs.write_inode_existing_at(id, 4, b"WXYZ", now).unwrap();
        assert_eq!(fs.read_at("/c", 0, 100).unwrap(), b"abcdWX");
        assert_eq!(fs.metadata("/c").unwrap().mtime, now);
        assert_eq!(fs.metadata("/c").unwrap().ctime, now);
        fs.write_inode_existing_at(id, 6, b"ignored", now).unwrap();
        assert_eq!(fs.read_at("/c", 0, 100).unwrap(), b"abcdWX");
        fs.write_inode_existing_at(id, 0, b"", now).unwrap();
        fs.add_dir("/dir").unwrap();
        let dir_id = fs.node_info("/dir").unwrap().ino;
        assert_eq!(
            fs.write_inode_existing_at(dir_id, 0, b"x", now),
            Err(FsError::IsDir)
        );
        fs.unlink_file_at("/b", now).unwrap();
        fs.unlink_file_at("/c", now).unwrap();
        assert_eq!(fs.inode_info(id), None);
        assert_eq!(
            fs.write_inode_existing_at(id, 0, b"x", now),
            Err(FsError::NotFound)
        );
        assert_eq!(fs.read_inode_at(id, 0, 4), None);
    }
}

#[cfg(test)]
mod device_tests {
    use super::*;

    #[test]
    fn device_ids_encode_decode_and_defaults_preserve_existing_entries() {
        for (major, minor) in [
            (1, 3),
            (1, 5),
            (1, 7),
            (1, 8),
            (1, 9),
            (5, 0),
            (0xabc, 0x12345),
        ] {
            let device = DeviceId::new(major, minor).unwrap();
            assert_eq!(DeviceId::decode_rdev(device.encode_rdev()), device);
        }
        assert_eq!(DeviceId::new(1, 3).unwrap().encode_rdev(), 0x103);
        assert_eq!(DeviceId::new(5, 0).unwrap().encode_rdev(), 0x500);
        assert_eq!(
            DeviceId::decode_rdev(0x10012c),
            DeviceId::new(1, 300).unwrap()
        );
        assert!(DeviceId::new(0x1000, 0).is_none());
        assert!(DeviceId::new(0, 0x10_0000).is_none());
        assert_eq!(
            DeviceId::new(1, 3).unwrap().kind(),
            Some(CharDeviceKind::Null)
        );
        assert_eq!(DeviceId::new(66, 77).unwrap().kind(), None);

        let fresh = MemFs::new();
        assert_eq!(fresh.kind("/dev"), None);
        let fs = MemFs::with_default_devices();
        fs.validate().unwrap();
        assert_eq!(fs.kind("/dev"), Some(FileKind::Dir));
        assert_eq!(fs.kind("/dev/null"), Some(FileKind::CharDevice));
        assert_eq!(
            fs.node_info("/dev/null").unwrap().device,
            Some(DeviceId::new(1, 3).unwrap())
        );
        assert_eq!(fs.metadata("/dev/null").unwrap().mode, 0o666);
        assert_eq!(fs.metadata("/dev/null").unwrap().uid, 0);
        assert_eq!(fs.read_link("/dev/fd").unwrap(), "/proc/self/fd");

        let mut existing = MemFs::new();
        existing.add_file("/dev/null", b"override").unwrap();
        existing.add_default_devices();
        assert_eq!(existing.kind("/dev/null"), Some(FileKind::File));
        assert_eq!(
            existing.read_at("/dev/null", 0, 100),
            Some(&b"override"[..])
        );
        assert_eq!(existing.kind("/dev/zero"), Some(FileKind::CharDevice));
        existing.validate().unwrap();
    }
}
