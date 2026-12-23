//! In-memory filesystem for Dinoe's user-space kernel.
//!
//! There is no host passthrough: every guest file lives inside this tree, so a
//! guest cannot name a host path, follow a host symlink, or race the host
//! filesystem. Paths are normalized (`..` clamps at root), symlinks are
//! resolved inside the tree with a bounded expansion count, and every byte
//! written by a guest is charged against the sandbox's limits.

use std::collections::{BTreeMap, VecDeque};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum number of symlinks expanded while resolving one path.
pub const MAX_SYMLINK_DEPTH: usize = 40;

/// A node in the in-memory filesystem.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Node {
    /// Regular file contents.
    File(Vec<u8>),
    /// Directory entries keyed by name.
    Dir(BTreeMap<String, Node>),
    /// Symbolic link target (stored verbatim, relative or absolute).
    Symlink(String),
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
}

/// Metadata for one filesystem node (used to build `struct stat`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodeInfo {
    /// Entry kind.
    pub kind: FileKind,
    /// Size in bytes (file length, or symlink target length).
    pub size: u64,
}

/// An in-memory filesystem tree. The root is always a directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemFs {
    root: BTreeMap<String, Node>,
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
        let mut root = BTreeMap::new();
        root.insert("tmp".to_string(), Node::Dir(BTreeMap::new()));
        Self { root }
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
            match part.as_str() {
                "." => continue,
                ".." => {
                    stack.pop();
                    continue;
                }
                _ => {}
            }
            let mut cursor = &self.root;
            for comp in &stack {
                match cursor.get(comp) {
                    Some(Node::Dir(children)) => cursor = children,
                    Some(_) => return Err(FsError::NotDir),
                    None => return Err(FsError::NotFound),
                }
            }
            let is_last = pending.is_empty();
            match cursor.get(&part) {
                Some(Node::Symlink(target)) if follow_final || !is_last => {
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
                }
                Some(_) => stack.push(part),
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

    /// Add or replace a file, creating parent directories as needed.
    pub fn add_file(&mut self, path: &str, data: &[u8]) -> Result<(), FsError> {
        let normalized = Self::normalize("/", path);
        let parts = split_absolute(&normalized).ok_or(FsError::InvalidPath)?;
        if parts.is_empty() {
            return Err(FsError::IsDir);
        }
        let (leaf, parents) = parts.split_last().ok_or(FsError::InvalidPath)?;
        let mut dir = &mut self.root;
        for part in parents {
            let entry = dir
                .entry((*part).to_string())
                .or_insert_with(|| Node::Dir(BTreeMap::new()));
            dir = match entry {
                Node::Dir(children) => children,
                Node::File(_) | Node::Symlink(_) => return Err(FsError::NotDir),
            };
        }
        match dir.get_mut(*leaf) {
            Some(Node::Dir(_)) => Err(FsError::IsDir),
            Some(slot) => {
                *slot = Node::File(data.to_vec());
                Ok(())
            }
            None => {
                dir.insert((*leaf).to_string(), Node::File(data.to_vec()));
                Ok(())
            }
        }
    }

    /// Create a directory (and any missing parents). Existing directories are
    /// left untouched.
    pub fn add_dir(&mut self, path: &str) -> Result<(), FsError> {
        let normalized = Self::normalize("/", path);
        let parts = split_absolute(&normalized).ok_or(FsError::InvalidPath)?;
        let mut dir = &mut self.root;
        for part in parts {
            let entry = dir
                .entry(part.to_string())
                .or_insert_with(|| Node::Dir(BTreeMap::new()));
            dir = match entry {
                Node::Dir(children) => children,
                Node::File(_) | Node::Symlink(_) => return Err(FsError::NotDir),
            };
        }
        Ok(())
    }

    /// Add a symbolic link, creating parent directories as needed.
    pub fn add_symlink(&mut self, path: &str, target: &str) -> Result<(), FsError> {
        if target.is_empty() || target.contains('\0') {
            return Err(FsError::InvalidPath);
        }
        let normalized = Self::normalize("/", path);
        let parts = split_absolute(&normalized).ok_or(FsError::InvalidPath)?;
        if parts.is_empty() {
            return Err(FsError::IsDir);
        }
        let (leaf, parents) = parts.split_last().ok_or(FsError::InvalidPath)?;
        let mut dir = &mut self.root;
        for part in parents {
            let entry = dir
                .entry((*part).to_string())
                .or_insert_with(|| Node::Dir(BTreeMap::new()));
            dir = match entry {
                Node::Dir(children) => children,
                Node::File(_) | Node::Symlink(_) => return Err(FsError::NotDir),
            };
        }
        if dir.contains_key(*leaf) {
            return Err(FsError::Exists);
        }
        dir.insert((*leaf).to_string(), Node::Symlink(target.to_string()));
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
        if path == "/" {
            return Some(FileKind::Dir);
        }
        self.resolve(path).map(node_kind)
    }

    /// Metadata for a canonical absolute path without following a final
    /// symlink.
    #[must_use]
    pub fn node_info(&self, path: &str) -> Option<NodeInfo> {
        if path == "/" {
            return Some(NodeInfo {
                kind: FileKind::Dir,
                size: 0,
            });
        }
        let node = self.resolve(path)?;
        Some(NodeInfo {
            kind: node_kind(node),
            size: match node {
                Node::File(data) => data.len() as u64,
                Node::Dir(_) => 0,
                Node::Symlink(target) => target.len() as u64,
            },
        })
    }

    /// Read a symbolic link target at a canonical absolute path.
    pub fn read_link(&self, path: &str) -> Result<String, FsError> {
        if path == "/" {
            return Err(FsError::NotSymlink);
        }
        match self.resolve(path).ok_or(FsError::NotFound)? {
            Node::Symlink(target) => Ok(target.clone()),
            _ => Err(FsError::NotSymlink),
        }
    }

    /// Length of a regular file, if it exists.
    #[must_use]
    pub fn file_len(&self, path: &str) -> Option<u64> {
        match self.resolve(path)? {
            Node::File(data) => Some(data.len() as u64),
            _ => None,
        }
    }

    /// Read up to `max` bytes from a regular file starting at `offset`.
    ///
    /// Returns `None` if the path is missing or is not a regular file. A read
    /// at or past EOF returns an empty slice.
    #[must_use]
    pub fn read_at(&self, path: &str, offset: u64, max: usize) -> Option<&[u8]> {
        let Node::File(data) = self.resolve(path)? else {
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

    /// Create a new empty regular file. Fails if it already exists or if a
    /// parent component is missing or not a directory.
    pub fn create_file(&mut self, path: &str) -> Result<(), FsError> {
        let parts = split_absolute(path).ok_or(FsError::InvalidPath)?;
        let (leaf, parents) = parts.split_last().ok_or(FsError::IsDir)?;
        let mut dir = &mut self.root;
        for part in parents {
            dir = match dir.get_mut(*part) {
                Some(Node::Dir(children)) => children,
                Some(_) => return Err(FsError::NotDir),
                None => return Err(FsError::NotFound),
            };
        }
        if dir.contains_key(*leaf) {
            return Err(FsError::Exists);
        }
        dir.insert((*leaf).to_string(), Node::File(Vec::new()));
        Ok(())
    }

    /// Create a new empty directory.
    pub fn create_dir(&mut self, path: &str) -> Result<(), FsError> {
        let parts = split_absolute(path).ok_or(FsError::InvalidPath)?;
        if parts.is_empty() {
            return Err(FsError::Exists);
        }
        let (leaf, parents) = parts.split_last().ok_or(FsError::InvalidPath)?;
        let mut dir = &mut self.root;
        for part in parents {
            dir = match dir.get_mut(*part) {
                Some(Node::Dir(children)) => children,
                Some(_) => return Err(FsError::NotDir),
                None => return Err(FsError::NotFound),
            };
        }
        if dir.contains_key(*leaf) {
            return Err(FsError::Exists);
        }
        dir.insert((*leaf).to_string(), Node::Dir(BTreeMap::new()));
        Ok(())
    }

    /// Create a new symbolic link at a canonical absolute path.
    pub fn create_symlink(&mut self, path: &str, target: &str) -> Result<(), FsError> {
        if target.is_empty() || target.contains('\0') {
            return Err(FsError::InvalidPath);
        }
        let parts = split_absolute(path).ok_or(FsError::InvalidPath)?;
        let (leaf, parents) = parts.split_last().ok_or(FsError::IsDir)?;
        let mut dir = &mut self.root;
        for part in parents {
            dir = match dir.get_mut(*part) {
                Some(Node::Dir(children)) => children,
                Some(_) => return Err(FsError::NotDir),
                None => return Err(FsError::NotFound),
            };
        }
        if dir.contains_key(*leaf) {
            return Err(FsError::Exists);
        }
        dir.insert((*leaf).to_string(), Node::Symlink(target.to_string()));
        Ok(())
    }

    /// Rename `old` to `new` (both canonical absolute paths). When `noreplace`
    /// is true an existing destination fails with [`FsError::Exists`];
    /// otherwise a file/symlink (or an empty directory) at `new` is replaced.
    pub fn rename(&mut self, old: &str, new: &str, noreplace: bool) -> Result<(), FsError> {
        if old == new {
            return Ok(());
        }
        if old == "/" || old == "/tmp" || new == "/" {
            return Err(FsError::InvalidPath);
        }
        // The new path must not be inside the moved directory.
        let old_prefix = format!("{old}/");
        if new.starts_with(&old_prefix) {
            return Err(FsError::InvalidPath);
        }
        let old_parts = split_absolute(old).ok_or(FsError::InvalidPath)?;
        let (old_leaf, old_parents) = old_parts.split_last().ok_or(FsError::IsDir)?;
        let new_parts = split_absolute(new).ok_or(FsError::InvalidPath)?;
        let (new_leaf, new_parents) = new_parts.split_last().ok_or(FsError::IsDir)?;

        // Validate the source and destination parents exist before mutating.
        let old_is_dir = {
            let node = self.resolve(old).ok_or(FsError::NotFound)?;
            matches!(node, Node::Dir(_))
        };
        {
            let mut dir = &self.root;
            for part in new_parents {
                dir = match dir.get(*part) {
                    Some(Node::Dir(children)) => children,
                    Some(_) => return Err(FsError::NotDir),
                    None => return Err(FsError::NotFound),
                };
            }
            if let Some(existing) = dir.get(*new_leaf) {
                if noreplace {
                    return Err(FsError::Exists);
                }
                match (old_is_dir, existing) {
                    (true, Node::Dir(children)) if !children.is_empty() => {
                        return Err(FsError::NotEmpty);
                    }
                    (true, Node::Dir(_)) => {}
                    (true, _) => return Err(FsError::NotDir),
                    (false, Node::Dir(_)) => return Err(FsError::IsDir),
                    (false, _) => {}
                }
            }
        }

        // Detach the source node.
        let old_node = {
            let mut dir = &mut self.root;
            for part in old_parents {
                dir = match dir.get_mut(*part) {
                    Some(Node::Dir(children)) => children,
                    _ => return Err(FsError::NotFound),
                };
            }
            dir.remove(*old_leaf).ok_or(FsError::NotFound)?
        };
        // Attach it at the destination, replacing any existing entry.
        let mut dir = &mut self.root;
        for part in new_parents {
            dir = match dir.get_mut(*part) {
                Some(Node::Dir(children)) => children,
                _ => return Err(FsError::NotFound),
            };
        }
        dir.insert((*new_leaf).to_string(), old_node);
        Ok(())
    }

    /// Remove a non-directory entry (regular file or symlink).
    pub fn unlink_file(&mut self, path: &str) -> Result<(), FsError> {
        let parts = split_absolute(path).ok_or(FsError::InvalidPath)?;
        let (leaf, parents) = parts.split_last().ok_or(FsError::IsDir)?;
        let mut dir = &mut self.root;
        for part in parents {
            dir = match dir.get_mut(*part) {
                Some(Node::Dir(children)) => children,
                Some(_) => return Err(FsError::NotDir),
                None => return Err(FsError::NotFound),
            };
        }
        match dir.get(*leaf) {
            None => Err(FsError::NotFound),
            Some(Node::Dir(_)) => Err(FsError::IsDir),
            Some(_) => {
                dir.remove(*leaf);
                Ok(())
            }
        }
    }

    /// Remove an empty directory.
    pub fn remove_dir(&mut self, path: &str) -> Result<(), FsError> {
        let parts = split_absolute(path).ok_or(FsError::InvalidPath)?;
        let (leaf, parents) = parts.split_last().ok_or(FsError::IsDir)?;
        let mut dir = &mut self.root;
        for part in parents {
            dir = match dir.get_mut(*part) {
                Some(Node::Dir(children)) => children,
                Some(_) => return Err(FsError::NotDir),
                None => return Err(FsError::NotFound),
            };
        }
        match dir.get(*leaf) {
            None => Err(FsError::NotFound),
            Some(Node::Dir(children)) if children.is_empty() => {
                dir.remove(*leaf);
                Ok(())
            }
            Some(Node::Dir(_)) => Err(FsError::NotEmpty),
            Some(_) => Err(FsError::NotDir),
        }
    }

    /// List a directory in sorted name order. Returns `None` if the path is
    /// missing or not a directory.
    #[must_use]
    pub fn list_dir(&self, path: &str) -> Option<Vec<(String, FileKind)>> {
        let dir = if path == "/" {
            &self.root
        } else {
            match self.resolve(path)? {
                Node::Dir(children) => children,
                _ => return None,
            }
        };
        Some(
            dir.iter()
                .map(|(name, node)| (name.clone(), node_kind(node)))
                .collect(),
        )
    }

    /// Truncate a regular file to zero bytes.
    pub fn truncate(&mut self, path: &str) -> Result<(), FsError> {
        match self.resolve_mut(path).ok_or(FsError::NotFound)? {
            Node::File(data) => {
                data.clear();
                Ok(())
            }
            Node::Dir(_) => Err(FsError::IsDir),
            Node::Symlink(_) => Err(FsError::NotSymlink),
        }
    }

    /// Number of files and directories in the tree (the root itself is not
    /// counted). Used to bound metadata memory against empty-file floods.
    #[must_use]
    pub fn entry_count(&self) -> usize {
        fn count(node: &Node) -> usize {
            match node {
                Node::File(_) | Node::Symlink(_) => 1,
                Node::Dir(children) => 1 + children.values().map(count).sum::<usize>(),
            }
        }
        // Root entries count themselves plus their children; the root is not
        // an entry in its own map.
        self.root.values().map(count).sum()
    }

    /// Total bytes stored in regular files across the tree.
    #[must_use]
    pub fn total_bytes(&self) -> u64 {
        fn sum(node: &Node) -> u64 {
            match node {
                Node::File(data) => data.len() as u64,
                Node::Dir(children) => children.values().map(sum).sum(),
                Node::Symlink(_) => 0,
            }
        }
        self.root.values().map(sum).sum()
    }

    /// Size in bytes of the largest regular file in the tree.
    #[must_use]
    pub fn max_file_size(&self) -> u64 {
        fn max(node: &Node) -> u64 {
            match node {
                Node::File(data) => data.len() as u64,
                Node::Dir(children) => children.values().map(max).max().unwrap_or(0),
                Node::Symlink(_) => 0,
            }
        }
        self.root.values().map(max).max().unwrap_or(0)
    }

    /// Change the length of a regular file (``ftruncate``), zero-filling any
    /// extension and enforcing the per-file and total filesystem limits.
    pub fn set_len(
        &mut self,
        path: &str,
        len: u64,
        max_file_bytes: u64,
        max_total_bytes: u64,
    ) -> Result<(), FsError> {
        if len > max_file_bytes {
            return Err(FsError::TooBig);
        }
        let len = usize::try_from(len).map_err(|_| FsError::TooBig)?;
        let total_before = self.total_bytes();
        let node = self.resolve_mut(path).ok_or(FsError::NotFound)?;
        let file = match node {
            Node::File(file) => file,
            Node::Dir(_) => return Err(FsError::IsDir),
            Node::Symlink(_) => return Err(FsError::NotSymlink),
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
        let total_before = self.total_bytes();
        let node = self.resolve_mut(path).ok_or(FsError::NotFound)?;
        let file = match node {
            Node::File(file) => file,
            Node::Dir(_) => return Err(FsError::IsDir),
            Node::Symlink(_) => return Err(FsError::NotSymlink),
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
        Ok(data.len())
    }

    fn resolve(&self, path: &str) -> Option<&Node> {
        let parts = split_absolute(path)?;
        let mut children = &self.root;
        for (idx, part) in parts.iter().enumerate() {
            let node = children.get(*part)?;
            if idx + 1 == parts.len() {
                return Some(node);
            }
            match node {
                Node::Dir(next) => children = next,
                Node::File(_) | Node::Symlink(_) => return None,
            }
        }
        None
    }

    fn resolve_mut(&mut self, path: &str) -> Option<&mut Node> {
        let parts = split_absolute(path)?;
        let (leaf, parents) = parts.split_last()?;
        let mut dir = &mut self.root;
        for part in parents {
            dir = match dir.get_mut(*part)? {
                Node::Dir(children) => children,
                Node::File(_) | Node::Symlink(_) => return None,
            };
        }
        dir.get_mut(*leaf)
    }
}

fn node_kind(node: &Node) -> FileKind {
    match node {
        Node::File(_) => FileKind::File,
        Node::Dir(_) => FileKind::Dir,
        Node::Symlink(_) => FileKind::Symlink,
    }
}

fn split_absolute(path: &str) -> Option<Vec<&str>> {
    if !path.starts_with('/') || path.contains('\0') {
        return None;
    }
    let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
    Some(parts)
}
