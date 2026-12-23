//! In-memory filesystem for Dinoe's user-space kernel.
//!
//! M0 deliberately has no host passthrough: every guest file lives inside this
//! tree, so a guest cannot name a host path, follow a host symlink, or race the
//! host filesystem. Paths are normalized (`..` clamps at root), and every byte
//! written by a guest is charged against the sandbox's limits.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// A node in the in-memory filesystem.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Node {
    /// Regular file contents.
    File(Vec<u8>),
    /// Directory entries keyed by name.
    Dir(BTreeMap<String, Node>),
}

/// Kind of filesystem entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    /// Regular file.
    File,
    /// Directory.
    Dir,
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
    /// for the root.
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
                Node::File(_) => return Err(FsError::NotDir),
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

    /// Look up the kind of entry at a normalized absolute path.
    #[must_use]
    pub fn kind(&self, path: &str) -> Option<FileKind> {
        if path == "/" {
            return Some(FileKind::Dir);
        }
        match self.resolve(path)? {
            Node::File(_) => Some(FileKind::File),
            Node::Dir(_) => Some(FileKind::Dir),
        }
    }

    /// Length of a regular file, if it exists.
    #[must_use]
    pub fn file_len(&self, path: &str) -> Option<u64> {
        match self.resolve(path)? {
            Node::File(data) => Some(data.len() as u64),
            Node::Dir(_) => None,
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
                Some(Node::File(_)) => return Err(FsError::NotDir),
                None => return Err(FsError::NotFound),
            };
        }
        if dir.contains_key(*leaf) {
            return Err(FsError::Exists);
        }
        dir.insert((*leaf).to_string(), Node::File(Vec::new()));
        Ok(())
    }

    /// Truncate a regular file to zero bytes.
    pub fn truncate(&mut self, path: &str) -> Result<(), FsError> {
        match self.resolve_mut(path).ok_or(FsError::NotFound)? {
            Node::File(data) => {
                data.clear();
                Ok(())
            }
            Node::Dir(_) => Err(FsError::IsDir),
        }
    }

    /// Number of files and directories in the tree (the root itself is not
    /// counted). Used to bound metadata memory against empty-file floods.
    #[must_use]
    pub fn entry_count(&self) -> usize {
        fn count(node: &Node) -> usize {
            match node {
                Node::File(_) => 1,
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
            }
        }
        self.root.values().map(sum).sum()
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
        let Node::File(file) = node else {
            return Err(FsError::IsDir);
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
                Node::File(_) => return None,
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
                Node::File(_) => return None,
            };
        }
        dir.get_mut(*leaf)
    }
}

fn split_absolute(path: &str) -> Option<Vec<&str>> {
    if !path.starts_with('/') || path.contains('\0') {
        return None;
    }
    let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
    Some(parts)
}
