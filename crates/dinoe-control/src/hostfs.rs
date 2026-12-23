//! Bounded host-rootfs collection and filesystem-image construction.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use dinoe_core::{Error as CoreError, FilesystemImage, Limits, MAX_ENCODED_FILESYSTEM_BYTES};

#[cfg(unix)]
fn host_permission_bits(meta: &fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o7777
}

#[cfg(not(unix))]
fn host_permission_bits(meta: &fs::Metadata) -> u32 {
    if meta.is_dir() { 0o755 } else { 0o644 }
}

use crate::ControlError;

const MAX_ROOTFS_DEPTH: usize = 256;
const MAX_GUEST_PATH: usize = 4096;

/// Sorted directories, files, and symlinks collected from a host rootfs tree.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostTree {
    /// Guest directory paths (root excluded).
    pub dirs: Vec<String>,
    /// Guest files and their bytes, in traversal order.
    pub files: Vec<(String, Vec<u8>)>,
    /// Guest symlinks and their verbatim targets.
    pub symlinks: Vec<(String, String)>,
    /// Host permission bits (`mode & 07777`) for each guest directory.
    pub dir_modes: BTreeMap<String, u32>,
    /// Host permission bits (`mode & 07777`) for each guest file.
    pub file_modes: BTreeMap<String, u32>,
    /// Host permission bits (`mode & 07777`) for the rootfs root directory.
    pub root_mode: Option<u32>,
}

/// Recursively collect a host rootfs directory into a [`HostTree`] bounded by
/// `limits` (entry count, per-file bytes, total bytes) and path/depth bounds.
/// Symlinks are stored verbatim and never followed; non-regular host entries
/// are rejected.
///
/// # Errors
///
/// Returns host I/O or validation errors, or [`ControlError::LimitExceeded`]
/// when the tree exceeds `limits`.
pub fn collect_rootfs(root: &Path, limits: &Limits) -> Result<HostTree, ControlError> {
    let meta = fs::symlink_metadata(root).map_err(|source| ControlError::HostIo {
        action: "inspect rootfs",
        path: root.to_path_buf(),
        source,
    })?;
    if !meta.is_dir() {
        return Err(ControlError::HostEntry {
            path: root.to_path_buf(),
            message: "rootfs is not a directory".to_string(),
        });
    }
    let mut tree = HostTree {
        root_mode: Some(host_permission_bits(&meta)),
        ..HostTree::default()
    };
    let mut total_bytes = 0u64;
    walk_rootfs(root, "", &mut tree, limits, &mut total_bytes, 0)?;
    Ok(tree)
}

fn walk_rootfs(
    host_dir: &Path,
    guest_dir: &str,
    tree: &mut HostTree,
    limits: &Limits,
    total_bytes: &mut u64,
    depth: usize,
) -> Result<(), ControlError> {
    if depth > MAX_ROOTFS_DEPTH {
        return Err(ControlError::HostEntry {
            path: host_dir.to_path_buf(),
            message: format!("rootfs nesting exceeds {MAX_ROOTFS_DEPTH} levels"),
        });
    }
    let mut entries: Vec<_> = fs::read_dir(host_dir)
        .map_err(|source| ControlError::HostIo {
            action: "read rootfs dir",
            path: host_dir.to_path_buf(),
            source,
        })?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|source| ControlError::HostIo {
            action: "read rootfs dir",
            path: host_dir.to_path_buf(),
            source,
        })?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| ControlError::HostEntry {
                path: host_dir.to_path_buf(),
                message: "rootfs entry name is not valid UTF-8".to_string(),
            })?;
        if name.is_empty() || name.contains('/') || name == "." || name == ".." {
            return Err(ControlError::HostEntry {
                path: host_dir.to_path_buf(),
                message: format!("rootfs entry {name:?} is not a valid path component"),
            });
        }
        let guest_path = if guest_dir.is_empty() {
            format!("/{name}")
        } else {
            format!("{guest_dir}/{name}")
        };
        if guest_path.len() > MAX_GUEST_PATH || guest_path.contains('\0') {
            return Err(ControlError::HostEntry {
                path: entry.path(),
                message: format!("guest path exceeds {MAX_GUEST_PATH} bytes"),
            });
        }
        let entry_count = tree.dirs.len() + tree.files.len() + tree.symlinks.len();
        if entry_count >= limits.max_files {
            return Err(ControlError::LimitExceeded(format!(
                "rootfs exceeds max_files {}",
                limits.max_files
            )));
        }
        let host_path = entry.path();
        let meta = fs::symlink_metadata(&host_path).map_err(|source| ControlError::HostIo {
            action: "inspect rootfs entry",
            path: host_path.clone(),
            source,
        })?;
        let file_type = meta.file_type();
        if file_type.is_symlink() {
            let target = fs::read_link(&host_path)
                .map_err(|source| ControlError::HostIo {
                    action: "read symlink",
                    path: host_path.clone(),
                    source,
                })?
                .into_os_string()
                .into_string()
                .map_err(|_| ControlError::HostEntry {
                    path: host_path.clone(),
                    message: "symlink target is not valid UTF-8".to_string(),
                })?;
            if target.is_empty() || target.len() > MAX_GUEST_PATH || target.contains('\0') {
                return Err(ControlError::HostEntry {
                    path: host_path,
                    message: format!("symlink target exceeds {MAX_GUEST_PATH} bytes or is invalid"),
                });
            }
            tree.symlinks.push((guest_path, target));
        } else if file_type.is_dir() {
            tree.dirs.push(guest_path.clone());
            tree.dir_modes
                .insert(guest_path.clone(), host_permission_bits(&meta));
            walk_rootfs(
                &host_path,
                &guest_path,
                tree,
                limits,
                total_bytes,
                depth + 1,
            )?;
        } else if file_type.is_file() {
            let file = File::open(&host_path).map_err(|source| ControlError::HostIo {
                action: "open rootfs file",
                path: host_path.clone(),
                source,
            })?;
            let file_meta = file.metadata().map_err(|source| ControlError::HostIo {
                action: "inspect rootfs file",
                path: host_path.clone(),
                source,
            })?;
            if !file_meta.is_file() {
                return Err(ControlError::HostEntry {
                    path: host_path,
                    message: "not a regular file, directory, or symlink".to_string(),
                });
            }
            let max_file = limits
                .max_file_bytes
                .min(MAX_ENCODED_FILESYSTEM_BYTES as u64);
            let max_total = limits.max_fs_bytes.min(MAX_ENCODED_FILESYSTEM_BYTES as u64);
            let len = file_meta.len();
            if len > max_file {
                return Err(ControlError::LimitExceeded(format!(
                    "rootfs file {} exceeds file-size limit {}",
                    host_path.display(),
                    max_file
                )));
            }
            if total_bytes.saturating_add(len) > max_total {
                return Err(ControlError::LimitExceeded(
                    "rootfs exceeds filesystem-size limit".to_string(),
                ));
            }
            let mut data = Vec::with_capacity(usize::try_from(len.min(64 * 1024)).unwrap_or(0));
            let mut limited = file.take(max_file.saturating_add(1));
            limited
                .read_to_end(&mut data)
                .map_err(|source| ControlError::HostIo {
                    action: "read rootfs file",
                    path: host_path.clone(),
                    source,
                })?;
            let actual = data.len() as u64;
            if actual > max_file {
                return Err(ControlError::LimitExceeded(format!(
                    "rootfs file {} exceeds file-size limit {}",
                    host_path.display(),
                    max_file
                )));
            }
            if total_bytes.saturating_add(actual) > max_total {
                return Err(ControlError::LimitExceeded(
                    "rootfs exceeds filesystem-size limit".to_string(),
                ));
            }
            *total_bytes = total_bytes.saturating_add(actual);
            tree.file_modes
                .insert(guest_path.clone(), host_permission_bits(&meta));
            tree.files.push((guest_path, data));
        } else {
            return Err(ControlError::HostEntry {
                path: host_path,
                message: "not a regular file, directory, or symlink".to_string(),
            });
        }
    }
    Ok(())
}

/// Apply explicit extra preloads to an existing image in `dirs`, `files`,
/// `symlinks` order and validate the result against `limits`. Inline extras
/// without explicit modes use default modes (`0755` dirs, `0644` files).
///
/// # Errors
///
/// Returns a core/host validation or limit error.
pub fn apply_image_extras(
    image: &mut FilesystemImage,
    extra_files: &[(String, Vec<u8>)],
    extra_dirs: &[String],
    extra_symlinks: &[(String, String)],
    limits: &Limits,
) -> Result<(), ControlError> {
    for dir in extra_dirs {
        image.add_dir(dir).map_err(map_core)?;
    }
    for (path, data) in extra_files {
        image.add_file(path, data).map_err(map_core)?;
    }
    for (path, target) in extra_symlinks {
        image.add_symlink(path, target).map_err(map_core)?;
    }
    image.validate(limits).map_err(map_core)?;
    Ok(())
}

/// Apply explicit extra preloads with explicit permission modes in `dirs`,
/// `files`, `symlinks` order and validate the result against `limits`.
///
/// # Errors
///
/// Returns a core/host validation or limit error.
pub fn apply_image_extras_with_modes(
    image: &mut FilesystemImage,
    extra_files: &[(String, Vec<u8>, u32)],
    extra_dirs: &[(String, Option<u32>)],
    extra_symlinks: &[(String, String)],
    limits: &Limits,
) -> Result<(), ControlError> {
    for (dir, mode) in extra_dirs {
        match mode {
            Some(mode) => image.add_dir_with_mode(dir, *mode),
            None => image.add_dir(dir),
        }
        .map_err(map_core)?;
    }
    for (path, data, mode) in extra_files {
        image
            .add_file_with_mode(path, data, *mode)
            .map_err(map_core)?;
    }
    for (path, target) in extra_symlinks {
        image.add_symlink(path, target).map_err(map_core)?;
    }
    image.validate(limits).map_err(map_core)?;
    Ok(())
}

/// Build a validated [`FilesystemImage`] from an optional host rootfs tree
/// plus explicit extra preloads. Rootfs entries keep their collected host
/// permission bits; extras use default modes (`0755` dirs, `0644` files) and
/// are applied in `dirs`, `files`, `symlinks` order (extra files can replace
/// rootfs files; extra symlinks reject an existing entry).
///
/// # Errors
///
/// Returns a core/host validation or limit error.
pub fn build_image(
    tree: Option<&HostTree>,
    extra_files: &[(String, Vec<u8>)],
    extra_dirs: &[String],
    extra_symlinks: &[(String, String)],
    limits: &Limits,
) -> Result<FilesystemImage, ControlError> {
    let mut image = FilesystemImage::new();
    if let Some(tree) = tree {
        if let Some(mode) = tree.root_mode {
            image
                .add_dir_with_mode("/", mode)
                .map_err(|err| host_to_control("/", err))?;
        }
        for dir in &tree.dirs {
            let mode = tree.dir_modes.get(dir).copied().unwrap_or(0o755);
            image
                .add_dir_with_mode(dir, mode)
                .map_err(|err| host_to_control(dir, err))?;
        }
        for (path, data) in &tree.files {
            let mode = tree.file_modes.get(path).copied().unwrap_or(0o644);
            image
                .add_file_with_mode(path, data, mode)
                .map_err(|err| host_to_control(path, err))?;
        }
        for (path, target) in &tree.symlinks {
            image
                .add_symlink(path, target)
                .map_err(|err| host_to_control(path, err))?;
        }
    }
    apply_image_extras(&mut image, extra_files, extra_dirs, extra_symlinks, limits)?;
    Ok(image)
}

/// Build a validated [`FilesystemImage`] from an optional host rootfs tree
/// plus explicit extra preloads carrying permission modes. Rootfs host bits
/// are preserved; extra files/dirs are applied with the supplied modes in
/// `dirs`, `files`, `symlinks` order and validated against `limits`.
///
/// # Errors
///
/// Returns a core/host validation or limit error.
pub fn build_image_with_modes(
    tree: Option<&HostTree>,
    extra_files: &[(String, Vec<u8>, u32)],
    extra_dirs: &[(String, Option<u32>)],
    extra_symlinks: &[(String, String)],
    limits: &Limits,
) -> Result<FilesystemImage, ControlError> {
    let mut image = FilesystemImage::new();
    if let Some(tree) = tree {
        if let Some(mode) = tree.root_mode {
            image
                .add_dir_with_mode("/", mode)
                .map_err(|err| host_to_control("/", err))?;
        }
        for dir in &tree.dirs {
            let mode = tree.dir_modes.get(dir).copied().unwrap_or(0o755);
            image
                .add_dir_with_mode(dir, mode)
                .map_err(|err| host_to_control(dir, err))?;
        }
        for (path, data) in &tree.files {
            let mode = tree.file_modes.get(path).copied().unwrap_or(0o644);
            image
                .add_file_with_mode(path, data, mode)
                .map_err(|err| host_to_control(path, err))?;
        }
        for (path, target) in &tree.symlinks {
            image
                .add_symlink(path, target)
                .map_err(|err| host_to_control(path, err))?;
        }
    }
    apply_image_extras_with_modes(&mut image, extra_files, extra_dirs, extra_symlinks, limits)?;
    Ok(image)
}

fn host_to_control(path: &str, err: CoreError) -> ControlError {
    ControlError::HostEntry {
        path: PathBuf::from(path),
        message: err.to_string(),
    }
}

fn map_core(err: CoreError) -> ControlError {
    match err {
        CoreError::LimitExceeded(message) => ControlError::LimitExceeded(message),
        other => ControlError::Core(other),
    }
}
