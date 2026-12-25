//! Bounded host-rootfs collection and filesystem-image construction.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use dinoe_core::{
    DeviceId, Error as CoreError, FilesystemImage, Limits, MAX_ENCODED_FILESYSTEM_BYTES,
};

#[cfg(unix)]
fn host_permission_bits(meta: &fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o7777
}

#[cfg(not(unix))]
fn host_permission_bits(meta: &fs::Metadata) -> u32 {
    if meta.is_dir() { 0o755 } else { 0o644 }
}

#[cfg(unix)]
fn host_is_char_device(file_type: &fs::FileType) -> bool {
    use std::os::unix::fs::FileTypeExt;
    file_type.is_char_device()
}

#[cfg(not(unix))]
fn host_is_char_device(_file_type: &fs::FileType) -> bool {
    false
}

#[cfg(target_os = "linux")]
fn decode_host_rdev(raw: u64) -> Option<(u32, u32)> {
    if raw >> 32 != 0 {
        return None;
    }
    let device = DeviceId::decode_rdev(raw as u32);
    device.is_valid().then_some((device.major, device.minor))
}

#[cfg(target_os = "macos")]
fn decode_host_rdev(raw: u64) -> Option<(u32, u32)> {
    let raw = raw as u32;
    let major = (raw >> 24) & 0xff;
    let minor = raw & 0x00ff_ffff;
    DeviceId::new(major, minor).map(|device| (device.major, device.minor))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn decode_host_rdev(_raw: u64) -> Option<(u32, u32)> {
    None
}

#[cfg(unix)]
fn host_char_rdev(meta: &fs::Metadata) -> Option<(u32, u32)> {
    use std::os::unix::fs::MetadataExt;
    decode_host_rdev(meta.rdev())
}

#[cfg(not(unix))]
fn host_char_rdev(_meta: &fs::Metadata) -> Option<(u32, u32)> {
    None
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
    /// Host character devices collected as `(guest path, major, minor)`.
    pub devices: Vec<(String, u32, u32)>,
    /// Host permission bits (`mode & 07777`) for each character device.
    pub device_modes: BTreeMap<String, u32>,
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
    // Lexically normalize before lstat: trailing separators and `/.` would make
    // symlink_metadata follow a final symlink-to-directory and bypass the
    // real-directory check.
    let root: PathBuf = root.components().collect();
    let meta = fs::symlink_metadata(&root).map_err(|source| ControlError::HostIo {
        action: "inspect rootfs",
        path: root.clone(),
        source,
    })?;
    if !meta.is_dir() {
        return Err(ControlError::HostEntry {
            path: root,
            message: "rootfs is not a directory".to_string(),
        });
    }
    let mut tree = HostTree {
        root_mode: Some(host_permission_bits(&meta)),
        ..HostTree::default()
    };
    let mut total_bytes = 0u64;
    walk_rootfs(&root, "", &mut tree, limits, &mut total_bytes, 0)?;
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
        let entry_count =
            tree.dirs.len() + tree.files.len() + tree.devices.len() + tree.symlinks.len();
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
        } else if host_is_char_device(&file_type) {
            let Some((major, minor)) = host_char_rdev(&meta) else {
                return Err(ControlError::HostEntry {
                    path: host_path,
                    message: "character device major/minor is out of supported range".to_string(),
                });
            };
            tree.device_modes
                .insert(guest_path.clone(), host_permission_bits(&meta));
            tree.devices.push((guest_path, major, minor));
        } else {
            return Err(ControlError::HostEntry {
                path: host_path,
                message: "not a regular file, directory, symlink, or character device".to_string(),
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
    let files: Vec<(String, Vec<u8>, u32)> = extra_files
        .iter()
        .map(|(path, data)| (path.clone(), data.clone(), 0o644))
        .collect();
    let dirs: Vec<(String, Option<u32>)> =
        extra_dirs.iter().map(|dir| (dir.clone(), None)).collect();
    apply_image_extras_raw(image, &files, &dirs, &[], extra_symlinks)?;
    image.add_default_devices();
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
    apply_image_extras_with_devices(image, extra_files, extra_dirs, &[], extra_symlinks, limits)
}

/// Apply explicit file/dir/device/symlink preloads with modes in
/// `dirs`, `files`, `devices`, `symlinks` order and validate against `limits`.
/// Character device entries are `(path, major, minor, mode)`.
///
/// # Errors
///
/// Returns a core/host validation or limit error.
pub fn apply_image_extras_with_devices(
    image: &mut FilesystemImage,
    extra_files: &[(String, Vec<u8>, u32)],
    extra_dirs: &[(String, Option<u32>)],
    extra_devices: &[(String, u32, u32, u32)],
    extra_symlinks: &[(String, String)],
    limits: &Limits,
) -> Result<(), ControlError> {
    apply_image_extras_raw(
        image,
        extra_files,
        extra_dirs,
        extra_devices,
        extra_symlinks,
    )?;
    image.add_default_devices();
    image.validate(limits).map_err(map_core)?;
    Ok(())
}

fn apply_image_extras_raw(
    image: &mut FilesystemImage,
    extra_files: &[(String, Vec<u8>, u32)],
    extra_dirs: &[(String, Option<u32>)],
    extra_devices: &[(String, u32, u32, u32)],
    extra_symlinks: &[(String, String)],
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
    for (path, major, minor, mode) in extra_devices {
        image
            .add_char_device_with_mode(path, *major, *minor, *mode)
            .map_err(map_core)?;
    }
    for (path, target) in extra_symlinks {
        image.add_symlink(path, target).map_err(map_core)?;
    }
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
    let mut image = FilesystemImage::new_empty();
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
        for (path, major, minor) in &tree.devices {
            let mode = tree.device_modes.get(path).copied().unwrap_or(0o666);
            image
                .add_char_device_with_mode(path, *major, *minor, mode)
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
    build_image_with_modes_and_devices(tree, extra_files, extra_dirs, &[], extra_symlinks, limits)
}

/// Build a validated image from an optional host rootfs tree plus explicit
/// extras carrying modes and character devices. Extras apply in
/// `dirs`, `files`, `devices`, `symlinks` order; device entries are
/// `(path, major, minor, mode)`.
///
/// # Errors
///
/// Returns a core/host validation or limit error.
pub fn build_image_with_modes_and_devices(
    tree: Option<&HostTree>,
    extra_files: &[(String, Vec<u8>, u32)],
    extra_dirs: &[(String, Option<u32>)],
    extra_devices: &[(String, u32, u32, u32)],
    extra_symlinks: &[(String, String)],
    limits: &Limits,
) -> Result<FilesystemImage, ControlError> {
    let mut image = FilesystemImage::new_empty();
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
        for (path, major, minor) in &tree.devices {
            let mode = tree.device_modes.get(path).copied().unwrap_or(0o666);
            image
                .add_char_device_with_mode(path, *major, *minor, mode)
                .map_err(|err| host_to_control(path, err))?;
        }
        for (path, target) in &tree.symlinks {
            image
                .add_symlink(path, target)
                .map_err(|err| host_to_control(path, err))?;
        }
    }
    apply_image_extras_with_devices(
        &mut image,
        extra_files,
        extra_dirs,
        extra_devices,
        extra_symlinks,
        limits,
    )?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_rdev_decoding_matches_platform_encoding() {
        #[cfg(target_os = "linux")]
        {
            assert_eq!(decode_host_rdev(0x103), Some((1, 3)));
            assert_eq!(decode_host_rdev(0x105), Some((1, 5)));
            assert_eq!(decode_host_rdev(0x500), Some((5, 0)));
            assert_eq!(decode_host_rdev(0x10012c), Some((1, 300)));
            assert_eq!(decode_host_rdev(0x0000_0001_0000_0103), None);
        }
        #[cfg(target_os = "macos")]
        {
            assert_eq!(decode_host_rdev(0x0100_0003), Some((1, 3)));
            assert_eq!(decode_host_rdev(0x0500_0000), Some((5, 0)));
            assert_eq!(decode_host_rdev(0x0200_0000), Some((2, 0)));
            assert_eq!(decode_host_rdev(0x0010_0000), None);
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            assert_eq!(decode_host_rdev(0x103), None);
        }
    }
}
