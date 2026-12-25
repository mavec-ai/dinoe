//! Shared bounded, atomic and real-directory host filesystem helpers.
//!
//! These helpers are used by the named-sandbox store and the content-addressed
//! image store. They never follow symlinks when reading or validating store
//! paths, bound every host read, and place temporary files beside their final
//! destination before an atomic rename or hard-link commit.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::ControlError;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Why a bounded host-path read failed.
pub(crate) enum BoundedReadError {
    /// The path does not exist.
    NotFound,
    /// The path is a symlink, directory or other non-regular file.
    NotRegular,
    /// The file is larger than the requested cap.
    TooLarge,
    /// Underlying host I/O failed.
    Io(std::io::Error),
}

/// Why a real-directory state check failed.
pub(crate) enum DirStateError {
    /// The entry exists but is not a real directory.
    NotDirectory {
        /// Human label for the directory.
        label: String,
        /// Host path inspected.
        path: PathBuf,
    },
    /// Host filesystem I/O failed.
    Io {
        /// Host path involved.
        path: PathBuf,
        /// Underlying I/O error.
        source: std::io::Error,
    },
}

/// Return `Ok(true)` when `path` exists as a real directory, `Ok(false)` when
/// it is missing.
pub(crate) fn dir_state(path: &Path, label: &str) -> Result<bool, DirStateError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.is_dir() {
                Ok(true)
            } else {
                Err(DirStateError::NotDirectory {
                    label: label.to_string(),
                    path: path.to_path_buf(),
                })
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(source) => Err(DirStateError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}

/// Create `path` (and parents) if missing, then verify it is a real directory.
pub(crate) fn ensure_dir(path: &Path, label: &str) -> Result<(), DirStateError> {
    if dir_state(path, label)? {
        return Ok(());
    }
    fs::create_dir_all(path).map_err(|source| DirStateError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !dir_state(path, label)? {
        return Err(DirStateError::NotDirectory {
            label: label.to_string(),
            path: path.to_path_buf(),
        });
    }
    Ok(())
}

/// Read a regular file with a hard byte cap using no-follow metadata checks.
pub(crate) fn read_bounded(path: &Path, max: usize) -> Result<Vec<u8>, BoundedReadError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(BoundedReadError::NotFound);
        }
        Err(err) => return Err(BoundedReadError::Io(err)),
    };
    if !meta.is_file() {
        return Err(BoundedReadError::NotRegular);
    }
    if meta.len() > max as u64 {
        return Err(BoundedReadError::TooLarge);
    }
    let file = File::open(path).map_err(BoundedReadError::Io)?;
    let mut data = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file.take(max as u64 + 1)
        .read_to_end(&mut data)
        .map_err(BoundedReadError::Io)?;
    if data.len() > max {
        return Err(BoundedReadError::TooLarge);
    }
    Ok(data)
}

/// Allocate a unique temporary path in `dir` without creating it.
pub(crate) fn unique_temp_path(dir: &Path) -> Result<PathBuf, std::io::Error> {
    for _ in 0..1024 {
        let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let candidate = dir.join(format!(".tmp-{}-{counter}", std::process::id()));
        if !candidate.exists() {
            return Ok(candidate);
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "could not allocate a temporary store path",
    ))
}

/// Create a new file exclusively, write it completely and sync it.
pub(crate) fn write_new_file(path: &Path, bytes: &[u8]) -> Result<(), ControlError> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|source| ControlError::StoreIo {
            path: path.to_path_buf(),
            source,
        })?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|source| ControlError::StoreIo {
            path: path.to_path_buf(),
            source,
        })
}

/// Replace a file atomically with a synced temporary file and rename.
pub(crate) fn atomic_write_replace(path: &Path, bytes: &[u8]) -> Result<(), std::io::Error> {
    let parent = path.parent().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "path has no parent")
    })?;
    let temp = unique_temp_path(parent)?;
    let result = (|| -> Result<(), std::io::Error> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

/// Atomically create `path` only if it does not exist. Returns `false` when
/// the target already exists.
pub(crate) fn exclusive_write(path: &Path, bytes: &[u8]) -> Result<bool, std::io::Error> {
    let parent = path.parent().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "path has no parent")
    })?;
    let temp = unique_temp_path(parent)?;
    let result = (|| -> Result<bool, std::io::Error> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        match fs::hard_link(&temp, path) {
            Ok(()) => Ok(true),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
            Err(err) => Err(err),
        }
    })();
    let _ = fs::remove_file(&temp);
    result
}
