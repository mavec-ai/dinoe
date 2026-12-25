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

/// Read a regular file with a hard byte cap using a no-follow, non-blocking
/// open and validating the opened descriptor before reading any bytes.
pub(crate) fn read_bounded(path: &Path, max: usize) -> Result<Vec<u8>, BoundedReadError> {
    let file = open_read_nofollow(path)?;
    let meta = file.metadata().map_err(BoundedReadError::Io)?;
    if !meta.is_file() {
        return Err(BoundedReadError::NotRegular);
    }
    if meta.len() > max as u64 {
        return Err(BoundedReadError::TooLarge);
    }
    let mut data = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file.take(max as u64 + 1)
        .read_to_end(&mut data)
        .map_err(BoundedReadError::Io)?;
    if data.len() > max {
        return Err(BoundedReadError::TooLarge);
    }
    Ok(data)
}

/// Validate that `path` is a readable regular file of at most `max` bytes
/// without following a final symlink or blocking on a FIFO.
pub(crate) fn check_regular_file(path: &Path, max: usize) -> Result<u64, BoundedReadError> {
    let file = open_read_nofollow(path)?;
    let meta = file.metadata().map_err(BoundedReadError::Io)?;
    if !meta.is_file() {
        return Err(BoundedReadError::NotRegular);
    }
    if meta.len() > max as u64 {
        return Err(BoundedReadError::TooLarge);
    }
    Ok(meta.len())
}

#[cfg(unix)]
fn open_read_nofollow(path: &Path) -> Result<File, BoundedReadError> {
    use std::os::unix::fs::OpenOptionsExt;

    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(map_open_error)
}

#[cfg(not(unix))]
fn open_read_nofollow(path: &Path) -> Result<File, BoundedReadError> {
    File::open(path).map_err(map_open_error)
}

fn map_open_error(err: std::io::Error) -> BoundedReadError {
    if err.kind() == std::io::ErrorKind::NotFound {
        return BoundedReadError::NotFound;
    }
    #[cfg(unix)]
    if err.raw_os_error() == Some(libc::ELOOP) {
        return BoundedReadError::NotRegular;
    }
    BoundedReadError::Io(err)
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

/// Write `bytes` to a new synced temporary file beside `path` and return the
/// temporary path. The caller commits it with `fs::rename` or removes it.
pub(crate) fn write_synced_temp(path: &Path, bytes: &[u8]) -> Result<PathBuf, std::io::Error> {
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
        file.sync_all()
    })();
    if let Err(err) = result {
        let _ = fs::remove_file(&temp);
        return Err(err);
    }
    Ok(temp)
}

/// Replace a file atomically with a synced temporary file and rename.
pub(crate) fn atomic_write_replace(path: &Path, bytes: &[u8]) -> Result<(), std::io::Error> {
    let temp = write_synced_temp(path, bytes)?;
    let result = fs::rename(&temp, path);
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
