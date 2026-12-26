//! Directory-backed sandbox store.

use std::fs;
use std::path::{Path, PathBuf};

use dinoe_artifact::{ARTIFACT_MAGIC, ArtifactError};
use dinoe_core::{FilesystemImage, Limits, MAX_ENCODED_FILESYSTEM_BYTES, RunResult, Sandbox};
use serde::Deserialize;

use crate::fsutil::{
    self, BoundedReadError, atomic_write_replace, exclusive_write, read_bounded, unique_temp_path,
    write_new_file, write_synced_temp,
};
use crate::{
    ControlError, ExecOptions, IMAGE_FILE, IdentityOverrides, MANIFEST_FILE, MANIFEST_FORMAT,
    MAX_MANIFEST_BYTES, MAX_SESSION_ARTIFACT_BYTES, MAX_SESSION_SNAPSHOT_BYTES, NameKind,
    SANDBOXES_DIR, SESSION_FILE, SNAPSHOTS_DIR, SandboxIdentity, SandboxInfo, validate_name,
};

#[derive(Debug, Clone, PartialEq, Eq)]
struct ManifestData {
    seed: u64,
    identity: SandboxIdentity,
}

#[derive(Debug, Deserialize)]
struct FormatProbe {
    format: u32,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestV1 {
    #[serde(rename = "format")]
    _format: u32,
    name: String,
    seed: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestV2 {
    #[serde(rename = "format")]
    _format: u32,
    name: String,
    seed: String,
    uid: u32,
    gid: u32,
    groups: Vec<u32>,
}

/// Return `Ok(true)` when `path` exists as a real directory, `Ok(false)` when
/// it is missing, and a corrupt-store/IO error when it is a symlink or other
/// non-directory entry.
fn real_dir_state(path: &Path, label: &str) -> Result<bool, ControlError> {
    fsutil::dir_state(path, label).map_err(|err| match err {
        fsutil::DirStateError::NotDirectory { label, path } => ControlError::CorruptStore(format!(
            "{label} {} is not a real directory",
            path.display()
        )),
        fsutil::DirStateError::Io { path, source } => ControlError::StoreIo { path, source },
    })
}

/// A daemonless directory-backed store for named sandboxes.
#[derive(Debug, Clone)]
pub struct SandboxStore {
    root: PathBuf,
}

impl SandboxStore {
    /// Create a store handle rooted at `root`. The directory is created lazily
    /// on the first mutating operation.
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// Store root path.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn sandboxes_dir(&self) -> PathBuf {
        self.root.join(SANDBOXES_DIR)
    }

    fn sandbox_dir(&self, name: &str) -> Result<PathBuf, ControlError> {
        validate_name(NameKind::Sandbox, name)?;
        Ok(self.sandboxes_dir().join(name))
    }

    fn image_path(&self, name: &str) -> Result<PathBuf, ControlError> {
        Ok(self.sandbox_dir(name)?.join(IMAGE_FILE))
    }

    fn snapshots_dir(&self, name: &str) -> Result<PathBuf, ControlError> {
        Ok(self.sandbox_dir(name)?.join(SNAPSHOTS_DIR))
    }

    fn read_manifest(&self, name: &str) -> Result<ManifestData, ControlError> {
        if !real_dir_state(&self.sandboxes_dir(), "sandboxes directory")? {
            return Err(ControlError::NotFound(name.to_string()));
        }
        let dir = self.sandbox_dir(name)?;
        let dir_meta = match fs::symlink_metadata(&dir) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Err(ControlError::NotFound(name.to_string()));
            }
            Err(source) => {
                return Err(ControlError::StoreIo { path: dir, source });
            }
        };
        if !dir_meta.is_dir() {
            return Err(ControlError::InvalidManifest {
                sandbox: name.to_string(),
                message: "sandbox path is not a directory".to_string(),
            });
        }
        let meta_path = dir.join(MANIFEST_FILE);
        let bytes = match read_bounded(&meta_path, MAX_MANIFEST_BYTES) {
            Ok(bytes) => bytes,
            Err(BoundedReadError::NotFound) => {
                return Err(ControlError::InvalidManifest {
                    sandbox: name.to_string(),
                    message: "missing meta.json".to_string(),
                });
            }
            Err(BoundedReadError::NotRegular) => {
                return Err(ControlError::InvalidManifest {
                    sandbox: name.to_string(),
                    message: "meta.json is not a regular file".to_string(),
                });
            }
            Err(BoundedReadError::TooLarge) => {
                return Err(ControlError::InvalidManifest {
                    sandbox: name.to_string(),
                    message: format!("meta.json exceeds {MAX_MANIFEST_BYTES} bytes"),
                });
            }
            Err(BoundedReadError::Io(source)) => {
                return Err(ControlError::StoreIo {
                    path: meta_path,
                    source,
                });
            }
        };
        parse_manifest(name, &bytes)
    }

    fn load_image(&self, name: &str) -> Result<(ManifestData, FilesystemImage), ControlError> {
        let manifest = self.read_manifest(name)?;
        let path = self.image_path(name)?;
        let bytes = match read_bounded(&path, MAX_ENCODED_FILESYSTEM_BYTES) {
            Ok(bytes) => bytes,
            Err(BoundedReadError::NotFound) => {
                return Err(ControlError::CorruptImage {
                    sandbox: name.to_string(),
                    message: "missing fs.dinoefs".to_string(),
                });
            }
            Err(BoundedReadError::NotRegular) => {
                return Err(ControlError::CorruptImage {
                    sandbox: name.to_string(),
                    message: "fs.dinoefs is not a regular file".to_string(),
                });
            }
            Err(BoundedReadError::TooLarge) => {
                return Err(ControlError::CorruptImage {
                    sandbox: name.to_string(),
                    message: "fs.dinoefs exceeds size limit".to_string(),
                });
            }
            Err(BoundedReadError::Io(source)) => {
                return Err(ControlError::StoreIo { path, source });
            }
        };
        let image = FilesystemImage::decode(&bytes).map_err(|err| ControlError::CorruptImage {
            sandbox: name.to_string(),
            message: err.to_string(),
        })?;
        image
            .validate(&Limits::default())
            .map_err(|err| ControlError::CorruptImage {
                sandbox: name.to_string(),
                message: err.to_string(),
            })?;
        Ok((manifest, image))
    }

    fn load_snapshot_image(
        &self,
        name: &str,
        snapshot: &str,
    ) -> Result<FilesystemImage, ControlError> {
        validate_name(NameKind::Snapshot, snapshot)?;
        let _ = self.read_manifest(name)?;
        let snapshots_dir = self.snapshots_dir(name)?;
        if !real_dir_state(
            &snapshots_dir,
            &format!("snapshots directory for sandbox {name:?}"),
        )? {
            return Err(ControlError::SnapshotNotFound {
                sandbox: name.to_string(),
                snapshot: snapshot.to_string(),
            });
        }
        let path = snapshots_dir.join(format!("{snapshot}.dinoefs"));
        let bytes = match read_bounded(&path, MAX_ENCODED_FILESYSTEM_BYTES) {
            Ok(bytes) => bytes,
            Err(BoundedReadError::NotFound) => {
                return Err(ControlError::SnapshotNotFound {
                    sandbox: name.to_string(),
                    snapshot: snapshot.to_string(),
                });
            }
            Err(BoundedReadError::NotRegular) => {
                return Err(ControlError::CorruptImage {
                    sandbox: name.to_string(),
                    message: format!("snapshot {snapshot:?} is not a regular file"),
                });
            }
            Err(BoundedReadError::TooLarge) => {
                return Err(ControlError::CorruptImage {
                    sandbox: name.to_string(),
                    message: format!("snapshot {snapshot:?} exceeds size limit"),
                });
            }
            Err(BoundedReadError::Io(source)) => {
                return Err(ControlError::StoreIo { path, source });
            }
        };
        let image = FilesystemImage::decode(&bytes).map_err(|err| ControlError::CorruptImage {
            sandbox: name.to_string(),
            message: format!("snapshot {snapshot:?}: {err}"),
        })?;
        image
            .validate(&Limits::default())
            .map_err(|err| ControlError::CorruptImage {
                sandbox: name.to_string(),
                message: format!("snapshot {snapshot:?}: {err}"),
            })?;
        Ok(image)
    }

    fn read_snapshot_names(&self, name: &str) -> Result<Vec<String>, ControlError> {
        let dir = self.snapshots_dir(name)?;
        if !real_dir_state(&dir, &format!("snapshots directory for sandbox {name:?}"))? {
            return Ok(Vec::new());
        }
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(source) => {
                return Err(ControlError::StoreIo { path: dir, source });
            }
        };
        let mut names = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|source| ControlError::StoreIo {
                path: dir.clone(),
                source,
            })?;
            let file_name = entry.file_name().into_string().map_err(|_| {
                ControlError::CorruptStore(format!("non-UTF-8 entry in {}", dir.display()))
            })?;
            if file_name.starts_with('.') {
                continue;
            }
            let Some(snapshot) = file_name.strip_suffix(".dinoefs") else {
                return Err(ControlError::CorruptStore(format!(
                    "unexpected snapshot entry {file_name:?} in {}",
                    dir.display()
                )));
            };
            validate_name(NameKind::Snapshot, snapshot).map_err(|_| {
                ControlError::CorruptStore(format!(
                    "invalid snapshot entry {file_name:?} in {}",
                    dir.display()
                ))
            })?;
            let meta =
                fs::symlink_metadata(entry.path()).map_err(|source| ControlError::StoreIo {
                    path: entry.path(),
                    source,
                })?;
            if !meta.is_file() {
                return Err(ControlError::CorruptImage {
                    sandbox: name.to_string(),
                    message: format!("snapshot {snapshot:?} is not a regular file"),
                });
            }
            names.push(snapshot.to_string());
        }
        names.sort();
        Ok(names)
    }

    /// Create a new named sandbox from a validated filesystem image.
    ///
    /// # Errors
    ///
    /// Returns name/limit/manifest/image errors or [`ControlError::AlreadyExists`].
    pub fn create(
        &self,
        name: &str,
        image: FilesystemImage,
        seed: u64,
    ) -> Result<SandboxInfo, ControlError> {
        self.create_with_identity(name, image, seed, &SandboxIdentity::default())
    }

    /// Create a new named sandbox with an explicit persisted initial identity.
    ///
    /// # Errors
    ///
    /// Returns name/identity/limit/manifest/image errors or
    /// [`ControlError::AlreadyExists`].
    pub fn create_with_identity(
        &self,
        name: &str,
        image: FilesystemImage,
        seed: u64,
        identity: &SandboxIdentity,
    ) -> Result<SandboxInfo, ControlError> {
        validate_name(NameKind::Sandbox, name)?;
        identity.validate()?;
        image.validate(&Limits::default()).map_err(map_core)?;
        let bytes = image.encode().map_err(map_core)?;
        let sandboxes = self.sandboxes_dir();
        if !real_dir_state(&sandboxes, "sandboxes directory")? {
            fs::create_dir_all(&sandboxes).map_err(|source| ControlError::StoreIo {
                path: sandboxes.clone(),
                source,
            })?;
            if !real_dir_state(&sandboxes, "sandboxes directory")? {
                return Err(ControlError::CorruptStore(format!(
                    "sandboxes directory {} is not a real directory",
                    sandboxes.display()
                )));
            }
        }
        let dest = sandboxes.join(name);
        match fs::symlink_metadata(&dest) {
            Ok(_) => return Err(ControlError::AlreadyExists(name.to_string())),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(source) => {
                return Err(ControlError::StoreIo { path: dest, source });
            }
        }
        let temp = unique_temp_path(&sandboxes).map_err(|source| ControlError::StoreIo {
            path: sandboxes.clone(),
            source,
        })?;
        fs::create_dir(&temp).map_err(|source| ControlError::StoreIo {
            path: temp.clone(),
            source,
        })?;
        let result = (|| -> Result<(), ControlError> {
            let manifest = manifest_bytes(name, seed, identity);
            write_new_file(&temp.join(MANIFEST_FILE), &manifest)?;
            write_new_file(&temp.join(IMAGE_FILE), &bytes)?;
            fs::create_dir(temp.join(SNAPSHOTS_DIR)).map_err(|source| ControlError::StoreIo {
                path: temp.join(SNAPSHOTS_DIR),
                source,
            })?;
            match fs::rename(&temp, &dest) {
                Ok(()) => Ok(()),
                Err(source) => {
                    if dest.exists() {
                        Err(ControlError::AlreadyExists(name.to_string()))
                    } else {
                        Err(ControlError::StoreIo {
                            path: dest.clone(),
                            source,
                        })
                    }
                }
            }
        })();
        if result.is_err() {
            let _ = fs::remove_dir_all(&temp);
        }
        result?;
        Ok(SandboxInfo {
            name: name.to_string(),
            seed,
            snapshots: Vec::new(),
        })
    }

    /// Run a guest program inside a named sandbox and persist resulting
    /// filesystem state. See [`ExecOptions`] for failure/persistence semantics.
    ///
    /// # Errors
    ///
    /// Returns store/image/program/engine errors. Host/config failures before
    /// execution leave the stored image unchanged.
    pub fn exec(
        &self,
        name: &str,
        program: &str,
        options: &ExecOptions,
    ) -> Result<RunResult, ControlError> {
        self.exec_with_identity(name, program, options, &IdentityOverrides::default())
    }

    /// Run a guest program with optional per-call identity overrides. Overrides
    /// are applied for this invocation only and are not persisted.
    ///
    /// # Errors
    ///
    /// Returns identity/store/image/program/engine errors. Host/config failures
    /// before execution leave the stored image unchanged.
    pub fn exec_with_identity(
        &self,
        name: &str,
        program: &str,
        options: &ExecOptions,
        overrides: &IdentityOverrides,
    ) -> Result<RunResult, ControlError> {
        validate_name(NameKind::Sandbox, name)?;
        self.ensure_no_session(name)?;
        let (manifest, image) = self.load_image(name)?;
        let identity = overrides.apply(&manifest.identity)?;
        let credentials = identity.to_credentials()?;
        let seed = manifest.seed;
        let program_bytes =
            image
                .read_file(program)
                .ok_or_else(|| ControlError::ProgramNotFound {
                    sandbox: name.to_string(),
                    path: program.to_string(),
                })?;
        let mut limits = Limits::default();
        if let Some(max_output_bytes) = options.max_output_bytes {
            limits.max_output_bytes = max_output_bytes;
        }
        let mut builder = Sandbox::builder()
            .program(program_bytes)
            .program_name(program)
            .stdin(options.stdin.clone())
            .seed(options.seed.unwrap_or(seed))
            .limits(limits)
            .max_steps(options.max_steps)
            .filesystem_image(image)
            .credentials(credentials);
        for arg in &options.args {
            builder = builder.arg(arg.clone());
        }
        for (key, value) in &options.env {
            builder = builder.env(key.clone(), value.clone());
        }
        let mut sandbox = builder.build().map_err(map_core)?;
        let result = sandbox.run();
        let updated = sandbox.filesystem_image();
        updated.validate(&Limits::default()).map_err(map_core)?;
        let bytes = updated.encode().map_err(map_core)?;
        let path = self.image_path(name)?;
        atomic_write_replace(&path, &bytes)
            .map_err(|source| ControlError::StoreIo { path, source })?;
        Ok(result)
    }

    /// Create an immutable snapshot of a sandbox's current filesystem image.
    ///
    /// # Errors
    ///
    /// Returns missing sandbox/snapshot errors or [`ControlError::SnapshotExists`].
    pub fn snap(&self, name: &str, snapshot: &str) -> Result<SandboxInfo, ControlError> {
        validate_name(NameKind::Sandbox, name)?;
        validate_name(NameKind::Snapshot, snapshot)?;
        self.ensure_no_session(name)?;
        let (manifest, image) = self.load_image(name)?;
        let seed = manifest.seed;
        let bytes = image.encode().map_err(map_core)?;
        let dir = self.snapshots_dir(name)?;
        if !real_dir_state(&dir, &format!("snapshots directory for sandbox {name:?}"))? {
            fs::create_dir(&dir).map_err(|source| ControlError::StoreIo {
                path: dir.clone(),
                source,
            })?;
            if !real_dir_state(&dir, &format!("snapshots directory for sandbox {name:?}"))? {
                return Err(ControlError::CorruptStore(format!(
                    "snapshots directory {} is not a real directory",
                    dir.display()
                )));
            }
        }
        let path = dir.join(format!("{snapshot}.dinoefs"));
        let created = exclusive_write(&path, &bytes).map_err(|source| ControlError::StoreIo {
            path: path.clone(),
            source,
        })?;
        if !created {
            return Err(ControlError::SnapshotExists {
                sandbox: name.to_string(),
                snapshot: snapshot.to_string(),
            });
        }
        Ok(SandboxInfo {
            name: name.to_string(),
            seed,
            snapshots: self.read_snapshot_names(name)?,
        })
    }

    /// Fork a sandbox from its current filesystem image or a named snapshot.
    ///
    /// # Errors
    ///
    /// Returns missing/already-exists/store errors.
    pub fn fork(
        &self,
        source: &str,
        dest: &str,
        snapshot: Option<&str>,
    ) -> Result<SandboxInfo, ControlError> {
        validate_name(NameKind::Sandbox, source)?;
        validate_name(NameKind::Sandbox, dest)?;
        let (seed, identity, image) = match snapshot {
            Some(snapshot) => {
                let manifest = self.read_manifest(source)?;
                let image = self.load_snapshot_image(source, snapshot)?;
                (manifest.seed, manifest.identity, image)
            }
            None => {
                self.ensure_no_session(source)?;
                let (manifest, image) = self.load_image(source)?;
                (manifest.seed, manifest.identity, image)
            }
        };
        self.create_with_identity(dest, image, seed, &identity)
    }

    /// List snapshots for a sandbox in sorted order.
    ///
    /// # Errors
    ///
    /// Returns missing/manifest/store errors.
    pub fn snapshots(&self, name: &str) -> Result<Vec<String>, ControlError> {
        self.read_manifest(name)?;
        self.read_snapshot_names(name)
    }

    /// Return metadata and snapshot names for one sandbox.
    ///
    /// # Errors
    ///
    /// Returns missing/manifest/store errors.
    pub fn info(&self, name: &str) -> Result<SandboxInfo, ControlError> {
        let seed = self.read_manifest(name)?.seed;
        let snapshots = self.read_snapshot_names(name)?;
        Ok(SandboxInfo {
            name: name.to_string(),
            seed,
            snapshots,
        })
    }

    /// List all sandboxes in sorted order.
    ///
    /// # Errors
    ///
    /// Returns store/manifest errors.
    pub fn ls(&self) -> Result<Vec<SandboxInfo>, ControlError> {
        let dir = self.sandboxes_dir();
        if !real_dir_state(&dir, "sandboxes directory")? {
            return Ok(Vec::new());
        }
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(source) => {
                return Err(ControlError::StoreIo { path: dir, source });
            }
        };
        let mut names = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|source| ControlError::StoreIo {
                path: dir.clone(),
                source,
            })?;
            let name = entry.file_name().into_string().map_err(|_| {
                ControlError::CorruptStore(format!("non-UTF-8 entry in {}", dir.display()))
            })?;
            if name.starts_with('.') {
                continue;
            }
            names.push(name);
        }
        names.sort();
        let mut infos = Vec::with_capacity(names.len());
        for name in names {
            validate_name(NameKind::Sandbox, &name).map_err(|_| {
                ControlError::CorruptStore(format!(
                    "invalid sandbox entry {name:?} in {}",
                    dir.display()
                ))
            })?;
            let seed = self.read_manifest(&name)?.seed;
            let snapshots = self.read_snapshot_names(&name)?;
            infos.push(SandboxInfo {
                name,
                seed,
                snapshots,
            });
        }
        Ok(infos)
    }

    fn session_path(&self, name: &str) -> Result<PathBuf, ControlError> {
        Ok(self.sandbox_dir(name)?.join(SESSION_FILE))
    }

    /// Reject operations that would race or diverge from a detached live
    /// session snapshot.
    fn ensure_no_session(&self, name: &str) -> Result<(), ControlError> {
        if !real_dir_state(&self.sandboxes_dir(), "sandboxes directory")? {
            return Ok(());
        }
        let path = self.session_path(name)?;
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.is_file() => Err(ControlError::SessionActive(name.to_string())),
            Ok(_) => Err(ControlError::CorruptStore(format!(
                "session snapshot for sandbox {name:?} is not a regular file"
            ))),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(source) => Err(ControlError::StoreIo { path, source }),
        }
    }

    fn read_session_file(&self, name: &str) -> Result<Option<Vec<u8>>, ControlError> {
        let path = self.session_path(name)?;
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(source) => return Err(ControlError::StoreIo { path, source }),
        };
        if !meta.is_file() {
            return Err(ControlError::CorruptStore(format!(
                "session snapshot for sandbox {name:?} is not a regular file"
            )));
        }
        let bytes = match read_bounded(&path, MAX_SESSION_ARTIFACT_BYTES) {
            Ok(bytes) => bytes,
            Err(BoundedReadError::NotFound) => return Ok(None),
            Err(BoundedReadError::NotRegular) => {
                return Err(ControlError::CorruptStore(format!(
                    "session snapshot for sandbox {name:?} is not a regular file"
                )));
            }
            Err(BoundedReadError::TooLarge) => {
                return Err(ControlError::CorruptStore(format!(
                    "session snapshot for sandbox {name:?} exceeds {MAX_SESSION_ARTIFACT_BYTES} bytes"
                )));
            }
            Err(BoundedReadError::Io(source)) => {
                return Err(ControlError::StoreIo { path, source });
            }
        };
        Ok(Some(bytes))
    }

    /// Resume a detached live session snapshot, if present. Both wrapped
    /// `.dinoesnap` artifacts and legacy raw v17 snapshots are accepted; the
    /// snapshot is bounded, must be a regular file, fully validated, and
    /// carry a host-attached terminal.
    ///
    /// # Errors
    ///
    /// Returns missing sandbox/manifest, corruption or store I/O errors.
    pub fn resume_session(&self, name: &str) -> Result<Option<Sandbox>, ControlError> {
        validate_name(NameKind::Sandbox, name)?;
        self.read_manifest(name)?;
        let Some(bytes) = self.read_session_file(name)? else {
            return Ok(None);
        };
        let (sandbox, _) = decode_session(name, &bytes)?;
        Ok(Some(sandbox))
    }

    /// Export a sandbox's detached live session as a validated `.dinoesnap`
    /// artifact. Legacy raw v17 session files are encoded without modifying
    /// the stored file.
    ///
    /// # Errors
    ///
    /// Returns name/manifest errors, [`ControlError::NoLiveSession`] when the
    /// sandbox has no detached live session, corrupt-store errors when the
    /// stored session is invalid, or artifact encoding errors.
    pub fn export_live(&self, name: &str) -> Result<Vec<u8>, ControlError> {
        validate_name(NameKind::Sandbox, name)?;
        self.read_manifest(name)?;
        let Some(bytes) = self.read_session_file(name)? else {
            return Err(ControlError::NoLiveSession(name.to_string()));
        };
        let (sandbox, is_artifact) = decode_session(name, &bytes)?;
        let artifact = if is_artifact {
            bytes
        } else {
            encode_session_artifact(name, &sandbox)?
        };
        dinoe_artifact::validate(&artifact).map_err(|err| invalid_session_snapshot(name, err))?;
        Ok(artifact)
    }

    /// Import a validated tty-attached live snapshot artifact as a new named
    /// sandbox with a paused detached live session and manifest identity
    /// derived from the restored init process.
    ///
    /// # Errors
    ///
    /// Returns name/manifest/identity/limit/store errors,
    /// [`ControlError::AlreadyExists`], or
    /// [`ControlError::InvalidArtifact`] when the artifact is malformed or
    /// has no host-attached terminal.
    pub fn import_live(&self, name: &str, artifact: &[u8]) -> Result<SandboxInfo, ControlError> {
        validate_name(NameKind::Sandbox, name)?;
        self.install_live_artifact(name, artifact)
    }

    /// Fork the detached live session of `source` into a new named sandbox.
    /// The source sandbox and its paused session remain untouched.
    ///
    /// # Errors
    ///
    /// Returns name/manifest/store errors, [`ControlError::NoLiveSession`]
    /// when `source` has no detached live session, corrupt-store errors when
    /// the source session is invalid, or [`ControlError::AlreadyExists`].
    pub fn fork_live(&self, source: &str, name: &str) -> Result<SandboxInfo, ControlError> {
        validate_name(NameKind::Sandbox, source)?;
        validate_name(NameKind::Sandbox, name)?;
        let artifact = self.export_live(source)?;
        self.install_live_artifact(name, &artifact)
    }

    fn install_live_artifact(
        &self,
        name: &str,
        artifact: &[u8],
    ) -> Result<SandboxInfo, ControlError> {
        let sandbox = dinoe_artifact::restore(artifact)
            .map_err(|err| ControlError::InvalidArtifact(err.to_string()))?;
        if !sandbox.has_tty() {
            return Err(ControlError::InvalidArtifact(
                "artifact has no host-attached terminal; use `dinoe snapshot restore` for ephemeral non-tty machines".to_string(),
            ));
        }
        let mut identity = match sandbox.init_credentials() {
            Some(credentials) => SandboxIdentity {
                uid: credentials.uid,
                gid: credentials.gid,
                groups: credentials.groups,
            },
            None => SandboxIdentity::default(),
        };
        identity.groups.sort_unstable();
        identity.validate()?;
        let image = sandbox.filesystem_image();
        image.validate(&Limits::default()).map_err(map_core)?;
        let image_bytes = image.encode().map_err(map_core)?;
        let seed = dinoe_core::DEFAULT_SEED;
        let sandboxes = self.sandboxes_dir();
        if !real_dir_state(&sandboxes, "sandboxes directory")? {
            fs::create_dir_all(&sandboxes).map_err(|source| ControlError::StoreIo {
                path: sandboxes.clone(),
                source,
            })?;
            if !real_dir_state(&sandboxes, "sandboxes directory")? {
                return Err(ControlError::CorruptStore(format!(
                    "sandboxes directory {} is not a real directory",
                    sandboxes.display()
                )));
            }
        }
        let dest = sandboxes.join(name);
        match fs::symlink_metadata(&dest) {
            Ok(_) => return Err(ControlError::AlreadyExists(name.to_string())),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(source) => {
                return Err(ControlError::StoreIo { path: dest, source });
            }
        }
        let temp = unique_temp_path(&sandboxes).map_err(|source| ControlError::StoreIo {
            path: sandboxes.clone(),
            source,
        })?;
        fs::create_dir(&temp).map_err(|source| ControlError::StoreIo {
            path: temp.clone(),
            source,
        })?;
        let result = (|| -> Result<(), ControlError> {
            let manifest = manifest_bytes(name, seed, &identity);
            write_new_file(&temp.join(MANIFEST_FILE), &manifest)?;
            write_new_file(&temp.join(IMAGE_FILE), &image_bytes)?;
            fs::create_dir(temp.join(SNAPSHOTS_DIR)).map_err(|source| ControlError::StoreIo {
                path: temp.join(SNAPSHOTS_DIR),
                source,
            })?;
            write_new_file(&temp.join(SESSION_FILE), artifact)?;
            match fs::rename(&temp, &dest) {
                Ok(()) => Ok(()),
                Err(source) => {
                    if dest.exists() {
                        Err(ControlError::AlreadyExists(name.to_string()))
                    } else {
                        Err(ControlError::StoreIo {
                            path: dest.clone(),
                            source,
                        })
                    }
                }
            }
        })();
        if result.is_err() {
            let _ = fs::remove_dir_all(&temp);
        }
        result?;
        Ok(SandboxInfo {
            name: name.to_string(),
            seed,
            snapshots: Vec::new(),
        })
    }

    /// Build a fresh host-attached terminal session from the sandbox's
    /// persisted filesystem and manifest identity.
    ///
    /// # Errors
    ///
    /// Returns missing sandbox/program, identity, limit or engine errors.
    pub fn build_session(
        &self,
        name: &str,
        program: &str,
        args: &[String],
        env: &[(String, String)],
        rows: u16,
        cols: u16,
    ) -> Result<Sandbox, ControlError> {
        self.build_session_with_identity(
            name,
            program,
            args,
            env,
            rows,
            cols,
            &IdentityOverrides::default(),
            None,
        )
    }

    /// Build a host-attached terminal session with optional per-run identity
    /// and seed overrides (never persisted). Rejects detached sessions.
    ///
    /// # Errors
    ///
    /// Returns missing sandbox/program, identity, active-session, limit or
    /// engine errors.
    #[allow(clippy::too_many_arguments)]
    pub fn build_session_with_identity(
        &self,
        name: &str,
        program: &str,
        args: &[String],
        env: &[(String, String)],
        rows: u16,
        cols: u16,
        overrides: &IdentityOverrides,
        seed: Option<u64>,
    ) -> Result<Sandbox, ControlError> {
        validate_name(NameKind::Sandbox, name)?;
        self.ensure_no_session(name)?;
        let (manifest, image) = self.load_image(name)?;
        let identity = overrides.apply(&manifest.identity)?;
        let credentials = identity.to_credentials()?;
        let bytes = image
            .read_file(program)
            .ok_or_else(|| ControlError::ProgramNotFound {
                sandbox: name.to_string(),
                path: program.to_string(),
            })?;
        let mut builder = Sandbox::builder()
            .program(bytes)
            .program_name(program)
            .seed(seed.unwrap_or(manifest.seed))
            .limits(Limits::default())
            .max_steps(dinoe_core::DEFAULT_STEP_LIMIT)
            .filesystem_image(image)
            .credentials(credentials)
            .attach_tty(rows, cols);
        for arg in args {
            builder = builder.arg(arg.clone());
        }
        for (key, value) in env {
            builder = builder.env(key.clone(), value.clone());
        }
        builder.build().map_err(map_core)
    }

    /// Atomically persist a detached live session snapshot.
    ///
    /// # Errors
    ///
    /// Returns snapshot serialization, bound, corruption or store I/O errors.
    pub fn save_session(&self, name: &str, sandbox: &Sandbox) -> Result<(), ControlError> {
        validate_name(NameKind::Sandbox, name)?;
        self.read_manifest(name)?;
        let path = self.session_path(name)?;
        if let Ok(meta) = fs::symlink_metadata(&path) {
            if !meta.is_file() {
                return Err(ControlError::CorruptStore(format!(
                    "session snapshot for sandbox {name:?} is not a regular file"
                )));
            }
        }
        let bytes = encode_session_artifact(name, sandbox)?;
        atomic_write_replace(&path, &bytes).map_err(|source| ControlError::StoreIo { path, source })
    }

    /// Finish a session: validate/encode its final guest filesystem into
    /// `fs.dinoefs`, then remove the detached session snapshot.
    ///
    /// # Errors
    ///
    /// Returns serialization/validation/limit or store I/O errors.
    pub fn finish_session(&self, name: &str, sandbox: &Sandbox) -> Result<(), ControlError> {
        validate_name(NameKind::Sandbox, name)?;
        self.read_manifest(name)?;
        let updated = sandbox.filesystem_image();
        updated.validate(&Limits::default()).map_err(map_core)?;
        let bytes = updated.encode().map_err(map_core)?;
        let image_path = self.image_path(name)?;
        // Prepare the synced image temp first; then remove the detached
        // session marker before committing the image rename so a crash or
        // failure can never leave a stale session snapshot that would later
        // overwrite newer filesystem state.
        let temp =
            write_synced_temp(&image_path, &bytes).map_err(|source| ControlError::StoreIo {
                path: image_path.clone(),
                source,
            })?;
        let session_path = self.session_path(name)?;
        let had_session = match fs::remove_file(&session_path) {
            Ok(()) => true,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
            Err(source) => {
                let _ = fs::remove_file(&temp);
                return Err(ControlError::StoreIo {
                    path: session_path,
                    source,
                });
            }
        };
        if let Err(source) = fs::rename(&temp, &image_path) {
            let _ = fs::remove_file(&temp);
            if had_session {
                // Best-effort restore of the detached snapshot on a transient
                // rename failure so the session remains resumable.
                let _ = self.save_session(name, sandbox);
            }
            return Err(ControlError::StoreIo {
                path: image_path,
                source,
            });
        }
        Ok(())
    }

    /// Count detached session snapshots in the store. Read-only and
    /// deterministic; malformed session entries are reported as corruption.
    ///
    /// # Errors
    ///
    /// Returns store/manifest errors.
    pub fn session_count(&self) -> Result<usize, ControlError> {
        let dir = self.sandboxes_dir();
        if !real_dir_state(&dir, "sandboxes directory")? {
            return Ok(0);
        }
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(source) => return Err(ControlError::StoreIo { path: dir, source }),
        };
        let mut count = 0usize;
        for entry in entries {
            let entry = entry.map_err(|source| ControlError::StoreIo {
                path: dir.clone(),
                source,
            })?;
            let name = entry.file_name().into_string().map_err(|_| {
                ControlError::CorruptStore(format!("non-UTF-8 entry in {}", dir.display()))
            })?;
            if name.starts_with('.') {
                continue;
            }
            validate_name(NameKind::Sandbox, &name).map_err(|_| {
                ControlError::CorruptStore(format!(
                    "invalid sandbox entry {name:?} in {}",
                    dir.display()
                ))
            })?;
            let path = dir.join(&name).join(SESSION_FILE);
            match fs::symlink_metadata(&path) {
                Ok(meta) if meta.is_file() => count += 1,
                Ok(_) => {
                    return Err(ControlError::CorruptStore(format!(
                        "session snapshot for sandbox {name:?} is not a regular file"
                    )));
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(source) => return Err(ControlError::StoreIo { path, source }),
            }
        }
        Ok(count)
    }

    /// Remove a sandbox and all its snapshots.
    ///
    /// # Errors
    ///
    /// Returns missing/corrupt-store/IO errors.
    pub fn rm(&self, name: &str) -> Result<(), ControlError> {
        validate_name(NameKind::Sandbox, name)?;
        if !real_dir_state(&self.sandboxes_dir(), "sandboxes directory")? {
            return Err(ControlError::NotFound(name.to_string()));
        }
        let dir = self.sandbox_dir(name)?;
        let meta = match fs::symlink_metadata(&dir) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Err(ControlError::NotFound(name.to_string()));
            }
            Err(source) => {
                return Err(ControlError::StoreIo { path: dir, source });
            }
        };
        if !meta.is_dir() {
            return Err(ControlError::CorruptStore(format!(
                "sandbox {name:?} entry is not a directory"
            )));
        }
        fs::remove_dir_all(&dir).map_err(|source| ControlError::StoreIo { path: dir, source })
    }
}

fn invalid_manifest(name: &str, message: impl Into<String>) -> ControlError {
    ControlError::InvalidManifest {
        sandbox: name.to_string(),
        message: message.into(),
    }
}

fn manifest_bytes(name: &str, seed: u64, identity: &SandboxIdentity) -> Vec<u8> {
    let groups = identity
        .groups
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "{{\"format\":{MANIFEST_FORMAT},\"name\":\"{name}\",\"seed\":\"{seed}\",\"uid\":{},\"gid\":{},\"groups\":[{groups}]}}",
        identity.uid, identity.gid
    )
    .into_bytes()
}

fn parse_manifest(name: &str, bytes: &[u8]) -> Result<ManifestData, ControlError> {
    let probe: FormatProbe = serde_json::from_slice(bytes)
        .map_err(|err| invalid_manifest(name, format!("malformed JSON: {err}")))?;
    match probe.format {
        MANIFEST_FORMAT => {
            let manifest: ManifestV2 = serde_json::from_slice(bytes)
                .map_err(|err| invalid_manifest(name, format!("malformed JSON: {err}")))?;
            validate_manifest_name(name, &manifest.name)?;
            let seed = parse_manifest_seed(&manifest.seed).ok_or_else(|| {
                invalid_manifest(name, format!("invalid seed {:?}", manifest.seed))
            })?;
            let identity = SandboxIdentity {
                uid: manifest.uid,
                gid: manifest.gid,
                groups: manifest.groups,
            };
            identity
                .validate()
                .map_err(|err| invalid_manifest(name, err.to_string()))?;
            Ok(ManifestData { seed, identity })
        }
        1 => {
            let manifest: ManifestV1 = serde_json::from_slice(bytes)
                .map_err(|err| invalid_manifest(name, format!("malformed JSON: {err}")))?;
            validate_manifest_name(name, &manifest.name)?;
            let seed = parse_manifest_seed(&manifest.seed).ok_or_else(|| {
                invalid_manifest(name, format!("invalid seed {:?}", manifest.seed))
            })?;
            Ok(ManifestData {
                seed,
                identity: SandboxIdentity::default(),
            })
        }
        other => Err(invalid_manifest(
            name,
            format!("unsupported format {other}, expected {MANIFEST_FORMAT} (or legacy 1)"),
        )),
    }
}

fn validate_manifest_name(name: &str, manifest_name: &str) -> Result<(), ControlError> {
    if manifest_name != name {
        return Err(invalid_manifest(
            name,
            format!("manifest name mismatch ({manifest_name:?})"),
        ));
    }
    validate_name(NameKind::Sandbox, manifest_name)
        .map_err(|err| invalid_manifest(name, err.to_string()))
}

fn parse_manifest_seed(raw: &str) -> Option<u64> {
    if raw.is_empty() || raw.len() > 20 || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let seed: u64 = raw.parse().ok()?;
    if seed.to_string() != raw {
        return None;
    }
    Some(seed)
}

fn decode_session(name: &str, bytes: &[u8]) -> Result<(Sandbox, bool), ControlError> {
    let (sandbox, is_artifact) = if bytes.starts_with(ARTIFACT_MAGIC) {
        let sandbox =
            dinoe_artifact::restore(bytes).map_err(|err| invalid_session_snapshot(name, err))?;
        (sandbox, true)
    } else if bytes.len() <= MAX_SESSION_SNAPSHOT_BYTES {
        let sandbox = Sandbox::restore(bytes).map_err(|err| invalid_session_snapshot(name, err))?;
        (sandbox, false)
    } else {
        return Err(invalid_session_snapshot(
            name,
            format!("legacy snapshot exceeds {MAX_SESSION_SNAPSHOT_BYTES} bytes"),
        ));
    };
    if !sandbox.has_tty() {
        return Err(ControlError::CorruptStore(format!(
            "session snapshot for sandbox {name:?} has no host-attached terminal"
        )));
    }
    Ok((sandbox, is_artifact))
}

fn invalid_session_snapshot(name: &str, err: impl std::fmt::Display) -> ControlError {
    ControlError::CorruptStore(format!(
        "invalid session snapshot for sandbox {name:?}: {err}"
    ))
}

fn encode_session_artifact(name: &str, sandbox: &Sandbox) -> Result<Vec<u8>, ControlError> {
    match dinoe_artifact::encode(sandbox) {
        Ok(bytes) => Ok(bytes),
        Err(ArtifactError::Snapshot(err)) => Err(map_core(err)),
        Err(ArtifactError::TooLarge) => Err(ControlError::LimitExceeded(format!(
            "session snapshot for sandbox {name:?} exceeds {MAX_SESSION_SNAPSHOT_BYTES} bytes"
        ))),
        Err(err) => Err(ControlError::InvalidArtifact(err.to_string())),
    }
}

fn map_core(err: dinoe_core::Error) -> ControlError {
    match err {
        dinoe_core::Error::LimitExceeded(message) => ControlError::LimitExceeded(message),
        other => ControlError::Core(other),
    }
}
