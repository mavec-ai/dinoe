//! Directory-backed sandbox store.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use dinoe_core::{FilesystemImage, Limits, MAX_ENCODED_FILESYSTEM_BYTES, RunResult, Sandbox};
use serde::Deserialize;

use crate::{
    ControlError, ExecOptions, IMAGE_FILE, IdentityOverrides, MANIFEST_FILE, MANIFEST_FORMAT,
    MAX_MANIFEST_BYTES, NameKind, SANDBOXES_DIR, SNAPSHOTS_DIR, SandboxIdentity, SandboxInfo,
    validate_name,
};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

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

enum BoundedReadError {
    NotFound,
    NotRegular,
    TooLarge,
    Io(std::io::Error),
}

/// Return `Ok(true)` when `path` exists as a real directory, `Ok(false)` when
/// it is missing, and a corrupt-store/IO error when it is a symlink or other
/// non-directory entry.
fn real_dir_state(path: &Path, label: &str) -> Result<bool, ControlError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.is_dir() {
                Ok(true)
            } else {
                Err(ControlError::CorruptStore(format!(
                    "{label} {} is not a real directory",
                    path.display()
                )))
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(source) => Err(ControlError::StoreIo {
            path: path.to_path_buf(),
            source,
        }),
    }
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
        let mut infos = Vec::new();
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
            let seed = self.read_manifest(&name)?.seed;
            let snapshots = self.read_snapshot_names(&name)?;
            infos.push(SandboxInfo {
                name,
                seed,
                snapshots,
            });
        }
        infos.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(infos)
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

fn map_core(err: dinoe_core::Error) -> ControlError {
    match err {
        dinoe_core::Error::LimitExceeded(message) => ControlError::LimitExceeded(message),
        other => ControlError::Core(other),
    }
}

fn read_bounded(path: &Path, max: usize) -> Result<Vec<u8>, BoundedReadError> {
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

fn unique_temp_path(dir: &Path) -> Result<PathBuf, std::io::Error> {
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

fn write_new_file(path: &Path, bytes: &[u8]) -> Result<(), ControlError> {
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

fn atomic_write_replace(path: &Path, bytes: &[u8]) -> Result<(), std::io::Error> {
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
fn exclusive_write(path: &Path, bytes: &[u8]) -> Result<bool, std::io::Error> {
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
