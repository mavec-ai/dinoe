//! `dinoe snapshot` commands for portable live `.dinoesnap` artifacts.
//!
//! This top-level group manages versioned `.dinoesnap` live-machine artifacts
//! and is distinct from the filesystem `dinoe snap NAME SNAPSHOT` snapshots.

use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use clap::{Parser, Subcommand};
use dinoe_artifact::{ArtifactInfo, ArtifactKind, MAX_ARTIFACT_BYTES};
use serde::Serialize;

use crate::error::CliError;
use crate::{
    emit_json_line, emit_result, emit_tty_outcome, exit_code_for, open_store,
    read_regular_file_bounded, tty,
};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Parser)]
#[command(
    about = "Manage portable live .dinoesnap artifacts (distinct from filesystem `dinoe snap` snapshots)"
)]
pub(crate) struct SnapshotArgs {
    #[command(subcommand)]
    pub(crate) command: SnapshotCommand,
}

#[derive(Debug, Subcommand)]
pub(crate) enum SnapshotCommand {
    /// Export a named sandbox's detached live session to a portable artifact
    Export(SnapshotExportArgs),
    /// Validate an artifact and print its metadata plus the trust notice
    Inspect(SnapshotInspectArgs),
    /// Import a tty-attached artifact as a new named sandbox with a paused session
    Import(SnapshotImportArgs),
    /// Clone a named sandbox's detached live session into a new named sandbox
    Fork(SnapshotForkArgs),
    /// Restore an artifact ephemerally and run it until exit or the step budget
    Restore(SnapshotRestoreArgs),
}

#[derive(Debug, Parser)]
pub(crate) struct SnapshotExportArgs {
    /// Name of an existing sandbox with a detached live session
    #[arg(value_name = "NAME")]
    name: String,
    /// Destination .dinoesnap artifact path
    #[arg(value_name = "FILE")]
    file: PathBuf,
    /// Replace an existing destination file
    #[arg(long)]
    force: bool,
    /// Emit artifact metadata as JSON
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Parser)]
pub(crate) struct SnapshotInspectArgs {
    /// .dinoesnap artifact path to validate
    #[arg(value_name = "FILE")]
    file: PathBuf,
    /// Emit artifact metadata as JSON
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Parser)]
pub(crate) struct SnapshotImportArgs {
    /// .dinoesnap artifact path to import
    #[arg(value_name = "FILE")]
    file: PathBuf,
    /// Name of the new sandbox
    #[arg(value_name = "NAME")]
    name: String,
    /// Emit the created sandbox summary as JSON
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Parser)]
pub(crate) struct SnapshotForkArgs {
    /// Existing sandbox name with a detached live session
    #[arg(value_name = "SOURCE")]
    source: String,
    /// Name of the new sandbox
    #[arg(value_name = "NAME")]
    name: String,
    /// Emit the created sandbox summary as JSON
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Parser)]
pub(crate) struct SnapshotRestoreArgs {
    /// .dinoesnap artifact path to restore ephemerally
    #[arg(value_name = "FILE")]
    file: PathBuf,
    /// Override the stored snapshot step limit
    #[arg(long, value_name = "N")]
    max_steps: Option<u64>,
    /// Emit a machine-readable JSON report (non-tty artifacts only)
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SnapshotExportReport {
    sandbox: String,
    format_version: u16,
    kind: ArtifactKind,
    snapshot_version: u16,
    snapshot_bytes: u64,
    artifact_bytes: usize,
    sha256: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SnapshotInspectReport {
    format_version: u16,
    kind: ArtifactKind,
    snapshot_version: u16,
    snapshot_bytes: u64,
    artifact_bytes: usize,
    sha256: String,
    authenticated: bool,
}

impl SnapshotArgs {
    pub(crate) fn json_requested(&self) -> bool {
        match &self.command {
            SnapshotCommand::Export(args) => args.json,
            SnapshotCommand::Inspect(args) => args.json,
            SnapshotCommand::Import(args) => args.json,
            SnapshotCommand::Fork(args) => args.json,
            SnapshotCommand::Restore(args) => args.json,
        }
    }
}

pub(crate) fn run(args: SnapshotArgs, cli_store: Option<&Path>) -> Result<u8, CliError> {
    match args.command {
        SnapshotCommand::Export(args) => export(args, cli_store),
        SnapshotCommand::Inspect(args) => inspect(args),
        SnapshotCommand::Import(args) => import(args, cli_store),
        SnapshotCommand::Fork(args) => fork(args, cli_store),
        SnapshotCommand::Restore(args) => restore(args),
    }
}

fn export(args: SnapshotExportArgs, cli_store: Option<&Path>) -> Result<u8, CliError> {
    let store = open_store(cli_store)?;
    let artifact = store.export_live(&args.name)?;
    let info = dinoe_artifact::inspect(&artifact).map_err(CliError::from_artifact)?;
    write_artifact_file(&args.file, &artifact, args.force)?;
    if args.json {
        emit_json_line(&SnapshotExportReport {
            sandbox: args.name,
            format_version: info.manifest.format,
            kind: info.manifest.kind,
            snapshot_version: info.manifest.snapshot_version,
            snapshot_bytes: info.manifest.snapshot_bytes,
            artifact_bytes: info.artifact_bytes,
            sha256: hex(&info.sha256),
        })?;
    }
    Ok(0)
}

fn inspect(args: SnapshotInspectArgs) -> Result<u8, CliError> {
    let bytes = read_artifact_file(&args.file)?;
    let info = dinoe_artifact::validate(&bytes).map_err(CliError::from_artifact)?;
    if args.json {
        emit_json_line(&SnapshotInspectReport {
            format_version: info.manifest.format,
            kind: info.manifest.kind,
            snapshot_version: info.manifest.snapshot_version,
            snapshot_bytes: info.manifest.snapshot_bytes,
            artifact_bytes: info.artifact_bytes,
            sha256: hex(&info.sha256),
            authenticated: false,
        })?;
    } else {
        print_inspection(&info)?;
    }
    Ok(0)
}

fn import(args: SnapshotImportArgs, cli_store: Option<&Path>) -> Result<u8, CliError> {
    let bytes = read_artifact_file(&args.file)?;
    let store = open_store(cli_store)?;
    let info = store.import_live(&args.name, &bytes)?;
    if args.json {
        emit_json_line(&info)?;
    }
    Ok(0)
}

fn fork(args: SnapshotForkArgs, cli_store: Option<&Path>) -> Result<u8, CliError> {
    let store = open_store(cli_store)?;
    let info = store.fork_live(&args.source, &args.name)?;
    if args.json {
        emit_json_line(&info)?;
    }
    Ok(0)
}

fn restore(args: SnapshotRestoreArgs) -> Result<u8, CliError> {
    let bytes = read_artifact_file(&args.file)?;
    let mut sandbox = dinoe_artifact::restore(&bytes).map_err(CliError::from_artifact)?;
    let budget = args.max_steps.unwrap_or_else(|| sandbox.step_limit());
    if sandbox.has_tty() {
        if args.json {
            return Err(CliError::invalid_input(
                "snapshot restore --json cannot restore a tty-attached artifact",
            )
            .with_hint("use a non-tty artifact for JSON or import into a named sandbox"));
        }
        let stdout = io::stdout();
        let mut out = stdout.lock();
        let outcome = tty::drive(
            &mut sandbox,
            tty::TtyOptions {
                input: tty::TtyInput::Host,
                max_steps: budget,
                allow_detach: false,
                out: &mut out,
            },
        )?;
        drop(out);
        emit_tty_outcome(&outcome)
    } else {
        let result = sandbox.run_steps(budget);
        emit_result(&result, args.json)?;
        Ok(exit_code_for(&result))
    }
}

fn read_artifact_file(path: &Path) -> Result<Vec<u8>, CliError> {
    let what = format!("snapshot artifact {}", path.display());
    let (bytes, _) = read_regular_file_bounded(path, &what, MAX_ARTIFACT_BYTES as u64)?;
    Ok(bytes)
}

fn write_artifact_file(path: &Path, bytes: &[u8], force: bool) -> Result<(), CliError> {
    let name = path.file_name().ok_or_else(|| {
        CliError::invalid_input(format!(
            "invalid snapshot artifact destination {:?}: expected a file path",
            path
        ))
        .with_hint("pass a destination file path inside an existing directory")
    })?;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let parent_meta = fs::metadata(parent).map_err(|err| {
        let kind = if err.kind() == io::ErrorKind::NotFound {
            "not_found"
        } else {
            "io"
        };
        CliError::new(
            kind,
            format!(
                "cannot write snapshot artifact {}: parent directory {} is not accessible: {err}",
                path.display(),
                parent.display()
            ),
        )
        .with_hint("create the destination directory first")
    })?;
    if !parent_meta.is_dir() {
        return Err(CliError::invalid_input(format!(
            "cannot write snapshot artifact {}: parent {} is not a directory",
            path.display(),
            parent.display()
        ))
        .with_hint("pass a destination file path inside an existing directory"));
    }

    let (temp_path, file) = create_temp_file(parent, name)?;
    let result = publish_temp(path, &temp_path, file, bytes, force);
    if result.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    result
}

fn create_temp_file(parent: &Path, name: &OsStr) -> Result<(PathBuf, File), CliError> {
    for _ in 0..1000 {
        let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let mut temp_name = OsString::from(".");
        temp_name.push(name);
        temp_name.push(format!(".tmp-{}-{counter}", std::process::id()));
        let temp_path = parent.join(temp_name);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp_path)
        {
            Ok(file) => return Ok((temp_path, file)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(CliError::new(
                    "io",
                    format!(
                        "cannot create temporary snapshot artifact in {}: {err}",
                        parent.display()
                    ),
                ));
            }
        }
    }
    Err(CliError::new(
        "io",
        format!(
            "cannot create temporary snapshot artifact in {}: too many collisions",
            parent.display()
        ),
    ))
}

fn publish_temp(
    path: &Path,
    temp_path: &Path,
    mut file: File,
    bytes: &[u8],
    force: bool,
) -> Result<(), CliError> {
    file.write_all(bytes).map_err(|err| {
        CliError::new(
            "io",
            format!("cannot write snapshot artifact {}: {err}", path.display()),
        )
    })?;
    file.sync_all().map_err(|err| {
        CliError::new(
            "io",
            format!("cannot sync snapshot artifact {}: {err}", path.display()),
        )
    })?;
    drop(file);
    if force {
        fs::rename(temp_path, path).map_err(|err| {
            CliError::new(
                "io",
                format!("cannot replace snapshot artifact {}: {err}", path.display()),
            )
        })?;
    } else {
        match fs::hard_link(temp_path, path) {
            Ok(()) => {
                fs::remove_file(temp_path).map_err(|err| {
                    CliError::new(
                        "io",
                        format!(
                            "cannot remove temporary snapshot artifact {}: {err}",
                            temp_path.display()
                        ),
                    )
                })?;
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                return Err(CliError::new(
                    "conflict",
                    format!(
                        "snapshot artifact {} already exists; pass --force",
                        path.display()
                    ),
                )
                .with_hint(
                    "choose a different destination path or pass --force to replace the existing file",
                ));
            }
            Err(err) => {
                return Err(CliError::new(
                    "io",
                    format!("cannot write snapshot artifact {}: {err}", path.display()),
                ));
            }
        }
    }
    Ok(())
}

fn print_inspection(info: &ArtifactInfo) -> Result<(), CliError> {
    let mut out = io::stdout().lock();
    let write_err = |err: io::Error| CliError::new("io", format!("cannot write stdout: {err}"));
    writeln!(out, "formatVersion: {}", info.manifest.format).map_err(write_err)?;
    writeln!(out, "kind: {}", kind_name(info.manifest.kind)).map_err(write_err)?;
    writeln!(out, "snapshotVersion: {}", info.manifest.snapshot_version).map_err(write_err)?;
    writeln!(out, "snapshotBytes: {}", info.manifest.snapshot_bytes).map_err(write_err)?;
    writeln!(out, "artifactBytes: {}", info.artifact_bytes).map_err(write_err)?;
    writeln!(out, "sha256: {}", hex(&info.sha256)).map_err(write_err)?;
    writeln!(out, "authenticated: false").map_err(write_err)?;
    writeln!(
        out,
        "notice: unauthenticated trusted-local artifact; SHA-256 detects corruption but does not authenticate origin"
    )
    .map_err(write_err)?;
    out.flush().map_err(write_err)
}

fn kind_name(kind: ArtifactKind) -> &'static str {
    match kind {
        ArtifactKind::LiveMachine => "live-machine",
    }
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}
