//! Typed CLI errors and human/JSON error reporting.

use std::io::{self, Write};

use dinoe_artifact::ArtifactError;
use dinoe_control::ControlError;
use dinoe_core::Error as CoreError;
use dinoe_oci::OciError;
use serde::Serialize;

/// A CLI failure with a stable machine-readable kind, human message and
/// optional actionable hint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CliError {
    pub(crate) kind: &'static str,
    pub(crate) message: String,
    pub(crate) hint: Option<String>,
}

impl CliError {
    pub(crate) fn new(kind: &'static str, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            hint: None,
        }
    }

    pub(crate) fn invalid_input(message: impl Into<String>) -> Self {
        Self::new("invalid_input", message)
    }

    pub(crate) fn not_found(message: impl Into<String>) -> Self {
        Self::new("not_found", message)
    }

    pub(crate) fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    pub(crate) fn with_fallback_hint(mut self, hint: impl Into<String>) -> Self {
        if self.hint.is_none() {
            self.hint = Some(hint.into());
        }
        self
    }

    pub(crate) fn from_control(err: ControlError) -> Self {
        let message = err.to_string();
        match err {
            ControlError::InvalidName { .. } => Self::new("invalid_input", message).with_hint(
                "names must be 1-64 lowercase ASCII letters, digits, '-' or '_', starting with a letter or digit",
            ),
            ControlError::AlreadyExists(_) | ControlError::SnapshotExists { .. } => {
                Self::new("conflict", message).with_hint(
                    "choose a new name or remove the existing entry with `dinoe rm <name>` / `dinoe image rm <ref>`",
                )
            }
            ControlError::SessionActive(name) => Self::new("conflict", message).with_hint(format!(
                "resume the session with `dinoe shell {name}` or remove the sandbox with `dinoe rm {name}`"
            )),
            ControlError::NoLiveSession(name) => Self::new("not_found", message).with_hint(format!(
                "start a live session with `dinoe shell {name}` and detach it to persist the live session before exporting or forking"
            )),
            ControlError::InvalidArtifact(_) => Self::new("invalid_snapshot", message).with_hint(
                "treat .dinoesnap files as trusted-local artifacts: SHA-256 detects corruption but does not authenticate origin, so do not restore untrusted artifacts",
            ),
            ControlError::NotFound(_) => Self::new("not_found", message).with_hint(
                "list sandboxes with `dinoe ls`, or create one with `dinoe create <name> ...`",
            ),
            ControlError::SnapshotNotFound { .. } => Self::new("not_found", message)
                .with_hint("list snapshots with `dinoe snap <name> --list`"),
            ControlError::InvalidManifest { .. }
            | ControlError::CorruptImage { .. }
            | ControlError::CorruptStore(_)
            | ControlError::CorruptImageStore(_) => Self::new("corrupt_store", message).with_hint(
                "run `dinoe doctor --json` to inspect store integrity; remove or recreate the affected entry",
            ),
            ControlError::InvalidIdentity(_) => Self::new("invalid_input", message).with_hint(
                "supplementary groups: at most 64; IDs must be 0..=4294967294",
            ),
            ControlError::ProgramNotFound { .. } => Self::new("not_found", message).with_hint(
                "check the guest path inside the sandbox, or run a cached image with `dinoe run <image> -- <command>`",
            ),
            ControlError::ImageNotFound(reference) => {
                let hint = if reference.contains('@') {
                    format!(
                        "pull the digest-pinned image from an allowlisted registry with `dinoe pull {reference} --registry-allow <HOST>` (digest-pinned references are registry-only), or list cached images with `dinoe image ls`"
                    )
                } else {
                    format!(
                        "pull the image with `dinoe pull {reference} --rootfs <DIR>` or `--oci <DIR>` (or an allowlisted registry), or list cached images with `dinoe image ls`"
                    )
                };
                Self::new("not_found", message).with_hint(hint)
            }
            ControlError::InvalidImageReference { .. } | ControlError::InvalidImageMetadata(_) => {
                Self::new("invalid_input", message).with_hint(
                    "image references use registry/repository[:tag][@sha256:...]; provenance must be bounded printable metadata without host paths",
                )
            }
            ControlError::ImagePinConflict { reference, .. } => Self::new("conflict", message)
                .with_hint(format!(
                    "remove the pinned reference with `dinoe image rm {reference}` before storing different content"
                )),
            ControlError::LimitExceeded(_) => Self::new("limit_exceeded", message).with_hint(
                "reduce preloaded input size/file count or raise the applicable limit flag",
            ),
            ControlError::HostEntry { .. } => Self::new("invalid_input", message).with_hint(
                "host directories may contain regular files, directories, symlinks and character devices only",
            ),
            ControlError::HostIo { source, .. } => {
                let kind = if source.kind() == std::io::ErrorKind::NotFound {
                    "not_found"
                } else {
                    "io"
                };
                Self::new(kind, message).with_hint(
                    "check the host path and permissions; for cached images use `dinoe pull` and `dinoe run <image> -- <command>`",
                )
            }
            ControlError::StoreIo { .. } => Self::new("io", message).with_hint(
                "check store directory permissions and free space; run `dinoe doctor --json` for diagnostics",
            ),
            ControlError::Core(err) => Self::from_core(err),
        }
    }

    pub(crate) fn from_artifact(err: ArtifactError) -> Self {
        let message = err.to_string();
        Self::new("invalid_snapshot", message).with_hint(
            "treat .dinoesnap files as trusted-local artifacts: SHA-256 detects corruption but does not authenticate origin, so do not restore untrusted artifacts",
        )
    }

    pub(crate) fn from_oci(err: OciError) -> Self {
        let message = err.to_string();
        match err {
            OciError::Reference(_) => Self::new("invalid_input", message).with_hint(
                "image references use registry/repository[:tag][@sha256:...]",
            ),
            OciError::Policy(_) => Self::new("policy", message).with_hint(
                "pass `--registry-allow HOST[:PORT]` for every registry/token/redirect host; plain HTTP requires `--registry-allow-insecure-loopback-http` and `--registry-loopback-http-endpoint` for loopback registries",
            ),
            OciError::LimitExceeded(_) => Self::new("limit_exceeded", message)
                .with_hint("use a smaller local image/layout within the documented OCI bounds"),
            OciError::Layout(_)
            | OciError::Manifest(_)
            | OciError::Config(_)
            | OciError::Layer(_)
            | OciError::UnsupportedMediaType(_) => Self::new("invalid_image", message).with_hint(
                "validate the OCI input (linux/arm64, schema v2, verified digests/sizes)",
            ),
            OciError::Registry(_) => Self::new("invalid_image", message).with_hint(
                "check the allowlisted registry, reference and network connectivity",
            ),
            OciError::Core(err) => Self::from_core(err),
        }
    }

    pub(crate) fn from_core(err: CoreError) -> Self {
        let message = err.to_string();
        match err {
            CoreError::LimitExceeded(_) => Self::new("limit_exceeded", message)
                .with_hint("reduce preloaded input size/file count"),
            CoreError::Elf(_) | CoreError::Interpreter(_) => Self::new("execution", message)
                .with_hint("pass a valid AArch64 Linux ELF64 executable"),
            _ => Self::new("invalid_input", message),
        }
    }
}

impl From<ControlError> for CliError {
    fn from(err: ControlError) -> Self {
        Self::from_control(err)
    }
}

impl From<OciError> for CliError {
    fn from(err: OciError) -> Self {
        Self::from_oci(err)
    }
}

impl From<CoreError> for CliError {
    fn from(err: CoreError) -> Self {
        Self::from_core(err)
    }
}

impl From<String> for CliError {
    fn from(message: String) -> Self {
        Self::new("internal", message)
    }
}

#[derive(Serialize)]
struct JsonErrorReport<'a> {
    status: &'static str,
    error: JsonErrorDetail<'a>,
}

#[derive(Serialize)]
struct JsonErrorDetail<'a> {
    kind: &'a str,
    message: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    hint: Option<&'a str>,
}

/// Emit a runtime error in the selected human or JSON format. JSON mode writes
/// exactly one object to stdout and no diagnostics to stderr.
pub(crate) fn report_error(err: &CliError, json: bool) {
    if json {
        let report = JsonErrorReport {
            status: "error",
            error: JsonErrorDetail {
                kind: err.kind,
                message: &err.message,
                hint: err.hint.as_deref(),
            },
        };
        if let Ok(line) = serde_json::to_string(&report) {
            let mut out = io::stdout().lock();
            let _ = writeln!(out, "{line}");
            let _ = out.flush();
        }
    } else {
        let mut stderr = io::stderr().lock();
        let _ = writeln!(stderr, "dinoe: {}", err.message);
        if let Some(hint) = &err.hint {
            let _ = writeln!(stderr, "dinoe: hint: {hint}");
        }
    }
}
