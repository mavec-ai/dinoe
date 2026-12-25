//! Read-only, deterministic `dinoe doctor` diagnostics.

use std::io::{self, Write};
use std::path::Path;

use clap::Parser;
use dinoe_control::{ControlError, ImageProvenance, ImageStore, SandboxStore};
use dinoe_core::Limits;
use serde::Serialize;

use crate::error::CliError;

/// WASM ABI version exposed by the current SDK/engine boundary.
const WASM_ABI_VERSION: u32 = 10;

/// Report deterministic local capabilities and store/cache health.
#[derive(Debug, Parser)]
pub(crate) struct DoctorArgs {
    /// Emit deterministic machine-readable JSON diagnostics
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct JsonLimits {
    max_guest_pages: usize,
    max_output_bytes: usize,
    max_fs_bytes: u64,
    max_file_bytes: u64,
    max_files: usize,
    max_processes: usize,
    max_pipes: usize,
    max_threads: usize,
    max_eventfds: usize,
    max_epolls: usize,
    max_timerfds: usize,
    max_sockets: usize,
    max_posix_timers: usize,
    max_ptys: usize,
}

impl From<&Limits> for JsonLimits {
    fn from(limits: &Limits) -> Self {
        Self {
            max_guest_pages: limits.max_guest_pages,
            max_output_bytes: limits.max_output_bytes,
            max_fs_bytes: limits.max_fs_bytes,
            max_file_bytes: limits.max_file_bytes,
            max_files: limits.max_files,
            max_processes: limits.max_processes,
            max_pipes: limits.max_pipes,
            max_threads: limits.max_threads,
            max_eventfds: limits.max_eventfds,
            max_epolls: limits.max_epolls,
            max_timerfds: limits.max_timerfds,
            max_sockets: limits.max_sockets,
            max_posix_timers: limits.max_posix_timers,
            max_ptys: limits.max_ptys,
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct JsonNetwork {
    default_policy: &'static str,
    host_mediated: bool,
    literal_ip_rules: [&'static str; 4],
    guest_dns: bool,
    ambient_proxy: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct JsonPty {
    supported: bool,
    guest_pty: bool,
    dev_pts: bool,
    termios: bool,
    persistent_sessions: bool,
    reason: &'static str,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct JsonStore {
    root: String,
    sandboxes: usize,
    sessions: usize,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct JsonDoctorImage {
    reference: String,
    manifest_digest: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    rootfs_digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    architecture: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    provenance: Option<ImageProvenance>,
    has_shell: bool,
    ok: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct JsonImages {
    count: usize,
    has_shell: bool,
    references: Vec<JsonDoctorImage>,
}

#[derive(Debug, Serialize)]
struct JsonIssue {
    kind: &'static str,
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    hint: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct DoctorReport {
    ok: bool,
    version: &'static str,
    wasm_abi: u32,
    snapshot_version: u16,
    syscalls: usize,
    limits: JsonLimits,
    network: JsonNetwork,
    pty: JsonPty,
    store: JsonStore,
    images: JsonImages,
    issues: Vec<JsonIssue>,
}

fn control_issue(err: ControlError, hint: impl Into<String>) -> JsonIssue {
    let error = CliError::from_control(err);
    JsonIssue {
        kind: error.kind,
        message: error.message,
        hint: Some(hint.into()),
    }
}

pub(crate) fn doctor(args: DoctorArgs, cli_store: Option<&Path>) -> Result<u8, CliError> {
    let root = crate::resolve_store(cli_store)?;
    let limits = Limits::default();
    let mut issues = Vec::new();

    let mut sandbox_count = 0usize;
    let mut session_count = 0usize;
    let sandbox_store = SandboxStore::new(&root);
    match sandbox_store.ls() {
        Ok(sandboxes) => {
            sandbox_count = sandboxes.len();
            for sandbox in &sandboxes {
                match sandbox_store.resume_session(&sandbox.name) {
                    Ok(Some(_)) => session_count += 1,
                    Ok(None) => {}
                    Err(err) => issues.push(control_issue(
                        err,
                        format!(
                            "resume the shell with `dinoe shell {}` (or remove the sandbox with `dinoe rm {}`); corrupt session snapshots can be discarded by removing the sandbox",
                            sandbox.name, sandbox.name
                        ),
                    )),
                }
            }
        }
        Err(err) => issues.push(control_issue(
            err,
            "inspect the store with `dinoe ls --json`; remove or recreate the affected sandbox",
        )),
    }

    let image_store = ImageStore::new(&root);
    let mut references = Vec::new();
    let mut has_shell = false;
    match image_store.references() {
        Ok(entries) => {
            for (reference, manifest_digest) in entries {
                match image_store.get(&reference) {
                    Ok(cached) => {
                        let image_has_shell = cached.image.read_file("/bin/sh").is_some();
                        has_shell |= image_has_shell;
                        references.push(JsonDoctorImage {
                            reference: cached.info.reference,
                            manifest_digest: cached.info.manifest_digest,
                            rootfs_digest: Some(cached.info.rootfs_digest),
                            architecture: Some(cached.info.architecture),
                            provenance: Some(cached.info.provenance),
                            has_shell: image_has_shell,
                            ok: true,
                        });
                    }
                    Err(err) => {
                        issues.push(control_issue(
                            err,
                            format!(
                                "remove the affected image reference with `dinoe image rm {reference}` and pull it again"
                            ),
                        ));
                        references.push(JsonDoctorImage {
                            reference,
                            manifest_digest,
                            rootfs_digest: None,
                            architecture: None,
                            provenance: None,
                            has_shell: false,
                            ok: false,
                        });
                    }
                }
            }
        }
        Err(err) => issues.push(control_issue(
            err,
            "repair or remove the corrupt image cache index/entries; `dinoe image ls --json` works after the index is fixed",
        )),
    }

    let report = DoctorReport {
        ok: issues.is_empty(),
        version: env!("CARGO_PKG_VERSION"),
        wasm_abi: WASM_ABI_VERSION,
        snapshot_version: dinoe_core::SNAPSHOT_VERSION,
        syscalls: dinoe_abi::sysno::SYSCALL_COUNT,
        limits: (&limits).into(),
        network: JsonNetwork {
            default_policy: "deny",
            host_mediated: true,
            literal_ip_rules: ["tcp", "udp", "tcp-inbound", "udp-inbound"],
            guest_dns: false,
            ambient_proxy: false,
        },
        pty: JsonPty {
            supported: true,
            guest_pty: true,
            dev_pts: true,
            termios: true,
            persistent_sessions: true,
            reason: "bounded deterministic PTY subset: /dev/ptmx, /dev/pts/N, core termios/tty ioctls, host-attached sessions with detach/attach",
        },
        store: JsonStore {
            root: root.to_string_lossy().into_owned(),
            sandboxes: sandbox_count,
            sessions: session_count,
        },
        images: JsonImages {
            count: references.len(),
            has_shell,
            references,
        },
        issues,
    };

    if args.json {
        crate::emit_json_line(&report)?;
    } else {
        render_human(&report)?;
    }
    Ok(if report.ok { 0 } else { 1 })
}

fn render_human(report: &DoctorReport) -> Result<(), CliError> {
    let mut out = io::stdout().lock();
    let write_err =
        |err: std::io::Error| CliError::new("io", format!("cannot write stdout: {err}"));
    writeln!(
        out,
        "dinoe {} (snapshot v{}, WASM ABI {}, {} syscalls)",
        report.version, report.snapshot_version, report.wasm_abi, report.syscalls
    )
    .map_err(write_err)?;
    writeln!(
        out,
        "store: {} (sandboxes: {}, images: {})",
        report.store.root, report.store.sandboxes, report.images.count
    )
    .map_err(write_err)?;
    writeln!(
        out,
        "network: default policy {}; host mediated={}; literal IP rules={}; guest DNS={}; ambient proxy={}",
        report.network.default_policy,
        report.network.host_mediated,
        report.network.literal_ip_rules.join(","),
        report.network.guest_dns,
        report.network.ambient_proxy
    )
    .map_err(write_err)?;
    writeln!(
        out,
        "pty: supported={} (guest PTY={}, devpts={}, termios={}, persistent sessions={}; {})",
        report.pty.supported,
        report.pty.guest_pty,
        report.pty.dev_pts,
        report.pty.termios,
        report.pty.persistent_sessions,
        report.pty.reason
    )
    .map_err(write_err)?;
    writeln!(
        out,
        "images: {} (has /bin/sh: {})",
        report.images.count, report.images.has_shell
    )
    .map_err(write_err)?;
    for image in &report.images.references {
        if image.ok {
            writeln!(
                out,
                "  {} {} shell={}",
                image.reference,
                image.rootfs_digest.as_deref().unwrap_or(""),
                image.has_shell
            )
            .map_err(write_err)?;
        } else {
            writeln!(out, "  {} corrupt", image.reference).map_err(write_err)?;
        }
    }
    writeln!(out, "issues: {}", report.issues.len()).map_err(write_err)?;
    for issue in &report.issues {
        writeln!(out, "  - [{}] {}", issue.kind, issue.message).map_err(write_err)?;
        if let Some(hint) = &issue.hint {
            writeln!(out, "    hint: {hint}").map_err(write_err)?;
        }
    }
    if report.ok {
        writeln!(out, "ok").map_err(write_err)?;
    }
    out.flush().map_err(write_err)?;
    Ok(())
}
