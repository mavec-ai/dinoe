//! `dinoe` command-line interface.
//!
//! Ephemeral execution (`run`), daemonless named-sandbox control verbs
//! (`create`/`exec`/`snap`/`fork`/`ls`/`rm`), and the MCP stdio server all
//! live in one local-first binary with no daemon or account.

#![forbid(unsafe_code)]

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use clap::{Parser, Subcommand};
use dinoe_control::{
    ExecOptions, HostTree, IdentityOverrides, ImageStore, SandboxIdentity, SandboxStore,
    apply_image_extras_with_devices, build_image_with_modes_and_devices, collect_rootfs,
};
use dinoe_core::{
    DEFAULT_SEED, DeviceId, FaultKind, Limits, NetworkPolicy, RunResult, RunStatus, Sandbox,
    SandboxBuilder,
};
use dinoe_net::{
    HostTransport, NetworkPump, policy_from_allow_literals_with_udp_inbound, run_with_network,
};
use dinoe_oci::{
    ImageReference, LayoutOptions, RegistryPolicy, UreqTransport, import_layout_empty,
    import_registry_empty,
};
use serde::Serialize;

use error::CliError;

mod doctor;
mod error;
mod images;
mod snapshot;
mod tty;

/// Exit code used when the guest exhausts its instruction budget.
const EXIT_STEP_LIMIT: u8 = 124;
/// Exit code used when all guest tasks deadlock with no possible wakeup.
const EXIT_DEADLOCK: u8 = 125;
/// Exit code used when guests wait on host network I/O without a transport pump.
const EXIT_NETWORK_WAIT: u8 = 126;
/// Exit code used when guests wait on a host-attached terminal without a driver.
const EXIT_PTY_WAIT: u8 = 127;
/// Exit code used for host-side CLI or build errors.
const EXIT_ERROR: u8 = 1;
/// CLI default instruction budget: the shared bounded template execution
/// budget (SDK/core keep the smaller core default).
const CLI_DEFAULT_STEP_LIMIT: u64 = dinoe_control::TEMPLATE_DEFAULT_STEP_LIMIT;
/// Maximum bytes read from host-supplied `PROGRAM` or `--stdin-file` inputs
/// (64 MiB, half the 128 MiB default guest address-space budget).
const MAX_HOST_INPUT_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Parser)]
#[command(
    name = "dinoe",
    version,
    about = "Portable Linux ABI sandbox engine (gVisor-style, AArch64)",
    long_about = "Dinoe runs AArch64 Linux guests in a deterministic user-space kernel sandbox.\nNo daemon, no account, no hypervisor: guest files live in memory, guest syscalls\nare serviced by Dinoe, and the guest never receives a host file descriptor."
)]
struct Cli {
    /// Directory backing named sandboxes (defaults to $DINOE_STORE,
    /// $XDG_STATE_HOME/dinoe, or $HOME/.local/state/dinoe)
    #[arg(long, global = true, value_name = "DIR")]
    store: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run an AArch64 Linux ELF or a command in a cached image
    Run(RunArgs),
    /// Pull or import a linux/arm64 image into the local content-addressed cache
    Pull(images::PullArgs),
    /// List or remove cached images
    Image(images::ImageArgs),
    /// Report deterministic engine, limit, network, PTY and cache diagnostics
    Doctor(doctor::DoctorArgs),
    /// Create a named persistent sandbox from a cached image, rootfs, OCI image or host files
    Create(CreateArgs),
    /// Run a guest program inside a named sandbox and persist filesystem changes
    Exec(ExecArgs),
    /// Start or resume an interactive host-attached shell session for a sandbox
    Shell(ShellArgs),
    /// Create or list immutable filesystem snapshots of a named sandbox
    Snap(SnapArgs),
    /// Manage portable live .dinoesnap artifacts (distinct from filesystem `snap` snapshots)
    Snapshot(snapshot::SnapshotArgs),
    /// Create a new named sandbox from another sandbox or snapshot
    Fork(ForkArgs),
    /// List named sandboxes
    Ls(LsArgs),
    /// Remove a named sandbox and its snapshots
    Rm(RmArgs),
    /// Run the MCP stdio server for named sandboxes
    Mcp,
}

#[derive(Debug, Parser)]
struct RunArgs {
    /// Supply UTF-8 text as guest standard input
    #[arg(long, value_name = "TEXT", conflicts_with = "stdin_file")]
    stdin: Option<String>,
    /// Supply a host file's bytes as guest standard input
    #[arg(long, value_name = "PATH", conflicts_with = "stdin")]
    stdin_file: Option<PathBuf>,
    /// Attach a host-controlled PTY (fds 0/1/2) and stream terminal I/O
    #[arg(long)]
    tty: bool,
    /// Initial PTY rows for --tty (defaults to the host window or 24)
    #[arg(long, value_name = "N")]
    rows: Option<u16>,
    /// Initial PTY cols for --tty (defaults to the host window or 80)
    #[arg(long, value_name = "N")]
    cols: Option<u16>,
    /// Preload a host file at a guest path, e.g. --file /etc/motd=./motd.txt (repeatable)
    #[arg(long = "file", value_name = "GUEST=HOST")]
    files: Vec<String>,
    /// Preload a host directory tree as the guest root filesystem (files, directories, symlinks, character devices)
    #[arg(long = "rootfs", value_name = "DIR")]
    rootfs: Option<PathBuf>,
    /// Preload a guest character device GUEST=MAJOR:MINOR[:OCTAL_MODE] (repeatable)
    #[arg(long = "device", value_name = "GUEST=MAJOR:MINOR[:MODE]")]
    devices: Vec<String>,
    /// Initial guest user ID (real/effective/saved/filesystem)
    #[arg(long, value_name = "U32", default_value_t = 1000)]
    uid: u32,
    /// Initial guest group ID (real/effective/saved/filesystem)
    #[arg(long, value_name = "U32", default_value_t = 1000)]
    gid: u32,
    /// Initial supplementary group ID (repeatable, at most 64)
    #[arg(long = "group", value_name = "U32")]
    groups: Vec<u32>,
    /// Set a guest environment variable, e.g. --env KEY=VALUE (repeatable)
    #[arg(long = "env", value_name = "KEY=VALUE")]
    env: Vec<String>,
    /// Deterministic entropy seed (decimal or 0x-prefixed hex)
    #[arg(long, value_name = "U64", default_value_t = DEFAULT_SEED, value_parser = parse_u64)]
    seed: u64,
    /// Maximum guest instructions to execute before stopping with exit code 124
    #[arg(long, value_name = "N", default_value_t = CLI_DEFAULT_STEP_LIMIT)]
    max_steps: u64,
    /// Allow outbound TCP to an exact literal IP:PORT (IPv4:PORT or [IPv6]:PORT, repeatable; default deny)
    #[arg(long = "net-allow", value_name = "IP:PORT")]
    net_allow: Vec<String>,
    /// Allow outbound UDP to an exact literal IP:PORT (IPv4:PORT or [IPv6]:PORT, repeatable; default deny)
    #[arg(long = "net-allow-udp", value_name = "IP:PORT")]
    net_allow_udp: Vec<String>,
    /// Allow inbound TCP listeners on an exact literal IP:PORT (IPv4:PORT or [IPv6]:PORT, repeatable; default deny)
    #[arg(long = "net-allow-tcp-inbound", value_name = "IP:PORT")]
    net_allow_tcp_inbound: Vec<String>,
    /// Allow inbound UDP servers on an exact literal IP:PORT (IPv4:PORT or [IPv6]:PORT, repeatable; default deny)
    #[arg(long = "net-allow-udp-inbound", value_name = "IP:PORT")]
    net_allow_udp_inbound: Vec<String>,
    /// Host TCP connect timeout in milliseconds for --net-allow destinations (1..=300000)
    #[arg(
        long = "net-connect-timeout-ms",
        value_name = "MS",
        default_value_t = 10_000
    )]
    net_connect_timeout_ms: u64,
    /// Override the combined stdout+stderr capture budget in bytes
    #[arg(long, value_name = "BYTES")]
    max_output_bytes: Option<usize>,
    /// Emit a machine-readable JSON report (stdout/stderr are base64-encoded)
    #[arg(long)]
    json: bool,
    /// Cached OCI image reference, or path to an AArch64 Linux ELF64 executable
    #[arg(value_name = "TARGET")]
    program: PathBuf,
    /// Arguments passed to the guest after argv[0] (put `--` before guest
    /// arguments that begin with `-`; for cached images use `-- <command> [args]...`)
    #[arg(value_name = "ARGS")]
    args: Vec<String>,
}

#[derive(Debug, Parser)]
struct CreateArgs {
    /// Name of the new sandbox (lowercase ASCII letters, digits, '-' or '_')
    #[arg(value_name = "NAME")]
    name: String,
    /// Preload a host directory tree as the initial guest filesystem
    #[arg(long = "rootfs", value_name = "DIR")]
    rootfs: Option<PathBuf>,
    /// Start from a validated cached image reference (local cache only; never pulls)
    #[arg(
        long = "image",
        value_name = "REF",
        conflicts_with_all = [
            "rootfs",
            "oci",
            "oci_ref",
            "oci_image",
            "registry_allow",
            "registry_allow_insecure_loopback_http",
            "registry_loopback_http_endpoint",
            "registry_require_digest"
        ]
    )]
    image: Option<String>,
    /// Preload a local OCI image layout directory (linux/arm64) as the initial guest filesystem
    #[arg(long = "oci", value_name = "DIR", conflicts_with = "rootfs")]
    oci: Option<PathBuf>,
    /// Select an OCI layout reference name or descriptor digest (requires --oci)
    #[arg(long = "oci-ref", value_name = "REF", requires = "oci")]
    oci_ref: Option<String>,
    /// Pull an OCI image reference (linux/arm64) from an allowlisted registry
    #[arg(
        long = "oci-image",
        value_name = "REF",
        conflicts_with_all = ["rootfs", "oci", "oci_ref"]
    )]
    oci_image: Option<String>,
    /// Allow outbound access to an exact registry/token/redirect HOST[:PORT] (repeatable)
    #[arg(long = "registry-allow", value_name = "HOST", requires = "oci_image")]
    registry_allow: Vec<String>,
    /// Permit plain HTTP only for explicit loopback registry/token/redirect URLs
    #[arg(long = "registry-allow-insecure-loopback-http", requires = "oci_image")]
    registry_allow_insecure_loopback_http: bool,
    /// Use plain HTTP for the initial loopback registry endpoint (requires permission)
    #[arg(
        long = "registry-loopback-http-endpoint",
        requires_all = ["oci_image", "registry_allow_insecure_loopback_http"]
    )]
    registry_loopback_http_endpoint: bool,
    /// Require an @sha256:... digest in --oci-image
    #[arg(long = "registry-require-digest", requires = "oci_image")]
    registry_require_digest: bool,
    /// Preload a host file at a guest path, e.g. --file /bin/echo=./echo.elf (repeatable)
    #[arg(long = "file", value_name = "GUEST=HOST")]
    files: Vec<String>,
    /// Create an empty guest directory (repeatable)
    #[arg(long = "dir", value_name = "GUEST")]
    dirs: Vec<String>,
    /// Create a guest symlink GUEST=TARGET (repeatable)
    #[arg(long = "symlink", value_name = "GUEST=TARGET")]
    symlinks: Vec<String>,
    /// Preload a guest character device GUEST=MAJOR:MINOR[:OCTAL_MODE] (repeatable)
    #[arg(long = "device", value_name = "GUEST=MAJOR:MINOR[:MODE]")]
    devices: Vec<String>,
    /// Initial guest user ID persisted in the manifest (default 1000)
    #[arg(long, value_name = "U32", default_value_t = 1000)]
    uid: u32,
    /// Initial guest group ID persisted in the manifest (default 1000)
    #[arg(long, value_name = "U32", default_value_t = 1000)]
    gid: u32,
    /// Initial supplementary group ID persisted in the manifest (repeatable, at most 64)
    #[arg(long = "group", value_name = "U32")]
    groups: Vec<u32>,
    /// Deterministic RNG seed stored in the sandbox manifest
    #[arg(long, value_name = "U64", default_value_t = DEFAULT_SEED, value_parser = parse_u64)]
    seed: u64,
    /// Emit the created sandbox summary as JSON
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Parser)]
struct ExecArgs {
    /// Name of the sandbox
    #[arg(value_name = "NAME")]
    name: String,
    /// Supply UTF-8 text as guest standard input
    #[arg(long, value_name = "TEXT", conflicts_with = "stdin_file")]
    stdin: Option<String>,
    /// Supply a host file's bytes as guest standard input
    #[arg(long, value_name = "PATH", conflicts_with = "stdin")]
    stdin_file: Option<PathBuf>,
    /// Attach a host-controlled PTY (fds 0/1/2) and stream terminal I/O
    #[arg(long)]
    tty: bool,
    /// Initial PTY rows for --tty (defaults to the host window or 24)
    #[arg(long, value_name = "N")]
    rows: Option<u16>,
    /// Initial PTY cols for --tty (defaults to the host window or 80)
    #[arg(long, value_name = "N")]
    cols: Option<u16>,
    /// Set a guest environment variable, e.g. --env KEY=VALUE (repeatable)
    #[arg(long = "env", value_name = "KEY=VALUE")]
    env: Vec<String>,
    /// Override the stored RNG seed for this exec only
    #[arg(long, value_name = "U64", value_parser = parse_u64)]
    seed: Option<u64>,
    /// Override the stored guest user ID for this exec only
    #[arg(long, value_name = "U32")]
    uid: Option<u32>,
    /// Override the stored guest group ID for this exec only
    #[arg(long, value_name = "U32")]
    gid: Option<u32>,
    /// Replace supplementary groups for this exec only (repeatable, at most 64)
    #[arg(long = "group", value_name = "U32")]
    groups: Vec<u32>,
    /// Maximum guest instructions before stopping with exit code 124
    #[arg(long, value_name = "N", default_value_t = CLI_DEFAULT_STEP_LIMIT)]
    max_steps: u64,
    /// Override the combined stdout+stderr capture budget in bytes for this exec
    #[arg(long, value_name = "BYTES")]
    max_output_bytes: Option<usize>,
    /// Emit a machine-readable JSON report (stdout/stderr are base64-encoded)
    #[arg(long)]
    json: bool,
    /// Guest path to the ELF executable inside the sandbox filesystem
    #[arg(value_name = "PROGRAM")]
    program: String,
    /// Arguments passed after argv[0] (put `--` before arguments that begin with `-`)
    #[arg(value_name = "ARGS")]
    args: Vec<String>,
}

#[derive(Debug, Parser)]
struct ShellArgs {
    /// Name of an existing sandbox
    #[arg(value_name = "NAME")]
    name: String,
    /// Guest program for a new session (default /bin/sh)
    #[arg(long, value_name = "GUEST")]
    program: Option<String>,
    /// Set a guest environment variable for a new session (repeatable)
    #[arg(long = "env", value_name = "KEY=VALUE")]
    env: Vec<String>,
    /// Initial PTY rows for a new session (defaults to the host window or 24)
    #[arg(long, value_name = "N")]
    rows: Option<u16>,
    /// Initial PTY cols for a new session (defaults to the host window or 80)
    #[arg(long, value_name = "N")]
    cols: Option<u16>,
    /// Maximum guest instructions per attach before saving a resumable snapshot
    #[arg(long, value_name = "N", default_value_t = CLI_DEFAULT_STEP_LIMIT)]
    max_steps: u64,
    /// Arguments passed to the guest program (for a new session)
    #[arg(value_name = "ARGS")]
    args: Vec<String>,
}

#[derive(Debug, Parser)]
struct SnapArgs {
    /// Sandbox name
    #[arg(value_name = "NAME")]
    name: String,
    /// Snapshot name to create (omit with --list to list snapshots)
    #[arg(
        value_name = "SNAPSHOT",
        required_unless_present = "list",
        conflicts_with = "list"
    )]
    snapshot: Option<String>,
    /// List existing snapshots instead of creating one
    #[arg(long)]
    list: bool,
    /// Emit sandbox metadata and snapshots as JSON
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Parser)]
struct ForkArgs {
    /// Existing sandbox name
    #[arg(value_name = "NAME")]
    source: String,
    /// Name of the new sandbox
    #[arg(value_name = "NEW_NAME")]
    name: String,
    /// Fork from this snapshot instead of the current filesystem state
    #[arg(long, value_name = "SNAPSHOT")]
    snapshot: Option<String>,
    /// Emit the created sandbox summary as JSON
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Parser)]
struct LsArgs {
    /// Emit the sandbox list as JSON (seed is a decimal string)
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Parser)]
struct RmArgs {
    /// Sandbox name to remove (including its snapshots)
    #[arg(value_name = "NAME")]
    name: String,
    /// Emit a JSON confirmation
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct JsonReport {
    status: &'static str,
    exit_code: Option<i32>,
    steps: u64,
    stdout: String,
    stderr: String,
    unsupported_syscalls: Vec<u64>,
    fault: Option<JsonFault>,
    #[serde(skip_serializing_if = "Option::is_none")]
    hint: Option<&'static str>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct JsonFault {
    kind: &'static str,
    pc: u64,
    address: Option<u64>,
    signal: i32,
}

#[derive(Debug, Serialize)]
struct JsonRemoved {
    name: String,
    removed: bool,
}

impl Command {
    fn json_requested(&self) -> bool {
        match self {
            Self::Run(args) => args.json,
            Self::Pull(args) => args.json,
            Self::Image(args) => match &args.command {
                images::ImageCommand::Ls(args) => args.json,
                images::ImageCommand::Rm(args) => args.json,
            },
            Self::Doctor(args) => args.json,
            Self::Create(args) => args.json,
            Self::Exec(args) => args.json,
            Self::Shell(_) => false,
            Self::Snap(args) => args.json,
            Self::Snapshot(args) => args.json_requested(),
            Self::Fork(args) => args.json,
            Self::Ls(args) => args.json,
            Self::Rm(args) => args.json,
            Self::Mcp => false,
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let json = cli.command.json_requested();
    let store_dir = cli.store;
    let result = match cli.command {
        Command::Run(args) => run(args, store_dir.as_deref()),
        Command::Pull(args) => {
            resolve_store(store_dir.as_deref()).and_then(|root| images::pull(args, &root))
        }
        Command::Image(args) => {
            resolve_store(store_dir.as_deref()).and_then(|root| image(args, &root))
        }
        Command::Doctor(args) => doctor::doctor(args, store_dir.as_deref()),
        Command::Create(args) => create(args, store_dir.as_deref()),
        Command::Exec(args) => exec(args, store_dir.as_deref()),
        Command::Shell(args) => shell(args, store_dir.as_deref()),
        Command::Snap(args) => snap(args, store_dir.as_deref()),
        Command::Snapshot(args) => snapshot::run(args, store_dir.as_deref()),
        Command::Fork(args) => fork(args, store_dir.as_deref()),
        Command::Ls(args) => ls(args, store_dir.as_deref()),
        Command::Rm(args) => rm(args, store_dir.as_deref()),
        Command::Mcp => mcp(store_dir.as_deref()),
    };
    match result {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            error::report_error(&err, json);
            ExitCode::from(EXIT_ERROR)
        }
    }
}

pub(crate) fn resolve_store(cli_store: Option<&Path>) -> Result<PathBuf, CliError> {
    if let Some(path) = cli_store {
        if path.as_os_str().is_empty() {
            return Err(CliError::invalid_input("--store path must not be empty"));
        }
        return Ok(path.to_path_buf());
    }
    if let Some(value) = std::env::var_os("DINOE_STORE") {
        if !value.is_empty() {
            return Ok(PathBuf::from(value));
        }
    }
    if let Some(value) = std::env::var_os("XDG_STATE_HOME") {
        if !value.is_empty() {
            return Ok(PathBuf::from(value).join("dinoe"));
        }
    }
    if let Some(value) = std::env::var_os("HOME") {
        if !value.is_empty() {
            return Ok(PathBuf::from(value).join(".local/state/dinoe"));
        }
    }
    Err(CliError::invalid_input(
        "cannot determine store directory: set DINOE_STORE or pass --store",
    ))
}

pub(crate) fn open_store(cli_store: Option<&Path>) -> Result<SandboxStore, CliError> {
    Ok(SandboxStore::new(resolve_store(cli_store)?))
}

fn image(args: images::ImageArgs, store_root: &Path) -> Result<u8, CliError> {
    match args.command {
        images::ImageCommand::Ls(ls) => images::image_ls(ls, store_root),
        images::ImageCommand::Rm(rm) => images::image_rm(rm, store_root),
    }
}

fn is_host_program_target(path: &Path) -> bool {
    if fs::symlink_metadata(path).is_ok() {
        return true;
    }
    let Some(text) = path.to_str() else {
        return true;
    };
    text.is_empty() || text.starts_with('/') || text.starts_with('.') || text.ends_with(".elf")
}

fn run(args: RunArgs, cli_store: Option<&Path>) -> Result<u8, CliError> {
    if !args.tty && (args.rows.is_some() || args.cols.is_some()) {
        return Err(CliError::invalid_input("--rows/--cols require --tty")
            .with_hint("pass --tty to attach a host-controlled pseudo-terminal"));
    }
    let tty_input = if args.tty {
        if !args.net_allow.is_empty()
            || !args.net_allow_udp.is_empty()
            || !args.net_allow_tcp_inbound.is_empty()
            || !args.net_allow_udp_inbound.is_empty()
        {
            return Err(CliError::invalid_input(
                "--tty cannot be combined with host network allowlist flags",
            )
            .with_hint(
                "run network workloads without --tty (the interactive driver owns the host event loop)",
            ));
        }
        if args.max_output_bytes.is_some() {
            return Err(CliError::invalid_input(
                "--tty cannot be combined with --max-output-bytes",
            )
            .with_hint(
                "interactive terminal output is streamed to stdout; omit --max-output-bytes with --tty",
            ));
        }
        if args.json {
            return Err(CliError::invalid_input(
                "--tty cannot be combined with --json",
            )
            .with_hint(
                "terminal output is streamed raw to stdout; omit --tty for a base64 JSON report",
            ));
        }
        if args.stdin.is_some() || args.stdin_file.is_some() {
            Some(tty::TtyInput::Script(read_stdin(
                args.stdin.clone(),
                args.stdin_file.clone(),
            )?))
        } else {
            Some(tty::TtyInput::Host)
        }
    } else {
        None
    };
    if !(1..=300_000).contains(&args.net_connect_timeout_ms) {
        return Err(CliError::invalid_input(
            "--net-connect-timeout-ms must be between 1 and 300000",
        ));
    }
    let network_policy = policy_from_allow_literals_with_udp_inbound(
        args.net_allow.iter().map(String::as_str),
        args.net_allow_udp.iter().map(String::as_str),
        args.net_allow_tcp_inbound.iter().map(String::as_str),
        args.net_allow_udp_inbound.iter().map(String::as_str),
    )
    .map_err(CliError::invalid_input)?;
    let net_connect_timeout_ms = args.net_connect_timeout_ms;
    let max_steps = args.max_steps;
    let mut limits = Limits::default();
    if let Some(limit) = args.max_output_bytes {
        limits.max_output_bytes = limit;
    }
    let identity = SandboxIdentity {
        uid: args.uid,
        gid: args.gid,
        groups: args.groups.clone(),
    };
    identity.validate()?;
    let credentials = identity.to_credentials()?;
    let env_entries = parse_env_entries(&args.env)?;
    let image_ref = if args.rootfs.is_none() && !is_host_program_target(&args.program) {
        args.program
            .to_str()
            .and_then(|target| ImageReference::parse(target).ok())
    } else {
        None
    };
    let mut builder = Sandbox::builder()
        .seed(args.seed)
        .limits(limits.clone())
        .max_steps(max_steps)
        .network_policy(network_policy.clone())
        .credentials(credentials);
    if let Some(parsed) = image_ref {
        let canonical = parsed.canonical();
        let store_root = resolve_store(cli_store)?;
        let cached = ImageStore::new(&store_root).get(&canonical)?;
        let resolved =
            images::resolve_guest_command(&cached.image, &canonical, &args.args, &env_entries)?;
        builder = builder
            .filesystem_image(cached.image)
            .program(resolved.program)
            .program_name(resolved.path);
        if !env_entries.iter().any(|(key, _)| key == "PATH") {
            builder = builder.env("PATH", images::DEFAULT_GUEST_PATH);
        }
        for arg in resolved.args {
            builder = builder.arg(arg);
        }
    } else {
        let (program, _) = read_regular_file_bounded(
            &args.program,
            &format!("program {}", args.program.display()),
            MAX_HOST_INPUT_BYTES,
        )
        .map_err(|err| {
            err.with_fallback_hint(
                "if this is a cached image, pass its reference (`dinoe image ls`); otherwise check the host path and pass a regular AArch64 ELF file",
            )
        })?;
        let program_name = program_name_for(&args.program, args.rootfs.as_deref());
        builder = builder.program(program).program_name(program_name);
        if let Some(rootfs) = &args.rootfs {
            let tree = collect_rootfs(rootfs, &limits)?;
            let HostTree {
                dirs,
                files,
                symlinks,
                devices,
                dir_modes,
                file_modes,
                device_modes,
                root_mode,
            } = tree;
            if let Some(mode) = root_mode {
                builder = builder.dir_with_mode("/", mode);
            }
            for dir in dirs {
                let mode = dir_modes.get(&dir).copied().unwrap_or(0o755);
                builder = builder.dir_with_mode(dir, mode);
            }
            for (path, data) in files {
                let mode = file_modes.get(&path).copied().unwrap_or(0o644);
                builder = builder.file_with_mode(path, data, mode);
            }
            for (path, major, minor) in devices {
                let mode = device_modes.get(&path).copied().unwrap_or(0o666);
                builder = builder.char_device_with_mode(path, major, minor, mode);
            }
            for (path, target) in symlinks {
                builder = builder.symlink(path, target);
            }
        }
        for arg in args.args {
            builder = builder.arg(arg);
        }
    }
    for (key, value) in &env_entries {
        builder = builder.env(key.clone(), value.clone());
    }
    for spec in &args.files {
        let (guest, data, mode) = load_host_file(spec, "--file")?;
        builder = builder.file_with_mode(guest, data, mode);
    }
    for spec in &args.devices {
        let (path, major, minor, mode) = parse_device_spec(spec)?;
        builder = builder.char_device_with_mode(path, major, minor, mode);
    }
    if let Some(input) = tty_input {
        let host_stdin = matches!(&input, tty::TtyInput::Host);
        let (rows, cols) = tty::initial_size(args.rows, args.cols, host_stdin);
        builder = builder.attach_tty(rows, cols);
        return run_tty_built(builder, input, max_steps);
    }
    let stdin = read_stdin(args.stdin, args.stdin_file)?;
    builder = builder.stdin(stdin);
    run_built_sandbox(
        builder,
        network_policy,
        net_connect_timeout_ms,
        max_steps,
        args.json,
    )
}

fn run_tty_built(
    builder: SandboxBuilder,
    input: tty::TtyInput,
    max_steps: u64,
) -> Result<u8, CliError> {
    let mut sandbox = builder.build()?;
    let stdout = io::stdout();
    let mut out = stdout.lock();
    let outcome = tty::drive(
        &mut sandbox,
        tty::TtyOptions {
            input,
            max_steps,
            allow_detach: false,
            out: &mut out,
        },
    )?;
    drop(out);
    emit_tty_outcome(&outcome)
}

pub(crate) fn emit_tty_outcome(outcome: &tty::TtyOutcome) -> Result<u8, CliError> {
    if !matches!(outcome.status, RunStatus::Exited(_)) {
        let result = RunResult {
            status: outcome.status.clone(),
            steps: outcome.steps,
            stdout: Vec::new(),
            stderr: Vec::new(),
            unsupported_syscalls: Vec::new(),
        };
        emit_human(&result)?;
    }
    Ok(exit_code_for_status(&outcome.status))
}

fn run_built_sandbox(
    builder: SandboxBuilder,
    network_policy: NetworkPolicy,
    net_connect_timeout_ms: u64,
    max_steps: u64,
    json: bool,
) -> Result<u8, CliError> {
    let mut sandbox = builder.build()?;
    let result = if network_policy.is_empty() {
        sandbox.run()
    } else {
        let transport = HostTransport::new(
            network_policy.clone(),
            Duration::from_millis(net_connect_timeout_ms),
        );
        let mut pump = NetworkPump::new(transport);
        run_with_network(&mut sandbox, &mut pump, max_steps)
            .map_err(|err| CliError::new("execution", err.to_string()))?
    };
    emit_result(&result, json)?;
    Ok(exit_code_for(&result))
}

fn create(args: CreateArgs, cli_store: Option<&Path>) -> Result<u8, CliError> {
    let limits = Limits::default();
    let tree = match &args.rootfs {
        Some(root) => Some(collect_rootfs(root, &limits)?),
        None => None,
    };
    let identity = SandboxIdentity {
        uid: args.uid,
        gid: args.gid,
        groups: args.groups,
    };
    identity.validate()?;
    let mut files = Vec::with_capacity(args.files.len());
    for spec in &args.files {
        let (guest, data, mode) = load_host_file(spec, "--file")?;
        files.push((guest, data, mode));
    }
    let dirs: Vec<(String, Option<u32>)> =
        args.dirs.iter().map(|dir| (dir.clone(), None)).collect();
    let mut symlinks = Vec::with_capacity(args.symlinks.len());
    for spec in &args.symlinks {
        let (path, target) = spec.split_once('=').ok_or_else(|| {
            CliError::invalid_input(format!("invalid --symlink {spec:?}: expected GUEST=TARGET"))
        })?;
        if path.is_empty() || target.is_empty() {
            return Err(CliError::invalid_input(format!(
                "invalid --symlink {spec:?}: expected GUEST=TARGET"
            )));
        }
        symlinks.push((path.to_string(), target.to_string()));
    }
    let mut devices = Vec::with_capacity(args.devices.len());
    for spec in &args.devices {
        devices.push(parse_device_spec(spec)?);
    }
    let store = open_store(cli_store)?;
    let image = if let Some(reference) = &args.image {
        let mut image = ImageStore::new(store.root())
            .get(reference)
            .map_err(CliError::from_control)?
            .image;
        apply_image_extras_with_devices(&mut image, &files, &dirs, &devices, &symlinks, &limits)?;
        image
    } else if let Some(reference) = &args.oci_image {
        let mut policy = RegistryPolicy::new()
            .allow_insecure_loopback_http(args.registry_allow_insecure_loopback_http)
            .loopback_http_endpoint(args.registry_loopback_http_endpoint)
            .require_digest(args.registry_require_digest);
        for host in &args.registry_allow {
            policy = policy.allow_host(host)?;
        }
        let mut transport = UreqTransport::new();
        let mut image = import_registry_empty(reference, &policy, &mut transport, &limits)?;
        apply_image_extras_with_devices(&mut image, &files, &dirs, &devices, &symlinks, &limits)?;
        image
    } else if let Some(oci) = &args.oci {
        let options = LayoutOptions {
            reference: args.oci_ref.clone(),
        };
        let mut image = import_layout_empty(oci, &options, &limits)?;
        apply_image_extras_with_devices(&mut image, &files, &dirs, &devices, &symlinks, &limits)?;
        image
    } else {
        build_image_with_modes_and_devices(
            tree.as_ref(),
            &files,
            &dirs,
            &devices,
            &symlinks,
            &limits,
        )?
    };
    let info = store.create_with_identity(&args.name, image, args.seed, &identity)?;
    if args.json {
        emit_json_line(&info)?;
    }
    Ok(0)
}

fn exec(args: ExecArgs, cli_store: Option<&Path>) -> Result<u8, CliError> {
    if !args.tty && (args.rows.is_some() || args.cols.is_some()) {
        return Err(CliError::invalid_input("--rows/--cols require --tty")
            .with_hint("pass --tty to attach a host-controlled pseudo-terminal"));
    }
    if args.tty && args.max_output_bytes.is_some() {
        return Err(CliError::invalid_input(
            "--tty cannot be combined with --max-output-bytes",
        )
        .with_hint(
            "interactive terminal output is streamed to stdout; omit --max-output-bytes with --tty",
        ));
    }
    if args.tty && args.json {
        return Err(
            CliError::invalid_input("--tty cannot be combined with --json").with_hint(
                "terminal output is streamed raw to stdout; omit --tty for a base64 JSON report",
            ),
        );
    }
    let store = open_store(cli_store)?;
    let env = parse_env_entries(&args.env)?;
    let overrides = IdentityOverrides {
        uid: args.uid,
        gid: args.gid,
        groups: if args.groups.is_empty() {
            None
        } else {
            Some(args.groups)
        },
    };
    if args.tty {
        let input = if args.stdin.is_some() || args.stdin_file.is_some() {
            tty::TtyInput::Script(read_stdin(args.stdin.clone(), args.stdin_file.clone())?)
        } else {
            tty::TtyInput::Host
        };
        let host_stdin = matches!(&input, tty::TtyInput::Host);
        let (rows, cols) = tty::initial_size(args.rows, args.cols, host_stdin);
        let mut sandbox = store.build_session_with_identity(
            &args.name,
            &args.program,
            &args.args,
            &env,
            rows,
            cols,
            &overrides,
            args.seed,
        )?;
        let stdout = io::stdout();
        let mut out = stdout.lock();
        let outcome = tty::drive(
            &mut sandbox,
            tty::TtyOptions {
                input,
                max_steps: args.max_steps,
                allow_detach: false,
                out: &mut out,
            },
        )?;
        drop(out);
        store.finish_session(&args.name, &sandbox)?;
        return emit_tty_outcome(&outcome);
    }
    let stdin = read_stdin(args.stdin, args.stdin_file)?;
    let options = ExecOptions {
        args: args.args,
        env,
        stdin,
        seed: args.seed,
        max_steps: args.max_steps,
        max_output_bytes: args.max_output_bytes,
    };
    let result = store.exec_with_identity(&args.name, &args.program, &options, &overrides)?;
    emit_result(&result, args.json)?;
    Ok(exit_code_for(&result))
}

fn shell(args: ShellArgs, cli_store: Option<&Path>) -> Result<u8, CliError> {
    let store = open_store(cli_store)?;
    let resumed = store.resume_session(&args.name)?;
    let (rows, cols) = tty::initial_size(args.rows, args.cols, true);
    let mut sandbox = match resumed {
        Some(sandbox) => {
            if args.program.is_some()
                || !args.args.is_empty()
                || !args.env.is_empty()
                || args.rows.is_some()
                || args.cols.is_some()
            {
                return Err(CliError::invalid_input(format!(
                    "sandbox {:?} already has a detached session; new-session options are not accepted when resuming",
                    args.name
                ))
                .with_hint(format!(
                    "resume with `dinoe shell {}` without --program/--env/--rows/--cols/args, or remove it with `dinoe rm {}`",
                    args.name, args.name
                )));
            }
            sandbox
        }
        None => {
            let program = args.program.unwrap_or_else(|| "/bin/sh".to_string());
            let program_args = if program == "/bin/sh" && args.args.is_empty() {
                vec!["-i".to_string()]
            } else {
                args.args
            };
            let user_env = parse_env_entries(&args.env)?;
            let mut env = Vec::new();
            if !user_env.iter().any(|(key, _)| key == "PATH") {
                env.push(("PATH".to_string(), images::DEFAULT_GUEST_PATH.to_string()));
            }
            if !user_env.iter().any(|(key, _)| key == "HOME") {
                env.push(("HOME".to_string(), "/tmp".to_string()));
            }
            env.extend(user_env);
            store.build_session_with_identity(
                &args.name,
                &program,
                &program_args,
                &env,
                rows,
                cols,
                &IdentityOverrides::default(),
                None,
            )?
        }
    };
    let stdout = io::stdout();
    let mut out = stdout.lock();
    let driven = tty::drive(
        &mut sandbox,
        tty::TtyOptions {
            input: tty::TtyInput::Host,
            max_steps: args.max_steps,
            allow_detach: true,
            out: &mut out,
        },
    );
    drop(out);
    let outcome = match driven {
        Ok(outcome) => outcome,
        Err(err) => {
            let _ = store.save_session(&args.name, &sandbox);
            return Err(err);
        }
    };
    if outcome.detached {
        store.save_session(&args.name, &sandbox)?;
        eprintln!("dinoe: detached; resume with `dinoe shell {}`", args.name);
        return Ok(0);
    }
    match &outcome.status {
        RunStatus::Exited(_) => {
            store.finish_session(&args.name, &sandbox)?;
            emit_tty_outcome(&outcome)
        }
        RunStatus::StepLimit => {
            store.save_session(&args.name, &sandbox)?;
            emit_tty_outcome(&outcome)
        }
        _ => emit_tty_outcome(&outcome),
    }
}

fn snap(args: SnapArgs, cli_store: Option<&Path>) -> Result<u8, CliError> {
    let store = open_store(cli_store)?;
    let info = if let Some(snapshot) = args.snapshot {
        store.snap(&args.name, &snapshot)?
    } else {
        store.info(&args.name)?
    };
    if args.json {
        emit_json_line(&info)?;
    } else if args.list {
        let mut out = io::stdout().lock();
        for snapshot in &info.snapshots {
            writeln!(out, "{snapshot}")
                .map_err(|err| CliError::new("io", format!("cannot write stdout: {err}")))?;
        }
        out.flush()
            .map_err(|err| CliError::new("io", format!("cannot write stdout: {err}")))?;
    }
    Ok(0)
}

fn fork(args: ForkArgs, cli_store: Option<&Path>) -> Result<u8, CliError> {
    let store = open_store(cli_store)?;
    let info = store.fork(&args.source, &args.name, args.snapshot.as_deref())?;
    if args.json {
        emit_json_line(&info)?;
    }
    Ok(0)
}

fn ls(args: LsArgs, cli_store: Option<&Path>) -> Result<u8, CliError> {
    let store = open_store(cli_store)?;
    let infos = store.ls()?;
    if args.json {
        emit_json_line(&infos)?;
    } else {
        let mut out = io::stdout().lock();
        for info in &infos {
            writeln!(out, "{}", info.name)
                .map_err(|err| CliError::new("io", format!("cannot write stdout: {err}")))?;
        }
        out.flush()
            .map_err(|err| CliError::new("io", format!("cannot write stdout: {err}")))?;
    }
    Ok(0)
}

fn rm(args: RmArgs, cli_store: Option<&Path>) -> Result<u8, CliError> {
    let store = open_store(cli_store)?;
    store.rm(&args.name)?;
    if args.json {
        emit_json_line(&JsonRemoved {
            name: args.name,
            removed: true,
        })?;
    }
    Ok(0)
}

fn mcp(cli_store: Option<&Path>) -> Result<u8, CliError> {
    let store = open_store(cli_store)?;
    let stdin = io::stdin();
    let stdout = io::stdout();
    dinoe_mcp::serve_stdio(store, stdin.lock(), stdout.lock())
        .map_err(|err| CliError::new("io", err.to_string()))?;
    Ok(0)
}

fn read_stdin(stdin: Option<String>, stdin_file: Option<PathBuf>) -> Result<Vec<u8>, CliError> {
    if let Some(text) = stdin {
        Ok(text.into_bytes())
    } else if let Some(path) = stdin_file {
        read_regular_file_bounded(
            &path,
            &format!("--stdin-file {}", path.display()),
            MAX_HOST_INPUT_BYTES,
        )
        .map(|(bytes, _)| bytes)
    } else {
        Ok(Vec::new())
    }
}

fn host_read_error(what: &str, err: std::io::Error) -> CliError {
    let kind = if err.kind() == std::io::ErrorKind::NotFound {
        "not_found"
    } else {
        "io"
    };
    CliError::new(kind, format!("cannot read {what}: {err}"))
}

/// Read a host-supplied regular file with a hard byte cap.
///
/// Rejects directories, character devices, FIFOs and other non-regular files
/// before opening them (so e.g. `/dev/zero` cannot block or exhaust memory),
/// verifies the opened descriptor is still a regular file, and reads at most
/// `max_bytes + 1` bytes so growing files are detected without unbounded reads.
pub(crate) fn read_regular_file_bounded(
    path: &Path,
    what: &str,
    max_bytes: u64,
) -> Result<(Vec<u8>, fs::Metadata), CliError> {
    let meta = fs::metadata(path).map_err(|err| host_read_error(what, err))?;
    if !meta.is_file() {
        return Err(
            CliError::invalid_input(format!("cannot read {what}: not a regular file"))
                .with_hint("provide a regular file"),
        );
    }
    if meta.len() > max_bytes {
        return Err(CliError::new(
            "limit_exceeded",
            format!("cannot read {what}: file exceeds {max_bytes} bytes"),
        ));
    }
    let file = File::open(path).map_err(|err| host_read_error(what, err))?;
    let opened = file.metadata().map_err(|err| host_read_error(what, err))?;
    if !opened.is_file() {
        return Err(
            CliError::invalid_input(format!("cannot read {what}: not a regular file"))
                .with_hint("provide a regular file"),
        );
    }
    if opened.len() > max_bytes {
        return Err(CliError::new(
            "limit_exceeded",
            format!("cannot read {what}: file exceeds {max_bytes} bytes"),
        ));
    }
    let mut data = Vec::with_capacity(usize::try_from(opened.len()).unwrap_or(0));
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut data)
        .map_err(|err| host_read_error(what, err))?;
    if data.len() as u64 > max_bytes {
        return Err(CliError::new(
            "limit_exceeded",
            format!("cannot read {what}: file exceeds {max_bytes} bytes"),
        ));
    }
    Ok((data, opened))
}

fn parse_env_entries(entries: &[String]) -> Result<Vec<(String, String)>, CliError> {
    let mut out = Vec::with_capacity(entries.len());
    for env in entries {
        let (key, value) = env.split_once('=').ok_or_else(|| {
            CliError::invalid_input(format!("invalid --env {env:?}: expected KEY=VALUE"))
                .with_hint("environment entries use KEY=VALUE (repeat --env per entry)")
        })?;
        out.push((key.to_string(), value.to_string()));
    }
    Ok(out)
}

fn parse_device_spec(spec: &str) -> Result<(String, u32, u32, u32), CliError> {
    let bad = |message: String| {
        CliError::invalid_input(message)
            .with_hint("expected GUEST=MAJOR:MINOR[:OCTAL_MODE] with major <= 4095, minor <= 1048575 and mode <= 07777")
    };
    let (guest, numbers) = spec.split_once('=').ok_or_else(|| {
        bad(format!(
            "invalid --device {spec:?}: expected GUEST=MAJOR:MINOR[:MODE]"
        ))
    })?;
    if guest.is_empty() {
        return Err(bad(format!(
            "invalid --device {spec:?}: expected GUEST=MAJOR:MINOR[:MODE]"
        )));
    }
    let parts: Vec<&str> = numbers.split(':').collect();
    if parts.len() != 2 && parts.len() != 3 {
        return Err(bad(format!(
            "invalid --device {spec:?}: expected GUEST=MAJOR:MINOR[:MODE]"
        )));
    }
    let major = parts[0].parse::<u32>().map_err(|_| {
        bad(format!(
            "invalid --device {spec:?}: major must be a decimal u32"
        ))
    })?;
    let minor = parts[1].parse::<u32>().map_err(|_| {
        bad(format!(
            "invalid --device {spec:?}: minor must be a decimal u32"
        ))
    })?;
    if DeviceId::new(major, minor).is_none() {
        return Err(bad(format!(
            "invalid --device {spec:?}: major must be <= 4095 and minor <= 1048575"
        )));
    }
    let mode = if parts.len() == 3 {
        if parts[2].is_empty() || !parts[2].bytes().all(|b| (b'0'..=b'7').contains(&b)) {
            return Err(bad(format!(
                "invalid --device {spec:?}: mode must be an octal mode <= 07777"
            )));
        }
        u32::from_str_radix(parts[2], 8).map_err(|_| {
            bad(format!(
                "invalid --device {spec:?}: mode must be an octal mode <= 07777"
            ))
        })?
    } else {
        0o666
    };
    if mode > 0o7777 {
        return Err(bad(format!(
            "invalid --device {spec:?}: mode must be an octal mode <= 07777"
        )));
    }
    Ok((guest.to_string(), major, minor, mode))
}

#[cfg(unix)]
fn host_file_mode(meta: &fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o7777
}

#[cfg(not(unix))]
fn host_file_mode(_meta: &fs::Metadata) -> u32 {
    0o644
}

fn load_host_file(spec: &str, flag: &str) -> Result<(String, Vec<u8>, u32), CliError> {
    let (guest, host) = spec.split_once('=').ok_or_else(|| {
        CliError::invalid_input(format!("invalid {flag} {spec:?}: expected GUEST=HOST"))
            .with_hint("expected GUEST=HOST with a readable regular host file")
    })?;
    if guest.is_empty() || host.is_empty() {
        return Err(CliError::invalid_input(format!(
            "invalid {flag} {spec:?}: expected GUEST=HOST"
        ))
        .with_hint("expected GUEST=HOST with a readable regular host file"));
    }
    let limits = Limits::default();
    let path = Path::new(host);
    let host_read = |err: std::io::Error| {
        let kind = if err.kind() == std::io::ErrorKind::NotFound {
            "not_found"
        } else {
            "io"
        };
        CliError::new(kind, format!("cannot read {flag} host path {host}: {err}"))
    };
    let meta = fs::metadata(path).map_err(host_read)?;
    if !meta.is_file() {
        return Err(CliError::invalid_input(format!(
            "cannot read {flag} host path {host}: not a regular file"
        ))
        .with_hint("expected GUEST=HOST with a readable regular host file"));
    }
    if meta.len() > limits.max_file_bytes {
        return Err(CliError::new(
            "limit_exceeded",
            format!(
                "cannot read {flag} host path {host}: file exceeds max_file_bytes {}",
                limits.max_file_bytes
            ),
        ));
    }
    let file = File::open(path).map_err(host_read)?;
    let opened = file.metadata().map_err(host_read)?;
    if !opened.is_file() {
        return Err(CliError::invalid_input(format!(
            "cannot read {flag} host path {host}: not a regular file"
        ))
        .with_hint("expected GUEST=HOST with a readable regular host file"));
    }
    if opened.len() > limits.max_file_bytes {
        return Err(CliError::new(
            "limit_exceeded",
            format!(
                "cannot read {flag} host path {host}: file exceeds max_file_bytes {}",
                limits.max_file_bytes
            ),
        ));
    }
    let mut data = Vec::with_capacity(usize::try_from(opened.len()).unwrap_or(0));
    file.take(limits.max_file_bytes.saturating_add(1))
        .read_to_end(&mut data)
        .map_err(host_read)?;
    if data.len() as u64 > limits.max_file_bytes {
        return Err(CliError::new(
            "limit_exceeded",
            format!(
                "cannot read {flag} host path {host}: file exceeds max_file_bytes {}",
                limits.max_file_bytes
            ),
        ));
    }
    Ok((guest.to_string(), data, host_file_mode(&meta)))
}

/// If the host program lives inside the rootfs, expose it under its guest
/// path as `argv[0]`. The lexical path is preferred so that invoking a guest
/// symlink (for example `rootfs/bin/ls -> busybox`) keeps its applet name;
/// canonicalization is only a fallback when the lexical form does not match.
fn program_name_for(program: &Path, rootfs: Option<&Path>) -> String {
    fn guest_path(rel: &Path) -> Option<String> {
        if rel.as_os_str().is_empty() {
            return None;
        }
        let text = rel.to_string_lossy().replace('\\', "/");
        if text.is_empty() {
            return None;
        }
        if text.starts_with('/') {
            Some(text)
        } else {
            Some(format!("/{text}"))
        }
    }
    if let Some(root) = rootfs {
        if let Ok(rel) = program.strip_prefix(root) {
            if let Some(name) = guest_path(rel) {
                return name;
            }
        }
        if let (Ok(root_abs), Ok(prog_abs)) = (root.canonicalize(), program.canonicalize()) {
            if let Ok(rel) = prog_abs.strip_prefix(&root_abs) {
                if let Some(name) = guest_path(rel) {
                    return name;
                }
            }
        }
    }
    program.to_string_lossy().into_owned()
}

pub(crate) fn emit_result(result: &RunResult, json: bool) -> Result<(), CliError> {
    if json {
        emit_json(result)
    } else {
        emit_human(result)
    }
}

fn run_status_hint(status: &RunStatus) -> Option<&'static str> {
    match status {
        RunStatus::StepLimit => Some("rerun with a larger --max-steps"),
        RunStatus::NetworkWait => {
            Some("ensure the host network pump is active (CLI run --net-allow ...)")
        }
        RunStatus::PtyWait => Some("drive the terminal with a --tty session (input/output/resize)"),
        RunStatus::Exited(_) | RunStatus::Deadlock | RunStatus::Fault(_) => None,
    }
}

fn emit_human(result: &RunResult) -> Result<(), CliError> {
    let mut stdout = io::stdout().lock();
    stdout
        .write_all(&result.stdout)
        .and_then(|()| stdout.flush())
        .map_err(|err| CliError::new("io", format!("cannot write stdout: {err}")))?;
    let mut stderr = io::stderr().lock();
    let write_err =
        |err: std::io::Error| CliError::new("io", format!("cannot write stderr: {err}"));
    stderr.write_all(&result.stderr).map_err(write_err)?;
    match &result.status {
        RunStatus::Exited(_) => {}
        RunStatus::StepLimit => {
            writeln!(
                stderr,
                "dinoe: guest reached the instruction budget after {} steps",
                result.steps
            )
            .map_err(write_err)?;
        }
        RunStatus::Deadlock => {
            writeln!(
                stderr,
                "dinoe: guest deadlocked: every task is blocked with no wakeup"
            )
            .map_err(write_err)?;
        }
        RunStatus::NetworkWait => {
            writeln!(
                stderr,
                "dinoe: guest is blocked on host-mediated network I/O without an active transport pump"
            )
            .map_err(write_err)?;
        }
        RunStatus::PtyWait => {
            writeln!(
                stderr,
                "dinoe: guest is blocked on a host-attached terminal waiting for host input/output progress"
            )
            .map_err(write_err)?;
        }
        RunStatus::Fault(fault) => {
            let kind = fault_kind_name(fault.kind);
            match fault.address {
                Some(addr) => writeln!(
                    stderr,
                    "dinoe: guest fault: {kind} at pc=0x{:x} addr=0x{addr:x} (signal {})",
                    fault.pc, fault.signal
                ),
                None => writeln!(
                    stderr,
                    "dinoe: guest fault: {kind} at pc=0x{:x} (signal {})",
                    fault.pc, fault.signal
                ),
            }
            .map_err(write_err)?;
        }
    }
    if let Some(hint) = run_status_hint(&result.status) {
        writeln!(stderr, "dinoe: hint: {hint}").map_err(write_err)?;
    }
    Ok(())
}

fn emit_json(result: &RunResult) -> Result<(), CliError> {
    let (status, exit_code, fault) = match &result.status {
        RunStatus::Exited(code) => ("exited", Some(*code), None),
        RunStatus::StepLimit => ("step_limit", None, None),
        RunStatus::Deadlock => ("deadlock", None, None),
        RunStatus::NetworkWait => ("network_wait", None, None),
        RunStatus::PtyWait => ("pty_wait", None, None),
        RunStatus::Fault(fault) => (
            "fault",
            None,
            Some(JsonFault {
                kind: fault_kind_name(fault.kind),
                pc: fault.pc,
                address: fault.address,
                signal: fault.signal,
            }),
        ),
    };
    let report = JsonReport {
        status,
        exit_code,
        steps: result.steps,
        stdout: BASE64.encode(&result.stdout),
        stderr: BASE64.encode(&result.stderr),
        unsupported_syscalls: result.unsupported_syscalls.clone(),
        fault,
        hint: run_status_hint(&result.status),
    };
    emit_json_line(&report)
}

pub(crate) fn emit_json_line<T: Serialize>(value: &T) -> Result<(), CliError> {
    let json = serde_json::to_string(value)
        .map_err(|err| CliError::new("internal", format!("cannot encode JSON: {err}")))?;
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "{json}")
        .and_then(|()| stdout.flush())
        .map_err(|err| CliError::new("io", format!("cannot write stdout: {err}")))
}

fn exit_code_for_status(status: &RunStatus) -> u8 {
    match status {
        RunStatus::Exited(code) => (*code & 0xff) as u8,
        RunStatus::StepLimit => EXIT_STEP_LIMIT,
        RunStatus::Deadlock => EXIT_DEADLOCK,
        RunStatus::NetworkWait => EXIT_NETWORK_WAIT,
        RunStatus::PtyWait => EXIT_PTY_WAIT,
        RunStatus::Fault(fault) => (128 + fault.signal).clamp(0, 255) as u8,
    }
}

pub(crate) fn exit_code_for(result: &RunResult) -> u8 {
    exit_code_for_status(&result.status)
}

fn fault_kind_name(kind: FaultKind) -> &'static str {
    match kind {
        FaultKind::IllegalInstruction => "illegal_instruction",
        FaultKind::UnalignedPc => "unaligned_pc",
        FaultKind::InstructionFetch => "instruction_fetch",
        FaultKind::MemoryAccess => "memory_access",
        FaultKind::Breakpoint => "breakpoint",
    }
}

fn parse_u64(raw: &str) -> Result<u64, String> {
    let trimmed = raw.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).map_err(|err| format!("invalid hex integer {raw:?}: {err}"))
    } else {
        trimmed
            .parse::<u64>()
            .map_err(|err| format!("invalid integer {raw:?}: {err}"))
    }
}

#[cfg(test)]
mod tests {
    use super::parse_u64;

    #[test]
    fn parses_decimal_and_hex_seeds() {
        assert_eq!(parse_u64("42").unwrap(), 42);
        assert_eq!(parse_u64("0x2a").unwrap(), 42);
        assert_eq!(parse_u64("0XFF").unwrap(), 255);
        assert!(parse_u64("").is_err());
        assert!(parse_u64("0xzz").is_err());
        assert!(parse_u64("12x").is_err());
    }
}
