//! `dinoe` command-line interface.
//!
//! M1 exposes a single local-first verb, `dinoe run`, matching the
//! microsandbox-style DX principle that the first command needs no daemon,
//! account, or configuration file.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use clap::{Parser, Subcommand};
use dinoe_core::{
    DEFAULT_SEED, DEFAULT_STEP_LIMIT, FaultKind, Limits, RunResult, RunStatus, Sandbox,
};
use serde::Serialize;

/// Exit code used when the guest exhausts its instruction budget.
const EXIT_STEP_LIMIT: u8 = 124;
/// Exit code used when all guest tasks deadlock with no possible wakeup.
const EXIT_DEADLOCK: u8 = 125;
/// Exit code used for host-side CLI or build errors.
const EXIT_ERROR: u8 = 1;

#[derive(Debug, Parser)]
#[command(
    name = "dinoe",
    version,
    about = "Portable Linux ABI sandbox engine (gVisor-style, AArch64 M1)",
    long_about = "Dinoe runs an AArch64 Linux ELF in a deterministic user-space kernel sandbox.\nNo daemon, no account, no hypervisor: guest files live in memory, guest syscalls\nare serviced by Dinoe, and the guest never receives a host file descriptor."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run an AArch64 Linux ELF in a fresh sandbox and exit with its status
    Run(RunArgs),
}

#[derive(Debug, Parser)]
struct RunArgs {
    /// Supply UTF-8 text as guest standard input
    #[arg(long, value_name = "TEXT", conflicts_with = "stdin_file")]
    stdin: Option<String>,
    /// Supply a host file's bytes as guest standard input
    #[arg(long, value_name = "PATH", conflicts_with = "stdin")]
    stdin_file: Option<PathBuf>,
    /// Preload a host file at a guest path, e.g. --file /etc/motd=./motd.txt (repeatable)
    #[arg(long = "file", value_name = "GUEST=HOST")]
    files: Vec<String>,
    /// Preload a host directory tree as the guest root filesystem (files, directories, symlinks)
    #[arg(long = "rootfs", value_name = "DIR")]
    rootfs: Option<PathBuf>,
    /// Set a guest environment variable, e.g. --env KEY=VALUE (repeatable)
    #[arg(long = "env", value_name = "KEY=VALUE")]
    env: Vec<String>,
    /// Deterministic entropy seed (decimal or 0x-prefixed hex)
    #[arg(long, value_name = "U64", default_value_t = DEFAULT_SEED, value_parser = parse_u64)]
    seed: u64,
    /// Maximum guest instructions to execute before stopping with exit code 124
    #[arg(long, value_name = "N", default_value_t = DEFAULT_STEP_LIMIT)]
    max_steps: u64,
    /// Override the combined stdout+stderr capture budget in bytes
    #[arg(long, value_name = "BYTES")]
    max_output_bytes: Option<usize>,
    /// Emit a machine-readable JSON report (stdout/stderr are base64-encoded)
    #[arg(long)]
    json: bool,
    /// Path to the AArch64 Linux ELF64 executable
    #[arg(value_name = "PROGRAM")]
    program: PathBuf,
    /// Arguments passed to the guest after argv[0] (put `--` before guest
    /// arguments that begin with `-`)
    #[arg(value_name = "ARGS")]
    args: Vec<String>,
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
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct JsonFault {
    kind: &'static str,
    pc: u64,
    address: Option<u64>,
    signal: i32,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Run(args) => match run(args) {
            Ok(code) => ExitCode::from(code),
            Err(err) => {
                let _ = writeln!(io::stderr(), "dinoe: {err}");
                ExitCode::from(EXIT_ERROR)
            }
        },
    }
}

fn run(args: RunArgs) -> Result<u8, String> {
    let program = fs::read(&args.program)
        .map_err(|err| format!("cannot read program {}: {err}", args.program.display()))?;
    let mut limits = Limits::default();
    if let Some(limit) = args.max_output_bytes {
        limits.max_output_bytes = limit;
    }
    let program_name = program_name_for(&args.program, args.rootfs.as_deref());
    let mut builder = Sandbox::builder()
        .program(program)
        .program_name(program_name)
        .seed(args.seed)
        .limits(limits)
        .max_steps(args.max_steps);
    if let Some(rootfs) = &args.rootfs {
        let tree = collect_rootfs(rootfs)?;
        for dir in tree.dirs {
            builder = builder.dir(dir);
        }
        for (path, data) in tree.files {
            builder = builder.file(path, data);
        }
        for (path, target) in tree.symlinks {
            builder = builder.symlink(path, target);
        }
    }
    for arg in args.args {
        builder = builder.arg(arg);
    }
    for env in &args.env {
        let (key, value) = env
            .split_once('=')
            .ok_or_else(|| format!("invalid --env {env:?}: expected KEY=VALUE"))?;
        builder = builder.env(key, value);
    }
    for spec in &args.files {
        let (guest, host) = spec
            .split_once('=')
            .ok_or_else(|| format!("invalid --file {spec:?}: expected GUEST=HOST"))?;
        if guest.is_empty() || host.is_empty() {
            return Err(format!("invalid --file {spec:?}: expected GUEST=HOST"));
        }
        let data =
            fs::read(host).map_err(|err| format!("cannot read --file host path {host}: {err}"))?;
        builder = builder.file(guest, data);
    }
    let stdin = if let Some(text) = args.stdin {
        text.into_bytes()
    } else if let Some(path) = args.stdin_file {
        fs::read(&path)
            .map_err(|err| format!("cannot read --stdin-file {}: {err}", path.display()))?
    } else {
        Vec::new()
    };
    builder = builder.stdin(stdin);

    let mut sandbox = builder.build().map_err(|err| err.to_string())?;
    let result = sandbox.run();
    if args.json {
        emit_json(&result)?;
    } else {
        emit_human(&result)?;
    }
    Ok(exit_code_for(&result))
}

struct HostTree {
    dirs: Vec<String>,
    files: Vec<(String, Vec<u8>)>,
    symlinks: Vec<(String, String)>,
}

fn collect_rootfs(root: &Path) -> Result<HostTree, String> {
    let meta = fs::symlink_metadata(root)
        .map_err(|err| format!("cannot inspect rootfs {}: {err}", root.display()))?;
    if !meta.is_dir() {
        return Err(format!("rootfs {} is not a directory", root.display()));
    }
    let mut tree = HostTree {
        dirs: Vec::new(),
        files: Vec::new(),
        symlinks: Vec::new(),
    };
    walk_rootfs(root, "", &mut tree)?;
    Ok(tree)
}

fn walk_rootfs(host_dir: &Path, guest_dir: &str, tree: &mut HostTree) -> Result<(), String> {
    let mut entries: Vec<_> = fs::read_dir(host_dir)
        .map_err(|err| format!("cannot read rootfs dir {}: {err}", host_dir.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| format!("cannot read rootfs dir {}: {err}", host_dir.display()))?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| format!("rootfs entry in {} is not valid UTF-8", host_dir.display()))?;
        if name.is_empty() || name.contains('/') || name == "." || name == ".." {
            return Err(format!(
                "rootfs entry {name:?} in {} is not a valid path component",
                host_dir.display()
            ));
        }
        let guest_path = if guest_dir.is_empty() {
            format!("/{name}")
        } else {
            format!("{guest_dir}/{name}")
        };
        let host_path = entry.path();
        let meta = fs::symlink_metadata(&host_path)
            .map_err(|err| format!("cannot inspect rootfs entry {}: {err}", host_path.display()))?;
        let file_type = meta.file_type();
        if file_type.is_symlink() {
            let target = fs::read_link(&host_path)
                .map_err(|err| format!("cannot read symlink {}: {err}", host_path.display()))?
                .into_os_string()
                .into_string()
                .map_err(|_| {
                    format!("symlink target {} is not valid UTF-8", host_path.display())
                })?;
            tree.symlinks.push((guest_path, target));
        } else if file_type.is_dir() {
            tree.dirs.push(guest_path.clone());
            walk_rootfs(&host_path, &guest_path, tree)?;
        } else if file_type.is_file() {
            let data = fs::read(&host_path)
                .map_err(|err| format!("cannot read rootfs file {}: {err}", host_path.display()))?;
            tree.files.push((guest_path, data));
        } else {
            return Err(format!(
                "rootfs entry {} is not a regular file, directory, or symlink",
                host_path.display()
            ));
        }
    }
    Ok(())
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

fn emit_human(result: &RunResult) -> Result<(), String> {
    let mut stdout = io::stdout().lock();
    stdout
        .write_all(&result.stdout)
        .and_then(|()| stdout.flush())
        .map_err(|err| format!("cannot write stdout: {err}"))?;
    let mut stderr = io::stderr().lock();
    stderr
        .write_all(&result.stderr)
        .map_err(|err| format!("cannot write stderr: {err}"))?;
    match &result.status {
        RunStatus::Exited(_) => {}
        RunStatus::StepLimit => {
            writeln!(
                stderr,
                "dinoe: guest reached the instruction budget after {} steps",
                result.steps
            )
            .map_err(|err| format!("cannot write stderr: {err}"))?;
        }
        RunStatus::Deadlock => {
            writeln!(
                stderr,
                "dinoe: guest deadlocked: every task is blocked with no wakeup"
            )
            .map_err(|err| format!("cannot write stderr: {err}"))?;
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
            .map_err(|err| format!("cannot write stderr: {err}"))?;
        }
    }
    Ok(())
}

fn emit_json(result: &RunResult) -> Result<(), String> {
    let (status, exit_code, fault) = match &result.status {
        RunStatus::Exited(code) => ("exited", Some(*code), None),
        RunStatus::StepLimit => ("step_limit", None, None),
        RunStatus::Deadlock => ("deadlock", None, None),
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
    };
    let json =
        serde_json::to_string(&report).map_err(|err| format!("cannot encode JSON: {err}"))?;
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "{json}")
        .and_then(|()| stdout.flush())
        .map_err(|err| format!("cannot write stdout: {err}"))?;
    Ok(())
}

fn exit_code_for(result: &RunResult) -> u8 {
    match &result.status {
        RunStatus::Exited(code) => (*code & 0xff) as u8,
        RunStatus::StepLimit => EXIT_STEP_LIMIT,
        RunStatus::Deadlock => EXIT_DEADLOCK,
        RunStatus::Fault(fault) => (128 + fault.signal).clamp(0, 255) as u8,
    }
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
