//! Dinoe's embeddable sandbox runtime.
//!
//! A [`Sandbox`] owns a complete, deterministic Linux-ABI machine: guest
//! address spaces, AArch64 CPU states, and Dinoe's user-space kernel. It is
//! generic over host capabilities: the same code runs natively (CLI, Rust
//! embeddings) and compiled to `wasm32-unknown-unknown` (the Dinoe SDK).
//!
//! Plain-data state makes two primitives exact:
//!
//! * [`Sandbox::fork`] clones a machine, so both branches continue independently.
//! * [`Sandbox::snapshot`] / [`Sandbox::restore`] serialize a machine with a
//!   versioned, checksummed envelope that is portable across hosts and WASM.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use dinoe_abi::PAGE_SIZE_U64;
use dinoe_abi::errno::Errno;
use dinoe_cpu::{CpuError, CpuState, Step};
use dinoe_elf::{
    AT_BASE, AT_ENTRY, AT_EXECFN, AT_PAGESZ, AT_PHDR, AT_PHENT, AT_PHNUM, AT_PLATFORM, AT_RANDOM,
    ElfError, StackSpec, load_elf_bounded, load_elf_dyn_bounded, setup_stack,
};
pub use dinoe_kernel::Limits;
use dinoe_kernel::pipe::PIPE_BUFFER_BYTES;
use dinoe_kernel::process::{NSIG, UNBLOCKABLE_MASK};
use dinoe_kernel::process::{SIGBUS, SIGILL, SIGSEGV, SIGTRAP};
use dinoe_kernel::vfs::{FileKind, FsError, MemFs};
use dinoe_kernel::{
    BlockReason, ExecRequest, ExitStatus, FdEntry, Kernel, MAX_OPEN_FDS, MAX_POLL_FDS,
    ProcessStatus, SCHED_QUANTUM, SignalDelivery, SyscallOutcome,
};
use dinoe_mem::{GuestMemory, MemError};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Top of the initial guest stack (2 GiB - 16 MiB region).
pub const STACK_TOP: u64 = 0x0000_0000_7f00_0000;
/// Deterministic load base for an `ET_DYN` main executable (PIE).
pub const PIE_BASE: u64 = 0x0000_0000_2000_0000;
/// Deterministic load base for the dynamic linker (`PT_INTERP`).
pub const INTERP_BASE: u64 = 0x0000_0000_6000_0000;
/// Size of the initial guest stack in bytes (1 MiB).
pub const STACK_SIZE: usize = 1 << 20;
/// Default seed for the sandbox-local deterministic RNG.
pub const DEFAULT_SEED: u64 = 0xd1a0_0e5e_ed00_0001;
/// Default instruction budget for one [`Sandbox::run`] call.
pub const DEFAULT_STEP_LIMIT: u64 = 10_000_000;
/// Initial guest process id.
pub const GUEST_PID: u64 = 1;
/// Guest user id.
pub const GUEST_UID: u64 = 1000;
/// Guest group id.
pub const GUEST_GID: u64 = 1000;

const SNAPSHOT_MAGIC: &[u8; 8] = b"DINOESNP";
const SNAPSHOT_VERSION: u16 = 4;
const SNAPSHOT_HEADER_LEN: usize = 8 + 2 + 8;

const AT_NULL: u64 = 0;
const AT_UID: u64 = 11;
const AT_EUID: u64 = 12;
const AT_GID: u64 = 13;
const AT_EGID: u64 = 14;
const AT_HWCAP: u64 = 16;
const AT_CLKTCK: u64 = 17;
const AT_SECURE: u64 = 23;

const HOST_SIGILL: i32 = 4;
const HOST_SIGTRAP: i32 = 5;
const HOST_SIGBUS: i32 = 7;
const HOST_SIGSEGV: i32 = 11;

/// Errors returned when building, snapshotting, or restoring a sandbox.
#[derive(Debug, Error)]
pub enum Error {
    /// No guest program was supplied to the builder.
    #[error("no guest program was supplied")]
    MissingProgram,
    /// A builder argument was invalid (for example, contains a NUL byte).
    #[error("invalid builder argument: {0}")]
    InvalidArgument(String),
    /// The ELF program image was rejected.
    #[error("ELF error: {0}")]
    Elf(#[from] ElfError),
    /// The loaded ELF would overlap the reserved stack region.
    #[error("ELF image overlaps the guest stack")]
    ImageOverlapsStack,
    /// The ELF image would overlap the deterministic mmap arena.
    #[error("ELF image overlaps the mmap arena")]
    ImageAboveMmapBase,
    /// The preloaded files or initial mappings exceed configured limits.
    #[error("sandbox exceeds configured limits: {0}")]
    LimitExceeded(String),
    /// The ELF interpreter named by `PT_INTERP` is missing or invalid.
    #[error("ELF interpreter error: {0}")]
    Interpreter(String),
    /// A preloaded file could not be added to the filesystem.
    #[error("preloaded file error: {0}")]
    Filesystem(String),
    /// A snapshot blob is malformed, truncated, or from another version.
    #[error("invalid snapshot: {0}")]
    Snapshot(String),
}

/// Category of a guest fault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FaultKind {
    /// The CPU encountered an unallocated or unimplemented instruction.
    IllegalInstruction,
    /// The program counter was not 4-byte aligned.
    UnalignedPc,
    /// Instruction fetch failed (unmapped or non-executable page).
    InstructionFetch,
    /// A data load or store failed (unmapped, read-only, or out of bounds).
    MemoryAccess,
    /// The guest executed `BRK`.
    Breakpoint,
}

/// A guest fault, reported as a Linux-style fatal signal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fault {
    /// Fault category.
    pub kind: FaultKind,
    /// Address of the faulting instruction.
    pub pc: u64,
    /// Faulting memory address, when applicable.
    pub address: Option<u64>,
    /// Signal number Linux would deliver (SIGILL=4, SIGTRAP=5, SIGBUS=7, SIGSEGV=11).
    pub signal: i32,
}

/// How a `run` call ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RunStatus {
    /// The initial process called `exit`/`exit_group` or was terminated by a
    /// signal; contains the shell-style exit status (128 + signal for signals).
    Exited(i32),
    /// The instruction budget for this call was exhausted; the sandbox is resumable.
    StepLimit,
    /// The initial process faulted without a handler and cannot continue.
    Fault(Fault),
    /// Every live task is blocked with no deliverable signal and no possible
    /// wakeup (a deterministic deadlock).
    Deadlock,
}

/// Result of a `run` or `run_steps` call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunResult {
    /// Terminal state or `StepLimit` if the budget ran out.
    pub status: RunStatus,
    /// Instructions retired during this call.
    pub steps: u64,
    /// Standard output captured so far.
    pub stdout: Vec<u8>,
    /// Standard error captured so far.
    pub stderr: Vec<u8>,
    /// Syscall numbers outside the implemented surface that the guest attempted.
    pub unsupported_syscalls: Vec<u64>,
}

/// One runnable guest task. M2a has one task per process; the separate
/// address-space id keeps the model ready for shared address spaces (threads).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Task {
    pid: u64,
    asid: u64,
    cpu: CpuState,
}

/// Persistent round-robin scheduler state.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct SchedulerState {
    current_pid: u64,
    quantum_used: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct MachineState {
    tasks: BTreeMap<u64, Task>,
    address_spaces: BTreeMap<u64, GuestMemory>,
    next_asid: u64,
    scheduler: SchedulerState,
    kernel: Kernel,
    stop: Option<RunStatus>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SnapshotEnvelope {
    step_limit: u64,
    state: MachineState,
}

/// Builder for a [`Sandbox`].
///
/// The builder is pure data: every fallible operation happens in [`build`].
/// Guest files are stored in a private in-memory filesystem; no host path is
/// ever visible to the guest.
///
/// [`build`]: SandboxBuilder::build
#[derive(Debug, Clone)]
pub struct SandboxBuilder {
    program: Option<Vec<u8>>,
    program_name: String,
    args: Vec<String>,
    env: Vec<(String, String)>,
    stdin: Vec<u8>,
    files: Vec<(String, Vec<u8>)>,
    dirs: Vec<String>,
    symlinks: Vec<(String, String)>,
    seed: u64,
    limits: Limits,
    step_limit: u64,
}

impl Default for SandboxBuilder {
    fn default() -> Self {
        Self {
            program: None,
            program_name: "guest".to_string(),
            args: Vec::new(),
            env: Vec::new(),
            stdin: Vec::new(),
            files: Vec::new(),
            dirs: Vec::new(),
            symlinks: Vec::new(),
            seed: DEFAULT_SEED,
            limits: Limits::default(),
            step_limit: DEFAULT_STEP_LIMIT,
        }
    }
}

impl SandboxBuilder {
    /// Create a builder with default limits and seed.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Supply the ELF64 AArch64 guest executable bytes. Required.
    #[must_use]
    pub fn program(mut self, bytes: impl Into<Vec<u8>>) -> Self {
        self.program = Some(bytes.into());
        self
    }

    /// Set `argv[0]` (defaults to `"guest"`).
    #[must_use]
    pub fn program_name(mut self, name: impl Into<String>) -> Self {
        self.program_name = name.into();
        self
    }

    /// Append one argument after `argv[0]`.
    #[must_use]
    pub fn arg(mut self, arg: impl Into<String>) -> Self {
        self.args.push(arg.into());
        self
    }

    /// Append an environment entry in `KEY=VALUE` form.
    #[must_use]
    pub fn env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.push((key.into(), value.into()));
        self
    }

    /// Set the bytes returned by reads from standard input.
    #[must_use]
    pub fn stdin(mut self, bytes: impl Into<Vec<u8>>) -> Self {
        self.stdin = bytes.into();
        self
    }

    /// Preload a file into the sandbox filesystem (parents are created).
    #[must_use]
    pub fn file(mut self, path: impl Into<String>, data: impl Into<Vec<u8>>) -> Self {
        self.files.push((path.into(), data.into()));
        self
    }

    /// Preload an empty directory into the sandbox filesystem (parents are
    /// created). Existing directories are left untouched.
    #[must_use]
    pub fn dir(mut self, path: impl Into<String>) -> Self {
        self.dirs.push(path.into());
        self
    }

    /// Preload a symbolic link into the sandbox filesystem (parents are
    /// created). The target is interpreted inside the sandbox root.
    #[must_use]
    pub fn symlink(mut self, path: impl Into<String>, target: impl Into<String>) -> Self {
        self.symlinks.push((path.into(), target.into()));
        self
    }

    /// Override the deterministic guest RNG seed.
    #[must_use]
    pub fn seed(mut self, seed: u64) -> Self {
        self.seed = seed;
        self
    }

    /// Override the resource limits.
    #[must_use]
    pub fn limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }

    /// Override the instruction budget used by [`Sandbox::run`].
    #[must_use]
    pub fn max_steps(mut self, steps: u64) -> Self {
        self.step_limit = steps;
        self
    }

    /// Build a ready-to-run sandbox.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] if no program was supplied, an argument or env entry
    /// is malformed, the ELF is invalid, or initial memory/files exceed limits.
    pub fn build(self) -> Result<Sandbox, Error> {
        let program = self.program.ok_or(Error::MissingProgram)?;

        if self.program_name.is_empty() || self.program_name.contains('\0') {
            return Err(Error::InvalidArgument(
                "program name must be non-empty and contain no NUL".to_string(),
            ));
        }
        let mut argv_bytes: Vec<Vec<u8>> = Vec::with_capacity(self.args.len() + 1);
        argv_bytes.push(self.program_name.as_bytes().to_vec());
        for arg in &self.args {
            if arg.contains('\0') {
                return Err(Error::InvalidArgument(
                    "argument contains a NUL byte".to_string(),
                ));
            }
            argv_bytes.push(arg.as_bytes().to_vec());
        }
        let mut env_bytes: Vec<Vec<u8>> = Vec::with_capacity(self.env.len());
        for (key, value) in &self.env {
            if key.is_empty() || key.contains('\0') || key.contains('=') || value.contains('\0') {
                return Err(Error::InvalidArgument(format!(
                    "invalid environment entry {key:?}"
                )));
            }
            let mut entry = Vec::with_capacity(key.len() + 1 + value.len());
            entry.extend_from_slice(key.as_bytes());
            entry.push(b'=');
            entry.extend_from_slice(value.as_bytes());
            env_bytes.push(entry);
        }

        let mut fs = MemFs::new();
        for (path, data) in &self.files {
            fs.add_file(path, data)
                .map_err(|err| Error::Filesystem(format!("{path}: {err}")))?;
        }
        for path in &self.dirs {
            fs.add_dir(path)
                .map_err(|err| Error::Filesystem(format!("{path}: {err}")))?;
        }
        for (path, target) in &self.symlinks {
            fs.add_symlink(path, target)
                .map_err(|err| Error::Filesystem(format!("{path}: {err}")))?;
        }
        if fs.total_bytes() > self.limits.max_fs_bytes {
            return Err(Error::LimitExceeded(
                "preloaded files exceed max_fs_bytes".to_string(),
            ));
        }
        if fs.entry_count() > self.limits.max_files {
            return Err(Error::LimitExceeded(
                "preloaded files exceed max_files".to_string(),
            ));
        }
        if self.limits.max_processes == 0 {
            return Err(Error::LimitExceeded(
                "max_processes must be at least 1".to_string(),
            ));
        }

        let mut random = [0u8; 16];
        seed_random(&mut random, self.seed);
        let image = load_image(
            &fs,
            &program,
            &argv_bytes,
            &env_bytes,
            random,
            self.limits.max_guest_pages,
        )
        .map_err(|failure| failure.error)?;
        if image.memory.page_count() > self.limits.max_guest_pages {
            return Err(Error::LimitExceeded(format!(
                "initial mappings need {} pages, limit is {}",
                image.memory.page_count(),
                self.limits.max_guest_pages
            )));
        }

        let mut tasks = BTreeMap::new();
        tasks.insert(
            GUEST_PID,
            Task {
                pid: GUEST_PID,
                asid: 1,
                cpu: image.cpu,
            },
        );
        let mut address_spaces = BTreeMap::new();
        address_spaces.insert(1, image.memory);
        let kernel = Kernel::new(fs, self.stdin, image.brk_floor, self.limits, self.seed);
        Ok(Sandbox {
            state: MachineState {
                tasks,
                address_spaces,
                next_asid: 2,
                scheduler: SchedulerState {
                    current_pid: GUEST_PID,
                    quantum_used: 0,
                },
                kernel,
                stop: None,
            },
            step_limit: self.step_limit,
        })
    }
}

struct LoadedImage {
    memory: GuestMemory,
    cpu: CpuState,
    brk_floor: u64,
}

/// Internal image-load failure carrying both the builder-facing error and the
/// `execve(2)` errno mapping, so exec failures never depend on error strings.
struct LoadFailure {
    error: Error,
    exec_errno: Errno,
}

impl From<ElfError> for LoadFailure {
    fn from(err: ElfError) -> Self {
        let exec_errno = match &err {
            ElfError::Memory(_) | ElfError::ImageTooLarge => Errno::NoMem,
            ElfError::StackTooSmall => Errno::Big,
            _ => Errno::NoExec,
        };
        let error = match &err {
            ElfError::ImageTooLarge => {
                Error::LimitExceeded("ELF image and stack exceed max_guest_pages".to_string())
            }
            _ => Error::Elf(err),
        };
        Self { error, exec_errno }
    }
}

impl LoadFailure {
    fn interpreter(message: String, exec_errno: Errno) -> Self {
        Self {
            error: Error::Interpreter(message),
            exec_errno,
        }
    }
}

/// Load an executable image (static, PIE, or dynamic via `PT_INTERP`) and its
/// initial Linux stack into a fresh address space. Used by both the builder
/// and transactional `execve`.
fn load_image(
    fs: &MemFs,
    program: &[u8],
    argv: &[Vec<u8>],
    envp: &[Vec<u8>],
    random: [u8; 16],
    max_pages: usize,
) -> Result<LoadedImage, LoadFailure> {
    let mut memory = GuestMemory::new();
    let loaded = match load_elf_bounded(&mut memory, program, max_pages) {
        Ok(loaded) => loaded,
        Err(ElfError::UnsupportedType(3)) => {
            load_elf_dyn_bounded(&mut memory, program, PIE_BASE, max_pages)?
        }
        Err(err) => return Err(err.into()),
    };
    let stack_base = STACK_TOP - STACK_SIZE as u64;
    if loaded.image_end > stack_base || loaded.entry >= stack_base {
        return Err(LoadFailure {
            error: Error::ImageOverlapsStack,
            exec_errno: Errno::NoMem,
        });
    }
    if loaded.image_end > dinoe_kernel::MMAP_BASE {
        return Err(LoadFailure {
            error: Error::ImageAboveMmapBase,
            exec_errno: Errno::NoMem,
        });
    }

    let mut entry = loaded.entry;
    let mut interpreter_base = 0u64;
    if let Some(interp_bytes) = &loaded.interp {
        let interp_path = std::str::from_utf8(interp_bytes).map_err(|_| {
            LoadFailure::interpreter("interpreter path is not UTF-8".to_string(), Errno::NoExec)
        })?;
        let canonical = fs.resolve_path("/", interp_path, true).map_err(|err| {
            let exec_errno = match err {
                FsError::SymlinkLoop => Errno::Loop,
                FsError::NotDir => Errno::NotDir,
                _ => Errno::NoEnt,
            };
            LoadFailure::interpreter(format!("{interp_path}: {err}"), exec_errno)
        })?;
        let size = fs.file_len(&canonical).ok_or_else(|| {
            LoadFailure::interpreter(format!("{interp_path}: not a regular file"), Errno::NoEnt)
        })?;
        let size = usize::try_from(size).map_err(|_| {
            LoadFailure::interpreter(format!("{interp_path}: file too large"), Errno::NoMem)
        })?;
        let interp_data = fs
            .read_at(&canonical, 0, size)
            .ok_or_else(|| {
                LoadFailure::interpreter(format!("{interp_path}: unreadable"), Errno::NoEnt)
            })?
            .to_vec();
        let remaining = max_pages.saturating_sub(memory.page_count());
        let interp = load_elf_dyn_bounded(&mut memory, &interp_data, INTERP_BASE, remaining)?;
        if interp.interp.is_some() {
            return Err(LoadFailure::interpreter(
                format!("{interp_path}: interpreter itself has PT_INTERP"),
                Errno::NoExec,
            ));
        }
        if interp.image_end > stack_base || interp.entry >= stack_base {
            return Err(LoadFailure {
                error: Error::ImageOverlapsStack,
                exec_errno: Errno::NoMem,
            });
        }
        if interp.image_end > dinoe_kernel::MMAP_BASE {
            return Err(LoadFailure {
                error: Error::ImageAboveMmapBase,
                exec_errno: Errno::NoMem,
            });
        }
        entry = interp.entry;
        interpreter_base = interp.base;
    }

    let auxv: Vec<(u64, u64)> = vec![
        (AT_PHDR, loaded.phdr),
        (AT_PHENT, u64::from(loaded.phentsize)),
        (AT_PHNUM, u64::from(loaded.phnum)),
        (AT_PAGESZ, PAGE_SIZE_U64),
        (AT_BASE, interpreter_base),
        (AT_ENTRY, loaded.entry),
        (AT_UID, GUEST_UID),
        (AT_EUID, GUEST_UID),
        (AT_GID, GUEST_GID),
        (AT_EGID, GUEST_GID),
        (AT_HWCAP, 0),
        (AT_CLKTCK, 100),
        (AT_SECURE, 0),
        (AT_PLATFORM, 0),
        (AT_RANDOM, 0),
        (AT_EXECFN, 0),
        (AT_NULL, 0),
    ];
    let stack_pages = STACK_SIZE / PAGE_SIZE_U64 as usize;
    if memory.page_count().saturating_add(stack_pages) > max_pages {
        return Err(LoadFailure {
            error: Error::LimitExceeded(format!(
                "image and stack need {} pages, limit is {max_pages}",
                memory.page_count().saturating_add(stack_pages)
            )),
            exec_errno: Errno::NoMem,
        });
    }
    let sp = setup_stack(
        &mut memory,
        &StackSpec {
            base: stack_base,
            size: STACK_SIZE,
            argv,
            envp,
            auxv: &auxv,
            random,
        },
    )?;

    let mut cpu = CpuState::new(entry, sp);
    cpu.set_reg(0, 0);
    Ok(LoadedImage {
        memory,
        cpu,
        brk_floor: loaded.brk_floor,
    })
}

fn read_guest_file(fs: &MemFs, path: &str) -> Result<Vec<u8>, Errno> {
    let size = fs.file_len(path).ok_or(Errno::NoEnt)?;
    let size = usize::try_from(size).map_err(|_| Errno::NoMem)?;
    fs.read_at(path, 0, size)
        .map(|slice| slice.to_vec())
        .ok_or(Errno::NoEnt)
}

fn read_interp_file(fs: &MemFs, path: &str) -> Result<Vec<u8>, Errno> {
    let canonical = fs.resolve_path("/", path, true).map_err(|err| match err {
        FsError::SymlinkLoop => Errno::Loop,
        FsError::NotDir => Errno::NotDir,
        _ => Errno::NoEnt,
    })?;
    match fs.node_info(&canonical).map(|info| info.kind) {
        Some(FileKind::File) => {}
        _ => return Err(Errno::NoEnt),
    }
    read_guest_file(fs, &canonical)
}

/// Prepare an `execve` program: read the file, handle a `#!` interpreter line
/// if present, and return the ELF bytes plus adjusted argv.
fn prepare_exec_program(fs: &MemFs, req: &ExecRequest) -> Result<(Vec<u8>, Vec<Vec<u8>>), Errno> {
    let bytes = read_guest_file(fs, &req.path)?;
    if !bytes.starts_with(b"#!") {
        return Ok((bytes, req.argv.clone()));
    }
    let line_end = bytes[2..]
        .iter()
        .position(|&b| b == b'\n' || b == b'\r')
        .map(|pos| pos + 2)
        .unwrap_or(bytes.len());
    let line = &bytes[2..line_end];
    if line.len() > 255 {
        return Err(Errno::NoExec);
    }
    let line = line.trim_ascii();
    if line.is_empty() {
        return Err(Errno::NoExec);
    }
    let split_at = line
        .iter()
        .position(u8::is_ascii_whitespace)
        .unwrap_or(line.len());
    let interp = std::str::from_utf8(&line[..split_at]).map_err(|_| Errno::NoExec)?;
    let optional_arg = line[split_at..].trim_ascii();
    let interp_bytes = read_interp_file(fs, interp)?;
    let mut new_argv: Vec<Vec<u8>> = Vec::new();
    new_argv.push(interp.as_bytes().to_vec());
    if !optional_arg.is_empty() {
        // Linux passes everything after the interpreter path as one argument,
        // preserving interior whitespace and trimming leading/trailing spaces.
        new_argv.push(optional_arg.to_vec());
    }
    new_argv.push(req.path.as_bytes().to_vec());
    for arg in req.argv.iter().skip(1) {
        new_argv.push(arg.clone());
    }
    Ok((interp_bytes, new_argv))
}

fn total_mapped_pages(address_spaces: &BTreeMap<u64, GuestMemory>) -> usize {
    address_spaces.values().map(GuestMemory::page_count).sum()
}

fn is_runnable(kernel: &Kernel, tasks: &BTreeMap<u64, Task>, pid: u64) -> bool {
    if !tasks.contains_key(&pid) {
        return false;
    }
    kernel.process(pid).is_some_and(|proc| {
        !proc.is_zombie() && (proc.blocked.is_none() || kernel.has_deliverable_signal(pid))
    })
}

/// A resumable, forkable, snapshotable Dinoe sandbox.
#[derive(Debug, Clone)]
pub struct Sandbox {
    state: MachineState,
    step_limit: u64,
}

impl Sandbox {
    /// Start a new builder.
    #[must_use]
    pub fn builder() -> SandboxBuilder {
        SandboxBuilder::new()
    }

    /// Run with the builder's step budget.
    pub fn run(&mut self) -> RunResult {
        self.run_steps(self.step_limit)
    }

    /// Run for at most `max_steps` retired guest instructions.
    ///
    /// Blocking syscalls are retried when their wakeup condition holds without
    /// consuming another instruction. A fault that terminates pid 1, a pid-1
    /// exit, or a deterministic deadlock sets the terminal status; other
    /// processes' exits are left as zombies for `wait4`.
    pub fn run_steps(&mut self, max_steps: u64) -> RunResult {
        let mut executed = 0u64;
        while self.state.stop.is_none() && executed < max_steps {
            if !self.select_task() {
                break;
            }
            let pid = self.state.scheduler.current_pid;
            if !self.state.tasks.contains_key(&pid) {
                self.state.scheduler.current_pid = 0;
                continue;
            }

            // Deliver at most one deliverable signal to the current task
            // before it executes a user instruction.
            if self.state.kernel.has_deliverable_signal(pid) {
                let delivery = {
                    let MachineState {
                        tasks,
                        address_spaces,
                        kernel,
                        ..
                    } = &mut self.state;
                    let Some(task) = tasks.get_mut(&pid) else {
                        continue;
                    };
                    let Some(mem) = address_spaces.get_mut(&task.asid) else {
                        continue;
                    };
                    kernel.deliver_pending_signal(pid, &mut task.cpu, mem)
                };
                if delivery == SignalDelivery::Terminated {
                    self.drop_task(pid);
                }
                if let Some(code) = self.state.kernel.exit_code() {
                    self.state.stop = Some(RunStatus::Exited(code));
                    break;
                }
                continue;
            }

            // A previously blocked syscall wakes up and is retried directly
            // (PC is still at the `svc`); this does not retire a new instruction.
            if self.state.kernel.take_syscall_retry(pid) {
                let total_pages = total_mapped_pages(&self.state.address_spaces);
                let outcome = {
                    let MachineState {
                        tasks,
                        address_spaces,
                        kernel,
                        ..
                    } = &mut self.state;
                    let Some(task) = tasks.get_mut(&pid) else {
                        continue;
                    };
                    let Some(mem) = address_spaces.get_mut(&task.asid) else {
                        continue;
                    };
                    kernel.service_syscall(pid, &mut task.cpu, mem, total_pages)
                };
                self.handle_syscall_outcome(pid, outcome);
                if self.state.stop.is_some() {
                    break;
                }
                continue;
            }

            let total_pages = total_mapped_pages(&self.state.address_spaces);
            let (step_result, pc_before) = {
                let MachineState {
                    tasks,
                    address_spaces,
                    ..
                } = &mut self.state;
                let Some(task) = tasks.get_mut(&pid) else {
                    continue;
                };
                let Some(mem) = address_spaces.get_mut(&task.asid) else {
                    continue;
                };
                let pc_before = task.cpu.pc();
                (task.cpu.step(mem), pc_before)
            };
            match step_result {
                Ok(step) => {
                    executed += 1;
                    self.state.scheduler.quantum_used =
                        self.state.scheduler.quantum_used.saturating_add(1);
                    if matches!(step, Step::Syscall) {
                        let outcome = {
                            let MachineState {
                                tasks,
                                address_spaces,
                                kernel,
                                ..
                            } = &mut self.state;
                            let Some(task) = tasks.get_mut(&pid) else {
                                continue;
                            };
                            let Some(mem) = address_spaces.get_mut(&task.asid) else {
                                continue;
                            };
                            kernel.service_syscall(pid, &mut task.cpu, mem, total_pages)
                        };
                        self.handle_syscall_outcome(pid, outcome);
                    }
                    if let Some(code) = self.state.kernel.exit_code() {
                        self.state.stop = Some(RunStatus::Exited(code));
                        break;
                    }
                }
                Err(err) => {
                    self.handle_cpu_fault(pid, pc_before, err);
                    if self.state.stop.is_some() {
                        break;
                    }
                }
            }
        }
        let status = self.state.stop.clone().unwrap_or(RunStatus::StepLimit);
        RunResult {
            status,
            steps: executed,
            stdout: self.state.kernel.stdout().to_vec(),
            stderr: self.state.kernel.stderr().to_vec(),
            unsupported_syscalls: self.state.kernel.unsupported_syscalls(),
        }
    }

    fn select_task(&mut self) -> bool {
        let pids: Vec<u64> = self.state.tasks.keys().copied().collect();
        if pids.is_empty() {
            self.state.stop = Some(
                self.state
                    .kernel
                    .exit_code()
                    .map_or(RunStatus::Deadlock, RunStatus::Exited),
            );
            return false;
        }
        let current = self.state.scheduler.current_pid;
        loop {
            self.state.kernel.poll_wakeups();
            if current != 0
                && is_runnable(&self.state.kernel, &self.state.tasks, current)
                && self.state.scheduler.quantum_used < SCHED_QUANTUM
            {
                return true;
            }
            let next = pids
                .iter()
                .copied()
                .find(|pid| {
                    *pid > current && is_runnable(&self.state.kernel, &self.state.tasks, *pid)
                })
                .or_else(|| {
                    pids.iter()
                        .copied()
                        .find(|pid| is_runnable(&self.state.kernel, &self.state.tasks, *pid))
                });
            if let Some(pid) = next {
                if pid != current || self.state.scheduler.quantum_used >= SCHED_QUANTUM {
                    self.state.scheduler.quantum_used = 0;
                }
                self.state.scheduler.current_pid = pid;
                return true;
            }
            if self.state.kernel.advance_next_deadline() {
                continue;
            }
            self.state.stop = Some(
                self.state
                    .kernel
                    .exit_code()
                    .map_or(RunStatus::Deadlock, RunStatus::Exited),
            );
            return false;
        }
    }

    fn drop_task(&mut self, pid: u64) {
        let Some(task) = self.state.tasks.remove(&pid) else {
            return;
        };
        let asid = task.asid;
        if !self.state.tasks.values().any(|t| t.asid == asid) {
            self.state.address_spaces.remove(&asid);
        }
        if self.state.scheduler.current_pid == pid {
            self.state.scheduler.current_pid = 0;
            self.state.scheduler.quantum_used = 0;
        }
    }

    fn handle_syscall_outcome(&mut self, pid: u64, outcome: SyscallOutcome) {
        match outcome {
            SyscallOutcome::Completed | SyscallOutcome::Blocked | SyscallOutcome::Sigreturn => {}
            SyscallOutcome::Fork { child_pid } => {
                let new_asid = self.state.next_asid;
                self.state.next_asid = self.state.next_asid.wrapping_add(1);
                let (mut child_cpu, child_memory) = {
                    let MachineState {
                        tasks,
                        address_spaces,
                        ..
                    } = &self.state;
                    let Some(parent) = tasks.get(&pid) else {
                        return;
                    };
                    let Some(mem) = address_spaces.get(&parent.asid) else {
                        return;
                    };
                    (parent.cpu.clone(), mem.clone())
                };
                child_cpu.set_reg(0, 0);
                self.state.address_spaces.insert(new_asid, child_memory);
                self.state.tasks.insert(
                    child_pid,
                    Task {
                        pid: child_pid,
                        asid: new_asid,
                        cpu: child_cpu,
                    },
                );
            }
            SyscallOutcome::Execve(req) => {
                self.handle_execve(pid, req);
            }
            SyscallOutcome::Exited => {
                self.drop_task(pid);
                if let Some(code) = self.state.kernel.exit_code() {
                    self.state.stop = Some(RunStatus::Exited(code));
                }
            }
        }
    }

    fn fail_execve(&mut self, pid: u64, errno: Errno) {
        let MachineState { tasks, kernel, .. } = &mut self.state;
        if let Some(task) = tasks.get_mut(&pid) {
            kernel.execve_failed(pid, &mut task.cpu, errno);
        }
    }

    fn handle_execve(&mut self, pid: u64, req: ExecRequest) {
        let max_pages = self.state.kernel.limits().max_guest_pages;
        let prepared = {
            let fs = self.state.kernel.fs();
            prepare_exec_program(fs, &req)
        };
        let (program, argv) = match prepared {
            Ok(prepared) => prepared,
            Err(errno) => {
                self.fail_execve(pid, errno);
                return;
            }
        };
        // Page budget: the replacement image must fit alongside all other
        // address spaces, and is enforced before mapping to bound body memory.
        let old_pages = self
            .state
            .tasks
            .get(&pid)
            .and_then(|task| self.state.address_spaces.get(&task.asid))
            .map_or(0, GuestMemory::page_count);
        let total_pages = total_mapped_pages(&self.state.address_spaces);
        let other_pages = total_pages.saturating_sub(old_pages);
        let page_budget = max_pages.saturating_sub(other_pages);
        // Random bytes are only consumed if the new image commits; roll back
        // on any later failure so a failed execve is fully transactional.
        let rng_before = self.state.kernel.random_state();
        let random = self.state.kernel.next_random_16();
        let load_result = {
            let fs = self.state.kernel.fs();
            load_image(fs, &program, &argv, &req.envp, random, page_budget)
        };
        let loaded = match load_result {
            Ok(loaded) => loaded,
            Err(failure) => {
                self.state.kernel.restore_random_state(rng_before);
                self.fail_execve(pid, failure.exec_errno);
                return;
            }
        };
        if other_pages.saturating_add(loaded.memory.page_count()) > max_pages {
            self.state.kernel.restore_random_state(rng_before);
            self.fail_execve(pid, Errno::NoMem);
            return;
        }
        if self
            .state
            .kernel
            .on_exec_success(pid, loaded.brk_floor)
            .is_err()
        {
            self.state.kernel.restore_random_state(rng_before);
            self.fail_execve(pid, Errno::Srch);
            return;
        }
        if let Some(task) = self.state.tasks.get_mut(&pid) {
            task.cpu = loaded.cpu;
            self.state.address_spaces.insert(task.asid, loaded.memory);
        }
    }

    fn handle_cpu_fault(&mut self, pid: u64, pc_before: u64, err: CpuError) {
        let sig = match err {
            CpuError::IllegalInstruction { .. } => SIGILL,
            CpuError::UnalignedPc(_) => SIGBUS,
            CpuError::Fetch { .. } => SIGSEGV,
            CpuError::Memory { .. } => SIGSEGV,
            CpuError::Breakpoint(_) => SIGTRAP,
        };
        let is_init = pid == GUEST_PID;
        let has_handler = self.state.kernel.has_signal_handler(pid, sig);
        if is_init && !has_handler {
            self.state.stop = Some(RunStatus::Fault(fault_from_cpu(&err, pc_before)));
            return;
        }
        if let Some(task) = self.state.tasks.get_mut(&pid) {
            task.cpu.set_pc(pc_before);
        }
        let handled = {
            let MachineState {
                tasks,
                address_spaces,
                kernel,
                ..
            } = &mut self.state;
            let Some(task) = tasks.get_mut(&pid) else {
                return;
            };
            let Some(mem) = address_spaces.get_mut(&task.asid) else {
                return;
            };
            kernel.deliver_fault_signal(pid, sig, &mut task.cpu, mem)
        };
        if !handled {
            self.drop_task(pid);
            if let Some(code) = self.state.kernel.exit_code() {
                self.state.stop = Some(RunStatus::Exited(code));
            }
        }
    }

    /// The terminal status, or `None` while the sandbox can still run.
    #[must_use]
    pub fn status(&self) -> Option<&RunStatus> {
        self.state.stop.as_ref()
    }

    /// Exit status once the initial process has exited.
    #[must_use]
    pub fn exit_code(&self) -> Option<i32> {
        match &self.state.stop {
            Some(RunStatus::Exited(code)) => Some(*code),
            _ => None,
        }
    }

    /// Bytes written to standard output so far.
    #[must_use]
    pub fn stdout(&self) -> &[u8] {
        self.state.kernel.stdout()
    }

    /// Bytes written to standard error so far.
    #[must_use]
    pub fn stderr(&self) -> &[u8] {
        self.state.kernel.stderr()
    }

    /// Syscall numbers outside the implemented surface that the guest attempted.
    #[must_use]
    pub fn unsupported_syscalls(&self) -> Vec<u64> {
        self.state.kernel.unsupported_syscalls()
    }

    /// Replace the unconsumed stdin stream and rewind it to the start.
    ///
    /// If the guest is blocked at the start of its run, this is how a fork
    /// branch or the WASM SDK supplies its own input.
    pub fn replace_stdin(&mut self, bytes: impl Into<Vec<u8>>) {
        self.state.kernel.replace_stdin(bytes.into());
    }

    /// Clone the complete machine. Both sandboxes continue independently.
    #[must_use]
    pub fn fork(&self) -> Sandbox {
        self.clone()
    }

    /// Serialize the machine into a versioned, checksummed snapshot blob.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Snapshot`] if serialization fails.
    pub fn snapshot(&self) -> Result<Vec<u8>, Error> {
        let envelope = SnapshotEnvelope {
            step_limit: self.step_limit,
            state: self.state.clone(),
        };
        let payload = postcard::to_stdvec(&envelope)
            .map_err(|err| Error::Snapshot(format!("serialize: {err}")))?;
        let mut out = Vec::with_capacity(SNAPSHOT_HEADER_LEN + payload.len());
        out.extend_from_slice(SNAPSHOT_MAGIC);
        out.extend_from_slice(&SNAPSHOT_VERSION.to_le_bytes());
        out.extend_from_slice(&fnv1a64(&payload).to_le_bytes());
        out.extend_from_slice(&payload);
        Ok(out)
    }

    /// Restore a machine from a snapshot created by [`Sandbox::snapshot`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Snapshot`] for malformed, truncated, corrupt, or
    /// unsupported-version snapshots.
    pub fn restore(bytes: &[u8]) -> Result<Sandbox, Error> {
        if bytes.len() < SNAPSHOT_HEADER_LEN {
            return Err(Error::Snapshot(
                "blob is shorter than the header".to_string(),
            ));
        }
        if &bytes[0..8] != SNAPSHOT_MAGIC {
            return Err(Error::Snapshot("bad magic".to_string()));
        }
        let version = u16::from_le_bytes([bytes[8], bytes[9]]);
        if version != SNAPSHOT_VERSION {
            return Err(Error::Snapshot(format!(
                "unsupported version {version}, expected {SNAPSHOT_VERSION}"
            )));
        }
        let expected = u64::from_le_bytes([
            bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15], bytes[16], bytes[17],
        ]);
        let payload = &bytes[SNAPSHOT_HEADER_LEN..];
        if fnv1a64(payload) != expected {
            return Err(Error::Snapshot("checksum mismatch".to_string()));
        }
        let mut envelope: SnapshotEnvelope = postcard::from_bytes(payload)
            .map_err(|err| Error::Snapshot(format!("deserialize: {err}")))?;
        validate_machine(&envelope.state)?;
        // Normalize a machine that exited right before the snapshot was taken.
        if let Some(code) = envelope.state.kernel.exit_code() {
            if envelope.state.stop.is_none() {
                envelope.state.stop = Some(RunStatus::Exited(code));
            }
        }
        Ok(Sandbox {
            state: envelope.state,
            step_limit: envelope.step_limit,
        })
    }
}

fn validate_machine(state: &MachineState) -> Result<(), Error> {
    let limits = state.kernel.limits();
    if state.scheduler.quantum_used > SCHED_QUANTUM {
        return Err(Error::Snapshot(
            "scheduler quantum exceeds SCHED_QUANTUM".to_string(),
        ));
    }
    let mut total_pages = 0usize;
    for memory in state.address_spaces.values() {
        memory
            .validate()
            .map_err(|err| Error::Snapshot(format!("corrupt memory: {err}")))?;
        total_pages = total_pages.saturating_add(memory.page_count());
    }
    if total_pages > limits.max_guest_pages {
        return Err(Error::Snapshot(format!(
            "memory has {total_pages} pages, limit is {}",
            limits.max_guest_pages
        )));
    }
    let mut max_asid = 0u64;
    for (&asid, memory) in &state.address_spaces {
        if asid == 0 {
            return Err(Error::Snapshot("address space id 0 is invalid".to_string()));
        }
        max_asid = max_asid.max(asid);
        let referenced = state.tasks.values().any(|task| task.asid == asid);
        if !referenced {
            return Err(Error::Snapshot(format!(
                "address space {asid} is not referenced by any task"
            )));
        }
        if memory.is_empty() {
            return Err(Error::Snapshot(format!("address space {asid} is empty")));
        }
    }
    if state.next_asid <= max_asid || state.next_asid == 0 {
        return Err(Error::Snapshot(
            "next address space id is not ahead of live ids".to_string(),
        ));
    }
    let mut live_tasks: BTreeSet<u64> = BTreeSet::new();
    for (&pid, task) in &state.tasks {
        if pid == 0 || task.pid != pid {
            return Err(Error::Snapshot(format!("corrupt task pid {pid}")));
        }
        if !state.address_spaces.contains_key(&task.asid) {
            return Err(Error::Snapshot(format!(
                "task {pid} references missing address space {}",
                task.asid
            )));
        }
        match state.kernel.process(pid) {
            Some(proc) if !proc.is_zombie() => {}
            _ => {
                return Err(Error::Snapshot(format!(
                    "task {pid} has no live kernel process"
                )));
            }
        }
        live_tasks.insert(pid);
    }
    if state.scheduler.current_pid != 0 && !state.tasks.contains_key(&state.scheduler.current_pid) {
        return Err(Error::Snapshot(
            "scheduler current pid is not a live task".to_string(),
        ));
    }

    if state.kernel.process_count() > limits.max_processes {
        return Err(Error::Snapshot(format!(
            "process count {} exceeds max_processes {}",
            state.kernel.process_count(),
            limits.max_processes
        )));
    }
    let pids = state.kernel.pids();
    if pids.len() != state.kernel.process_count() {
        return Err(Error::Snapshot(
            "kernel process table contains duplicate or missing pids".to_string(),
        ));
    }
    let mut read_refs: BTreeMap<u64, u32> = BTreeMap::new();
    let mut write_refs: BTreeMap<u64, u32> = BTreeMap::new();
    let pipes = state.kernel.pipes();
    for &pid in &pids {
        let Some(proc) = state.kernel.process(pid) else {
            return Err(Error::Snapshot(format!("missing kernel process {pid}")));
        };
        if proc.pid != pid {
            return Err(Error::Snapshot(format!("corrupt process pid {pid}")));
        }
        if proc.exit_signal > NSIG {
            return Err(Error::Snapshot(format!(
                "process {pid} has invalid exit signal"
            )));
        }
        if proc.ppid != 0 && (proc.ppid == proc.pid || state.kernel.process(proc.ppid).is_none()) {
            return Err(Error::Snapshot(format!(
                "process {pid} has missing parent {}",
                proc.ppid
            )));
        }
        for (&fd, entry) in &proc.fds {
            if fd as usize >= MAX_OPEN_FDS {
                return Err(Error::Snapshot(format!(
                    "process {pid} has out-of-range descriptor {fd}"
                )));
            }
            match entry {
                FdEntry::PipeRead { id, .. } => {
                    if !pipes.contains_key(id) {
                        return Err(Error::Snapshot(format!(
                            "process {pid} descriptor {fd} references missing pipe {id}"
                        )));
                    }
                    *read_refs.entry(*id).or_insert(0) += 1;
                }
                FdEntry::PipeWrite { id, .. } => {
                    if !pipes.contains_key(id) {
                        return Err(Error::Snapshot(format!(
                            "process {pid} descriptor {fd} references missing pipe {id}"
                        )));
                    }
                    *write_refs.entry(*id).or_insert(0) += 1;
                }
                FdEntry::Stdin
                | FdEntry::Stdout
                | FdEntry::Stderr
                | FdEntry::File(_)
                | FdEntry::Dir(_) => {}
            }
        }
        for fd in &proc.cloexec {
            if !proc.fds.contains_key(fd) {
                return Err(Error::Snapshot(format!(
                    "process {pid} has CLOEXEC on closed descriptor {fd}"
                )));
            }
        }
        if let Some(blocked) = &proc.blocked {
            match blocked {
                BlockReason::Poll {
                    watches, old_mask, ..
                } => {
                    if watches.len() > MAX_POLL_FDS {
                        return Err(Error::Snapshot(format!(
                            "process {pid} has too many ppoll descriptors"
                        )));
                    }
                    for watch in watches {
                        if watch.fd >= 0
                            && (watch.fd as usize >= MAX_OPEN_FDS
                                || !proc.fds.contains_key(&(watch.fd as u32)))
                        {
                            return Err(Error::Snapshot(format!(
                                "process {pid} poll watches invalid descriptor {}",
                                watch.fd
                            )));
                        }
                    }
                    if old_mask.is_some_and(|mask| mask & UNBLOCKABLE_MASK != 0) {
                        return Err(Error::Snapshot(format!(
                            "process {pid} has unblockable signals in a ppoll mask"
                        )));
                    }
                }
                BlockReason::PipeRead { pipe } | BlockReason::PipeWrite { pipe, .. } => {
                    if !pipes.contains_key(pipe) {
                        return Err(Error::Snapshot(format!(
                            "process {pid} blocks on missing pipe {pipe}"
                        )));
                    }
                }
                BlockReason::SignalSuspend { old_mask } => {
                    if old_mask & UNBLOCKABLE_MASK != 0 {
                        return Err(Error::Snapshot(format!(
                            "process {pid} has unblockable signals in a suspend mask"
                        )));
                    }
                }
                BlockReason::Wait4 { .. } => {}
            }
        }
        match proc.status {
            ProcessStatus::Running => {
                if !live_tasks.contains(&pid) {
                    return Err(Error::Snapshot(format!(
                        "live process {pid} has no runnable task"
                    )));
                }
            }
            ProcessStatus::Zombie { status } => {
                if live_tasks.contains(&pid) {
                    return Err(Error::Snapshot(format!(
                        "zombie process {pid} still has a task"
                    )));
                }
                if proc.blocked.is_some() || proc.retry_syscall {
                    return Err(Error::Snapshot(format!(
                        "zombie process {pid} still has blocked syscall state"
                    )));
                }
                if !proc.fds.is_empty() || !proc.cloexec.is_empty() {
                    return Err(Error::Snapshot(format!(
                        "zombie process {pid} still holds descriptors"
                    )));
                }
                match status {
                    ExitStatus::Exited(code) => {
                        if !(0..=255).contains(&code) {
                            return Err(Error::Snapshot(format!(
                                "zombie process {pid} has invalid exit code"
                            )));
                        }
                    }
                    ExitStatus::Signaled(sig) => {
                        if sig == 0 || sig > NSIG {
                            return Err(Error::Snapshot(format!(
                                "zombie process {pid} has invalid signal status"
                            )));
                        }
                    }
                }
            }
        }
    }
    if pipes.len() > limits.max_pipes {
        return Err(Error::Snapshot(format!(
            "pipe count {} exceeds max_pipes {}",
            pipes.len(),
            limits.max_pipes
        )));
    }
    for (&id, pipe) in pipes {
        if pipe.buffer.len() > PIPE_BUFFER_BYTES {
            return Err(Error::Snapshot("pipe buffer exceeds limit".to_string()));
        }
        if pipe.readers == 0 && pipe.writers == 0 {
            return Err(Error::Snapshot(format!(
                "pipe {id} has no open descriptors"
            )));
        }
        if read_refs.get(&id).copied().unwrap_or(0) != pipe.readers {
            return Err(Error::Snapshot(format!(
                "pipe {id} reader count does not match descriptors"
            )));
        }
        if write_refs.get(&id).copied().unwrap_or(0) != pipe.writers {
            return Err(Error::Snapshot(format!(
                "pipe {id} writer count does not match descriptors"
            )));
        }
    }
    match &state.stop {
        Some(RunStatus::Exited(code)) => {
            if state.kernel.exit_code() != Some(*code) {
                return Err(Error::Snapshot(
                    "exited stop status disagrees with pid 1 exit code".to_string(),
                ));
            }
        }
        Some(RunStatus::Fault(_)) | Some(RunStatus::Deadlock) => {
            if state.kernel.exit_code().is_some() {
                return Err(Error::Snapshot(
                    "terminal status disagrees with pid 1 exit code".to_string(),
                ));
            }
        }
        Some(RunStatus::StepLimit) => {
            return Err(Error::Snapshot(
                "StepLimit is a run result, not a persisted terminal state".to_string(),
            ));
        }
        None => {}
    }
    Ok(())
}

impl fmt::Display for RunStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exited(code) => write!(f, "exited({code})"),
            Self::StepLimit => write!(f, "step_limit"),
            Self::Fault(fault) => write!(f, "fault({:?}, pc=0x{:x})", fault.kind, fault.pc),
            Self::Deadlock => write!(f, "deadlock"),
        }
    }
}

fn fault_from_cpu(err: &CpuError, pc_before: u64) -> Fault {
    match err {
        CpuError::IllegalInstruction { pc, .. } => Fault {
            kind: FaultKind::IllegalInstruction,
            pc: *pc,
            address: None,
            signal: HOST_SIGILL,
        },
        CpuError::UnalignedPc(pc) => Fault {
            kind: FaultKind::UnalignedPc,
            pc: *pc,
            address: Some(*pc),
            signal: HOST_SIGBUS,
        },
        CpuError::Fetch { pc, source } => Fault {
            kind: FaultKind::InstructionFetch,
            pc: *pc,
            address: Some(mem_fault_addr(source).unwrap_or(*pc)),
            signal: HOST_SIGSEGV,
        },
        CpuError::Breakpoint(pc) => Fault {
            kind: FaultKind::Breakpoint,
            pc: *pc,
            address: None,
            signal: HOST_SIGTRAP,
        },
        CpuError::Memory { addr, .. } => Fault {
            kind: FaultKind::MemoryAccess,
            pc: pc_before,
            // Linux reports the address the instruction accessed (si_addr),
            // which for a null-page store at 0x40 is 0x40, not page base 0.
            address: Some(*addr),
            signal: HOST_SIGSEGV,
        },
    }
}

fn mem_fault_addr(err: &MemError) -> Option<u64> {
    match err {
        MemError::Unmapped(addr)
        | MemError::Permission(addr)
        | MemError::InvalidAddress(addr)
        | MemError::Unaligned(addr)
        | MemError::AlreadyMapped(addr) => Some(*addr),
        _ => None,
    }
}

fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

fn seed_random(out: &mut [u8; 16], seed: u64) {
    let mut state = seed;
    for chunk in out.chunks_mut(8) {
        let word = splitmix_next(&mut state).to_le_bytes();
        chunk.copy_from_slice(&word[..chunk.len()]);
    }
}

fn splitmix_next(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

#[cfg(test)]
mod validation_tests {
    use super::*;

    const M2A: &[u8] = include_bytes!("../../../guest/fixtures/m2a.elf");
    const DEADLOCK: &[u8] = include_bytes!("../../../guest/fixtures/deadlock.elf");

    fn multi_task_state() -> MachineState {
        let mut sb = Sandbox::builder()
            .program(M2A)
            .program_name("/bin/m2a")
            .build()
            .unwrap();
        let result = sb.run_steps(20);
        assert_eq!(result.status, RunStatus::StepLimit);
        assert_eq!(sb.state.tasks.len(), 2, "step 20 has parent and child");
        sb.state
    }

    #[test]
    fn validation_accepts_live_multi_task_and_deadlocked_states() {
        assert!(validate_machine(&multi_task_state()).is_ok());
        let mut dead = Sandbox::builder().program(DEADLOCK).build().unwrap();
        assert_eq!(dead.run().status, RunStatus::Deadlock);
        assert!(validate_machine(&dead.state).is_ok());
    }

    #[test]
    fn validation_rejects_task_process_and_scheduler_inconsistencies() {
        let base = multi_task_state();

        let mut missing_task = base.clone();
        missing_task.tasks.remove(&2);
        assert!(validate_machine(&missing_task).is_err());

        let mut missing_as = base.clone();
        let asid = missing_as.tasks.get(&1).unwrap().asid;
        missing_as.address_spaces.remove(&asid);
        assert!(validate_machine(&missing_as).is_err());

        let mut extra_as = base.clone();
        let memory = extra_as.address_spaces.get(&asid).unwrap().clone();
        extra_as.address_spaces.insert(9999, memory);
        extra_as.next_asid = 10_000;
        assert!(validate_machine(&extra_as).is_err());

        let mut bad_current = base.clone();
        bad_current.scheduler.current_pid = 999;
        assert!(validate_machine(&bad_current).is_err());

        let mut bad_pid = base.clone();
        bad_pid.tasks.get_mut(&2).unwrap().pid = 3;
        assert!(validate_machine(&bad_pid).is_err());

        let mut bad_quantum = base.clone();
        bad_quantum.scheduler.quantum_used = SCHED_QUANTUM + 1;
        assert!(validate_machine(&bad_quantum).is_err());
    }

    #[test]
    fn validation_rejects_terminal_status_inconsistencies() {
        let base = multi_task_state();
        let mut step_limit = base.clone();
        step_limit.stop = Some(RunStatus::StepLimit);
        assert!(validate_machine(&step_limit).is_err());

        let mut fault_with_exit = base.clone();
        fault_with_exit.kernel.terminate_process(1, 15);
        assert_eq!(fault_with_exit.kernel.exit_code(), Some(143));
        fault_with_exit.stop = Some(RunStatus::Fault(Fault {
            kind: FaultKind::Breakpoint,
            pc: 0,
            address: None,
            signal: HOST_SIGTRAP,
        }));
        assert!(validate_machine(&fault_with_exit).is_err());
    }

    #[test]
    fn validation_rejects_zombie_processes_that_still_own_tasks() {
        let mut state = multi_task_state();
        state.kernel.terminate_process(2, 15);
        assert!(state.kernel.process(2).unwrap().is_zombie());
        // The child task was not dropped, so validation rejects the state.
        assert!(validate_machine(&state).is_err());
        state.tasks.remove(&2);
        // Once the task/asid is dropped, the zombie is consistent (pid 1 can
        // still be blocked, which validate_machine permits).
        let asid = {
            let mut orphan_asids: Vec<u64> = state
                .address_spaces
                .keys()
                .copied()
                .filter(|id| !state.tasks.values().any(|t| t.asid == *id))
                .collect();
            orphan_asids.sort_unstable();
            orphan_asids[0]
        };
        state.address_spaces.remove(&asid);
        assert!(validate_machine(&state).is_ok());
    }
}
