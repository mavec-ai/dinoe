//! Dinoe's embeddable sandbox runtime.
//!
//! A [`Sandbox`] owns a complete, deterministic Linux-ABI machine: guest
//! memory, the AArch64 CPU state, and Dinoe's user-space kernel. It is generic
//! over host capabilities: the same code runs natively (CLI, Rust embeddings)
//! and compiled to `wasm32-unknown-unknown` (the Dinoe SDK).
//!
//! Plain-data state makes two primitives exact:
//!
//! * [`Sandbox::fork`] clones a machine, so both branches continue independently.
//! * [`Sandbox::snapshot`] / [`Sandbox::restore`] serialize a machine with a
//!   versioned, checksummed envelope that is portable across hosts and WASM.

#![forbid(unsafe_code)]

use std::fmt;

use dinoe_abi::{PAGE_SIZE, PAGE_SIZE_U64};
use dinoe_cpu::{CpuError, CpuState, Step};
use dinoe_elf::{
    AT_BASE, AT_ENTRY, AT_EXECFN, AT_PAGESZ, AT_PHDR, AT_PHENT, AT_PHNUM, AT_PLATFORM, AT_RANDOM,
    ElfError, StackSpec, load_elf, load_elf_dyn, setup_stack,
};
use dinoe_kernel::Kernel;
pub use dinoe_kernel::Limits;
use dinoe_kernel::vfs::MemFs;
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
/// Guest process id (single task in M1).
pub const GUEST_PID: u64 = 1;
/// Guest user id.
pub const GUEST_UID: u64 = 1000;
/// Guest group id.
pub const GUEST_GID: u64 = 1000;

const SNAPSHOT_MAGIC: &[u8; 8] = b"DINOESNP";
const SNAPSHOT_VERSION: u16 = 3;
const SNAPSHOT_HEADER_LEN: usize = 8 + 2 + 8;

const AT_NULL: u64 = 0;
const AT_UID: u64 = 11;
const AT_EUID: u64 = 12;
const AT_GID: u64 = 13;
const AT_EGID: u64 = 14;
const AT_HWCAP: u64 = 16;
const AT_CLKTCK: u64 = 17;
const AT_SECURE: u64 = 23;

const SIGILL: i32 = 4;
const SIGTRAP: i32 = 5;
const SIGBUS: i32 = 7;
const SIGSEGV: i32 = 11;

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
    /// The guest called `exit`/`exit_group`; contains the 8-bit exit status.
    Exited(i32),
    /// The instruction budget for this call was exhausted; the sandbox is resumable.
    StepLimit,
    /// The guest faulted and cannot continue.
    Fault(Fault),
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

#[derive(Debug, Clone, Serialize, Deserialize)]
struct MachineState {
    cpu: CpuState,
    memory: GuestMemory,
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

        let mut memory = GuestMemory::new();
        let loaded = match load_elf(&mut memory, &program) {
            Ok(loaded) => loaded,
            Err(ElfError::UnsupportedType(3)) => load_elf_dyn(&mut memory, &program, PIE_BASE)?,
            Err(err) => return Err(err.into()),
        };
        let stack_base = STACK_TOP - STACK_SIZE as u64;
        if loaded.image_end > stack_base || loaded.entry >= stack_base {
            return Err(Error::ImageOverlapsStack);
        }
        if loaded.image_end > dinoe_kernel::MMAP_BASE {
            return Err(Error::ImageAboveMmapBase);
        }

        let mut entry = loaded.entry;
        let mut interpreter_base = 0u64;
        if let Some(interp_bytes) = &loaded.interp {
            let interp_path = std::str::from_utf8(interp_bytes)
                .map_err(|_| Error::Interpreter("interpreter path is not UTF-8".to_string()))?;
            let canonical = fs
                .resolve_path("/", interp_path, true)
                .map_err(|err| Error::Interpreter(format!("{interp_path}: {err}")))?;
            let size = fs
                .file_len(&canonical)
                .ok_or_else(|| Error::Interpreter(format!("{interp_path}: not a regular file")))?;
            let size = usize::try_from(size)
                .map_err(|_| Error::Interpreter(format!("{interp_path}: file too large")))?;
            let interp_data = fs
                .read_at(&canonical, 0, size)
                .ok_or_else(|| Error::Interpreter(format!("{interp_path}: unreadable")))?
                .to_vec();
            let interp = load_elf_dyn(&mut memory, &interp_data, INTERP_BASE)?;
            if interp.interp.is_some() {
                return Err(Error::Interpreter(format!(
                    "{interp_path}: interpreter itself has PT_INTERP"
                )));
            }
            if interp.image_end > stack_base || interp.entry >= stack_base {
                return Err(Error::ImageOverlapsStack);
            }
            if interp.image_end > dinoe_kernel::MMAP_BASE {
                return Err(Error::ImageAboveMmapBase);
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
        let mut random = [0u8; 16];
        seed_random(&mut random, self.seed);
        let sp = setup_stack(
            &mut memory,
            &StackSpec {
                base: stack_base,
                size: STACK_SIZE,
                argv: &argv_bytes,
                envp: &env_bytes,
                auxv: &auxv,
                random,
            },
        )?;

        if memory.page_count() > self.limits.max_guest_pages {
            return Err(Error::LimitExceeded(format!(
                "initial mappings need {} pages, limit is {}",
                memory.page_count(),
                self.limits.max_guest_pages
            )));
        }

        let mut cpu = CpuState::new(entry, sp);
        cpu.set_reg(0, 0);
        let kernel = Kernel::new(fs, self.stdin, loaded.brk_floor, self.limits, self.seed);
        Ok(Sandbox {
            state: MachineState {
                cpu,
                memory,
                kernel,
                stop: None,
            },
            step_limit: self.step_limit,
        })
    }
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

    /// Run for at most `max_steps` instructions.
    ///
    /// A step that traps does not retire and is not counted. If the sandbox
    /// has already exited or faulted, this returns that status with `steps = 0`
    /// and the accumulated output.
    pub fn run_steps(&mut self, max_steps: u64) -> RunResult {
        let mut executed = 0u64;
        while self.state.stop.is_none() && executed < max_steps {
            let pc_before = self.state.cpu.pc();
            match self.state.cpu.step(&mut self.state.memory) {
                Ok(step) => {
                    executed += 1;
                    if matches!(step, Step::Syscall) {
                        self.state
                            .kernel
                            .handle_syscall(&mut self.state.cpu, &mut self.state.memory);
                    }
                    if let Some(code) = self.state.kernel.exit_code() {
                        self.state.stop = Some(RunStatus::Exited(code));
                    }
                }
                Err(err) => {
                    self.state.stop = Some(RunStatus::Fault(fault_from_cpu(&err, pc_before)));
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

    /// The terminal status, or `None` while the sandbox can still run.
    #[must_use]
    pub fn status(&self) -> Option<&RunStatus> {
        self.state.stop.as_ref()
    }

    /// Exit status once the guest has exited.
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
        envelope
            .state
            .memory
            .validate()
            .map_err(|err| Error::Snapshot(format!("corrupt memory: {err}")))?;
        let max_pages = envelope.state.kernel.limits().max_guest_pages;
        if envelope.state.memory.page_count() > max_pages {
            return Err(Error::Snapshot(format!(
                "memory has {} pages, limit is {max_pages}",
                envelope.state.memory.page_count()
            )));
        }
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

impl fmt::Display for RunStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exited(code) => write!(f, "exited({code})"),
            Self::StepLimit => write!(f, "step_limit"),
            Self::Fault(fault) => write!(f, "fault({:?}, pc=0x{:x})", fault.kind, fault.pc),
        }
    }
}

fn fault_from_cpu(err: &CpuError, pc_before: u64) -> Fault {
    match err {
        CpuError::IllegalInstruction { pc, .. } => Fault {
            kind: FaultKind::IllegalInstruction,
            pc: *pc,
            address: None,
            signal: SIGILL,
        },
        CpuError::UnalignedPc(pc) => Fault {
            kind: FaultKind::UnalignedPc,
            pc: *pc,
            address: Some(*pc),
            signal: SIGBUS,
        },
        CpuError::Fetch { pc, source } => Fault {
            kind: FaultKind::InstructionFetch,
            pc: *pc,
            address: Some(mem_fault_addr(source).unwrap_or(*pc)),
            signal: SIGSEGV,
        },
        CpuError::Breakpoint(pc) => Fault {
            kind: FaultKind::Breakpoint,
            pc: *pc,
            address: None,
            signal: SIGTRAP,
        },
        CpuError::Memory { addr, .. } => Fault {
            kind: FaultKind::MemoryAccess,
            pc: pc_before,
            // Linux reports the address the instruction accessed (si_addr),
            // which for a null-page store at 0x40 is 0x40, not page base 0.
            address: Some(*addr),
            signal: SIGSEGV,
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
    let mut state = seed ^ 0xa076_1d64_78bd_642f;
    for chunk in out.chunks_mut(8) {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        chunk.copy_from_slice(&z.to_le_bytes()[..chunk.len()]);
    }
}

// Compile-time guard: the guest page size and stack constants must agree.
const _: () = assert!(STACK_SIZE.is_multiple_of(PAGE_SIZE));
const _: () = assert!(STACK_TOP.is_multiple_of(PAGE_SIZE_U64));
const _: () = assert!(STACK_TOP <= dinoe_kernel::MMAP_BASE);
const _: () = assert!(STACK_TOP - STACK_SIZE as u64 > 0);
