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

mod fsimage;

pub use fsimage::{FilesystemImage, MAX_ENCODED_FILESYSTEM_BYTES};

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};

use dinoe_abi::PAGE_SIZE_U64;
use dinoe_abi::errno::Errno;
use dinoe_cpu::{CpuError, CpuState, Step};
use dinoe_elf::{
    AT_BASE, AT_ENTRY, AT_EXECFN, AT_PAGESZ, AT_PHDR, AT_PHENT, AT_PHNUM, AT_PLATFORM, AT_RANDOM,
    ElfError, StackSpec, load_elf_bounded, load_elf_dyn_bounded, setup_stack,
};
pub use dinoe_kernel::Limits;
pub use dinoe_kernel::credentials::{Credentials, MAX_SUPPLEMENTARY_GROUPS};
use dinoe_kernel::credentials::{MAY_EXEC, may_access};
use dinoe_kernel::epoll::{
    EPOLL_EVENT_BITS, EPOLLEXCLUSIVE, EPOLLEXCLUSIVE_ALLOWED, EPOLLONESHOT, MAX_EPOLL_INTERESTS,
};
use dinoe_kernel::eventfd::EVENTFD_MAX_COUNTER;
pub use dinoe_kernel::net::{
    AcceptedConnection, NET_LISTEN_MAX_BACKLOG, NET_MAX_MESSAGE_BYTES, NET_MAX_PENDING_REQUESTS,
    NET_MAX_POLICY_ENTRIES, NET_STREAM_BUFFER_BYTES, NET_TIMEOUT_BYTES, NET_UDP_MAX_LEARNED_PEERS,
    NET_UDP_MAX_PAYLOAD_V4, NET_UDP_MAX_PAYLOAD_V6, NET_UDP_QUEUE_BYTES, NET_UDP_QUEUE_PACKETS,
    NetDomain, NetError, NetIp, NetSocket, NetSocketKind, NetState, NetworkAddressError,
    NetworkCompletion, NetworkDirection, NetworkEndpoint, NetworkPolicy, NetworkPolicyError,
    NetworkProtocol, NetworkRequest, NetworkRule, PendingAccept, UdpDatagram, UdpOutbound,
};
use dinoe_kernel::pipe::PIPE_BUFFER_BYTES;
use dinoe_kernel::process::{
    NSIG, Process, SIGBUS, SIGILL, SIGKILL, SIGSEGV, SIGSTOP, SIGTRAP, UNBLOCKABLE_MASK,
};
use dinoe_kernel::procfs::is_proc_path;
pub use dinoe_kernel::vfs::{DeviceId, FileKind, NodeMeta, Timestamp};
use dinoe_kernel::vfs::{FsError, MemFs, NodeInfo};
use dinoe_kernel::{
    BlockReason, CloneOutcome, DEFAULT_MEMFD_EXE, ExecMetadata, ExecRequest, ExitStatus, FdEntry,
    Kernel, MAX_OPEN_FDS, MAX_POLL_FDS, ProcessInit, ProcessStatus, SCHED_QUANTUM, SignalDelivery,
    SyscallOutcome, VmRegion,
};
pub use dinoe_kernel::{
    NetCodecError, decode_completion, decode_requests, encode_completion, encode_requests,
};
use dinoe_mem::{GuestMemory, MemError, SharedBacking};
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
static NEXT_SANDBOX_INSTANCE_ID: AtomicU64 = AtomicU64::new(1);

fn next_sandbox_instance_id() -> u64 {
    NEXT_SANDBOX_INSTANCE_ID.fetch_add(1, Ordering::Relaxed)
}

pub const DEFAULT_STEP_LIMIT: u64 = 10_000_000;
/// Initial guest process id.
pub const GUEST_PID: u64 = 1;
/// Guest user id.
pub const GUEST_UID: u64 = 1000;
/// Guest group id.
pub const GUEST_GID: u64 = 1000;

/// Snapshot blob magic bytes (`DINOESNP`).
pub const SNAPSHOT_MAGIC: &[u8; 8] = b"DINOESNP";
/// Snapshot wire-format version (v17).
pub const SNAPSHOT_VERSION: u16 = 17;
/// Snapshot header length: magic (8) + version (2) + payload FNV-1a checksum (8).
pub const SNAPSHOT_HEADER_LEN: usize = 8 + 2 + 8;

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
    /// A filesystem image blob is malformed, truncated, or from another version.
    #[error("invalid filesystem image: {0}")]
    FilesystemImage(String),
    /// A snapshot blob is malformed, truncated, or from another version.
    #[error("invalid snapshot: {0}")]
    Snapshot(String),
    /// A network transport completion or protocol payload was invalid.
    #[error("network error: {0}")]
    Network(String),
    /// The sandbox cannot be branched/forked in its current state.
    #[error("sandbox fork error: {0}")]
    Fork(String),
    /// A host-attached terminal session operation failed.
    #[error("terminal session error: {0}")]
    Terminal(String),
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
    /// Every live task is blocked on host-mediated network I/O (or a poll
    /// waiting on a network socket) and pending host requests can make
    /// progress. The sandbox is resumable after completions/deadlines.
    NetworkWait,
    /// Every live task is blocked and at least one waiter depends on the
    /// host-attached terminal (input/output buffer space). The sandbox is
    /// resumable after host terminal input/drain/resize/close-input calls.
    PtyWait,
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

enum SelectOutcome {
    Runnable,
    NetworkWait,
    PtyWait,
    Stopped,
}

/// One runnable guest thread/task. Threads in a process share one address
/// space id (`asid`); fork creates a new address space.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Task {
    tid: u64,
    asid: u64,
    cpu: CpuState,
}

/// Persistent round-robin scheduler state.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct SchedulerState {
    current_tid: u64,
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
    files: Vec<(String, Vec<u8>, Option<u32>)>,
    dirs: Vec<(String, Option<u32>)>,
    devices: Vec<(String, u32, u32, Option<u32>)>,
    symlinks: Vec<(String, String)>,
    filesystem_image: Option<FilesystemImage>,
    credentials: Credentials,
    seed: u64,
    limits: Limits,
    step_limit: u64,
    network_policy: NetworkPolicy,
    tty: Option<(u16, u16)>,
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
            devices: Vec::new(),
            symlinks: Vec::new(),
            filesystem_image: None,
            credentials: Credentials::default(),
            seed: DEFAULT_SEED,
            limits: Limits::default(),
            step_limit: DEFAULT_STEP_LIMIT,
            network_policy: NetworkPolicy::new(),
            tty: None,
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

    /// Attach a host-controlled pseudo-terminal to the initial process
    /// (fds 0/1/2 plus controlling terminal) with the given window size.
    #[must_use]
    pub fn attach_tty(mut self, rows: u16, cols: u16) -> Self {
        self.tty = Some((rows, cols));
        self
    }

    /// Preload a file into the sandbox filesystem with default mode `0644`
    /// (parents are created).
    #[must_use]
    pub fn file(mut self, path: impl Into<String>, data: impl Into<Vec<u8>>) -> Self {
        self.files.push((path.into(), data.into(), None));
        self
    }

    /// Preload a file with explicit permission/special bits (`mode <= 07777`).
    #[must_use]
    pub fn file_with_mode(
        mut self,
        path: impl Into<String>,
        data: impl Into<Vec<u8>>,
        mode: u32,
    ) -> Self {
        self.files.push((path.into(), data.into(), Some(mode)));
        self
    }

    /// Preload an empty directory into the sandbox filesystem with default
    /// mode `0755` (parents are created). Existing directories are left
    /// untouched.
    #[must_use]
    pub fn dir(mut self, path: impl Into<String>) -> Self {
        self.dirs.push((path.into(), None));
        self
    }

    /// Preload a directory with explicit permission/special bits
    /// (`mode <= 07777`).
    #[must_use]
    pub fn dir_with_mode(mut self, path: impl Into<String>, mode: u32) -> Self {
        self.dirs.push((path.into(), Some(mode)));
        self
    }

    /// Preload a character device at `path` with default mode `0666`.
    #[must_use]
    pub fn char_device(mut self, path: impl Into<String>, major: u32, minor: u32) -> Self {
        self.devices.push((path.into(), major, minor, None));
        self
    }

    /// Preload a character device at `path` with explicit permission/special
    /// bits (`mode <= 07777`).
    #[must_use]
    pub fn char_device_with_mode(
        mut self,
        path: impl Into<String>,
        major: u32,
        minor: u32,
        mode: u32,
    ) -> Self {
        self.devices.push((path.into(), major, minor, Some(mode)));
        self
    }

    /// Set the initial guest credentials. All real/effective/saved/filesystem
    /// IDs come from `credentials`; supplementary groups are bounded by
    /// [`MAX_SUPPLEMENTARY_GROUPS`].
    #[must_use]
    pub fn credentials(mut self, credentials: Credentials) -> Self {
        self.credentials = credentials;
        self
    }

    /// Set the initial guest user ID (real, effective, saved and filesystem).
    #[must_use]
    pub fn uid(mut self, uid: u32) -> Self {
        self.credentials.uid = uid;
        self.credentials.euid = uid;
        self.credentials.suid = uid;
        self.credentials.fsuid = uid;
        self
    }

    /// Set the initial guest group ID (real, effective, saved and filesystem).
    #[must_use]
    pub fn gid(mut self, gid: u32) -> Self {
        self.credentials.gid = gid;
        self.credentials.egid = gid;
        self.credentials.sgid = gid;
        self.credentials.fsgid = gid;
        self
    }

    /// Set the initial supplementary group list.
    #[must_use]
    pub fn groups(mut self, groups: impl IntoIterator<Item = u32>) -> Self {
        self.credentials.groups = groups.into_iter().collect();
        self
    }

    /// Preload a symbolic link into the sandbox filesystem (parents are
    /// created). The target is interpreted inside the sandbox root.
    #[must_use]
    pub fn symlink(mut self, path: impl Into<String>, target: impl Into<String>) -> Self {
        self.symlinks.push((path.into(), target.into()));
        self
    }

    /// Preload a guest filesystem image (for example from
    /// [`Sandbox::filesystem_image`] or the control plane). Individual
    /// `file`/`dir`/`symlink` preloads are applied on top of the image.
    #[must_use]
    pub fn filesystem_image(mut self, image: FilesystemImage) -> Self {
        self.filesystem_image = Some(image);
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

    /// Set the explicit default-deny network egress policy for host-mediated
    /// AF_INET/AF_INET6 TCP client sockets.
    ///
    /// The default is an empty deny-all policy. See [`NetworkPolicy`].
    #[must_use]
    pub fn network_policy(mut self, policy: NetworkPolicy) -> Self {
        self.network_policy = policy;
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
        let mut credentials = self.credentials;
        credentials.groups.sort_unstable();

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

        if credentials.groups.len() > MAX_SUPPLEMENTARY_GROUPS {
            return Err(Error::InvalidArgument(format!(
                "supplementary group count exceeds maximum of {MAX_SUPPLEMENTARY_GROUPS}"
            )));
        }
        if credentials.groups.contains(&u32::MAX) {
            return Err(Error::InvalidArgument(
                "supplementary group IDs must be between 0 and 4294967294".to_string(),
            ));
        }
        for (path, _, mode) in &self.files {
            if let Some(mode) = mode {
                if *mode > 0o7777 {
                    return Err(Error::InvalidArgument(format!(
                        "file mode for {path} must be at most 07777"
                    )));
                }
            }
        }
        for (path, mode) in &self.dirs {
            if let Some(mode) = mode {
                if *mode > 0o7777 {
                    return Err(Error::InvalidArgument(format!(
                        "directory mode for {path} must be at most 07777"
                    )));
                }
            }
        }
        for (path, major, minor, mode) in &self.devices {
            if DeviceId::new(*major, *minor).is_none() {
                return Err(Error::InvalidArgument(format!(
                    "character device for {path}: major {major} / minor {minor} out of range"
                )));
            }
            if let Some(mode) = mode {
                if *mode > 0o7777 {
                    return Err(Error::InvalidArgument(format!(
                        "character device mode for {path} must be at most 07777"
                    )));
                }
            }
        }
        let had_image = self.filesystem_image.is_some();
        let mut fs = match self.filesystem_image {
            Some(image) => image.into_memfs(),
            None => MemFs::new(),
        };
        for (path, data, mode) in &self.files {
            match mode {
                Some(mode) => {
                    let mut meta = NodeMeta::file_default();
                    meta.mode = *mode;
                    fs.add_file_with_meta(path, data, meta)
                        .map_err(|err| Error::Filesystem(format!("{path}: {err}")))?;
                }
                None => fs
                    .add_file(path, data)
                    .map_err(|err| Error::Filesystem(format!("{path}: {err}")))?,
            }
        }
        for (path, mode) in &self.dirs {
            match mode {
                Some(mode) => {
                    let mut meta = NodeMeta::dir_default();
                    meta.mode = *mode;
                    fs.add_dir_with_meta(path, meta)
                        .map_err(|err| Error::Filesystem(format!("{path}: {err}")))?;
                }
                None => fs
                    .add_dir(path)
                    .map_err(|err| Error::Filesystem(format!("{path}: {err}")))?,
            }
        }
        for (path, major, minor, mode) in &self.devices {
            let device = DeviceId::new(*major, *minor).ok_or_else(|| {
                Error::InvalidArgument(format!(
                    "character device for {path}: major {major} / minor {minor} out of range"
                ))
            })?;
            match mode {
                Some(mode) => {
                    let mut meta = NodeMeta::char_default();
                    meta.mode = *mode;
                    fs.add_char_device_with_meta(path, device, meta)
                        .map_err(|err| Error::Filesystem(format!("{path}: {err}")))?;
                }
                None => fs
                    .add_char_device_with_meta(path, device, NodeMeta::char_default())
                    .map_err(|err| Error::Filesystem(format!("{path}: {err}")))?,
            }
        }
        for (path, target) in &self.symlinks {
            fs.add_symlink(path, target)
                .map_err(|err| Error::Filesystem(format!("{path}: {err}")))?;
        }
        if !had_image {
            fs.add_default_devices();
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
        if fs.max_file_size() > self.limits.max_file_bytes {
            return Err(Error::LimitExceeded(
                "preloaded files exceed max_file_bytes".to_string(),
            ));
        }
        if self.limits.max_processes == 0 {
            return Err(Error::LimitExceeded(
                "max_processes must be at least 1".to_string(),
            ));
        }
        if self.limits.max_threads == 0 {
            return Err(Error::LimitExceeded(
                "max_threads must be at least 1".to_string(),
            ));
        }

        let mut random = [0u8; 16];
        seed_random(&mut random, self.seed);
        let image = load_image(
            &fs,
            &program,
            &LoadSpec {
                argv: &argv_bytes,
                envp: &env_bytes,
                random,
                max_pages: self.limits.max_guest_pages,
                auxv_credentials: &credentials,
                interp_permissions: None,
            },
        )
        .map_err(|failure| failure.error)?;
        if image.memory.page_count() > self.limits.max_guest_pages {
            return Err(Error::LimitExceeded(format!(
                "initial mappings need {} pages, limit is {}",
                image.memory.page_count(),
                self.limits.max_guest_pages
            )));
        }

        let initial_exe = if self.program_name.starts_with('/') {
            fs.resolve_path("/", &self.program_name, true)
                .ok()
                .filter(|canonical| {
                    !is_proc_path(canonical)
                        && fs
                            .node_info(canonical)
                            .is_some_and(|info| info.kind == FileKind::File)
                })
                .unwrap_or_else(|| DEFAULT_MEMFD_EXE.to_string())
        } else {
            DEFAULT_MEMFD_EXE.to_string()
        };
        let vm_regions = vm_regions_from_memory(&image.memory);
        let mut tasks = BTreeMap::new();
        tasks.insert(
            GUEST_PID,
            Task {
                tid: GUEST_PID,
                asid: 1,
                cpu: image.cpu,
            },
        );
        let mut address_spaces = BTreeMap::new();
        address_spaces.insert(1, image.memory);
        let mut kernel = Kernel::new_with_initial(
            fs,
            self.stdin,
            image.brk_floor,
            self.limits,
            self.seed,
            credentials,
            ProcessInit {
                exe_path: Some(initial_exe),
                argv: &argv_bytes,
                envp: &env_bytes,
                vm_regions,
            },
        );
        kernel
            .set_network_policy(self.network_policy)
            .map_err(Error::InvalidArgument)?;
        if let Some((rows, cols)) = self.tty {
            kernel
                .attach_host_tty(rows, cols)
                .map_err(|errno| match errno {
                    dinoe_abi::errno::Errno::NFile | dinoe_abi::errno::Errno::NoSpc => {
                        Error::LimitExceeded(
                            "cannot attach host terminal within limits".to_string(),
                        )
                    }
                    other => {
                        Error::InvalidArgument(format!("cannot attach host terminal: {other:?}"))
                    }
                })?;
        }
        Ok(Sandbox {
            state: MachineState {
                tasks,
                address_spaces,
                next_asid: 2,
                scheduler: SchedulerState {
                    current_tid: GUEST_PID,
                    quantum_used: 0,
                },
                kernel,
                stop: None,
            },
            step_limit: self.step_limit,
            shared_synced_generation: 0,
            instance_id: next_sandbox_instance_id(),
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
struct LoadSpec<'a> {
    argv: &'a [Vec<u8>],
    envp: &'a [Vec<u8>],
    random: [u8; 16],
    max_pages: usize,
    auxv_credentials: &'a Credentials,
    interp_permissions: Option<&'a Credentials>,
}

fn load_image(fs: &MemFs, program: &[u8], spec: &LoadSpec<'_>) -> Result<LoadedImage, LoadFailure> {
    let argv = spec.argv;
    let envp = spec.envp;
    let random = spec.random;
    let max_pages = spec.max_pages;
    let auxv_credentials = spec.auxv_credentials;
    let interp_permissions = spec.interp_permissions;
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
        let canonical = if let Some(permissions) = interp_permissions {
            let (canonical, info) =
                resolve_executable_path(fs, interp_path, permissions).map_err(|errno| {
                    LoadFailure::interpreter(format!("{interp_path}: {errno}"), errno)
                })?;
            if info.kind != FileKind::File {
                return Err(LoadFailure::interpreter(
                    format!("{interp_path}: not a regular file"),
                    Errno::Acces,
                ));
            }
            canonical
        } else {
            fs.resolve_path("/", interp_path, true).map_err(|err| {
                let exec_errno = match err {
                    FsError::SymlinkLoop => Errno::Loop,
                    FsError::NotDir => Errno::NotDir,
                    FsError::Access => Errno::Acces,
                    _ => Errno::NoEnt,
                };
                LoadFailure::interpreter(format!("{interp_path}: {err}"), exec_errno)
            })?
        };
        if is_proc_path(&canonical) {
            return Err(LoadFailure::interpreter(
                format!("{interp_path}: hidden /proc interpreter"),
                Errno::Acces,
            ));
        }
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
        (AT_UID, u64::from(auxv_credentials.uid)),
        (AT_EUID, u64::from(auxv_credentials.euid)),
        (AT_GID, u64::from(auxv_credentials.gid)),
        (AT_EGID, u64::from(auxv_credentials.egid)),
        (AT_HWCAP, 0),
        (AT_CLKTCK, 100),
        (AT_SECURE, u64::from(auxv_credentials.is_secure())),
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

fn exec_fs_errno(err: FsError) -> Errno {
    match err {
        FsError::Access => Errno::Acces,
        FsError::SymlinkLoop => Errno::Loop,
        FsError::NotDir => Errno::NotDir,
        FsError::NameTooLong => Errno::NameTooLong,
        _ => Errno::NoEnt,
    }
}

/// Resolve an interpreter/program path from the guest root with traversal
/// search-permission checks and verify execute permission on the final inode.
fn resolve_executable_path(
    fs: &MemFs,
    path: &str,
    credentials: &Credentials,
) -> Result<(String, NodeInfo), Errno> {
    let context = credentials.effective_access();
    let canonical = fs
        .resolve_path_with("/", path, true, |info| {
            if may_access(info, &context, MAY_EXEC) {
                Ok(())
            } else {
                Err(FsError::Access)
            }
        })
        .map_err(exec_fs_errno)?;
    if is_proc_path(&canonical) {
        return Err(Errno::Acces);
    }
    let info = fs.node_info(&canonical).ok_or(Errno::NoEnt)?;
    if info.kind != FileKind::File {
        return Err(Errno::Acces);
    }
    if !may_access(&info, &context, MAY_EXEC) {
        return Err(Errno::Acces);
    }
    Ok((canonical, info))
}

/// Prepare an `execve` program: read the file, handle a `#!` interpreter line
/// if present, enforce execute permission on the shebang interpreter, and
/// return the ELF bytes, adjusted argv, and the final executed inode metadata
/// (script bits are ignored; the interpreter's bits apply).
struct PreparedProgram {
    program: Vec<u8>,
    argv: Vec<Vec<u8>>,
    exe_path: String,
    target: NodeInfo,
}

fn prepare_exec_program(
    fs: &MemFs,
    req: &ExecRequest,
    credentials: &Credentials,
) -> Result<PreparedProgram, Errno> {
    if is_proc_path(&req.path) {
        return Err(Errno::Acces);
    }
    let bytes = read_guest_file(fs, &req.path)?;
    if !bytes.starts_with(b"#!") {
        let info = fs.node_info(&req.path).ok_or(Errno::NoEnt)?;
        return Ok(PreparedProgram {
            program: bytes,
            argv: req.argv.clone(),
            exe_path: req.path.clone(),
            target: info,
        });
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
    let (interp_path, interp_info) = resolve_executable_path(fs, interp, credentials)?;
    let interp_bytes = read_guest_file(fs, &interp_path)?;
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
    Ok(PreparedProgram {
        program: interp_bytes,
        argv: new_argv,
        exe_path: interp_path,
        target: interp_info,
    })
}

fn vm_regions_from_memory(memory: &GuestMemory) -> Vec<VmRegion> {
    let stack_base = STACK_TOP - STACK_SIZE as u64;
    let mut out = Vec::new();
    for (start, end, prot, shared) in memory.regions() {
        let name = if !shared && start >= stack_base && end <= STACK_TOP {
            "[stack]".to_string()
        } else {
            String::new()
        };
        out.push(VmRegion {
            start,
            end,
            prot,
            offset: 0,
            name,
            shared,
            file_inode: None,
            may_write: true,
        });
    }
    out
}

fn total_mapped_pages(address_spaces: &BTreeMap<u64, GuestMemory>) -> usize {
    address_spaces.values().map(GuestMemory::page_count).sum()
}

fn is_runnable(kernel: &Kernel, tasks: &BTreeMap<u64, Task>, tid: u64) -> bool {
    if !tasks.contains_key(&tid) {
        return false;
    }
    let Some(thread) = kernel.thread(tid) else {
        return false;
    };
    let Some(process) = kernel.process(thread.tgid) else {
        return false;
    };
    !process.is_zombie() && (thread.blocked.is_none() || kernel.has_deliverable_signal(tid))
}

/// A resumable, forkable, snapshotable Dinoe sandbox.
///
/// `Sandbox` is intentionally not `Clone`: use [`Sandbox::fork`] which rejects
/// live network state that cannot be branched faithfully.
#[derive(Debug)]
pub struct Sandbox {
    state: MachineState,
    step_limit: u64,
    /// Last `Kernel::fs_generation` whose file contents are reflected in all
    /// shared mapping pages (not serialized; restore initializes it from the
    /// restored kernel generation).
    shared_synced_generation: u64,
    /// Host-side instance identity used to bind stateful host helpers (such as
    /// a `NetworkPump`) to a single sandbox. Never serialized or guest-visible.
    instance_id: u64,
}

impl Sandbox {
    /// Start a new builder.
    #[must_use]
    pub fn builder() -> SandboxBuilder {
        SandboxBuilder::new()
    }

    /// Process-unique host-side identity for this sandbox instance.
    ///
    /// Forks and restores receive fresh identities. This value is host runtime
    /// metadata only: it is never guest-visible, serialized, or part of
    /// deterministic execution, and exists so host helpers such as network
    /// pumps can fail closed if accidentally reused across two sandboxes.
    #[must_use]
    pub fn instance_id(&self) -> u64 {
        self.instance_id
    }

    /// Flush dirty shared pages across all address spaces and, when requested
    /// and the kernel filesystem generation changed, refresh clean file-backed
    /// shared pages. Deterministic plain-data reconciliation.
    fn reconcile_shared(&mut self, writer_tid: Option<u64>, refresh_if_fs_changed: bool) {
        let previous_generation = self.shared_synced_generation;
        let MachineState {
            address_spaces,
            kernel,
            ..
        } = &mut self.state;
        let refresh_requested =
            refresh_if_fs_changed && kernel.fs_generation() != previous_generation;
        if !refresh_requested
            && !address_spaces
                .values()
                .any(GuestMemory::has_dirty_shared_pages)
        {
            return;
        }
        if !address_spaces.values().any(GuestMemory::has_shared_pages) {
            self.shared_synced_generation = kernel.fs_generation();
            return;
        }
        let mut by_key: BTreeMap<(SharedBacking, u64), Vec<(u64, u64)>> = BTreeMap::new();
        let mut dirty_keys: BTreeSet<(SharedBacking, u64)> = BTreeSet::new();
        for (&asid, mem) in address_spaces.iter() {
            for (addr, meta) in mem.shared_entries() {
                by_key
                    .entry((meta.backing, meta.offset))
                    .or_default()
                    .push((asid, addr));
                if meta.dirty {
                    dirty_keys.insert((meta.backing, meta.offset));
                }
            }
        }
        for key in dirty_keys {
            let Some(places) = by_key.get(&key) else {
                continue;
            };
            let mut data: Option<Vec<u8>> = None;
            for &(asid, addr) in places {
                let Some(mem) = address_spaces.get(&asid) else {
                    continue;
                };
                if mem.shared_page_at(addr).is_some_and(|meta| meta.dirty) {
                    data = mem.shared_page_copy(addr);
                    if data.is_some() {
                        break;
                    }
                }
            }
            let Some(data) = data else {
                continue;
            };
            let new_backing = match key.0 {
                SharedBacking::File {
                    inode,
                    detached: false,
                } => {
                    if kernel.shared_file_page_write(inode, key.1, &data, writer_tid) {
                        key.0
                    } else {
                        SharedBacking::File {
                            inode,
                            detached: true,
                        }
                    }
                }
                other => other,
            };
            for &(asid, addr) in places {
                if let Some(mem) = address_spaces.get_mut(&asid) {
                    let _ = mem.refresh_shared_page(addr, &data, new_backing);
                }
            }
        }
        if refresh_requested {
            let mut refresh: BTreeMap<(u64, u64), Vec<(u64, u64)>> = BTreeMap::new();
            for (&asid, mem) in address_spaces.iter() {
                for (addr, meta) in mem.shared_entries() {
                    if let SharedBacking::File {
                        inode,
                        detached: false,
                    } = meta.backing
                    {
                        refresh
                            .entry((inode, meta.offset))
                            .or_default()
                            .push((asid, addr));
                    }
                }
            }
            for ((inode, offset), places) in refresh {
                if let Some(data) = kernel.shared_file_page_read(inode, offset) {
                    let backing = SharedBacking::File {
                        inode,
                        detached: false,
                    };
                    for &(asid, addr) in &places {
                        if let Some(mem) = address_spaces.get_mut(&asid) {
                            let _ = mem.refresh_shared_page(addr, &data, backing);
                        }
                    }
                } else {
                    let mut data: Option<Vec<u8>> = None;
                    for &(asid, addr) in &places {
                        if let Some(mem) = address_spaces.get(&asid) {
                            if let Some(copy) = mem.shared_page_copy(addr) {
                                data = Some(copy);
                                break;
                            }
                        }
                    }
                    if let Some(data) = data {
                        let backing = SharedBacking::File {
                            inode,
                            detached: true,
                        };
                        for &(asid, addr) in &places {
                            if let Some(mem) = address_spaces.get_mut(&asid) {
                                let _ = mem.refresh_shared_page(addr, &data, backing);
                            }
                        }
                    }
                }
            }
        }
        let generation = kernel.fs_generation();
        self.shared_synced_generation = generation;
    }

    /// Run with the builder's step budget.
    pub fn run(&mut self) -> RunResult {
        self.run_steps(self.step_limit)
    }

    /// Run for at most `max_steps` retired guest instructions.
    ///
    /// Blocking syscalls are retried when their wakeup condition holds without
    /// consuming another instruction. A fault that terminates pid 1's process,
    /// a pid-1 process exit, or a deterministic deadlock sets the terminal
    /// status; other processes' exits remain zombies for `wait4`.
    pub fn run_steps(&mut self, max_steps: u64) -> RunResult {
        let mut executed = 0u64;
        let mut network_wait = false;
        let mut pty_wait = false;
        while self.state.stop.is_none() && executed < max_steps {
            match self.select_task() {
                SelectOutcome::Runnable => {}
                SelectOutcome::NetworkWait => {
                    network_wait = true;
                    break;
                }
                SelectOutcome::PtyWait => {
                    pty_wait = true;
                    break;
                }
                SelectOutcome::Stopped => break,
            }
            let tid = self.state.scheduler.current_tid;
            if !self.state.tasks.contains_key(&tid) {
                self.state.scheduler.current_tid = 0;
                continue;
            }

            // A previously blocked syscall that has been woken is completed
            // before delivering a pending signal (PC is still at the `svc`);
            // this avoids entering a handler with an unfinished retry. This
            // does not retire a new instruction. A still-blocked thread is not
            // eligible here, so a pending signal interrupts it via the path
            // below with -EINTR and an advanced PC.
            if self.state.kernel.take_syscall_retry(tid) {
                let total_pages = total_mapped_pages(&self.state.address_spaces);
                let outcome = {
                    let MachineState {
                        tasks,
                        address_spaces,
                        kernel,
                        ..
                    } = &mut self.state;
                    let Some(task) = tasks.get_mut(&tid) else {
                        continue;
                    };
                    let Some(mem) = address_spaces.get_mut(&task.asid) else {
                        continue;
                    };
                    kernel.service_syscall(tid, &mut task.cpu, mem, total_pages)
                };
                self.reconcile_shared(Some(tid), true);
                self.handle_syscall_outcome(tid, outcome);
                self.reconcile_shared(Some(tid), true);
                if self.state.stop.is_some() {
                    break;
                }
                continue;
            }

            // Deliver at most one deliverable signal to the current task
            // before it executes a user instruction.
            if self.state.kernel.has_deliverable_signal(tid) {
                let delivery = {
                    let MachineState {
                        tasks,
                        address_spaces,
                        kernel,
                        ..
                    } = &mut self.state;
                    let Some(task) = tasks.get_mut(&tid) else {
                        continue;
                    };
                    let Some(mem) = address_spaces.get_mut(&task.asid) else {
                        continue;
                    };
                    kernel.deliver_pending_signal(tid, &mut task.cpu, mem)
                };
                if delivery == SignalDelivery::Terminated {
                    self.retire_missing_tasks();
                }
                self.reconcile_shared(Some(tid), false);
                if let Some(code) = self.state.kernel.exit_code() {
                    self.state.stop = Some(RunStatus::Exited(code));
                    break;
                }
                continue;
            }

            // Hot interpreter loop: when the current thread has no pending
            // CPU timers (the only event source that can become deliverable
            // during pure instruction execution) and no shared mappings require
            // per-instruction cross-address-space reconciliation, run a bounded
            // batch of instructions up to the remaining scheduler
            // quantum/step budget. Signals, syscall retries, deadlines and task
            // switches still get checked at every batch boundary, and shared
            // mappings are reconciled before any boundary/fault/syscall.
            let batch_allowed = self.state.scheduler.quantum_used < SCHED_QUANTUM
                && !self.state.kernel.thread_has_active_cpu_timers(tid)
                && !self
                    .state
                    .address_spaces
                    .values()
                    .any(GuestMemory::has_shared_pages);
            let (step_result, pc_before, retired) = {
                let MachineState {
                    tasks,
                    address_spaces,
                    scheduler,
                    ..
                } = &mut self.state;
                let Some(task) = tasks.get_mut(&tid) else {
                    continue;
                };
                let Some(mem) = address_spaces.get_mut(&task.asid) else {
                    continue;
                };
                let limit = if batch_allowed {
                    (max_steps - executed)
                        .min(u64::from(
                            SCHED_QUANTUM.saturating_sub(scheduler.quantum_used),
                        ))
                        .max(1)
                } else {
                    1
                };
                let mut retired = 0u64;
                'steps: loop {
                    let pc_before = task.cpu.pc();
                    match task.cpu.step(mem) {
                        Ok(Step::Continue) => {
                            retired += 1;
                            if retired >= limit {
                                break 'steps (Ok(Step::Continue), pc_before, retired);
                            }
                        }
                        Ok(Step::Syscall) => {
                            retired += 1;
                            break 'steps (Ok(Step::Syscall), pc_before, retired);
                        }
                        Err(err) => {
                            break 'steps (Err(err), pc_before, retired);
                        }
                    }
                }
            };
            if retired > 0 {
                executed += retired;
                let retired_u32 = u32::try_from(retired).unwrap_or(u32::MAX);
                self.state.scheduler.quantum_used = self
                    .state
                    .scheduler
                    .quantum_used
                    .saturating_add(retired_u32);
                self.state.kernel.account_guest_instructions(tid, retired);
                self.reconcile_shared(Some(tid), true);
            }
            match step_result {
                Ok(Step::Continue) => {}
                Ok(Step::Syscall) => {
                    let total_pages = total_mapped_pages(&self.state.address_spaces);
                    let outcome = {
                        let MachineState {
                            tasks,
                            address_spaces,
                            kernel,
                            ..
                        } = &mut self.state;
                        let Some(task) = tasks.get_mut(&tid) else {
                            continue;
                        };
                        let Some(mem) = address_spaces.get_mut(&task.asid) else {
                            continue;
                        };
                        kernel.service_syscall(tid, &mut task.cpu, mem, total_pages)
                    };
                    self.reconcile_shared(Some(tid), true);
                    self.handle_syscall_outcome(tid, outcome);
                    self.reconcile_shared(Some(tid), true);
                }
                Err(err) => {
                    self.handle_cpu_fault(tid, pc_before, err);
                    self.reconcile_shared(Some(tid), true);
                    if self.state.stop.is_some() {
                        break;
                    }
                    continue;
                }
            }
            if let Some(code) = self.state.kernel.exit_code() {
                self.state.stop = Some(RunStatus::Exited(code));
                break;
            }
        }
        let status = self.state.stop.clone().unwrap_or(if network_wait {
            RunStatus::NetworkWait
        } else if pty_wait {
            RunStatus::PtyWait
        } else {
            RunStatus::StepLimit
        });
        RunResult {
            status,
            steps: executed,
            stdout: self.state.kernel.stdout().to_vec(),
            stderr: self.state.kernel.stderr().to_vec(),
            unsupported_syscalls: self.state.kernel.unsupported_syscalls(),
        }
    }

    fn select_task(&mut self) -> SelectOutcome {
        let mut tids: Option<Vec<u64>> = None;
        loop {
            self.state.kernel.poll_wakeups();
            let current = self.state.scheduler.current_tid;
            if current != 0
                && self.state.scheduler.quantum_used < SCHED_QUANTUM
                && is_runnable(&self.state.kernel, &self.state.tasks, current)
            {
                return SelectOutcome::Runnable;
            }
            if tids.is_none() {
                let list: Vec<u64> = self.state.tasks.keys().copied().collect();
                if list.is_empty() {
                    self.state.stop = Some(
                        self.state
                            .kernel
                            .exit_code()
                            .map_or(RunStatus::Deadlock, RunStatus::Exited),
                    );
                    return SelectOutcome::Stopped;
                }
                tids = Some(list);
            }
            let list = tids.as_deref().unwrap_or(&[]);
            let next = list
                .iter()
                .copied()
                .find(|tid| {
                    *tid > current && is_runnable(&self.state.kernel, &self.state.tasks, *tid)
                })
                .or_else(|| {
                    list.iter()
                        .copied()
                        .find(|tid| is_runnable(&self.state.kernel, &self.state.tasks, *tid))
                });
            if let Some(tid) = next {
                let reschedule = tid != current
                    || self.state.scheduler.quantum_used >= SCHED_QUANTUM
                    || current == 0;
                if reschedule {
                    self.state.scheduler.quantum_used = 0;
                    // Context switch/preemption boundary: clear every task's
                    // local exclusive monitor so LL/SC cannot span a switch
                    // while another task writes shared memory.
                    for task in self.state.tasks.values_mut() {
                        task.cpu.clear_exclusive();
                    }
                }
                self.state.scheduler.current_tid = tid;
                return SelectOutcome::Runnable;
            }
            if self.state.kernel.has_network_waiter()
                && self.state.kernel.pending_network_request_count() > 0
            {
                return SelectOutcome::NetworkWait;
            }
            if self.state.kernel.has_host_pty_waiter() {
                // Host terminal input is external; still advance any virtual
                // deadline/timer first so timers do not starve behind a
                // host-attached terminal wait.
                if self.state.kernel.advance_next_deadline() {
                    continue;
                }
                return SelectOutcome::PtyWait;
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
            return SelectOutcome::Stopped;
        }
    }

    fn drop_task(&mut self, tid: u64) {
        let Some(task) = self.state.tasks.remove(&tid) else {
            return;
        };
        let asid = task.asid;
        if !self.state.tasks.values().any(|task| task.asid == asid) {
            self.state.address_spaces.remove(&asid);
        }
        if self.state.scheduler.current_tid == tid {
            self.state.scheduler.current_tid = 0;
            self.state.scheduler.quantum_used = 0;
        }
    }

    /// Drop core tasks whose kernel threads no longer exist (thread exit,
    /// exit_group/fatal group termination, or execve sibling teardown).
    fn retire_missing_tasks(&mut self) {
        let missing: Vec<u64> = self
            .state
            .tasks
            .keys()
            .copied()
            .filter(|tid| self.state.kernel.thread(*tid).is_none())
            .collect();
        for tid in missing {
            self.drop_task(tid);
        }
    }

    fn handle_syscall_outcome(&mut self, tid: u64, outcome: SyscallOutcome) {
        match outcome {
            SyscallOutcome::Completed | SyscallOutcome::Blocked | SyscallOutcome::Sigreturn => {}
            SyscallOutcome::Clone(outcome) => self.materialize_clone(tid, outcome),
            SyscallOutcome::Execve(req) => {
                self.handle_execve(tid, req);
                self.retire_missing_tasks();
            }
            SyscallOutcome::Exited => {
                self.retire_missing_tasks();
                if let Some(code) = self.state.kernel.exit_code() {
                    self.state.stop = Some(RunStatus::Exited(code));
                }
            }
        }
    }

    fn materialize_clone(&mut self, parent_tid: u64, outcome: CloneOutcome) {
        let Some(parent) = self.state.tasks.get(&parent_tid) else {
            self.state.kernel.abort_clone_child(&outcome);
            return;
        };
        let parent_asid = parent.asid;
        let mut child_cpu = parent.cpu.clone();
        // Clone/fork semantics clear the local exclusive monitor for both
        // parent and child; a child must never inherit the parent's LDXR
        // reservation.
        child_cpu.clear_exclusive();
        if let Some(parent_task) = self.state.tasks.get_mut(&parent_tid) {
            parent_task.cpu.clear_exclusive();
        }
        child_cpu.set_reg(0, 0);
        if let Some(stack) = outcome.child_stack {
            child_cpu.set_sp(stack);
        }
        if let Some(tls) = outcome.child_tls {
            child_cpu.set_tls(tls);
        }
        if outcome.shared_vm {
            let write_ok = match outcome.child_set_tid {
                Some(addr) => self
                    .state
                    .address_spaces
                    .get_mut(&parent_asid)
                    .is_some_and(|mem| mem.write_u32(addr, outcome.child_tid as u32).is_ok()),
                None => true,
            };
            if !write_ok {
                self.state.kernel.abort_clone_child(&outcome);
                return;
            }
            self.state.tasks.insert(
                outcome.child_tid,
                Task {
                    tid: outcome.child_tid,
                    asid: parent_asid,
                    cpu: child_cpu,
                },
            );
            return;
        }
        let Some(parent_mem) = self.state.address_spaces.get(&parent_asid) else {
            self.state.kernel.abort_clone_child(&outcome);
            return;
        };
        let mut child_mem = parent_mem.clone();
        if let Some(addr) = outcome.child_set_tid {
            if child_mem.write_u32(addr, outcome.child_tid as u32).is_err() {
                self.state.kernel.abort_clone_child(&outcome);
                return;
            }
        }
        let start_asid = self.state.next_asid;
        let mut new_asid = start_asid;
        loop {
            if new_asid != 0 && !self.state.address_spaces.contains_key(&new_asid) {
                break;
            }
            new_asid = new_asid.wrapping_add(1);
            if new_asid == start_asid {
                self.state.kernel.abort_clone_child(&outcome);
                return;
            }
        }
        self.state.next_asid = new_asid.wrapping_add(1);
        self.state.address_spaces.insert(new_asid, child_mem);
        self.state.tasks.insert(
            outcome.child_tid,
            Task {
                tid: outcome.child_tid,
                asid: new_asid,
                cpu: child_cpu,
            },
        );
    }

    fn fail_execve(&mut self, tid: u64, errno: Errno) {
        let MachineState { tasks, kernel, .. } = &mut self.state;
        if let Some(task) = tasks.get_mut(&tid) {
            kernel.execve_failed(tid, &mut task.cpu, errno);
        }
    }

    fn handle_execve(&mut self, tid: u64, req: ExecRequest) {
        let max_pages = self.state.kernel.limits().max_guest_pages;
        let Some(current_credentials) = self.state.kernel.thread_credentials(tid).cloned() else {
            self.fail_execve(tid, Errno::Srch);
            return;
        };
        let prepared = {
            let fs = self.state.kernel.fs();
            prepare_exec_program(fs, &req, &current_credentials)
        };
        let PreparedProgram {
            program,
            argv,
            exe_path,
            target,
        } = match prepared {
            Ok(prepared) => prepared,
            Err(errno) => {
                self.fail_execve(tid, errno);
                return;
            }
        };
        let next_credentials = current_credentials.exec_transition(&target);
        let Some(old_asid) = self.state.tasks.get(&tid).map(|task| task.asid) else {
            return;
        };
        let old_pages = self
            .state
            .address_spaces
            .get(&old_asid)
            .map_or(0, GuestMemory::page_count);
        let total_pages = total_mapped_pages(&self.state.address_spaces);
        let other_pages = total_pages.saturating_sub(old_pages);
        let page_budget = max_pages.saturating_sub(other_pages);
        let rng_before = self.state.kernel.random_state();
        let random = self.state.kernel.next_random_16();
        let load_result = {
            let fs = self.state.kernel.fs();
            load_image(
                fs,
                &program,
                &LoadSpec {
                    argv: &argv,
                    envp: &req.envp,
                    random,
                    max_pages: page_budget,
                    auxv_credentials: &next_credentials,
                    interp_permissions: Some(&current_credentials),
                },
            )
        };
        let loaded = match load_result {
            Ok(loaded) => loaded,
            Err(failure) => {
                self.state.kernel.restore_random_state(rng_before);
                self.fail_execve(tid, failure.exec_errno);
                return;
            }
        };
        if other_pages.saturating_add(loaded.memory.page_count()) > max_pages {
            self.state.kernel.restore_random_state(rng_before);
            self.fail_execve(tid, Errno::NoMem);
            return;
        }
        let metadata = ExecMetadata {
            exe_path,
            argv,
            envp: req.envp.clone(),
            vm_regions: vm_regions_from_memory(&loaded.memory),
        };
        let commit = {
            let MachineState {
                address_spaces,
                kernel,
                ..
            } = &mut self.state;
            match address_spaces.get_mut(&old_asid) {
                Some(mem) => kernel.on_exec_success_with_metadata(
                    tid,
                    loaded.brk_floor,
                    mem,
                    Some(next_credentials),
                    metadata,
                ),
                None => Err(Errno::Srch),
            }
        };
        let new_tid = match commit {
            Ok(new_tid) => new_tid,
            Err(errno) => {
                self.state.kernel.restore_random_state(rng_before);
                self.fail_execve(tid, errno);
                return;
            }
        };
        let loaded_cpu = loaded.cpu;
        let loaded_mem = loaded.memory;
        if new_tid != tid {
            let Some(mut task) = self.state.tasks.remove(&tid) else {
                return;
            };
            task.tid = new_tid;
            task.cpu = loaded_cpu;
            self.state.address_spaces.insert(task.asid, loaded_mem);
            self.state.tasks.insert(new_tid, task);
            if self.state.scheduler.current_tid == tid {
                self.state.scheduler.current_tid = new_tid;
            }
        } else if let Some(task) = self.state.tasks.get_mut(&tid) {
            task.cpu = loaded_cpu;
            self.state.address_spaces.insert(old_asid, loaded_mem);
        }
    }

    fn handle_cpu_fault(&mut self, tid: u64, pc_before: u64, err: CpuError) {
        let sig = match err {
            CpuError::IllegalInstruction { .. } => SIGILL,
            CpuError::UnalignedPc(_) => SIGBUS,
            CpuError::Fetch { .. } => SIGSEGV,
            CpuError::Memory { .. } => SIGSEGV,
            CpuError::Breakpoint(_) => SIGTRAP,
        };
        let is_init_group = self
            .state
            .kernel
            .thread(tid)
            .is_some_and(|thread| thread.tgid == GUEST_PID);
        let has_handler = self.state.kernel.has_signal_handler(tid, sig);
        if is_init_group && !has_handler {
            self.state.stop = Some(RunStatus::Fault(fault_from_cpu(&err, pc_before)));
            return;
        }
        if let Some(task) = self.state.tasks.get_mut(&tid) {
            task.cpu.set_pc(pc_before);
        }
        let handled = {
            let MachineState {
                tasks,
                address_spaces,
                kernel,
                ..
            } = &mut self.state;
            let Some(task) = tasks.get_mut(&tid) else {
                return;
            };
            let Some(mem) = address_spaces.get_mut(&task.asid) else {
                return;
            };
            kernel.deliver_fault_signal(tid, sig, &mut task.cpu, mem)
        };
        if !handled {
            self.retire_missing_tasks();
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
    ///
    /// # Errors
    ///
    /// Returns [`Error::Fork`] when the sandbox has live host-mediated network
    /// state (active/pending network sockets or requests), because a host TCP
    /// connection cannot be cloned faithfully.
    pub fn fork(&self) -> Result<Sandbox, Error> {
        self.state
            .kernel
            .validate_network_snapshotable()
            .map_err(|message| Error::Fork(format!("live network state: {message}")))?;
        let mut state = self.state.clone();
        // A cloned machine gets its own cleared local exclusive monitors so a
        // reservation in the parent can never authorize a child's STXR.
        for task in state.tasks.values_mut() {
            task.cpu.clear_exclusive();
        }
        Ok(Sandbox {
            state,
            step_limit: self.step_limit,
            shared_synced_generation: self.shared_synced_generation,
            instance_id: next_sandbox_instance_id(),
        })
    }

    /// Number of pending host network requests.
    #[must_use]
    pub fn pending_network_count(&self) -> usize {
        self.state.kernel.pending_network_request_count()
    }

    /// Pending host transport requests in deterministic request-id order.
    #[must_use]
    pub fn pending_network_requests(&self) -> Vec<NetworkRequest> {
        self.state.kernel.pending_network_requests()
    }

    /// Apply one host transport completion to the machine.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Network`] for malformed/unknown future completions.
    /// Stale completions for requests already cancelled by close are ignored.
    pub fn complete_network_request(&mut self, completion: NetworkCompletion) -> Result<(), Error> {
        self.state
            .kernel
            .complete_network_request(completion)
            .map(|_| ())
            .map_err(Error::Network)
    }

    /// Encode all pending network requests with the deterministic binary codec.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Network`] if a request cannot be encoded or bounds are
    /// exceeded.
    pub fn pending_network_bytes(&self) -> Result<Vec<u8>, Error> {
        let requests = self.pending_network_requests();
        encode_requests(&requests).map_err(|err| Error::Network(err.to_string()))
    }

    /// Decode and apply one binary completion blob from a host transport.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Network`] for malformed or invalid completions.
    pub fn complete_network_bytes(&mut self, bytes: &[u8]) -> Result<(), Error> {
        let completion = decode_completion(bytes).map_err(|err| Error::Network(err.to_string()))?;
        self.complete_network_request(completion)
    }

    /// Earliest pending virtual-clock wakeup deadline, if any.
    #[must_use]
    pub fn next_wait_deadline_ns(&self) -> Option<u64> {
        self.state.kernel.next_wake_deadline_ns()
    }

    /// Current deterministic virtual monotonic clock in nanoseconds.
    #[must_use]
    pub fn virtual_time_ns(&self) -> u64 {
        self.state.kernel.virtual_clock_ns()
    }

    /// Advance the virtual clock to the earliest pending wakeup deadline.
    /// Returns true if a deadline existed.
    pub fn expire_next_deadline(&mut self) -> bool {
        self.state.kernel.advance_next_deadline()
    }

    /// Export the guest filesystem as a reusable image. Ephemeral devpts
    /// device nodes for live PTYs are stripped so persisted images stay clean.
    #[must_use]
    pub fn filesystem_image(&self) -> FilesystemImage {
        let mut fs = self.state.kernel.fs().clone();
        fs.strip_devpts_nodes();
        FilesystemImage::from_memfs(fs)
    }

    fn tty_errno(err: dinoe_abi::errno::Errno) -> Error {
        Error::Terminal(format!("{err:?}"))
    }

    /// Instruction budget used by [`Sandbox::run`] for this sandbox.
    #[must_use]
    pub fn step_limit(&self) -> u64 {
        self.step_limit
    }

    /// Credentials of the guest init process (PID 1), including the leader
    /// credentials retained if it has exited.
    #[must_use]
    pub fn init_credentials(&self) -> Option<Credentials> {
        self.state.kernel.process_credentials(GUEST_PID)
    }

    /// True when this sandbox has a host-attached terminal session.
    #[must_use]
    pub fn has_tty(&self) -> bool {
        self.state.kernel.has_host_tty()
    }

    /// Feed bytes to the host-attached terminal master input. Returns the
    /// number of bytes accepted (a bounded prefix; `0` means the input buffer
    /// is currently full and no byte was consumed).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Terminal`] when no terminal is attached or its input
    /// was closed/peer hung up.
    pub fn write_tty(&mut self, bytes: &[u8]) -> Result<usize, Error> {
        self.state
            .kernel
            .host_tty_write(bytes)
            .map_err(Self::tty_errno)
    }

    /// Close host terminal input (stdin EOF): pending canonical input is
    /// delivered and subsequent slave reads observe EOF once drained.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Terminal`] when no terminal is attached.
    pub fn close_tty_input(&mut self) -> Result<(), Error> {
        self.state
            .kernel
            .host_tty_close_input()
            .map_err(Self::tty_errno)
    }

    /// Drain at most `max` pending output bytes from the host-attached
    /// terminal master. Returns an empty vector when no terminal is attached
    /// or no output is pending.
    #[must_use]
    pub fn read_tty_output(&mut self, max: usize) -> Vec<u8> {
        if max == 0 {
            return Vec::new();
        }
        let cap = max.min(64 * 1024);
        self.state
            .kernel
            .host_tty_drain_output(cap)
            .unwrap_or_default()
    }

    /// Drain all pending output bytes from the host-attached terminal master.
    /// Returns an empty vector when no terminal is attached or no output is
    /// pending.
    #[must_use]
    pub fn drain_tty_output(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let chunk = self.read_tty_output(64 * 1024);
            if chunk.is_empty() {
                break;
            }
            out.extend_from_slice(&chunk);
        }
        out
    }

    /// Pending output bytes readable from the host-attached terminal.
    #[must_use]
    pub fn tty_output_pending(&self) -> usize {
        self.state.kernel.host_tty_output_pending()
    }

    /// Resize the host-attached terminal; raises `SIGWINCH` to its foreground
    /// process group when the window size changes.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Terminal`] when no terminal is attached.
    pub fn resize_tty(&mut self, rows: u16, cols: u16) -> Result<(), Error> {
        self.state
            .kernel
            .host_tty_resize(rows, cols)
            .map_err(Self::tty_errno)
    }

    /// Serialize the machine into a versioned, checksummed snapshot blob.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Snapshot`] if serialization fails.
    pub fn snapshot(&self) -> Result<Vec<u8>, Error> {
        self.state
            .kernel
            .validate_network_snapshotable()
            .map_err(Error::Snapshot)?;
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
        // Host-only VMA may_write metadata is not serialized. Reconstruct it
        // for regions that cannot be read-only shared file mappings; restored
        // shared file mappings stay conservatively read-only for mprotect
        // upgrades unless currently writable.
        envelope.state.kernel.normalize_restored_vm_regions();
        validate_machine(&envelope.state)?;
        // Normalize a machine that exited right before the snapshot was taken.
        if let Some(code) = envelope.state.kernel.exit_code() {
            if envelope.state.stop.is_none() {
                envelope.state.stop = Some(RunStatus::Exited(code));
            }
        }
        let shared_synced_generation = envelope.state.kernel.fs_generation();
        Ok(Sandbox {
            state: envelope.state,
            step_limit: envelope.step_limit,
            shared_synced_generation,
            instance_id: next_sandbox_instance_id(),
        })
    }
}

fn is_canonical_guest_path(path: &str) -> bool {
    path.starts_with('/')
        && path.len() <= dinoe_kernel::PATH_MAX
        && !path.contains('\0')
        && MemFs::normalize("/", path) == path
}

fn vm_regions_match_memory(regions: &[VmRegion], memory: &GuestMemory) -> bool {
    let mut coalesced: Vec<(u64, u64, dinoe_mem::Prot, bool)> = Vec::new();
    for region in regions {
        if let Some(last) = coalesced.last_mut() {
            if last.1 == region.start && last.2 == region.prot && last.3 == region.shared {
                last.1 = region.end;
                continue;
            }
        }
        coalesced.push((region.start, region.end, region.prot, region.shared));
    }
    coalesced == memory.regions()
}

fn validate_shared_alias_consistency(
    address_spaces: &BTreeMap<u64, GuestMemory>,
) -> Result<(), Error> {
    let mut seen: BTreeMap<(SharedBacking, u64), Vec<u8>> = BTreeMap::new();
    let mut anon_layout: BTreeMap<u64, i128> = BTreeMap::new();
    for memory in address_spaces.values() {
        for (addr, meta) in memory.shared_entries() {
            let Some(data) = memory.shared_page_copy(addr) else {
                return Err(Error::Snapshot(format!(
                    "shared page at 0x{addr:x} is missing data"
                )));
            };
            if let SharedBacking::Anonymous { id } = meta.backing {
                let relation = i128::from(meta.offset) - i128::from(addr);
                match anon_layout.get(&id) {
                    Some(&expected) if expected != relation => {
                        return Err(Error::Snapshot(format!(
                            "anonymous shared backing {id} has inconsistent address/offset layout"
                        )));
                    }
                    Some(_) => {}
                    None => {
                        anon_layout.insert(id, relation);
                    }
                }
            }
            let key = (meta.backing, meta.offset);
            if let Some(existing) = seen.get(&key) {
                if existing != &data {
                    return Err(Error::Snapshot(format!(
                        "shared mappings for backing offset 0x{:x} disagree",
                        meta.offset
                    )));
                }
            } else {
                seen.insert(key, data);
            }
        }
    }
    Ok(())
}

fn validate_shared_pages(
    proc: &Process,
    memory: &GuestMemory,
    kernel: &Kernel,
) -> Result<(), Error> {
    let fs = kernel.fs();
    let next_anon = kernel.next_anon_shared_id();
    if next_anon == 0 {
        return Err(Error::Snapshot(
            "kernel next anonymous shared id is zero".to_string(),
        ));
    }
    let next_inode = fs.next_inode();
    for region in &proc.vm_regions {
        if let Some(inode) = region.file_inode {
            if inode == 0 || inode >= next_inode {
                return Err(Error::Snapshot(format!(
                    "process {} VM region at 0x{:x} has invalid file inode {inode}",
                    proc.pid, region.start
                )));
            }
        }
        let file_backed = region.is_file_backed();
        let mut expected_file_offset = region.offset;
        let mut anon_backing: Option<u64> = None;
        let mut expected_anon_offset: Option<u64> = None;
        let mut page = region.start;
        while page < region.end {
            let meta = memory.shared_page_at(page);
            if !region.shared {
                if meta.is_some() {
                    return Err(Error::Snapshot(format!(
                        "process {} private VM region at 0x{page:x} has shared page metadata",
                        proc.pid
                    )));
                }
            } else {
                let Some(meta) = meta else {
                    return Err(Error::Snapshot(format!(
                        "process {} shared VM region at 0x{page:x} lacks shared page metadata",
                        proc.pid
                    )));
                };
                if !meta.offset.is_multiple_of(dinoe_abi::PAGE_SIZE_U64) {
                    return Err(Error::Snapshot(format!(
                        "process {} shared page at 0x{page:x} has unaligned offset",
                        proc.pid
                    )));
                }
                match meta.backing {
                    SharedBacking::File { inode, detached } => {
                        if !file_backed {
                            return Err(Error::Snapshot(format!(
                                "process {} anonymous VM region at 0x{page:x} has file backing",
                                proc.pid
                            )));
                        }
                        if meta.offset != expected_file_offset {
                            return Err(Error::Snapshot(format!(
                                "process {} shared file page at 0x{page:x} has offset {}, expected {}",
                                proc.pid, meta.offset, expected_file_offset
                            )));
                        }
                        let info = fs.inode_info(inode);
                        match (detached, info) {
                            (true, None) => {
                                if inode == 0 || inode >= next_inode {
                                    return Err(Error::Snapshot(format!(
                                        "process {} invalid detached shared mapping inode {inode}",
                                        proc.pid
                                    )));
                                }
                            }
                            (true, Some(_)) => {
                                return Err(Error::Snapshot(format!(
                                    "process {} detached shared mapping inode {inode} still exists",
                                    proc.pid
                                )));
                            }
                            (false, Some(info)) if info.kind == FileKind::File => {}
                            (false, _) => {
                                return Err(Error::Snapshot(format!(
                                    "process {} shared mapping references missing or non-file inode {inode}",
                                    proc.pid
                                )));
                            }
                        }
                        if region.file_inode != Some(inode) {
                            return Err(Error::Snapshot(format!(
                                "process {} shared file page at 0x{page:x} backing inode {inode} does not match VM region inode",
                                proc.pid
                            )));
                        }
                    }
                    SharedBacking::Anonymous { id } => {
                        if file_backed {
                            return Err(Error::Snapshot(format!(
                                "process {} file-backed VM region at 0x{page:x} has anonymous backing",
                                proc.pid
                            )));
                        }
                        if id == 0 || id >= next_anon {
                            return Err(Error::Snapshot(format!(
                                "process {} shared page at 0x{page:x} has invalid anonymous backing {id}",
                                proc.pid
                            )));
                        }
                        if let Some(existing) = anon_backing {
                            if existing != id {
                                return Err(Error::Snapshot(format!(
                                    "process {} shared anonymous VM region at 0x{page:x} mixes backings",
                                    proc.pid
                                )));
                            }
                        } else {
                            anon_backing = Some(id);
                        }
                        if let Some(expected) = expected_anon_offset {
                            if meta.offset != expected {
                                return Err(Error::Snapshot(format!(
                                    "process {} shared anonymous page at 0x{page:x} has non-contiguous offset",
                                    proc.pid
                                )));
                            }
                        }
                        expected_anon_offset = Some(
                            meta.offset
                                .checked_add(dinoe_abi::PAGE_SIZE_U64)
                                .ok_or_else(|| {
                                    Error::Snapshot("shared anonymous offset overflow".to_string())
                                })?,
                        );
                    }
                }
            }
            expected_file_offset = expected_file_offset
                .checked_add(dinoe_abi::PAGE_SIZE_U64)
                .ok_or_else(|| Error::Snapshot("VM region offset overflow".to_string()))?;
            page = page
                .checked_add(dinoe_abi::PAGE_SIZE_U64)
                .ok_or_else(|| Error::Snapshot("VM region page overflow".to_string()))?;
        }
    }
    Ok(())
}

fn validate_machine(state: &MachineState) -> Result<(), Error> {
    let limits = state.kernel.limits();
    let fs = state.kernel.fs();
    if state.kernel.next_anon_shared_id() == 0 {
        return Err(Error::Snapshot(
            "kernel next anonymous shared id is zero".to_string(),
        ));
    }
    fs.validate()
        .map_err(|message| Error::Snapshot(format!("corrupt filesystem: {message}")))?;
    if fs.total_bytes() > limits.max_fs_bytes {
        return Err(Error::Snapshot(format!(
            "filesystem stores {} bytes, limit is {}",
            fs.total_bytes(),
            limits.max_fs_bytes
        )));
    }
    if fs.entry_count() > limits.max_files {
        return Err(Error::Snapshot(format!(
            "filesystem has {} entries, limit is {}",
            fs.entry_count(),
            limits.max_files
        )));
    }
    if fs.max_file_size() > limits.max_file_bytes {
        return Err(Error::Snapshot(format!(
            "filesystem file size {} exceeds limit {}",
            fs.max_file_size(),
            limits.max_file_bytes
        )));
    }
    state
        .kernel
        .validate_tid_allocator()
        .map_err(Error::Snapshot)?;
    state
        .kernel
        .validate_socket_state()
        .map_err(Error::Snapshot)?;
    state
        .kernel
        .validate_network_state()
        .map_err(Error::Snapshot)?;
    state
        .kernel
        .validate_network_snapshotable()
        .map_err(Error::Snapshot)?;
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
    validate_shared_alias_consistency(&state.address_spaces)?;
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
    let mut group_asids: BTreeMap<u64, u64> = BTreeMap::new();
    let mut asid_groups: BTreeMap<u64, u64> = BTreeMap::new();
    for (&tid, task) in &state.tasks {
        if tid == 0 || task.tid != tid {
            return Err(Error::Snapshot(format!("corrupt task tid {tid}")));
        }
        if !state.address_spaces.contains_key(&task.asid) {
            return Err(Error::Snapshot(format!(
                "task {tid} references missing address space {}",
                task.asid
            )));
        }
        let Some(thread) = state.kernel.thread(tid) else {
            return Err(Error::Snapshot(format!(
                "task {tid} has no live kernel thread"
            )));
        };
        match state.kernel.process(thread.tgid) {
            Some(process) if !process.is_zombie() => {}
            _ => {
                return Err(Error::Snapshot(format!(
                    "task {tid} has no live kernel process"
                )));
            }
        }
        if let Some(previous) = group_asids.insert(thread.tgid, task.asid) {
            if previous != task.asid {
                return Err(Error::Snapshot(format!(
                    "process {} threads reference different address spaces",
                    thread.tgid
                )));
            }
        }
        if let Some(previous) = asid_groups.insert(task.asid, thread.tgid) {
            if previous != thread.tgid {
                return Err(Error::Snapshot(format!(
                    "address space {} is shared by processes {previous} and {}",
                    task.asid, thread.tgid
                )));
            }
        }
        live_tasks.insert(tid);
    }
    if state.scheduler.current_tid != 0 && !state.tasks.contains_key(&state.scheduler.current_tid) {
        return Err(Error::Snapshot(
            "scheduler current tid is not a live task".to_string(),
        ));
    }

    if state.kernel.process_count() > limits.max_processes {
        return Err(Error::Snapshot(format!(
            "process count {} exceeds max_processes {}",
            state.kernel.process_count(),
            limits.max_processes
        )));
    }
    if state.kernel.thread_count() > limits.max_threads {
        return Err(Error::Snapshot(format!(
            "thread count {} exceeds max_threads {}",
            state.kernel.thread_count(),
            limits.max_threads
        )));
    }
    for tid in state.kernel.tids() {
        let Some(thread) = state.kernel.thread(tid) else {
            return Err(Error::Snapshot(format!(
                "kernel thread {tid} is missing during credential validation"
            )));
        };
        if !thread.credentials.is_valid() {
            return Err(Error::Snapshot(format!(
                "thread {tid} has invalid credentials (supplementary groups exceed limit)"
            )));
        }
    }
    let pids = state.kernel.pids();
    if pids.len() != state.kernel.process_count() {
        return Err(Error::Snapshot(
            "kernel process table contains duplicate or missing pids".to_string(),
        ));
    }
    let tids = state.kernel.tids();
    if tids.len() != state.kernel.thread_count() {
        return Err(Error::Snapshot(
            "kernel thread table contains duplicate or missing tids".to_string(),
        ));
    }
    let active_tid = state.kernel.active_tid();
    if active_tid != 0 && state.kernel.thread(active_tid).is_none() {
        return Err(Error::Snapshot(
            "kernel active tid is not a live thread".to_string(),
        ));
    }
    for tid in &tids {
        if !live_tasks.contains(tid) {
            return Err(Error::Snapshot(format!(
                "live kernel thread {tid} has no core task"
            )));
        }
    }

    let pipes = state.kernel.pipes();
    let eventfds = state.kernel.eventfds();
    let epolls = state.kernel.epolls();
    let sockets = state.kernel.sockets();
    state
        .kernel
        .validate_timer_state()
        .map_err(Error::Snapshot)?;
    if pipes.len() > limits.max_pipes {
        return Err(Error::Snapshot(format!(
            "pipe count {} exceeds max_pipes {}",
            pipes.len(),
            limits.max_pipes
        )));
    }
    if eventfds.len() > limits.max_eventfds {
        return Err(Error::Snapshot(format!(
            "eventfd count {} exceeds max_eventfds {}",
            eventfds.len(),
            limits.max_eventfds
        )));
    }
    if epolls.len() > limits.max_epolls {
        return Err(Error::Snapshot(format!(
            "epoll count {} exceeds max_epolls {}",
            epolls.len(),
            limits.max_epolls
        )));
    }
    let ptys = state.kernel.ptys();
    if ptys.len() > limits.max_ptys {
        return Err(Error::Snapshot(format!(
            "pty count {} exceeds max_ptys {}",
            ptys.len(),
            limits.max_ptys
        )));
    }
    if state.kernel.next_pty_id() > dinoe_kernel::PTY_MAX_ID {
        return Err(Error::Snapshot(
            "next pty id is outside the representable range".to_string(),
        ));
    }
    let mut live_sids: BTreeSet<u64> = BTreeSet::new();
    let mut live_pgrps: BTreeSet<(u64, u64)> = BTreeSet::new();
    for pid in &pids {
        if let Some(process) = state.kernel.process(*pid) {
            if !process.is_zombie() {
                live_sids.insert(process.sid);
                live_pgrps.insert((process.pgid, process.sid));
            }
        }
    }
    let mut host_ptys = 0usize;
    for (&id, pty) in ptys {
        if id > dinoe_kernel::PTY_MAX_ID || !pty.is_valid() {
            return Err(Error::Snapshot(format!(
                "pty {id} has invalid or unbounded state"
            )));
        }
        if pty.host_attached {
            host_ptys += 1;
        }
        if let Some(session) = pty.session {
            if !live_sids.contains(&session) {
                return Err(Error::Snapshot(format!(
                    "pty {id} is attached to missing session {session}"
                )));
            }
            if let Some(pgrp) = pty.fg_pgrp {
                if !live_pgrps.contains(&(pgrp, session)) {
                    return Err(Error::Snapshot(format!(
                        "pty {id} has missing foreground group {pgrp} in session {session}"
                    )));
                }
            }
        } else if pty.fg_pgrp.is_some() {
            return Err(Error::Snapshot(format!(
                "pty {id} has a foreground group without a session"
            )));
        }
        let node = fs.node_info(&dinoe_kernel::pty::pts_path(id));
        let valid_node = node.is_some_and(|info| {
            info.kind == FileKind::CharDevice
                && info.device.is_some_and(|device| {
                    device.major == dinoe_kernel::PTY_PTS_MAJOR && u64::from(device.minor) == id
                })
        });
        if !valid_node {
            return Err(Error::Snapshot(format!(
                "pty {id} has no matching /dev/pts/{id} device node"
            )));
        }
    }
    match fs.node_info("/dev/pts") {
        Some(info) if info.kind == FileKind::Dir => {
            let entries = fs
                .list_dir("/dev/pts")
                .ok_or_else(|| Error::Snapshot("cannot list /dev/pts".to_string()))?;
            let mut seen = BTreeSet::new();
            for (name, kind) in entries {
                let id = name.parse::<u64>().ok().filter(|id| id.to_string() == name);
                if let Some(id) = id {
                    if ptys.contains_key(&id) && kind == FileKind::CharDevice && seen.insert(id) {
                        continue;
                    }
                }
                return Err(Error::Snapshot(format!(
                    "unexpected /dev/pts entry {name:?}"
                )));
            }
            if seen.len() != ptys.len() {
                return Err(Error::Snapshot(
                    "live pty table and /dev/pts nodes disagree".to_string(),
                ));
            }
        }
        None if ptys.is_empty() => {}
        _ => {
            return Err(Error::Snapshot(
                "live pty state requires a real /dev/pts directory".to_string(),
            ));
        }
    }
    if host_ptys > 1 {
        return Err(Error::Snapshot(
            "more than one host-attached terminal exists".to_string(),
        ));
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
    }
    for (&id, eventfd) in eventfds {
        if eventfd.counter > EVENTFD_MAX_COUNTER {
            return Err(Error::Snapshot(format!(
                "eventfd {id} counter exceeds maximum"
            )));
        }
        if eventfd.refs == 0 {
            return Err(Error::Snapshot(format!(
                "eventfd {id} has no live references"
            )));
        }
    }
    for (&id, epoll) in epolls {
        if epoll.refs == 0 {
            return Err(Error::Snapshot(format!(
                "epoll {id} has no live references"
            )));
        }
        if epoll.interests.len() > MAX_EPOLL_INTERESTS {
            return Err(Error::Snapshot(format!(
                "epoll {id} holds too many interests"
            )));
        }
        if epoll
            .last_fd
            .is_some_and(|fd| !epoll.interests.contains_key(&fd))
        {
            return Err(Error::Snapshot(format!(
                "epoll {id} round-robin cursor references a missing interest"
            )));
        }
        for (fd, interest) in &epoll.interests {
            if *fd as usize >= MAX_OPEN_FDS {
                return Err(Error::Snapshot(format!(
                    "epoll {id} interest {fd} is out of descriptor range"
                )));
            }
            if interest.events & !dinoe_kernel::epoll::EPOLL_VALID_MASK != 0 {
                return Err(Error::Snapshot(format!(
                    "epoll {id} interest {fd} has invalid event mask"
                )));
            }
            if (interest.events & EPOLLEXCLUSIVE != 0) != interest.exclusive {
                return Err(Error::Snapshot(format!(
                    "epoll {id} interest {fd} has inconsistent exclusive flag"
                )));
            }
            if interest.exclusive && interest.events & !EPOLLEXCLUSIVE_ALLOWED != 0 {
                return Err(Error::Snapshot(format!(
                    "epoll {id} interest {fd} has invalid EPOLLEXCLUSIVE flags"
                )));
            }
            if !interest.armed && interest.events & EPOLLONESHOT == 0 {
                return Err(Error::Snapshot(format!(
                    "epoll {id} interest {fd} is disarmed without EPOLLONESHOT"
                )));
            }
            if interest.last_ready & !EPOLL_EVENT_BITS != 0 {
                return Err(Error::Snapshot(format!(
                    "epoll {id} interest {fd} has invalid readiness state"
                )));
            }
        }
    }

    let mut read_refs: BTreeMap<u64, u32> = BTreeMap::new();
    let mut write_refs: BTreeMap<u64, u32> = BTreeMap::new();
    let mut eventfd_refs: BTreeMap<u64, u32> = BTreeMap::new();
    let mut epoll_refs: BTreeMap<u64, u32> = BTreeMap::new();
    let mut pty_master_refs: BTreeMap<u64, u32> = BTreeMap::new();
    let mut pty_slave_refs: BTreeMap<u64, u32> = BTreeMap::new();
    let mut thread_refs_by_tgid: BTreeMap<u64, usize> = BTreeMap::new();
    for &tid in &tids {
        let Some(thread) = state.kernel.thread(tid) else {
            return Err(Error::Snapshot(format!("missing kernel thread {tid}")));
        };
        if thread.tid != tid {
            return Err(Error::Snapshot(format!("corrupt thread tid {tid}")));
        }
        if state
            .kernel
            .process(thread.tgid)
            .is_none_or(|p| p.is_zombie())
        {
            return Err(Error::Snapshot(format!(
                "thread {tid} references missing or zombie process {}",
                thread.tgid
            )));
        }
        *thread_refs_by_tgid.entry(thread.tgid).or_insert(0) += 1;
        if thread.blocked.is_some() && !thread.retry_syscall {
            return Err(Error::Snapshot(format!(
                "thread {tid} is blocked without a pending syscall retry"
            )));
        }
        if thread.retry_timed_out && thread.futex_woken {
            return Err(Error::Snapshot(format!(
                "thread {tid} has conflicting syscall retry flags"
            )));
        }
        if (thread.retry_timed_out || thread.futex_woken)
            && (thread.blocked.is_some() || !thread.retry_syscall)
        {
            return Err(Error::Snapshot(format!(
                "thread {tid} has stale syscall retry flags"
            )));
        }
        if thread.signal.blocked & UNBLOCKABLE_MASK != 0 {
            return Err(Error::Snapshot(format!(
                "thread {tid} blocks an unblockable signal"
            )));
        }
        if let Some(blocked) = &thread.blocked {
            match blocked {
                BlockReason::Wait4 { .. } | BlockReason::SignalSuspend { .. } => {
                    if let BlockReason::SignalSuspend { old_mask } = blocked {
                        if old_mask & UNBLOCKABLE_MASK != 0 {
                            return Err(Error::Snapshot(format!(
                                "thread {tid} has unblockable signals in a suspend mask"
                            )));
                        }
                    }
                }
                BlockReason::PipeRead { pipe } => {
                    if !pipes.contains_key(pipe) {
                        return Err(Error::Snapshot(format!(
                            "thread {tid} blocks on missing pipe {pipe}"
                        )));
                    }
                    *read_refs.entry(*pipe).or_insert(0) += 1;
                }
                BlockReason::PipeWrite { pipe, needed } => {
                    if !pipes.contains_key(pipe) || *needed == 0 || *needed > PIPE_BUFFER_BYTES {
                        return Err(Error::Snapshot(format!(
                            "thread {tid} has invalid pipe write wait"
                        )));
                    }
                    *write_refs.entry(*pipe).or_insert(0) += 1;
                }
                BlockReason::PtyRead { pty, side } => {
                    if !ptys.contains_key(pty) {
                        return Err(Error::Snapshot(format!(
                            "thread {tid} blocks on missing pty {pty}"
                        )));
                    }
                    let refs = match side {
                        dinoe_kernel::PtySide::Master => &mut pty_master_refs,
                        dinoe_kernel::PtySide::Slave => &mut pty_slave_refs,
                    };
                    *refs.entry(*pty).or_insert(0) += 1;
                }
                BlockReason::PtyWrite { pty, side, needed } => {
                    let Some(object) = ptys.get(pty) else {
                        return Err(Error::Snapshot(format!(
                            "thread {tid} blocks on missing pty {pty}"
                        )));
                    };
                    let needed_valid = match side {
                        dinoe_kernel::PtySide::Master => {
                            if *needed == 1 {
                                true
                            } else if let Some(first) = dinoe_kernel::pty::eof_slot_first(*needed) {
                                object.write_needed(dinoe_kernel::PtySide::Master, Some(first))
                                    == *needed
                            } else {
                                false
                            }
                        }
                        dinoe_kernel::PtySide::Slave => matches!(*needed, 1 | 2),
                    };
                    if !needed_valid {
                        return Err(Error::Snapshot(format!(
                            "thread {tid} has invalid pty write wait"
                        )));
                    }
                    let refs = match side {
                        dinoe_kernel::PtySide::Master => &mut pty_master_refs,
                        dinoe_kernel::PtySide::Slave => &mut pty_slave_refs,
                    };
                    *refs.entry(*pty).or_insert(0) += 1;
                }
                BlockReason::EventFdRead { eventfd }
                | BlockReason::EventFdWrite { eventfd, .. } => {
                    if !eventfds.contains_key(eventfd) {
                        return Err(Error::Snapshot(format!(
                            "thread {tid} blocks on missing eventfd {eventfd}"
                        )));
                    }
                    *eventfd_refs.entry(*eventfd).or_insert(0) += 1;
                    if let BlockReason::EventFdWrite { value, .. } = blocked {
                        if *value == u64::MAX {
                            return Err(Error::Snapshot(format!(
                                "thread {tid} has invalid eventfd write value"
                            )));
                        }
                    }
                }
                BlockReason::TimerFdRead { .. } | BlockReason::Sleep { .. } => {}
                BlockReason::Poll {
                    watches, old_mask, ..
                } => {
                    if watches.len() > MAX_POLL_FDS {
                        return Err(Error::Snapshot(format!(
                            "thread {tid} has too many ppoll descriptors"
                        )));
                    }
                    for watch in watches {
                        if watch.fd >= 0 && watch.fd as usize >= MAX_OPEN_FDS {
                            return Err(Error::Snapshot(format!(
                                "thread {tid} ppoll watch descriptor out of range"
                            )));
                        }
                    }
                    if old_mask.is_some_and(|mask| mask & UNBLOCKABLE_MASK != 0) {
                        return Err(Error::Snapshot(format!(
                            "thread {tid} has unblockable signals in a ppoll mask"
                        )));
                    }
                }
                BlockReason::EpollWait {
                    epoll, old_mask, ..
                } => {
                    if !epolls.contains_key(epoll) {
                        return Err(Error::Snapshot(format!(
                            "thread {tid} blocks on missing epoll {epoll}"
                        )));
                    }
                    *epoll_refs.entry(*epoll).or_insert(0) += 1;
                    if old_mask.is_some_and(|mask| mask & UNBLOCKABLE_MASK != 0) {
                        return Err(Error::Snapshot(format!(
                            "thread {tid} has unblockable signals in an epoll mask"
                        )));
                    }
                }
                BlockReason::FutexWait { key, bitset, .. } => {
                    if key.tgid != thread.tgid || !key.addr.is_multiple_of(4) || *bitset == 0 {
                        return Err(Error::Snapshot(format!(
                            "thread {tid} has invalid futex wait state"
                        )));
                    }
                }
                BlockReason::SocketRead { sock } | BlockReason::SocketAccept { sock } => {
                    if !sockets.contains_key(sock) {
                        return Err(Error::Snapshot(format!(
                            "thread {tid} blocks on missing socket {sock}"
                        )));
                    }
                }
                BlockReason::SocketWrite { sock, peer, needed } => {
                    let Some(socket) = sockets.get(sock) else {
                        return Err(Error::Snapshot(format!(
                            "thread {tid} blocks on missing socket {sock}"
                        )));
                    };
                    let limit = if socket.kind == dinoe_kernel::SocketKind::Stream {
                        dinoe_abi::socket::SOCKET_STREAM_BUFFER_BYTES
                    } else {
                        dinoe_abi::socket::SOCKET_PACKET_MAX_BYTES
                    };
                    if *needed > limit {
                        return Err(Error::Snapshot(format!(
                            "thread {tid} has invalid socket write wait size"
                        )));
                    }
                    let _ = peer;
                }
                BlockReason::SocketConnect { listener } => {
                    if let Some(socket) = sockets.get(listener) {
                        if !matches!(socket.state, dinoe_kernel::SocketState::Listening { .. }) {
                            return Err(Error::Snapshot(format!(
                                "thread {tid} connects to non-listening socket {listener}"
                            )));
                        }
                    }
                }
                BlockReason::NetConnect { sock } => {
                    let Some(socket) = state.kernel.net_sockets().get(sock) else {
                        return Err(Error::Snapshot(format!(
                            "thread {tid} blocks on missing network socket {sock}"
                        )));
                    };
                    if socket.kind != NetSocketKind::Stream
                        || !matches!(socket.state, NetState::Connecting { .. })
                    {
                        return Err(Error::Snapshot(format!(
                            "thread {tid} network connect wait targets non-connecting socket {sock}"
                        )));
                    }
                }
                BlockReason::NetBind { sock } => {
                    let Some(socket) = state.kernel.net_sockets().get(sock) else {
                        return Err(Error::Snapshot(format!(
                            "thread {tid} blocks on missing network socket {sock}"
                        )));
                    };
                    if socket.kind != NetSocketKind::Datagram || socket.bind_request.is_none() {
                        return Err(Error::Snapshot(format!(
                            "thread {tid} network bind wait targets invalid socket {sock}"
                        )));
                    }
                }
                BlockReason::NetRead { sock, needed, .. } => {
                    if *needed == 0 || *needed > NET_STREAM_BUFFER_BYTES {
                        return Err(Error::Snapshot(format!(
                            "thread {tid} has invalid network read wait size"
                        )));
                    }
                    let Some(socket) = state.kernel.net_sockets().get(sock) else {
                        return Err(Error::Snapshot(format!(
                            "thread {tid} blocks on missing network socket {sock}"
                        )));
                    };
                    if !match socket.kind {
                        NetSocketKind::Stream => matches!(socket.state, NetState::Connected),
                        NetSocketKind::Datagram => matches!(socket.state, NetState::Datagram),
                    } {
                        return Err(Error::Snapshot(format!(
                            "thread {tid} network read wait targets invalid socket {sock}"
                        )));
                    }
                }
                BlockReason::NetWrite { sock, needed, .. } => {
                    let Some(socket) = state.kernel.net_sockets().get(sock) else {
                        return Err(Error::Snapshot(format!(
                            "thread {tid} blocks on missing network socket {sock}"
                        )));
                    };
                    let size_ok = match socket.kind {
                        NetSocketKind::Stream => *needed > 0 && *needed <= NET_STREAM_BUFFER_BYTES,
                        NetSocketKind::Datagram => *needed <= NET_UDP_MAX_PAYLOAD_V6,
                    };
                    if !size_ok {
                        return Err(Error::Snapshot(format!(
                            "thread {tid} has invalid network write wait size"
                        )));
                    }
                    if !match socket.kind {
                        NetSocketKind::Stream => matches!(socket.state, NetState::Connected),
                        NetSocketKind::Datagram => matches!(socket.state, NetState::Datagram),
                    } {
                        return Err(Error::Snapshot(format!(
                            "thread {tid} network write wait targets invalid socket {sock}"
                        )));
                    }
                }
                BlockReason::NetListen { sock } => {
                    let Some(socket) = state.kernel.net_sockets().get(sock) else {
                        return Err(Error::Snapshot(format!(
                            "thread {tid} blocks on missing network socket {sock}"
                        )));
                    };
                    if socket.kind != NetSocketKind::Stream
                        || !matches!(socket.state, NetState::ListenPending { .. })
                    {
                        return Err(Error::Snapshot(format!(
                            "thread {tid} network listen wait targets invalid socket {sock}"
                        )));
                    }
                }
                BlockReason::NetAccept { sock, .. } => {
                    let Some(socket) = state.kernel.net_sockets().get(sock) else {
                        return Err(Error::Snapshot(format!(
                            "thread {tid} blocks on missing network socket {sock}"
                        )));
                    };
                    if socket.kind != NetSocketKind::Stream
                        || !matches!(
                            socket.state,
                            NetState::Listening | NetState::ListenPending { .. }
                        )
                    {
                        return Err(Error::Snapshot(format!(
                            "thread {tid} network accept wait targets invalid socket {sock}"
                        )));
                    }
                }
            }
        }
    }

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
        proc.validate_proc_metadata().map_err(Error::Snapshot)?;
        if proc.start_time_ns > state.kernel.clock_ns() {
            return Err(Error::Snapshot(format!(
                "process {pid} start time is after the virtual clock"
            )));
        }
        if let Some(credentials) = &proc.exit_credentials {
            if !credentials.is_valid() {
                return Err(Error::Snapshot(format!(
                    "process {pid} has invalid exit credentials"
                )));
            }
        }
        if proc.ppid != 0
            && (proc.ppid == proc.pid
                || state
                    .kernel
                    .process(proc.ppid)
                    .is_none_or(|parent| parent.is_zombie()))
        {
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
                FdEntry::EventFd { id } => {
                    if !eventfds.contains_key(id) {
                        return Err(Error::Snapshot(format!(
                            "process {pid} descriptor {fd} references missing eventfd {id}"
                        )));
                    }
                    *eventfd_refs.entry(*id).or_insert(0) += 1;
                }
                FdEntry::Epoll { id } => {
                    if !epolls.contains_key(id) {
                        return Err(Error::Snapshot(format!(
                            "process {pid} descriptor {fd} references missing epoll {id}"
                        )));
                    }
                    *epoll_refs.entry(*id).or_insert(0) += 1;
                }
                FdEntry::Pty { id, side, .. } => {
                    if !ptys.contains_key(id) {
                        return Err(Error::Snapshot(format!(
                            "process {pid} descriptor {fd} references missing pty {id}"
                        )));
                    }
                    let refs = match side {
                        dinoe_kernel::PtySide::Master => &mut pty_master_refs,
                        dinoe_kernel::PtySide::Slave => &mut pty_slave_refs,
                    };
                    *refs.entry(*id).or_insert(0) += 1;
                }
                FdEntry::CharDevice(device) => {
                    if !is_canonical_guest_path(&device.path)
                        || dinoe_kernel::procfs::is_proc_path(&device.path)
                    {
                        return Err(Error::Snapshot(format!(
                            "process {pid} descriptor {fd} has an invalid device path"
                        )));
                    }
                }
                FdEntry::ProcFile(proc_file) => {
                    if !dinoe_kernel::procfs::is_proc_file_path(&proc_file.path) {
                        return Err(Error::Snapshot(format!(
                            "process {pid} descriptor {fd} has an invalid proc path"
                        )));
                    }
                }
                FdEntry::TimerFd { .. }
                | FdEntry::Socket { .. }
                | FdEntry::NetSocket { .. }
                | FdEntry::Stdin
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
        for (&signal, action) in &proc.actions {
            if signal == 0 || signal > NSIG {
                return Err(Error::Snapshot(format!(
                    "process {pid} has invalid signal disposition key {signal}"
                )));
            }
            if (signal == SIGKILL || signal == SIGSTOP)
                && action != &dinoe_kernel::SignalAction::default()
            {
                return Err(Error::Snapshot(format!(
                    "process {pid} has a disposition for an uncatchable signal"
                )));
            }
        }
        match proc.status {
            ProcessStatus::Running => {
                if thread_refs_by_tgid.get(&pid).copied().unwrap_or(0) == 0 {
                    return Err(Error::Snapshot(format!(
                        "live process {pid} has no runnable thread"
                    )));
                }
                let leader_alive = state.kernel.thread(pid).is_some();
                if proc.leader_exit_status.is_some() == leader_alive {
                    return Err(Error::Snapshot(format!(
                        "live process {pid} has inconsistent leader exit state"
                    )));
                }
                if proc.exit_credentials.is_some() == leader_alive {
                    return Err(Error::Snapshot(format!(
                        "live process {pid} has inconsistent leader credentials"
                    )));
                }
                if proc.exe_path.is_none() {
                    return Err(Error::Snapshot(format!(
                        "live process {pid} is missing executable metadata"
                    )));
                }
                if let Some(ctty) = proc.ctty {
                    let Some(pty) = ptys.get(&ctty) else {
                        return Err(Error::Snapshot(format!(
                            "live process {pid} references missing controlling terminal {ctty}"
                        )));
                    };
                    if pty.session != Some(proc.sid) {
                        return Err(Error::Snapshot(format!(
                            "live process {pid} controlling terminal {ctty} belongs to another session"
                        )));
                    }
                }
                let Some(asid) = group_asids.get(&pid).copied() else {
                    return Err(Error::Snapshot(format!(
                        "live process {pid} has no address space"
                    )));
                };
                let Some(memory) = state.address_spaces.get(&asid) else {
                    return Err(Error::Snapshot(format!(
                        "live process {pid} references missing address space {asid}"
                    )));
                };
                if !vm_regions_match_memory(&proc.vm_regions, memory) {
                    return Err(Error::Snapshot(format!(
                        "process {pid} VM regions do not match its address space"
                    )));
                }
                validate_shared_pages(proc, memory, &state.kernel)?;
            }
            ProcessStatus::Zombie { status } => {
                if thread_refs_by_tgid.get(&pid).copied().unwrap_or(0) != 0 {
                    return Err(Error::Snapshot(format!(
                        "zombie process {pid} still has a thread"
                    )));
                }
                if proc.shared_pending != 0 || proc.leader_exit_status.is_some() {
                    return Err(Error::Snapshot(format!(
                        "zombie process {pid} still has live signal state"
                    )));
                }
                if proc.ctty.is_some() {
                    return Err(Error::Snapshot(format!(
                        "zombie process {pid} still has a controlling terminal"
                    )));
                }
                if proc.exit_credentials.is_none() {
                    return Err(Error::Snapshot(format!(
                        "zombie process {pid} is missing exit credentials"
                    )));
                }
                if proc.exe_path.is_some()
                    || !proc.cmdline.is_empty()
                    || !proc.environ.is_empty()
                    || !proc.vm_regions.is_empty()
                    || proc.ctty.is_some()
                {
                    return Err(Error::Snapshot(format!(
                        "zombie process {pid} still has live proc metadata"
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

    // Epoll interests hold references to target pipes/eventfds; include them
    // in the reference totals and validate targets.
    for (&epoll_id, epoll) in epolls {
        for (fd, interest) in &epoll.interests {
            match &interest.target {
                FdEntry::PipeRead { id, .. } => {
                    if !pipes.contains_key(id) {
                        return Err(Error::Snapshot(format!(
                            "epoll {epoll_id} interest {fd} references missing pipe {id}"
                        )));
                    }
                    *read_refs.entry(*id).or_insert(0) += 1;
                }
                FdEntry::PipeWrite { id, .. } => {
                    if !pipes.contains_key(id) {
                        return Err(Error::Snapshot(format!(
                            "epoll {epoll_id} interest {fd} references missing pipe {id}"
                        )));
                    }
                    *write_refs.entry(*id).or_insert(0) += 1;
                }
                FdEntry::EventFd { id } => {
                    if !eventfds.contains_key(id) {
                        return Err(Error::Snapshot(format!(
                            "epoll {epoll_id} interest {fd} references missing eventfd {id}"
                        )));
                    }
                    *eventfd_refs.entry(*id).or_insert(0) += 1;
                }
                FdEntry::Pty { id, side, .. } => {
                    if !ptys.contains_key(id) {
                        return Err(Error::Snapshot(format!(
                            "epoll {epoll_id} interest {fd} references missing pty {id}"
                        )));
                    }
                    let refs = match side {
                        dinoe_kernel::PtySide::Master => &mut pty_master_refs,
                        dinoe_kernel::PtySide::Slave => &mut pty_slave_refs,
                    };
                    *refs.entry(*id).or_insert(0) += 1;
                }
                FdEntry::TimerFd { .. } | FdEntry::Stdin | FdEntry::Stdout | FdEntry::Stderr => {}
                FdEntry::Socket { .. } | FdEntry::NetSocket { .. } => {}
                FdEntry::File(_)
                | FdEntry::Dir(_)
                | FdEntry::CharDevice(_)
                | FdEntry::ProcFile(_)
                | FdEntry::Epoll { .. } => {
                    return Err(Error::Snapshot(format!(
                        "epoll {epoll_id} interest {fd} has unsupported target"
                    )));
                }
            }
        }
    }

    for (&id, pipe) in pipes {
        if read_refs.get(&id).copied().unwrap_or(0) != pipe.readers {
            return Err(Error::Snapshot(format!(
                "pipe {id} reader count does not match descriptors/waits"
            )));
        }
        if write_refs.get(&id).copied().unwrap_or(0) != pipe.writers {
            return Err(Error::Snapshot(format!(
                "pipe {id} writer count does not match descriptors/waits"
            )));
        }
    }
    for (&id, eventfd) in eventfds {
        if eventfd_refs.get(&id).copied().unwrap_or(0) != eventfd.refs {
            return Err(Error::Snapshot(format!(
                "eventfd {id} reference count does not match descriptors/interests/waits"
            )));
        }
    }
    for (&id, epoll) in epolls {
        if epoll_refs.get(&id).copied().unwrap_or(0) != epoll.refs {
            return Err(Error::Snapshot(format!(
                "epoll {id} reference count does not match descriptors/waits"
            )));
        }
    }
    for (&id, pty) in ptys {
        if pty_master_refs.get(&id).copied().unwrap_or(0) != pty.master_refs {
            return Err(Error::Snapshot(format!(
                "pty {id} master reference count does not match descriptors/interests/waits"
            )));
        }
        if pty_slave_refs.get(&id).copied().unwrap_or(0) != pty.slave_refs {
            return Err(Error::Snapshot(format!(
                "pty {id} slave reference count does not match descriptors/interests/waits"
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
        Some(RunStatus::StepLimit) | Some(RunStatus::NetworkWait) | Some(RunStatus::PtyWait) => {
            return Err(Error::Snapshot(
                "run result status is not a persisted terminal state".to_string(),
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
            Self::NetworkWait => write!(f, "network_wait"),
            Self::PtyWait => write!(f, "pty_wait"),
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
    const M2B1: &[u8] = include_bytes!("../../../guest/fixtures/m2b1.elf");
    const MMAP_BUDGET: &[u8] = include_bytes!("../../../guest/fixtures/mmap_budget.elf");
    const CLOSE_BLOCKED: &[u8] = include_bytes!("../../../guest/fixtures/close_blocked.elf");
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
    fn pty_snapshot_validation_rejects_ref_node_and_bound_corruption() {
        const PTYTOOL: &[u8] = include_bytes!("../../../guest/fixtures/ptytool.elf");
        let mut sb = Sandbox::builder()
            .program(PTYTOOL.to_vec())
            .program_name("/bin/ptytool")
            .arg("host")
            .attach_tty(24, 80)
            .max_steps(1_000_000)
            .build()
            .unwrap();
        let mut guard = 0;
        while sb.run_steps(10_000).status == RunStatus::StepLimit && guard < 100 {
            guard += 1;
        }
        let state = sb.state.clone();
        assert!(validate_machine(&state).is_ok());
        assert!(Sandbox::restore(&sb.snapshot().unwrap()).is_ok());

        let mut bad_master = state.clone();
        bad_master
            .kernel
            .ptys_mut()
            .get_mut(&0)
            .unwrap()
            .master_refs += 1;
        let err = validate_machine(&bad_master).unwrap_err();
        assert!(
            matches!(&err, Error::Snapshot(message) if message.contains("master reference count")),
            "unexpected error: {err:?}"
        );
        let mut bad_slave = state.clone();
        bad_slave.kernel.ptys_mut().get_mut(&0).unwrap().slave_refs += 1;
        let err = validate_machine(&bad_slave).unwrap_err();
        assert!(
            matches!(&err, Error::Snapshot(message) if message.contains("slave reference count")),
            "unexpected error: {err:?}"
        );
        let mut missing_node = state.clone();
        assert!(
            missing_node
                .kernel
                .fs_mut()
                .remove_path_structural("/dev/pts/0")
                .unwrap()
        );
        let err = validate_machine(&missing_node).unwrap_err();
        assert!(
            matches!(&err, Error::Snapshot(message) if message.contains("no matching /dev/pts/0")),
            "unexpected error: {err:?}"
        );
        let mut oversized = state.clone();
        oversized
            .kernel
            .ptys_mut()
            .get_mut(&0)
            .unwrap()
            .input
            .resize(dinoe_kernel::PTY_BUFFER_BYTES + 1, b'a');
        let err = validate_machine(&oversized).unwrap_err();
        assert!(
            matches!(&err, Error::Snapshot(message) if message.contains("invalid or unbounded")),
            "unexpected error: {err:?}"
        );

        // Orphan /dev/pts entries are rejected in both directions.
        let mut orphan = state.clone();
        orphan
            .kernel
            .fs_mut()
            .add_char_device_with_meta(
                "/dev/pts/7",
                dinoe_kernel::vfs::DeviceId::new(dinoe_kernel::PTY_PTS_MAJOR, 7).unwrap(),
                dinoe_kernel::vfs::NodeMeta::new(
                    0o620,
                    dinoe_kernel::GUEST_UID as u32,
                    dinoe_kernel::GUEST_GID as u32,
                    dinoe_kernel::vfs::Timestamp::INITIAL,
                ),
            )
            .unwrap();
        let err = validate_machine(&orphan).unwrap_err();
        assert!(
            matches!(&err, Error::Snapshot(message) if message.contains("unexpected /dev/pts entry")),
            "unexpected error: {err:?}"
        );

        // Session/foreground-group associations must reference live owners.
        let mut bad_session = state.clone();
        bad_session.kernel.ptys_mut().get_mut(&0).unwrap().session = Some(99);
        let err = validate_machine(&bad_session).unwrap_err();
        assert!(
            matches!(&err, Error::Snapshot(message) if message.contains("missing session 99")),
            "unexpected error: {err:?}"
        );
        let mut bad_fg = state.clone();
        bad_fg.kernel.ptys_mut().get_mut(&0).unwrap().fg_pgrp = Some(99);
        let err = validate_machine(&bad_fg).unwrap_err();
        assert!(
            matches!(&err, Error::Snapshot(message) if message.contains("missing foreground group 99")),
            "unexpected error: {err:?}"
        );

        // Blocked PtyWrite validation: master needs only 1 or a valid encoded
        // VEOF sentinel; slave needs 1 or 2. Build a valid sentinel wait by
        // replacing the existing slave-read wait/ref with a master VEOF wait.
        let mut sentinel = state.clone();
        {
            let thread = sentinel.kernel.threads_mut().get_mut(&1).unwrap();
            let former = thread.blocked.take().expect("pty wait in captured state");
            assert!(matches!(former, BlockReason::PtyRead { .. }));
            thread.blocked = Some(BlockReason::PtyWrite {
                pty: 0,
                side: dinoe_kernel::PtySide::Master,
                needed: dinoe_kernel::pty::eof_slot_needed(4),
            });
        }
        {
            let pty = sentinel.kernel.ptys_mut().get_mut(&0).unwrap();
            pty.slave_refs = pty.slave_refs.saturating_sub(1);
            pty.master_refs = 1;
            pty.input_eof_pending = dinoe_kernel::PTY_EOF_PENDING_MAX;
        }
        assert!(
            validate_machine(&sentinel).is_ok(),
            "valid VEOF sentinel wait must validate: {:?}",
            validate_machine(&sentinel)
        );
        let mut bad_master_needed = sentinel.clone();
        bad_master_needed
            .kernel
            .threads_mut()
            .get_mut(&1)
            .unwrap()
            .blocked = Some(BlockReason::PtyWrite {
            pty: 0,
            side: dinoe_kernel::PtySide::Master,
            needed: 2,
        });
        let err = validate_machine(&bad_master_needed).unwrap_err();
        assert!(
            matches!(&err, Error::Snapshot(message) if message.contains("invalid pty write wait")),
            "unexpected error: {err:?}"
        );
        let mut bad_sentinel = sentinel.clone();
        bad_sentinel
            .kernel
            .threads_mut()
            .get_mut(&1)
            .unwrap()
            .blocked = Some(BlockReason::PtyWrite {
            pty: 0,
            side: dinoe_kernel::PtySide::Master,
            needed: dinoe_kernel::pty::eof_slot_needed(9),
        });
        let err = validate_machine(&bad_sentinel).unwrap_err();
        assert!(
            matches!(&err, Error::Snapshot(message) if message.contains("invalid pty write wait")),
            "unexpected error: {err:?}"
        );
        let mut bad_slave_needed = sentinel.clone();
        bad_slave_needed
            .kernel
            .threads_mut()
            .get_mut(&1)
            .unwrap()
            .blocked = Some(BlockReason::PtyWrite {
            pty: 0,
            side: dinoe_kernel::PtySide::Slave,
            needed: 3,
        });
        let err = validate_machine(&bad_slave_needed).unwrap_err();
        assert!(
            matches!(&err, Error::Snapshot(message) if message.contains("invalid pty write wait")),
            "unexpected error: {err:?}"
        );

        // Canonical line-length metadata must sum to the buffered input size.
        let mut bad_lines = state.clone();
        bad_lines
            .kernel
            .ptys_mut()
            .get_mut(&0)
            .unwrap()
            .input_line_lens
            .push_back(1);
        let err = validate_machine(&bad_lines).unwrap_err();
        assert!(
            matches!(&err, Error::Snapshot(message) if message.contains("invalid or unbounded")),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn socket_snapshot_v11_roundtrip_fork_and_v10_rejection() {
        use dinoe_abi::PAGE_SIZE;
        use dinoe_abi::socket::{AF_UNIX, SOCK_DGRAM, SOCK_STREAM};
        use dinoe_abi::sysno::Sysno;
        use dinoe_mem::{GuestMemory, Prot};

        fn call(
            sb: &mut Sandbox,
            cpu: &mut CpuState,
            mem: &mut GuestMemory,
            nr: Sysno,
            args: [u64; 6],
        ) -> (SyscallOutcome, i64) {
            cpu.set_pc(0x1_0000);
            cpu.set_reg(8, nr.as_u64());
            for (i, arg) in args.iter().enumerate() {
                cpu.set_reg(i, *arg);
            }
            let pages = mem.page_count();
            let outcome = sb.state.kernel.service_syscall(1, cpu, mem, pages);
            (outcome, cpu.reg(0) as i64)
        }

        let mut sb = Sandbox::builder()
            .program(M2A)
            .program_name("/bin/m2a")
            .build()
            .unwrap();
        let mut cpu = CpuState::new(0x1_0000, 0x4f000);
        let mut mem = GuestMemory::new();
        mem.map(0x4_0000, 8 * PAGE_SIZE, Prot::READ_WRITE).unwrap();
        let base = 0x4_0000u64;
        // Stream pair with queued data.
        assert_eq!(
            call(
                &mut sb,
                &mut cpu,
                &mut mem,
                Sysno::Socketpair,
                [u64::from(AF_UNIX), u64::from(SOCK_STREAM), 0, base, 0, 0],
            )
            .1,
            0
        );
        let raw = mem.read(base, 8).unwrap();
        let a = i32::from_le_bytes(raw[0..4].try_into().unwrap()) as i64;
        let b = i32::from_le_bytes(raw[4..8].try_into().unwrap()) as i64;
        mem.write(base + 0x100, b"hello").unwrap();
        assert_eq!(
            call(
                &mut sb,
                &mut cpu,
                &mut mem,
                Sysno::Sendto,
                [a as u64, base + 0x100, 5, 0, 0, 0],
            )
            .1,
            5
        );
        // Listener with one queued unaccepted client connection.
        let listener = call(
            &mut sb,
            &mut cpu,
            &mut mem,
            Sysno::Socket,
            [u64::from(AF_UNIX), u64::from(SOCK_STREAM), 0, 0, 0, 0],
        )
        .1;
        let mut addr = (AF_UNIX as u16).to_le_bytes().to_vec();
        addr.extend_from_slice(b"/m3h.sock");
        addr.push(0);
        mem.write(base + 0x200, &addr).unwrap();
        assert_eq!(
            call(
                &mut sb,
                &mut cpu,
                &mut mem,
                Sysno::Bind,
                [listener as u64, base + 0x200, addr.len() as u64, 0, 0, 0],
            )
            .1,
            0
        );
        assert_eq!(
            call(
                &mut sb,
                &mut cpu,
                &mut mem,
                Sysno::Listen,
                [listener as u64, 1, 0, 0, 0, 0],
            )
            .1,
            0
        );
        let client = call(
            &mut sb,
            &mut cpu,
            &mut mem,
            Sysno::Socket,
            [u64::from(AF_UNIX), u64::from(SOCK_STREAM), 0, 0, 0, 0],
        )
        .1;
        assert_eq!(
            call(
                &mut sb,
                &mut cpu,
                &mut mem,
                Sysno::Connect,
                [client as u64, base + 0x200, addr.len() as u64, 0, 0, 0],
            )
            .1,
            0
        );
        let client2 = call(
            &mut sb,
            &mut cpu,
            &mut mem,
            Sysno::Socket,
            [u64::from(AF_UNIX), u64::from(SOCK_STREAM), 0, 0, 0, 0],
        )
        .1;
        assert_eq!(
            call(
                &mut sb,
                &mut cpu,
                &mut mem,
                Sysno::Connect,
                [client2 as u64, base + 0x200, addr.len() as u64, 0, 0, 0],
            )
            .1,
            0
        );
        // Lowering the backlog keeps already-queued clients valid (queue length
        // may exceed the new backlog+1 until accepted).
        assert_eq!(
            call(
                &mut sb,
                &mut cpu,
                &mut mem,
                Sysno::Listen,
                [listener as u64, 0, 0, 0, 0, 0],
            )
            .1,
            0
        );
        // Datagram pair with one queued zero-length packet.
        assert_eq!(
            call(
                &mut sb,
                &mut cpu,
                &mut mem,
                Sysno::Socketpair,
                [
                    u64::from(AF_UNIX),
                    u64::from(SOCK_DGRAM),
                    0,
                    base + 0x10,
                    0,
                    0,
                ],
            )
            .1,
            0
        );
        let dg = mem.read(base + 0x10, 8).unwrap();
        let da = i32::from_le_bytes(dg[0..4].try_into().unwrap()) as i64;
        assert_eq!(
            call(
                &mut sb,
                &mut cpu,
                &mut mem,
                Sysno::Sendto,
                [da as u64, base + 0x100, 0, 0, 0, 0],
            )
            .1,
            0
        );
        // A blocked accept pins its listener and must survive serialization.
        let idle = call(
            &mut sb,
            &mut cpu,
            &mut mem,
            Sysno::Socket,
            [u64::from(AF_UNIX), u64::from(SOCK_STREAM), 0, 0, 0, 0],
        )
        .1;
        let mut addr2 = (AF_UNIX as u16).to_le_bytes().to_vec();
        addr2.extend_from_slice(b"/m3h-idle.sock");
        addr2.push(0);
        mem.write(base + 0x300, &addr2).unwrap();
        assert_eq!(
            call(
                &mut sb,
                &mut cpu,
                &mut mem,
                Sysno::Bind,
                [idle as u64, base + 0x300, addr2.len() as u64, 0, 0, 0],
            )
            .1,
            0
        );
        assert_eq!(
            call(
                &mut sb,
                &mut cpu,
                &mut mem,
                Sysno::Listen,
                [idle as u64, 1, 0, 0, 0, 0],
            )
            .1,
            0
        );
        let (outcome, _) = call(
            &mut sb,
            &mut cpu,
            &mut mem,
            Sysno::Accept4,
            [idle as u64, 0, 0, 0, 0, 0],
        );
        assert_eq!(outcome, SyscallOutcome::Blocked);

        validate_machine(&sb.state).unwrap();
        let blob = sb.snapshot().unwrap();
        assert_eq!(&blob[..8], b"DINOESNP");
        assert_eq!(blob[8..10], SNAPSHOT_VERSION.to_le_bytes());
        let restored = Sandbox::restore(&blob).unwrap();
        assert_eq!(restored.snapshot().unwrap(), blob);
        let forked = sb.fork().unwrap();
        assert_eq!(forked.snapshot().unwrap(), blob);
        let mut v10 = blob.clone();
        v10[8] = 10;
        v10[9] = 0;
        assert!(matches!(Sandbox::restore(&v10), Err(Error::Snapshot(_))));
        let _ = (b, client, client2);
    }

    #[test]
    fn socket_blocked_read_write_connect_snapshot_roundtrip() {
        use dinoe_abi::PAGE_SIZE;
        use dinoe_abi::fcntl::O_NONBLOCK;
        use dinoe_abi::socket::{AF_UNIX, SOCK_STREAM};
        use dinoe_abi::sysno::Sysno;
        use dinoe_mem::{GuestMemory, Prot};

        fn call(
            sb: &mut Sandbox,
            cpu: &mut CpuState,
            mem: &mut GuestMemory,
            nr: Sysno,
            args: [u64; 6],
        ) -> (SyscallOutcome, i64) {
            cpu.set_pc(0x1_0000);
            cpu.set_reg(8, nr.as_u64());
            for (i, arg) in args.iter().enumerate() {
                cpu.set_reg(i, *arg);
            }
            let pages = mem.page_count();
            let outcome = sb.state.kernel.service_syscall(1, cpu, mem, pages);
            (outcome, cpu.reg(0) as i64)
        }

        fn fresh() -> (Sandbox, CpuState, GuestMemory) {
            let sb = Sandbox::builder()
                .program(M2A)
                .program_name("/bin/m2a")
                .build()
                .unwrap();
            let cpu = CpuState::new(0x1_0000, 0x4f000);
            let mut mem = GuestMemory::new();
            mem.map(0x4_0000, 24 * PAGE_SIZE, Prot::READ_WRITE).unwrap();
            (sb, cpu, mem)
        }

        fn roundtrip(sb: &Sandbox) {
            validate_machine(&sb.state).unwrap();
            let blob = sb.snapshot().unwrap();
            let restored = Sandbox::restore(&blob).unwrap();
            assert_eq!(restored.snapshot().unwrap(), blob);
            let forked = sb.fork().unwrap();
            assert_eq!(forked.snapshot().unwrap(), blob);
        }

        const BASE: u64 = 0x4_0000;

        // Blocked stream read.
        {
            let (mut sb, mut cpu, mut mem) = fresh();
            assert_eq!(
                call(
                    &mut sb,
                    &mut cpu,
                    &mut mem,
                    Sysno::Socketpair,
                    [u64::from(AF_UNIX), u64::from(SOCK_STREAM), 0, BASE, 0, 0],
                )
                .1,
                0
            );
            let raw = mem.read(BASE, 8).unwrap();
            let b = i32::from_le_bytes(raw[4..8].try_into().unwrap()) as u64;
            let (outcome, _) = call(
                &mut sb,
                &mut cpu,
                &mut mem,
                Sysno::Recvfrom,
                [b, BASE + 0x100, 4, 0, 0, 0],
            );
            assert_eq!(outcome, SyscallOutcome::Blocked);
            assert!(matches!(
                sb.state.kernel.thread(1).unwrap().blocked,
                Some(dinoe_kernel::BlockReason::SocketRead { .. })
            ));
            roundtrip(&sb);
        }

        // Blocked atomic stream write with a full peer receive queue.
        {
            let (mut sb, mut cpu, mut mem) = fresh();
            assert_eq!(
                call(
                    &mut sb,
                    &mut cpu,
                    &mut mem,
                    Sysno::Socketpair,
                    [u64::from(AF_UNIX), u64::from(SOCK_STREAM), 0, BASE, 0, 0],
                )
                .1,
                0
            );
            let raw = mem.read(BASE, 8).unwrap();
            let a = i32::from_le_bytes(raw[0..4].try_into().unwrap()) as u64;
            assert_eq!(
                call(
                    &mut sb,
                    &mut cpu,
                    &mut mem,
                    Sysno::Fcntl,
                    [a, 4, u64::from(O_NONBLOCK), 0, 0, 0],
                )
                .1,
                0
            );
            let payload = vec![b'x'; 64 * 1024];
            mem.write(BASE + 0x1000, &payload).unwrap();
            assert_eq!(
                call(
                    &mut sb,
                    &mut cpu,
                    &mut mem,
                    Sysno::Sendto,
                    [a, BASE + 0x1000, 64 * 1024, 0, 0, 0],
                )
                .1,
                65536
            );
            assert_eq!(
                call(
                    &mut sb,
                    &mut cpu,
                    &mut mem,
                    Sysno::Fcntl,
                    [a, 4, 0, 0, 0, 0],
                )
                .1,
                0
            );
            let (outcome, _) = call(
                &mut sb,
                &mut cpu,
                &mut mem,
                Sysno::Sendto,
                [a, BASE + 0x1000, 4, 0, 0, 0],
            );
            assert_eq!(outcome, SyscallOutcome::Blocked);
            assert!(matches!(
                sb.state.kernel.thread(1).unwrap().blocked,
                Some(dinoe_kernel::BlockReason::SocketWrite { .. })
            ));
            roundtrip(&sb);
        }

        // Blocked connect on a full backlog.
        {
            let (mut sb, mut cpu, mut mem) = fresh();
            let listener = call(
                &mut sb,
                &mut cpu,
                &mut mem,
                Sysno::Socket,
                [u64::from(AF_UNIX), u64::from(SOCK_STREAM), 0, 0, 0, 0],
            )
            .1;
            let mut addr = (AF_UNIX as u16).to_le_bytes().to_vec();
            addr.extend_from_slice(b"/m3h-block.sock");
            addr.push(0);
            mem.write(BASE + 0x200, &addr).unwrap();
            assert_eq!(
                call(
                    &mut sb,
                    &mut cpu,
                    &mut mem,
                    Sysno::Bind,
                    [listener as u64, BASE + 0x200, addr.len() as u64, 0, 0, 0],
                )
                .1,
                0
            );
            assert_eq!(
                call(
                    &mut sb,
                    &mut cpu,
                    &mut mem,
                    Sysno::Listen,
                    [listener as u64, 0, 0, 0, 0, 0],
                )
                .1,
                0
            );
            let c1 = call(
                &mut sb,
                &mut cpu,
                &mut mem,
                Sysno::Socket,
                [u64::from(AF_UNIX), u64::from(SOCK_STREAM), 0, 0, 0, 0],
            )
            .1;
            assert_eq!(
                call(
                    &mut sb,
                    &mut cpu,
                    &mut mem,
                    Sysno::Connect,
                    [c1 as u64, BASE + 0x200, addr.len() as u64, 0, 0, 0],
                )
                .1,
                0
            );
            let c2 = call(
                &mut sb,
                &mut cpu,
                &mut mem,
                Sysno::Socket,
                [u64::from(AF_UNIX), u64::from(SOCK_STREAM), 0, 0, 0, 0],
            )
            .1;
            let (outcome, _) = call(
                &mut sb,
                &mut cpu,
                &mut mem,
                Sysno::Connect,
                [c2 as u64, BASE + 0x200, addr.len() as u64, 0, 0, 0],
            );
            assert_eq!(outcome, SyscallOutcome::Blocked);
            assert!(matches!(
                sb.state.kernel.thread(1).unwrap().blocked,
                Some(dinoe_kernel::BlockReason::SocketConnect { .. })
            ));
            roundtrip(&sb);
        }
    }

    #[test]
    fn snapshot_validation_rejects_filesystem_over_limits() {
        let mut sb = Sandbox::builder()
            .program(M2A)
            .program_name("/bin/m2a")
            .build()
            .unwrap();
        let mut image = FilesystemImage::new();
        image.add_file("/f", b"x").unwrap(); // /tmp + /dev defaults (incl. ptmx/pts) + /f = 15 entries
        let limits = Limits {
            max_files: 1,
            ..Limits::default()
        };
        sb.state.kernel = Kernel::new(image.into_memfs(), Vec::new(), 0, limits, 7);
        let err = validate_machine(&sb.state).unwrap_err();
        assert!(
            matches!(&err, Error::Snapshot(message) if message.contains("filesystem has 15 entries")),
            "unexpected error: {err:?}"
        );

        let envelope = SnapshotEnvelope {
            step_limit: sb.step_limit,
            state: sb.state.clone(),
        };
        let payload = postcard::to_stdvec(&envelope).unwrap();
        let mut blob = Vec::new();
        blob.extend_from_slice(SNAPSHOT_MAGIC);
        blob.extend_from_slice(&SNAPSHOT_VERSION.to_le_bytes());
        blob.extend_from_slice(&fnv1a64(&payload).to_le_bytes());
        blob.extend_from_slice(&payload);
        assert!(matches!(Sandbox::restore(&blob), Err(Error::Snapshot(_))));
    }

    #[test]
    fn snapshot_validation_and_restore_reject_invalid_credentials() {
        let credentials = Credentials::new(1234, 5678, vec![4, 5]);
        let sb = Sandbox::builder()
            .program(M2A)
            .program_name("/bin/m2a")
            .credentials(credentials.clone())
            .build()
            .unwrap();
        assert_eq!(sb.state.kernel.thread_credentials(1), Some(&credentials));
        assert!(validate_machine(&sb.state).is_ok());
        let blob = sb.snapshot().unwrap();
        let restored = Sandbox::restore(&blob).unwrap();
        assert_eq!(
            restored.state.kernel.thread_credentials(1),
            Some(&credentials)
        );

        let mut state = sb.state.clone();
        let heap = state.kernel.process(1).unwrap().heap_start;
        let asid = state.tasks.get(&1).unwrap().asid;
        let mut mem = state.address_spaces.get(&asid).unwrap().clone();
        let bad = Credentials::new(1000, 1000, vec![1; MAX_SUPPLEMENTARY_GROUPS + 1]);
        let tid = state
            .kernel
            .on_exec_success_with_credentials(1, heap, &mut mem, Some(bad))
            .unwrap();
        assert_eq!(tid, 1);
        let err = validate_machine(&state).unwrap_err();
        assert!(
            matches!(&err, Error::Snapshot(message) if message.contains("credentials")),
            "unexpected error: {err:?}"
        );
        let envelope = SnapshotEnvelope {
            step_limit: sb.step_limit,
            state,
        };
        let payload = postcard::to_stdvec(&envelope).unwrap();
        let mut bad_blob = Vec::new();
        bad_blob.extend_from_slice(SNAPSHOT_MAGIC);
        bad_blob.extend_from_slice(&SNAPSHOT_VERSION.to_le_bytes());
        bad_blob.extend_from_slice(&fnv1a64(&payload).to_le_bytes());
        bad_blob.extend_from_slice(&payload);
        let err = Sandbox::restore(&bad_blob).unwrap_err();
        assert!(
            matches!(&err, Error::Snapshot(message) if message.contains("credentials")),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn validation_accepts_threads_and_event_objects_and_rejects_broken_thread_state() {
        let mut sb = Sandbox::builder()
            .program(M2B1)
            .program_name("/bin/m2b1")
            .build()
            .unwrap();
        let mut guard = 0;
        while sb.state.tasks.len() < 2 && guard < 200 {
            let result = sb.run_steps(1);
            assert_eq!(result.status, RunStatus::StepLimit);
            guard += 1;
        }
        assert!(sb.state.tasks.len() >= 2, "fixture creates a second thread");
        assert!(validate_machine(&sb.state).is_ok());

        let mut missing_thread_task = sb.state.clone();
        let victim = *missing_thread_task
            .tasks
            .keys()
            .find(|tid| **tid != 1)
            .unwrap();
        missing_thread_task.tasks.remove(&victim);
        assert!(validate_machine(&missing_thread_task).is_err());

        let mut killed_group = sb.state.clone();
        killed_group.kernel.terminate_process(1, 15);
        assert!(validate_machine(&killed_group).is_err());

        let mut sb2 = Sandbox::builder()
            .program(M2B1)
            .program_name("/bin/m2b1")
            .build()
            .unwrap();
        let mut guard = 0;
        while sb2.state.kernel.epolls().is_empty() && guard < 2_000 {
            let result = sb2.run_steps(1);
            assert_eq!(result.status, RunStatus::StepLimit);
            guard += 1;
        }
        assert!(!sb2.state.kernel.epolls().is_empty());
        assert!(validate_machine(&sb2.state).is_ok());
    }

    #[test]
    fn validation_requires_one_address_space_per_thread_group() {
        let mut sb = Sandbox::builder()
            .program(M2B1)
            .program_name("/bin/m2b1")
            .build()
            .unwrap();
        let mut guard = 0;
        while sb.state.tasks.len() < 2 && guard < 200 {
            let result = sb.run_steps(1);
            assert_eq!(result.status, RunStatus::StepLimit);
            guard += 1;
        }
        assert!(validate_machine(&sb.state).is_ok());

        // Two threads in the same process may not reference different asids.
        let mut split = sb.state.clone();
        let tid = *split.tasks.keys().find(|tid| **tid != 1).unwrap();
        let old_asid = split.tasks.get(&tid).unwrap().asid;
        let new_asid = split.next_asid;
        let memory = split.address_spaces.get(&old_asid).unwrap().clone();
        split.address_spaces.insert(new_asid, memory);
        split.next_asid += 1;
        split.tasks.get_mut(&tid).unwrap().asid = new_asid;
        assert!(validate_machine(&split).is_err());

        // Separate processes may not share one address space either.
        let mut shared = multi_task_state();
        assert!(validate_machine(&shared).is_ok());
        let parent_asid = shared.tasks.get(&1).unwrap().asid;
        let child_asid = shared.tasks.get(&2).unwrap().asid;
        assert_ne!(parent_asid, child_asid);
        shared.tasks.get_mut(&2).unwrap().asid = parent_asid;
        shared.address_spaces.remove(&child_asid);
        assert!(validate_machine(&shared).is_err());
    }

    #[test]
    fn fork_page_budget_is_global_and_survives_snapshot_roundtrip() {
        let probe = Sandbox::builder()
            .program(MMAP_BUDGET)
            .program_name("/bin/mmap_budget")
            .build()
            .unwrap();
        let initial_pages = total_mapped_pages(&probe.state.address_spaces);
        let limits = Limits {
            max_guest_pages: initial_pages * 2 + 96,
            ..Limits::default()
        };
        let make = || {
            Sandbox::builder()
                .program(MMAP_BUDGET)
                .program_name("/bin/mmap_budget")
                .limits(limits.clone())
                .max_steps(200_000)
                .build()
                .unwrap()
        };
        let mut full = make();
        let result = full.run();
        assert_eq!(
            result.status,
            RunStatus::Exited(0),
            "limit={} initial={} total={} steps={} stdout: {}\nstderr: {}",
            limits.max_guest_pages,
            initial_pages,
            total_mapped_pages(&full.state.address_spaces),
            result.steps,
            String::from_utf8_lossy(&result.stdout),
            String::from_utf8_lossy(&result.stderr)
        );
        assert_eq!(result.stdout, b"budget=1\n");
        assert!(result.stderr.is_empty());
        assert!(result.unsupported_syscalls.is_empty());
        let total_steps = result.steps;
        assert!(total_steps > 20);

        for checkpoint in [1, total_steps / 4, total_steps / 2, total_steps * 3 / 4] {
            let mut base = make();
            let partial = base.run_steps(checkpoint);
            assert_eq!(partial.status, RunStatus::StepLimit);
            assert_eq!(partial.steps, checkpoint);
            assert!(validate_machine(&base.state).is_ok());
            let blob = base.snapshot().unwrap();
            let restored = Sandbox::restore(&blob).unwrap();
            assert_eq!(restored.snapshot().unwrap(), blob);
            let mut left = base.fork().unwrap();
            let mut right = restored.fork().unwrap();
            let mut original = base;
            for (label, sandbox) in [
                ("left", &mut left),
                ("right", &mut right),
                ("original", &mut original),
            ] {
                let result = sandbox.run();
                assert_eq!(
                    result.status,
                    RunStatus::Exited(0),
                    "{label} checkpoint {checkpoint}: stdout: {}\nstderr: {}",
                    String::from_utf8_lossy(&result.stdout),
                    String::from_utf8_lossy(&result.stderr)
                );
                assert_eq!(result.stdout, b"budget=1\n");
                assert!(result.stderr.is_empty());
                assert!(result.unsupported_syscalls.is_empty());
            }
        }
    }

    #[test]
    fn close_while_blocked_states_validate_snapshot_and_finish() {
        let mut sb = Sandbox::builder()
            .program(CLOSE_BLOCKED)
            .program_name("/bin/close_blocked")
            .max_steps(100_000)
            .build()
            .unwrap();
        let mut captured = [false; 3];
        let mut steps = 0u64;
        while sb.status().is_none() {
            let result = sb.run_steps(1);
            steps += result.steps;
            assert!(steps < 10_000, "close_blocked fixture did not finish");
            if sb.state.tasks.len() != 2 {
                continue;
            }
            let fd3_missing = sb
                .state
                .kernel
                .process(1)
                .is_some_and(|process| !process.fds.contains_key(&3));
            if !fd3_missing {
                continue;
            }
            let mut blocked_reason = None;
            let mut blocked_count = 0;
            for tid in sb.state.kernel.tids() {
                if let Some(thread) = sb.state.kernel.thread(tid) {
                    if let Some(reason) = &thread.blocked {
                        blocked_reason = Some(reason.clone());
                        blocked_count += 1;
                    }
                }
            }
            if blocked_count != 1 {
                continue;
            }
            let idx = match blocked_reason {
                Some(BlockReason::EventFdRead { .. }) => 0,
                Some(BlockReason::EpollWait { .. }) => 1,
                Some(BlockReason::PipeRead { .. }) => 2,
                _ => continue,
            };
            if captured[idx] {
                continue;
            }
            assert!(
                validate_machine(&sb.state).is_ok(),
                "close-while-blocked state {idx} must validate"
            );
            let blob = sb.snapshot().unwrap();
            let restored = Sandbox::restore(&blob).unwrap();
            assert_eq!(
                restored.snapshot().unwrap(),
                blob,
                "close-while-blocked state {idx} must round-trip canonically"
            );
            let mut branch = restored.fork().unwrap();
            let result = branch.run();
            assert_eq!(
                result.status,
                RunStatus::Exited(0),
                "capture {idx}: stdout: {}\nstderr: {}",
                String::from_utf8_lossy(&result.stdout),
                String::from_utf8_lossy(&result.stderr)
            );
            assert_eq!(
                result.stdout,
                b"close_eventfd=1\nclose_epoll=1\nclose_pipe=1\n"
            );
            assert!(result.stderr.is_empty());
            assert!(result.unsupported_syscalls.is_empty());
            captured[idx] = true;
        }
        assert_eq!(captured, [true, true, true], "all three close states seen");
        let result = sb.run();
        assert_eq!(result.status, RunStatus::Exited(0));
        assert_eq!(
            result.stdout,
            b"close_eventfd=1\nclose_epoll=1\nclose_pipe=1\n"
        );
        assert!(result.stderr.is_empty());
        assert!(result.unsupported_syscalls.is_empty());
        assert_eq!(steps, 577);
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
        bad_current.scheduler.current_tid = 999;
        assert!(validate_machine(&bad_current).is_err());

        let mut bad_pid = base.clone();
        bad_pid.tasks.get_mut(&2).unwrap().tid = 3;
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

    #[test]
    fn timer_blocked_pending_and_poll_states_validate_snapshot_and_fork() {
        const TIMER: &[u8] = include_bytes!("../../../guest/fixtures/timer.elf");
        const EXPECTED: &str = "timerfd_periodic=1\ntimerfd_readv=1\ntimerfd_blocking=1\n\
timerfd_poll=1\nposix_signal=1\nposix_none=1\nitimer_eintr=1\nitimer_periodic=1\n\
fork_timers=1\n";
        let make = || {
            Sandbox::builder()
                .program(TIMER)
                .program_name("/bin/timer")
                .file_with_mode("/bin/timer", TIMER.to_vec(), 0o755)
                .max_steps(300_000)
                .build()
                .unwrap()
        };
        let mut sb = make();
        // 0: blocked TimerFdRead; 1: blocked Sleep; 2: blocked EpollWait;
        // 3: pending POSIX timer; 4: pending ITIMER_REAL; 5: blocked ppoll.
        let mut captured = [false; 6];
        let mut guard = 0;
        while sb.state.stop.is_none() && guard < 20_000 {
            let _ = sb.run_steps(1);
            guard += 1;
            let mut conditions = [false; 6];
            for tid in sb.state.kernel.tids() {
                if let Some(thread) = sb.state.kernel.thread(tid) {
                    match &thread.blocked {
                        Some(BlockReason::TimerFdRead { .. }) => conditions[0] = true,
                        Some(BlockReason::Sleep { .. }) => conditions[1] = true,
                        Some(BlockReason::EpollWait { .. }) => conditions[2] = true,
                        Some(BlockReason::Poll { .. }) => conditions[5] = true,
                        _ => {}
                    }
                }
            }
            if let Some(process) = sb.state.kernel.process(1) {
                if process.posix_timers.values().any(|timer| timer.pending) {
                    conditions[3] = true;
                }
                if process.itimer_real.pending {
                    conditions[4] = true;
                }
            }
            for (idx, present) in conditions.iter().enumerate() {
                if !*present || captured[idx] {
                    continue;
                }
                captured[idx] = true;
                assert!(
                    validate_machine(&sb.state).is_ok(),
                    "timer state {idx} must validate"
                );
                let blob = sb.snapshot().unwrap();
                let restored = Sandbox::restore(&blob).unwrap();
                assert_eq!(
                    restored.snapshot().unwrap(),
                    blob,
                    "timer state {idx} must round-trip canonically"
                );
                let mut branch = restored.fork().unwrap();
                let result = branch.run();
                assert_eq!(
                    result.status,
                    RunStatus::Exited(0),
                    "timer state {idx}: stdout: {}\nstderr: {}",
                    String::from_utf8_lossy(&result.stdout),
                    String::from_utf8_lossy(&result.stderr)
                );
                assert_eq!(
                    String::from_utf8_lossy(&result.stdout),
                    EXPECTED,
                    "timer state {idx}"
                );
                assert!(result.stderr.is_empty());
                assert!(result.unsupported_syscalls.is_empty());
            }
            if captured.iter().all(|seen| *seen) {
                break;
            }
        }
        for (idx, seen) in captured.iter().enumerate() {
            assert!(*seen, "timer fixture did not reach captured state {idx}");
        }
    }

    #[test]
    fn thread_targeted_timer_rearmed_after_target_exit_survives_snapshot() {
        const TIMER: &[u8] = include_bytes!("../../../guest/fixtures/timer.elf");
        let make = || {
            Sandbox::builder()
                .program(TIMER)
                .program_name("/bin/timer")
                .arg("target-rearm")
                .max_steps(100_000)
                .build()
                .unwrap()
        };
        let mut sb = make();
        let mut captured = false;
        let mut guard = 0;
        while sb.state.stop.is_none() && guard < 10_000 {
            let _ = sb.run_steps(1);
            guard += 1;
            let active_missing = sb.state.kernel.process(1).is_some_and(|process| {
                process.posix_timers.values().any(|timer| {
                    timer.active
                        && timer.signal().is_some_and(|(_, _, target)| {
                            target.is_some_and(|tid| sb.state.kernel.thread(tid).is_none())
                        })
                })
            });
            if !active_missing {
                continue;
            }
            captured = true;
            assert!(validate_machine(&sb.state).is_ok());
            let blob = sb.snapshot().unwrap();
            let restored = Sandbox::restore(&blob).unwrap();
            assert_eq!(restored.snapshot().unwrap(), blob);
            let mut branch = restored.fork().unwrap();
            let result = branch.run();
            assert_eq!(
                result.status,
                RunStatus::Exited(0),
                "stdout: {}\nstderr: {}",
                String::from_utf8_lossy(&result.stdout),
                String::from_utf8_lossy(&result.stderr)
            );
            assert_eq!(
                String::from_utf8_lossy(&result.stdout),
                "target_rearmed=1\ntarget_stopped=1\n"
            );
            assert!(result.stderr.is_empty());
            assert!(result.unsupported_syscalls.is_empty());
            break;
        }
        assert!(
            captured,
            "fixture did not reach active missing-target state"
        );
        let rest = sb.run();
        assert_eq!(rest.status, RunStatus::Exited(0));
    }
}

#[cfg(test)]
mod m3e_validation_tests {
    use super::*;
    use dinoe_mem::Prot;

    const M2A: &[u8] = include_bytes!("../../../guest/fixtures/m2a.elf");
    const HELLO: &[u8] = include_bytes!("../../../guest/fixtures/hello.elf");

    #[test]
    fn snapshot_path_helpers_are_strict() {
        assert!(is_canonical_guest_path("/dev/null"));
        assert!(is_canonical_guest_path("/"));
        for bad in [
            "",
            "relative",
            "/dev/../dev/null",
            "/dev/./null",
            "/dev//null",
            "/dev/null/",
            "/dev/\0null",
        ] {
            assert!(!is_canonical_guest_path(bad), "{bad:?}");
        }
        assert!(dinoe_kernel::procfs::is_proc_file_path("/proc/1/status"));
        assert!(dinoe_kernel::procfs::is_proc_file_path(
            "/proc/2/task/3/fdinfo/4"
        ));
        for bad in [
            "/proc",
            "/proc/1/fd/0",
            "/proc/1/status/",
            "/proc/self/status",
            "/proc/1/../2/status",
            "/proc/1/status\0",
        ] {
            assert!(!dinoe_kernel::procfs::is_proc_file_path(bad), "{bad:?}");
        }
    }

    #[test]
    fn snapshot_rejects_vm_region_memory_mismatch_and_restores_clean_zombies() {
        let sb = Sandbox::builder()
            .program(M2A)
            .program_name("/bin/m2a")
            .build()
            .unwrap();
        assert!(validate_machine(&sb.state).is_ok());
        let blob = sb.snapshot().unwrap();
        assert_eq!(blob[8..10], SNAPSHOT_VERSION.to_le_bytes());
        assert!(Sandbox::restore(&blob).is_ok());
        let proc = sb.state.kernel.process(1).unwrap();
        assert!(proc.exe_path.is_some());
        assert!(!proc.vm_regions.is_empty());
        let region = proc.vm_regions[0].clone();
        assert!(proc.vm_regions.iter().all(|r| r.is_valid()));

        // Changing an address-space page protection without updating VMA
        // metadata is rejected.
        let mut mismatched = sb.state.clone();
        let flipped = if region.prot == Prot::NONE {
            Prot::READ
        } else {
            Prot::NONE
        };
        mismatched
            .address_spaces
            .get_mut(&1)
            .unwrap()
            .protect(region.start, 4096, flipped)
            .unwrap();
        let err = validate_machine(&mismatched).unwrap_err();
        assert!(
            matches!(&err, Error::Snapshot(message) if message.contains("VM regions")),
            "unexpected error: {err:?}"
        );

        // Unmapping a page covered by a VM region is rejected too.
        let mut unmapped = sb.state.clone();
        unmapped
            .address_spaces
            .get_mut(&1)
            .unwrap()
            .unmap(region.start, 4096)
            .unwrap();
        let err = validate_machine(&unmapped).unwrap_err();
        assert!(matches!(err, Error::Snapshot(_)), "{err:?}");
        // Extra mapped pages without metadata are rejected as well.
        let mut extra = sb.state.clone();
        extra
            .address_spaces
            .get_mut(&1)
            .unwrap()
            .map(0x7100_0000, 4096, Prot::READ)
            .unwrap();
        let err = validate_machine(&extra).unwrap_err();
        assert!(matches!(err, Error::Snapshot(_)), "{err:?}");

        // A normal pid-1 exit produces a valid zombie snapshot whose live
        // proc metadata is cleared but comm/stat survive.
        let mut finished = Sandbox::builder()
            .program(HELLO)
            .program_name("/bin/hello")
            .build()
            .unwrap();
        let result = finished.run();
        assert_eq!(result.status, RunStatus::Exited(0));
        assert!(validate_machine(&finished.state).is_ok());
        let zombie = finished.state.kernel.process(1).unwrap();
        assert!(zombie.is_zombie());
        assert!(zombie.exe_path.is_none());
        assert!(zombie.cmdline.is_empty());
        assert!(zombie.environ.is_empty());
        assert!(zombie.vm_regions.is_empty());
        assert!(!zombie.comm.is_empty());
        let blob = finished.snapshot().unwrap();
        assert_eq!(blob[8..10], SNAPSHOT_VERSION.to_le_bytes());
        let restored = Sandbox::restore(&blob).unwrap();
        assert_eq!(restored.snapshot().unwrap(), blob);
        let restored_zombie = restored.state.kernel.process(1).unwrap();
        assert!(restored_zombie.is_zombie());
        assert!(restored_zombie.exe_path.is_none());
        assert!(restored_zombie.vm_regions.is_empty());
    }
}

#[cfg(test)]
mod m3f_validation_tests {
    use super::*;
    use dinoe_mem::SharedBacking;

    const SHARED: &[u8] = include_bytes!("../../../guest/fixtures/shared.elf");

    fn staged_state() -> MachineState {
        let mut sb = Sandbox::builder()
            .program(SHARED)
            .program_name("/bin/shared")
            .file_with_mode("/bin/shared", SHARED.to_vec(), 0o755)
            .arg("staged")
            .build()
            .unwrap();
        let result = sb.run_steps(3000);
        assert_eq!(result.status, RunStatus::StepLimit);
        sb.state
    }

    fn first_shared_page(
        state: &MachineState,
        wanted: impl Fn(SharedBacking) -> bool,
    ) -> (u64, u64, SharedBacking) {
        for (&asid, memory) in &state.address_spaces {
            for (addr, meta) in memory.shared_entries() {
                if wanted(meta.backing) {
                    return (asid, addr, meta.backing);
                }
            }
        }
        panic!("no matching shared page in state");
    }

    #[test]
    fn shared_snapshot_validation_accepts_detached_and_rejects_malformed_backings() {
        let state = staged_state();
        assert!(validate_machine(&state).is_ok());

        let mut saw_attached = false;
        let mut saw_detached = false;
        let mut saw_anonymous = false;
        for memory in state.address_spaces.values() {
            for (_, meta) in memory.shared_entries() {
                match meta.backing {
                    SharedBacking::File {
                        inode,
                        detached: false,
                    } => {
                        assert_eq!(
                            state.kernel.fs().inode_info(inode).unwrap().kind,
                            FileKind::File
                        );
                        saw_attached = true;
                    }
                    SharedBacking::File {
                        inode,
                        detached: true,
                    } => {
                        assert!(state.kernel.fs().inode_info(inode).is_none());
                        saw_detached = true;
                    }
                    SharedBacking::Anonymous { id } => {
                        assert!(id > 0 && id < state.kernel.next_anon_shared_id());
                        saw_anonymous = true;
                    }
                }
            }
        }
        assert!(saw_attached && saw_detached && saw_anonymous);

        // Marking an existing inode detached is rejected.
        let (asid, addr, backing) = first_shared_page(&state, |b| {
            matches!(
                b,
                SharedBacking::File {
                    detached: false,
                    ..
                }
            )
        });
        let SharedBacking::File { inode, .. } = backing else {
            unreachable!()
        };
        let mut bad = state.clone();
        let data = bad.address_spaces[&asid].shared_page_copy(addr).unwrap();
        bad.address_spaces
            .get_mut(&asid)
            .unwrap()
            .refresh_shared_page(
                addr,
                &data,
                SharedBacking::File {
                    inode,
                    detached: true,
                },
            )
            .unwrap();
        let err = validate_machine(&bad).unwrap_err();
        assert!(
            matches!(&err, Error::Snapshot(msg) if msg.contains("detached shared mapping")),
            "{err:?}"
        );

        // Attached file backing referencing a missing inode is rejected.
        let mut bad = state.clone();
        let data = bad.address_spaces[&asid].shared_page_copy(addr).unwrap();
        bad.address_spaces
            .get_mut(&asid)
            .unwrap()
            .refresh_shared_page(
                addr,
                &data,
                SharedBacking::File {
                    inode: 9_999_999,
                    detached: false,
                },
            )
            .unwrap();
        let err = validate_machine(&bad).unwrap_err();
        assert!(
            matches!(&err, Error::Snapshot(msg) if msg.contains("missing or non-file inode")),
            "{err:?}"
        );

        // Anonymous id at/next beyond the kernel counter is rejected.
        let (asid_a, addr_a, backing_a) =
            first_shared_page(&state, |b| matches!(b, SharedBacking::Anonymous { .. }));
        let SharedBacking::Anonymous { id } = backing_a else {
            unreachable!()
        };
        let mut bad = state.clone();
        let data = bad.address_spaces[&asid_a]
            .shared_page_copy(addr_a)
            .unwrap();
        bad.address_spaces
            .get_mut(&asid_a)
            .unwrap()
            .refresh_shared_page(
                addr_a,
                &data,
                SharedBacking::Anonymous {
                    id: bad.kernel.next_anon_shared_id(),
                },
            )
            .unwrap();
        let err = validate_machine(&bad).unwrap_err();
        assert!(
            matches!(&err, Error::Snapshot(msg) if msg.contains("invalid anonymous backing")),
            "{err:?}"
        );

        // Shared aliases with differing bytes are rejected.
        let mut bad = state.clone();
        let mut alias = None;
        'search: for (&other_asid, memory) in &state.address_spaces {
            for (other_addr, meta) in memory.shared_entries() {
                if meta.backing == backing
                    && meta.offset == 0
                    && (other_asid, other_addr) != (asid, addr)
                {
                    alias = Some((other_asid, other_addr));
                    break 'search;
                }
            }
        }
        let (other_asid, other_addr) =
            alias.expect("staged shared file mapping should have an alias");
        let mut changed = state.address_spaces[&asid].shared_page_copy(addr).unwrap();
        changed[0] ^= 0xff;
        let changed = changed;
        bad.address_spaces
            .get_mut(&other_asid)
            .unwrap()
            .refresh_shared_page(other_addr, &changed, backing)
            .unwrap();
        let err = validate_machine(&bad).unwrap_err();
        assert!(
            matches!(&err, Error::Snapshot(msg) if msg.contains("disagree")),
            "{err:?}"
        );

        // A shared file page backing inode must match its VM region inode.
        let other_inode = state.kernel.fs().node_info("/bin/shared").unwrap().ino;
        assert_ne!(other_inode, inode);
        let mut bad = state.clone();
        bad.address_spaces
            .get_mut(&asid)
            .unwrap()
            .refresh_shared_page(
                addr,
                &data,
                SharedBacking::File {
                    inode: other_inode,
                    detached: false,
                },
            )
            .unwrap();
        let err = validate_machine(&bad).unwrap_err();
        assert!(
            matches!(&err, Error::Snapshot(msg) if msg.contains("does not match VM region inode")),
            "{err:?}"
        );

        // Detached file backings must use a historical inode id below
        // MemFs::next_inode so a future allocation cannot revive them.
        let future_inode = state.kernel.fs().next_inode();
        let mut bad = state.clone();
        bad.address_spaces
            .get_mut(&asid)
            .unwrap()
            .refresh_shared_page(
                addr,
                &data,
                SharedBacking::File {
                    inode: future_inode,
                    detached: true,
                },
            )
            .unwrap();
        let err = validate_machine(&bad).unwrap_err();
        assert!(
            matches!(&err, Error::Snapshot(msg) if msg.contains("invalid detached shared mapping inode")),
            "{err:?}"
        );

        // Anonymous shared layout must keep offset - page_addr constant for an
        // id across mprotect splits, partial unmaps and address spaces.
        let (anon_asid, anon_addr, anon_backing) =
            first_shared_page(&state, |b| matches!(b, SharedBacking::Anonymous { .. }));
        let SharedBacking::Anonymous { id: anon_id } = anon_backing else {
            unreachable!()
        };
        let anon_prot = state.address_spaces[&anon_asid]
            .regions()
            .into_iter()
            .find(|&(start, end, _, shared)| shared && start <= anon_addr && anon_addr < end)
            .map(|(_, _, prot, _)| prot)
            .unwrap();
        let anon_data = state.address_spaces[&anon_asid]
            .shared_page_copy(anon_addr)
            .unwrap();
        let anon_offset = state.address_spaces[&anon_asid]
            .shared_page_at(anon_addr)
            .unwrap()
            .offset;
        let mut bad = state.clone();
        let memory = bad.address_spaces.get_mut(&anon_asid).unwrap();
        memory.unmap(anon_addr, dinoe_abi::PAGE_SIZE).unwrap();
        memory
            .map_shared(
                anon_addr,
                dinoe_abi::PAGE_SIZE,
                anon_prot,
                SharedBacking::Anonymous { id: anon_id },
                anon_offset + PAGE_SIZE_U64,
            )
            .unwrap();
        memory
            .refresh_shared_page(
                anon_addr,
                &anon_data,
                SharedBacking::Anonymous { id: anon_id },
            )
            .unwrap();
        let err = validate_machine(&bad).unwrap_err();
        assert!(
            matches!(&err, Error::Snapshot(msg) if msg.contains("inconsistent address/offset layout")),
            "{err:?}"
        );

        // Removing a shared page breaks VMA/address-space agreement.
        let mut bad = state.clone();
        bad.address_spaces
            .get_mut(&asid)
            .unwrap()
            .unmap(addr, dinoe_abi::PAGE_SIZE)
            .unwrap();
        let err = validate_machine(&bad).unwrap_err();
        assert!(
            matches!(&err, Error::Snapshot(msg) if msg.contains("VM regions")),
            "{err:?}"
        );
        // Keep the original anonymous id observed for diagnostics/coverage.
        assert!(id > 0);
    }
}

#[cfg(test)]
mod net_core_tests {
    use super::*;
    use dinoe_abi::PAGE_SIZE;
    use dinoe_abi::socket::{
        AF_INET, AF_INET6, IPPROTO_IPV6, IPPROTO_UDP, IPV6_V6ONLY, SO_BROADCAST, SO_KEEPALIVE,
        SO_RCVTIMEO, SO_REUSEADDR, SO_SNDTIMEO, SOCK_DGRAM, SOCK_NONBLOCK, SOCK_STREAM, SOL_SOCKET,
    };
    use dinoe_abi::sysno::Sysno;
    use dinoe_mem::Prot;

    const M2A: &[u8] = include_bytes!("../../../guest/fixtures/m2a.elf");
    const NETUDPWAIT: &[u8] = include_bytes!("../../../guest/fixtures/netudpwait.elf");
    const NETUDPDEADLINE: &[u8] = include_bytes!("../../../guest/fixtures/netudpdeadline.elf");
    const NETUDPSENDQUEUE: &[u8] = include_bytes!("../../../guest/fixtures/netudpsendqueue.elf");
    const NETUDPFORK: &[u8] = include_bytes!("../../../guest/fixtures/netudpfork.elf");
    const UDPSERVERFORK: &[u8] = include_bytes!("../../../guest/fixtures/udpserverfork.elf");
    const NETUDPFRESHRECV: &[u8] = include_bytes!("../../../guest/fixtures/netudpfreshrecv.elf");
    const CODE: u64 = 0x1_0000;
    const DATA: u64 = 0x4_0000;

    fn udp_policy(port: u16) -> NetworkPolicy {
        NetworkPolicy::new()
            .allow_udp("127.0.0.1".parse().unwrap(), port)
            .unwrap()
    }

    fn sandbox_with(program: &[u8], name: &str, policy: NetworkPolicy) -> Sandbox {
        Sandbox::builder()
            .program(program)
            .program_name(name)
            .network_policy(policy)
            .build()
            .unwrap()
    }

    fn inject_io(
        sb: &mut Sandbox,
        nr: Sysno,
        args: [u64; 6],
        writes: &[(u64, &[u8])],
        reads: &[(u64, usize)],
    ) -> (SyscallOutcome, i64, Vec<Vec<u8>>) {
        let mut cpu = CpuState::new(CODE, DATA + 0xf000);
        cpu.set_reg(8, nr.as_u64());
        for (i, arg) in args.iter().enumerate() {
            cpu.set_reg(i, *arg);
        }
        let mut mem = GuestMemory::new();
        mem.map(DATA, 8 * PAGE_SIZE, Prot::READ_WRITE).unwrap();
        for (addr, bytes) in writes {
            mem.write(*addr, bytes).unwrap();
        }
        let pages = mem.page_count();
        let outcome = sb
            .state
            .kernel
            .service_syscall(1, &mut cpu, &mut mem, pages);
        let read_back = reads
            .iter()
            .map(|(addr, len)| mem.read(*addr, *len).unwrap())
            .collect();
        let (outcome, value) = (outcome, cpu.reg(0) as i64);
        (outcome, value, read_back)
    }

    fn inject_socket_udp(sb: &mut Sandbox, domain: u32, nonblock: bool) -> i64 {
        let mut flags = SOCK_DGRAM;
        if nonblock {
            flags |= SOCK_NONBLOCK;
        }
        let (outcome, fd) = inject(
            sb,
            Sysno::Socket,
            [
                u64::from(domain),
                u64::from(flags),
                u64::from(IPPROTO_UDP),
                0,
                0,
                0,
            ],
        );
        assert_eq!(outcome, SyscallOutcome::Completed);
        assert!(fd >= 0, "udp socket failed: {fd}");
        fd
    }

    fn inject_connect_v4(sb: &mut Sandbox, fd: i64, port: u16) -> (SyscallOutcome, i64) {
        let mut raw = Vec::with_capacity(16);
        raw.extend_from_slice(&(AF_INET as u16).to_le_bytes());
        raw.extend_from_slice(&port.to_be_bytes());
        raw.extend_from_slice(&[127, 0, 0, 1]);
        raw.extend_from_slice(&[0u8; 8]);
        let mut cpu = CpuState::new(CODE, DATA + 0xf000);
        cpu.set_reg(8, Sysno::Connect.as_u64());
        cpu.set_reg(0, fd as u64);
        cpu.set_reg(1, DATA);
        cpu.set_reg(2, 16);
        let mut mem = GuestMemory::new();
        mem.map(DATA, 8 * PAGE_SIZE, Prot::READ_WRITE).unwrap();
        mem.write(DATA, &raw).unwrap();
        let pages = mem.page_count();
        let outcome = sb
            .state
            .kernel
            .service_syscall(1, &mut cpu, &mut mem, pages);
        (outcome, cpu.reg(0) as i64)
    }

    fn inject_set_opt_int(sb: &mut Sandbox, fd: i64, level: u32, opt: u32, value: i32) {
        let bytes = value.to_le_bytes();
        let (outcome, result, _) = inject_io(
            sb,
            Sysno::Setsockopt,
            [fd as u64, u64::from(level), u64::from(opt), DATA, 4, 0],
            &[(DATA, &bytes)],
            &[],
        );
        assert_eq!(outcome, SyscallOutcome::Completed);
        assert_eq!(result, 0, "setsockopt level {level} opt {opt}");
    }

    fn inject_set_timeval(sb: &mut Sandbox, fd: i64, opt: u32, sec: i64, usec: i64) {
        let mut raw = [0u8; 16];
        raw[0..8].copy_from_slice(&sec.to_le_bytes());
        raw[8..16].copy_from_slice(&usec.to_le_bytes());
        let (outcome, result, _) = inject_io(
            sb,
            Sysno::Setsockopt,
            [
                fd as u64,
                u64::from(SOL_SOCKET),
                u64::from(opt),
                DATA,
                16,
                0,
            ],
            &[(DATA, &raw)],
            &[],
        );
        assert_eq!(outcome, SyscallOutcome::Completed);
        assert_eq!(result, 0, "setsockopt timeout {opt}");
    }

    fn crafted_envelope_blob(sb: &Sandbox) -> Vec<u8> {
        let envelope = SnapshotEnvelope {
            step_limit: sb.step_limit,
            state: sb.state.clone(),
        };
        let payload = postcard::to_stdvec(&envelope).unwrap();
        let mut blob = Vec::new();
        blob.extend_from_slice(SNAPSHOT_MAGIC);
        blob.extend_from_slice(&SNAPSHOT_VERSION.to_le_bytes());
        blob.extend_from_slice(&fnv1a64(&payload).to_le_bytes());
        blob.extend_from_slice(&payload);
        blob
    }

    fn closed_fd(sb: &mut Sandbox, fd: i64) {
        let (outcome, result) = inject(sb, Sysno::Close, [fd as u64, 0, 0, 0, 0, 0]);
        assert_eq!(outcome, SyscallOutcome::Completed);
        assert_eq!(result, 0);
    }

    fn drain_udp_close(sb: &mut Sandbox) {
        while let Some(request) = sb.pending_network_requests().first().cloned() {
            assert!(
                matches!(request, NetworkRequest::UdpClose { .. }),
                "unexpected pending request {request:?}"
            );
            sb.complete_network_request(NetworkCompletion::Close {
                request_id: request.request_id(),
            })
            .unwrap();
        }
    }

    fn policy() -> NetworkPolicy {
        NetworkPolicy::new()
            .allow_tcp("127.0.0.1".parse().unwrap(), 8080)
            .unwrap()
    }

    fn sandbox() -> Sandbox {
        Sandbox::builder()
            .program(M2A)
            .program_name("/bin/m2a")
            .network_policy(policy())
            .build()
            .unwrap()
    }

    fn inject(sb: &mut Sandbox, nr: Sysno, args: [u64; 6]) -> (SyscallOutcome, i64) {
        let mut cpu = CpuState::new(CODE, DATA + 0xf000);
        cpu.set_reg(8, nr.as_u64());
        for (i, arg) in args.iter().enumerate() {
            cpu.set_reg(i, *arg);
        }
        let mut mem = GuestMemory::new();
        mem.map(DATA, 8 * PAGE_SIZE, Prot::READ_WRITE).unwrap();
        let pages = mem.page_count();
        let outcome = sb
            .state
            .kernel
            .service_syscall(1, &mut cpu, &mut mem, pages);
        (outcome, cpu.reg(0) as i64)
    }

    fn inject_connect(sb: &mut Sandbox, fd: i64) -> (SyscallOutcome, i64) {
        let mut cpu = CpuState::new(CODE, DATA + 0xf000);
        cpu.set_reg(8, Sysno::Connect.as_u64());
        cpu.set_reg(0, fd as u64);
        cpu.set_reg(1, DATA);
        cpu.set_reg(2, 16);
        let mut raw = Vec::with_capacity(16);
        raw.extend_from_slice(&(AF_INET as u16).to_le_bytes());
        raw.extend_from_slice(&8080u16.to_be_bytes());
        raw.extend_from_slice(&[127, 0, 0, 1]);
        raw.extend_from_slice(&[0u8; 8]);
        let mut mem = GuestMemory::new();
        mem.map(DATA, 8 * PAGE_SIZE, Prot::READ_WRITE).unwrap();
        mem.write(DATA, &raw).unwrap();
        let pages = mem.page_count();
        let outcome = sb
            .state
            .kernel
            .service_syscall(1, &mut cpu, &mut mem, pages);
        (outcome, cpu.reg(0) as i64)
    }

    #[test]
    fn network_policy_unconnected_sockets_snapshot_and_fork() {
        let mut sb = sandbox();
        assert_eq!(sb.state.kernel.network_policy(), &policy());
        assert!(sb.snapshot().is_ok());
        let blob = sb.snapshot().unwrap();
        let restored = Sandbox::restore(&blob).unwrap();
        assert_eq!(restored.snapshot().unwrap(), blob);
        assert_eq!(restored.state.kernel.network_policy(), &policy());
        let forked = sb.fork().unwrap();
        assert_eq!(forked.snapshot().unwrap(), blob);

        // Unconnected socket with options is snapshot/fork safe.
        let (outcome, fd) = inject(
            &mut sb,
            Sysno::Socket,
            [
                u64::from(AF_INET),
                u64::from(SOCK_STREAM | SOCK_NONBLOCK),
                0,
                0,
                0,
                0,
            ],
        );
        assert_eq!(outcome, SyscallOutcome::Completed);
        assert_eq!(fd, 3);
        let blob = sb.snapshot().unwrap();
        assert_eq!(Sandbox::restore(&blob).unwrap().snapshot().unwrap(), blob);
        let forked = sb.fork().unwrap();
        assert_eq!(forked.snapshot().unwrap(), blob);

        // Live connecting/nonblocking state rejects snapshot and host fork.
        let (outcome, result) = inject_connect(&mut sb, fd);
        assert_eq!(outcome, SyscallOutcome::Completed);
        assert_eq!(result, -(dinoe_abi::errno::Errno::InProgress as i64));
        assert_eq!(sb.pending_network_count(), 1);
        // A crafted current-version blob containing live network state is rejected on restore.
        let live_envelope = SnapshotEnvelope {
            step_limit: sb.step_limit,
            state: sb.state.clone(),
        };
        let live_payload = postcard::to_stdvec(&live_envelope).unwrap();
        let mut live_blob = Vec::new();
        live_blob.extend_from_slice(SNAPSHOT_MAGIC);
        live_blob.extend_from_slice(&SNAPSHOT_VERSION.to_le_bytes());
        live_blob.extend_from_slice(&fnv1a64(&live_payload).to_le_bytes());
        live_blob.extend_from_slice(&live_payload);
        let err = Sandbox::restore(&live_blob).unwrap_err();
        assert!(
            matches!(err, Error::Snapshot(ref msg) if msg.contains("pending network") || msg.contains("live network")),
            "{err:?}"
        );
        let err = sb.snapshot().unwrap_err();
        assert!(
            matches!(err, Error::Snapshot(ref msg) if msg.contains("pending network")),
            "{err:?}"
        );
        let err = sb.fork().unwrap_err();
        assert!(
            matches!(err, Error::Fork(ref msg) if msg.contains("live host") || msg.contains("pending network")),
            "{err:?}"
        );
        // Complete connect: live connected socket still rejects snapshot/fork.
        let request = sb.pending_network_requests().remove(0);
        assert!(matches!(request, NetworkRequest::Connect { .. }));
        sb.complete_network_request(NetworkCompletion::Connect {
            request_id: request.request_id(),
            result: Ok(NetworkEndpoint::from_ip(
                "127.0.0.1".parse().unwrap(),
                40000,
            )),
        })
        .unwrap();
        assert_eq!(sb.pending_network_count(), 1, "standing Recv request");
        let err = sb.snapshot().unwrap_err();
        assert!(
            matches!(err, Error::Snapshot(ref msg) if msg.contains("live network") || msg.contains("pending network")),
            "{err:?}"
        );
        assert!(matches!(sb.fork(), Err(Error::Fork(_))));
        // Closing removes the live socket and queues a host Close request.
        let (outcome, result) = inject(&mut sb, Sysno::Close, [fd as u64, 0, 0, 0, 0, 0]);
        assert_eq!(outcome, SyscallOutcome::Completed);
        assert_eq!(result, 0);
        assert_eq!(sb.pending_network_count(), 1);
        assert!(matches!(sb.snapshot(), Err(Error::Snapshot(_))));
        let close = sb.pending_network_requests().remove(0);
        assert!(matches!(close, NetworkRequest::Close { .. }));
        sb.complete_network_request(NetworkCompletion::Close {
            request_id: close.request_id(),
        })
        .unwrap();
        assert_eq!(sb.pending_network_count(), 0);
        let blob = sb.snapshot().unwrap();
        let restored = Sandbox::restore(&blob).unwrap();
        assert_eq!(restored.snapshot().unwrap(), blob);
        assert!(sb.fork().is_ok());

        // Older snapshot versions are rejected by current restore.
        let mut v14 = blob.clone();
        v14[8..10].copy_from_slice(&14u16.to_le_bytes());
        assert!(matches!(Sandbox::restore(&v14), Err(Error::Snapshot(_))));
        let mut v13 = blob.clone();
        v13[8..10].copy_from_slice(&13u16.to_le_bytes());
        assert!(matches!(Sandbox::restore(&v13), Err(Error::Snapshot(_))));

        // After live-state cleanup, a fresh envelope round-trips exactly.
        let envelope = SnapshotEnvelope {
            step_limit: sb.step_limit,
            state: sb.state.clone(),
        };
        let payload = postcard::to_stdvec(&envelope).unwrap();
        let mut crafted = Vec::new();
        crafted.extend_from_slice(SNAPSHOT_MAGIC);
        crafted.extend_from_slice(&SNAPSHOT_VERSION.to_le_bytes());
        crafted.extend_from_slice(&fnv1a64(&payload).to_le_bytes());
        crafted.extend_from_slice(&payload);
        assert_eq!(
            Sandbox::restore(&crafted).unwrap().snapshot().unwrap(),
            blob
        );
    }

    #[test]
    fn run_steps_reports_network_wait_for_blocked_connect_and_poll() {
        let mut sb = sandbox();
        let (outcome, fd) = inject(
            &mut sb,
            Sysno::Socket,
            [u64::from(AF_INET), u64::from(SOCK_STREAM), 0, 0, 0, 0],
        );
        assert_eq!(outcome, SyscallOutcome::Completed);
        assert_eq!(fd, 3);
        // Blocking connect starts a host request and leaves thread 1 blocked.
        let (outcome, _) = inject_connect(&mut sb, fd);
        assert_eq!(outcome, SyscallOutcome::Blocked);
        assert_eq!(sb.pending_network_count(), 1);
        assert_eq!(sb.state.kernel.next_wake_deadline_ns(), None);
        let result = sb.run_steps(10);
        assert_eq!(result.status, RunStatus::NetworkWait);
        assert_eq!(result.steps, 0);
        assert!(sb.state.stop.is_none(), "NetworkWait is not terminal");

        // Complete connect; pending Recv keeps host mediation relevant.
        let request = sb.pending_network_requests().remove(0);
        sb.complete_network_request(NetworkCompletion::Connect {
            request_id: request.request_id(),
            result: Ok(NetworkEndpoint::from_ip(
                "127.0.0.1".parse().unwrap(),
                40010,
            )),
        })
        .unwrap();
        assert_eq!(sb.pending_network_count(), 1);
        assert_eq!(sb.state.stop, None);

        // A crafted invalid completion is rejected cleanly.
        let err = sb
            .complete_network_request(NetworkCompletion::Close {
                request_id: 999_999,
            })
            .unwrap_err();
        assert!(matches!(err, Error::Network(_)));
        assert!(sb.complete_network_bytes(&[0]).is_err());
        assert!(sb.pending_network_bytes().is_ok());
    }

    #[test]
    fn waitall_partial_data_yields_network_wait_without_spinning() {
        const NETWAITALL: &[u8] = include_bytes!("../../../guest/fixtures/netwaitall.elf");
        let mut sb = Sandbox::builder()
            .program(NETWAITALL)
            .program_name("/bin/netwaitall")
            .network_policy(policy())
            .build()
            .unwrap();
        let result = sb.run_steps(10_000);
        assert_eq!(result.status, RunStatus::NetworkWait);
        let connect = sb.pending_network_requests().remove(0);
        assert!(matches!(connect, NetworkRequest::Connect { .. }));
        sb.complete_network_request(NetworkCompletion::Connect {
            request_id: connect.request_id(),
            result: Ok(NetworkEndpoint::from_ip(
                "127.0.0.1".parse().unwrap(),
                40050,
            )),
        })
        .unwrap();

        // The guest issues blocking MSG_WAITALL(5) and blocks on the standing Recv.
        let result = sb.run_steps(10_000);
        assert_eq!(result.status, RunStatus::NetworkWait);
        let recv = sb.pending_network_requests().remove(0);
        assert!(matches!(recv, NetworkRequest::Recv { .. }));
        sb.complete_network_request(NetworkCompletion::Recv {
            request_id: recv.request_id(),
            result: Ok(Some(b"ab".to_vec())),
        })
        .unwrap();

        // Two of five bytes must not wake a blocking retry into a spin; the
        // rearmed standing Recv keeps the run in NetworkWait with zero steps.
        let result = sb.run_steps(10_000);
        assert_eq!(result.status, RunStatus::NetworkWait);
        assert_eq!(result.steps, 0);
        let recv2 = sb.pending_network_requests().remove(0);
        assert!(matches!(recv2, NetworkRequest::Recv { .. }));
        sb.complete_network_request(NetworkCompletion::Recv {
            request_id: recv2.request_id(),
            result: Ok(None),
        })
        .unwrap();

        // EOF wakes the retry, which returns the two buffered bytes.
        let result = sb.run_steps(1_000_000);
        assert_eq!(
            result.status,
            RunStatus::Exited(0),
            "stdout={:?}",
            String::from_utf8_lossy(&result.stdout)
        );
        assert_eq!(result.stdout, b"recv=2\n");
        while let Some(request) = sb.pending_network_requests().first().cloned() {
            assert!(matches!(request, NetworkRequest::Close { .. }));
            sb.complete_network_request(NetworkCompletion::Close {
                request_id: request.request_id(),
            })
            .unwrap();
        }
    }

    #[test]
    fn udp_policy_options_snapshot_and_fork_roundtrip() {
        let policy = NetworkPolicy::new()
            .allow_tcp("127.0.0.1".parse().unwrap(), 8080)
            .unwrap()
            .allow_udp("127.0.0.1".parse().unwrap(), 9090)
            .unwrap()
            .allow_udp("127.0.0.1".parse().unwrap(), 9091)
            .unwrap()
            .allow_udp("::1".parse().unwrap(), 9090)
            .unwrap();
        assert!(policy.allows(
            NetworkEndpoint::from_ip("127.0.0.1".parse().unwrap(), 9090),
            NetworkProtocol::Udp
        ));
        assert!(!policy.allows(
            NetworkEndpoint::from_ip("127.0.0.1".parse().unwrap(), 9090),
            NetworkProtocol::Tcp
        ));
        assert!(!policy.allows(
            NetworkEndpoint::from_ip("127.0.0.1".parse().unwrap(), 8080),
            NetworkProtocol::Udp
        ));
        let mut sb = sandbox_with(M2A, "/bin/m2a", policy.clone());
        let fd4 = inject_socket_udp(&mut sb, AF_INET, true);
        let fd6 = inject_socket_udp(&mut sb, AF_INET6, true);
        for (opt, value) in [(SO_REUSEADDR, 1), (SO_BROADCAST, 1), (SO_KEEPALIVE, 1)] {
            inject_set_opt_int(&mut sb, fd4, SOL_SOCKET, opt, value);
        }
        inject_set_timeval(&mut sb, fd4, SO_RCVTIMEO, 1, 500_000);
        inject_set_timeval(&mut sb, fd4, SO_SNDTIMEO, 2, 0);
        inject_set_opt_int(&mut sb, fd6, IPPROTO_IPV6, IPV6_V6ONLY, 1);

        let blob = sb.snapshot().unwrap();
        assert_eq!(&blob[..8], b"DINOESNP");
        assert_eq!(blob[8..10], SNAPSHOT_VERSION.to_le_bytes());
        let mut restored = Sandbox::restore(&blob).unwrap();
        assert_eq!(restored.state.kernel.network_policy(), &policy);
        assert_eq!(restored.snapshot().unwrap(), blob);
        let forked = sb.fork().unwrap();
        assert_eq!(forked.snapshot().unwrap(), blob);

        for state in [&restored, &forked] {
            let socks = state.state.kernel.net_sockets();
            assert_eq!(socks.len(), 2);
            let s4 = socks
                .values()
                .find(|s| s.domain == NetDomain::Ipv4)
                .unwrap();
            assert_eq!(s4.kind, NetSocketKind::Datagram);
            assert_eq!(s4.state, NetState::Datagram);
            assert!(s4.nonblock);
            assert!(s4.reuseaddr && s4.broadcast && s4.keepalive);
            assert_eq!(s4.recv_timeout_ns, 1_500_000_000);
            assert_eq!(s4.send_timeout_ns, 2_000_000_000);
            assert!(!s4.v6only);
            let s6 = socks
                .values()
                .find(|s| s.domain == NetDomain::Ipv6)
                .unwrap();
            assert_eq!(s6.kind, NetSocketKind::Datagram);
            assert_eq!(s6.state, NetState::Datagram);
            assert!(s6.v6only);
            assert_eq!(state.state.kernel.validate_network_state(), Ok(()));
        }

        let len_bytes = 4u32.to_le_bytes();
        let (outcome, result, reads) = inject_io(
            &mut restored,
            Sysno::Getsockopt,
            [
                fd4 as u64,
                u64::from(SOL_SOCKET),
                u64::from(SO_BROADCAST),
                DATA,
                DATA + 0x100,
                0,
            ],
            &[(DATA + 0x100, &len_bytes)],
            &[(DATA, 4), (DATA + 0x100, 4)],
        );
        assert_eq!(outcome, SyscallOutcome::Completed);
        assert_eq!(result, 0);
        assert_eq!(reads[0], 1i32.to_le_bytes());
        assert_eq!(reads[1], 4u32.to_le_bytes());
        let (outcome, result, reads) = inject_io(
            &mut restored,
            Sysno::Getsockopt,
            [
                fd6 as u64,
                u64::from(IPPROTO_IPV6),
                u64::from(IPV6_V6ONLY),
                DATA,
                DATA + 0x100,
                0,
            ],
            &[(DATA + 0x100, &len_bytes)],
            &[(DATA, 4)],
        );
        assert_eq!(outcome, SyscallOutcome::Completed);
        assert_eq!(result, 0);
        assert_eq!(reads[0], 1i32.to_le_bytes());

        for old_version in [15u16, 14u16, 13u16, 12u16] {
            let mut bad = blob.clone();
            bad[8..10].copy_from_slice(&old_version.to_le_bytes());
            let err = Sandbox::restore(&bad).unwrap_err();
            assert!(
                matches!(err, Error::Snapshot(ref message)
                    if message.contains("unsupported version")
                        && message.contains(&old_version.to_string())
                        && message.contains(&format!("expected {SNAPSHOT_VERSION}"))),
                "{err:?}"
            );
        }
    }

    #[test]
    fn udp_live_states_reject_snapshot_fork_and_crafted_restore() {
        let mut sb = sandbox_with(M2A, "/bin/m2a", udp_policy(9090));
        let fd = inject_socket_udp(&mut sb, AF_INET, true);
        assert!(sb.snapshot().is_ok());
        let (outcome, result) = inject_connect_v4(&mut sb, fd, 9090);
        assert_eq!(outcome, SyscallOutcome::Completed);
        assert_eq!(result, 0);
        assert_eq!(sb.pending_network_count(), 1);
        let open = sb.pending_network_requests().remove(0);
        let open_id = match open {
            NetworkRequest::UdpOpen {
                request_id,
                family: NetDomain::Ipv4,
                v6only: false,
                ..
            } => request_id,
            other => panic!("unexpected request {other:?}"),
        };
        for err in [
            sb.snapshot().unwrap_err(),
            Sandbox::restore(&crafted_envelope_blob(&sb)).unwrap_err(),
        ] {
            assert!(
                matches!(err, Error::Snapshot(ref msg)
                    if msg.contains("pending network") || msg.contains("live network")),
                "{err:?}"
            );
        }
        assert!(matches!(sb.fork(), Err(Error::Fork(_))));

        // Completed open leaves a standing UdpRecv pending; still live.
        sb.complete_network_request(NetworkCompletion::UdpOpen {
            request_id: open_id,
            result: Ok(NetworkEndpoint::from_ip("0.0.0.0".parse().unwrap(), 40000)),
        })
        .unwrap();
        let pending = sb.pending_network_requests();
        assert_eq!(pending.len(), 1);
        let recv_id = match pending[0] {
            NetworkRequest::UdpRecv { request_id, .. } => request_id,
            ref other => panic!("unexpected request {other:?}"),
        };
        assert!(sb.snapshot().is_err());
        assert!(matches!(sb.fork(), Err(Error::Fork(_))));
        assert!(Sandbox::restore(&crafted_envelope_blob(&sb)).is_err());

        // Queued datagram + rearmed receive still rejects snapshot/fork.
        sb.complete_network_request(NetworkCompletion::UdpRecv {
            request_id: recv_id,
            result: Ok(UdpDatagram {
                source: NetworkEndpoint::from_ip("127.0.0.1".parse().unwrap(), 9090),
                data: b"queued".to_vec(),
            }),
        })
        .unwrap();
        assert_eq!(sb.pending_network_count(), 1);
        assert!(sb.snapshot().is_err());
        assert!(Sandbox::restore(&crafted_envelope_blob(&sb)).is_err());

        // Close cancels the standing receive and queues only UdpClose.
        closed_fd(&mut sb, fd);
        let pending = sb.pending_network_requests();
        assert_eq!(pending.len(), 1);
        assert!(matches!(pending[0], NetworkRequest::UdpClose { .. }));
        assert!(sb.snapshot().is_err());
        sb.complete_network_request(NetworkCompletion::Close {
            request_id: pending[0].request_id(),
        })
        .unwrap();
        assert_eq!(sb.pending_network_count(), 0);
        let blob = sb.snapshot().unwrap();
        assert_eq!(Sandbox::restore(&blob).unwrap().snapshot().unwrap(), blob);
        assert!(sb.fork().is_ok());

        // A failed host open leaves a live socket (peer + one-shot error) with
        // no pending requests; snapshot/fork/crafted restore still reject it
        // through live-socket validation rather than the request budget.
        let fd2 = inject_socket_udp(&mut sb, AF_INET, true);
        let (outcome, result) = inject_connect_v4(&mut sb, fd2, 9090);
        assert_eq!(outcome, SyscallOutcome::Completed);
        assert_eq!(result, 0);
        let open = sb.pending_network_requests().remove(0);
        let open_id = match open {
            NetworkRequest::UdpOpen { request_id, .. } => request_id,
            other => panic!("unexpected request {other:?}"),
        };
        sb.complete_network_request(NetworkCompletion::UdpOpen {
            request_id: open_id,
            result: Err(NetError::NoBuffer),
        })
        .unwrap();
        assert_eq!(sb.pending_network_count(), 0);
        let err = sb.snapshot().unwrap_err();
        assert!(
            matches!(err, Error::Snapshot(ref msg) if msg.contains("live network socket")),
            "{err:?}"
        );
        let err = Sandbox::restore(&crafted_envelope_blob(&sb)).unwrap_err();
        assert!(
            matches!(err, Error::Snapshot(ref msg) if msg.contains("live network socket")),
            "{err:?}"
        );
        assert!(matches!(sb.fork(), Err(Error::Fork(ref msg)) if msg.contains("live network")));
        // Detached (never attached) close needs no host UdpClose request.
        closed_fd(&mut sb, fd2);
        assert_eq!(sb.pending_network_count(), 0);
        assert!(sb.snapshot().is_ok());
    }

    #[test]
    fn udp_wait_fixture_pump_data_and_zero_length_datagrams() {
        for data in [b"ok".as_slice(), b"".as_slice()] {
            let mut sb = sandbox_with(NETUDPWAIT, "/bin/netudpwait", udp_policy(8080));
            let result = sb.run_steps(100_000);
            assert_eq!(result.status, RunStatus::NetworkWait, "{result:?}");
            let open = sb.pending_network_requests().remove(0);
            let open_id = match open {
                NetworkRequest::UdpOpen {
                    request_id,
                    family: NetDomain::Ipv4,
                    v6only: false,
                    ..
                } => request_id,
                other => panic!("unexpected request {other:?}"),
            };
            sb.complete_network_request(NetworkCompletion::UdpOpen {
                request_id: open_id,
                result: Ok(NetworkEndpoint::from_ip("0.0.0.0".parse().unwrap(), 40000)),
            })
            .unwrap();
            let pending = sb.pending_network_requests();
            assert_eq!(pending.len(), 1);
            let recv_id = match pending[0] {
                NetworkRequest::UdpRecv { request_id, .. } => request_id,
                ref other => panic!("unexpected request {other:?}"),
            };
            let result = sb.run_steps(100);
            assert_eq!(result.status, RunStatus::NetworkWait);
            assert_eq!(result.steps, 0);
            sb.complete_network_request(NetworkCompletion::UdpRecv {
                request_id: recv_id,
                result: Ok(UdpDatagram {
                    source: NetworkEndpoint::from_ip("127.0.0.1".parse().unwrap(), 8080),
                    data: data.to_vec(),
                }),
            })
            .unwrap();
            let result = sb.run_steps(1_000_000);
            assert_eq!(
                result.status,
                RunStatus::Exited(0),
                "stdout={}",
                String::from_utf8_lossy(&result.stdout)
            );
            let expected = if data.is_empty() {
                "recv=0 data=\n"
            } else {
                "recv=2 data=ok\n"
            };
            assert_eq!(String::from_utf8_lossy(&result.stdout), expected);
            assert!(result.stderr.is_empty());
            assert!(result.unsupported_syscalls.is_empty());
            assert!(
                sb.pending_network_requests()
                    .iter()
                    .all(|r| matches!(r, NetworkRequest::UdpClose { .. }))
            );
            drain_udp_close(&mut sb);
            assert!(sb.state.kernel.validate_network_state().is_ok());
        }
    }

    #[test]
    fn udp_rcvtimeo_deadline_advances_and_returns_eagain() {
        let mut sb = sandbox_with(NETUDPDEADLINE, "/bin/netudpdeadline", udp_policy(8080));
        let result = sb.run_steps(100_000);
        assert_eq!(result.status, RunStatus::NetworkWait);
        assert_eq!(sb.next_wait_deadline_ns(), Some(1_000_000_000));
        let open = sb.pending_network_requests().remove(0);
        let open_id = match open {
            NetworkRequest::UdpOpen { request_id, .. } => request_id,
            other => panic!("unexpected request {other:?}"),
        };
        sb.complete_network_request(NetworkCompletion::UdpOpen {
            request_id: open_id,
            result: Ok(NetworkEndpoint::from_ip("0.0.0.0".parse().unwrap(), 40000)),
        })
        .unwrap();
        assert!(matches!(
            sb.pending_network_requests().as_slice(),
            [NetworkRequest::UdpRecv { .. }]
        ));
        let result = sb.run_steps(100);
        assert_eq!(result.status, RunStatus::NetworkWait);
        assert_eq!(result.steps, 0);
        assert_eq!(sb.next_wait_deadline_ns(), Some(1_000_000_000));
        assert!(sb.expire_next_deadline());
        let result = sb.run_steps(1_000_000);
        assert_eq!(
            result.status,
            RunStatus::Exited(0),
            "stdout={}",
            String::from_utf8_lossy(&result.stdout)
        );
        assert_eq!(
            String::from_utf8_lossy(&result.stdout),
            "deadline=errno=11\n"
        );
        assert!(result.stderr.is_empty());
        assert!(result.unsupported_syscalls.is_empty());
        drain_udp_close(&mut sb);
        assert!(sb.state.kernel.validate_network_state().is_ok());
    }

    #[test]
    fn udp_send_queue_backpressure_blocks_and_resumes_with_network_wait() {
        let mut sb = sandbox_with(NETUDPSENDQUEUE, "/bin/netudpsendqueue", udp_policy(8080));
        let result = sb.run_steps(100_000);
        assert_eq!(result.status, RunStatus::NetworkWait);
        let open = sb.pending_network_requests().remove(0);
        let open_id = match open {
            NetworkRequest::UdpOpen { request_id, .. } => request_id,
            other => panic!("unexpected request {other:?}"),
        };
        sb.complete_network_request(NetworkCompletion::UdpOpen {
            request_id: open_id,
            result: Ok(NetworkEndpoint::from_ip("0.0.0.0".parse().unwrap(), 40000)),
        })
        .unwrap();
        let pending = sb.pending_network_requests();
        assert_eq!(pending.len(), 2);
        assert!(
            pending
                .iter()
                .any(|r| matches!(r, NetworkRequest::UdpRecv { .. }))
        );
        let send_id = pending
            .iter()
            .find_map(|r| match r {
                NetworkRequest::UdpSend {
                    request_id, data, ..
                } => {
                    assert!(data.is_empty(), "zero-length datagram");
                    Some(*request_id)
                }
                _ => None,
            })
            .expect("head UdpSend");
        let result = sb.run_steps(100);
        assert_eq!(result.status, RunStatus::NetworkWait);
        assert_eq!(result.steps, 0);
        assert_eq!(sb.state.kernel.validate_network_state(), Ok(()));
        let err = Sandbox::restore(&crafted_envelope_blob(&sb)).unwrap_err();
        assert!(
            matches!(err, Error::Snapshot(ref msg)
                if msg.contains("pending network") || msg.contains("blocked network")),
            "{err:?}"
        );

        sb.complete_network_request(NetworkCompletion::UdpSend {
            request_id: send_id,
            result: Ok(()),
        })
        .unwrap();
        let pending = sb.pending_network_requests();
        assert_eq!(pending.len(), 2);
        assert!(
            pending
                .iter()
                .any(|r| matches!(r, NetworkRequest::UdpSend { .. }))
        );
        let result = sb.run_steps(1_000_000);
        assert_eq!(
            result.status,
            RunStatus::Exited(0),
            "stdout={}",
            String::from_utf8_lossy(&result.stdout)
        );
        assert_eq!(String::from_utf8_lossy(&result.stdout), "sent=33\n");
        assert!(result.stderr.is_empty());
        assert!(result.unsupported_syscalls.is_empty());
        drain_udp_close(&mut sb);
        assert!(sb.state.kernel.validate_network_state().is_ok());
    }

    #[test]
    fn udp_guest_fork_shares_descriptor_and_queues() {
        let mut sb = sandbox_with(NETUDPFORK, "/bin/netudpfork", udp_policy(8080));
        let result = sb.run_steps(100_000);
        assert_eq!(result.status, RunStatus::NetworkWait);
        let open = sb.pending_network_requests().remove(0);
        let open_id = match open {
            NetworkRequest::UdpOpen { request_id, .. } => request_id,
            other => panic!("unexpected request {other:?}"),
        };
        sb.complete_network_request(NetworkCompletion::UdpOpen {
            request_id: open_id,
            result: Ok(NetworkEndpoint::from_ip("0.0.0.0".parse().unwrap(), 40000)),
        })
        .unwrap();
        let pending = sb.pending_network_requests();
        let mut sends: Vec<(u64, NetworkEndpoint, Vec<u8>)> = pending
            .iter()
            .filter_map(|r| match r {
                NetworkRequest::UdpSend {
                    socket_id,
                    endpoint,
                    data,
                    ..
                } => Some((*socket_id, *endpoint, data.clone())),
                _ => None,
            })
            .collect();
        assert_eq!(sends.len(), 1);
        assert_eq!(sends[0].2, b"child\n");
        assert_eq!(
            sends[0].1,
            NetworkEndpoint::from_ip("127.0.0.1".parse().unwrap(), 8080)
        );
        let socket_id = sends[0].0;
        let head_id = pending
            .iter()
            .find_map(|r| match r {
                NetworkRequest::UdpSend { request_id, .. } => Some(*request_id),
                _ => None,
            })
            .unwrap();
        assert!(
            pending
                .iter()
                .any(|r| matches!(r, NetworkRequest::UdpRecv { .. }))
        );
        sb.complete_network_request(NetworkCompletion::UdpSend {
            request_id: head_id,
            result: Ok(()),
        })
        .unwrap();
        let pending = sb.pending_network_requests();
        for request in &pending {
            if let NetworkRequest::UdpSend {
                socket_id: sid,
                endpoint,
                data,
                ..
            } = request
            {
                sends.push((*sid, *endpoint, data.clone()));
            }
        }
        assert_eq!(sends.len(), 2);
        assert_eq!(sends[1].0, socket_id);
        assert_eq!(sends[1].1, sends[0].1);
        assert_eq!(sends[1].2, b"parent\n");
        let second_send_id = pending
            .iter()
            .find_map(|r| match r {
                NetworkRequest::UdpSend { request_id, .. } => Some(*request_id),
                _ => None,
            })
            .unwrap();
        sb.complete_network_request(NetworkCompletion::UdpSend {
            request_id: second_send_id,
            result: Ok(()),
        })
        .unwrap();
        let pending = sb.pending_network_requests();
        assert_eq!(pending.len(), 1);
        let recv_id = match pending[0] {
            NetworkRequest::UdpRecv { request_id, .. } => request_id,
            ref other => panic!("unexpected request {other:?}"),
        };
        let result = sb.run_steps(100);
        assert_eq!(result.status, RunStatus::NetworkWait);
        assert_eq!(result.steps, 0);
        sb.complete_network_request(NetworkCompletion::UdpRecv {
            request_id: recv_id,
            result: Ok(UdpDatagram {
                source: sends[0].1,
                data: b"ack\n".to_vec(),
            }),
        })
        .unwrap();
        let result = sb.run_steps(1_000_000);
        assert_eq!(
            result.status,
            RunStatus::Exited(0),
            "stdout={}",
            String::from_utf8_lossy(&result.stdout)
        );
        assert_eq!(String::from_utf8_lossy(&result.stdout), "fork_share=1\n");
        assert!(result.stderr.is_empty());
        assert!(result.unsupported_syscalls.is_empty());
        drain_udp_close(&mut sb);
        assert!(sb.state.kernel.validate_network_state().is_ok());
    }

    #[test]
    fn udp_server_guest_fork_shares_bound_descriptor_and_learned_peers() {
        let policy = NetworkPolicy::new()
            .allow_udp_inbound("127.0.0.1".parse().unwrap(), 8080)
            .unwrap();
        let mut sb = sandbox_with(UDPSERVERFORK, "/bin/udpserverfork", policy);
        let result = sb.run_steps(100_000);
        assert_eq!(result.status, RunStatus::NetworkWait);
        let bind_id = sb
            .pending_network_requests()
            .into_iter()
            .find_map(|request| match request {
                NetworkRequest::UdpBind { request_id, .. } => Some(request_id),
                _ => None,
            })
            .expect("UdpBind request");
        sb.complete_network_request(NetworkCompletion::UdpBind {
            request_id: bind_id,
            result: Ok(()),
        })
        .unwrap();
        sb.state.kernel.poll_wakeups();
        let result = sb.run_steps(100_000);
        assert_eq!(result.status, RunStatus::NetworkWait);
        let recv_id = sb
            .pending_network_requests()
            .into_iter()
            .find_map(|request| match request {
                NetworkRequest::UdpRecv { request_id, .. } => Some(request_id),
                _ => None,
            })
            .expect("UdpRecv request");
        let source = NetworkEndpoint::from_ip("127.0.0.1".parse().unwrap(), 40000);
        sb.complete_network_request(NetworkCompletion::UdpRecv {
            request_id: recv_id,
            result: Ok(UdpDatagram {
                source,
                data: b"hi".to_vec(),
            }),
        })
        .unwrap();
        sb.state.kernel.poll_wakeups();
        let result = sb.run_steps(1_000_000);
        assert_eq!(
            result.status,
            RunStatus::Exited(0),
            "stdout={}\nstderr={}",
            String::from_utf8_lossy(&result.stdout),
            String::from_utf8_lossy(&result.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&result.stdout), "fork_bound=1\n");
        assert!(result.stderr.is_empty());
        assert!(result.unsupported_syscalls.is_empty());
        drain_udp_close(&mut sb);
        assert_eq!(sb.state.kernel.validate_network_state(), Ok(()));
    }

    #[test]
    fn unbound_blocking_udp_recv_deadlocks_and_rejects_snapshot_fork() {
        let mut sb = sandbox_with(
            NETUDPFRESHRECV,
            "/bin/netudpfreshrecv",
            NetworkPolicy::new(),
        );
        let result = sb.run_steps(100_000);
        assert_eq!(result.status, RunStatus::Deadlock);
        assert!(result.stdout.is_empty());
        assert_eq!(sb.pending_network_count(), 0);
        assert_eq!(sb.state.kernel.validate_network_state(), Ok(()));
        let err = sb.snapshot().unwrap_err();
        assert!(
            matches!(err, Error::Snapshot(ref msg) if msg.contains("blocked network")),
            "{err:?}"
        );
        assert!(matches!(sb.fork(), Err(Error::Fork(_))));
        let err = Sandbox::restore(&crafted_envelope_blob(&sb)).unwrap_err();
        assert!(
            matches!(err, Error::Snapshot(ref msg) if msg.contains("blocked network")),
            "{err:?}"
        );
    }

    fn sockaddr_v4_loopback(port: u16) -> Vec<u8> {
        let mut out = Vec::with_capacity(16);
        out.extend_from_slice(&(AF_INET as u16).to_le_bytes());
        out.extend_from_slice(&port.to_be_bytes());
        out.extend_from_slice(&[127, 0, 0, 1]);
        out.extend_from_slice(&[0u8; 8]);
        out
    }

    fn drain_all_close_requests(sb: &mut Sandbox) {
        loop {
            let requests = sb.pending_network_requests();
            if requests.is_empty() {
                break;
            }
            let request = requests.into_iter().next().unwrap();
            assert!(
                matches!(request, NetworkRequest::Close { .. }),
                "unexpected pending request {request:?}"
            );
            sb.complete_network_request(NetworkCompletion::Close {
                request_id: request.request_id(),
            })
            .unwrap();
        }
    }

    #[test]
    fn tcp_listener_policy_snapshot_and_live_state_rejection() {
        let policy = NetworkPolicy::new()
            .allow_tcp("127.0.0.1".parse().unwrap(), 8080)
            .unwrap()
            .allow_udp("127.0.0.1".parse().unwrap(), 9090)
            .unwrap()
            .allow_tcp_inbound("127.0.0.1".parse().unwrap(), 8080)
            .unwrap();
        assert!(
            policy.allows_tcp_inbound(NetworkEndpoint::from_ip("127.0.0.1".parse().unwrap(), 8080))
        );
        let mut sb = sandbox_with(M2A, "/bin/m2a", policy.clone());
        let (outcome, fd) = inject(
            &mut sb,
            Sysno::Socket,
            [
                u64::from(AF_INET),
                u64::from(SOCK_STREAM | SOCK_NONBLOCK),
                0,
                0,
                0,
                0,
            ],
        );
        assert_eq!(outcome, SyscallOutcome::Completed);
        assert_eq!(fd, 3);
        let blob = sb.snapshot().unwrap();
        assert_eq!(&blob[..8], b"DINOESNP");
        assert_eq!(blob[8..10], SNAPSHOT_VERSION.to_le_bytes());
        let restored = Sandbox::restore(&blob).unwrap();
        assert_eq!(restored.state.kernel.network_policy(), &policy);
        assert_eq!(restored.snapshot().unwrap(), blob);
        assert_eq!(sb.fork().unwrap().snapshot().unwrap(), blob);
        let mut v14 = blob.clone();
        v14[8..10].copy_from_slice(&14u16.to_le_bytes());
        assert!(matches!(Sandbox::restore(&v14), Err(Error::Snapshot(_))));
        let mut v13 = blob.clone();
        v13[8..10].copy_from_slice(&13u16.to_le_bytes());
        assert!(matches!(Sandbox::restore(&v13), Err(Error::Snapshot(_))));

        let sa = sockaddr_v4_loopback(8080);
        let (outcome, result, _) = inject_io(
            &mut sb,
            Sysno::Bind,
            [fd as u64, DATA, 16, 0, 0, 0],
            &[(DATA, sa.as_slice())],
            &[],
        );
        assert_eq!(outcome, SyscallOutcome::Completed);
        assert_eq!(result, 0);
        assert!(sb.snapshot().is_err(), "bound listener is live state");
        assert!(sb.fork().is_err());
        assert!(matches!(
            Sandbox::restore(&crafted_envelope_blob(&sb)),
            Err(Error::Snapshot(_))
        ));

        let (outcome, _, _) =
            inject_io(&mut sb, Sysno::Listen, [fd as u64, 4, 0, 0, 0, 0], &[], &[]);
        assert_eq!(outcome, SyscallOutcome::Blocked);
        let pending = sb.pending_network_requests();
        assert_eq!(pending.len(), 1);
        let listen_id = match pending[0] {
            NetworkRequest::TcpListen { request_id, .. } => request_id,
            ref other => panic!("unexpected request {other:?}"),
        };
        sb.complete_network_request(NetworkCompletion::TcpListen {
            request_id: listen_id,
            result: Ok(()),
        })
        .unwrap();
        sb.state.kernel.poll_wakeups();
        let (outcome, result, _) =
            inject_io(&mut sb, Sysno::Listen, [fd as u64, 4, 0, 0, 0, 0], &[], &[]);
        assert_eq!(outcome, SyscallOutcome::Completed);
        assert_eq!(result, 0);
        let pending = sb.pending_network_requests();
        assert_eq!(pending.len(), 1);
        let (accept_id, listener_id, child_id) = match pending[0] {
            NetworkRequest::TcpAccept {
                request_id,
                socket_id,
                accepted_socket_id,
            } => (request_id, socket_id, accepted_socket_id),
            ref other => panic!("unexpected request {other:?}"),
        };
        assert_eq!(listener_id, 1);
        assert!(sb.snapshot().is_err());
        assert!(sb.fork().is_err());
        assert!(matches!(
            Sandbox::restore(&crafted_envelope_blob(&sb)),
            Err(Error::Snapshot(_))
        ));
        let local = NetworkEndpoint::from_ip("127.0.0.1".parse().unwrap(), 8080);
        let peer = NetworkEndpoint::from_ip("127.0.0.1".parse().unwrap(), 40020);
        sb.complete_network_request(NetworkCompletion::TcpAccept {
            request_id: accept_id,
            result: Ok(AcceptedConnection { local, peer }),
        })
        .unwrap();
        let pending = sb.pending_network_requests();
        assert_eq!(pending.len(), 1, "next accept armed");
        assert!(matches!(pending[0], NetworkRequest::TcpAccept { .. }));
        assert!(sb.state.kernel.net_sockets().contains_key(&child_id));
        let (outcome, child_fd, _) = inject_io(
            &mut sb,
            Sysno::Accept4,
            [fd as u64, 0, 0, 0, 0, 0],
            &[],
            &[],
        );
        assert_eq!(outcome, SyscallOutcome::Completed);
        assert!(child_fd >= 0);
        assert!(sb.snapshot().is_err());
        assert!(sb.fork().is_err());

        // Close listener and accepted child; drain host Close tombstones.
        let (outcome, result, _) =
            inject_io(&mut sb, Sysno::Close, [fd as u64, 0, 0, 0, 0, 0], &[], &[]);
        assert_eq!(outcome, SyscallOutcome::Completed);
        assert_eq!(result, 0);
        let (outcome, result, _) = inject_io(
            &mut sb,
            Sysno::Close,
            [child_fd as u64, 0, 0, 0, 0, 0],
            &[],
            &[],
        );
        assert_eq!(outcome, SyscallOutcome::Completed);
        assert_eq!(result, 0);
        drain_all_close_requests(&mut sb);
        assert_eq!(sb.state.kernel.validate_network_state(), Ok(()));
        let clean = sb.snapshot().unwrap();
        assert_eq!(Sandbox::restore(&clean).unwrap().snapshot().unwrap(), clean);
        assert!(sb.fork().is_ok());
    }

    #[test]
    fn tcp_listener_network_wait_accept_timeout_and_cleanup() {
        let policy = NetworkPolicy::new()
            .allow_tcp_inbound("127.0.0.1".parse().unwrap(), 8080)
            .unwrap();
        let mut sb = sandbox_with(M2A, "/bin/m2a", policy);
        let (outcome, fd) = inject(
            &mut sb,
            Sysno::Socket,
            [u64::from(AF_INET), u64::from(SOCK_STREAM), 0, 0, 0, 0],
        );
        assert_eq!(outcome, SyscallOutcome::Completed);
        let sa = sockaddr_v4_loopback(8080);
        let (outcome, result, _) = inject_io(
            &mut sb,
            Sysno::Bind,
            [fd as u64, DATA, 16, 0, 0, 0],
            &[(DATA, sa.as_slice())],
            &[],
        );
        assert_eq!(outcome, SyscallOutcome::Completed);
        assert_eq!(result, 0);
        let (outcome, _, _) =
            inject_io(&mut sb, Sysno::Listen, [fd as u64, 4, 0, 0, 0, 0], &[], &[]);
        assert_eq!(outcome, SyscallOutcome::Blocked);
        let result = sb.run_steps(10);
        assert_eq!(result.status, RunStatus::NetworkWait);
        assert_eq!(result.steps, 0);
        assert!(sb.snapshot().is_err());
        assert!(sb.fork().is_err());
        assert!(matches!(
            Sandbox::restore(&crafted_envelope_blob(&sb)),
            Err(Error::Snapshot(_))
        ));
        let listen_req = sb.pending_network_requests().remove(0);
        assert!(matches!(listen_req, NetworkRequest::TcpListen { .. }));
        sb.complete_network_request(NetworkCompletion::TcpListen {
            request_id: listen_req.request_id(),
            result: Ok(()),
        })
        .unwrap();
        sb.state.kernel.poll_wakeups();
        let (outcome, result, _) =
            inject_io(&mut sb, Sysno::Listen, [fd as u64, 4, 0, 0, 0, 0], &[], &[]);
        assert_eq!(outcome, SyscallOutcome::Completed);
        assert_eq!(result, 0);
        // Listener SO_RCVTIMEO=1ms drives a deterministic accept deadline.
        let mut tv = [0u8; 16];
        tv[8..16].copy_from_slice(&1_000i64.to_le_bytes());
        let (outcome, result, _) = inject_io(
            &mut sb,
            Sysno::Setsockopt,
            [
                fd as u64,
                u64::from(SOL_SOCKET),
                u64::from(SO_RCVTIMEO),
                DATA,
                16,
                0,
            ],
            &[(DATA, &tv)],
            &[],
        );
        assert_eq!(outcome, SyscallOutcome::Completed);
        assert_eq!(result, 0);
        let (outcome, _, _) = inject_io(
            &mut sb,
            Sysno::Accept4,
            [fd as u64, 0, 0, 0, 0, 0],
            &[],
            &[],
        );
        assert_eq!(outcome, SyscallOutcome::Blocked);
        let result = sb.run_steps(10);
        assert_eq!(result.status, RunStatus::NetworkWait);
        assert_eq!(result.steps, 0);
        assert!(sb.snapshot().is_err());
        assert!(sb.fork().is_err());
        assert!(sb.state.kernel.next_wake_deadline_ns().is_some());
        assert!(sb.expire_next_deadline());
        sb.state.kernel.poll_wakeups();
        let (outcome, result, _) = inject_io(
            &mut sb,
            Sysno::Accept4,
            [fd as u64, 0, 0, 0, 0, 0],
            &[],
            &[],
        );
        assert_eq!(outcome, SyscallOutcome::Completed);
        assert_eq!(result, -i64::from(Errno::Again as i32));
        let pending = sb.pending_network_requests();
        assert_eq!(pending.len(), 1, "standing accept survives timeout");
        let accept_id = match pending[0] {
            NetworkRequest::TcpAccept { request_id, .. } => request_id,
            ref other => panic!("unexpected request {other:?}"),
        };
        let local = NetworkEndpoint::from_ip("127.0.0.1".parse().unwrap(), 8080);
        let peer = NetworkEndpoint::from_ip("127.0.0.1".parse().unwrap(), 40021);
        sb.complete_network_request(NetworkCompletion::TcpAccept {
            request_id: accept_id,
            result: Ok(AcceptedConnection { local, peer }),
        })
        .unwrap();
        let (outcome, child_fd, _) = inject_io(
            &mut sb,
            Sysno::Accept4,
            [fd as u64, 0, 0, 0, 0, 0],
            &[],
            &[],
        );
        assert_eq!(outcome, SyscallOutcome::Completed);
        assert!(child_fd >= 0);
        let (outcome, result, _) =
            inject_io(&mut sb, Sysno::Close, [fd as u64, 0, 0, 0, 0, 0], &[], &[]);
        assert_eq!(outcome, SyscallOutcome::Completed);
        assert_eq!(result, 0);
        let (outcome, result, _) = inject_io(
            &mut sb,
            Sysno::Close,
            [child_fd as u64, 0, 0, 0, 0, 0],
            &[],
            &[],
        );
        assert_eq!(outcome, SyscallOutcome::Completed);
        assert_eq!(result, 0);
        drain_all_close_requests(&mut sb);
        assert_eq!(sb.state.kernel.validate_network_state(), Ok(()));
        assert!(sb.snapshot().is_ok());
    }
    #[test]
    fn udp_server_policy_snapshot_and_live_state_rejection() {
        let policy = NetworkPolicy::new()
            .allow_tcp("127.0.0.1".parse().unwrap(), 8080)
            .unwrap()
            .allow_udp("127.0.0.1".parse().unwrap(), 9090)
            .unwrap()
            .allow_tcp_inbound("127.0.0.1".parse().unwrap(), 8443)
            .unwrap()
            .allow_udp_inbound("127.0.0.1".parse().unwrap(), 5353)
            .unwrap();
        assert!(
            policy.allows_udp_inbound(NetworkEndpoint::from_ip("127.0.0.1".parse().unwrap(), 5353))
        );
        assert!(
            !policy
                .allows_tcp_inbound(NetworkEndpoint::from_ip("127.0.0.1".parse().unwrap(), 5353))
        );
        assert!(policy.validate().is_ok());
        let mut sb = sandbox_with(M2A, "/bin/m2a", policy.clone());
        let fd = inject_socket_udp(&mut sb, AF_INET, false);
        let blob = sb.snapshot().unwrap();
        assert_eq!(&blob[..8], b"DINOESNP");
        assert_eq!(blob[8..10], SNAPSHOT_VERSION.to_le_bytes());
        let restored = Sandbox::restore(&blob).unwrap();
        assert_eq!(restored.state.kernel.network_policy(), &policy);
        assert_eq!(restored.snapshot().unwrap(), blob);
        assert_eq!(sb.fork().unwrap().snapshot().unwrap(), blob);
        for old in [14u16, 13u16] {
            let mut bad = blob.clone();
            bad[8..10].copy_from_slice(&old.to_le_bytes());
            assert!(matches!(Sandbox::restore(&bad), Err(Error::Snapshot(_))));
        }

        // Explicit UDP bind blocks on host UdpBind; pending state rejects
        // snapshot/fork/crafted restore.
        let sa = sockaddr_v4_loopback(5353);
        let (outcome, _, _) = inject_io(
            &mut sb,
            Sysno::Bind,
            [fd as u64, DATA, 16, 0, 0, 0],
            &[(DATA, sa.as_slice())],
            &[],
        );
        assert_eq!(outcome, SyscallOutcome::Blocked);
        let pending = sb.pending_network_requests();
        assert_eq!(pending.len(), 1);
        let bind_id = match pending[0] {
            NetworkRequest::UdpBind {
                request_id,
                socket_id,
                endpoint,
            } => {
                assert_eq!(
                    endpoint,
                    NetworkEndpoint::from_ip("127.0.0.1".parse().unwrap(), 5353)
                );
                assert!(sb.state.kernel.net_sockets()[&socket_id].inbound_bound);
                request_id
            }
            ref other => panic!("unexpected request {other:?}"),
        };
        let socket_id = *sb.state.kernel.net_sockets().keys().next().unwrap();
        assert!(sb.snapshot().is_err());
        assert!(sb.fork().is_err());
        assert!(matches!(
            Sandbox::restore(&crafted_envelope_blob(&sb)),
            Err(Error::Snapshot(_))
        ));
        sb.complete_network_request(NetworkCompletion::UdpBind {
            request_id: bind_id,
            result: Ok(()),
        })
        .unwrap();
        sb.state.kernel.poll_wakeups();
        let (outcome, result, _) = inject_io(
            &mut sb,
            Sysno::Bind,
            [fd as u64, DATA, 16, 0, 0, 0],
            &[(DATA, sa.as_slice())],
            &[],
        );
        assert_eq!(outcome, SyscallOutcome::Completed);
        assert_eq!(result, 0);
        assert!(
            sb.state.kernel.net_sockets()[&socket_id]
                .bind_request
                .is_none()
        );
        assert!(sb.state.kernel.net_sockets()[&socket_id].inbound_bound);
        let pending = sb.pending_network_requests();
        assert_eq!(pending.len(), 1);
        let recv_id = match pending[0] {
            NetworkRequest::UdpRecv { request_id, .. } => request_id,
            ref other => panic!("unexpected request {other:?}"),
        };
        assert!(sb.snapshot().is_err());
        assert!(sb.fork().is_err());
        assert!(matches!(
            Sandbox::restore(&crafted_envelope_blob(&sb)),
            Err(Error::Snapshot(_))
        ));
        let source = NetworkEndpoint::from_ip("127.0.0.1".parse().unwrap(), 40001);
        sb.complete_network_request(NetworkCompletion::UdpRecv {
            request_id: recv_id,
            result: Ok(UdpDatagram {
                source,
                data: b"hi".to_vec(),
            }),
        })
        .unwrap();
        sb.state.kernel.poll_wakeups();
        assert!(
            sb.state.kernel.net_sockets()[&socket_id]
                .learned_peers
                .contains(&source)
        );
        assert!(
            sb.pending_network_requests()
                .iter()
                .any(|r| matches!(r, NetworkRequest::UdpRecv { .. }))
        );
        assert!(sb.snapshot().is_err());
        assert!(sb.fork().is_err());
        assert!(matches!(
            Sandbox::restore(&crafted_envelope_blob(&sb)),
            Err(Error::Snapshot(_))
        ));

        // Close cancels standing receive and queues UdpClose; after host close
        // acknowledgement the machine snapshot/fork round-trips cleanly.
        let (outcome, result, _) =
            inject_io(&mut sb, Sysno::Close, [fd as u64, 0, 0, 0, 0, 0], &[], &[]);
        assert_eq!(outcome, SyscallOutcome::Completed);
        assert_eq!(result, 0);
        let close_id = sb
            .pending_network_requests()
            .into_iter()
            .find_map(|r| match r {
                NetworkRequest::UdpClose { request_id, .. } => Some(request_id),
                _ => None,
            })
            .expect("UdpClose request");
        sb.complete_network_request(NetworkCompletion::Close {
            request_id: close_id,
        })
        .unwrap();
        assert!(sb.pending_network_requests().is_empty());
        assert_eq!(sb.state.kernel.validate_network_state(), Ok(()));
        let clean = sb.snapshot().unwrap();
        assert_eq!(Sandbox::restore(&clean).unwrap().snapshot().unwrap(), clean);
        assert_eq!(sb.fork().unwrap().snapshot().unwrap(), clean);
    }
}

#[cfg(test)]
mod phase0_snapshot_rwx_tests {
    use super::*;
    use dinoe_mem::Prot;

    #[test]
    fn crafted_rwx_memory_snapshot_is_rejected_on_restore() {
        let mut sandbox = Sandbox::builder()
            .program(include_bytes!("../../../guest/fixtures/hello.elf").to_vec())
            .build()
            .unwrap();
        let asid = *sandbox.state.address_spaces.keys().next().unwrap();
        let addr = sandbox.state.address_spaces[&asid].regions()[0].0;
        sandbox
            .state
            .address_spaces
            .get_mut(&asid)
            .unwrap()
            .protect(addr, dinoe_abi::PAGE_SIZE, Prot::READ_WRITE_EXEC)
            .unwrap();
        let blob = sandbox.snapshot().unwrap();
        let error = Sandbox::restore(&blob).unwrap_err();
        assert!(
            matches!(&error, Error::Snapshot(message) if message.contains("corrupt memory")),
            "unexpected restore error: {error}"
        );
    }
}

#[cfg(test)]
mod phase0_scheduler_monitor_tests {
    use super::*;
    use dinoe_mem::Prot;

    const M2A: &[u8] = include_bytes!("../../../guest/fixtures/m2a.elf");

    #[test]
    fn scheduler_switch_clears_local_exclusive_monitor() {
        let mut sandbox = Sandbox::builder()
            .program(M2A)
            .program_name("/bin/m2a")
            .build()
            .unwrap();
        assert_eq!(sandbox.run_steps(20).status, RunStatus::StepLimit);
        assert!(sandbox.state.tasks.len() >= 2);

        // Probe CPU executes ldxr x0,[x1] in a separate memory image to arm a
        // real reservation; injecting it into a task and forcing a quantum
        // boundary must clear every task's monitor before any STXR.
        let mut probe_mem = GuestMemory::new();
        probe_mem
            .map(0x1_0000, 0x1000, Prot::READ_WRITE_EXEC)
            .unwrap();
        probe_mem
            .write(0x1_0000, &0xc85f_7c20u32.to_le_bytes())
            .unwrap();
        probe_mem
            .write(0x1_0004, &0xc803_7c24u32.to_le_bytes())
            .unwrap();
        probe_mem.map(0x2_0000, 0x1000, Prot::READ_WRITE).unwrap();
        probe_mem.write_u64(0x2_0000, 7).unwrap();
        let mut cpu = CpuState::new(0x1_0000, 0x3_0000);
        cpu.set_reg(1, 0x2_0000);
        assert!(cpu.step(&mut probe_mem).is_ok());

        let tid = *sandbox.state.tasks.keys().next().unwrap();
        sandbox.state.tasks.get_mut(&tid).unwrap().cpu = cpu;
        sandbox.state.scheduler.current_tid = tid;
        sandbox.state.scheduler.quantum_used = SCHED_QUANTUM;
        assert!(matches!(sandbox.select_task(), SelectOutcome::Runnable));

        let task = sandbox.state.tasks.get_mut(&tid).unwrap();
        task.cpu.set_reg(4, 0x55);
        task.cpu.set_pc(0x1_0004);
        assert!(task.cpu.step(&mut probe_mem).is_ok());
        assert_eq!(
            task.cpu.reg(3),
            1,
            "scheduler switch must invalidate LDXR reservation"
        );
        assert_eq!(probe_mem.read_u64(0x2_0000).unwrap(), 7);
    }
}

#[cfg(test)]
mod phase0_reservation_state_tests {
    use super::*;
    use dinoe_mem::Prot;

    const HELLO: &[u8] = include_bytes!("../../../guest/fixtures/hello.elf");

    fn armed_cpu_and_mem() -> (CpuState, GuestMemory) {
        let mut mem = GuestMemory::new();
        mem.map(0x1_0000, 0x1000, Prot::READ_WRITE_EXEC).unwrap();
        // ldxr x0,[x1] at 0x1_0000; stxr w3,x4,[x1] at 0x1_0004.
        mem.write(0x1_0000, &0xc85f_7c20u32.to_le_bytes()).unwrap();
        mem.write(0x1_0004, &0xc803_7c24u32.to_le_bytes()).unwrap();
        mem.map(0x2_0000, 0x1000, Prot::READ_WRITE).unwrap();
        mem.write_u64(0x2_0000, 7).unwrap();
        let mut cpu = CpuState::new(0x1_0000, 0x3_0000);
        cpu.set_reg(1, 0x2_0000);
        assert!(cpu.step(&mut mem).is_ok());
        (cpu, mem)
    }

    fn stxr_should_fail(cpu: &mut CpuState, mem: &mut GuestMemory) {
        cpu.set_reg(4, 0x55);
        cpu.set_pc(0x1_0004);
        assert!(cpu.step(mem).is_ok());
        assert_eq!(cpu.reg(3), 1);
        assert_eq!(mem.read_u64(0x2_0000).unwrap(), 7);
    }

    fn hello_sandbox_with_armed_cpu(cpu: CpuState) -> Sandbox {
        let mut sandbox = Sandbox::builder()
            .program(HELLO.to_vec())
            .program_name("/hello")
            .max_steps(100_000)
            .build()
            .unwrap();
        sandbox.state.tasks.get_mut(&1).unwrap().cpu = cpu;
        sandbox
    }

    #[test]
    fn snapshot_restore_clears_live_exclusive_reservation() {
        let (cpu, mut mem) = armed_cpu_and_mem();
        let sandbox = hello_sandbox_with_armed_cpu(cpu);
        let blob = sandbox.snapshot().unwrap();
        let mut restored = Sandbox::restore(&blob).unwrap();
        let task = restored.state.tasks.get_mut(&1).unwrap();
        stxr_should_fail(&mut task.cpu, &mut mem);
    }

    #[test]
    fn host_fork_clears_child_reservation_and_parent_keeps_its_own() {
        let (cpu, mut mem) = armed_cpu_and_mem();
        let sandbox = hello_sandbox_with_armed_cpu(cpu);
        let mut child = sandbox.fork().unwrap();
        let child_task = child.state.tasks.get_mut(&1).unwrap();
        stxr_should_fail(&mut child_task.cpu, &mut mem);

        // The parent monitor remains independent and can still complete.
        let mut parent = sandbox;
        let parent_task = parent.state.tasks.get_mut(&1).unwrap();
        parent_task.cpu.set_reg(4, 0x55);
        parent_task.cpu.set_pc(0x1_0004);
        assert!(parent_task.cpu.step(&mut mem).is_ok());
        assert_eq!(parent_task.cpu.reg(3), 0);
        assert_eq!(mem.read_u64(0x2_0000).unwrap(), 0x55);
    }
}
