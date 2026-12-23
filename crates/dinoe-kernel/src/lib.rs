//! Dinoe's gVisor-style user-space Linux kernel core.
//!
//! The kernel owns every resource a guest can reach: guest-memory-facing
//! syscall arguments are validated against [`dinoe_mem::GuestMemory`], files
//! live in an in-memory [`vfs::MemFs`], descriptors live in a per-sandbox
//! table, and time/entropy are part of the kernel state. It never performs a
//! host syscall on behalf of the guest. The only inputs from the host are the
//! preloaded files, stdin bytes, and configuration supplied by the embedder.

#![forbid(unsafe_code)]

pub mod sys;
pub mod vfs;

use std::collections::{BTreeMap, BTreeSet};

use dinoe_abi::sysno::Sysno;
use dinoe_cpu::CpuState;
use dinoe_mem::GuestMemory;
use serde::{Deserialize, Serialize};

use crate::vfs::MemFs;

/// Base of the deterministic anonymous-mmap arena.
pub const MMAP_BASE: u64 = 0x0000_0001_0000_0000;
/// End (exclusive) of the deterministic anonymous-mmap arena.
pub const MMAP_TOP: u64 = 0x0000_0002_0000_0000;
/// Maximum bytes transferred by a single read/write syscall.
pub const MAX_IO_CHUNK: usize = 1 << 20;
/// Maximum bytes returned by one `getrandom(2)` call.
pub const MAX_RANDOM_CHUNK: usize = 1 << 16;
/// Maximum number of open file descriptors.
pub const MAX_OPEN_FDS: usize = 1024;
/// Maximum number of iovecs accepted by `readv`/`writev`.
pub const MAX_IOVECS: usize = 1024;
/// Longest path accepted by `openat(2)` (including the terminating NUL).
pub const PATH_MAX: usize = 4096;
/// Guest uid/gid reported by the credential syscalls.
pub const GUEST_UID: u64 = 1000;
/// Guest gid reported by the credential syscalls.
pub const GUEST_GID: u64 = 1000;

/// Resource limits enforced by the kernel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limits {
    /// Maximum number of 4 KiB pages the guest address space may map.
    pub max_guest_pages: usize,
    /// Maximum combined stdout + stderr bytes retained by the sandbox.
    pub max_output_bytes: usize,
    /// Maximum total bytes stored in guest-created/grown files.
    pub max_fs_bytes: u64,
    /// Maximum size of any single guest file.
    pub max_file_bytes: u64,
    /// Maximum number of files and directories in the filesystem tree
    /// (the root is not counted).
    pub max_files: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_guest_pages: 16_384,           // 64 MiB
            max_output_bytes: 4 * 1024 * 1024, // 4 MiB
            max_fs_bytes: 16 * 1024 * 1024,    // 16 MiB
            max_file_bytes: 8 * 1024 * 1024,   // 8 MiB
            max_files: 4096,
        }
    }
}

/// Access mode of an open file description.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Access {
    /// `O_RDONLY`
    ReadOnly,
    /// `O_WRONLY`
    WriteOnly,
    /// `O_RDWR`
    ReadWrite,
}

impl Access {
    /// True if reads are permitted.
    #[must_use]
    pub const fn can_read(self) -> bool {
        matches!(self, Self::ReadOnly | Self::ReadWrite)
    }
    /// True if writes are permitted.
    #[must_use]
    pub const fn can_write(self) -> bool {
        matches!(self, Self::WriteOnly | Self::ReadWrite)
    }
}

/// An open regular-file description.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenFile {
    /// Normalized absolute path in the sandbox filesystem.
    pub path: String,
    /// Current file offset.
    pub offset: u64,
    /// Access mode.
    pub access: Access,
    /// Whether every write ignores `offset` and appends to EOF.
    pub append: bool,
}

/// An open directory description (used by `getdents64`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenDir {
    /// Canonical absolute path in the sandbox filesystem.
    pub path: String,
    /// Next entry index (`.` is 0, `..` is 1, then sorted children).
    pub pos: u64,
}

/// One entry in the per-sandbox file descriptor table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FdEntry {
    /// Standard input (descriptor 0 by default).
    Stdin,
    /// Standard output (descriptor 1 by default).
    Stdout,
    /// Standard error (descriptor 2 by default).
    Stderr,
    /// Regular file.
    File(OpenFile),
    /// Open directory.
    Dir(OpenDir),
}

/// Complete, serializable state of a Dinoe user-space kernel.
///
/// Cloning this value clones the entire sandbox: memory is owned separately by
/// the core, while files, descriptors, stdout/stderr, virtual clock, and RNG
/// live here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Kernel {
    pub(crate) fs: MemFs,
    pub(crate) fds: BTreeMap<u32, FdEntry>,
    pub(crate) stdin: Vec<u8>,
    pub(crate) stdin_offset: u64,
    pub(crate) stdout: Vec<u8>,
    pub(crate) stderr: Vec<u8>,
    pub(crate) heap_start: u64,
    pub(crate) heap_end: u64,
    pub(crate) heap_mapped_end: u64,
    pub(crate) rng: u64,
    pub(crate) clock_ns: u64,
    pub(crate) exit_code: Option<i32>,
    pub(crate) unsupported: BTreeSet<u64>,
    pub(crate) limits: Limits,
    pub(crate) cwd: String,
    pub(crate) umask: u32,
}

impl Kernel {
    /// Create a fresh kernel for a process whose program break starts at
    /// `heap_start` (page aligned).
    #[must_use]
    pub fn new(fs: MemFs, stdin: Vec<u8>, heap_start: u64, limits: Limits, seed: u64) -> Self {
        let mut fds = BTreeMap::new();
        fds.insert(0, FdEntry::Stdin);
        fds.insert(1, FdEntry::Stdout);
        fds.insert(2, FdEntry::Stderr);
        Self {
            fs,
            fds,
            stdin,
            stdin_offset: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            heap_start,
            heap_end: heap_start,
            heap_mapped_end: heap_start,
            rng: seed,
            clock_ns: 0,
            exit_code: None,
            unsupported: BTreeSet::new(),
            limits,
            cwd: "/".to_string(),
            umask: 0o022,
        }
    }

    /// The guest's exit status, once it has called `exit` or `exit_group`.
    #[must_use]
    pub fn exit_code(&self) -> Option<i32> {
        self.exit_code
    }

    /// Bytes written to standard output so far.
    #[must_use]
    pub fn stdout(&self) -> &[u8] {
        &self.stdout
    }

    /// Bytes written to standard error so far.
    #[must_use]
    pub fn stderr(&self) -> &[u8] {
        &self.stderr
    }

    /// Syscall numbers the guest attempted that are outside the implemented surface,
    /// in ascending order and without duplicates.
    #[must_use]
    pub fn unsupported_syscalls(&self) -> Vec<u64> {
        self.unsupported.iter().copied().collect()
    }

    /// Active resource limits.
    #[must_use]
    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    /// Read-only view of the sandbox filesystem.
    #[must_use]
    pub fn fs(&self) -> &MemFs {
        &self.fs
    }

    /// Remaining unconsumed stdin bytes.
    #[must_use]
    pub fn stdin_remaining(&self) -> &[u8] {
        let start = self.stdin_offset.min(self.stdin.len() as u64) as usize;
        &self.stdin[start..]
    }

    /// Replace stdin with a fresh buffer and rewind the read position.
    ///
    /// This is used by `fork()` branches and the WASM/SDK host to give each
    /// branch distinct input after the sandbox has been built.
    pub fn replace_stdin(&mut self, stdin: Vec<u8>) {
        self.stdin = stdin;
        self.stdin_offset = 0;
    }

    /// Service the syscall currently held in `cpu` (`X8` = number, `X0..X5` =
    /// arguments). Writes the Linux return value into `X0` and advances `PC`
    /// past the `svc` instruction.
    pub fn handle_syscall(&mut self, cpu: &mut CpuState, mem: &mut GuestMemory) {
        let number = cpu.syscall_number();
        let args = cpu.syscall_args();
        let result: Result<u64, dinoe_abi::errno::Errno> = match Sysno::from_u64(number) {
            Some(sysno) => self.dispatch(sysno, args, mem),
            None => {
                self.unsupported.insert(number);
                Err(dinoe_abi::errno::Errno::NoSys)
            }
        };
        let ret = match result {
            Ok(value) => value as i64,
            Err(errno) => errno.return_value(),
        };
        cpu.set_syscall_return(ret);
        cpu.advance_pc_after_syscall();
    }
}
