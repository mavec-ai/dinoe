//! Dinoe's gVisor-style user-space Linux kernel core.
//!
//! The kernel owns every resource a guest can reach: guest-memory-facing
//! syscall arguments are validated against [`dinoe_mem::GuestMemory`], files
//! live in an in-memory [`vfs::MemFs`], per-process descriptor tables and
//! shared process state live in [`process::Process`], per-thread scheduling
//! and signal state in [`process::Thread`], pipes in a bounded pipe table,
//! eventfds/epoll instances in bounded anon-object tables, and time/entropy
//! are part of the kernel state. It never performs a host syscall on behalf of
//! the guest. The only inputs from the host are the preloaded files, stdin
//! bytes, and configuration supplied by the embedder.

#![forbid(unsafe_code)]

pub mod credentials;
pub mod epoll;
pub mod eventfd;
pub mod net;
mod net_codec;
mod net_server;
mod net_udp;
pub mod pipe;
pub mod process;
pub mod procfs;
pub mod pty;
mod socket;
pub mod sys;
mod sys_event;
mod sys_futex;
mod sys_poll;
mod sys_process;
mod sys_signal;
mod sys_timer;
pub mod timer;
pub mod vfs;

use std::collections::{BTreeMap, BTreeSet};

use dinoe_abi::errno::Errno;
use dinoe_abi::sysno::Sysno;
use dinoe_cpu::CpuState;
use dinoe_mem::GuestMemory;
use serde::{Deserialize, Serialize};

use crate::credentials::Credentials;
use crate::epoll::EpollInstance;
use crate::eventfd::EventFd;
use crate::pipe::Pipe;
use crate::process::{
    FutexKey, NSIG, Process, SIG_IGN, Thread, clear_ignored_bits, default_ignored, ignored_mask,
};
use crate::pty::Pty;
use crate::timer::TimerFd;
use crate::vfs::MemFs;
pub use net::{
    AcceptedConnection, NetDomain, NetError, NetIp, NetSocket, NetSocketKind, NetState,
    NetworkAddressError, NetworkCompletion, NetworkDirection, NetworkEndpoint, NetworkPolicy,
    NetworkPolicyError, NetworkProtocol, NetworkRequest, NetworkRule, UdpDatagram, UdpOutbound,
};
pub use net_codec::{
    NetCodecError, decode_completion, decode_requests, encode_completion, encode_requests,
};
pub use process::{
    BlockReason, CloneOutcome, DEFAULT_MEMFD_EXE, ExecMetadata, ExecRequest, ExitStatus,
    ProcessInit, ProcessStatus, SignalAction, SignalDelivery, SignalState, SyscallOutcome,
    VmRegion,
};
pub use pty::{
    PTY_BUFFER_BYTES, PTY_EOF_PENDING_MAX, PTY_EOF_SLOT_NEEDED, PTY_MAX_ID, PTY_PTMX_MAJOR,
    PTY_PTMX_MINOR, PTY_PTS_MAJOR, PtyRead, PtyReadPlan, PtySide, Termios, Winsize,
};
pub use socket::{
    Datagram, DgramPeer, Packet, PeerCred, Socket, SocketKind, SocketState, UnixAddress,
};

/// Base of the deterministic anonymous-mmap arena.
pub const MMAP_BASE: u64 = 0x0000_0001_0000_0000;
/// End (exclusive) of the deterministic anonymous-mmap arena.
pub const MMAP_TOP: u64 = 0x0000_0002_0000_0000;
/// Maximum bytes transferred by a single read/write syscall.
pub const MAX_IO_CHUNK: usize = 1 << 20;
/// Maximum bytes returned by one `getrandom(2)` call.
pub const MAX_RANDOM_CHUNK: usize = 1 << 16;
/// Maximum number of open file descriptors per process.
pub const MAX_OPEN_FDS: usize = 1024;
/// Maximum number of descriptors watched by one `ppoll` call.
pub const MAX_POLL_FDS: usize = 1024;
/// Maximum number of iovecs accepted by `readv`/`writev`.
pub const MAX_IOVECS: usize = 1024;
/// Longest path accepted by `openat(2)` (including the terminating NUL).
pub const PATH_MAX: usize = 4096;
/// Maximum number of argv entries accepted by `execve`.
pub const MAX_ARG_STRINGS: usize = 4096;
/// Maximum combined bytes of argv/envp strings accepted by `execve`.
pub const MAX_ARG_BYTES: usize = 1 << 20;
/// Default guest uid used for fresh credentials and preloaded inodes.
pub const GUEST_UID: u64 = 1000;
/// Default guest gid used for fresh credentials and preloaded inodes.
pub const GUEST_GID: u64 = 1000;
/// Default scheduling quantum in retired guest instructions per task.
pub const SCHED_QUANTUM: u32 = 1024;
/// Maximum bytes returned when generating one synthetic proc file.
pub const MAX_PROC_FILE_BYTES: usize = 1 << 20;

/// Resource limits enforced by the kernel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limits {
    /// Maximum total number of 4 KiB pages mapped across all address spaces.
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
    /// Maximum number of guest processes (zombies included until reaped).
    pub max_processes: usize,
    /// Maximum number of live pipes.
    pub max_pipes: usize,
    /// Maximum number of live threads/tasks across the machine.
    pub max_threads: usize,
    /// Maximum number of live eventfd objects.
    pub max_eventfds: usize,
    /// Maximum number of live epoll instances.
    pub max_epolls: usize,
    /// Maximum number of live timerfd objects.
    pub max_timerfds: usize,
    /// Maximum number of live AF_UNIX socket objects.
    pub max_sockets: usize,
    /// Maximum number of POSIX timers per process.
    pub max_posix_timers: usize,
    /// Maximum number of live pseudo-terminal pairs.
    pub max_ptys: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_guest_pages: 32_768,           // 128 MiB
            max_output_bytes: 4 * 1024 * 1024, // 4 MiB
            max_fs_bytes: 128 * 1024 * 1024,   // 128 MiB
            max_file_bytes: 32 * 1024 * 1024,  // 32 MiB
            max_files: 16_384,
            max_processes: 64,
            max_pipes: 64,
            max_threads: 256,
            max_eventfds: 64,
            max_epolls: 64,
            max_timerfds: 64,
            max_sockets: 64,
            max_posix_timers: 64,
            max_ptys: 16,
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

/// An open character-device description (path-based like regular files).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenDevice {
    /// Canonical absolute path in the sandbox filesystem.
    pub path: String,
    /// Access mode requested at open.
    pub access: Access,
    /// Whether `O_NONBLOCK` was requested (reported by `F_GETFL`).
    pub nonblock: bool,
}

/// An open synthetic proc file description.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenProcFile {
    /// Canonical proc path (`/proc/...`).
    pub path: String,
    /// Current read offset.
    pub offset: u64,
}

/// An open directory description (used by `getdents64`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenDir {
    /// Canonical absolute path in the sandbox filesystem.
    pub path: String,
    /// Next entry index (`.` is 0, `..` is 1, then sorted children).
    pub pos: u64,
}

/// One entry in a per-process file descriptor table.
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
    /// Read end of a pipe.
    PipeRead {
        /// Pipe id in the kernel pipe table.
        id: u64,
        /// `O_NONBLOCK` state for this descriptor.
        nonblock: bool,
    },
    /// Write end of a pipe.
    PipeWrite {
        /// Pipe id in the kernel pipe table.
        id: u64,
        /// `O_NONBLOCK` state for this descriptor.
        nonblock: bool,
    },
    /// Eventfd descriptor.
    EventFd {
        /// Eventfd object id in the kernel eventfd table.
        id: u64,
    },
    /// Epoll instance descriptor.
    Epoll {
        /// Epoll instance id in the kernel epoll table.
        id: u64,
    },
    /// Timerfd descriptor.
    TimerFd {
        /// Timerfd object id in the kernel timerfd table.
        id: u64,
    },
    /// Character device descriptor.
    CharDevice(OpenDevice),
    /// Pseudo-terminal master or slave descriptor.
    Pty {
        /// PTY pair id (`/dev/pts/<id>`).
        id: u64,
        /// Which end of the pair was opened.
        side: PtySide,
        /// Access mode requested at open.
        access: Access,
        /// `O_NONBLOCK` state for this descriptor.
        nonblock: bool,
    },
    /// Read-only synthetic proc file descriptor.
    ProcFile(OpenProcFile),
    /// AF_UNIX socket descriptor.
    Socket {
        /// Socket object id in the kernel socket table.
        id: u64,
    },
    /// Host-mediated AF_INET/AF_INET6 TCP socket descriptor.
    NetSocket {
        /// Network socket object id in the kernel network socket table.
        id: u64,
    },
}

/// Internal syscall reply used by the dispatch layer.
pub(crate) enum SyscallReply {
    /// Normal return value.
    Value(u64),
    /// Syscall blocked; PC retained, return register untouched.
    Blocked,
    /// Clone child created; core materializes CPU/memory/task.
    Clone(CloneOutcome),
    /// `execve` request for core image loader.
    Execve(ExecRequest),
    /// `rt_sigreturn` restored CPU state directly.
    Sigreturn,
    /// Thread exited; core reconciles dropped tasks.
    Exited,
}

/// Complete, serializable state of a Dinoe user-space kernel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Kernel {
    pub(crate) fs: MemFs,
    /// All live processes and zombies, keyed by TGID.
    pub(crate) processes: BTreeMap<u64, Process>,
    /// All live scheduler threads, keyed by TID.
    pub(crate) threads: BTreeMap<u64, Thread>,
    /// Thread currently being serviced by a syscall (0 between removals).
    pub(crate) active_tid: u64,
    pub(crate) next_tid: u64,
    pub(crate) pipes: BTreeMap<u64, Pipe>,
    pub(crate) next_pipe_id: u64,
    pub(crate) eventfds: BTreeMap<u64, EventFd>,
    pub(crate) next_eventfd_id: u64,
    pub(crate) epolls: BTreeMap<u64, EpollInstance>,
    pub(crate) next_epoll_id: u64,
    pub(crate) timerfds: BTreeMap<u64, TimerFd>,
    pub(crate) next_timerfd_id: u64,
    pub(crate) ptys: BTreeMap<u64, Pty>,
    pub(crate) next_pty_id: u64,
    pub(crate) sockets: BTreeMap<u64, Socket>,
    pub(crate) next_socket_id: u64,
    pub(crate) next_autobind_id: u64,
    pub(crate) net_sockets: BTreeMap<u64, NetSocket>,
    pub(crate) next_net_socket_id: u64,
    pub(crate) net_requests: BTreeMap<u64, NetworkRequest>,
    pub(crate) next_net_request_id: u64,
    pub(crate) network_policy: NetworkPolicy,
    pub(crate) stdin: Vec<u8>,
    pub(crate) stdin_offset: u64,
    pub(crate) stdout: Vec<u8>,
    pub(crate) stderr: Vec<u8>,
    pub(crate) rng: u64,
    pub(crate) clock_ns: u64,
    pub(crate) exit_code: Option<i32>,
    pub(crate) unsupported: BTreeSet<u64>,
    pub(crate) limits: Limits,
    /// Next deterministic id for anonymous shared mappings (starts at 1).
    pub(crate) next_anon_shared_id: u64,
    /// Monotonic generation bumped by file content/size/namespace mutations
    /// that shared mappings must observe.
    pub(crate) fs_generation: u64,
}

impl Kernel {
    /// Create a fresh single-thread kernel (pid=1, tid=1) whose program break
    /// starts at `heap_start` (page aligned).
    #[must_use]
    pub fn new(fs: MemFs, stdin: Vec<u8>, heap_start: u64, limits: Limits, seed: u64) -> Self {
        Self::new_with_credentials(fs, stdin, heap_start, limits, seed, Credentials::default())
    }

    /// Create a fresh single-thread kernel with explicit initial credentials.
    /// Callers must provide credentials passing [`Credentials::is_valid`].
    #[must_use]
    pub fn new_with_credentials(
        fs: MemFs,
        stdin: Vec<u8>,
        heap_start: u64,
        limits: Limits,
        seed: u64,
        credentials: Credentials,
    ) -> Self {
        Self::new_with_initial(
            fs,
            stdin,
            heap_start,
            limits,
            seed,
            credentials,
            ProcessInit::default(),
        )
    }

    /// Create a fresh single-thread kernel with explicit initial process
    /// metadata (executable path, argv/envp and initial VM regions).
    #[must_use]
    pub fn new_with_initial(
        fs: MemFs,
        stdin: Vec<u8>,
        heap_start: u64,
        limits: Limits,
        seed: u64,
        credentials: Credentials,
        init: ProcessInit<'_>,
    ) -> Self {
        let mut processes = BTreeMap::new();
        let mut process = Process::new(1, 0, heap_start);
        let meta = ExecMetadata {
            exe_path: init
                .exe_path
                .unwrap_or_else(|| DEFAULT_MEMFD_EXE.to_string()),
            argv: init.argv.to_vec(),
            envp: init.envp.to_vec(),
            vm_regions: init.vm_regions,
        };
        process.set_exec_metadata(&meta);
        processes.insert(1, process);
        let mut threads = BTreeMap::new();
        threads.insert(1, Thread::new_with_credentials(1, 1, credentials));
        Self {
            fs,
            processes,
            threads,
            active_tid: 1,
            next_tid: 1,
            pipes: BTreeMap::new(),
            next_pipe_id: 1,
            eventfds: BTreeMap::new(),
            next_eventfd_id: 1,
            epolls: BTreeMap::new(),
            next_epoll_id: 1,
            timerfds: BTreeMap::new(),
            next_timerfd_id: 1,
            ptys: BTreeMap::new(),
            next_pty_id: 0,
            sockets: BTreeMap::new(),
            next_socket_id: 1,
            next_autobind_id: 1,
            net_sockets: BTreeMap::new(),
            next_net_socket_id: 1,
            net_requests: BTreeMap::new(),
            next_net_request_id: 1,
            network_policy: NetworkPolicy::new(),
            stdin,
            stdin_offset: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            rng: seed,
            clock_ns: 0,
            exit_code: None,
            unsupported: BTreeSet::new(),
            limits,
            next_anon_shared_id: 1,
            fs_generation: 0,
        }
    }

    /// The initial process's exit status, once its thread group has exited.
    #[must_use]
    pub fn exit_code(&self) -> Option<i32> {
        self.exit_code
    }

    /// Current deterministic monotonic virtual clock in nanoseconds.
    #[must_use]
    pub fn clock_ns(&self) -> u64 {
        self.clock_ns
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

    /// Syscall numbers the guest attempted that are outside the implemented surface
    /// (including known numbers that returned `-ENOSYS` for unsupported shapes),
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

    /// Low-level filesystem access for snapshot/restore validation tests and
    /// embedders that construct kernel state directly. Callers must preserve
    /// filesystem invariants.
    #[doc(hidden)]
    pub fn fs_mut(&mut self) -> &mut MemFs {
        &mut self.fs
    }

    /// Low-level mutable view of the live PTY table. Callers must preserve
    /// reference-count and devpts node invariants.
    #[doc(hidden)]
    pub fn ptys_mut(&mut self) -> &mut BTreeMap<u64, Pty> {
        &mut self.ptys
    }

    /// Low-level mutable view of the live thread table for snapshot/restore
    /// validation tests. Callers must preserve kernel invariants.
    #[doc(hidden)]
    pub fn threads_mut(&mut self) -> &mut BTreeMap<u64, Thread> {
        &mut self.threads
    }

    /// Next deterministic anonymous shared-mapping backing id.
    #[must_use]
    pub fn next_anon_shared_id(&self) -> u64 {
        self.next_anon_shared_id
    }

    /// Current filesystem content/size/namespace generation used to decide
    /// whether shared file mappings need refreshing after a syscall.
    #[must_use]
    pub fn fs_generation(&self) -> u64 {
        self.fs_generation
    }

    /// Allocate a fresh deterministic anonymous shared-mapping backing id.
    pub(crate) fn allocate_anon_shared_id(&mut self) -> Result<u64, Errno> {
        let id = self.next_anon_shared_id;
        let next = id.checked_add(1).ok_or(Errno::NoMem)?;
        self.next_anon_shared_id = next;
        Ok(id)
    }

    /// Record a filesystem mutation that shared file mappings may need to
    /// observe (content, size or inode reachability).
    pub(crate) fn bump_fs_generation(&mut self) {
        self.fs_generation = self.fs_generation.wrapping_add(1);
    }

    /// Read-only view of the live pipe table (used by snapshot validation).
    #[must_use]
    pub fn pipes(&self) -> &BTreeMap<u64, Pipe> {
        &self.pipes
    }

    /// Read-only view of the live eventfd table (used by snapshot validation).
    #[must_use]
    pub fn eventfds(&self) -> &BTreeMap<u64, EventFd> {
        &self.eventfds
    }

    /// Read-only view of the live AF_UNIX socket table.
    #[must_use]
    pub fn sockets(&self) -> &BTreeMap<u64, Socket> {
        &self.sockets
    }

    /// Next deterministic socket object id.
    #[must_use]
    pub fn next_socket_id(&self) -> u64 {
        self.next_socket_id
    }

    /// Next deterministic abstract-autobind counter.
    #[must_use]
    pub fn next_autobind_id(&self) -> u64 {
        self.next_autobind_id
    }

    /// Read-only view of the live epoll table (used by snapshot validation).
    #[must_use]
    pub fn epolls(&self) -> &BTreeMap<u64, EpollInstance> {
        &self.epolls
    }

    /// Read-only view of the live timerfd table (used by snapshot validation).
    #[must_use]
    pub fn timerfds(&self) -> &BTreeMap<u64, TimerFd> {
        &self.timerfds
    }

    /// Read-only view of the live PTY table (used by snapshot validation).
    #[must_use]
    pub fn ptys(&self) -> &BTreeMap<u64, Pty> {
        &self.ptys
    }

    /// Next deterministic PTY id candidate.
    #[must_use]
    pub fn next_pty_id(&self) -> u64 {
        self.next_pty_id
    }

    /// Read-only view of a process/thread group, if it exists (live or zombie).
    #[must_use]
    pub fn process(&self, tgid: u64) -> Option<&Process> {
        self.processes.get(&tgid)
    }

    pub(crate) fn process_mut(&mut self, tgid: u64) -> Option<&mut Process> {
        self.processes.get_mut(&tgid)
    }

    /// Read-only view of a live kernel thread, if it exists.
    #[must_use]
    pub fn thread(&self, tid: u64) -> Option<&Thread> {
        self.threads.get(&tid)
    }

    /// Credentials of the currently active thread.
    #[must_use]
    pub fn active_credentials(&self) -> &Credentials {
        &self.active_thread().credentials
    }

    /// Credentials of a live thread, if it exists.
    #[must_use]
    pub fn thread_credentials(&self, tid: u64) -> Option<&Credentials> {
        self.threads.get(&tid).map(|thread| &thread.credentials)
    }

    /// Credentials used for TGID-directed permission checks: the live leader
    /// thread, else the leader credentials retained at exit (for a live group
    /// whose leader exited or a zombie process), else another group thread.
    ///
    /// This is the authoritative credential summary for the init process
    /// when restoring a live snapshot into a named sandbox manifest.
    #[must_use]
    pub fn process_credentials(&self, tgid: u64) -> Option<Credentials> {
        if let Some(thread) = self.threads.get(&tgid) {
            return Some(thread.credentials.clone());
        }
        let process = self.processes.get(&tgid)?;
        if let Some(credentials) = &process.exit_credentials {
            return Some(credentials.clone());
        }
        self.threads
            .values()
            .find(|thread| thread.tgid == tgid)
            .map(|thread| thread.credentials.clone())
    }

    pub(crate) fn thread_mut(&mut self, tid: u64) -> Option<&mut Thread> {
        self.threads.get_mut(&tid)
    }

    /// Total process count including zombies.
    #[must_use]
    pub fn process_count(&self) -> usize {
        self.processes.len()
    }

    /// Total live thread count.
    #[must_use]
    pub fn thread_count(&self) -> usize {
        self.threads.len()
    }

    /// Process ids (TGIDs) in deterministic ascending order.
    #[must_use]
    pub fn pids(&self) -> Vec<u64> {
        self.processes.keys().copied().collect()
    }

    /// Live thread ids (TIDs) in deterministic ascending order.
    #[must_use]
    pub fn tids(&self) -> Vec<u64> {
        self.threads.keys().copied().collect()
    }

    /// The thread id currently being serviced.
    #[must_use]
    pub fn active_tid(&self) -> u64 {
        self.active_tid
    }

    /// The TGID of the thread currently being serviced.
    #[must_use]
    pub fn active_tgid(&self) -> u64 {
        self.threads
            .get(&self.active_tid)
            .map_or(0, |thread| thread.tgid)
    }

    pub(crate) fn active_thread(&self) -> &Thread {
        self.threads
            .get(&self.active_tid)
            .expect("kernel active thread must exist")
    }

    pub(crate) fn active_thread_mut(&mut self) -> &mut Thread {
        self.threads
            .get_mut(&self.active_tid)
            .expect("kernel active thread must exist")
    }

    pub(crate) fn active_process(&self) -> &Process {
        let tgid = self.active_thread().tgid;
        self.processes
            .get(&tgid)
            .expect("kernel active process must exist")
    }

    pub(crate) fn active_process_mut(&mut self) -> &mut Process {
        let tgid = self.active_thread().tgid;
        self.processes
            .get_mut(&tgid)
            .expect("kernel active process must exist")
    }

    /// Make `tid` the active kernel thread. Returns `ESRCH` if missing or its
    /// process is not live.
    pub fn switch_thread(&mut self, tid: u64) -> Result<(), Errno> {
        let Some(thread) = self.threads.get(&tid) else {
            return Err(Errno::Srch);
        };
        let Some(process) = self.processes.get(&thread.tgid) else {
            return Err(Errno::Srch);
        };
        if process.is_zombie() {
            return Err(Errno::Srch);
        }
        self.active_tid = tid;
        Ok(())
    }

    /// Legacy alias retained for callers that used the single-task name.
    pub fn switch_process(&mut self, tid: u64) -> Result<(), Errno> {
        self.switch_thread(tid)
    }

    /// Remaining unconsumed stdin bytes.
    #[must_use]
    pub fn stdin_remaining(&self) -> &[u8] {
        let start = self.stdin_offset.min(self.stdin.len() as u64) as usize;
        &self.stdin[start..]
    }

    /// Replace stdin with a fresh buffer and rewind the read position.
    pub fn replace_stdin(&mut self, stdin: Vec<u8>) {
        self.stdin = stdin;
        self.stdin_offset = 0;
    }

    /// Current deterministic RNG stream state.
    #[must_use]
    pub fn random_state(&self) -> u64 {
        self.rng
    }

    /// Restore a previously captured RNG stream state. Used by transactional
    /// operations (failed `execve`) so they leave no observable side effects.
    pub fn restore_random_state(&mut self, state: u64) {
        self.rng = state;
    }

    /// Next deterministic 16 bytes derived from the sandbox RNG stream.
    pub fn next_random_16(&mut self) -> [u8; 16] {
        let mut state = self.rng;
        let mut out = [0u8; 16];
        for chunk in out.chunks_mut(8) {
            let word = splitmix_next(&mut state).to_le_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
        self.rng = state;
        out
    }

    /// Release a descriptor reference previously held by a process or epoll
    /// interest (closes pipe/eventfd/epoll references and removes empty objects).
    pub(crate) fn release_fd_entry(&mut self, entry: &FdEntry) {
        match entry {
            FdEntry::PipeRead { id, .. } => {
                let mut remove = false;
                if let Some(pipe) = self.pipes.get_mut(id) {
                    pipe.readers = pipe.readers.saturating_sub(1);
                    remove = pipe.readers == 0 && pipe.writers == 0;
                }
                if remove {
                    self.pipes.remove(id);
                }
            }
            FdEntry::PipeWrite { id, .. } => {
                let mut remove = false;
                if let Some(pipe) = self.pipes.get_mut(id) {
                    pipe.writers = pipe.writers.saturating_sub(1);
                    remove = pipe.readers == 0 && pipe.writers == 0;
                }
                if remove {
                    self.pipes.remove(id);
                }
            }
            FdEntry::EventFd { id } => {
                let mut remove = false;
                if let Some(eventfd) = self.eventfds.get_mut(id) {
                    eventfd.refs = eventfd.refs.saturating_sub(1);
                    remove = eventfd.refs == 0;
                }
                if remove {
                    self.eventfds.remove(id);
                }
            }
            FdEntry::Epoll { id } => {
                let mut removed = None;
                if let Some(epoll) = self.epolls.get_mut(id) {
                    epoll.refs = epoll.refs.saturating_sub(1);
                    if epoll.refs == 0 {
                        removed = self.epolls.remove(id);
                    }
                }
                if let Some(instance) = removed {
                    let targets: Vec<FdEntry> = instance
                        .interests
                        .values()
                        .map(|interest| interest.target.clone())
                        .collect();
                    for target in &targets {
                        self.release_fd_entry(target);
                    }
                }
            }
            FdEntry::TimerFd { id } => {
                let mut remove = false;
                if let Some(timer) = self.timerfds.get_mut(id) {
                    timer.refs = timer.refs.saturating_sub(1);
                    remove = timer.refs == 0;
                }
                if remove {
                    self.timerfds.remove(id);
                }
            }
            FdEntry::Socket { id } => self.release_socket_ref(*id),
            FdEntry::NetSocket { id } => self.release_net_socket_ref(*id),
            FdEntry::Pty { id, side, .. } => self.pty_decrement_ref(*id, *side),
            FdEntry::Stdin
            | FdEntry::Stdout
            | FdEntry::Stderr
            | FdEntry::File(_)
            | FdEntry::Dir(_)
            | FdEntry::CharDevice(_)
            | FdEntry::ProcFile(_) => {}
        }
    }

    /// Pin the object a blocked syscall is waiting on so closure of the last
    /// descriptor by another thread cannot remove it out from under the waiter
    /// (or make a reachable snapshot unrestorable).
    fn acquire_block_ref(&mut self, reason: &BlockReason) {
        match reason {
            BlockReason::PipeRead { pipe } => {
                if let Some(pipe) = self.pipes.get_mut(pipe) {
                    pipe.readers = pipe.readers.saturating_add(1);
                }
            }
            BlockReason::PipeWrite { pipe, .. } => {
                if let Some(pipe) = self.pipes.get_mut(pipe) {
                    pipe.writers = pipe.writers.saturating_add(1);
                }
            }
            BlockReason::EventFdRead { eventfd } | BlockReason::EventFdWrite { eventfd, .. } => {
                if let Some(eventfd) = self.eventfds.get_mut(eventfd) {
                    eventfd.refs = eventfd.refs.saturating_add(1);
                }
            }
            BlockReason::TimerFdRead { timerfd } => {
                if let Some(timer) = self.timerfds.get_mut(timerfd) {
                    timer.refs = timer.refs.saturating_add(1);
                }
            }
            BlockReason::EpollWait { epoll, .. } => {
                if let Some(epoll) = self.epolls.get_mut(epoll) {
                    epoll.refs = epoll.refs.saturating_add(1);
                }
            }
            BlockReason::SocketRead { sock }
            | BlockReason::SocketAccept { sock }
            | BlockReason::SocketWrite { sock, .. } => {
                if let Some(socket) = self.sockets.get_mut(sock) {
                    socket.refs = socket.refs.saturating_add(1);
                }
            }
            BlockReason::NetConnect { sock }
            | BlockReason::NetBind { sock }
            | BlockReason::NetRead { sock, .. }
            | BlockReason::NetWrite { sock, .. }
            | BlockReason::NetListen { sock }
            | BlockReason::NetAccept { sock, .. } => {
                if let Some(socket) = self.net_sockets.get_mut(sock) {
                    socket.refs = socket.refs.saturating_add(1);
                }
            }
            BlockReason::PtyRead { pty, side } | BlockReason::PtyWrite { pty, side, .. } => {
                if let Some(object) = self.ptys.get_mut(pty) {
                    match side {
                        PtySide::Master => {
                            object.master_refs = object.master_refs.saturating_add(1)
                        }
                        PtySide::Slave => object.slave_refs = object.slave_refs.saturating_add(1),
                    }
                }
            }
            BlockReason::Wait4 { .. }
            | BlockReason::Poll { .. }
            | BlockReason::FutexWait { .. }
            | BlockReason::Sleep { .. }
            | BlockReason::SignalSuspend { .. }
            | BlockReason::SocketConnect { .. } => {}
        }
    }

    /// Release the object reference held by a blocked-wait reason.
    fn release_block_ref(&mut self, reason: &BlockReason) {
        match reason {
            BlockReason::PipeRead { pipe } => {
                self.release_fd_entry(&FdEntry::PipeRead {
                    id: *pipe,
                    nonblock: false,
                });
            }
            BlockReason::PipeWrite { pipe, .. } => {
                self.release_fd_entry(&FdEntry::PipeWrite {
                    id: *pipe,
                    nonblock: false,
                });
            }
            BlockReason::EventFdRead { eventfd } | BlockReason::EventFdWrite { eventfd, .. } => {
                self.release_fd_entry(&FdEntry::EventFd { id: *eventfd });
            }
            BlockReason::TimerFdRead { timerfd } => {
                self.release_fd_entry(&FdEntry::TimerFd { id: *timerfd });
            }
            BlockReason::EpollWait { epoll, .. } => {
                self.release_fd_entry(&FdEntry::Epoll { id: *epoll });
            }
            BlockReason::SocketRead { sock }
            | BlockReason::SocketAccept { sock }
            | BlockReason::SocketWrite { sock, .. } => {
                self.release_fd_entry(&FdEntry::Socket { id: *sock });
            }
            BlockReason::NetConnect { sock }
            | BlockReason::NetBind { sock }
            | BlockReason::NetRead { sock, .. }
            | BlockReason::NetWrite { sock, .. }
            | BlockReason::NetListen { sock }
            | BlockReason::NetAccept { sock, .. } => {
                self.release_fd_entry(&FdEntry::NetSocket { id: *sock });
            }
            BlockReason::PtyRead { pty, side } | BlockReason::PtyWrite { pty, side, .. } => {
                self.pty_decrement_ref(*pty, *side);
            }
            BlockReason::Wait4 { .. }
            | BlockReason::Poll { .. }
            | BlockReason::FutexWait { .. }
            | BlockReason::Sleep { .. }
            | BlockReason::SignalSuspend { .. }
            | BlockReason::SocketConnect { .. } => {}
        }
    }

    /// Pin any kernel object referenced by `reason` and store it as the active
    /// thread's blocked-wait state, clearing stale retry markers.
    pub(crate) fn set_blocked_reason(&mut self, reason: BlockReason) {
        self.acquire_block_ref(&reason);
        let thread = self.active_thread_mut();
        thread.blocked = Some(reason);
        thread.retry_timed_out = false;
        thread.futex_woken = false;
        thread.net_connect_completed = false;
        thread.net_bind_completed = false;
    }

    /// Remove a thread's blocked-wait state and release any object pin it held.
    pub(crate) fn clear_blocked_reason(&mut self, tid: u64) -> Option<BlockReason> {
        let reason = self
            .threads
            .get_mut(&tid)
            .and_then(|thread| thread.blocked.take());
        if let Some(reason) = &reason {
            self.release_block_ref(reason);
        }
        reason
    }

    /// Duplicate a descriptor entry, incrementing object reference counts.
    pub(crate) fn clone_fd_entry(&mut self, entry: &FdEntry) -> FdEntry {
        match entry {
            FdEntry::PipeRead { id, nonblock } => {
                if let Some(pipe) = self.pipes.get_mut(id) {
                    pipe.readers = pipe.readers.saturating_add(1);
                }
                FdEntry::PipeRead {
                    id: *id,
                    nonblock: *nonblock,
                }
            }
            FdEntry::PipeWrite { id, nonblock } => {
                if let Some(pipe) = self.pipes.get_mut(id) {
                    pipe.writers = pipe.writers.saturating_add(1);
                }
                FdEntry::PipeWrite {
                    id: *id,
                    nonblock: *nonblock,
                }
            }
            FdEntry::EventFd { id } => {
                if let Some(eventfd) = self.eventfds.get_mut(id) {
                    eventfd.refs = eventfd.refs.saturating_add(1);
                }
                FdEntry::EventFd { id: *id }
            }
            FdEntry::Epoll { id } => {
                if let Some(epoll) = self.epolls.get_mut(id) {
                    epoll.refs = epoll.refs.saturating_add(1);
                }
                FdEntry::Epoll { id: *id }
            }
            FdEntry::TimerFd { id } => {
                if let Some(timer) = self.timerfds.get_mut(id) {
                    timer.refs = timer.refs.saturating_add(1);
                }
                FdEntry::TimerFd { id: *id }
            }
            FdEntry::Socket { id } => {
                self.clone_socket_ref(*id);
                FdEntry::Socket { id: *id }
            }
            FdEntry::NetSocket { id } => {
                self.clone_net_socket_ref(*id);
                FdEntry::NetSocket { id: *id }
            }
            FdEntry::Pty {
                id,
                side,
                access,
                nonblock,
            } => {
                if let Some(object) = self.ptys.get_mut(id) {
                    match side {
                        PtySide::Master => {
                            object.master_refs = object.master_refs.saturating_add(1)
                        }
                        PtySide::Slave => object.slave_refs = object.slave_refs.saturating_add(1),
                    }
                }
                FdEntry::Pty {
                    id: *id,
                    side: *side,
                    access: *access,
                    nonblock: *nonblock,
                }
            }
            other => other.clone(),
        }
    }

    /// Remove `fd` from the active process, release references, and return the
    /// removed entry.
    pub(crate) fn remove_active_fd(&mut self, fd: u32) -> Option<FdEntry> {
        let removed = {
            let proc = self.active_process_mut();
            proc.cloexec.remove(&fd);
            proc.fds.remove(&fd)?
        };
        self.release_fd_entry(&removed);
        Some(removed)
    }

    /// Refresh blocked-syscall wakeups and clear ignored pending signals.
    /// A blocked thread with a deliverable signal is left blocked so signal
    /// delivery can interrupt the syscall with `EINTR`.
    pub fn poll_wakeups(&mut self) {
        // Hot path: no pending signals and no blocked threads means there is
        // nothing to refresh. Avoid tids()/released allocations and the full
        // signal/block scan on every guest instruction.
        let idle =
            self.processes.values().all(|process| {
                process.shared_pending == 0 && process.shared_signal_info.is_empty()
            }) && self.threads.values().all(|thread| {
                thread.signal.pending == 0
                    && thread.signal.pending_info.is_empty()
                    && thread.blocked.is_none()
            });
        if idle {
            return;
        }
        for process in self.processes.values_mut() {
            if process.shared_pending != 0 {
                process.shared_pending =
                    clear_ignored_bits(process.shared_pending, &process.actions);
                let pending = process.shared_pending;
                process
                    .shared_signal_info
                    .retain(|signal, _| pending & (1u64 << (*signal - 1)) != 0);
            }
        }
        let tids = self.tids();
        let mut released = Vec::new();
        for tid in tids {
            let Some(thread) = self.threads.get(&tid) else {
                continue;
            };
            if thread.signal.pending == 0
                && thread.signal.pending_info.is_empty()
                && thread.blocked.is_none()
            {
                continue;
            }
            let Some(tgid) = self.threads.get(&tid).map(|thread| thread.tgid) else {
                continue;
            };
            let cleared = {
                let Some(thread) = self.threads.get(&tid) else {
                    continue;
                };
                let Some(process) = self.processes.get(&tgid) else {
                    continue;
                };
                thread.signal.pending & !ignored_mask(thread.signal.pending, &process.actions)
            };
            if let Some(thread) = self.threads.get_mut(&tid) {
                thread.signal.pending = cleared;
                let pending = thread.signal.pending;
                thread
                    .signal
                    .pending_info
                    .retain(|signal, _| pending & (1u64 << (*signal - 1)) != 0);
            }
            let Some(blocked) = self.threads.get(&tid).and_then(|t| t.blocked.clone()) else {
                continue;
            };
            if self.has_deliverable_signal(tid) {
                continue;
            }
            let mut timed_out = false;
            let wake = match &blocked {
                BlockReason::Wait4 { target, .. } => self.has_matching_zombie(tgid, *target),
                BlockReason::PipeRead { pipe } => self.pipe_read_ready(*pipe),
                BlockReason::PipeWrite { pipe, needed } => self.pipe_write_ready(*pipe, *needed),
                BlockReason::PtyRead { pty, side } => self.pty_read_wake_ready(*pty, *side),
                BlockReason::PtyWrite { pty, side, needed } => {
                    self.pty_write_wake_ready(*pty, *side, *needed)
                }
                BlockReason::EventFdRead { eventfd } => self
                    .eventfds
                    .get(eventfd)
                    .is_some_and(|eventfd| eventfd.counter > 0),
                BlockReason::EventFdWrite { eventfd, value } => self
                    .eventfds
                    .get(eventfd)
                    .is_some_and(|eventfd| eventfd.can_write(*value)),
                BlockReason::TimerFdRead { timerfd } => self
                    .timerfds
                    .get(timerfd)
                    .is_none_or(|timer| timer.ticks > 0),
                BlockReason::Sleep {
                    clock, deadline, ..
                } => {
                    if self.sleep_deadline_reached(tgid, tid, *clock, *deadline) {
                        timed_out = true;
                    }
                    false
                }
                BlockReason::Poll {
                    watches, deadline, ..
                } => {
                    if self.poll_ready_for(tgid, watches) {
                        true
                    } else {
                        if deadline.is_some_and(|deadline| self.clock_ns >= deadline) {
                            timed_out = true;
                        }
                        false
                    }
                }
                BlockReason::EpollWait {
                    epoll, deadline, ..
                } => {
                    if self.epoll_has_ready(*epoll) {
                        true
                    } else {
                        if deadline.is_some_and(|deadline| self.clock_ns >= deadline) {
                            timed_out = true;
                        }
                        false
                    }
                }
                BlockReason::FutexWait { deadline, .. } => {
                    if deadline.is_some_and(|deadline| self.clock_ns >= deadline) {
                        timed_out = true;
                    }
                    false
                }
                BlockReason::SocketRead { sock } => self.socket_read_wake_ready(*sock),
                BlockReason::SocketAccept { sock } => self.socket_accept_wake_ready(*sock),
                BlockReason::SocketWrite { sock, peer, needed } => {
                    self.socket_write_wake_ready(*sock, *peer, *needed)
                }
                BlockReason::SocketConnect { listener } => {
                    self.socket_connect_wake_ready(*listener)
                }
                BlockReason::NetConnect { sock } => self.net_connect_wake_ready(*sock),
                BlockReason::NetBind { sock } => self.net_bind_wake_ready(*sock),
                BlockReason::NetRead {
                    sock,
                    needed,
                    deadline,
                } => {
                    if deadline.is_some_and(|deadline| self.clock_ns >= deadline) {
                        timed_out = true;
                        true
                    } else {
                        self.net_read_wake_ready(*sock, *needed)
                    }
                }
                BlockReason::NetWrite {
                    sock,
                    needed,
                    deadline,
                } => {
                    if self.net_write_wake_ready(*sock, *needed) {
                        true
                    } else {
                        if deadline.is_some_and(|deadline| self.clock_ns >= deadline) {
                            timed_out = true;
                        }
                        false
                    }
                }
                BlockReason::NetListen { sock } => self.net_listen_wake_ready(*sock),
                BlockReason::NetAccept { sock, deadline } => {
                    if self.net_accept_wake_ready(*sock) {
                        true
                    } else {
                        if deadline.is_some_and(|deadline| self.clock_ns >= deadline) {
                            timed_out = true;
                        }
                        false
                    }
                }
                BlockReason::SignalSuspend { .. } => false,
            };
            let restore_mask = match &blocked {
                BlockReason::Poll {
                    old_mask: Some(mask),
                    ..
                }
                | BlockReason::EpollWait {
                    old_mask: Some(mask),
                    ..
                } => Some(*mask),
                _ => None,
            };
            if wake || timed_out {
                let reason = if let Some(thread) = self.threads.get_mut(&tid) {
                    let reason = thread.blocked.take();
                    if let Some(mask) = restore_mask {
                        thread.signal.blocked = mask;
                    }
                    if timed_out {
                        thread.retry_timed_out = true;
                    }
                    if matches!(reason, Some(BlockReason::NetConnect { .. })) {
                        thread.net_connect_completed = true;
                    }
                    if matches!(reason, Some(BlockReason::NetBind { .. })) {
                        thread.net_bind_completed = true;
                    }
                    reason
                } else {
                    None
                };
                if let Some(reason) = reason {
                    released.push(reason);
                }
            }
        }
        for reason in &released {
            self.release_block_ref(reason);
        }
    }

    /// True if a matching zombie child process exists for a `wait4` selector.
    pub(crate) fn has_matching_zombie(&self, parent: u64, target: i64) -> bool {
        let parent_pgid = self.processes.get(&parent).map_or(parent, |p| p.pgid);
        self.processes.values().any(|child| {
            if child.ppid != parent || !child.is_zombie() {
                return false;
            }
            match target {
                -1 => true,
                0 => child.pgid == parent_pgid,
                t if t > 0 => child.pid == t as u64,
                t => child.pgid == t.unsigned_abs(),
            }
        })
    }

    fn pipe_read_ready(&self, pipe_id: u64) -> bool {
        match self.pipes.get(&pipe_id) {
            None => true,
            Some(pipe) => !pipe.buffer.is_empty() || pipe.writers == 0,
        }
    }

    pub(crate) fn pipe_write_ready(&self, pipe_id: u64, needed: usize) -> bool {
        match self.pipes.get(&pipe_id) {
            None => true,
            Some(pipe) => pipe.readers == 0 || pipe.free() >= needed,
        }
    }

    /// True when thread `tid` has a deliverable pending signal.
    #[must_use]
    pub fn has_deliverable_signal(&self, tid: u64) -> bool {
        let Some(thread) = self.threads.get(&tid) else {
            return false;
        };
        let Some(process) = self.processes.get(&thread.tgid) else {
            return false;
        };
        if process.is_zombie() {
            return false;
        }
        thread
            .signal
            .deliverable_mask_from(process.shared_pending, &process.actions)
            != 0
    }

    /// Consume the "retry blocked syscall" flag for `tid` when the thread has
    /// been woken (its blocked-wait state is clear). A still-blocked thread is
    /// not ready to retry; a deliverable signal must interrupt it instead.
    pub fn take_syscall_retry(&mut self, tid: u64) -> bool {
        let Some(thread) = self.threads.get_mut(&tid) else {
            return false;
        };
        if thread.blocked.is_some() {
            return false;
        }
        let retry = thread.retry_syscall;
        thread.retry_syscall = false;
        retry
    }

    /// Queue a process-directed signal on an existing process. Returns `ESRCH`
    /// when the process does not exist and `EINVAL` for signal > NSIG.
    pub fn raise_signal(&mut self, tgid: u64, sig: u8) -> Result<(), Errno> {
        if sig > NSIG {
            return Err(Errno::Inval);
        }
        let Some(process) = self.processes.get_mut(&tgid) else {
            return Err(Errno::Srch);
        };
        if sig == 0 || process.is_zombie() {
            return Ok(());
        }
        let action = process.action(sig);
        let ignored = action.handler == SIG_IGN
            || (action.handler == crate::process::SIG_DFL && default_ignored(sig));
        if !ignored || sig == crate::process::SIGKILL {
            let bit = 1u64 << (sig - 1);
            if process.shared_pending & bit == 0 {
                process.shared_signal_info.remove(&sig);
            }
            process.shared_pending |= bit;
        }
        Ok(())
    }

    /// Queue a thread-directed signal on a live thread.
    pub fn raise_thread_signal(&mut self, tid: u64, sig: u8) -> Result<(), Errno> {
        if sig > NSIG {
            return Err(Errno::Inval);
        }
        let tgid = {
            let Some(thread) = self.threads.get(&tid) else {
                return Err(Errno::Srch);
            };
            if sig == 0 {
                return Ok(());
            }
            thread.tgid
        };
        let action = self
            .processes
            .get(&tgid)
            .map(|process| process.action(sig))
            .unwrap_or_default();
        let ignored = action.handler == SIG_IGN
            || (action.handler == crate::process::SIG_DFL && default_ignored(sig));
        if !ignored || sig == crate::process::SIGKILL {
            if let Some(thread) = self.threads.get_mut(&tid) {
                let bit = 1u64 << (sig - 1);
                if thread.signal.pending & bit == 0 {
                    thread.signal.pending_info.remove(&sig);
                }
                thread.signal.queue(sig);
            }
        }
        Ok(())
    }

    /// Write the 32-bit zero word and futex-wake `clear_child_tid` if writable.
    fn clear_child_tid_word(
        &mut self,
        tgid: u64,
        addr: u64,
        mem: Option<&mut GuestMemory>,
    ) -> bool {
        if addr == 0 {
            return false;
        }
        let Some(mem) = mem else {
            return false;
        };
        if mem.write_u32(addr, 0).is_ok() {
            self.wake_futex_key(FutexKey { tgid, addr }, 1, u32::MAX);
            true
        } else {
            false
        }
    }

    /// Exit one thread (`SYS_exit`). Removes only `tid`; if it was the last
    /// thread of its process, marks the process zombie and notifies the parent.
    /// Returns true when the process became a zombie.
    pub(crate) fn finalize_thread_exit(
        &mut self,
        tid: u64,
        status: ExitStatus,
        mem: &mut GuestMemory,
    ) -> bool {
        let Some((tgid, clear, exiting_credentials)) = self.threads.get(&tid).map(|thread| {
            (
                thread.tgid,
                thread.clear_child_tid,
                thread.credentials.clone(),
            )
        }) else {
            return false;
        };
        self.cleanup_thread_timers(tgid, tid);
        self.clear_child_tid_word(tgid, clear, Some(mem));
        if let Some(thread) = self.threads.remove(&tid) {
            if let Some(reason) = thread.blocked {
                self.release_block_ref(&reason);
            }
        }
        if self.active_tid == tid {
            self.active_tid = 0;
        }
        if tid == tgid {
            if let Some(process) = self.processes.get_mut(&tgid) {
                process.leader_exit_status = Some(status);
                process.exit_credentials = Some(exiting_credentials);
            }
        }
        let remaining = self.threads.values().any(|thread| thread.tgid == tgid);
        if remaining {
            return false;
        }
        let final_status = self
            .processes
            .get(&tgid)
            .and_then(|process| process.leader_exit_status)
            .unwrap_or(status);
        self.finalize_process_zombie(tgid, final_status);
        true
    }

    /// Terminate every thread in `tgid` and mark the process zombie.
    pub(crate) fn finalize_group_exit(
        &mut self,
        tgid: u64,
        status: ExitStatus,
        mut mem: Option<&mut GuestMemory>,
    ) -> bool {
        if self
            .processes
            .get(&tgid)
            .is_none_or(|process| process.is_zombie())
        {
            return false;
        }
        let inherited_credentials = self
            .processes
            .get(&tgid)
            .and_then(|process| process.exit_credentials.clone());
        let captured_credentials = if inherited_credentials.is_none() {
            self.threads
                .get(&tgid)
                .map(|thread| thread.credentials.clone())
                .or_else(|| {
                    self.threads
                        .values()
                        .find(|thread| thread.tgid == tgid)
                        .map(|thread| thread.credentials.clone())
                })
        } else {
            None
        };
        let victims: Vec<(u64, u64)> = self
            .threads
            .values()
            .filter(|thread| thread.tgid == tgid)
            .map(|thread| (thread.tid, thread.clear_child_tid))
            .collect();
        let mut released = Vec::new();
        for (tid, _) in &victims {
            if let Some(thread) = self.threads.remove(tid) {
                if let Some(reason) = thread.blocked {
                    released.push(reason);
                }
            }
            if self.active_tid == *tid {
                self.active_tid = 0;
            }
        }
        for reason in &released {
            self.release_block_ref(reason);
        }
        for (_, clear) in victims {
            if clear != 0 {
                if let Some(mem) = mem.as_deref_mut() {
                    if mem.write_u32(clear, 0).is_ok() {
                        self.wake_futex_key(FutexKey { tgid, addr: clear }, 1, u32::MAX);
                    }
                }
            }
        }
        if let Some(process) = self.processes.get_mut(&tgid) {
            if process.exit_credentials.is_none() {
                process.exit_credentials = captured_credentials;
            }
        }
        self.finalize_process_zombie(tgid, status);
        true
    }

    fn finalize_process_zombie(&mut self, tgid: u64, status: ExitStatus) {
        self.cleanup_process_timers(tgid);
        let (exit_signal, parent, entries) = {
            let Some(process) = self.processes.get_mut(&tgid) else {
                return;
            };
            process.status = ProcessStatus::Zombie { status };
            process.shared_pending = 0;
            process.shared_signal_info.clear();
            process.leader_exit_status = None;
            process.clear_for_zombie();
            let entries: Vec<FdEntry> = process.fds.values().cloned().collect();
            process.fds.clear();
            process.cloexec.clear();
            (process.exit_signal, process.ppid, entries)
        };
        for entry in &entries {
            self.release_fd_entry(entry);
        }
        let new_parent = if tgid == 1 { 0 } else { 1 };
        for process in self.processes.values_mut() {
            if process.pid != tgid && process.ppid == tgid {
                process.ppid = new_parent;
            }
        }
        if tgid != 1 && exit_signal != 0 && exit_signal <= NSIG {
            if let Some(parent_process) = self.processes.get_mut(&parent) {
                if !parent_process.is_zombie() {
                    let action = parent_process.action(exit_signal);
                    let ignored = action.handler == SIG_IGN
                        || (action.handler == crate::process::SIG_DFL
                            && default_ignored(exit_signal));
                    if !ignored || exit_signal == crate::process::SIGKILL {
                        parent_process.shared_pending |= 1u64 << (exit_signal - 1);
                    }
                }
            }
        }
        if tgid == 1 {
            self.exit_code = Some(status.shell_code());
        }
        self.prune_pty_sessions();
    }

    /// Terminate a process group by an uncaught/default-fatal signal.
    pub fn terminate_process(&mut self, tgid: u64, sig: u8) -> bool {
        self.finalize_group_exit(tgid, ExitStatus::Signaled(sig), None)
    }

    /// Terminate a process group and clear its threads' `clear_child_tid`
    /// words in the shared address space.
    pub fn terminate_process_with_mem(
        &mut self,
        tgid: u64,
        sig: u8,
        mem: &mut GuestMemory,
    ) -> bool {
        self.finalize_group_exit(tgid, ExitStatus::Signaled(sig), Some(mem))
    }

    /// Complete a successful `execve` on thread `tid`. Kills all sibling
    /// threads, closes CLOEXEC fds, resets signal dispositions/altstack, and
    /// makes the caller the thread-group leader (`tid == tgid`). Returns the
    /// caller's effective TID after the commit.
    pub fn on_exec_success(
        &mut self,
        tid: u64,
        heap_start: u64,
        mem: &mut GuestMemory,
    ) -> Result<u64, Errno> {
        self.on_exec_success_with_credentials(tid, heap_start, mem, None)
    }

    /// Complete a successful `execve`, optionally committing the exec's new
    /// credentials (including setuid/setgid transitions) atomically with the
    /// rest of the exec state reset.
    pub fn on_exec_success_with_credentials(
        &mut self,
        tid: u64,
        heap_start: u64,
        mem: &mut GuestMemory,
        credentials: Option<Credentials>,
    ) -> Result<u64, Errno> {
        let metadata = ExecMetadata {
            exe_path: DEFAULT_MEMFD_EXE.to_string(),
            argv: Vec::new(),
            envp: Vec::new(),
            vm_regions: Vec::new(),
        };
        self.on_exec_success_with_metadata(tid, heap_start, mem, credentials, metadata)
    }

    /// Complete a successful `execve`, atomically committing credentials and
    /// the executable/cmdline/environ/VM-region metadata.
    pub fn on_exec_success_with_metadata(
        &mut self,
        tid: u64,
        heap_start: u64,
        mem: &mut GuestMemory,
        credentials: Option<Credentials>,
        metadata: ExecMetadata,
    ) -> Result<u64, Errno> {
        let Some(thread) = self.threads.get(&tid) else {
            return Err(Errno::Srch);
        };
        let tgid = thread.tgid;
        if self
            .processes
            .get(&tgid)
            .is_none_or(|process| process.is_zombie())
        {
            return Err(Errno::Srch);
        }
        let siblings: Vec<(u64, u64)> = self
            .threads
            .values()
            .filter(|thread| thread.tgid == tgid && thread.tid != tid)
            .map(|thread| (thread.tid, thread.clear_child_tid))
            .collect();
        let mut released = Vec::new();
        for (sibling_tid, clear) in siblings {
            if clear != 0 && mem.write_u32(clear, 0).is_ok() {
                self.wake_futex_key(FutexKey { tgid, addr: clear }, 1, u32::MAX);
            }
            if let Some(thread) = self.threads.remove(&sibling_tid) {
                if let Some(reason) = thread.blocked {
                    released.push(reason);
                }
            }
        }
        for reason in &released {
            self.release_block_ref(reason);
        }
        self.remove_posix_timers_on_exec(tgid);
        let close: Vec<u32> = {
            let Some(process) = self.processes.get_mut(&tgid) else {
                return Err(Errno::Srch);
            };
            std::mem::take(&mut process.cloexec).into_iter().collect()
        };
        let mut closed = Vec::new();
        for fd in close {
            if let Some(process) = self.processes.get_mut(&tgid) {
                if let Some(entry) = process.fds.remove(&fd) {
                    closed.push(entry);
                }
            }
        }
        for entry in &closed {
            self.release_fd_entry(entry);
        }
        {
            let Some(process) = self.processes.get_mut(&tgid) else {
                return Err(Errno::Srch);
            };
            process
                .actions
                .retain(|_, action| action.handler == SIG_IGN);
            process.shared_pending = clear_ignored_bits(process.shared_pending, &process.actions);
            let pending = process.shared_pending;
            process
                .shared_signal_info
                .retain(|signal, _| pending & (1u64 << (*signal - 1)) != 0);
            process.heap_start = heap_start;
            process.heap_end = heap_start;
            process.heap_mapped_end = heap_start;
            process.leader_exit_status = None;
            process.exit_credentials = None;
            process.set_exec_metadata(&metadata);
        }
        let new_tid = if tid != tgid {
            let mut moved = self.threads.remove(&tid).ok_or(Errno::Srch)?;
            moved.tid = tgid;
            self.threads.insert(tgid, moved);
            tgid
        } else {
            tid
        };
        self.active_tid = new_tid;
        let pending = self
            .threads
            .get(&new_tid)
            .map(|thread| thread.signal.pending)
            .unwrap_or(0);
        let clear_pending = {
            let Some(process) = self.processes.get(&tgid) else {
                return Err(Errno::Srch);
            };
            ignored_mask(pending, &process.actions)
        };
        if let Some(thread) = self.threads.get_mut(&new_tid) {
            thread.signal.pending &= !clear_pending;
            let pending = thread.signal.pending;
            thread
                .signal
                .pending_info
                .retain(|signal, _| pending & (1u64 << (*signal - 1)) != 0);
            thread.signal.altstack_sp = 0;
            thread.signal.altstack_flags = 2;
            thread.signal.altstack_size = 0;
            thread.retry_syscall = false;
            thread.retry_timed_out = false;
            thread.futex_woken = false;
            thread.clear_child_tid = 0;
            thread.net_connect_completed = false;
            thread.net_bind_completed = false;
            if let Some(credentials) = credentials {
                thread.credentials = credentials;
            }
        }
        self.clear_blocked_reason(new_tid);
        Ok(new_tid)
    }

    /// Undo a freshly cloned child when core cannot materialize its task
    /// (for example an unexpected guest-memory write failure). The clone
    /// entry points pre-validate pointers, so this is a defensive cleanup.
    pub fn abort_clone_child(&mut self, outcome: &CloneOutcome) {
        if let Some(thread) = self.threads.remove(&outcome.child_tid) {
            if let Some(reason) = thread.blocked {
                self.release_block_ref(&reason);
            }
        }
        if !outcome.shared_vm && outcome.tgid == outcome.child_tid {
            let entries: Vec<FdEntry> = self
                .processes
                .remove(&outcome.tgid)
                .map(|process| process.fds.values().cloned().collect())
                .unwrap_or_default();
            for entry in &entries {
                self.release_fd_entry(entry);
            }
        }
    }

    /// Report a failed `execve`: return `-errno` and advance past `svc`.
    pub fn execve_failed(&mut self, _tid: u64, cpu: &mut CpuState, errno: Errno) {
        cpu.set_syscall_return(errno.return_value());
        cpu.advance_pc_after_syscall();
    }

    /// Service the syscall currently held in `cpu` for thread `tid`.
    /// `total_address_space_pages` is the sum of mapped pages across all live
    /// address spaces (used to enforce the global page budget on fork, `brk`
    /// and `mmap`).
    pub fn service_syscall(
        &mut self,
        tid: u64,
        cpu: &mut CpuState,
        mem: &mut GuestMemory,
        total_address_space_pages: usize,
    ) -> SyscallOutcome {
        if self.switch_thread(tid).is_err() {
            let _ = self.finish_reply(cpu, Err(Errno::Srch));
            return SyscallOutcome::Completed;
        }
        let previous_block = {
            let thread = self.active_thread_mut();
            thread.retry_syscall = false;
            thread.blocked.take()
        };
        if let Some(reason) = previous_block {
            self.release_block_ref(&reason);
        }
        let number = cpu.syscall_number();
        let args = cpu.syscall_args();
        let Some(sysno) = Sysno::from_u64(number) else {
            self.unsupported.insert(number);
            return self.finish_reply(cpu, Err(Errno::NoSys));
        };
        let reply = self.dispatch(sysno, args, cpu, mem, total_address_space_pages);
        if let Some(thread) = self.threads.get_mut(&tid) {
            thread.net_connect_completed = false;
            thread.net_bind_completed = false;
            // Any timed-out retry marker is only valid for the immediate
            // retried syscall; discard it if dispatch did not consume it
            // (for example EBADF on a closed/replaced descriptor).
            thread.retry_timed_out = false;
        }
        match reply {
            Err(errno) => {
                if errno == Errno::NoSys {
                    self.unsupported.insert(number);
                }
                self.finish_reply(cpu, Err(errno))
            }
            Ok(SyscallReply::Value(value)) => self.finish_reply(cpu, Ok(value)),
            Ok(SyscallReply::Blocked) => {
                if let Some(thread) = self.threads.get_mut(&tid) {
                    thread.retry_syscall = true;
                }
                SyscallOutcome::Blocked
            }
            Ok(SyscallReply::Clone(outcome)) => {
                cpu.set_syscall_return(outcome.child_tid as i64);
                cpu.advance_pc_after_syscall();
                SyscallOutcome::Clone(outcome)
            }
            Ok(SyscallReply::Execve(req)) => SyscallOutcome::Execve(req),
            Ok(SyscallReply::Sigreturn) => SyscallOutcome::Sigreturn,
            Ok(SyscallReply::Exited) => {
                cpu.set_syscall_return(0);
                cpu.advance_pc_after_syscall();
                SyscallOutcome::Exited
            }
        }
    }

    fn finish_reply(&mut self, cpu: &mut CpuState, result: Result<u64, Errno>) -> SyscallOutcome {
        let ret = match result {
            Ok(value) => value as i64,
            Err(errno) => errno.return_value(),
        };
        cpu.set_syscall_return(ret);
        cpu.advance_pc_after_syscall();
        SyscallOutcome::Completed
    }

    /// Legacy single-task syscall entry retained for kernel contract tests.
    pub fn handle_syscall(&mut self, cpu: &mut CpuState, mem: &mut GuestMemory) {
        let tid = if self.threads.contains_key(&self.active_tid) {
            self.active_tid
        } else {
            1
        };
        let pages = mem.page_count();
        let _ = self.service_syscall(tid, cpu, mem, pages);
    }

    /// Allocate a fresh deterministic TID, skipping 0 and live ids.
    pub(crate) fn alloc_tid(&mut self) -> u64 {
        let limit = i32::MAX as u64;
        loop {
            self.next_tid = self.next_tid.wrapping_add(1);
            if self.next_tid == 0 || self.next_tid > limit {
                self.next_tid = 1;
            }
            if !self.threads.contains_key(&self.next_tid)
                && !self.processes.contains_key(&self.next_tid)
            {
                return self.next_tid;
            }
        }
    }

    /// Reconstruct host-only `VmRegion::may_write` metadata after snapshot
    /// deserialization. Shared file regions conservatively remain false unless
    /// currently mapped writable; private/anonymous/zero-device regions may
    /// still upgrade to write via `mprotect`.
    pub fn normalize_restored_vm_regions(&mut self) {
        for process in self.processes.values_mut() {
            for region in &mut process.vm_regions {
                if !region.shared
                    || region.file_inode.is_none()
                    || region.prot.contains(dinoe_mem::Prot::WRITE)
                {
                    region.may_write = true;
                }
            }
        }
    }

    /// Validate snapshot-loaded TID allocator state.
    ///
    /// # Errors
    ///
    /// Returns a message when `next_tid` is outside `1..=i32::MAX`.
    pub fn validate_tid_allocator(&self) -> Result<(), String> {
        if self.next_tid == 0 || self.next_tid > i32::MAX as u64 {
            return Err(format!(
                "kernel next_tid {} is outside 1..=i32::MAX",
                self.next_tid
            ));
        }
        Ok(())
    }

    /// Advance the virtual monotonic clock to the earliest pending
    /// `ppoll`/`epoll`/`futex` deadline when every task is blocked. Returns
    /// true if a deadline existed.
    /// Earliest pending virtual-clock wakeup deadline, if any.
    #[must_use]
    pub fn next_wake_deadline_ns(&self) -> Option<u64> {
        let mut next: Option<u64> = None;
        for thread in self.threads.values() {
            let deadline = match thread.blocked.as_ref() {
                Some(BlockReason::Poll { deadline, .. })
                | Some(BlockReason::EpollWait { deadline, .. })
                | Some(BlockReason::FutexWait { deadline, .. }) => *deadline,
                Some(BlockReason::NetRead { deadline, .. })
                | Some(BlockReason::NetWrite { deadline, .. })
                | Some(BlockReason::NetAccept { deadline, .. }) => *deadline,
                Some(BlockReason::Sleep {
                    clock, deadline, ..
                }) if clock.is_wall() => Some(*deadline),
                _ => None,
            };
            if let Some(deadline) = deadline {
                if deadline > self.clock_ns && next.is_none_or(|current| deadline < current) {
                    next = Some(deadline);
                }
            }
        }
        if let Some(timer_deadline) = self.next_timer_wakeup_deadline() {
            if next.is_none_or(|current| timer_deadline < current) {
                next = Some(timer_deadline);
            }
        }
        next
    }

    /// Advance the virtual clock to the earliest pending deadline (poll,
    /// epoll, futex, network socket timeout, wall sleep or timer). Returns
    /// true if a deadline existed and was reached.
    pub fn advance_next_deadline(&mut self) -> bool {
        if let Some(deadline) = self.next_wake_deadline_ns() {
            self.clock_ns = deadline;
            self.expire_wall_timers();
            true
        } else {
            false
        }
    }
}

/// SplitMix64 step used for deterministic, sandbox-local guest entropy.
pub(crate) fn splitmix_next(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

#[cfg(test)]
mod phase0_tid_tests {
    use super::*;
    use crate::vfs::MemFs;

    #[test]
    fn alloc_tid_skips_zombie_process_ids_and_validator_checks_range() {
        let mut kernel = Kernel::new(MemFs::new(), Vec::new(), 0x4_0000, Limits::default(), 7);
        // A pid that has no live thread (for example a zombie) still owns its
        // process-table entry and must never be reallocated as a new TID.
        kernel.processes.insert(5, Process::new(5, 1, 0x4_0000));
        kernel.next_tid = 4;
        assert_eq!(kernel.alloc_tid(), 6);
        assert_eq!(kernel.alloc_tid(), 7);
        assert!(kernel.validate_tid_allocator().is_ok());
        for bad in [0u64, i32::MAX as u64 + 1, u64::MAX] {
            kernel.next_tid = bad;
            assert!(kernel.validate_tid_allocator().is_err(), "bad {bad}");
        }
    }

    #[test]
    fn restored_vm_region_may_write_is_reconstructed_conservatively() {
        use crate::process::VmRegion;
        use dinoe_mem::Prot;

        let mut kernel = Kernel::new(MemFs::new(), Vec::new(), 0x4_0000, Limits::default(), 7);
        let region = |start: u64, prot: Prot, shared: bool, inode: Option<u64>| VmRegion {
            start,
            end: start + 0x1000,
            prot,
            offset: 0,
            name: String::new(),
            shared,
            file_inode: inode,
            may_write: false,
        };
        kernel.processes.get_mut(&1).unwrap().vm_regions = vec![
            region(0x1000, Prot::READ, false, None),         // private RO
            region(0x2000, Prot::READ, true, None),          // shared anon RO
            region(0x3000, Prot::READ, true, Some(7)),       // shared file RO
            region(0x4000, Prot::READ_WRITE, true, Some(7)), // shared file RW
        ];
        kernel.normalize_restored_vm_regions();
        let regions = &kernel.process(1).unwrap().vm_regions;
        assert!(regions[0].may_write, "private region may upgrade");
        assert!(regions[1].may_write, "shared anonymous region may upgrade");
        assert!(
            !regions[2].may_write,
            "restored shared file RO stays restricted"
        );
        assert!(
            regions[3].may_write,
            "already-writable shared file region stays writable"
        );
    }
}
