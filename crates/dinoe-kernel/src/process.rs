//! Process and thread kernel state for Dinoe's multi-task kernel.
//!
//! A [`Process`] is a Linux thread group (TGID) owning descriptors, cwd/umask,
//! heap bounds, process-wide signal actions/shared-pending set and exit status.
//! Each chunk of execution is a [`Thread`] (TID) with its own credentials,
//! signal mask, private pending set, altstack, TLS/CPU state (in core), blocked
//! syscall and clear-child-tid address. All types are plain serializable data so snapshots
//! remain deterministic.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::FdEntry;
use crate::credentials::Credentials;

/// Signal numbers used by the kernel and libc (Linux asm-generic).
pub const SIGHUP: u8 = 1;
/// Terminal interrupt.
pub const SIGINT: u8 = 2;
/// Terminal quit.
pub const SIGQUIT: u8 = 3;
/// Illegal instruction.
pub const SIGILL: u8 = 4;
/// Trace/breakpoint trap.
pub const SIGTRAP: u8 = 5;
/// Abort.
pub const SIGABRT: u8 = 6;
/// Bus error.
pub const SIGBUS: u8 = 7;
/// Floating-point exception.
pub const SIGFPE: u8 = 8;
/// Kill (cannot be caught or blocked).
pub const SIGKILL: u8 = 9;
/// User signal 1.
pub const SIGUSR1: u8 = 10;
/// Segmentation fault.
pub const SIGSEGV: u8 = 11;
/// User signal 2.
pub const SIGUSR2: u8 = 12;
/// Broken pipe.
pub const SIGPIPE: u8 = 13;
/// Alarm clock.
pub const SIGALRM: u8 = 14;
/// Termination request.
pub const SIGTERM: u8 = 15;
/// Stack fault.
pub const SIGSTKFLT: u8 = 16;
/// Child status changed.
pub const SIGCHLD: u8 = 17;
/// Continue.
pub const SIGCONT: u8 = 18;
/// Stop.
pub const SIGSTOP: u8 = 19;
/// Terminal stop.
pub const SIGTSTP: u8 = 20;
/// Background read from terminal.
pub const SIGTTIN: u8 = 21;
/// Background write to terminal.
pub const SIGTTOU: u8 = 22;
/// Urgent I/O condition.
pub const SIGURG: u8 = 23;
/// CPU time limit exceeded.
pub const SIGXCPU: u8 = 24;
/// File size limit exceeded.
pub const SIGXFSZ: u8 = 25;
/// Virtual timer expired.
pub const SIGVTALRM: u8 = 26;
/// Profiling timer expired.
pub const SIGPROF: u8 = 27;
/// Window size changed.
pub const SIGWINCH: u8 = 28;
/// I/O possible.
pub const SIGPOLL: u8 = 29;
/// Power failure.
pub const SIGPWR: u8 = 30;
/// Bad system call.
pub const SIGSYS: u8 = 31;

/// Highest signal number accepted by the kernel (`_NSIG - 1`).
pub const NSIG: u8 = 64;
/// Bitmask with all 64 signal bits set.
pub const ALL_SIGNALS: u64 = u64::MAX;
/// Signal bits that can never be blocked (`SIGKILL`, `SIGSTOP`).
pub const UNBLOCKABLE_MASK: u64 = (1 << (SIGKILL - 1)) | (1 << (SIGSTOP - 1));

/// Signal handler value meaning "default action".
pub const SIG_DFL: u64 = 0;
/// Signal handler value meaning "ignore".
pub const SIG_IGN: u64 = 1;
/// `SA_NOCLDSTOP`
pub const SA_NOCLDSTOP: u64 = 1;
/// `SA_NOCLDWAIT`
pub const SA_NOCLDWAIT: u64 = 2;
/// `SA_SIGINFO`
pub const SA_SIGINFO: u64 = 4;
/// `SA_RESTORER`
pub const SA_RESTORER: u64 = 0x0400_0000;
/// `SA_ONSTACK`
pub const SA_ONSTACK: u64 = 0x0800_0000;
/// `SA_RESTART`
pub const SA_RESTART: u64 = 0x1000_0000;
/// `SA_NODEFER`
pub const SA_NODEFER: u64 = 0x4000_0000;
/// `SA_RESETHAND`
pub const SA_RESETHAND: u64 = 0x8000_0000;

/// Linux `struct k_sigaction` on AArch64 (32 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SignalAction {
    /// Handler address, `SIG_DFL` (0), or `SIG_IGN` (1).
    pub handler: u64,
    /// `SA_*` flags.
    pub flags: u64,
    /// Restorer trampoline address (Linux AArch64 uses `SA_RESTORER`).
    pub restorer: u64,
    /// Additional sigmask applied while the handler runs (low 64 signals).
    pub mask: u64,
}

impl SignalAction {
    /// Encode as the 32-byte kernel structure.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&self.handler.to_le_bytes());
        out[8..16].copy_from_slice(&self.flags.to_le_bytes());
        out[16..24].copy_from_slice(&self.restorer.to_le_bytes());
        out[24..32].copy_from_slice(&self.mask.to_le_bytes());
        out
    }

    /// Decode the 32-byte kernel structure.
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 32 {
            return None;
        }
        Some(Self {
            handler: u64::from_le_bytes(bytes[0..8].try_into().ok()?),
            flags: u64::from_le_bytes(bytes[8..16].try_into().ok()?),
            restorer: u64::from_le_bytes(bytes[16..24].try_into().ok()?),
            mask: u64::from_le_bytes(bytes[24..32].try_into().ok()?),
        })
    }
}

/// Per-thread signal mask, private pending set and alternate signal stack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignalState {
    /// Thread-directed pending signal bits (`bit(sig - 1)`).
    pub pending: u64,
    /// Blocked signal bits (`bit(sig - 1)`).
    pub blocked: u64,
    /// Alternate signal stack pointer (0 when disabled).
    pub altstack_sp: u64,
    /// Alternate signal stack flags (SS_DISABLE = 2, SS_AUTODISARM = 1<<31).
    pub altstack_flags: i32,
    /// Alternate signal stack size.
    pub altstack_size: u64,
}

impl Default for SignalState {
    fn default() -> Self {
        Self {
            pending: 0,
            blocked: 0,
            altstack_sp: 0,
            // SS_DISABLE
            altstack_flags: 2,
            altstack_size: 0,
        }
    }
}

impl SignalState {
    /// Queue a thread-directed pending signal (false for invalid numbers).
    pub fn queue(&mut self, sig: u8) -> bool {
        if sig == 0 || sig > NSIG {
            return false;
        }
        self.pending |= 1u64 << (sig - 1);
        true
    }

    /// Combined deliverable signal bits for this thread, given process-wide
    /// actions and shared pending bits. The caller must mask out blocked bits.
    #[must_use]
    pub fn deliverable_mask_from(
        &self,
        shared_pending: u64,
        actions: &BTreeMap<u8, SignalAction>,
    ) -> u64 {
        let unblocked = (self.pending | shared_pending) & !self.blocked;
        deliverable_bits(unblocked, actions)
    }

    /// Clear private pending bits whose current disposition ignores them.
    pub fn clear_ignored_pending(&mut self, actions: &BTreeMap<u8, SignalAction>) {
        self.pending &= !ignored_mask(self.pending, actions);
    }
}

/// Compute which pending bits are deliverable under `actions`.
#[must_use]
pub fn deliverable_bits(unblocked: u64, actions: &BTreeMap<u8, SignalAction>) -> u64 {
    if unblocked == 0 {
        return 0;
    }
    let mut out = unblocked & (1u64 << (SIGKILL - 1));
    for sig in 1..=NSIG {
        let bit = 1u64 << (sig - 1);
        if unblocked & bit == 0 || sig == SIGKILL {
            continue;
        }
        let act = actions.get(&sig).copied().unwrap_or_default();
        if act.handler > SIG_IGN || (act.handler == SIG_DFL && !default_ignored(sig)) {
            out |= bit;
        }
    }
    out
}

/// Compute pending bits whose disposition is ignore (explicit or default).
#[must_use]
pub fn ignored_mask(pending: u64, actions: &BTreeMap<u8, SignalAction>) -> u64 {
    let mut out = 0u64;
    for sig in 1..=NSIG {
        let bit = 1u64 << (sig - 1);
        if pending & bit == 0 || sig == SIGKILL {
            continue;
        }
        let act = actions.get(&sig).copied().unwrap_or_default();
        if act.handler == SIG_IGN || (act.handler == SIG_DFL && default_ignored(sig)) {
            out |= bit;
        }
    }
    out
}

/// Clear ignored bits from a shared pending mask under `actions`.
#[must_use]
pub fn clear_ignored_bits(pending: u64, actions: &BTreeMap<u8, SignalAction>) -> u64 {
    pending & !ignored_mask(pending, actions)
}

/// True when Linux's default action for `sig` is to ignore it.
#[must_use]
pub fn default_ignored(sig: u8) -> bool {
    matches!(
        sig,
        SIGCHLD | SIGCONT | SIGURG | SIGWINCH | SIGSTOP | SIGTSTP | SIGTTIN | SIGTTOU
    )
}

/// True when Linux's default action for `sig` terminates the process.
#[must_use]
pub fn default_fatal(sig: u8) -> bool {
    matches!(
        sig,
        SIGHUP
            | SIGINT
            | SIGQUIT
            | SIGILL
            | SIGTRAP
            | SIGABRT
            | SIGBUS
            | SIGFPE
            | SIGKILL
            | SIGUSR1
            | SIGSEGV
            | SIGUSR2
            | SIGPIPE
            | SIGALRM
            | SIGTERM
            | SIGSTKFLT
            | SIGXCPU
            | SIGXFSZ
            | SIGVTALRM
            | SIGPROF
            | SIGPOLL
            | SIGPWR
            | SIGSYS
    )
}

/// Exit status encoded in a wait status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExitStatus {
    /// Normal exit (low 8 bits observed by the parent).
    Exited(i32),
    /// Terminated by an uncaught or default-fatal signal.
    Signaled(u8),
}

impl ExitStatus {
    /// Linux wait status word (`status << 8` or signal in low 7 bits).
    #[must_use]
    pub fn wait_word(self) -> i32 {
        match self {
            Self::Exited(code) => (code & 0xff) << 8,
            Self::Signaled(sig) => i32::from(sig & 0x7f),
        }
    }

    /// Container/pid1 shell-style exit code (128 + signal for signals).
    #[must_use]
    pub fn shell_code(self) -> i32 {
        match self {
            Self::Exited(code) => code & 0xff,
            Self::Signaled(sig) => 128 + i32::from(sig),
        }
    }
}

/// Lifecycle state of a kernel process (thread group).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProcessStatus {
    /// At least one live thread exists and the core scheduler owns its tasks.
    Running,
    /// All threads exited/terminated; waiting for a parent's `wait4`.
    Zombie {
        /// Encoded exit status.
        status: ExitStatus,
    },
}

/// One descriptor/event pair watched by a blocked `ppoll`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PollWatch {
    /// Guest descriptor (`< 0` means ignored).
    pub fd: i32,
    /// Requested `POLL*` event bits.
    pub events: i16,
}

/// Identity of a futex wait queue: one process address space plus word address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct FutexKey {
    /// Thread-group id owning the address space.
    pub tgid: u64,
    /// 4-byte-aligned guest address of the futex word.
    pub addr: u64,
}

/// Why a thread's syscall is blocked. The CPU PC stays on the `svc`
/// instruction and kernel registers are untouched until the condition clears.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BlockReason {
    /// `wait4(target, ...)` waiting for a matching child process to exit.
    Wait4 {
        /// Requested pid selector (`-pgid`, `-1`, `0`, or pid).
        target: i64,
        /// Original options (WNOHANG is never blocking).
        options: u64,
    },
    /// `read`/`readv` on an empty pipe with live writers.
    PipeRead {
        /// Pipe id.
        pipe: u64,
    },
    /// `write`/`writev` on a full pipe with live readers.
    PipeWrite {
        /// Pipe id.
        pipe: u64,
        /// Minimum free bytes required for the pending write to make progress
        /// (`min(count, PIPE_BUF)` for atomic writes, otherwise `1`).
        needed: usize,
    },
    /// `read`/`readv` on an eventfd whose counter is zero.
    EventFdRead {
        /// Eventfd object id.
        eventfd: u64,
    },
    /// `write`/`writev` on an eventfd whose counter would overflow.
    EventFdWrite {
        /// Eventfd object id.
        eventfd: u64,
        /// The 64-bit value being added.
        value: u64,
    },
    /// `ppoll` waiting for fd readiness or a virtual-clock deadline.
    Poll {
        /// Watched descriptors and events.
        watches: Vec<PollWatch>,
        /// Absolute virtual monotonic deadline in nanoseconds, if any.
        deadline: Option<u64>,
        /// Signal mask to restore when the wait ends, when `ppoll` supplied a
        /// temporary mask.
        old_mask: Option<u64>,
    },
    /// `epoll_pwait`/`epoll_pwait2` waiting for ready interests or a deadline.
    EpollWait {
        /// Epoll instance id.
        epoll: u64,
        /// Absolute virtual monotonic deadline in nanoseconds, if any.
        deadline: Option<u64>,
        /// Signal mask to restore when the wait ends, if supplied.
        old_mask: Option<u64>,
    },
    /// `futex` WAIT/WAIT_BITSET waiting on a futex word.
    FutexWait {
        /// Futex wait-queue key.
        key: FutexKey,
        /// Wait bitset (all ones for plain WAIT).
        bitset: u32,
        /// Absolute virtual monotonic deadline in nanoseconds, if any.
        deadline: Option<u64>,
    },
    /// `rt_sigsuspend` waiting for a deliverable signal with a temporary mask.
    SignalSuspend {
        /// Signal mask to restore when the handler is delivered.
        old_mask: u64,
    },
}

/// Request returned to core when a guest calls `execve`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecRequest {
    /// Canonical absolute path resolved inside the guest filesystem.
    pub path: String,
    /// Argument strings (already copied out of guest memory).
    pub argv: Vec<Vec<u8>>,
    /// Environment strings `KEY=VALUE` (already copied out of guest memory).
    pub envp: Vec<Vec<u8>>,
}

/// Details needed by core to materialize a cloned task/address space.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloneOutcome {
    /// New task's thread id.
    pub child_tid: u64,
    /// New task's thread-group id (`child_tid` for a new process, caller's
    /// group id for a thread).
    pub tgid: u64,
    /// True when the child shares the caller's address space (`CLONE_VM`).
    pub shared_vm: bool,
    /// Child's initial stack pointer when the guest supplied `stack != 0`.
    pub child_stack: Option<u64>,
    /// Child's TLS value when `CLONE_SETTLS` was requested.
    pub child_tls: Option<u64>,
    /// Address in child memory where `CLONE_CHILD_SETTID` must store the TID.
    pub child_set_tid: Option<u64>,
}

/// Outcome of servicing one syscall for a task.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyscallOutcome {
    /// Syscall returned normally: X0 set and PC advanced.
    Completed,
    /// Syscall blocked: PC retained and X0 untouched; retry after wakeup.
    Blocked,
    /// A child task/process was cloned; core must materialize CPU/memory/task.
    Clone(CloneOutcome),
    /// `execve` parsed arguments; core must transactionally load the image.
    Execve(ExecRequest),
    /// `rt_sigreturn` restored CPU state from the signal frame; core must not
    /// overwrite X0 or advance PC.
    Sigreturn,
    /// Task/process exited; core drops missing threads and frees address spaces.
    Exited,
}

/// Result of attempting to deliver a pending signal to a task.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignalDelivery {
    /// Nothing deliverable.
    None,
    /// A handler frame was installed (or signal was ignored and cleared).
    Handled,
    /// The thread group was terminated by an uncaught/default-fatal signal.
    Terminated,
}

/// A kernel process (Linux thread group).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Process {
    /// Process id / thread-group id (TGID).
    pub pid: u64,
    /// Parent process id (TGID; 0 for init).
    pub ppid: u64,
    /// Process group id.
    pub pgid: u64,
    /// Session id.
    pub sid: u64,
    /// Signal sent to the parent when the whole group exits.
    pub exit_signal: u8,
    /// Open file descriptors (shared by all threads in the group).
    pub fds: BTreeMap<u32, FdEntry>,
    /// Descriptors with `FD_CLOEXEC` set.
    pub cloexec: BTreeSet<u32>,
    /// Current working directory.
    pub cwd: String,
    /// File-creation mask (stored/returned; file modes remain synthesized).
    pub umask: u32,
    /// Initial program break.
    pub heap_start: u64,
    /// Current program break.
    pub heap_end: u64,
    /// Highest heap page mapped.
    pub heap_mapped_end: u64,
    /// Process-wide signal dispositions.
    pub actions: BTreeMap<u8, SignalAction>,
    /// Process-directed pending signal bits.
    pub shared_pending: u64,
    /// Running or zombie.
    pub status: ProcessStatus,
    /// Exit status recorded when the group leader thread exits before other
    /// threads; used as the group's wait status when the last thread dies.
    pub leader_exit_status: Option<ExitStatus>,
    /// Credentials of the thread-group leader retained when its thread exits.
    /// Used for TGID-directed signal permission checks, including zombies.
    pub exit_credentials: Option<Credentials>,
}

impl Process {
    /// Create a fresh process (pid 1 by default) with stdio descriptors.
    #[must_use]
    pub fn new(pid: u64, ppid: u64, heap_start: u64) -> Self {
        let mut fds = BTreeMap::new();
        fds.insert(0, FdEntry::Stdin);
        fds.insert(1, FdEntry::Stdout);
        fds.insert(2, FdEntry::Stderr);
        Self {
            pid,
            ppid,
            pgid: pid,
            sid: pid,
            exit_signal: SIGCHLD,
            fds,
            cloexec: BTreeSet::new(),
            cwd: "/".to_string(),
            umask: 0o022,
            heap_start,
            heap_end: heap_start,
            heap_mapped_end: heap_start,
            actions: BTreeMap::new(),
            shared_pending: 0,
            status: ProcessStatus::Running,
            leader_exit_status: None,
            exit_credentials: None,
        }
    }

    /// True when the process is a zombie waiting to be reaped.
    #[must_use]
    pub fn is_zombie(&self) -> bool {
        matches!(self.status, ProcessStatus::Zombie { .. })
    }

    /// Look up the disposition for `sig`, defaulting to `SIG_DFL`.
    #[must_use]
    pub fn action(&self, sig: u8) -> SignalAction {
        self.actions.get(&sig).copied().unwrap_or_default()
    }

    /// Set or replace the disposition for `sig`.
    pub fn set_action(&mut self, sig: u8, action: SignalAction) {
        if action == SignalAction::default() {
            self.actions.remove(&sig);
        } else {
            self.actions.insert(sig, action);
        }
    }
}

/// A kernel-scheduled thread (task).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Thread {
    /// Kernel thread id (TID).
    pub tid: u64,
    /// Owning process id / thread-group id (TGID).
    pub tgid: u64,
    /// Per-thread signal mask, private pending signals and altstack.
    pub signal: SignalState,
    /// Blocked syscall reason, when waiting.
    pub blocked: Option<BlockReason>,
    /// True when a previously blocked syscall must be retried directly without
    /// re-executing the `svc` instruction (and without counting a step).
    pub retry_syscall: bool,
    /// Set when a blocked syscall's virtual deadline expired so the retried
    /// handler returns its timeout result instead of recomputing a deadline.
    pub retry_timed_out: bool,
    /// Set when a futex waiter was explicitly woken so the retried handler
    /// returns 0 without rechecking the futex word.
    pub futex_woken: bool,
    /// Address cleared (and futex-woken) when this thread exits
    /// (`CLONE_CHILD_CLEARTID` or `set_tid_address`); 0 means none.
    pub clear_child_tid: u64,
    /// Per-task Linux credentials (real/effective/saved/filesystem IDs and
    /// supplementary groups).
    pub credentials: Credentials,
}

impl Thread {
    /// Create a thread with default credentials, default signal state and no
    /// blocked syscall.
    #[must_use]
    pub fn new(tid: u64, tgid: u64) -> Self {
        Self::new_with_credentials(tid, tgid, Credentials::default())
    }

    /// Create a thread with explicit initial credentials.
    #[must_use]
    pub fn new_with_credentials(tid: u64, tgid: u64, credentials: Credentials) -> Self {
        Self {
            tid,
            tgid,
            signal: SignalState::default(),
            blocked: None,
            retry_syscall: false,
            retry_timed_out: false,
            futex_woken: false,
            clear_child_tid: 0,
            credentials,
        }
    }
}

/// `WNOHANG` option for `wait4`.
pub const WNOHANG: u64 = 1;
/// `WUNTRACED` option (accepted; stop-state reporting is not implemented).
pub const WUNTRACED: u64 = 2;
/// `WCONTINUED` option (accepted; no stopped/continued state in M2b1).
pub const WCONTINUED: u64 = 8;
/// `__WALL` option accepted for compatibility.
pub const WALL: u64 = 0x4000_0000;
/// `__WNOTHREAD` option accepted for compatibility.
pub const WNOTHREAD: u64 = 0x2000_0000;
