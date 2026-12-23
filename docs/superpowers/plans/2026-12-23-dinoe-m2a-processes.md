# M2a — Guest Processes, Pipes, Signals and `execve` Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** Turn Dinoe's single-task user-space kernel into a deterministic multi-process Linux ABI runtime so real musl shells can `clone`/`fork`, `execve` applets, use blocking pipes, handle basic POSIX signals, and `wait4` children.

**Architecture:** Keep all engine state plain and serializable. The kernel owns a `Process` table (fds, cwd, umask, heap bounds, signal state, zombie status, blocked reason) plus a global pipe table and shared resources (MemFs, stdio capture, clock, RNG, limits). `dinoe-core` owns a deterministic task table and address-space table (tasks reference an address space id so future `CLONE_VM` threads can be added without another refactor), a round-robin quantum scheduler, and ELF image loading used by both `SandboxBuilder::build` and `execve`. Kernel syscalls return explicit outcomes (`Completed`, `Blocked`, `Fork`, `Execve`, `Sigreturn`, `Exited`) so blocking is retried without CPU side effects and `execve` is transactional.

**Tech Stack:** Rust workspace (`dinoe-abi`, `dinoe-elf`, `dinoe-cpu`, `dinoe-mem`, `dinoe-kernel`, `dinoe-core`, `dinoe-cli`, `dinoe-wasm`), TypeScript SDK, freestanding AArch64 C fixtures compiled with zig cc.

**Spec:** `docs/superpowers/specs/2026-12-23-dinoe-design.md` §8 (M2) and §9.2 (gaps moved from M1), plus `docs/research/2026-12-23-dx-landscape.md`.

## Scope split (M2 is two independent plans)

M2 as written in the design covers two independent subsystems. This plan is **M2a — Guest processes, pipes, signals and `execve`**. It produces working, testable software on its own: `sh -c 'ls'`, pipelines (`echo hi | cat`), process exit status, basic signal handlers, and deterministic blocking.

**M2b — Control protocol & named sandboxes (not in this plan):** guest threads/`CLONE_VM` + `futex`/`epoll`/`eventfd`/`poll`, long-lived named sandboxes, CLI `create/exec/fork/snap/ls/rm`, SDK control-plane parity, and MCP server. M2b must not be advertised until implemented.

## Global Constraints

- Apache-2.0 clean-room only; no GPL/Linux/upstream source copied. Engine crates keep `#![forbid(unsafe_code)]`; `unsafe` only in `dinoe-wasm` FFI.
- No partial or fake behavior: every implemented syscall has documented semantics/limits; unsupported thread-clone flags and unimplemented syscalls return an explicit errno/ENOSYS and are recorded where applicable.
- Determinism: no host clock/RNG/threads/filesystem during execution; BTreeMap ordering everywhere; snapshot/restore remains byte-identical for untouched state; snapshot version bumps to 4.
- Resource bounds: total guest pages across all address spaces <= `max_guest_pages`; `Limits.max_processes` default 64; `Limits.max_pipes` default 64; each pipe buffer capped at 64 KiB; argv/envp bounded; no unbounded allocations.
- Zero fmt/clippy warnings (native + wasm32-unknown-unknown), all Rust/Bun/CLI/WASM tests green, CI green.
- Rust 1.96.1 / MSRV 1.87 / edition 2024; local macOS commands need `DEVELOPER_DIR=/Library/Developer/CommandLineTools`.

## Review Focus

- **Blocked syscall retry / signals:** a task blocked in `wait4` or a pipe read/write must not lose register/PC state, must wake on EOF/space/exit, and must return `-EINTR` from the interrupted syscall before running a handler (while a default-ignored `SIGCHLD` must not spuriously interrupt).
- **`execve` transactionality:** a failed `execve` must leave the old image, fds, cwd, and signal dispositions untouched and return the correct errno; a successful one must close `FD_CLOEXEC` fds, reset caught handlers (keep ignored), preserve blocked mask, and install a fresh stack/auxv.
- **Pid1 lifecycle vs children:** pid1 exiting stops the sandbox with its status; child exit becomes a zombie until `wait4`; a zombie is still counted against `max_processes`; children reparent to pid1 when a non-init parent dies; a child fault terminates only the child with `WTERMSIG`.
- **Pipe descriptors across fork/dup/exec/exit:** reader/writer reference counts must be exact; EOF only when all writers close; `EPIPE` + `SIGPIPE` only when all readers close; `dup`/`dup3`/`F_DUPFD` refcounts cannot leak or double-decrement.
- **Scheduler determinism & deadlock:** round-robin quantum and task selection must be stable and snapshot-resume exact; all-blocked with no pending signal must terminate as `Deadlock` (not spin or silently time out); `run_steps` budget must count retired instructions only.

---

### Task 1: ABI constants, errno, syscall numbers, limits

**Files:**
- Modify: `crates/dinoe-abi/src/sysno.rs`, `crates/dinoe-abi/src/errno.rs`, `crates/dinoe-abi/src/fcntl.rs`
- Modify: `crates/dinoe-kernel/src/lib.rs` (`Limits`)
- Test: `crates/dinoe-abi/tests/abi_contract.rs`, `crates/dinoe-kernel/tests/kernel_contract.rs`

**Interfaces:**
- New `Sysno` variants: `Clone=220`, `Execve=221`, `Exit=93`, `ExitGroup=94`, `Wait4=260`, `Pipe2=59`, `Kill=129`, `Tkill=130`, `Tgkill=131`, `RtSigreturn=139`, `Getpgid=155`, `Setpgid=154`, `Getsid=156`, `Setsid=157`. All with `from_u64`/`name()` arms.
- New `Errno`: `Srch=3`, `Intr=4`, `NoExec=8`, `Child=10`, `Pipe=32` (with `from_return_value`/`name`).
- `fcntl`: `FD_CLOEXEC=1`, `F_SETFD=2`, `F_GETFD=1` existing; add `O_CLOEXEC` already present.
- `Limits { max_guest_pages, max_output_bytes, max_fs_bytes, max_file_bytes, max_files, max_processes: usize, max_pipes: usize }` defaults `max_processes: 64`, `max_pipes: 64`.

- [x] Add ABI tests for the new syscall numbers/names and errno encodings; run them failing/passing as appropriate.
- [x] Add `Limits` fields with `..Limits::default()` compatibility preserved (existing struct literals already use `..Default`).
- [x] Commit `abi: add process, signal, pipe and wait syscall constants`.

### Task 2: Kernel process/signal/pipe state model

**Files:**
- Create: `crates/dinoe-kernel/src/process.rs`, `crates/dinoe-kernel/src/pipe.rs`
- Modify: `crates/dinoe-kernel/src/lib.rs`, `crates/dinoe-kernel/src/vfs.rs` (no changes unless needed)
- Modify: `crates/dinoe-kernel/src/sys.rs` to use `Process` and `pid` on every per-process field access.

**Interfaces:**
- `Process { pid, ppid, pgid, sid, fds: BTreeMap<u32, FdEntry>, cloexec: BTreeSet<u32>, cwd, umask, heap_start, heap_end, heap_mapped_end, signal: SignalState, status: ProcessStatus, blocked: Option<BlockReason>, retry_syscall: bool }`.
- `ProcessStatus::{Running, Zombie { status: ExitStatus }}`; `ExitStatus::{Exited(i32), Signaled(u8)}`; encode wait status: `(code & 0xff) << 8` or `signal & 0x7f`.
- `BlockReason::{Wait4, PipeRead(u64), PipeWrite(u64)}`; `SyscallOutcome::{Completed, Blocked, Fork { child_pid }, Execve(ExecRequest), Sigreturn, Exited}`; `ExecRequest { path: String, argv: Vec<Vec<u8>>, envp: Vec<Vec<u8>> }`.
- `SignalAction { handler: u64, flags: u64, restorer: u64, mask: u64 }`; `SignalState { actions: BTreeMap<u8, SignalAction>, pending: u64, blocked: u64, altstack_sp: u64, altstack_flags: i32, altstack_size: u64 }`.
- `FdEntry` gains `PipeRead { id: u64, nonblock: bool }` / `PipeWrite { id: u64, nonblock: bool }`.
- `Kernel` stores `processes: BTreeMap<u64, Process>`, `pipes: BTreeMap<u64, Pipe>`, `next_pid`, `next_pipe_id`, `active_pid` (legacy test wrapper), shared resources.
- `Kernel::new` creates pid 1 (`ppid=0, pgid=1, sid=1`) with fds 0/1/2; `handle_syscall(cpu, mem)` wrapper retained for existing kernel tests; `service_syscall(pid, cpu, mem, total_pages) -> SyscallOutcome`; `process(pid)`, `process_mut(pid)`, `poll_wakeups()`, `has_deliverable_signal(pid)`, `deliver_pending_signal(pid, cpu, mem)`, `take_syscall_retry(pid)`, `on_exec_success(pid, heap_start)`, `execve_failed(pid, cpu, errno)`, `terminate_process(pid, signal)`, `next_random_16()`.
- Pipe table: `Pipe { id, buffer: Vec<u8>, readers: u32, writers: u32 }`, capacity `PIPE_BUFFER_BYTES = 64 * 1024`; `FdEntry` close/dup/fork/exec/exit refcount helpers.

- [x] Implement `process.rs`/`pipe.rs` types + helpers; write kernel unit tests for fd refcounts, process table, wait status encoding, signal pending/mask helpers.
- [x] Refactor `sys.rs` handlers to operate on `pid`/`Process` (alloc fd, cwd, umask, brk, fcntl, dup, close, open, fstat, etc.) while preserving M1 tests.
- [x] Add `FdEntry` pipe variants handling in existing read/write/lseek/fcntl/dup/close paths; non-pipe behavior unchanged.
- [x] Run `cargo test -p dinoe-kernel` and commit `kernel: add multi-process state, pipes and signal bookkeeping`.

### Task 3: Process syscalls (`clone`, `execve`, `wait4`, exit, identity/groups)

**Files:**
- Create: `crates/dinoe-kernel/src/sys_process.rs` (or extend `sys.rs` if smaller; prefer a focused module)
- Modify: `crates/dinoe-kernel/src/lib.rs`, `crates/dinoe-kernel/src/sys.rs`
- Test: `crates/dinoe-kernel/tests/process_contract.rs` (new)

**Interfaces:**
- `clone(flags, stack, parent_tidptr, tls, child_tidptr)`: accept only low-8-bit exit signal (0 or 1..=64) with stack==0 and no thread flags; reject `CLONE_VM`/`CLONE_THREAD`/`CLONE_VFORK` and other unsupported flags with `ENOSYS`; enforce `max_processes` (`EAGAIN`) and page budget (`ENOMEM` using `total_pages + parent_pages`); clone fd table with pipe refcounts, cwd/umask/heap/signal dispositions+mask, clear child pending; create child `Process` with new pid/ppid, same pgid/sid; parent return child pid; outcome `Fork { child_pid }`.
- `execve(path, argv, envp)`: parse path (resolve with cwd), read argv/envp arrays with bounded counts (`MAX_ARG_STRINGS=4096`, total `MAX_ARG_BYTES=1 MiB`) from guest memory; validate target exists; return `Execve(ExecRequest)`; no side effects until core confirms load; `on_exec_success` closes `FD_CLOEXEC` fds (pipe refcounts), resets caught handlers to default while preserving ignored, clears altstack, sets heap bounds; `execve_failed` sets `-errno` in x0 and advances PC.
- `wait4(pid, status_ptr, options, rusage_ptr)`: pid<-1 waits for pgid=-pid; pid==0 same pgid; pid==-1 any; pid>0 specific; options only `WNOHANG=1` (and ignore unsupported? reject unknown `EINVAL`); block via `BlockReason::Wait4` if child exists but none zombie; `ECHILD` if no matching children; on reap remove zombie and write status + 144-byte zeroed `rusage` if nonnull; return child pid.
- `exit`/`exit_group`: mark process zombie with 8-bit status, close all fds (pipe refcounts), reparent children to pid 1 (or if pid1 exits set kernel.exit_code and sandbox stops in core), queue `SIGCHLD` (or stored clone exit signal?) to parent; outcome `Exited`. Update wait/exit status encoding tests.
- Identity/process group syscalls: `getpid`/`gettid` return pid; `getppid` parent pid; `getpgid`/`getsid`; `setpgid`/`setsid` deterministic simple semantics; `set_tid_address` returns pid; `prlimit64`/`sched_getaffinity` accept existing pids.
- Blocking/wake helpers: `Kernel::poll_wakeups` clears `Wait4` when matching zombie exists; `BlockReason` set by wait4; `service_syscall` returns `Blocked` without advancing PC/return register; `take_syscall_retry` consumed by core.

- [x] Write kernel contract tests with a tiny two-process harness (or direct `service_syscall` calls with separate CPU/memory): fork parent return/child pid, process limit, wait4 block then reap, WNOHANG, ECHILD, exit status, reparenting, fd inheritance + CLOEXEC.
- [x] Implement `sys_process.rs` and wire dispatch; test.
- [x] Commit `kernel: clone, execve, wait4 and process lifecycle`.

### Task 4: Pipes and blocking read/write

**Files:**
- Modify: `crates/dinoe-kernel/src/sys.rs`, `crates/dinoe-kernel/src/pipe.rs`
- Test: `crates/dinoe-kernel/tests/process_contract.rs`

**Interfaces:**
- `pipe2(fds_ptr, flags)`: flags only `O_CLOEXEC|O_NONBLOCK`; allocate pipe id + two lowest free fds; write `[read_fd, write_fd]` u32 LE; rollback on guest fault; enforce `max_pipes` (`EMFILE` or `ENFILE`; choose `EMFILE`/`ENOSPC` documented) and fd limit.
- `read`/`readv` on `PipeRead`: block (`Blocked`) when empty and writers>0 unless nonblock (`EAGAIN`); EOF when empty and writers==0; copy min(count, available); validate guest write before draining; `write`/`writev` on `PipeWrite`: block when full and readers>0 unless nonblock (`EAGAIN`); if readers==0 queue `SIGPIPE` and return `EPIPE`; copy min(count, free); partial writes allowed; `count==0` returns 0.
- `close`/exit/dup/fork/exec refcount updates; remove pipe when both counts reach 0; poll wakeups for blocked readers/writers when buffer/EOF/space/reader-close changes.
- `lseek` on pipe returns `ESPIPE`; `fstat` on pipe returns FIFO-ish mode (`S_IFIFO 0o010000 | 0o600`) and size 0; `ioctl` stays `ENOTTY`; `sendfile` to/from pipes not required (return `EINVAL`/document).
- `fcntl` F_GETFL/F_SETFL should reflect `O_NONBLOCK` per fd? Track nonblock in `FdEntry` pipe ends; record `O_NONBLOCK` on open? For regular files no-op accepted; `pipe2` nonblock inherited by dup/fork.

- [x] Unit tests: pipe capacity/partial reads/writes, EOF after writer close, EPIPE + SIGPIPE queued on reader close, EAGAIN for nonblocking, dup/fork refcounts, blocking state set/cleared by poll_wakeups.
- [x] Implement and wire pipe fd operations; verify existing M1 file/stdio tests unchanged.
- [x] Commit `kernel: pipes with blocking, EOF and EPIPE semantics`.

### Task 5: Signal syscalls and delivery

**Files:**
- Create: `crates/dinoe-kernel/src/sys_signal.rs`
- Modify: `crates/dinoe-kernel/src/lib.rs`, `crates/dinoe-kernel/src/sys.rs`
- Test: `crates/dinoe-kernel/tests/signal_contract.rs` (new)

**Interfaces/constants (derived from Linux aarch64 UAPI + musl ABI):**
- `rt_sigaction(sig, act, oldact, sigsetsize)`: validate sig 1..=64 (SIGKILL/SIGSTOP can't be caught/ignored -> `EINVAL`), sigsetsize 8; read 32-byte k_sigaction (`handler u64, flags u64, restorer u64, mask u64`), store; write old 32 bytes; default action = zero handler/flags, ignored flag = 1 (`SIG_IGN`), default = 0 (`SIG_DFL`); recognize `SA_RESTORER=0x04000000`, `SA_SIGINFO=4`, `SA_NODEFER=0x40000000`, `SA_RESETHAND=0x80000000`, `SA_RESTART=0x10000000` (behavior documented).
- `rt_sigprocmask(how, set, oldset, sigsetsize)`: SIG_BLOCK=0, SIG_UNBLOCK=1, SIG_SETMASK=2; mask SIGKILL/SIGSTOP bits never blockable; read/write 8-byte mask.
- `rt_sigreturn()`: restore CPU from `rt_sigframe` at `sp`: frame `{ siginfo_t info[128]; ucontext_t uc[4560] }`; offsets: `uc_mcontext=176`, sigcontext `regs=8` (x0..x30), `sp=256`, `pc=264`, `pstate=272`, `reserved=288`; fpsimd_context at reserved+0: magic `0x46508001` size `0x210`, fpsr at +8, fpcr at +12, vregs[32] at +16; restore fpcr/fpsr/vregs, nzcv from pstate (`pstate & 0xf0000000`), x0..x30/sp/pc, and signal mask from `uc_sigmask` (offset 40); return `Sigreturn` outcome so core does not advance PC/set x0.
- Delivery in `deliver_pending_signal(pid, cpu, mem)`: pick lowest pending & ~blocked signal; ignore default-ignore signals by clearing pending; SIGKILL/default-terminate → terminate process; handler → allocate 16-byte-aligned frame `FRAME_SIZE = 128 + 4560 = 4688` below current sp, write siginfo (`si_signo` at 0; `si_code` at 8 = SI_USER 0 for kill, SI_KERNEL 0x80? use documented constants), write ucontext with saved regs/sp/pc/pstate, old blocked mask, `uc_stack` from current altstack, fpsimd context; set process mask = old | handler.mask | (1<<(sig-1)) unless SA_NODEFER; set x0=sig, x1=frame, x2=frame+128, x30=restorer if SA_RESTORER else 0, pc=handler, sp=frame; clear pending bit. If task was blocked (`blocked.is_some()`), set x0=-EINTR and advance PC past SVC, clear blocked and retry flag before delivering so handler returns after syscall. SA_ONSTACK: if altstack active use altstack; altstack struct 24 bytes (sp u64, flags i32, pad, size u64) and `SS_DISABLE=2`.
- `sigaltstack(ss, old_ss)`: store/get altstack; write old 24 bytes.
- `kill(pid, sig)`, `tkill(tid, sig)`, `tgkill(tgid, tid, sig)`: validate sig 0..=64; existence `ESRCH`; `tgkill` requires pid==tgid/tid; queue pending bit for target; sig 0 no-op; return 0. Immediate wake/selection happens in core scheduler.
- `Kernel::has_deliverable_signal(pid)` checks pending & ~blocked (ignoring zero/default-ignore? clear ignores), SIGKILL always deliverable; `deliver_pending_signal` returns enum `SignalDelivery::{None, Handled, Terminated}`.
- Signal defaults table: fatal for SIGHUP(1), SIGINT(2), SIGQUIT(3), SIGILL(4), SIGTRAP(5), SIGABRT(6), SIGBUS(7), SIGFPE(8), SIGKILL(9), SIGUSR1(10), SIGSEGV(11), SIGUSR2(12), SIGPIPE(13), SIGALRM(14), SIGTERM(15), SIGSTKFLT(16), SIGXCPU(24), SIGXFSZ(25), SIGVTALRM(26), SIGPROF(27), SIGPOLL(29), SIGPWR(30), SIGSYS(31); ignored default for SIGCHLD(17), SIGCONT(18), SIGURG(23), SIGWINCH(28); stop signals SIGSTOP(19), SIGTSTP(20), SIGTTIN(21), SIGTTOU(22) documented as ignored in M2a (no job-control stop state) — tests assert no hang.
- `SIGCHLD` queued to parent on child exit (if exit_signal nonzero); `SIGPIPE` queued on pipe write with no readers.

- [x] Kernel tests: action get/set/old, mask block/unblock/setmask, pending delivery ignore/terminate/handler frame fields, rt_sigreturn round-trip, kill/tgkill error cases, SIGCHLD on exit, SIGPIPE on EPIPE, blocked syscall interruption sets EINTR before handler.
- [x] Implement `sys_signal.rs` and delivery; test.
- [x] Commit `kernel: async signal state, aarch64 rt_sigframe and sigreturn`.

### Task 6: Core task table, scheduler, execve image loading, faults and deadlock

**Files:**
- Modify: `crates/dinoe-core/src/lib.rs` (factor image loading, task/address-space state, scheduler)
- Modify: `crates/dinoe-elf/src/lib.rs` only if a helper is needed (no ABI change)
- Test: `crates/dinoe-core/tests/process_contract.rs` (new), existing `core_contract.rs`

**Interfaces:**
- `Task { pid: u64, asid: u64, cpu: CpuState }`; `MachineState { tasks: BTreeMap<u64, Task>, address_spaces: BTreeMap<u64, GuestMemory>, next_asid: u64, scheduler: SchedulerState { current_pid: u64, quantum_used: u32 }, kernel: Kernel, stop: Option<RunStatus> }`; `SCHED_QUANTUM = 1024`.
- Refactor builder image loading into `fn load_image(fs: &MemFs, program: &[u8], argv: &[Vec<u8>], envp: &[Vec<u8>], random: [u8;16]) -> Result<LoadedImage, Error>` returning memory/cpu/brk_floor; builder uses builder args/env/seed; `execve` uses `ExecRequest` path/argv/envp and fresh random from kernel.
- `RunStatus` adds `Deadlock`; update `Display`, CLI human/JSON/exit code (125), WASM status code 3, TS `RunStatus`/result status, docs. Existing statuses unchanged.
- Scheduler loop in `Sandbox::run_steps`:
  - `poll_wakeups`, deliver pending signals to runnable/blocked tasks, pick next runnable task round-robin by pid after quantum expiry/block/exit; keep single-task step counts identical.
  - Handle `SyscallOutcome::{Completed, Blocked, Fork, Execve, Sigreturn, Exited}`; fork clones current CPU/memory after parent syscall returns child pid, sets child x0=0, new asid, enforces page budget; execve builds new memory/cpu transactionally via `load_image`, swaps on success, else `execve_failed`; exit drops task/asid and stops if pid1 exit_code set; retry blocked syscalls via `take_syscall_retry` without counting extra instruction.
  - Signal/fault handling: step error on non-init task terminates it as signaled (or delivers if handler installed? implement handler delivery for CPU faults with pc restored; default terminates); pid1 failure keeps `Fault` status when unhandled; child fault does not stop sandbox.
  - Deadlock when live tasks exist, none runnable, and no pending deliverable signal; set `stop = Deadlock`.
  - Snapshot version 4; restore validates tasks/processes/address-space consistency, orphan asids, total pages <= max_guest_pages, task count <= max_processes+? (zombies), then normalizes exit state.
- `Sandbox` public API/getters unchanged; `exit_code()` returns pid1 exit code; output/unsupported aggregated from kernel.
- `Clone` outcome: kernel created child Process; core adds task/asid. If pid1 fork creates child; parent/child scheduling deterministic.
- CLI `--rootfs` + shell: no new flags.

- [x] Add core tests for single-task regression (all M1 tests), synthetic multi-process binaries? Use `m2a.elf` fixture (Task 7) for fork/wait/pipe/exec/signals; synthetic tests for fork limit/page limit/deadlock/exec failure; snapshot/fork/restore with multiple live tasks and blocked state.
- [x] Implement scheduler/refactor; test.
- [x] Commit `core: deterministic multi-process scheduler and execve image swap`.

### Task 7: AArch64 C fixture + end-to-end shell/process verification

**Files:**
- Create: `guest/programs/m2a.c`, `guest/fixtures/m2a.elf` (compiled by `guest/build.sh`)
- Modify: `guest/programs/common.h` (raw syscall defines/helpers as needed), `guest/build.sh` (no special flags; existing `m2a` uses COMMON_FLAGS unless it needs otherwise)
- Test: `crates/dinoe-core/tests/process_contract.rs`, `crates/dinoe-cli/tests/cli.rs` (rootfs temporary fixture run)

**Fixture behavior:**
- Uses raw syscalls: `clone(SIGCHLD=17, stack=0)` (AArch64 arg order flags, stack, ptid, tls, ctid), `wait4`, `pipe2`, `read`/`write`, `dup3`, `close`, `execve`, `kill`/`tgkill`, `rt_sigaction`/`rt_sigprocmask`/`rt_sigreturn`, `getpid`/`getppid`.
- Checks: fork child returns 0 in child and child pid in parent; child exits 42; parent `wait4` gets status 42<<8; `WNOHANG` returns 0 before exit and reaps after; second wait `ECHILD`; pipe parent writes/child reads (and reverse), EOF on writer close; `dup3` redirect stdout to pipe; fork+execve `/bin/exec_child` (preloaded `exit_code.elf`) returns child status 7; `execve` failure (`/missing`) returns `-ENOENT` and process continues; signal handler for SIGUSR1 via raw `rt_sigaction` with a naked restorer (`mov x8,#139; svc #0`) sets a flag after `kill(getpid(), SIGUSR1)`, then exits 0; child killed by SIGTERM yields signaled wait status; parent SIGCHLD default-ignore + wait still works.
- Freestanding stack after fork: child uses same stack; fixture ensures simple flow.
- Normalize fixture output deterministic and assert in core test; also CLI test copies rootfs with `m2a.elf` + `exit_code.elf` to `/bin/exec_child` and runs `dinoe run --rootfs` verifying output.

- [x] Add fixture source, extend `guest/build.sh` if needed, compile and commit `m2a.elf`.
- [x] Core test runs fixture, checks all cases and `unsupported_syscalls == []`.
- [x] CLI rootfs test verifies multi-process/exec path via real binary.
- [x] Commit `test: add M2a process/pipe/signal/exec fixture and E2E tests`.

### Task 8: Real userland verification, docs, SDK/status updates, verification gates

**Files:**
- Modify: `README.md`, `docs/superpowers/specs/2026-12-23-dinoe-design.md` (§8 roadmap + §9.2 + new §10 M2a addendum or update §9.2), `sdk/typescript/src/index.ts`, `sdk/typescript/test/sdk.test.ts` (deadlock status union if needed), `sdk/typescript/README.md`, `crates/dinoe-cli/src/main.rs`, `crates/dinoe-wasm/src/lib.rs`, `crates/dinoe-core/tests/core_contract.rs` (status formatting), `docs/superpowers/plans/...` update if scope changes.
- Local verification (not committed): dynamic Alpine BusyBox `sh -c 'ls /; echo hi | cat; printf ...; ...'` from `/tmp/dinoe-m1/alpine-root` should execute external applets (fork+exec+wait+pipe), status/unsupported syscalls checked; static BusyBox `sh -c 'ls'` too; if extra syscalls appear, implement documented missing ones rather than faking.
- SDK: `.ts` status `"deadlock"`; no other API changes unless needed; WASM status 3; CLI exit code 125; docs exact.

- [x] Run fmt, clippy native/wasm, workspace tests, wasm release + SDK build/typecheck/test, release CLI smoke, real BusyBox shell/pipeline local checks.
- [x] Confirm snapshot version 4 tests, no warnings/errors, no unrelated-project references, no untracked artifacts except intended docs/fixtures.
- [x] Commit docs/SDK/final verification; push main; watch GitHub CI green.

## Verification Commands

```sh
export DEVELOPER_DIR=/Library/Developer/CommandLineTools
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p dinoe-wasm --target wasm32-unknown-unknown -- -D warnings
cargo test --workspace
cargo build -p dinoe-wasm --target wasm32-unknown-unknown --release
(cd sdk/typescript && bun run scripts/build.ts --skip-cargo && bun run typecheck && bun test)
cargo build --release -p dinoe-cli
./target/release/dinoe run guest/fixtures/hello.elf
```


## Implementation notes (final)

This plan was executed as one M2a milestone commit series; the checklist above records the
work completed in the working tree. Deviations and additions discovered during
implementation are documented here and in design §10:

- Additional syscalls added while verifying real BusyBox shells: `ppoll(73)` (with full
  temporary-sigmask support and virtual-clock deadlines) and `rt_sigsuspend(133)`. BusyBox
  `read` requires `ppoll`; background-job waits require `rt_sigsuspend`. Final syscall count
  is 92.
- Kernel storage is `active: Process` + `suspended: BTreeMap<u64, Process>` (instead of one
  map plus separate active pid); externally identical process-table semantics and all state
  stays plain serializable data.
- `BlockReason` gained `Poll { watches, deadline, old_mask }` and
  `SignalSuspend { old_mask }`; `PipeWrite` carries the requested free-space `needed` so an
  atomic 4096-byte writer is not spuriously woken when only part of the space is free.
- `Process` gained `poll_timed_out`; `rt_sigsuspend` and `ppoll` restore temporary masks on
  wake, timeout and signal-frame delivery.
- Synchronous faults whose handler is masked/ignored are forced fatal so a dropped child task
  can never leave a live kernel process without a task. Pid 1 unhandled faults still report
  `RunStatus::Fault`.
- ELF loading is bounded before mapping via `load_elf_bounded`/`load_elf_dyn_bounded` and
  `ElfError::ImageTooLarge`; image+stack pages are checked before the stack is mapped. Failed
  `execve` rolls back RNG consumption as well as image/fd/signal state.
- Shebang handling passes the remainder of the interpreter line as one trimmed optional
  argument (Linux `binfmt_script` behavior) and supports one `#!` level.
- Snapshot validation additionally checks task/live-process bijection, zombies owning no
  tasks/fds, pid uniqueness, ppid existence, descriptor/CLOEXEC bounds, pipe refcounts and
  scheduler/stop/exit-code consistency.
- New fixtures beyond `m2a.elf`: `deadlock.elf`, `pid1_exit.elf`, `shebang.elf`,
  `argv_dump.elf`. Final tests: 131 Rust tests (including 18 kernel process/signal/pipe
  contract tests and 6 core process tests + 4 snapshot-validation unit tests), 12 Bun SDK
  tests, clean native/wasm clippy, real dynamic and static BusyBox shell verification with
  zero unsupported syscalls on exercised paths.
- Known M2a limits (threads/`CLONE_VM`, `futex`, `epoll`/`eventfd`, control protocol, stop
  signal state, `SA_RESTART`, siginfo addresses, open-file-description sharing) are listed in
  design §10.2 and README "Known gaps and deviations"; M2b remains unimplemented and is not
  advertised.
