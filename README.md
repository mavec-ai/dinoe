# Dinoe

**A portable Linux ABI sandbox engine in Rust — gVisor-style, Apache-2.0, WebAssembly-first.**

Dinoe runs a real AArch64 Linux ELF inside a user-space kernel and CPU interpreter, with no
guest Linux kernel, no hypervisor, no daemon, and no account. The engine is plain Rust data
all the way down, so `fork()` and `snapshot()`/`restore()` are exact, and the whole thing
compiles to a **no-import WebAssembly module** for Bun, Node, and browsers.

> **Status: M2b1 (0.4.0) — threads, futex, eventfd and epoll.**
> Dinoe runs real multi-process, multi-threaded AArch64 Linux userlands: process-fork and
> thread `clone` (shared VM/files/fs/signal actions, TLS, child-tid/clear-tid), `execve` (ELF
> and single-level `#!` scripts), `wait4`/`exit`/`exit_group`, blocking pipes, `futex`
> wait/wake/bitset/requeue/timeout operations, `eventfd2`, `epoll_create1`/`epoll_ctl`/
> `epoll_pwait`/`epoll_pwait2`, `ppoll`, and thread-aware POSIX signals with an AArch64
> `rt_sigframe`/`rt_sigreturn`. Verified locally with static/dynamic musl pthread programs
> (mutex, condvar, timed wait, recursive mutex, `pthread_once`, TLS, detached threads,
> thread signals), eventfd/epoll programs with the real `ld-musl-aarch64.so.1` dynamic
> linker, and Alpine BusyBox multi-process shells with zero unsupported syscalls on exercised
> paths. It implements 98 Linux asm-generic syscalls plus rootfs preloading, file-backed
> private `mmap`, scalar FP, an AdvSIMD (NEON) subset, and atomics.
>
> **Not yet implemented (M2b2/M3+):** named persistent sandboxes and the control protocol
> (CLI control verbs, SDK control parity, MCP server), sockets/networking, shared/write-back
> mappings, OCI images, `/proc` and real device nodes, file permission ownership metadata,
> x86-64, and KVM/HVF. Dinoe is not yet a drop-in replacement for gVisor, nixvm,
> microsandbox, or unkernel; it is a clean-room Apache-2.0 engine built to get there.

## Quick start

Requirements: Rust (pinned toolchain in `rust-toolchain.toml`; MSRV 1.87), optionally
[zig](https://ziglang.org) 0.17 only if you want to rebuild guest fixtures, and
[Bun](https://bun.sh) 1.3 for the TypeScript SDK tests. Prebuilt guest fixtures are committed.

```sh
# Native CLI
cargo build --release -p dinoe-cli
./target/release/dinoe run guest/fixtures/hello.elf
# hello from dinoe

# A fuller ABI demo: args, env, preloaded file, stdin, files, mmap, brk, clock, RNG, faults
./target/release/dinoe run guest/fixtures/abi.elf \
  --file /etc/motd=LICENSE --env DINOE_TEST=yes --stdin abcde -- arg1
```

To run a real dynamically linked userland, point `--rootfs` at a host directory containing
your AArch64 musl rootfs (at minimum the program, `lib/ld-musl-aarch64.so.1`, and any
`/lib/libc.so` symlink your binaries expect):

```sh
# Example: Alpine BusyBox from a local rootfs directory (AArch64 busybox + musl)
./target/release/dinoe run --rootfs ./rootfs ./rootfs/bin/busybox -- ls -la /
./target/release/dinoe run --rootfs ./rootfs ./rootfs/bin/ls -- -la /etc
./target/release/dinoe run --rootfs ./rootfs ./rootfs/bin/busybox -- sh -c 'echo hi | tr a-z A-Z; ls /'
```

`--rootfs` copies files, directories, and symlinks from the host directory into the guest's
private in-memory filesystem before execution; no host path remains reachable from the guest.
When the program path is inside the rootfs, its guest path becomes `argv[0]` (so a symlink
like `bin/ls -> busybox` selects the `${basename(argv[0])}` applet correctly).

```sh
# TypeScript SDK tests over the real WASM engine
cd sdk/typescript
bun install
bun run build          # builds dinoe-wasm for wasm32-unknown-unknown and embeds it
bun run typecheck
bun test
```

## What works today

- **Engine (`dinoe-core`)** — `Sandbox::builder()` + `run()` / `run_steps()` / `fork()` /
  `snapshot()` / `restore()` / `replace_stdin()`. Builders preload `.file()`, `.dir()`, and
  `.symlink()` entries into the guest root filesystem. A machine owns a task table and
  per-task address spaces, with a deterministic round-robin scheduler (`SCHED_QUANTUM=1024`)
  and explicit `RunStatus::Deadlock` detection.
- **Linux ABI (98 syscalls, AArch64 asm-generic numbers)** — `openat`, `close`, `getcwd`,
  `chdir`, `fchdir`, `mkdirat`, `unlinkat`, `renameat`, `renameat2` (`RENAME_NOREPLACE`),
  `symlinkat`, `readlinkat`, `faccessat`, `faccessat2`, `fstat`, `newfstatat`, `stat`-layout
  metadata, `getdents64` on directory fds, `dup`, `dup3`, `fcntl` (`F_GETFD`/`F_SETFD`/
  `F_GETFL`/`F_SETFL`/`F_DUPFD`/`F_DUPFD_CLOEXEC`), `lseek`, `read`, `write`, `readv`,
  `writev`, `ftruncate`, `sendfile`, `utimensat`, `fchmod`, `fchmodat`, `fchown`,
  `fchownat`, `ioctl` (returns `ENOTTY`), `exit`, `exit_group`, `set_tid_address`,
  `set_robust_list`, `nanosleep`, `clock_gettime`, `clock_getres`, `clock_nanosleep`,
  `gettimeofday`, `uname`, `getpid`, `getppid`, `getuid`, `geteuid`, `getgid`, `getegid`,
  `gettid`, `setuid`/`setgid`/`setreuid`/`setregid`/`setresuid`/`setresgid`/`setfsuid`/
  `setfsgid`, `getgroups` (empty list), `setgroups`, `getrlimit`, `setrlimit`, `prlimit64`,
  `umask`, `prctl`, `sched_getaffinity`, `sched_yield`, `sigaltstack`, `rt_sigaction`,
  `rt_sigprocmask`, `rt_sigsuspend`, `rt_sigreturn`, `kill`, `tkill`, `tgkill`, `clone`,
  `execve`, `wait4`, `pipe2`, `ppoll`, `setpgid`, `getpgid`, `setsid`, `getsid`, `futex`,
  `eventfd2`, `epoll_create1`, `epoll_ctl`, `epoll_pwait`, `epoll_pwait2`, `brk`, `mmap`,
  `munmap`, `mprotect`, `mlock`, `mlockall`, `madvise`, `membarrier`, `getrandom`.
  Unknown syscalls and known calls returning `-ENOSYS` (for example thread-clone flags) are
  recorded in the unsupported-syscall set.
- **Guest processes, pipes and signals** — `clone`/fork creates a child process with a
  cloned address space, fd table (pipe refcounts), cwd/umask/heap and signal dispositions;
  `execve` is transactional (failed exec leaves image/fds/RNG/signals untouched), closes
  `FD_CLOEXEC` fds, resets caught handlers while keeping ignored ones, and loads ELF or
  single-level `#!` scripts bounded by the page budget. `wait4` supports pid/process-group
  selectors, `WNOHANG`, blocking wakeups, status encoding and a 144-byte zeroed `rusage`.
  Pipes are bounded to 64 KiB, block readers/writers, honor `O_NONBLOCK`/`F_SETFL`, atomic
  4096-byte writes, EOF and `EPIPE`+`SIGPIPE`, and maintain exact reader/writer refcounts
  across fork/dup/dup3/F_DUPFD/close/exit/exec. Signals cover default-fatal/ignore
  dispositions, pending/blocked masks, altstack, `SA_NODEFER`, `SA_RESETHAND`,
  `SA_ONSTACK`, AArch64 `rt_sigframe` with FPSIMD state and `rt_sigreturn`, blocked-syscall
  interruption with `-EINTR`, and synchronous CPU faults (`SIGILL`/`SIGTRAP`/`SIGBUS`/
  `SIGSEGV`) delivered to handlers or turned into child zombies. `ppoll` watches up to 1024
  descriptors with virtual-clock deadlines and a temporary signal mask. Deterministic
  `Deadlock` is reported when every live task is blocked with no deliverable signal or
  deadline.
- **Threads, synchronization and event multiplexing** — `clone` creates real threads that
  share the process address space, fd table, cwd/umask, heap and signal actions while owning
  per-thread masks, private pending signals, altstack, TLS (`TPIDR_EL0`), stack pointer and
  `clear_child_tid`. `getpid` returns the TGID and `gettid` returns the TID; thread exit
  removes one task, `exit_group`/fatal signals kill the group, `wait4` reports only dead
  groups, `set_tid_address`/`CLONE_CHILD_CLEARTID` clear and futex-wake the tid word, and
  `execve` from any thread kills siblings and rekeys the caller to TID == TGID. `futex`
  implements WAIT/WAKE, WAIT_BITSET/WAKE_BITSET, REQUEUE and CMP_REQUEUE with relative and
  absolute virtual-clock timeouts, EAGAIN/ETIMEDOUT/EINTR and deterministic TID wake order.
  `eventfd2` implements counter/semaphore descriptors with blocking, nonblocking and
  overflow semantics, exact object refcounts across fork/dup/exec/epoll, and poll readiness.
  `epoll` implements `epoll_create1`, `epoll_ctl` ADD/MOD/DEL, level/edge/one-shot
  notification, round-robin ready delivery, AArch64 16-byte `epoll_event` layout, virtual
  timeouts and temporary signal masks. Signals now distinguish process-directed pending sets
  from thread-directed private pending sets and select a deterministic deliverable thread.
- **AArch64 interpreter** — the M0 integer subset (moves, add/sub, logical, bitfields,
  conditional select/compare, multiply/divide, shifts, bit operations, loads/stores, branches,
  `SVC`, `BRK`, hints, TLS `TPIDR_EL0`, `NZCV`) plus M1:
  - **Atomics** — `LDXR`/`LDAXR`/`STXR`/`STLXR` (single and pair), `LDAR`/`STLR`,
    `CAS`/`CASA`/`CASAL`/`CASL`, `LDADD`/`LDCLR`/`LDEOR`/`LDSET`/`LDSMAX`/`LDSMIN`/
    `LDUMAX`/`LDUMIN`/`SWP` and acquire/release aliases; `DMB`/`DSB`/`ISB`/`CLREX`.
  - **Scalar FP** — binary32/binary64 add/sub/mul/div, fused multiply-add family (evaluated
    non-fused), compare/select, negate/abs/sqrt/floor, int↔float conversions including the
    FP-register `FCVTZS`/`FCVTZU`/`SCVTF`/`UCVTF` forms, single↔double conversion, FMOV to/from
    general registers and scalar immediates.
  - **Advanced SIMD (NEON) integer subset** — Q/D/S/H/B loads/stores, literal and pair forms,
    structured `LD1`/`ST1`/`LD2`/`ST2`/`LD3`/`ST3`/`LD4`/`ST4` (single and multiple
    structures, lane forms, `LD1R` replicate, post-index), `MOVI`/`MVNI`/`ORR`/`BIC`/`FMOV`
    immediates, `DUP` (general/element), `INS`/`UMOV`/`SMOV`/`FMOV` lane moves, vector logical
    ops, `EXT`, `CNT`, `UADDLP`/`UADALP`/`SADDLP`/`SADALP`/`ADDV`/`ADDP`, `XTN`/`UZP`/`ZIP`/
    `TRN`, widening shifts/multiplies, vector add/sub/compare, vector shifts, and immediate
    shifts (`SHL`/`SSHR`/`USHR`/`SRSHR`/`URSHR`/`SHRN`/`RSHRN`).
  - **System registers** — `TPIDR_EL0`, `NZCV`, `FPCR`, `FPSR`, `DCZID_EL0`, `CTR_EL0`,
    `CLIDR_EL0`. `DCZID_EL0` advertises `DZP=1`, so libc string routines take the ordinary
    vector-store path. Unsupported encodings trap as `SIGILL` rather than mis-executing.
- **Transactional ELF64 loader** — `ET_EXEC` and `ET_DYN` (PIE), `PT_INTERP` loading through
  the guest filesystem, `PT_PHDR`/program-header discovery, W^X enforcement,
  overlap/overflow/bounds checks, page-budget checks before mapping, zeroed BSS, and Linux
  initial stack/auxv (`AT_PHDR`, `AT_PHENT`, `AT_PHNUM`, `AT_PAGESZ`, `AT_BASE`, `AT_ENTRY`,
  `AT_PLATFORM`, `AT_RANDOM`, `AT_EXECFN`, UID/GID, `AT_HWCAP`, `AT_CLKTCK`, `AT_SECURE`).
  Dynamic relocation is performed by the real guest dynamic linker (`ld-musl`), not by the
  kernel. `execve` additionally handles single-level `#!` scripts (optional argument kept
  as one trimmed string).
- **In-memory VFS** — files, directories, and symlinks resolved entirely inside the tree
  (40-link expansion limit, `ELOOP` on loops), directory descriptors, `getdents64`,
  `newfstatat`/`fstat`/`lstat` with aarch64 `struct stat` layout, `readlinkat`, `symlinkat`,
  `mkdirat`, `unlinkat`, `renameat`/`renameat2`, cwd-aware relative paths, and bounded file
  entry/size/total budgets. File-backed private `mmap` copies the initial contents at map time.
- **Deterministic sandbox** — virtual monotonic/realtime clock (including `ppoll` deadlines),
  seeded SplitMix64 guest entropy, in-memory filesystem, captured stdout/stderr, and plain
  serializable state. No host clock, RNG, threads, or filesystem are consulted at run time.
- **fork / snapshot / restore** — independent deep-clone branches; versioned (version 5),
  checksummed, consistency- and page-validated snapshot blobs that include tasks, shared
  address spaces, process/thread tables, signals, futex waiters, pipes, eventfds, epoll
  interests, round-robin cursors and all fd/object refcounts; resumable step budgets
  (`StepLimit`).
- **Resource limits** — total guest pages across all address spaces, processes (64 default,
  zombies included until reaped), threads (256 default), live pipes (64 default, 64 KiB
  buffer each), eventfds (64 default), epolls (64 default, 1024 interests each), instruction
  budget, stdout+stderr bytes, file and filesystem bytes, filesystem entry count, open fds,
  iovec count, per-call I/O, getrandom chunk, path length. W^X and non-mappable page zero.
- **CLI (`dinoe run`)** — byte-accurate stdio, `--file`/`--rootfs` preloading (files, dirs,
  symlinks), env/stdin/seed/limits, JSON report with base64 streams, shell-style fault exit
  codes, no daemon/account.
- **WASM + TypeScript SDK (`@mavec/dinoe`)** — ~500 KiB (512,332 bytes) no-import
  `wasm32-unknown-unknown` module; typed `Sandbox.builder()` with `program`/`arg`/`stdin`/
  `file`/`dir`/`symlink`/`maxSteps`, `Sandbox.run()`, `fork()`, `replaceStdin()`, `close()`;
  guest exits, faults, step limits and deadlocks (`status: "deadlock"`) are returned as typed
  data, configuration errors throw `DinoeError`.

### Verified locally

- `cargo fmt --all --check` — clean.
- `cargo clippy --workspace --all-targets -- -D warnings` and the `dinoe-wasm` target clippy —
  clean.
- `cargo test --workspace` — **155 tests pass**: 4 ABI, 10 memory, 12 ELF, 28 CPU
  interpreter, 51 kernel (20 syscall/VFS + 18 process/signal/pipe + 13 thread/futex/event/
  epoll), 38 core (18 M0/M1 integration + 6 process integration + 6 thread/event integration
  + 8 snapshot-validation unit), 12 CLI (11 integration + 1 unit).
- `bun run typecheck` clean; `bun test` — **13 tests pass** against the real WASM module,
  including the M2b1 thread/futex/eventfd/epoll fixture, non-leader `execve`, and futex
  deadlock status.
- WASM module imports: none (`WebAssembly.Module.imports` → `[]`).
- **Real-userland check (not committed; third-party binaries are downloaded locally):** musl
  1.2.5 static and dynamic zig-built pthread programs, eventfd/epoll programs, the real
  Alpine `ld-musl-aarch64.so.1` dynamic linker, and Alpine 3.22 dynamic PIE BusyBox shells
  run with zero unsupported syscalls: pthread create/join, normal/recursive mutexes,
  condvar wait/broadcast/timedwait, `pthread_once`, TLS, detached threads, `pthread_kill`
  signals, `epoll_pwait` with temporary sigmask/EINTR, eventfd semaphore/nonblock, epoll
  level/edge/one-shot; external applets over fork/exec/wait (`ls`, `stat`, `sha256sum`,
  `wc`, `sort`, `tr`, `cut`, `sed`, `grep`, `awk`, `head`, `seq`, `yes`, `cat`, `sleep`),
  pipelines, background jobs and `wait`, `read` builtins, redirections, `&&`/`||`, loops,
  functions, command substitution, subshells, `exec`, `trap`/`SIGUSR1` handlers, killing
  children, and `/tmp` scripts. Static BusyBox shells also run the same basic
  process/pipeline/trap paths with zero unsupported syscalls. Guest binaries are not stored
  in this repository; committed `m2b1.elf`, `thread_exec.elf`, `retry_signal.elf`,
  `mmap_budget.elf`, `close_blocked.elf`, `futex_deadlock.elf`, `epoll_deadlock.elf`,
  `eventfd_deadlock.elf`, `m2a.elf`, `deadlock.elf`, `pid1_exit.elf`, `shebang.elf` and
  `argv_dump.elf` fixtures exercise these paths with our own C source.

## CLI

```text
dinoe run [OPTIONS] <PROGRAM> [ARGS]...

Options:
  --stdin <TEXT>              supply UTF-8 text as guest stdin (conflicts with --stdin-file)
  --stdin-file <PATH>         supply a host file's bytes as guest stdin
  --file <GUEST=HOST>         preload a host file at a guest path (repeatable)
  --rootfs <DIR>              preload a host directory tree (files, dirs, symlinks) as guest rootfs
  --env <KEY=VALUE>           set a guest environment variable (repeatable)
  --seed <U64>                deterministic entropy seed, decimal or 0x hex
  --max-steps <N>             instruction budget (default 10,000,000)
  --max-output-bytes <BYTES>  override the combined stdout+stderr capture budget
  --json                      one JSON object on stdout; stdout/stderr are base64
  <PROGRAM>                   path to an AArch64 Linux ELF64 executable
  [ARGS]...                   guest arguments; put `--` before args that begin with `-`
```

Options may appear before `--`. Everything after `--` is passed to the guest, so use it before
a guest argument that begins with `-` (for example `dinoe run exit_code.elf -- -5` or
`dinoe run --rootfs ./rootfs ./rootfs/bin/ls -- -la /`).

| Outcome | Human stderr | Exit code |
|---|---|---|
| Guest exited | guest stderr bytes verbatim | guest status (low 8 bits) |
| Step limit reached | `dinoe: guest reached the instruction budget after N steps` | 124 |
| Deadlock | `dinoe: guest deadlocked: every task is blocked with no wakeup` | 125 |
| Fault (SIGILL/SIGTRAP/SIGBUS/SIGSEGV) | `dinoe: guest fault: <kind> at pc=… addr=… (signal N)` | 128 + signal (132/133/135/139) |
| Host/build/IO error | `dinoe: <message>` | 1 |
| CLI usage error (clap) | clap usage message | 2 |

JSON mode (`--json`) writes exactly one object to stdout and no diagnostics to stderr:

```json
{
  "status": "fault",
  "exitCode": null,
  "steps": 42,
  "stdout": "",
  "stderr": "",
  "unsupportedSyscalls": [],
  "fault": { "kind": "memory_access", "pc": 16846832, "address": 3735879680, "signal": 11 }
}
```

`status` is `"exited" | "step_limit" | "fault" | "deadlock"`. `exitCode` is `null` for
non-exited outcomes and `fault` is only present for `"fault"`. `stdout`/`stderr` are base64
so binary output is never corrupted by lossy text conversion.

## SDKs

### Rust (`dinoe-core`)

```rust
use dinoe_core::{RunStatus, Sandbox};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let elf = std::fs::read("guest/fixtures/echo.elf")?;
    let mut base = Sandbox::builder()
        .program(elf)
        .program_name("echo") // argv[0] (default "guest")
        .stdin(b"base\n".to_vec())
        .file("/etc/motd", b"hello\n".to_vec())
        .dir("/var/empty")
        .symlink("/etc/alias", "motd")
        .max_steps(1_000_000)
        .seed(7)
        .build()?;

    let partial = base.run_steps(5); // resumable budget
    assert_eq!(partial.status, RunStatus::StepLimit);

    let mut left = base.fork();
    let mut right = base.fork();
    left.replace_stdin(b"left\n".to_vec());
    right.replace_stdin(b"right\n".to_vec());

    let a = left.run();
    let b = right.run();
    assert_eq!(a.stdout, b"echo:left\n");
    assert_eq!(b.stdout, b"echo:right\n");

    // Snapshot mid-run and resume an independent copy.
    let blob = base.snapshot()?;
    let mut restored = Sandbox::restore(&blob)?;
    let original_out = base.run();
    let restored_out = restored.run();
    assert_eq!(original_out.stdout, restored_out.stdout);
    Ok(())
}
```

- `SandboxBuilder`: `program`, `program_name`, `arg`, `env`, `stdin`, `file`, `dir`,
  `symlink`, `seed`, `limits`, `max_steps`, `build`.
- `Sandbox`: `builder`, `run`, `run_steps`, `status`, `exit_code`, `stdout`, `stderr`,
  `unsupported_syscalls`, `replace_stdin`, `fork`, `snapshot`, `restore`.
- `RunResult { status, steps, stdout, stderr, unsupported_syscalls }`;
  `RunStatus::{Exited(i32), StepLimit, Fault(Fault), Deadlock}`;
  `Fault { kind, pc, address, signal }`.

Dynamic executables need their `PT_INTERP` interpreter (for example
`/lib/ld-musl-aarch64.so.1`) preloaded with `.file()` or `.symlink()` before `.build()`.

### TypeScript (`@mavec/dinoe`)

```ts
import { Sandbox } from "@mavec/dinoe";

const echo = new Uint8Array(await Bun.file("guest/fixtures/echo.elf").arrayBuffer());

const base = await Sandbox.builder()
  .program(echo)
  .arg("--any-guest-arg")
  .stdin("base\n")
  .file("/etc/motd", "hello\n")
  .dir("/var/empty")
  .symlink("/etc/alias", "motd")
  .maxSteps(1_000_000)
  .create();

const left = base.fork();
const right = base.fork();
left.replaceStdin("left\n");
right.replaceStdin("right\n");

const a = await left.run();   // { status: "exited", exitCode: 0, steps, stdout: Uint8Array, ... }
const b = await right.run();
new TextDecoder().decode(a.stdout);   // "echo:left\n"
new TextDecoder().decode(b.stdout);   // "echo:right\n"
left.close(); right.close(); base.close();

// Or one-shot:
const result = await Sandbox.run({ program: echo, stdin: "hi\n" });
```

- `Sandbox.builder()` → `SandboxBuilder` with `program(bytes)`, `arg(...args)`,
  `stdin(bytes|string)`, `file(path, bytes|string)`, `dir(path)`, `symlink(path, target)`,
  `maxSteps(n)`, `create()`.
- `Sandbox` with `run()`, `fork()`, `replaceStdin(input)`, `close()`; static `Sandbox.run(opts)`.
- `RunResult { status, exitCode, steps, stdout: Uint8Array, stderr: Uint8Array,
  unsupportedSyscalls, fault? }`; `DinoeError` for configuration/FFI errors.
- Runtime deps: none. The wasm engine is embedded at build time (`sdk/typescript/scripts/build.ts`);
  generated `sdk/typescript/src/wasm.generated.ts` and `dinoe_wasm.wasm` are gitignored.
- The SDK uses only `WebAssembly`, `atob`, `TextEncoder`/`TextDecoder` at runtime (no Node
  filesystem APIs); the build script and tests use Bun APIs.

See [`sdk/typescript/README.md`](sdk/typescript/README.md).

## Architecture

```
Host (trusted): CLI · Rust API · TS SDK ── WASM C ABI (dinoe-wasm)
        │ builder bytes, rootfs files/dirs/symlinks, limits, stdin
        ▼
dinoe-core: Sandbox loop · budgets · fork/snapshot/restore · task table · address spaces ·
            round-robin scheduler · signal delivery · deadlock
        │ svc (X8, X0..X5)                     ▲ CpuState::step → Continue / Syscall / CpuError
        ▼                                        │
dinoe-kernel: user-space Linux ABI        dinoe-cpu: AArch64 interpreter
  MemFs · processes/signals · pipes         (integer + atomics + FP + NEON subset)
  fd tables · brk/mmap · clock/RNG
        │ checked byte reads/writes only
        ▼
dinoe-mem: sparse 4 KiB page map (permissions, bounds, W^X, snapshot validation)
dinoe-elf: transactional ELF64 loader (ET_EXEC/ET_DYN/PT_INTERP, page-bounded) + stack/auxv
dinoe-abi: Linux asm-generic constants pinned by tests
```

| Crate | Role |
|---|---|
| `crates/dinoe-abi` | Linux ABI numbers/errno/flags/constants |
| `crates/dinoe-mem` | Checked sparse guest memory |
| `crates/dinoe-elf` | ELF64 loader (static, PIE, interpreter) + stack builder |
| `crates/dinoe-cpu` | AArch64 CPU state + interpreter (integer/atomics/FP/NEON subset) |
| `crates/dinoe-kernel` | User-space kernel, MemFs, syscalls, limits |
| `crates/dinoe-core` | `Sandbox`, run loop, fork, snapshot/restore |
| `crates/dinoe-cli` | `dinoe` binary |
| `crates/dinoe-wasm` | Versioned C ABI compiled to `wasm32-unknown-unknown` |
| `sdk/typescript` | `@mavec/dinoe` TypeScript SDK |
| `guest/` | Our Apache-2.0 AArch64 C test programs + committed ELF fixtures + `build.sh` |

Every engine crate is `#![forbid(unsafe_code)]`; `dinoe-wasm` is the only crate containing
`unsafe`, restricted to the JS-host FFI pointer contract.

### Determinism, fork, snapshot

- No host clock, host RNG, threads, or host filesystem during a run. `CLOCK_MONOTONIC` and
  `CLOCK_BOOTTIME` start at 0; `CLOCK_REALTIME` uses a fixed epoch; `nanosleep` and
  `clock_nanosleep` advance the virtual clock atomically; `ppoll` deadlines advance it to the
  earliest deadline when every task is blocked, then wake timed-out waiters. `getrandom` and
  `AT_RANDOM` derive from the builder seed; failed `execve` rolls back RNG consumption.
- `fork()` deep-clones CPU (including FP/SIMD registers, FPCR/FPSR, TLS), memory, filesystem,
  all tasks/address spaces, process table, signals, pipe buffers/refcounts, outputs, clock,
  RNG and limits. A machine branch is fully independent.
- Snapshot format: `DINOESNP` magic · version 5 (`u16` LE) · FNV-1a 64 checksum LE ·
  postcard payload `{ step_limit, state }` where state includes tasks, shared address
  spaces, scheduler state, kernel processes/threads/signals, pipes, eventfds, epoll
  instances/interests/cursors and stop status. Re-snapshotting an untouched restored machine
  is byte-identical. Restore validates magic/version/checksum, page-table invariants and
  total page limit, task/live-thread bijection (zombies own no thread/fds), address-space
  references/non-emptiness/next-asid, process/thread limits, pipe/eventfd/epoll limits and
  object refcounts (including epoll interest targets), descriptor/CLOEXEC bounds,
  futex/blocked-wait state, scheduler tid/quantum, and terminal stop/exit-code consistency
  before accepting the machine.
- The checksum detects corruption only; **snapshots are trusted host artifacts**, not
  authenticated messages. Do not feed untrusted snapshot blobs to `restore()`.

## Security model (M2b1)

- **Threat model:** the host/embedder and snapshots are trusted; the guest program and its
  syscalls are not. Guests never name host paths, sockets, host processes, env vars, or host
  clocks. `--rootfs` is a host-side copy into the private in-memory tree; as with preloaded
  files, its contents and symlink targets are treated as trusted host input. All syscall
  pointers are checked against `GuestMemory`; writes are atomic across pages; C strings stop
  at page boundaries and enforce `PATH_MAX=4096`; guest path strings must be UTF-8; symlink
  expansion is bounded at 40 and stays inside the tree.
- ELF loading is transactional, page-budget bounded before mapping, and rejects W^X,
  overlap, overflow, malformed `PT_INTERP`, and entry-not-executable. `execve` maps a fresh
  bounded address space and commits only on success; `#!` parsing and argument arrays are
  bounded. Page zero is never mapped. `mmap`/`mprotect` reject writable+executable mappings
  (`EACCES`); `MAP_SHARED` is rejected.
- Work is bounded: instruction budget per `run` (default 10M steps; `StepLimit` is resumable),
  16,384 guest pages (64 MiB across all address spaces including ELF, interpreters, stacks,
  heaps and mmaps), 64 processes (zombies count until reaped), 256 live threads, 64 live
  pipes (64 KiB buffer each), 64 eventfd objects, 64 epoll instances (1024 interests each),
  4 MiB captured output, 8 MiB per guest file, 16 MiB and 4,096 entries total filesystem,
  1024 fds per process, 1024 iovecs, 1 MiB per read/write/sendfile call, 64 KiB per
  `getrandom`, 1024 `ppoll` descriptors, bounded argv/envp. Process/thread/task bijection,
  one address space per thread group, global page budgets, pipe/eventfd/epoll object
  refcounts including blocked-wait pins and epoll interest targets, epoll interest
  masks/exclusive/armed state/cursor, futex keys, retry-flag consistency, blocked-syscall
  descriptors and all object limits are validated on snapshot restore.
- Audit scope M2b1: deterministic cooperative execution on a single host thread (no host
  concurrency/threads); no networking/sockets or host filesystem access; guest threads and
  processes can block only through modeled kernel objects (pipes, eventfd, `wait4`, `ppoll`,
  `epoll`, `futex`, `rt_sigsuspend`), and all-blocked states terminate as `Deadlock`. The
  interpreter is not constant-time; deterministic RNG is not for secrets. This code has not
  had an independent production security audit.

## Known gaps and deviations

Not yet implemented (see the design doc roadmap): M2b2's named persistent sandboxes/control
protocol (CLI control verbs, SDK control parity, MCP server), sockets/networking, shared or
write-back file mappings, permission/ownership metadata (files synthesize 0644, dirs 0755,
symlinks 0777; `chmod`/`chown` validate but do not change bits), hard links/`linkat`,
`/proc` and real device nodes, `O_PATH`/`O_TMPFILE`, OCI images, x86-64, KVM/HVF, wall-clock
cancellation, a browser demo page, and hosted/remote backends. glibc dynamic binaries are
untested and not claimed; dynamic userland support is verified for AArch64 musl (`ld-musl`,
PIE and non-PIE) only.

Intentional M2b1 / M2a deviations and limits:

- **Threads/clone:** thread creation requires `CLONE_THREAD|CLONE_SIGHAND|CLONE_VM|
  CLONE_FILES|CLONE_FS`; sharing flags without `CLONE_THREAD` (`CLONE_VM`/`CLONE_FILES`/
  `CLONE_SIGHAND`/etc. alone) return `-ENOSYS` and are recorded. `clone3`, `vfork`,
  `CLONE_VFORK`, `CLONE_PARENT`, `CLONE_PIDFD`, tracing and namespace flags return `-ENOSYS`.
  Threads share the process fd table and cwd/umask (per-thread separate tables are not
  modeled); `CLONE_SYSVSEM`/`CLONE_DETACHED` are accepted no-ops. `CLONE_CHILD_CLEARTID`
  accepts any address and silently ignores an invalid write at exit. `execve` from a
  non-leader rekeys it to the TGID; wait4 accepts `__WNOTHREAD` as a no-op and does not
  distinguish clone exit signals (use of `__WALL`/`__WCLONE` semantics is simplified).
  Positive PID arguments to `kill`, `setpgid`, `getpgid`, `getsid`, `prlimit64` and
  `sched_getaffinity` also accept a live non-leader TID and resolve it to its thread group (a
  simplification compared with Linux's process-ID lookup).
- **Synchronization/events:** `futex` supports WAIT/WAKE, WAIT_BITSET/WAKE_BITSET, REQUEUE
  and CMP_REQUEUE with per-address-space keys (private/shared flag accepted; shared futexes
  across processes are moot because `MAP_SHARED` is absent); `FUTEX_CLOCK_REALTIME` is
  accepted only with WAIT_BITSET, and plain WAIT with it returns `-ENOSYS`/is recorded. PI
  futexes, WAKE_OP, FUTEX_FD and robust-list owner-death cleanup are absent (`ENOSYS` for
  futex ops; `set_robust_list` only checks `len == 24` and ignores the head pointer).
  `FUTEX_REQUEUE` follows the kernel's woken+requeued return value and validates that
  `uaddr2` is readable/writable. `eventfd2` has no KAIO overflow state (writes never
  overflow); nonblocking status is stored on the shared eventfd object (dup/fork share it);
  fstat is a synthetic anon inode; `readv`/`writev` do not combine multiple iovecs for the
  8-byte eventfd transfer. `ppoll` can watch pipes, stdio, files/dirs, eventfd and epoll
  descriptors; `epoll_ctl` accepts pipes, stdio and eventfd targets (regular files and
  directories return `EPERM`; nested epoll returns `ENOSYS`/is recorded), and ADD/MOD
  validate the event struct before target-type checks while DEL/MOD of unregistered targets
  return `ENOENT`. Interests are keyed by fd number per epoll instance and hold a reference
  until DEL/close (close/reopen-same-fd edge semantics are simplified). Only
  `EPOLLIN`/`EPOLLOUT`/`EPOLLERR`/`EPOLLHUP`/`EPOLLRDHUP` are produced (`EPOLLPRI`/`RDNORM`/
  `RDBAND`/`WRNORM`/`WRBAND`/`MSG` accepted); `EPOLLEXCLUSIVE` is validated but a no-op for
  single-wake semantics; `EPOLLWAKEUP` is ignored; edge/oneshot state is tracked locally and
  ready interests rotate deterministically. Edge-triggered readiness is sampled by scans
  (comparing current bits to `last_ready`), so a transition that both appears and clears
  between scans can be missed; `ppoll` on an epoll descriptor and scheduler wakeups use the
  same stale-edge refresh as `epoll_wait`. `pselect6`/`select` are not implemented.
  Blocked pipe/eventfd/epoll waits pin the referenced object (counted in its reader/writer
  or refcount) so closing the last descriptor keeps it alive until the waiter wakes.
  Blocked syscalls are retried by descriptor number: if another thread closes or reuses the
  descriptor while blocked, the retry returns `EBADF` or acts on the new descriptor rather
  than completing on the original open file description (Linux holds a file reference).
- **Clocks/blocking:** `nanosleep`/`clock_nanosleep` still advance virtual time atomically
  when called instead of blocking a task (M2a deviation), so they do not yield to sibling
  threads and are not interruptible by signals. `ppoll`/`epoll`/`futex` deadlines use the
  same virtual clock; when every task blocks, time jumps to the nearest deadline. A woken
  `ppoll`/`epoll_pwait` is retried by re-reading its guest pollfd array/timespec and
  recomputing any relative deadline, so another task advancing the clock before that retry
  can shift the deadline and watch-array changes are observed on retry. Signal directedness:
  process-directed pending signals live on the process and are delivered to a deterministic
  unblocked thread; thread-directed pending live per thread. Default-ignored signals
  (including default `SIGCHLD`) are discarded on generation rather than left pending.
- **Inherited M2a limits:** stop signals are no-ops; `SA_RESTART` is not honored;
  `siginfo_t` carries only `si_signo` and `si_code=SI_USER`; `SA_NOCLDSTOP`/`SA_NOCLDWAIT`
  and `SS_AUTODISARM` are no-ops; handler return relies on `sa_restorer`; open-file offsets
  are copied rather than shared across fork/dup; shebang is single-level; device nodes,
  `/proc`, permission metadata, shared/write-back mmap, networking and OCI images are
  absent; `/dev/null` in `--rootfs` is a regular MemFs file. Snapshot version 5 is
  intentionally incompatible with M2a (v4) and earlier blobs.

- W^X is enforced (Linux permits `PROT_WRITE|PROT_EXEC`). `mmap` supports anonymous-private and
  read-only/private file mappings by eagerly copying initial bytes; `MAP_SHARED` is rejected,
  mapping past EOF zero-fills instead of raising `SIGBUS`, and hints are ignored unless
  `MAP_FIXED` (deterministic arena).
- Root of the sandbox is pid 1 with ppid 0; guest uid/gid is 1000; TIDs/PIDs are allocated
  deterministically in ascending order (capped at `i32::MAX` for `pid_t` ABI writes).
  `setpgid`/`setsid`/`getpgid`/`getsid` provide basic process-group/session bookkeeping
  without tty/job-control permission models; stop signals are documented no-ops and `wait4`
  accepts `WUNTRACED`/`WCONTINUED`/`__WALL`/`__WNOTHREAD` without reporting stopped states.
  `wait4` also matches clone children with exit signal 0/non-SIGCHLD without requiring
  `__WALL`.
- Descriptors: `dup`/`dup3`/`fcntl(F_DUPFD)`/`fork` copy a regular file descriptor's current
  offset instead of sharing one open-file-description offset (M1 deviation extended to
  fork); pipes/eventfds/epolls are shared correctly via kernel object ids/refcounts. New fds
  allocate from the lowest free number including 0/1/2. `F_SETPIPE_SZ`/`F_GETPIPE_SZ` and
  other fcntl commands outside the documented subset return `EINVAL`. `sendfile` involving
  pipes/eventfds/epolls is rejected.
- Signals: standard signals coalesce (no queued realtime payloads); process-directed signals
  live in the process-wide shared pending set and thread-directed signals live per thread.
  `siginfo_t` carries `si_signo` and `si_code = SI_USER (0)`; sender pid/uid and fault
  `si_addr` are not populated. `SA_RESTART` is not honored; blocked syscalls return `-EINTR`
  after a caught signal. `SA_NOCLDSTOP`/`SA_NOCLDWAIT` and `SS_AUTODISARM` are no-ops;
  handler return relies on `sa_restorer`; synchronous fault signals are forced fatal if their
  handler is masked or ignored; `ProcessStatus` has no stopped state; temporary
  `sigsuspend`/`ppoll`/`epoll` masks are restored before handler frames/returns.
- `ppoll`, `epoll_pwait`/`epoll_pwait2` and `eventfd2` are implemented; `pselect6`/`select`
  and timers (`timerfd`, POSIX timers) are absent. `ppoll` continues to accept regular files
  and directories, while `epoll_ctl` rejects them with `EPERM`. Timeouts use the
  deterministic virtual clock, not host wall time; `nanosleep`/`clock_nanosleep` advance
  virtual time atomically rather than blocking/yielding.
- `execve` handles one `#!` level only, resolves interpreters from the guest root, and does
  not check executable mode bits. ELF loading accepts `ET_EXEC`, PIE/`ET_DYN`, and
  `PT_INTERP` within the page budget. `rt_sigtimedwait`, `pidfd_*`, `clone3`, `vfork` and
  `rt_sigqueueinfo` are not implemented.
- Credential setters (`setuid`/`setgid` family, `setgroups`) are no-ops; `getgroups` reports
  no supplementary groups; `prlimit64`/`setrlimit` validate but limits stay at configured
  synthetic values; `umask` is stored but modes are synthesized. Device nodes are not modeled:
  `/dev/null` in a `--rootfs` tree is an ordinary empty regular file whose writes accumulate
  in the private MemFs and disappear with the sandbox; `/proc` is absent.
- Opening a directory read-only returns a directory descriptor; `O_WRONLY`/`O_RDWR`/
  `O_TRUNC` on a directory returns `EISDIR`. `getdents64` uses deterministic path-hash inode
  numbers and synthetic `d_type`; all file modes/ownership/timestamps are synthesized.
- `sendfile` is a bounded in-process copy (up to 1 MiB per call), not zero-copy.
- Scalar FP uses host IEEE-754 arithmetic in round-to-nearest-even; `FPCR` rounding modes and
  `FPSR` exception flags are stored but not modeled, and fused multiply-add is evaluated as a
  multiply followed by an add. NaN payload propagation follows the host.
- `getrandom` is a deterministic SplitMix64 stream capped at 64 KiB per call; `ioctl` returns
  `ENOTTY`; snapshot checksum is FNV-1a (not cryptographic); exit status is truncated to 8
  bits as observed by a Linux parent.
- The ELF loader loads the main image and its `PT_INTERP` interpreter only; the guest dynamic
  linker resolves and maps `DT_NEEDED` libraries itself (through the normal `openat`/`mmap`
  syscalls and the private rootfs). Snapshot version 5 is intentionally incompatible with
  M2a (v4), M1 (v3), and M0 (v1) snapshots (restore rejects old versions).

## M2b2 and later (not implemented)

Named persistent sandboxes, CLI `create/exec/fork/snap/ls/rm` verbs, SDK control-plane
parity, and the MCP server remain M2b2 and are not advertised or partially exposed.
Sockets/networking, shared/write-back mappings, permission metadata, OCI images,
`/proc`/devices, x86-64, and KVM/HVF remain M3/M4 work.

## Development

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p dinoe-wasm --target wasm32-unknown-unknown -- -D warnings
cargo test --workspace
cargo build -p dinoe-wasm --target wasm32-unknown-unknown --release
(cd sdk/typescript && bun install --frozen-lockfile && bun run scripts/build.ts --skip-cargo && bun run typecheck && bun test)
cargo build --release -p dinoe-cli
```

On this macOS host, `/Applications/Xcode.app` has an unaccepted licence, so local cargo/git
commands were run with `DEVELOPER_DIR=/Library/Developer/CommandLineTools` (clang and git then
work without sudo). CI (`.github/workflows/ci.yml`) runs on Ubuntu with the pinned toolchain;
it needs no such prefix.

Rebuilding guest fixtures (requires zig 0.17; output is committed). `m1.c` is compiled with FP,
NEON, and `-mcpu=generic+lse` without `-mgeneral-regs-only`; the other fixtures (including
`m2a.c`, `m2b1.c`, `thread_exec.c`, `retry_signal.c`, `mmap_budget.c`, `close_blocked.c`,
`deadlock.c`, `futex_deadlock.c`, `epoll_deadlock.c`, `eventfd_deadlock.c`, `pid1_exit.c`,
`shebang.c`, `argv_dump.c`) stay general-registers-only:

```sh
sh guest/build.sh
```

CI runs the same fmt/clippy/test/wasm/SDK gates.

## Research and design

- [`docs/research/2026-12-23-engine-landscape.md`](docs/research/2026-12-23-engine-landscape.md)
  — gVisor, nixvm, microsandbox, and unkernel comparison and decisions.
- [`docs/research/2026-12-23-dx-landscape.md`](docs/research/2026-12-23-dx-landscape.md)
  — Daytona vs microsandbox DX analysis and what Dinoe adopts now vs later.
- [`docs/superpowers/specs/2026-12-23-dinoe-design.md`](docs/superpowers/specs/2026-12-23-dinoe-design.md)
  — full design: intent, non-goals, approaches, architecture, ABI contract, security model,
  testing, roadmap, the M1 implementation addendum, the §10 M2a addendum and the §11 M2b1
  addendum.
- [`docs/superpowers/plans/2026-12-23-dinoe-m0.md`](docs/superpowers/plans/2026-12-23-dinoe-m0.md)
  — the task-by-task M0 implementation plan and verification record.
- [`docs/superpowers/plans/2026-12-23-dinoe-m2a-processes.md`](docs/superpowers/plans/2026-12-23-dinoe-m2a-processes.md)
  — the M2a process/pipe/signal/`execve` implementation plan and verification record.
- [`docs/research/2026-12-23-m2b1-abi-facts.md`](docs/research/2026-12-23-m2b1-abi-facts.md)
  — AArch64 UAPI facts for clone threads, futex, eventfd and epoll verified from headers and man-pages.
- [`docs/superpowers/plans/2026-12-23-dinoe-m2b1-threads-events.md`](docs/superpowers/plans/2026-12-23-dinoe-m2b1-threads-events.md)
  — the M2b1 threads/futex/eventfd/epoll implementation plan and verification record.

## License

Apache License 2.0 — see [`LICENSE`](LICENSE). Copyright 2026 Mavec.

Dinoe is a clean-room implementation. No source code from gVisor, nixvm, microsandbox,
unkernel, or Linux was copied. Linux syscall numbers, errno values, flag values and
`struct` sizes are ABI facts; AArch64 instruction encodings follow the public Arm architecture
specification. Guest fixtures under `guest/` are our own Apache-2.0 C programs, compiled with
zig cc. Dependencies are permissively licensed (serde, postcard, thiserror, clap, base64,
serde_json: MIT/Apache-2.0; dev-only TypeScript and @types/bun: Apache-2.0/MIT).
