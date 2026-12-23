# Dinoe — Design

**Date:** 2026-12-23
**Status:** M0 implemented and verified (this document describes M0; later milestones are roadmap only)
**Repository:** `mavec-ai/dinoe` (new) · **License:** Apache-2.0
**Owners:** Mavec

## 1. Intent

Dinoe is a **portable Linux-ABI sandbox engine** in Rust: a gVisor-style user-space kernel
paired with an AArch64 CPU interpreter that compiles to WebAssembly (and runs natively). It is
local-first, deterministic, and permissively licensed (Apache-2.0) so it can be embedded in
products without a GPL kernel or a hypervisor requirement.

**One-line vision:** a real Linux binary runs in a Dinoe sandbox wherever WebAssembly runs,
with no daemon, no account, no guest kernel, and no host filesystem or network access.

M0 is a complete, tested vertical slice of that engine plus its local CLI and TypeScript SDK.
It is deliberately not a full Linux implementation yet; the exact M0 contract and gaps are
listed below.

## 2. Why (context from the conversation and research)

The conversation converged on four requirements:

1. Own engine, **Apache-2.0** (not a GPL kernel port, not a wrapper around a GPL engine).
2. gVisor-style architecture: syscall personality in user space, no guest kernel.
3. Runs Linux binaries portably — WASM is the portability layer.
4. DX modeled on the local-first part of microsandbox/Daytona (CLI + SDK, fork/snapshot
   primitives), without pretending to have a cloud control plane.

Research notes live in `docs/research/2026-12-23-engine-landscape.md` and
`docs/research/2026-12-23-dx-landscape.md`. Key findings:

- gVisor validates the user-space-kernel seam and state-first checkpointing.
- nixvm (MIT) is the closest engine shape; its `Vcpu`/`Exit` contract and kernel/CPU split
  informed Dinoe's boundaries. It is not copied.
- microsandbox (Apache-2.0) is a microVM runtime (libkrun + libkrunfw + agentd), not a WASM
  engine, and is the DX reference: local-first, no daemon/account, typed errors, snapshot/fork
  vocabulary, agent-readable docs.
- unkernel (real Linux kernel compiled to WASM) carries GPL-2.0 kernel code; nocket wraps it
  under MIT packages. That path cannot produce an Apache-2.0 engine, so Dinoe is clean-room.

## 3. Goals (M0)

- Run real, compiled AArch64 Linux ELF64 executables inside a user-space Linux ABI sandbox.
- Compile the entire engine to `wasm32-unknown-unknown` as a **no-import** module that the
  TypeScript SDK instantiates in Bun/Node/browsers.
- Provide `dinoe run` (native CLI), a Rust `Sandbox` API, and a TypeScript `Sandbox` SDK.
- Make `fork()` and `snapshot()`/`restore()` exact, deterministic primitives over plain state.
- Enforce resource limits and a strict guest/host boundary from day one.
- Zero warnings, zero unsafe in engine crates, comprehensive tests, reproducible fixtures.

## 4. Non-goals (M0) and anti-goals

Non-goals:

- Dynamically linked / musl / glibc userlands (e.g. Alpine busybox, Node.js) — needs dynamic
  linking, TLS, atomics, signals, futex, process/thread support and a much wider ABI/ISA set.
- Guest `fork`/`clone`/threads/signals/`execve`, pipes, sockets/network, ptrace, namespaces.
- File-backed `mmap`, directories-as-fds, `getdents`, symlinks, `fstat`/`statx`, `ioctl`.
- x86-64 guests, KVM/HVF hardware execution backends, OCI images, GPU/display/USB.
- Host filesystem passthrough, host networking or secret proxying.
- Browser demo UI, hosted/cloud backend, MCP server, named persistent sandboxes.
- A production security audit or claim of parity with gVisor/nixvm/microsandbox/unkernel.

Anti-goals:

- **No fake DX.** No CLI/SDK method or README example for a capability the engine lacks.
- **No hidden host access.** Guest operations never perform host file/network/process I/O.
- **No Linux/GPL code, no copied upstream code.** Implementation is from architecture facts
  (Linux UAPI numbers/struct layouts, Arm encodings) and tests. Fixtures are our own C.
- **No silent fallback.** Unsupported syscalls return `-ENOSYS` and are recorded; unsupported
  instructions trap as SIGILL; memory faults are reported, not ignored.
- **No unbounded work.** Step budget, page limits, output cap, filesystem caps and per-call
  argument caps are enforced by default.

## 5. Approaches considered

| Approach | Description | Verdict |
|---|---|---|
| **A. gVisor-style clean-room kernel + AArch64 interpreter (chosen)** | Own syscall kernel and CPU interpreter in safe Rust; compile to WASM; no guest kernel or Linux code. | Apache-2.0, portable, deterministic, fork/snapshot natural. Cost: compatibility must be built incrementally. |
| B. Port the Linux kernel to wasm32 | unkernel/brintOS path; highest fidelity, native wasm kernel speed. | Rejected: derivative of GPL-2.0 kernel, cannot be Apache-2.0; different project class. |
| C. WASM-native Linux ABI (WALI/WASIX-like) | Recompile apps against a Linux-shaped WASM ABI. | Rejected: does not run existing Linux binaries and is not gVisor-style; good future complement, not the core. |
| D. Build a platform on nixvm (MIT) | Reuse an existing kernel/interpreter, ship DX/control plane. | Rejected for Dinoe: user asked for an own engine; nixvm is early and would be a dependency risk. nixvm remains an architecture reference. |

## 6. Architecture

```
                    Host side (trusted)                         Guest side (untrusted, interpreted)
 ┌─────────────────────────────────────────────────┐      ┌──────────────────────────────────────┐
 │ CLI (`dinoe run`)     TS SDK (`@mavec/dinoe`)   │      │ AArch64 Linux ELF64 (ET_EXEC, no FP) │
 │ Rust API (`dinoe-core`)  WASM C ABI (`dinoe-wasm`)│    └──────────────────┬───────────────────┘
 └───────────────┬─────────────────────────────────┘                         │ fetched as u32 words
                 │ builder / bytes / limits                                  ▼
                 │                              dinoe-cpu: CpuState::step(&mut GuestMemory)
                 │                                    │ Continue / Syscall (PC retained) / CpuError
                 │                                    ▼
                 │                              dinoe-core: Sandbox loop (budget, fork, snapshot)
                 │                                    │ svc → handle_syscall(X8, X0..X5)
                 │                                    ▼
                 │                              dinoe-kernel: user-space kernel
                 │                                MemFs · fd table · stdin/stdout/stderr · brk/mmap
                 │                                virtual clock · SplitMix64 RNG · limits · ENOSYS ledger
                 │                                    │ checked reads/writes only
                 │                                    ▼
                 │                              dinoe-mem: sparse page map (4 KiB, permissions, W^X policy)
                 └───────────────────────────────────────────────────────────────────────────────┘
```

### 6.1 Workspace crates

| Crate | Responsibility | Key API |
|---|---|---|
| `dinoe-abi` | Linux asm-generic syscall numbers, errno values, fcntl/mman/time constants (pinned by tests) | `Sysno`, `Errno`, constant modules |
| `dinoe-mem` | Sparse page-granular guest memory; permission- and bounds-checked reads/writes/fetch; atomic multi-page writes; `validate()` for snapshots | `GuestMemory`, `Prot`, `MemError` |
| `dinoe-elf` | Transactional ELF64 AArch64 loader (ET_EXEC, W^X, overlap/overflow checks); initial Linux stack/auxv builder | `load_elf`, `setup_stack`, `StackSpec` |
| `dinoe-cpu` | AArch64 state + interpreter; pure function of state+memory; no host I/O/clock | `CpuState::step`, `Step`, `CpuError` |
| `dinoe-kernel` | User-space Linux ABI: syscall dispatch, MemFs, fds, limits, deterministic clock/RNG, stdout/stderr capture | `Kernel`, `Limits`, `vfs::MemFs` |
| `dinoe-core` | `SandboxBuilder`, `Sandbox`, run loop, faults/status, `fork`, snapshot/restore envelope | `Sandbox`, `RunResult`, `RunStatus`, `Fault`, `Error` |
| `dinoe-cli` | `dinoe` binary (clap): `run` with stdin/files/env/seed/limits/JSON | `dinoe run` |
| `dinoe-wasm` | Versioned C ABI for WASM; handle table; input/output copies; no wasm-bindgen | `dinoe_*` exports |
| `sdk/typescript` | `@mavec/dinoe`: typed builder/Sandbox wrapper over the embedded wasm | `Sandbox.builder()`, `Sandbox.run()` |

Engine crates (`dinoe-abi`, `dinoe-mem`, `dinoe-elf`, `dinoe-cpu`, `dinoe-kernel`,
`dinoe-core`, `dinoe-cli`) are `#![forbid(unsafe_code)]`. `dinoe-wasm` is the only crate with
`unsafe`, confined to pointer/length FFI helpers with a documented host contract.

### 6.2 Execution contract

1. `SandboxBuilder::build()` validates arguments, preloads `MemFs` files, loads the ELF into
   `GuestMemory`, maps a 1 MiB stack at `[0x7ef0_0000, 0x7f00_0000)` (`STACK_TOP =
   0x7f00_0000`, `STACK_SIZE = 1 MiB`), builds argv/envp/auxv
   (`AT_PAGESZ`, `AT_ENTRY`, `AT_UID/EUID/GID/EGID=1000`, `AT_HWCAP=0`, `AT_RANDOM` 16 bytes
   derived from the seed, `AT_EXECFN`, `AT_NULL`), and creates `CpuState { pc=entry, sp }`.
   `AT_HWCAP=0` advertises no optional CPU features (the interpreter has no FP/SIMD/atomics).
2. `Sandbox::run_steps(n)` repeatedly calls `cpu.step(&mut memory)`:
   - `Continue`: count a retired instruction.
   - `Syscall`: count the `svc` and call `kernel.handle_syscall`, which writes `X0` and
     advances `PC` by 4. `exit`/`exit_group` set the 8-bit exit status, ending the run.
   - `CpuError`: map to a Linux-style fault (`SIGILL`, `SIGTRAP`, `SIGBUS`, `SIGSEGV`) and
     stop. Faulting instructions do not retire and are not counted.
3. `StepLimit` leaves the sandbox resumable. `fork()` clones `MachineState`. `snapshot()`
   serializes it; `restore()` validates and resumes exactly.
4. All guest memory access goes through `GuestMemory` checked byte operations. There are no
   raw guest pointers in the engine.

### 6.3 Determinism, fork, snapshot

- `CpuState`, `GuestMemory` (BTreeMap pages), `Kernel` (MemFs BTreeMap, fd BTreeMap, stdin,
  stdout/stderr, virtual clock, SplitMix64 state, limits, unsupported syscall set), and
  `stop` are plain `Clone + Serialize + Deserialize` data.
- No host clock, host RNG, threads, or host filesystem is consulted during a run.
  `CLOCK_MONOTONIC`/`CLOCK_BOOTTIME` start at 0; `CLOCK_REALTIME` is fixed epoch
  `1_700_000_000_000_000_000 ns` + virtual time. `nanosleep` advances virtual time.
  `getrandom` is a deterministic SplitMix64 stream seeded by the builder (default
  `DEFAULT_SEED`). `AT_RANDOM` and `getrandom` are both derived from the seed using separate
  SplitMix64 streams.
- `Sandbox::fork()` returns an independent deep clone. `replace_stdin()` rewinds/replaces stdin
  so branches (or the WASM SDK) can feed different inputs.
- Snapshot blob layout: magic `DINOESNP` (8 bytes) · version `u16` LE (`1`) · FNV-1a 64-bit
  checksum LE over payload · postcard payload of `{ step_limit, state }`. The checksum detects
  accidental corruption; snapshots are trusted embedder artifacts, not authenticated. Restore
  validates the magic/version/checksum, page table invariants (aligned non-zero keys, exactly
  4 KiB per page), and the page-count limit before accepting a machine. Snapshot encoding is
  deterministic, so re-snapshotting an unmodified restored machine yields identical bytes.

### 6.4 M0 Linux ABI (27 syscalls, asm-generic numbers)

`openat(56)`, `close(57)`, `lseek(62)`, `read(63)`, `write(64)`, `readv(65)`, `writev(66)`,
`exit(93)`, `exit_group(94)`, `set_tid_address(96)`, `set_robust_list(99)`, `nanosleep(101)`,
`clock_gettime(113)`, `clock_getres(114)`, `uname(160)`, `getpid(172)`, `getppid(173)`,
`getuid(174)`, `geteuid(175)`, `getgid(176)`, `getegid(177)`, `gettid(178)`, `brk(214)`,
`munmap(215)`, `mmap(222)`, `mprotect(226)`, `getrandom(278)`.

Unimplemented numbers (e.g. `execve(221)`) return `-ENOSYS` and are recorded once in the
sandbox's unsupported-syscall set (exposed by `RunResult`, CLI JSON, and the WASM ABI).

Exact M0 semantics and deviations from Linux (intentional, documented):

- Single task: pid=1, tid=1, ppid=0, uid/euid/gid/egid=1000.
- `exit` status is truncated to the low 8 bits, matching what a Linux parent observes.
- Files live in a private in-memory tree. `/tmp` exists and is writable; parent directories for
  preloaded files are created by the builder. Paths are normalized (`.` removed, `..` clamped
  at root) and must be UTF-8; max path length is 4096 including NUL (`ENAMETOOLONG`).
- `openat` accepts `AT_FDCWD` only (no directory fds), and these flags: access mode,
  `O_CREAT`, `O_EXCL`, `O_TRUNC`, `O_APPEND`, `O_NONBLOCK` (accepted/no-op), `O_DIRECTORY`,
  `O_CLOEXEC` (accepted/no-op). Opening a directory returns `EISDIR`; `O_CREAT|O_EXCL` on an
  existing entry returns `EEXIST`. Read/write access is enforced per descriptor (`EBADF`).
  Closing fd 0/1/2 removes it. FD table capped at 1024 (`EMFILE`).
- `read`/`write` on files do not require shared offsets (each open has its own offset);
  `O_APPEND` writes at EOF. `lseek` supports `SEEK_SET/CUR/END`, may seek past EOF; sparse
  writes zero-fill. Per-call transfer is capped at 1 MiB (partial transfers are reported).
  `readv`/`writev` accept 0..=1024 iovecs; a fault after partial progress returns the partial
  byte count (Linux-like). Stdio searches return `ESPIPE`.
- Stdout+stderr share `max_output_bytes` (default 4 MiB); writes beyond the budget short-write
  and then return `ENOSPC`. Zero-length reads/writes succeed even with an invalid buffer.
- File writes enforce `max_file_bytes` (default 8 MiB, `EFBIG`) and `max_fs_bytes` (default
  16 MiB total including preloaded files, `ENOSPC`).
- `mmap` supports only anonymous private mappings (`MAP_PRIVATE|MAP_ANONYMOUS`, optional
  `MAP_FIXED`, `MAP_NORESERVE`); offset/fd are ignored. Address selection is deterministic
  first-fit from `MMAP_BASE = 0x1_0000_0000` to `MMAP_TOP = 0x2_0000_0000`; the hint argument
  is ignored unless `MAP_FIXED`. `MAP_FIXED` unmaps the target range first. File-backed or
  shared mappings return `EINVAL`.
- **W^X policy:** the ELF loader rejects writable+executable segments; `mmap`/`mprotect`
  reject `PROT_WRITE|PROT_EXEC` with `EACCES`; page 0 is never mapped. This is stricter than
  Linux by design.
- `brk`: `brk(0)` returns the current break; break starts at the page-aligned image end and
  cannot cross `MMAP_BASE`; failure returns the old break (never an errno); shrinking unmaps
  fully freed pages. Growth is included in the page limit.
- `mprotect` over an unmapped page returns `ENOMEM`; `munmap` ignores gaps.
- `getrandom` returns up to 64 KiB per call (partial chunk for larger requests), accepts flags
  `0..=7` bits, and does not advance state on `EFAULT`.
- `uname` returns sysname `Linux`, nodename `dinoe`, release `6.6.0-dinoe`, version
  `#1 SMP Dinoe`, machine `aarch64`, domainname `(none)`.
- `set_tid_address` returns 1 and does not dereference its pointer; `set_robust_list`
  requires the 64-bit `sizeof(struct robust_list) == 24` and otherwise returns `EINVAL`.
- `getuid`/`geteuid` return 1000; `getgid`/`getegid` return 1000.
- Resource limits (defaults): 16,384 guest pages (64 MiB, includes ELF, stack, heap, mmap),
  4 MiB output, 16 MiB filesystem, 8 MiB per file, 4,096 filesystem entries, 10,000,000 instructions per `Sandbox::run`
  call (override with `max_steps`/`--max-steps`/`.maxSteps`). Kernel layout is bounded by
  `PATH_MAX=4096`, `MAX_IOVECS=1024`, `MAX_IO_CHUNK=1 MiB`, `MAX_RANDOM_CHUNK=64 KiB`.

### 6.5 AArch64 interpreter coverage (M0)

Integer subset emitted by Clang/Zig for `-mgeneral-regs-only` freestanding C on our fixtures:

- PC-relative: `ADR`, `ADRP`; wide moves `MOVN/MOVZ/MOVK`.
- Add/sub: immediate (with flags, SP rules), shifted register, extended register, with carry
  (`ADC/ADCS/SBC/SBCS`), `NEG/NEGS`, `CMP/CMN`.
- Logical: shifted register (AND/BIC/ORR/ORN/EOR/EON/ANDS/BICS, aliases MOV/MVN/TST),
  logical immediate with full Arm `DecodeBitMasks`; flag semantics (N,Z; C=V=0).
- Bitfields: SBFM/BFM/UBFM and aliases (`UBFX/SBFX/UBFIZ/SBFIZ/BFI/BFXIL/LSL/LSR/ASR`),
  `EXTR`/`ROR` immediate.
- Conditional: `CSEL/CSINC/CSINV/CSNEG`, `CCMP/CCMN` (register and immediate), all 16
  condition codes.
- Multiply/divide: `MADD/MSUB`, `SMADDL/UMADDL/SMSUBL/UMSUBL`, `SMULH/UMULH`, `UDIV/SDIV`
  (divide-by-zero returns 0; `INT_MIN/-1` wraps to `INT_MIN`).
- Variable shifts `LSLV/LSRV/ASRV/RORV`; one-source `RBIT/REV16/REV32/REV/CLZ/CLS`.
- Loads/stores: literal (`LDR W/X`, `LDRSW`), pair (`LDP/STP`, `LDPSW`, pre/post-index,
  non-temporal offset), register forms with unsigned offset, unscaled, pre/post-index,
  register offset (UXTW/LSL/SXTW/SXTX), sizes byte/half/word/double with zero/sign extension.
  PRFM is a no-op. Normal unaligned data accesses are permitted, matching Linux defaults.
- Branches: `B`, `BL`, `B.cond`, `CBZ/CBNZ`, `TBZ/TBNZ`, `BR`, `BLR`, `RET`.
- System: `SVC` (PC retained for kernel), `BRK` (SIGTRAP), HINT-space instructions (NOP,
  YIELD, WFE/WFI, BTI, PAC/AUT hints) retire as no-ops, `MRS/MSR` for `TPIDR_EL0` and `NZCV`.
- Anything else (FP/SIMD, atomics/exclusives, SVE, privilege/PAuth semantics, other system
  registers) traps as illegal instruction (SIGILL). Fixtures are compiled with
  `-mgeneral-regs-only -fno-vectorize -fno-slp-vectorize -mbranch-protection=none` so LLVM
  does not emit SIMD for struct zeroing.

### 6.6 Host interfaces

**Rust (`dinoe-core`)** — `Sandbox::builder().program(..).program_name(..).arg(..).env(..)
.stdin(..).file(..).seed(..).limits(..).max_steps(..).build()?`, then `run()`,
`run_steps(n)`, `fork()`, `snapshot()`, `restore(bytes)`, `replace_stdin(bytes)`, getters
`status()`, `exit_code()`, `stdout()`, `stderr()`, `unsupported_syscalls()`.
`RunResult { status, steps, stdout, stderr, unsupported_syscalls }`,
`RunStatus::{Exited(i32), StepLimit, Fault(Fault)}`.

**CLI (`dinoe run`)** — options must precede guest arguments that start with `-` (use `--`):

```
dinoe run [--stdin TEXT | --stdin-file PATH] [--file GUEST=HOST]... [--env KEY=VALUE]...
          [--seed U64] [--max-steps N] [--max-output-bytes BYTES] [--json]
          PROGRAM [ARGS]...
```

Exit codes: guest exit status (0..255) · `124` step limit · `128+signal` guest fault
(SIGILL→132, SIGTRAP→133, SIGBUS→135, SIGSEGV→139) · `1` host/build/IO error · `2` clap usage
error. Human mode writes guest stdout/stderr bytes verbatim and diagnostics to stderr. JSON
mode writes one object to stdout (`status`, `exitCode`, `steps`, base64 `stdout`/`stderr`,
`unsupportedSyscalls`, `fault` or null) and nothing to stderr on success/fault.

**WASM C ABI (`dinoe-wasm`)** — ABI version 1. No imports (no WASI), exports `memory`,
`dinoe_alloc/free`, `dinoe_abi_version`, `dinoe_sandbox_{new,close,build,run,fork}`,
`dinoe_sandbox_set_{program,stdin,max_steps}`, `dinoe_sandbox_add_{arg,file}`,
`dinoe_sandbox_{steps,exit_code,fault_kind,fault_pc,fault_signal,fault_address}`,
`dinoe_sandbox_{stdout,stderr,error}_{len,copy}`, `dinoe_sandbox_unsupported_{count,at}`.
Handles are validated; closed handles return error codes. Build errors are readable through
the error buffer. `Phase::Built` boxes the sandbox so the enum stays small.

**TypeScript SDK (`@mavec/dinoe`, M0)** — zero runtime deps; embeds the ~171 KB WASM module as
base64 in generated source at build time. `Sandbox.builder().program(bytes).arg(...).stdin(...)
.file(path, bytes).maxSteps(n).create()` → `Sandbox { run(), fork(), replaceStdin(), close() }`;
convenience `Sandbox.run({...})`. `RunResult` fields mirror the CLI JSON with `Uint8Array`
stdout/stderr and typed `fault`. Errors throw `DinoeError`; guest faults/exits are returned as
data. `Sandbox` requires `atob`/`TextEncoder`/`TextDecoder`/`WebAssembly` (Bun, Node 18+,
modern browsers); no Node filesystem APIs are used by the SDK runtime itself (the build script
uses Bun APIs).

### 6.7 Security model (M0)

Trust boundary: the JS/Rust host, CLI invocation, guest ELF, preloaded files, and snapshots
are host-provided and trusted; the **guest program and its syscalls** are untrusted.

- Guest code only exists as interpreted `CpuState` + checked pages. It cannot name a host
  path, socket, process, environment variable, or clock source.
- Every guest pointer/length is validated by `GuestMemory`; writes are atomic across pages;
  reads stop at unmapped/permission-denied pages; C strings enforce PATH_MAX.
- ELF loading is transactional, validates header/segment bounds, alignment, overlap, overflow,
  entry-in-executable, and rejects W^X. Failed loads roll back all mapped pages.
- Syscall paths are bounded (see 6.4): total/concurrent filesystem bytes and per-file bytes
  are capped, filesystem entry count is capped at 4,096 (`ENOSPC`; preloaded trees over the
  cap are rejected at build), the descriptor table is capped at 1024, per-call I/O and iovec
  counts are capped, output is capped, and guest page count is capped.
- No host I/O happens in any syscall handler. The engine crates contain no `unsafe`.
- Snapshots: checksummed, versioned, page-table-validated on restore; checksum is not a MAC.
  Treat snapshot blobs as trusted configuration, not as untrusted network input.
- Known M0 limitations that are security-relevant: no signals/threads means no concurrency
  bugs yet but also no isolation against a single CPU-bound guest except the step budget
  (and host wall-clock cancellation is not implemented); interpreter is not constant-time;
  deterministic RNG is not suitable for secrets; WASM FFI trusts the JS host's pointer
  arguments.

## 7. Testing and verification

- Unit/contract tests per crate: `dinoe-abi` (4), `dinoe-mem` (10), `dinoe-elf` (8),
  `dinoe-cpu` (18 interpreter contract tests), `dinoe-kernel` (15 syscall/VFS contract tests).
- `dinoe-core` integration tests (15) run compiled AArch64 ELF fixtures (`hello`, `echo`,
  `exit_code`, `fault`, `abi`) through the real interpreter and kernel, covering syscalls,
  faults, step limits, fork independence, snapshot determinism/restore, snapshot corruption,
  builder validation, limits and output caps.
- CLI integration tests (8) + one parser unit test exercise the real binary.
- TypeScript SDK tests (10) load the generated no-import WASM module in Bun and cover the same
  vertical slice, fork/replaceStdin, faults, step limit, errors and closed handles.
- Guest fixtures are built by `guest/build.sh` (zig cc, freestanding AArch64) and committed;
  `guest/programs/abi.c` is the executable ABI specification.
- Quality gates: `cargo fmt --all --check`; `cargo clippy --workspace --all-targets -- -D
  warnings`; `cargo clippy -p dinoe-wasm --target wasm32-unknown-unknown -- -D warnings`;
  `cargo test --workspace`; `cargo build -p dinoe-wasm --target wasm32-unknown-unknown
  --release`; `bun run build`, `bun run typecheck`, `bun test`.

## 8. What is left to the builder / roadmap

Ordered after M0, each as its own design + plan:

1. **M1 — Real userlands (AArch64 musl first):** dynamic linker support, ELF `ET_DYN`,
   TLS (`TPIDR_EL0`), wider A64 integer coverage (atomics, CRC, LSE), signals/sigreturn,
   futex, clone/fork/execve/wait, pipes; goal: run static and dynamic AArch64 BusyBox/musl
   binaries; then Alpine userland experiments.
2. **M2 — Guest processes & control protocol:** fork/exec, wait, signals, PTY-ish stdio,
   long-lived named sandboxes, CLI `create/exec/fork/snap/ls/rm`, SDK parity, MCP server.
3. **M3 — Capabilities & images:** OCI image pull/flatten into overlay MemFs, network policy
   + sockets (WASM host-mediated; no raw host passthrough), file-backed mmap, timers/epoll.
4. **M4 — Platform:** CLI snapshot artifacts, daemon/remote backend abstraction,
   optional KVM/HVF native backends via the same `CpuState`/kernel seam, x86-64 evaluation,
   browser demo page, fuzzing/differential testing against Linux.
5. **Hardening:** fuzz ELF loader, syscall paths, interpreter decoder; differential tests vs
   real Linux for covered syscalls; wall-clock eager cancellation; resource accounting
   (file count, task count); independent security review.

Open questions for M1+: which guest ISA to deepen first given x86-64 container gravity; whether
to prioritize dynamic musl or WASM-native toolchains; how snapshots become portable artifacts
across native and WASM widths (`usize` fields in postcard are varint-encoded; keep limits well
below 4 GiB).
