# Dinoe — Design

**Date:** 2026-12-23
**Status:** M0, M1, M2a, M2b1, M2b2, M3a, M3b, M3c, M3d, M3e, M3f, M3g, M3h1, M3h2a, M3h2b, M3h2c, M3h2d, M4a1, M4a2, M4a3 and M4b1 implemented (workspace/SDK 0.21.0; M4b1 implemented/delivered: Task 6 full local gate matrix PASS and clean-tree evidence recorded at `bench/results/raw/m4b1_template_access.json` (raw git_head `55f221c`, evidence commit `54e4a24`, `git_dirty:false`, all 10 checks true), measured docs `8041c4a`, review docs `2439b45`/`da6e23f`; reviews closed (fresh read-only reviews A/B, final whole-branch review Ready to merge, scoped re-review PASS); branch `m4b1-template-access` (tip `da6e23f`) merged to `main` as `f7924451a6e39835e7e3b859aeee2d229b5c69db` and GitHub Actions delivery run `51954091632` succeeded on `f792445`; docs-only follow-up CI verified green before final delivery; M4a3 historical 0.20.0 delivery: clean-tree local evidence recorded; reviews closed (fresh A/B, final whole-branch, scoped re-review PASS on `a1ae6ce..9652421`); branch merged to `main` as `dd26410` with green CI run `51933113775` including x86_64+aarch64 Miri), plus Phase 0 security hardening (§25). Sections 3–7 describe the M0 baseline; §9 is the M1 addendum, §10 the M2a addendum, §11 the M2b1 addendum, §12 the M2b2 addendum, §13 the M3a addendum, §14 the M3b addendum, §15 the M3c addendum, §16 the M3d addendum (historical), §17 the M3e addendum (historical device/procfs details), §18 the M3f addendum (historical shared-mapping details), §19 the historical M3g registry-pull addendum, §20 the historical M3h1 addendum (AF_UNIX local IPC, snapshot v11, 128 syscalls), §21 the historical M3h2a addendum (host-mediated TCP client, snapshot v12, WASM ABI 6, 128 syscalls), §22 the historical M3h2b addendum (host-mediated UDP datagram client, unified TCP+UDP policy/transport pump, snapshot v13, WASM ABI 7, 128 syscalls), §23 the historical M3h2c addendum (host-mediated TCP server/listener sockets, explicit inbound policy, snapshot v14, WASM ABI 8, 128 syscalls), §24 the historical M3h2d addendum (host-mediated UDP server sockets, explicit inbound UDP policy, snapshot v15, WASM ABI 9, 128 syscalls), §25 Phase 0 hardening, §26 Phase 0.5 guardrails, §27 Phase 1 performance optimization, §28 the M4a comparative gap study, §29 the historical M4a1 addendum (content-addressed image cache, cached-image run, doctor/typed errors, 131 syscalls including `flock`/`statfs`/`fstatfs`, snapshot v15, WASM ABI 9), §30 the historical M4a2 addendum (bounded template-capable defaults, deterministic PTY/devpts/termios + host-attached sessions, durable CLI `shell` detach/attach, WASM ABI 10 + TypeScript tty API, MCP session tools, snapshot v17), §31 the historical M4a3 addendum (live `.dinoesnap` artifacts, artifact format 1, CLI snapshot commands, WASM ABI 11 / 82 exports, chunked MCP snapshot transfer, snapshot v17), and §32 the authoritative M4b1 addendum (read-only cached template access across CLI/MCP/TypeScript, 17 MCP tools, shared 500M template step budget, snapshot v17/ABI 11 unchanged), which supersedes the M4b1 gaps while preserving the clean-room/default-deny/determinism boundaries.
**Repository:** `mavec-ai/dinoe` (new) · **License:** Apache-2.0
**Owners:** Mavec

## 1. Intent

Dinoe is a **portable Linux-ABI sandbox engine** in Rust: a gVisor-style user-space kernel
paired with an AArch64 CPU interpreter that compiles to WebAssembly (and runs natively). It is
local-first, deterministic, and permissively licensed (Apache-2.0) so it can be embedded in
products without a GPL kernel or a hypervisor requirement.

**One-line vision:** a real Linux binary runs in a Dinoe sandbox wherever WebAssembly runs,
with no daemon, no account, no guest kernel, and no host filesystem or network access.

M0 was the first complete, tested vertical slice of that engine plus its local CLI and
TypeScript SDK. M1 extends it to real single-task musl userlands (dynamic linker, PIE, rootfs
with symlinks, FP/NEON/LSE, file-backed private mmap and the wider VFS/stat syscall set); see
§9 for the M1 delta and remaining gaps. Dinoe is still deliberately not a full Linux
implementation.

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
- unkernel (real Linux kernel compiled to WASM) carries GPL-2.0 kernel code. That path
  cannot produce an Apache-2.0 engine, so Dinoe is clean-room.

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
- Snapshot blob layout: magic `DINOESNP` (8 bytes) · version `u16` LE (`6` current; M0 used
  `1`, M1 used `3`, M2a used `4`, M2b1/M2b2 used `5`) · FNV-1a 64-bit checksum LE over payload
  · postcard payload of `{ step_limit, state }`. The checksum detects accidental corruption; snapshots are trusted
  embedder artifacts, not authenticated. Restore validates magic/version/checksum (plus
  M2a task/process/address-space/pipe/scheduler/status consistency; see §10.1) and the
  page-count limit before accepting a machine. Snapshot encoding is deterministic, so
  re-snapshotting an unmodified restored machine yields identical bytes.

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
.stdin(..).file(..).dir(..).symlink(..).seed(..).limits(..).max_steps(..).build()?`, then `run()`,
`run_steps(n)`, `fork()`, `snapshot()`, `restore(bytes)`, `replace_stdin(bytes)`, getters
`status()`, `exit_code()`, `stdout()`, `stderr()`, `unsupported_syscalls()`.
`RunResult { status, steps, stdout, stderr, unsupported_syscalls }`,
`RunStatus::{Exited(i32), StepLimit, Fault(Fault), Deadlock}` (M0/M1 signatures extended by M2a).

**CLI (`dinoe run`)** — options must precede guest arguments that start with `-` (use `--`):

```
dinoe run [--stdin TEXT | --stdin-file PATH] [--file GUEST=HOST]... [--env KEY=VALUE]...
          [--seed U64] [--max-steps N] [--max-output-bytes BYTES] [--json]
          PROGRAM [ARGS]...
```

Exit codes: guest exit status (0..255) · `124` step limit · `125` deadlock · `128+signal`
guest fault (SIGILL→132, SIGTRAP→133, SIGBUS→135, SIGSEGV→139) · `1` host/build/IO error ·
`2` clap usage error. Human mode writes guest stdout/stderr bytes verbatim and diagnostics
to stderr. JSON mode writes one object to stdout (`status`, `exitCode`, `steps`, base64
`stdout`/`stderr`, `unsupportedSyscalls`, `fault` or null) and nothing to stderr on
success/fault/deadlock. `status` includes `"deadlock"` since M2a.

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

- Unit/contract tests per crate (M1): `dinoe-abi` (4), `dinoe-mem` (10), `dinoe-elf` (11),
  `dinoe-cpu` (28 interpreter contract tests), `dinoe-kernel` (20 syscall/VFS contract tests).
- `dinoe-core` integration tests (18) run compiled AArch64 ELF fixtures (`hello`, `echo`,
  `exit_code`, `fault`, `abi`, `m1`) and synthetic dynamic/PIE images through the real
  interpreter and kernel, covering syscalls, FP/NEON/LSE, symlinks/stat/getdents, faults,
  step limits, fork independence, snapshot determinism/restore, snapshot corruption, builder
  validation, limits and output caps.
- CLI integration tests (9) + one parser unit test exercise the real binary, including
  `--rootfs` preloading and the committed M1 fixture.
- TypeScript SDK tests (11) load the generated no-import WASM module in Bun and cover the same
  vertical slice including M1 SIMD/FP/atomics/symlinks, fork/replaceStdin, faults, step
  limit, errors and closed handles.
- Guest fixtures are built by `guest/build.sh` (zig cc, AArch64) and committed;
  `guest/programs/abi.c` is the executable M0 ABI specification and `guest/programs/m1.c`
  (compiled without `-mgeneral-regs-only`, with `-mcpu=generic+lse`) covers M1 FP/NEON/LSE,
  auxv and VFS/stat/getdents/file-mmap paths.
- Quality gates: `cargo fmt --all --check`; `cargo clippy --workspace --all-targets -- -D
  warnings`; `cargo clippy -p dinoe-wasm --target wasm32-unknown-unknown -- -D warnings`;
  `cargo test --workspace`; `cargo build -p dinoe-wasm --target wasm32-unknown-unknown
  --release`; `bun run build`, `bun run typecheck`, `bun test`.

## 8. What is left to the builder / roadmap

Ordered after M0, each as its own design + plan:

1. **M1 — Real single-task userlands (done; see §9):** ELF `ET_DYN`/`PT_INTERP`, dynamic
   linker execution, TLS (`TPIDR_EL0`), atomics/exclusives/LSE, scalar FP and AdvSIMD subset,
   symlinks/directory fds/`getdents64`/`stat`/`rename`/`symlinkat`, file-backed private `mmap`,
   rootfs preloading, and the 78-syscall single-task surface. Goal met locally with static and
   dynamic AArch64 musl binaries and Alpine BusyBox PIE applets.
2. **M2a — Guest processes, pipes, signals and `execve` (done; see §10):** process-fork
   `clone`/`wait4`/`exit`, transactional `execve` + single-level shebang, blocking bounded
   pipes, `ppoll`, basic signal delivery/`rt_sigframe`/`rt_sigreturn`, deterministic
   round-robin scheduler and `Deadlock`; real multi-process BusyBox shells run pipelines,
   background jobs, traps and external applets.
3. **M2b1 — Threads, futex, eventfd and epoll (done; see §11):** `CLONE_THREAD`/shared VM
   threads, thread-aware signals/exit/wait/exec, `futex`, `eventfd2`, `epoll_create1`/
   `epoll_ctl`/`epoll_pwait`/`epoll_pwait2`, snapshot v5. Verified with real musl pthread,
   eventfd and epoll programs.
4. **M2b2 — Control protocol (done; see §12):** daemonless named persistent sandboxes,
   CLI `create/exec/fork/snap/ls/rm` plus `mcp`, SDK control-plane parity
   (`@mavec/dinoe/control`, WASM ABI v2), dual-era MCP stdio server, validated filesystem
   image format. Verified with CLI/SDK shared-store interop and MCP contract tests.
5. **M3 — Capabilities & images (in slices):**
   - **M3a — Inode metadata and hard links (done; see §13):** inode-table `MemFs`, stored
     mode/uid/gid/atime/mtime/ctime + `linkat`, `chmod`/`chown`/`utimensat`/`fchmodat2`,
     creation modes + `umask`, real inode numbers/link counts, `DINOEFS` v2 with v1 decode,
     snapshot v6. Verified with the metadata/hardlink guest fixture across CLI/store/MCP/SDK.
   - **M3b — Local OCI image layout import (done; see §14):** bounded local OCI layout
     selection/validation for `linux/arm64`, descriptor size/SHA-256 and layer DiffID
     verification, tar/gzip/zstd layers, whiteouts, metadata/symlinks/hard links, CLI
     `create --oci [--oci-ref]`, WASM ABI v3 `FilesystemImage.applyOciLayer` and
     `LocalSandboxStore` OCI parity. Verified with synthetic layouts, CLI↔SDK byte-identical
     images and an Alpine 3.22 `docker save` OCI layout smoke.
   - **M3c — DAC permissions, credentials and setuid/setgid (done; see §15):** enforced
     inode mode/owner DAC, per-thread Linux credentials and `set/get*uid/gid/groups/
     setfs*id`, setuid/setgid exec with transactional credential commit, configurable
     identities across core/CLI/SDK/MCP/store manifest v2, host preload mode preservation,
     snapshot v7 and WASM ABI v4.
   - **M3d — Deterministic timers (done; see §16):** blocking signal-interruptible
     `nanosleep`/`clock_nanosleep`, deterministic CPU clocks, `timerfd_*`, POSIX timers with
     `SI_TIMER` siginfo/overrun/rearm, `getitimer`/`setitimer`, scheduler/CPU expiry
     integration, snapshot v8 and timer limits.
   - **M3e — Synthetic procfs and device nodes (done; see §17):** synthetic read-only `/proc`
     (global/per-process/per-thread entries, magic links, maps from tracked VM regions),
     first-class char device nodes (`/dev/{null,zero,full,random,urandom,tty}` + safe defaults),
     `mknodat`, per-process exec/cmdline/environ/comm metadata, AArch64 `fcntl` flag fixes,
     `DINOEFS` v3, snapshot v9, host/OCI/CLI/SDK device parity and WASM ABI 5.
   - **M3f — Shared and write-back mappings (done; see §18):** `MAP_SHARED` regular-file
     mappings backed by stable inode ids, anonymous shared and `/dev/zero` objects,
     deterministic per-instruction/syscall reconciliation across mappings/fork, `msync`
     flags/alignment/VMA-gap validation (114 syscalls), shared `/proc/maps` `s` markers,
     detached-last-link preservation, snapshot v10 shared-page/backend validation, and
     fixture/SDK/Alpine shared-mapping verification.
   - **M3g — Host-mediated registry OCI pull and network policy (done; see §19):**
     bounded OCI/Docker reference parser, explicit exact-host policy for registry/token/
     redirect targets, HTTPS with opt-in loopback HTTP, anonymous Bearer challenge/token
     exchange, manual redirects with cross-origin Authorization stripping, bounded
     digest/size/Content-Type/body/header/token verification, shared bounded importer with
     M3b, CLI `create --oci-image`/`--registry-allow...`, TypeScript
     `LocalSandboxStore.create({ ociImage, registryPolicy })`, optional `ureq` rustls
     transport, real Docker Hub Alpine 3.22 byte-identical smoke and independent review.
   - **M3h1 — Deterministic AF_UNIX sockets and local IPC (done; see §20):** guest-visible
     `AF_UNIX` stream/datagram/seqpacket sockets and `socketpair`, pathname/abstract/autobind
     addresses, `MemFs` socket nodes, listen/accept/connect, bounded queues/backlogs/headers,
     poll/epoll readiness, blocking/signal wakeups, shutdown/SIGPIPE/ECONNRESET, peercred
     options, descriptor/fork integration, snapshot v11 validation, guest fixture and real
     Linux/Alpine differential verification. No host network or host socket/file access.
   - **M3h2a — Host-mediated TCP client, network policy and transport pump (done; see §21):**
     `AF_INET`/`AF_INET6` `SOCK_STREAM` TCP client-only state machine, explicit default-deny
     exact literal IP+port policy (kernel + transport double-check), bounded 64 KiB buffers
     and request/completion codec, `NetworkTransport`/native `TcpTransport`/`NetworkPump`,
     CLI `--net-allow`/connect timeout, WASM ABI 6 explicit pump exports with zero imports,
     TypeScript `allowTcp`/`TcpTransport`/async pumped run, virtual socket timeouts,
     snapshot v12 rejecting live network state, TCP/deny fixtures and real Linux/Alpine
     differential verification. No raw host passthrough; UDP/server/DNS deferred.
   - **M3h2b — Host-mediated UDP client, unified TCP+UDP policy and transports (done; see §22):**
     `AF_INET`/`AF_INET6` `SOCK_DGRAM` UDP client-only state machine, shared default-deny
     exact literal IP+port+protocol policy (combined max 64), bounded 32-datagram/64 KiB
     queues, max payload 65507/65527, zero-length/peek/trunc/readv/writev semantics,
     `UdpOpen`/`UdpSend`/`UdpRecv`/`UdpClose` codec/ABI 7, native `UdpTransport` +
     `HostTransport` and CLI `--net-allow-udp`, TypeScript `allowUdp`/`DatagramTransport`/
     `UdpTransport` pump, snapshot v13 rejecting live UDP state, UDP fixtures/default-deny
     and real Linux/Alpine root+uid65534 differential verification.
  - **M3h2c — Host-mediated TCP server/listener sockets and explicit inbound policy
     (done; see §23):** guest-visible `AF_INET`/`AF_INET6` `SOCK_STREAM`
     `bind`/`listen`/`accept`/`accept4` with exact concrete literal local endpoints,
     default-deny exact literal inbound policy (combined max 64 rules with outbound
     TCP/UDP), bounded deterministic backlog/accept queue with standing `TcpAccept`/
     preallocated child ids, `TcpListen`/`TcpAccept` codec ops and `AddrInUse` error,
     native/CLI/TS/WASM inbound configuration (WASM ABI 8, 72 exports, 0 imports),
     snapshot v14 live-state rejection, and Linux/Alpine root+uid65534 differential
     fixtures. At M3h2c UDP server sockets remained `EOPNOTSUPP`.
   - **M3h2d — Host-mediated UDP server sockets and explicit inbound UDP policy
     (done; see §24):** guest-visible `AF_INET`/`AF_INET6` `SOCK_DGRAM` `bind` to exact
     concrete literal local endpoints, default-deny exact canonical literal inbound UDP
     policy (combined max 64 rules with outbound TCP/UDP and inbound TCP), blocking
     `UdpBind`/op 12 completion tags 21/22 with synchronous host `EADDRINUSE`/
     `EADDRNOTAVAIL`, bounded arbitrary-source receive and FIFO learned-peer replies
     (kernel 64, host 128), native/CLI/TS/WASM configuration (WASM ABI 9, 73 exports,
     0 imports), snapshot v15 live-state rejection, and Linux/Alpine root+uid65534
     differential fixtures. UDP `listen`/`accept` remain `EOPNOTSUPP`.
  - **Future networking and capabilities (later):** UDP `listen`/`accept` if ever added,
     DNS/hostname policy, raw/ICMP sockets or further transports (no raw host passthrough);
     each remaining slice gets its own design/plan.
6. **M4 — Platform:** CLI/TS/WASM/MCP live-machine snapshot artifacts (`.dinoesnap`)
   delivered in 0.20.0 (M4a3; artifact format 1, snapshot v17, WASM ABI 11; see §31) and
   read-only cached-template access delivered in 0.21.0 (M4b1; CLI `create --image`,
   MCP `image_ls`/cached create, TS `LocalImageCache`/cached create, shared 500M
   template budget; see §32), daemon/remote
   backend abstraction, optional KVM/HVF native backends via the same `CpuState`/kernel
   seam, x86-64 evaluation, browser demo page, fuzzing/differential testing against Linux.
7. **Hardening:** fuzz ELF loader, syscall paths, interpreter decoder; differential tests vs
   real Linux for covered syscalls; wall-clock eager cancellation; resource accounting
   (file count, task count); independent security review.

Open questions for M2+: which guest ISA to deepen first given x86-64 container gravity; how
snapshots become portable artifacts across native and WASM widths (`usize` fields in postcard
are varint-encoded; keep limits well below 4 GiB); and how to bound wall-clock execution of
guest loops without breaking determinism.

## 9. M1 addendum — single-task real userlands (implemented)

M1's goal is to run real AArch64 musl userlands in the same deterministic, single-task,
no-import-WASM engine. It deliberately stops short of guest processes/signals, which move to
M2. This addendum supersedes M0 statements where they differ.

### 9.1 Delivered

- **CPU (`dinoe-cpu`)** — beyond the M0 integer subset:
  - Atomics: `LDAR`/`STLR`, exclusives (`LDXR`/`LDAXR`/`STXR`/`STLXR`, pair forms),
    `CAS`/`CASA`/`CASAL`/`CASL`, LSE RMW (`LDADD`/`LDCLR`/`LDEOR`/`LDSET`/`LDSMAX`/`LDSMIN`/
    `LDUMAX`/`LDUMIN`/`SWP` with A/R/AL orderings), `DMB`/`DSB`/`ISB`/`CLREX`. The original
    M1 single-task assumption ("exclusives always succeed") was superseded by real guest
    threads and the Phase 0 audit fix: each `CpuState` has a local exclusive reservation
    invalidated by memory mutations (write/map/protect/unmap generation), `CLREX`, syscall
    boundaries, scheduler switches and fork clone clearing; stale `STXR` writes status 1
    without modifying memory. Pair W/X exclusives decode correctly; unimplemented CASP forms
    trap as `SIGILL`. Orderings remain sequentially consistent no-ops.
  - Scalar FP: binary32/64 add/sub/mul/div, fused multiply-add family (evaluated non-fused),
    compare/select, neg/abs/sqrt/floor, FP↔integer conversions in both GPR and FP-register
    forms (`FCVTZS`/`FCVTZU`/`SCVTF`/`UCVTF` scalar and vector), single↔double conversion,
    FMOV GPR/lane/scalar moves and immediates.
  - AdvSIMD (NEON) integer subset: Q/D/S/H/B loads/stores, literal and pair forms; structured
    `LD1`/`ST1`/`LD2`/`ST2`/`LD3`/`ST3`/`LD4`/`ST4` (multiple and single structures, lane
    moves, `LD1R` replicate, post-index immediate/register); `MOVI`/`MVNI`/`ORR`/`BIC`/`FMOV`
    immediates; `DUP` (general/element); `INS`/`UMOV`/`SMOV` lane moves; vector logical ops;
    `EXT`/`CNT`; `UADDLP`/`UADALP`/`SADDLP`/`SADALP`/`ADDV`/`ADDP`; `XTN`/`UZP`/`ZIP`/`TRN`;
    widening shifts/multiplies; vector add/sub/compare; vector shifts; immediate shifts
    (`SHL`/`SSHR`/`USHR`/`SRSHR`/`URSHR`/`SHRN`/`RSHRN`).
  - System registers: `TPIDR_EL0` (TLS), `NZCV`, `FPCR`, `FPSR`, `DCZID_EL0` (`DZP=1`),
    `CTR_EL0`, `CLIDR_EL0`. `CpuState` now carries the 32 vector registers, FPCR and FPSR;
    snapshot schema version is 3.
  - Documented limits: round-to-nearest only (FPCR modes/FPSR flags stored, not modeled),
    non-fused FMA, host NaN payload propagation, no SVE/SME, PAuth semantics, or privilege
    instructions; unallocated encodings trap. Unimplemented two-source FP forms
    (`FMAX`/`FMIN`/`FMAXNM`/`FMINNM`/`FNMUL`) and SIMD `U=1` shift variants
    (`SLI`/`SQSHRUN`/`SQRSHRUN`) trap rather than mis-executing (Phase 0 audit fix).
- **ELF (`dinoe-elf`)** — `ET_EXEC` and `ET_DYN` loaders; `ET_DYN` accepts a page-aligned
  non-zero bias (`PIE_BASE = 0x2000_0000`, `INTERP_BASE = 0x6000_0000` in core); `PT_INTERP`
  validation and interpreter loading from the guest filesystem; `PT_PHDR` / mapped-phdr
  resolution (`phdr`, `phentsize`, `phnum` in `LoadedElf`); transactional W^X checks preserved.
  `setup_stack` fills `AT_PHDR`, `AT_PHENT`, `AT_PHNUM`, `AT_PAGESZ`, `AT_BASE`, `AT_ENTRY`,
  `AT_PLATFORM` ("aarch64"), `AT_RANDOM` (correct key 25, fixing an M0 constant bug),
  `AT_EXECFN`, UID/GID, `AT_HWCAP`, `AT_CLKTCK`, `AT_SECURE`. The guest dynamic linker
  (`ld-musl`) resolves and maps libraries itself.
- **Kernel/VFS (`dinoe-kernel`)** — 78 asm-generic syscalls (the 27 M0 calls plus: `getcwd`,
  `dup`, `dup3`, `fcntl` flag/F_DUPFD subset, `ioctl` ENOTTY, `mkdirat`, `unlinkat`,
  `ftruncate`, `faccessat`/`faccessat2`, `chdir`/`fchdir`, `fchmod`/`fchmodat`, `fchown`/
  `fchownat`, `getdents64`, `readlinkat`, `newfstatat`, `fstat`, `renameat`/`renameat2`
  (`RENAME_NOREPLACE`), `symlinkat`, `utimensat`, `sendfile`, `clock_nanosleep`,
  `gettimeofday`, `getrlimit`/`setrlimit`/`prlimit64`, `umask`, `prctl`, `getgroups`/
  `setgroups`, `sigaltstack`, `rt_sigaction`, `rt_sigprocmask`, `sched_getaffinity`,
  `sched_yield`, `mlock`/`mlockall`/`madvise`/`membarrier`, credential no-ops, `setfsuid`).
  - `MemFs` now stores `File`, `Dir`, and `Symlink` nodes; `resolve_path` expands symlinks
    inside the tree with a 40-link limit (`ELOOP`), handles `.`/`..` after symlinks, and is
    used by all `*at` path calls with cwd/dirfd semantics. Adding symlinks/dirs is supported
    by the builder, CLI `--rootfs`, and WASM/TS SDK.
  - Directory fds (`FdEntry::Dir`) support `getdents64` (`.`, `..`, sorted children,
    synthetic inodes/d_type), `lseek` rewind, relative `*at` calls, and `fchdir`.
  - `newfstatat`/`fstat`/lstat fill the 128-byte aarch64 `struct stat` with synthetic modes
    (0644/0755/0777), uid/gid 1000, sizes, virtual timestamps, and hash-based inodes.
  - `mmap` adds `MAP_PRIVATE` file-backed mappings by eagerly copying file bytes (bounded by
    page limits) and applying the final protection; `MAP_SHARED` is rejected with `EINVAL`.
  - `Kernel` state adds `cwd` and `umask`; snapshot schema version is 3.
  - Stubs (explicitly documented): no signal delivery; credential setters are no-ops;
    getgroups returns zero supplementary groups; rlimits are synthetic and fixed; umask is
    stored but file modes are synthesized; chmod/chown validate but change nothing.
- **Core/CLI/WASM/SDK (`dinoe-core`, `dinoe-cli`, `dinoe-wasm`, `sdk/typescript`)**:
  - Builder adds `.dir()` and `.symlink()`; dynamic `PT_INTERP` lookup reads the interpreter
    from the preloaded guest filesystem and reports `Error::Interpreter` when missing/invalid.
  - CLI adds `--rootfs DIR` (recursive host copy of files, dirs, symlinks; sorted deterministic
    walk; lexical guest path becomes `argv[0]` when the program is inside rootfs so BusyBox
    applet symlinks dispatch correctly).
  - WASM adds `dinoe_sandbox_add_dir` and `dinoe_sandbox_add_symlink` exports (additive within
    ABI version 1); TS SDK adds `.dir(path)` / `.symlink(path, target)` and one-shot options.
  - New committed fixture `guest/programs/m1.c` → `guest/fixtures/m1.elf`, compiled without
    `-mgeneral-regs-only` and with `-mcpu=generic+lse`, exercises auxv, getdents/stat/
    readlink/symlinkat/mkdir/renameat2/unlinkat, file-backed mmap, vector ALU/compare/branch,
    scalar FP and `LDADDAL`/`SWPAL`/`CASAL` atomics end-to-end.
- **Deviation introduced in M1:** `dup`/`dup3`/`fcntl(F_DUPFD)` copy descriptor state rather
  than sharing the open-file-description offset. Opening a read-only directory now returns a
  directory fd (M0 returned `EISDIR`).
- **Verification (local, not committed):** zig-built static and dynamic musl 1.2.5 hello
  programs (static exits 3 with expected output; dynamic resolved via Alpine's real
  `ld-musl-aarch64.so.1`), and Alpine 3.22 dynamic PIE BusyBox applets (`ls`, `stat`,
  `sha256sum`, `awk`, `sed`, `grep`, `cat`, `id`, `readlink`, `sleep`, `seq`, `wc`, `find`,
  `printf`, `sh` builtins) and static BusyBox applets all run with zero unsupported syscalls.
  These third-party binaries stay out of the repository (BusyBox is GPL-2.0; musl is MIT).

### 9.2 Missing after M1 (delivered in M2a where noted; remainder in M2b/M3+)

- **Delivered in M2a (§10):** process-fork `clone`/`fork`/`execve`/`wait4`/`exit`, scheduling,
  blocking `pipe2` with `dup`/`dup3`/`fcntl` refcounts and `ppoll`/`rt_sigsuspend`, basic
  signal delivery and `rt_sigreturn`, shell fork/exec/pipelines/background jobs/scripts/
  traps, `kill`/`tkill`/`tgkill`, process groups `setpgid`/`getpgid`/`setsid`/`getsid`.
- **Delivered in M2b1 (§11):** guest threads (`CLONE_VM`/`CLONE_THREAD`), `futex`,
  `eventfd2`, `epoll_create1`/`epoll_ctl`/`epoll_pwait`/`epoll_pwait2`, thread-aware
  signals/exit/wait/exec, snapshot v5.
- **Delivered in M2b2 (§12):** daemonless named persistent sandboxes, CLI
  `create/exec/fork/snap/ls/rm` + `mcp`, `@mavec/dinoe/control` `LocalSandboxStore`, WASM
  ABI v2 `FilesystemImage`/export/builder options, dual-era MCP stdio server.
- **Still missing (M3+):** CLI live-machine snapshot artifacts `.dinoesnap`, `pselect6`/
  `select`, timers, shared/write-back mappings, file permission/ownership metadata, hard
  links/`linkat`, `/proc`, real device nodes, `O_PATH`/`O_TMPFILE`, sockets/networking, OCI
  images, glibc dynamic support (unverified), x86-64, KVM/HVF, browser demo, daemon/remote
  backends, wall-clock cancellation.


## 10. M2a addendum — guest processes, pipes, signals and `execve` (implemented, 0.3.0)

M2 was split into M2a (delivered here) and M2b (threads and the control protocol, not
implemented or advertised). M2a keeps every invariant from §§6 and 9: deterministic plain
data, checked guest memory, `#![forbid(unsafe_code)]` engine crates, zero host I/O, bounded
resources. This section is authoritative where it differs from §§6–9.

### 10.1 Delivered

- **ABI (`dinoe-abi`)** — 92 implemented AArch64 asm-generic syscalls (78 + 14):
  `pipe2(59)`, `ppoll(73)`, `kill(129)`, `tkill(130)`, `tgkill(131)`, `rt_sigsuspend(133)`,
  `rt_sigreturn(139)`, `getpgid(155)`, `setpgid(154)`, `getsid(156)`, `setsid(157)`,
  `clone(220)`, `execve(221)`, `wait4(260)`. New errno encodings: `ESRCH=3`, `EINTR=4`,
  `E2BIG=7`, `ENOEXEC=8`, `ECHILD=10`, `EPIPE=32`. `Limits` adds `max_processes=64` and
  `max_pipes=64`. Unknown syscalls, and known syscalls whose handler returns `-ENOSYS` for an
  unsupported shape (for example thread-clone flags), are recorded in the unsupported set.
- **Kernel state (`dinoe-kernel`)** —
  - `active: Process` plus `suspended: BTreeMap<pid, Process>` and a global pipe table;
    `Process` carries pid/ppid/pgid/sid/exit-signal, fd map, CLOEXEC set, cwd, umask, heap
    bounds, `SignalState`, zombie status, optional `BlockReason` and retry/timed-out flags.
  - `ProcessStatus::{Running, Zombie { status }}` with `ExitStatus::{Exited(i32),
    Signaled(u8)}` encoded as `(code & 0xff) << 8` or `signal & 0x7f`.
  - `BlockReason::{Wait4, PipeRead, PipeWrite { pipe, needed }, Poll { watches, deadline,
    old_mask }, SignalSuspend { old_mask }}`. A blocked syscall leaves PC on `svc` and X0
    untouched; core retries it through `take_syscall_retry` without counting another step.
  - Blocked syscalls wake on matching zombie, pipe data/EOF/space/reader-close, `ppoll`
    readiness/deadline, or a deliverable signal. Default-ignored pending signals (such as
    `SIGCHLD`) are cleared and never interrupt blocked syscalls.
  - Descriptors allocate from the lowest free number including 0/1/2; pipe references are
    counted exactly across fork/dup/dup3/F_DUPFD/close/fd replacement/exit/exec. `O_CLOEXEC`
    and `FD_CLOEXEC` are tracked and closed only by a successful `execve`; `F_GETFL` reports
    pipe read/write access and `O_NONBLOCK`; `fstat` presents pipes as FIFOs.
  - Pipes hold at most 64 KiB and 64 live pipes exist by default (`ENFILE`); reads/writes
    block unless `O_NONBLOCK` (`EAGAIN`); EOF when all writers close; `EPIPE` plus queued
    `SIGPIPE` when all readers close; writes <=4096 bytes reserve enough free space to make
    progress atomically, writes >4096 bytes may partially fill.
  - `clone` supports only the process-fork shape: low-byte exit signal (0..=64), `stack==0`,
    no thread/vfork flags (those return `ENOSYS` and are recorded). It enforces
    `max_processes` (`EAGAIN`) and the global page budget (`ENOMEM`), clones the fd table with
    pipe refs plus cwd/umask/heap/signal dispositions/mask, and clears child pending signals.
  - `execve` parses path/argv/envp with checked guest memory (`MAX_ARG_STRINGS=4096`,
    `MAX_ARG_BYTES=1 MiB`), resolves paths through cwd/root, validates the target and returns
    an `ExecRequest` with no kernel side effects. Core commits transactionally: a fresh
    bounded image/stack is built before the old address space is replaced; failures leave
    image, fds, cwd, signals and RNG untouched and return `ENOENT`/`EACCES`/`ENOEXEC`/
    `E2BIG`/`ENOMEM`/`ELOOP`/`EFAULT`. Success closes CLOEXEC fds, resets caught handlers to
    default while preserving ignored ones, clears the altstack/pending ignored signals,
    resets heap bounds and installs the new CPU/stack. Single-level `#!` scripts pass the
    interpreter, optional argument as one trimmed string, script path and original arguments
    (minus argv[0]); a missing interpreter is `ENOENT`, a non-ELF interpreter `ENOEXEC`.
  - `wait4` supports pid>0, 0 (same pgid), -1, and pid<-1 (pgid=-pid), `WNOHANG`, blocking
    wakeups, status encoding, 144-byte zeroed `rusage`, `ECHILD` with no matching child, and
    reaps zombies exactly once. `WUNTRACED`/`__WALL`/`__WNOTHREAD` are accepted but there is
    no stopped state. `exit`/`exit_group` store an 8-bit status, close all fds (releasing pipe
    refs), mark a zombie, reparent children to pid 1 and queue the stored clone exit signal
    on the parent; pid 1's exit records `kernel.exit_code`.
  - Signals: `rt_sigaction` (32-byte AArch64 `k_sigaction`, `sigset_t` size 8, SIGKILL/SIGSTOP
    cannot be caught), `rt_sigprocmask` (block/unblock/setmask with unblockable bits masked
    off), `sigaltstack` (24-byte layout, 16-byte aligned sp, minimum 6144, flags validated),
    `kill`/`tkill`/`tgkill` (pid/group/all selectors, sig 0 existence, explicit errors),
    `rt_sigsuspend`, and `rt_sigreturn`. Pending signals are a 64-bit bitmask; delivery picks
    the lowest deliverable signal. Default-fatal and default-ignore tables follow Linux;
    stop signals (`SIGSTOP`/`SIGTSTP`/`SIGTTIN`/`SIGTTOU`) are documented no-ops in M2a.
    A caught signal builds a 4688-byte AArch64 frame at a 16-byte-aligned sp below the current
    (or alt, with `SA_ONSTACK`) stack: `siginfo_t` 128 bytes (`si_signo`, `si_code=SI_USER`),
    `ucontext_t` 4560 bytes with `uc_stack`, `uc_sigmask` at +40, `uc_mcontext` at +176,
    `sigcontext` regs at +8, sp +256, pc +264, pstate +272, reserved +288 holding an
    `fpsimd_context` (magic `0x46508001`, size `0x210`, FPSR/FPCR/vregs) and NZCV bits.
    Handler registers are x0=sig, x1=&siginfo, x2=&ucontext, x30=sa_restorer, sp=frame,
    pc=handler; the mask gains the handler mask and signal bit unless `SA_NODEFER`;
    `SA_RESETHAND` resets to default. `rt_sigreturn` validates/restores x0..x30/sp/pc/NZCV,
    FP/SIMD state and the saved mask; malformed frames terminate with SIGSEGV. If a task was
    blocked, delivery first advances past `svc` with X0=`-EINTR` and clears its blocked/retry
    state before building the frame. Synchronous CPU faults are delivered to an installed,
    unmasked handler (PC reset to the faulting instruction) or forced fatal, so a child keeps
    its existing task/zombie invariants (`SIGILL=4`, `SIGTRAP=5`, `SIGBUS=7`, `SIGSEGV=11`).
  - `ppoll` accepts up to 1024 `pollfd`s (8 KiB max), a relative timeout interpreted against
    the virtual monotonic clock, and a temporary signal mask (`sigsetsize=8`). Readiness covers
    pipes, stdin, captured stdout/stderr budgets, files, and directories. If a pending signal
    becomes deliverable under the temporary mask, the call returns `EINTR` immediately;
    otherwise the temporary mask is applied while blocked and restored on wake, timeout or
    signal delivery; timeout retries return 0 with revents cleared. When every task is blocked,
    the scheduler advances the virtual clock to the earliest pending `ppoll` deadline.
- **Core (`dinoe-core`)** —
  - `Task { pid, asid, cpu }`, `address_spaces: BTreeMap<asid, GuestMemory>` with a separate
    address space per process (ready for future shared spaces), `next_asid`, persistent
    `SchedulerState { current_pid, quantum_used }`, and `SCHED_QUANTUM=1024`. Round-robin
    selection is by ascending pid after quantum expiry/blocking/exit, with deterministic
    signal delivery before a task's next instruction.
  - `SyscallOutcome::{Completed, Blocked, Fork, Execve, Sigreturn, Exited}` handling: fork
    clones parent CPU/memory into a new task/asid with child X0=0; blocked calls retry
    without a new instruction; exit drops the task/address space while the kernel zombie
    remains; pid 1 exit/fault stop the sandbox. All guest pages across address spaces are
    counted against `max_guest_pages`.
  - `RunStatus::Deadlock`: set when live tasks exist, none is runnable (all blocked or
    zombies), and no deliverable signal or `ppoll` deadline exists. `Display`, CLI human/JSON
    (`"deadlock"`, exit 125), WASM status 3 and TS `RunStatus` are updated. `StepLimit` remains
    resumable and counts retired instructions only.
  - Transactional `execve` uses shared `load_image` with the bounded ELF loaders and checks
    image+stack pages before mapping; failed `execve` rolls back RNG state as well. Shebang
    arguments follow Linux's single-optional-argument rule. The `dinoe-elf` loader gained
    `load_elf_bounded`/`load_elf_dyn_bounded` (`ElfError::ImageTooLarge`) so huge `p_memsz`
    headers are rejected before any page is allocated.
  - Snapshot schema version 4 (M2b1 bumps to 5). `validate_machine` verifies CPU memory, total pages, task pids,
    asid references/next_asid, kernel process count/limits, pid uniqueness/page budget,
    every task ↔ live process bijection (zombies own no task, blocked/retry state or fds),
    ppid existence, descriptor bounds/CLOEXEC subset, pipe references/refcounts/buffer caps,
    blocked-wait pipe existence, `ppoll` watch counts/descriptors/temporary masks, scheduler
    current pid/quantum, and terminal stop/exit-code consistency. Restore normalizes
    a completed pid 1 exit into `RunStatus::Exited`.
  - Builder rejects `max_processes=0`; `SchedulerState`/fork cloning and hidden private
    process/address-space state remain plain serializable data.
- **CLI/WASM/SDK** — CLI exit 125 and human/JSON deadlock reporting; WASM `STATUS_DEADLOCK=3`
  and the additive TS status union `"deadlock"`; CLI rootfs integration test runs `m2a.elf` +
  `exit_code.elf`; WASM/TS tests run the M2a fixture and `deadlock.elf` over the real module.
  The wasm release module is 406,426 bytes with zero imports at M2a.
- **Fixtures/tests** — new committed AArch64 C fixtures: `m2a.elf` (fork/wait4/ECHILD/
  WNOHANG/reparenting/pipes/dup3/ppoll/exec success+failure/EINTR/ignored SIGCHLD/sigsuspend/
  SIGPIPE/SIGTERM/child fault/fault handler), `deadlock.elf`, `pid1_exit.elf`, `shebang.elf`,
  `argv_dump.elf`. Kernel `process_contract.rs` (18 tests), core `process_contract.rs` (6)
  plus 4 validation unit tests, and ELF bounded-loader tests cover every review focus in the
  M2a plan. Current totals: **131 Rust tests** (4 ABI, 10 memory, 12 ELF, 28 CPU, 38 kernel,
  28 core, 11 CLI) and **12 Bun SDK tests**; `cargo clippy` native + wasm clean;
  `cargo fmt --check` clean.
- **Real-userland verification (local, third-party binaries not committed):** Alpine 3.22
  dynamic PIE BusyBox with real `ld-musl-aarch64.so.1` ran shells, pipelines, `read` loops,
  background jobs and `wait`, redirections, `&&`/`||`, functions, command substitution,
  subshells, `exec`, `trap`/SIGUSR1, `sleep`, `seq | head`, `yes | head`, `sort | tr`,
  `cut`, `wc`, `sha256sum`, `awk`, `sed`, `grep`, script `#!` files, e.g.
  `sh -c 'true & wait; echo done'` and
  `sh -c 'echo "x=$(echo sub)"; i=0; while [ $i -lt 3 ]; do echo $i; i=$((i+1)); done'`
  with zero unsupported syscalls. Static BusyBox pipelines/traps/background jobs also run
  with zero unsupported syscalls. A `/dev/null` regular file was manually preloaded into the
  local verification rootfs for shell redirections (device nodes are not modeled).

### 10.2 M2a deviations and explicit limits

- **Threads/control protocol deferred:** one task per process (`pid == tid`); `CLONE_VM`,
  `CLONE_THREAD`, `CLONE_VFORK`, `futex`, `epoll`/`eventfd`/`poll`, named persistent
  sandboxes, CLI control verbs, SDK control parity and the MCP server are not implemented or
  advertised. Process groups/sessions are simplified bookkeeping (no tty/job-control
  permission model; `setsid`/`setpgid` deterministic).
- **Fork/memory:** fork deep-clones memory and fds (no copy-on-write); pids are allocated
  deterministically skipping live ids; the page budget covers all address spaces. Open file
  descriptions are copied per descriptor rather than shared between fork/dup, so regular-file
  offsets are independent copies (pipes are kernel-shared with exact refcounts).
- **Signals:** pending signals coalesce by number (no realtime queued payloads); `siginfo_t`
  only carries `si_signo` and `si_code=SI_USER` (no sender pid/uid or fault `si_addr`);
  `SA_RESTART` is not honored (caught signals return `-EINTR` from blocked syscalls);
  `SA_NOCLDSTOP`/`SA_NOCLDWAIT` are no-ops (children remain zombies); `SS_AUTODISARM` is
  stored but not acted on; handler return requires the `sa_restorer` supplied in
  `k_sigaction`; stop signals are documented no-ops with no stopped status; fault signals
  whose handler is masked/ignored are forced fatal. `rt_sigtimedwait`, `clone3`, `vfork` and
  `pidfd_*` are absent.
- **Clocks/blocking:** `nanosleep`/`clock_nanosleep` advance virtual time atomically rather
  than suspending a task, so they never return `EINTR` and do not advance real time;
  `ppoll` deadlines use the same virtual clock (when all tasks block, time jumps to the
  nearest deadline). `ppoll` is the only readiness syscall; no `epoll`/`eventfd`/`poll`.
- **Exec/pipes:** `execve` supports one `#!` level, resolves interpreters from the guest root
  and does not check mode execute bits; ELF args/env are capped at 1 MiB total/4096 strings;
  `sendfile` involving pipes is rejected; fcntl only implements the documented subset;
  pipe writes >4096 bytes are not atomic; `ppoll` on captured stdout/stderr reports `POLLERR`
  when output budget is full. Device nodes/`/proc` are absent: `/dev/null` preloaded from
  `--rootfs` is an ordinary regular file whose writes stay in MemFs and are discarded.
- **Snapshots:** M2a version 4 rejected M0/M1 blobs (M2b1 bumps to version 5); checksum is FNV-1a (not authentication), and
  snapshots remain trusted host artifacts. `Limits` bounds (pages/processes/pipes/fds/output/
  fs) are enforced at runtime and validated on restore.

### 10.3 Verification

- Local gates at M2a: `cargo fmt --all --check`; `cargo clippy --workspace --all-targets
  -- -D warnings`; `cargo clippy -p dinoe-wasm --target wasm32-unknown-unknown -- -D
  warnings`; `cargo test --workspace` (131 tests); wasm32 release build (406,426 bytes, zero
  imports); SDK script build, `bun run typecheck`, `bun test` (12 tests); release CLI build
  and fixture/rootfs smoke tests; real BusyBox shell battery described in §10.1. CI runs the
  same gates on pushed `main`.


## 11. M2b1 addendum — threads, futex, eventfd and epoll (implemented, 0.4.0)

M2b was split into M2b1 (delivered here) and M2b2 (control protocol, not implemented or
advertised). M2b1 keeps the deterministic plain-data model, checked memory, bounded
resources and `#![forbid(unsafe_code)]` engine crates. This section is authoritative where it
differs from §§6–10. ABI facts were verified from local zig 0.17.1 Linux/musl headers and
man-pages 6.20 (`docs/research/2026-12-23-m2b1-abi-facts.md`).

### 11.1 Delivered

- **ABI (`dinoe-abi`)** — 98 implemented AArch64 asm-generic syscalls (92 + 6):
  `eventfd2(19)`, `epoll_create1(20)`, `epoll_ctl(21)`, `epoll_pwait(22)`, `futex(98)`,
  `epoll_pwait2(441)`; `Errno::TimedOut=110` (`ETIMEDOUT`). `Limits` adds
  `max_threads=256`, `max_eventfds=64`, `max_epolls=64`; builder rejects zero
  `max_processes`/`max_threads`.
- **Kernel process/thread model (`dinoe-kernel`)** —
  - `Process` is now a Linux thread group (TGID) owning `fds`, `cloexec`, `cwd`, `umask`,
    heap bounds, process-wide signal `actions`, `shared_pending`, `exit_signal`, `ppid/pgid/
    sid`, `Running`/`Zombie` status and `leader_exit_status`.
  - `Thread` is a kernel task (TID) with `tgid`, per-thread `SignalState` (private pending,
    blocked mask, altstack), `blocked`, `retry_syscall`, `retry_timed_out`, `futex_woken`
    and `clear_child_tid`. `Kernel` stores `processes: BTreeMap<tgid, Process>`,
    `threads: BTreeMap<tid, Thread>`, `active_tid`, `next_tid`, plus bounded pipe, eventfd
    and epoll tables.
  - `clone` supports process fork (low-byte exit signal, optional 16-byte-aligned stack,
    `CLONE_SETTLS`, `PARENT_SETTID`, `CHILD_SETTID`, `CHILD_CLEARTID`, `DETACHED`) and
    threads (`CLONE_THREAD|CLONE_SIGHAND|CLONE_VM|CLONE_FILES|CLONE_FS`, plus
    `CLONE_SYSVSEM`/`CLONE_DETACHED` no-ops and TLS/SETTID/CLEARTID flags). Threads share
    the process address space, fd table, cwd/umask, heap and signal actions; each gets its
    own TID, blocked mask (inherited), private pending (empty), TLS/stack and cleared
    altstack (`CLONE_VM` rule). `CLONE_SIGHAND` without VM and `CLONE_THREAD` without
    SIGHAND are `EINVAL`; unsupported sharing shapes/flags return `ENOSYS` and are recorded.
    `max_threads` (`EAGAIN`), `max_processes` (`EAGAIN`) and fork page budget (`ENOMEM`) are
    enforced. `PARENT_SETTID` writes the 32-bit TID in parent memory before return;
    `CHILD_SETTID` is written by core into child/shared memory before either side runs;
    pointer faults abort before child creation.
  - `getpid` returns TGID, `gettid` returns TID, `getppid` returns group parent;
    `set_tid_address(ptr)` stores `clear_child_tid` and returns TID. On thread exit/group
    exit/exec sibling teardown the kernel writes 0 to `clear_child_tid` (32-bit) and wakes
    one futex waiter on that address; invalid addresses are ignored at exit.
  - `exit` removes only the calling thread (recording `leader_exit_status` if it was the
    leader); the process becomes a zombie only when the last thread exits, using the
    leader's recorded status if present. `exit_group` and fatal signals terminate every
    thread in the group, release group fds/object refs, reparent children, queue the group
    exit signal to the parent and record pid 1's exit code. `wait4` operates on process
    groups (any thread in a group may wait; threads are not waitable); `__WNOTHREAD` is
    accepted as a no-op and clone exit-signal filtering is simplified.
  - `execve` success from any thread kills all siblings, clears their tid words, closes
    CLOEXEC fds, resets caught handlers/altstack, preserves blocked mask, resets heap and
    makes the caller TID == TGID (core rekeys the task/scheduler when a non-leader execs).
    Failure remains fully transactional (image/fds/signals/RNG unchanged).
  - Signals: dispositions and process-directed pending are process-wide; masks, private
    pending and altstacks are per-thread. `kill` targets process groups (shared pending),
    `tkill`/`tgkill` target one live thread (private pending); default-ignored signals
    (including default `SIGCHLD`) are discarded on generation. Delivery picks the lowest
    deliverable signal for a thread (private first, then shared), clears it, and either
    ignores, terminates the whole group (default fatal/SIGKILL) or installs the AArch64
    `rt_sigframe` on that thread (restoring temporary `ppoll`/`epoll`/`sigsuspend` masks
    before the frame). Blocked syscalls interrupted by a caught signal advance past `svc`
    with X0=`-EINTR` before the handler. Fault signals deliver to the faulting thread if a
    handler is installed and unmasked, otherwise force-terminate the group.
  - `futex`: `FUTEX_WAIT`, `FUTEX_WAKE`, `FUTEX_WAIT_BITSET`, `FUTEX_WAKE_BITSET`,
    `FUTEX_REQUEUE`, `FUTEX_CMP_REQUEUE`; 4-byte alignment, checked 32-bit word compare,
    per-address-space key `(tgid, uaddr)` (private/shared flag accepted), deterministic TID
    wake order, bitset intersection, requeue key moves with writable `uaddr2` and 32-bit
    `val2`, relative WAIT timeout and absolute WAIT_BITSET timeout (monotonic or
    `FUTEX_CLOCK_REALTIME`; realtime is rejected with `ENOSYS` for plain WAIT/other ops),
    virtual-clock deadlines, `EAGAIN`/`ETIMEDOUT`/`EINTR`/`EFAULT`/`EACCES`/`EINVAL`, and
    `ENOSYS` recorded for PI/WAKE_OP/FD/unsupported ops. Wake returns 0 without rechecking
    the word; timeout returns `ETIMEDOUT`; signal interruption returns `EINTR`.
  - `eventfd2`: flags `EFD_CLOEXEC|EFD_NONBLOCK|EFD_SEMAPHORE`; 64-bit counter max
    `u64::MAX-1`; read/write require count >= 8 and transfer 8 bytes; semaphore reads return
    1 and decrement; overflow blocks or `EAGAIN`; zero write allowed; nonblocking status is
    shared on the object across dup/fork; refcounts across dup/fork/close/exec/epoll
    interests/blocked waits; object removed at zero refs; poll readiness `POLLIN` counter>0 /
    `POLLOUT` writable>=1; synthetic anon fstat; `lseek` `ESPIPE`. Blocked eventfd/pipe/epoll
    waits pin the referenced object until wake/interrupt/exit, so closing the last descriptor
    from another thread cannot remove an object a waiter still references.
  - `epoll`: `epoll_create1` (O_CLOEXEC only), `epoll_ctl` ADD/MOD/DEL with Linux error
    cases (event struct copied/validated before ADD/MOD target checks; DEL/MOD of
    unregistered regular files or nested epolls return `ENOENT`), AArch64 16-byte
    `epoll_event` layout (`events u32` at +0, zero padding, `data u64` at +8), ADD targets
    pipes/stdio/eventfd (regular files/dirs `EPERM`, nested epoll `ENOSYS`), level/edge/
    one-shot notification, deterministic round-robin ready delivery via `last_fd`,
    `EPOLLEXCLUSIVE` validation/no-op, `EPOLLWAKEUP` ignored, `EPOLLERR`/`EPOLLHUP` always
    reported, `EPOLLRDHUP` on HUP when requested, interest reference counting and cleanup.
    `epoll_pwait` (ms timeout) and `epoll_pwait2` (relative timespec) support temporary signal
    masks, virtual deadlines, `EINTR`, `EFAULT` without consuming/disarming events,
    `maxevents` validation, and bounded writes (<= interests * 16 bytes). `ppoll` on an
    epoll descriptor and scheduler wakeups use the mutable edge-state refresh
    (`epoll_has_ready`) so stale `last_ready` bits clear even outside `epoll_wait`.
- **Core (`dinoe-core`)** — `Task { tid, asid, cpu }`, scheduler `current_tid`; threads share
  an `asid`/address space, fork clones to a new `asid`; `materialize_clone` applies child
  stack/TLS/x0=0 and deferred `CHILD_SETTID`; `retire_missing_tasks` reconciles kernel
  thread removal (thread exit, group termination, exec siblings); non-leader exec rekeys
  task/scheduler to TGID; signals/faults deliver per TID; a woken pending syscall retry is
  completed before delivering a new signal so handlers never start at an unfinished `svc`;
  deadlock detection includes futex/epoll/eventfd waiters and virtual deadlines. Snapshot
  schema version 5 validates tasks ↔ live threads bijection, one address space per thread
  group (and no address space shared across process groups), process/thread limits, leader
  exit state, ppid existence/liveness, pipe/eventfd/epoll object refcounts including
  epoll-interest and blocked-wait pins, epoll interest fd range/masks/exclusive/armed state/
  cursor, blocked wait descriptors/futex keys/masks, retry-flag consistency, and scheduler/
  stop consistency.
- **Fixtures/tests** — new committed fixtures `m2b1.elf` (raw clone thread, TLS, shared
  memory, clear-tid futex join, thread-directed signal + EINTR + handler, eventfd, epoll),
  `thread_exec.elf` (non-leader execve rekey), `retry_signal.elf` (woken ppoll timeout
  completed before pending signal delivery), `mmap_budget.elf` (global page budget across
  fork), `close_blocked.elf` (close-while-blocked eventfd/epoll/pipe snapshot states),
  `futex_deadlock.elf`, `epoll_deadlock.elf`, `eventfd_deadlock.elf`. Kernel
  `thread_event_contract.rs` (13 tests), core `thread_event_contract.rs` (6 tests), core
  validation unit tests (8), CLI (12 total), Bun SDK (13 total). Current totals: **155 Rust
  tests** (4 ABI, 10 memory, 12 ELF, 28 CPU, 51 kernel, 38 core, 12 CLI) and **13 Bun SDK
  tests**; native+wasm clippy and fmt clean; wasm release module 512,332 bytes with zero
  imports.
- **Real-userland verification (local, third-party binaries not committed):** static and
  dynamic musl pthread programs (create/join, normal/recursive mutex, condvar wait/broadcast/
  timedwait, `pthread_once`, TLS, detached threads, `pthread_kill`/signal handlers,
  `epoll_pwait` with temporary sigmask/EINTR), eventfd/epoll programs (semaphore, nonblock,
  level/edge/oneshot, EFAULT), and Alpine BusyBox multi-process shell battery all run with
  zero unsupported syscalls on exercised paths. Dynamic binaries used the real Alpine
  `ld-musl-aarch64.so.1`.

### 11.2 M2b1 deviations and explicit limits

- **Threads/clone:** thread creation requires `CLONE_THREAD|CLONE_SIGHAND|CLONE_VM|
  CLONE_FILES|CLONE_FS`; sharing flags without `CLONE_THREAD` return `ENOSYS` (recorded).
  `clone3`, `vfork`, `CLONE_VFORK`, `CLONE_PARENT`, `CLONE_PIDFD`, tracing/namespaces are
  unsupported (`ENOSYS`). Threads share the process fd table/cwd/umask (no per-thread
  separate tables); `CLONE_SYSVSEM`/`CLONE_DETACHED` are no-ops. `CLONE_CHILD_CLEARTID`
  ignores invalid addresses at exit. `wait4` treats `__WNOTHREAD` as a no-op and does not
  distinguish clone exit signals. `execve` from a non-leader rekeys to TGID (matching the
  final Linux thread-group leader state). Positive PID arguments to `kill`, `setpgid`,
  `getpgid`, `getsid`, `prlimit64` and `sched_getaffinity` also accept a live non-leader TID
  and resolve it to its thread group (a simplification compared with Linux's process-ID
  lookup).
- **Futex:** PI futexes, WAKE_OP, FUTEX_FD, robust-list owner-death cleanup are absent
  (`ENOSYS` for futex ops; `set_robust_list` only checks `len == 24` and ignores the head
  pointer). `FUTEX_CLOCK_REALTIME` is accepted only with WAIT_BITSET; plain WAIT with it
  returns `ENOSYS` and is recorded. Shared futexes across processes are moot because
  `MAP_SHARED` is rejected; all futexes use `(tgid, uaddr)` keys. `FUTEX_REQUEUE` returns
  woken+requeued (kernel API semantics; man page inconsistency noted in research) and
  validates writable `uaddr2`. Requeue to the same address is a no-op.
- **Eventfd/epoll:** no KAIO overflow state; eventfd `readv`/`writev` do not combine
  multiple iovecs; fstat is synthetic. Epoll nested instances return `ENOSYS`; interests are
  keyed by fd number per instance and held until DEL/close (close/reopen-same-fd edge
  semantics simplified); only IN/OUT/ERR/HUP/RDHUP are produced (PRI/RDNORM/RDBAND/WRNORM/
  WRBAND/MSG accepted); `EPOLLEXCLUSIVE` is validated but a no-op for single-wake behavior;
  `EPOLLWAKEUP` ignored; ready interests rotate deterministically. Edge-triggered readiness
  is sampled by scans (current bits vs `last_ready`), so transitions that both appear and
  clear between scans can be missed; `ppoll` on an epoll descriptor and scheduler wakeups
  refresh stale edge bits. Blocked waits pin the referenced pipe/eventfd/epoll object
  (counted in reader/writer/ref counts) so closing the last descriptor keeps it alive until
  wakeup; blocked syscalls retry by descriptor number, so closing or reusing that fd from
  another thread yields `EBADF` or acts on the reused descriptor rather than completing on
  the original open file description as Linux would. `pselect6`/`select`/timers are not
  implemented.
- **Clocks/blocking:** `nanosleep`/`clock_nanosleep` still advance virtual time atomically
  rather than blocking/yielding, so they are not signal-interruptible and do not let sibling
  threads run during a sleep. `ppoll`/`epoll`/`futex` deadlines use the virtual clock; when
  all tasks block, time jumps to the nearest deadline. A woken `ppoll`/`epoll_pwait` re-reads
  its guest pollfd array/timespec and recomputes any relative deadline on retry, so another
  task advancing the clock first can shift the deadline and watch-array changes are observed
  on retry. Default-ignored signals are discarded on generation. M2a signal limits
  (`SA_RESTART`, limited `siginfo`, stop no-ops, etc.) and M1/M2a descriptor/VFS/device
  limits remain.
- **Snapshots:** version 5 rejects M2a (v4) and earlier blobs; FNV-1a checksum is not
  authentication; snapshots remain trusted host artifacts.

### 11.3 Verification

- Local gates at M2b1: `cargo fmt --all --check`; `cargo clippy --workspace --all-targets
  -- -D warnings`; `cargo clippy -p dinoe-wasm --target wasm32-unknown-unknown -- -D
  warnings`; `cargo test --workspace` (155 tests); wasm32 release build (512,332 bytes, zero
  imports); SDK script build, `bun run typecheck`, `bun test` (13 tests); release CLI build
  and fixture/rootfs smoke tests; real musl pthread/eventfd/epoll and BusyBox shell battery
  described in §11.1. CI runs the same gates on pushed `main`.


## 12. M2b2 addendum — named sandboxes, control plane, SDK parity and MCP (implemented, 0.5.0)

M2b2 delivers the control protocol defined in the roadmap without adding guest syscalls or
changing snapshot version 5. Design decisions and verified protocol facts are recorded in
`docs/research/2026-12-24-m2b2-control-plane.md`; this section is authoritative where it
extends earlier sections.

### 12.1 Delivered

- **Core filesystem image (`dinoe-core`)** — `FilesystemImage` wraps a validated guest
  `MemFs` with `add_file`/`add_dir`/`add_symlink`/`read_file`/`validate`/`encode`/`decode`,
  `entry_count`/`total_bytes`. Wire format: magic `DINOEFS\0`, version `u16` LE = 1,
  FNV-1a-64 checksum of payload, then sorted length-prefixed directories/files/symlinks
  (paths canonical absolute UTF-8, <= `PATH_MAX`, duplicate-free; UTF-8 targets <=
  `PATH_MAX`). Decode is bounded before allocation (`MAX_ENCODED_FILESYSTEM_BYTES = 64 MiB`,
  structural entry cap 65,536, count/length checks against remaining bytes), rejects
  bad magic/version/checksum/truncation/trailing bytes/non-canonical or duplicate paths, and
  never panics. `FilesystemImage::validate` enforces `max_fs_bytes`, `max_files`, and
  (newly) `max_file_bytes`. `SandboxBuilder::filesystem_image` preloads an image (extra
  `file`/`dir`/`symlink` preloads overlay it) and `Sandbox::filesystem_image` exports the
  current guest filesystem. Builder build now rejects oversized preloaded files
  (`max_file_bytes`) as well as total/entry limits.
- **WASM ABI v2 + engine SDK additions (`dinoe-wasm`, `@mavec/dinoe`)** — ABI version bumped
  to 2 (additive exports): `dinoe_fsimage_new/load/add_file/add_dir/add_symlink/file_len/
  file_copy/validate/encoded_len/encoded_copy`; `dinoe_sandbox_set_filesystem/
  set_program_name/add_env/set_seed(lo,hi)/set_max_output_bytes/filesystem_len/
  filesystem_copy`. Handles are phase-checked and closed through the existing close export.
  TypeScript SDK adds browser-safe `FilesystemImage`, `DEFAULT_LIMITS`/`DEFAULT_SEED`,
  builder `.programName/.env/.envs/.seed/.filesystemImage/.maxOutputBytes`, and
  `Sandbox.filesystemImage()`. All new exports validate pointers/handles and report errors
  through existing error slots; zero WASM imports remain.
- **Control plane (`dinoe-control`)** — native `#![forbid(unsafe_code)]` crate owning:
  - **Names:** lowercase ASCII `[a-z0-9][a-z0-9_-]{0,63}` for sandboxes/snapshots (safe path
    components on case-insensitive filesystems, no traversal).
  - **Store layout:** `<store>/sandboxes/<name>/{meta.json, fs.dinoefs,
    snapshots/<snap>.dinoefs}`; `meta.json` is exact JSON
    `{"format":1,"name":"...","seed":"<u64 decimal>"}` (strict parse: format/name/seed/unknown
    fields/leading zeros rejected; seed string preserves u64 across JS). Default store root
    resolution: `--store`, `$DINOE_STORE`, `$XDG_STATE_HOME/dinoe`, `$HOME/.local/state/dinoe`.
  - **Atomic persistence:** temp file/dir + rename for updates/create; write-temp + hard-link
    for exclusive snapshot creation; dot-prefixed temp entries ignored by `ls`; symlinked
    sandbox/manifest/image/snapshot entries and symlinked `sandboxes/` or `snapshots/`
    directories rejected as corrupt rather than followed; bounded reads (`meta.json` 64 KiB,
    image/snapshot 64 MiB) and no panics on corrupt data.
  - **Host preloads:** `collect_rootfs`/`build_image` recursively collect regular files,
    directories and verbatim symlinks (never following symlinks), rejecting non-regular host
    entries, invalid UTF-8 names/targets, paths/targets > 4096, depth > 256, and enforcing
    default `max_files`/`max_file_bytes`/`max_fs_bytes` before/during reads (bounded
    `Read::take`). Extra files may replace rootfs files; extra symlinks reject existing
    paths.
  - **Operations:** `create` (validated image + seed), `exec` (loads/validates image,
    resolves guest program via `read_file` with symlink expansion and regular-file check,
    builds a fresh `Sandbox` with stored seed or per-call override, args/env/stdin/limits,
    runs, exports/validates/encodes the resulting filesystem, atomically replaces
    `fs.dinoefs`; host/build errors leave state unchanged, terminal guest statuses including
    fault/step-limit/deadlock persist writes), `snap`, `fork` (current or snapshot; snapshots
    not copied), `info`/`snapshots`, `ls` (sorted), `rm` (recursive).
- **CLI (`dinoe-cli`)** — global `--store`; verbs `create` (`--rootfs`, `--file`, `--dir`,
  `--symlink`, `--seed`, `--json`), `exec` (stdin/stdin-file, env, per-call seed, max-steps,
  max-output-bytes, json, guest program path + args), `snap` (create or `--list` + json),
  `fork` (current/`--snapshot`), `ls` (`--json`), `rm` (`--json`), and `mcp`. Mutating verbs
  are silent on success in human mode; `exec` reuses `run` human/JSON reporting and shell
  exit codes (guest status, 124 step limit, 125 deadlock, 128+signal fault); host errors
  print `dinoe: <message>` and exit 1; clap usage errors exit 2. `run` shares bounded
  rootfs collection from `dinoe-control` and bounded `--file` loading with `create` in the CLI.
- **TypeScript control-plane parity (`@mavec/dinoe/control`)** — Bun/Node `LocalSandboxStore`
  over `node:fs/promises` with `create`, `exec`, `snap`, `fork`, `snapshots`, `ls`, `rm`
  using the identical store layout/manifest/image bytes and semantics as Rust:
  bounded rootfs collection/size checks, strict manifest/image validation, atomic
  temp+rename/hard-link updates, guest path resolution via WASM `FilesystemImage`, persistent
  filesystem writes after any terminal guest result, typed `DinoeError` for host/config
  errors, and guest results as `RunResult` data. The browser-safe engine entry imports no
  Node modules; the control module is a separate package export (`"./control"`).
- **MCP server (`dinoe-mcp`)** — `#![forbid(unsafe_code)]` dual-era JSON-RPC 2.0 stdio server
  over `SandboxStore`; CLI `dinoe mcp` runs it against `--store`/env/default store.
  - Legacy era: `initialize` (`protocolVersion`, `capabilities`, `clientInfo`) negotiates
    `2025-11-25`/`2025-06-18` (other requested versions negotiate to `2025-11-25`),
    `notifications/initialized` enables legacy operation, legacy `ping`, `tools/list`,
    `tools/call`; results omit `resultType`/`ttlMs`/`cacheScope`.
  - Modern era `2026-07-28`: stateless per-request `_meta` with
    `io.modelcontextprotocol/protocolVersion` and `.../clientCapabilities` (optional
    `clientInfo`); `server/discover` advertises `supportedVersions: ["2026-07-28"]`,
    capabilities, serverInfo, instructions, `ttlMs: 60000`, `cacheScope: "public"`; every
    result includes `resultType: "complete"` and `_meta.io.modelcontextprotocol/serverInfo`;
    `tools/list` is deterministic with `ttlMs`/`cacheScope`; unsupported versions return
    JSON-RPC `-32022` with `data.supported`/`data.requested`; missing/invalid required
    `_meta` returns `-32602`; legacy requests carrying non-reserved `_meta` (for example
    `progressToken` or custom keys) are still classified legacy, while reserved
    `io.modelcontextprotocol/*` keys classify a request as modern.
  - Tools (fixed deterministic order): `sandbox_create` (inline files UTF-8/base64, dirs,
    symlinks, seed; no host paths), `sandbox_exec` (args/env/stdin/seed/maxSteps/
    maxOutputBytes; structured result includes sandbox name, status, exitCode, steps,
    base64 stdout/stderr, unsupportedSyscalls, fault), `sandbox_fork`, `sandbox_ls`,
    `sandbox_rm`, `sandbox_snap`. Successful results include JSON text content plus
    `structuredContent`; tool input/business errors are `isError: true` content results;
    unknown tools/methods and malformed params are JSON-RPC errors (`-32602`/`-32601`);
    parse errors `-32700` with null id; notifications produce no response; newline-delimited
    stdout carries only MCP messages (32 MiB line cap, oversize lines consume to newline and
    return parse error); EOF exits cleanly. `sandbox_create` pre-validates total inline
    entries against `max_files` (4,096) and per-file/total bytes against
    `max_file_bytes`/`max_fs_bytes` before building an image; `sandbox_exec` imposes hard
    ceilings of 10,000,000 `maxSteps` and 16 MiB `maxOutputBytes` (also in the tool schema),
    returning `isError: true` above them so model-supplied arguments cannot bypass default
    resource bounds.
- **Fixtures/tests** — new fixture `persist.elf` (binary counter in `/tmp/count`, optional
  `spin`/`fault` modes after writing to test persistence on abnormal stops). New tests:
  core `fsimage_contract.rs` (4), WASM/TS SDK ABI v2/seed/browser-safe tests (16 SDK), control
  contract (6), CLI control integration (4 including MCP stdio smoke), MCP contract (6) +
  3 unit tests, TS control tests (6, including committed CLI↔SDK shared-store interop and
  symlinked-directory rejection). Totals: **179 Rust tests** (4 ABI, 10 memory, 12 ELF, 28
  CPU, 52 kernel, 42 core, 16 CLI, 6 control, 9 MCP) and **22 Bun tests** (16 SDK + 6
  control); native+wasm clippy and fmt clean; wasm release module **579,214 bytes** with
  zero imports; version `0.5.0` across workspace and SDK package. CLI and
  `LocalSandboxStore` share the same store (interop exercised in both directions).

### 12.2 M2b2 deviations and explicit limits

- **Persistence model:** named sandboxes persist only a filesystem image plus manifest seed.
  Each `exec` boots a fresh deterministic machine (pid 1, cwd `/`, default umask, virtual
  clock 0, RNG from manifest/override); process/fd/pipe/eventfd/epoll/zombie state and
  clock/RNG position do not persist. `snap`/`fork` are immutable filesystem checkpoints, not
  live process snapshots; CLI `.dinoesnap` live-machine snapshot artifacts remain M4. `exec`
  persists filesystem writes for all terminal guest statuses; host/build failures before
  execution leave the image unchanged.
- **No daemon/concurrency:** no streaming exec/PTY/wall-clock timeout or concurrent mutation
  arbitration. Atomic replacements prevent corruption, but concurrent mutations of the same
  sandbox are last-writer-wins. `snap`/`fork` do not copy snapshots; `snap` requires
  `SNAPSHOT` or `--list`; names are restricted as above.
- **Store trust:** manifests/images are trusted local state; FNV-1a is corruption detection,
  not authentication. Bounded validation rejects malformed JSON/manifests/images, oversized
  data, invalid UTF-8/paths, duplicate entries, and symlinked store entries; symlink races in
  the host filesystem remain outside the trusted-local-store threat model.
- **SDK parity limits:** `LocalSandboxStore` is Bun/Node-only (uses `node:fs/promises`) and
  requires an explicit store directory; the main SDK entry remains browser-safe. SDK
  `maxSteps`/`maxOutputBytes` are `u32`-bounded by WASM ABI v2; rootfs collection mirrors the
  Rust bounds, including strict UTF-8 rejection for host entry names and symlink targets and
  `fsync` of created manifest/image files. Guest symlink expansion that would resolve past
  `PATH_MAX` fails with `ENAMETOOLONG`, so persisted filesystem export always encodes.
- **MCP limits:** stdio only (no Streamable HTTP/SSE); no host path tools, no file
  read/write/list tools in M2b2; modern tool list is static (no `listChanged`/subscriptions);
  legacy versions supported are `2025-11-25`/`2025-06-18`; requests before legacy
  `notifications/initialized` (except initialize/ping) are rejected with `-32602`; modern
  `2026-07-28` remains stateless and independent of legacy handshake state. Model-supplied
  `maxSteps` is capped at 10,000,000 and `maxOutputBytes` at 16 MiB; inline create input is
  pre-validated against default filesystem limits. `sandbox_exec` has no wall-clock timeout
  or cancellation, so the step ceiling is the deterministic bound on a single call. `tools/call`
  results include `structuredContent` and serialized JSON text for both eras (2025-06-18
  and later support structured content).

### 12.3 Verification

- Local gates at M2b2: `cargo fmt --all --check`; `cargo clippy --workspace --all-targets
  -- -D warnings`; `cargo clippy -p dinoe-wasm --target wasm32-unknown-unknown -- -D
  warnings`; `cargo test --workspace` (179 tests); wasm32 release build (579,214 bytes, zero
  imports); SDK `bun run build` embed, `bun run typecheck`, `bun test` (22 tests); release
  CLI fixture/rootfs/control/MCP smoke; committed cross-language CLI↔SDK store interop
  test; real pthread/eventfd/epoll/BusyBox regression battery. CI runs fmt/clippy/tests/
  WASM/CLI/SDK gates on pushed `main`.

## 13. M3a addendum — inode metadata and hard links (implemented, 0.6.0)

M3a is the first slice of the M3 "Capabilities & images" item in §8. Research, candidate
comparison and verified OCI/Linux ABI facts are in
`docs/research/2026-12-24-m3a-filesystem-metadata-hardlinks.md`. M3a adds no DAC permission
enforcement model; it makes the in-memory filesystem inode-based, stores real metadata, and adds
hard links so that OCI layer import (M3b) can preserve layer attributes rather than ignore them.

### 13.1 Delivered

- **Inode-table `MemFs`** — `MemFs` is a root `InodeId` plus `BTreeMap<InodeId, Inode>` and a
  monotonic `next_inode`; nodes are `File(Vec<u8>)`, `Dir(BTreeMap<String, InodeId>)` or
  `Symlink(String)`. Every inode carries `NodeMeta { mode (07777), uid, gid, atime, mtime,
  ctime }` with `Timestamp { sec: i64, nsec: u32 }`. Defaults are files `0644`, directories
  `0755`, symlinks `0777`, uid/gid `1000`, and the fixed sandbox epoch timestamp. Hard links are
  multiple directory entries to one non-directory inode; `nlink` is maintained per inode
  (directories follow Linux `2 + child directories`; a file may have more links than the inode
  table has inodes). Replacing a non-directory via `add_file` detaches the old inode instead of
  mutating other links, and the surviving siblings keep their exact metadata including ctime.
  `stat`/`fstat` report
  real `ino`, `mode`, `nlink`, `uid`, `gid`, timestamps and sizes; `getdents64` reports real
  inode numbers including dot/dotdot. `MemFs::validate` rejects cyclic/duplicate-parent/
  unreachable inode graphs, invalid names/paths/modes/times and inconsistent link counts.
- **Guest syscalls** — new `linkat(37)` and `fchmodat2(452)` plus `AT_SYMLINK_FOLLOW`,
  `UTIME_NOW`, `UTIME_OMIT`. `fchmod`/`fchmodat` (legacy 3-arg kernel semantics)/`fchmodat2`
  update mode and ctime (`fchmodat2` supports `AT_SYMLINK_NOFOLLOW`/`AT_EMPTY_PATH`, returning
  `EOPNOTSUPP` for symlink mode changes); `fchown`/`fchownat` update uid/gid with `-1` meaning
  unchanged, update ctime on every successful call, validate flags before path lookup, and
  support `AT_SYMLINK_NOFOLLOW`/`AT_EMPTY_PATH`; `utimensat` validates/copies the
  `[atime, mtime]` timespec array first, early-returns success for both `UTIME_OMIT` before
  flags/path/fd checks, implements `UTIME_NOW`/`UTIME_OMIT`, NULL times, NULL-path futimens
  (rejecting any nonzero flags) and flags; `linkat` implements non-following default source
  (hard link to a symlink inode itself), `AT_SYMLINK_FOLLOW`, `AT_EMPTY_PATH`, destination
  checks before directory rejection, EEXIST/ENOENT/ENOTDIR/EINVAL and same-inode rename no-op
  only without `RENAME_NOREPLACE`. `openat`/`mkdirat` apply their mode arguments masked by
  the process umask (`0777` bits; mkdir preserves sticky, strips setuid/setgid per Linux
  `mkdir(2)`); creation uses the current virtual realtime timestamp and uid/gid 1000. Writes/
  truncation update mtime/ctime; metadata changes update ctime; directory mutations update
  parent mtime/ctime. Reads do not update atime (noatime semantics).
- **Filesystem image v2 with v1 decode** — magic `DINOEFS\0` stays; version `2` encodes root
  metadata (48 bytes), directories (`path`, 48-byte meta), file inode groups (`meta`, sorted
  paths sharing an inode, data once) and symlink inode groups (`meta`, sorted paths, target
  once). Decode builds the tree then applies exact metadata so child-creation timestamp
  updates cannot clobber layer attributes. Encoding is
  canonical/deterministic: paths canonical absolute, dirs sorted, groups ordered by their
  smallest path, paths sorted within groups. Decode validates before acceptance: 48-byte meta
  (`mode <= 07777`, `nsec < 1e9`), canonical UTF-8 paths <= `PATH_MAX`, root not listed,
  unique paths across all groups, group `path_count >= 1`, empty/oversized symlink targets,
  required parent directories, combined structural entry cap, `MAX_ENCODED_FILESYSTEM_BYTES`
  and trailing bytes. Version `1` blobs remain decodable (default metadata, independent inode
  per entry); new encodes always use v2. `FilesystemImage` exposes `add_file_with_meta`,
  `add_dir_with_meta`, `add_symlink_with_meta`, `add_hard_link`, `metadata` and
  `symlink_metadata`; default wrappers keep deterministic metadata.
- **Snapshot v6** — `MemFs` serialization changed, so `DINOESNP` version bumps 5 → 6 (older
  snapshots rejected). Restore validation additionally calls `MemFs::validate` and enforces
  configured filesystem entry/byte/file limits before accepting a snapshot.
- **Compatibility** — store layout/manifest format stay unchanged; `fs.dinoefs`/snapshot files
  are v2/v6. WASM ABI remains `2` (existing opaque `FilesystemImage`/builder symbols; no new
  exports). TypeScript `FilesystemImage`/`LocalSandboxStore` round-trip v2 image bytes and
  execute metadata/hardlink guest syscalls through the WASM engine. Host rootfs/`--file`/inline
  preloads keep deterministic default metadata; MCP tool schemas are unchanged.

### 13.2 M3a deviations and explicit limits

- **Metadata without DAC enforcement:** mode/uid/gid are stored, reported, modifiable and
  persisted, but read/write/exec/search/access checks and `chmod`/`chown` privilege/owner checks
  remain permissive; guest credentials remain fixed uid/gid 1000 and `setuid`/`setgid` family
  remain no-ops. Sticky-bit deletion rules, setgid directory inheritance, file capabilities,
  ACLs and xattrs are not modeled (stored mode bits are not enforced). DAC enforcement,
  credentials and setuid/setgid exec semantics are the next prerequisite before relying on
  modes as isolation.
- **Not in M3a:** `statx`, `mknodat`, device/FIFO/socket nodes, host rootfs metadata copying,
  OCI/tar extraction (M3b), deterministic timers, `/proc`, shared/write-back mappings,
  networking, and CLI live snapshots.
- **Open file descriptions:** `dup`/`fork` still copy offsets and open fds still resolve by
  path; unlinking or renaming the path a descriptor was opened through makes later fd I/O fail,
  even when another hard link to the inode remains (pre-existing deviation amplified by hard
  links). Hard links share inodes for path-based operations; fixing open-file references is
  deferred.
- **Timestamps:** stored atime is not auto-updated on read; ctime updates on metadata/data/dir
  changes and ownership calls (even unchanged IDs); `utimensat` with both `UTIME_OMIT` returns
  success before path/flags/fd validation, matching Linux. `fchmodat` (old syscall) ignores the
  flags register like the Linux 3-argument syscall; use `fchmodat2` for flags.
- **Version/format:** workspace and SDK version `0.6.0`; snapshot v6 intentionally rejects v5
  and earlier; image v2 reads v1 but encodes v2 only.

### 13.3 Verification

- Local gates at M3a: `cargo fmt --all --check`; `cargo clippy --workspace --all-targets
  -- -D warnings`; `cargo clippy -p dinoe-wasm --target wasm32-unknown-unknown -- -D
  warnings`; `cargo test --workspace` (**192 tests**); wasm32 release build (**664,539 bytes**,
  zero imports); SDK `bun run build` embed, `bun run typecheck`, `bun test` (**23 tests**);
  release CLI fixture/meta-fixture/rootfs/control/MCP smoke; committed cross-language
  CLI↔SDK shared-store interop including v2 metadata/hardlink persistence; snapshot v6
  roundtrip and v5 rejection; Alpine 3.22.8 minirootfs dynamic PIE BusyBox `--rootfs` check
  including `ln`/`chmod`/`ls -li`/`stat` inode/link-count/mode output (plus earlier musl
  pthread/eventfd/epoll/BusyBox regression battery). CI runs fmt/clippy/tests/WASM/CLI/SDK
  gates on pushed `main`.

## 14. M3b addendum — local OCI image layout import (implemented, 0.7.0)

M3b is the local-image slice of the M3 "Capabilities & images" item in §8. Research,
candidate-slice comparison, verified OCI/tar facts and final scope decisions are in
`docs/research/2026-12-24-m3b-oci-local-import.md`; the implementation plan is
`docs/superpowers/plans/2026-12-24-dinoe-m3b-oci-local-import.md`. M3b imports a local OCI
image layout into a flattened `DINOEFS` v2 filesystem image; it performs no registry or
network access and does not apply OCI runtime configuration.

### 14.1 Delivered

- **`dinoe-oci` crate (`#![forbid(unsafe_code)]`)** — shared clean-room layer engine plus
  host layout reader:
  - `model`: strict OCI JSON envelope models for `oci-layout`, image index, image manifest
    and image config (`architecture`, `os`, `rootfs`, `diff_ids`), known optional
    descriptor/index/manifest annotations and platform fields, digest grammar
    (`sha256:<64 lowercase hex>` only), media-type constants, `linux`/`arm64` (variant absent
    or `v8`) platform matching and SHA-256 helpers. Unknown JSON fields are tolerated as
    required by OCI; malformed JSON, wrong field types and missing required fields reject
    clearly.
  - `layout` (enabled by the default `layout` feature; the workspace dependency defaults it
    off, the CLI enables it, and WASM compiles only `model`/`layer`): bounded local
    filesystem reader (`oci-layout` must be `1.0.0`, `index.json` schemaVersion 2),
    regular-file/real-directory checks with symlinks/other entries rejected, bounded
    `take(max+1)` reads, strict `blobs/sha256/<digest>` path reconstruction from validated
    digests, exact descriptor size and blob SHA-256 verification, nested-image-index
    traversal in array order with depth/descriptor/JSON-byte bounds, unknown media types
    skipped while scanning (OCI `MUST NOT error`), `org.opencontainers.image.ref.name`
    annotation or descriptor-digest selection (`--oci-ref`/`ociRef`), first compatible
    manifest selection, config `architecture == "arm64"`, `os == "linux"`,
    `rootfs.type == "layers"`, matching ordered DiffIDs, all six OCI tar/tar+gzip/tar+zstd
    layer media types (including deprecated nondistributable variants), and base-to-top
    atomic layer application.
  - `layer`: bounded decompression (raw tar, multi-member gzip via pure-Rust `flate2`
    backend, concatenated standard zstd frames via `ruzstd` with a 32 MiB maximum window and
    skippable frames rejected), uncompressed SHA-256 DiffID check, strict 512-byte-aligned
    tar structure with zero end-of-archive blocks and non-zero trailing bytes rejected,
    bounded `tar` parsing (default features off) with GNU longname/longlink and PAX
    `path`/`linkpath`/`size`/`uid`/`gid` support, PAX `mtime` parsed and floored to integer
    seconds, PAX xattrs ignored, PAX `GNU.sparse.*` and global PAX headers rejected,
    path/type/metadata/link/size validation, duplicate normalized paths rejected, and
    explicit rejection of device/block/FIFO/socket/continuous/GNU-sparse/unknown entry types.
    Layer application is atomic (`clone + apply + validate(limits) + swap`).
- **OCI changeset semantics** — pass 1 validates all entries and collects whiteouts/additions;
  pass 2 applies whiteouts before additions regardless of tar order. Explicit `.wh.<name>`
  removes lower-layer paths recursively and idempotently; `.wh..wh..opq` clears existing
  directory children (including root) while preserving directory metadata; markers never
  materialize and are validated as empty regular files with valid headers/paths; `.wh.`
  (empty target), `.`/`..` marker targets and invalid/nested marker names are rejected;
  whiteouts never hide same-layer additions.
  Missing lower paths or paths under a lower regular-file ancestor are no-ops (allowing a
  layer to replace a lower file with a directory plus whiteouts); symlink ancestors are
  rejected, never followed.
  Directory-over-directory replaces attributes while keeping children; all other existing
  paths are removed recursively then recreated. Regular files, verbatim symlinks and
  non-directory hard links preserve mode/uid/gid and integer-second mtime (`atime = ctime =
  mtime`); hard-link entry metadata applies to the shared inode; hard-link targets may be in
  lower layers or earlier in the same layer and must be existing non-directories; missing
  parents are created with deterministic default directory metadata; symlinked parent
  traversal is rejected, never followed.
- **Core structural image APIs (`dinoe-core`/`dinoe-kernel`)** — `FilesystemImage` gains
  `entry_kind` (no-follow direct lookup), `remove_path` (recursive, idempotent, preserves
  parent metadata), `clear_dir` (opaque whiteout helper, preserves directory metadata),
  `set_metadata`, and `add_hard_link_with_meta` (recursive destination replacement, shared
  inode metadata, structural parent creation). Builder add/remove mutations now preserve
  existing parent/sibling directory metadata while still maintaining directory link counts;
  guest syscall mutations keep their Linux mtime/ctime behavior. Existing `DINOEFS` v2
  encoding/decoding, canonical ordering and limits are unchanged.
- **CLI** — `dinoe create <name> --oci <DIR> [--oci-ref <REF>]`; `--oci` conflicts with
  `--rootfs`; `--oci-ref` requires `--oci`; `--file`/`--dir`/`--symlink` extras apply after
  imported layers in the usual order. Store layout/manifest format remain unchanged; MCP
  remains host-path free and does not expose OCI layout tools.
- **WASM ABI v3 and TypeScript parity** — new export
  `dinoe_fsimage_apply_oci_layer(handle, media_type_ptr, media_type_len, blob_ptr, blob_len,
  diff_id_ptr, diff_id_len) -> i32` using the shared `dinoe-oci` layer engine and default
  limits, with errors in the existing image error slot. Browser-safe
  `FilesystemImage.applyOciLayer(mediaType, blob, diffId)` wraps it. `CreateOptions` and
  `LocalSandboxStore.create` gain `ociLayout`/`ociRef` (mutually exclusive with `rootfs`;
  `ociRef` requires `ociLayout`) with a bounded Node `fs` layout reader mirroring Rust
  validation/selection and applying layers through WASM. The main SDK entry stays free of
  Node imports; the WASM module remains zero-import.
- **Compatibility/versioning** — workspace and SDK version `0.7.0`; `DINOEFS` v2 (v1 still
  decodes), snapshot v6 and manifest format 1 unchanged; WASM ABI bumps `2 -> 3` with all
  existing symbols preserved.

### 14.2 M3b deviations and explicit limits

- **Local filesystem only:** no registry/distribution protocol, authentication, network
  fetch, layer deduplication/cache or pushing; missing blobs are not fetched externally.
  (M3g adds an explicit host-side registry pull path with policy in §19; the local-layout
  engine/import rules and content bounds in this addendum are unchanged.)
- **Filesystem image only:** OCI runtime config fields (`Entrypoint`, `Cmd`, `Env`,
  `WorkingDir`, `User`, `Volumes`, `StopSignal`, labels, history) are not persisted or
  applied; `exec` still requires explicit guest program/args/env and guest credentials remain
  uid/gid 1000. Runtime config JSON is tolerated/ignored except the required
  architecture/os/rootfs/DiffID envelope.
- **Resource bounds:** `MAX_OCI_JSON_BYTES = 4 MiB`, `MAX_OCI_BLOB_BYTES = 64 MiB`,
  `MAX_OCI_LAYER_BYTES = 64 MiB` (decompressed tar), `MAX_OCI_TAR_ENTRIES = 65_536`,
  `MAX_OCI_INDEX_DEPTH = 8`, `MAX_OCI_DESCRIPTORS = 4_096`,
  `MAX_OCI_INDEX_TOTAL_BYTES = 64 MiB` cumulative JSON metadata and
  `MAX_ZSTD_WINDOW_BYTES = 32 MiB`, plus per-layer `FilesystemImage::validate(limits)`. A
  real image whose single decompressed layer exceeds 64 MiB (for example `python:3.11-slim`,
  ~103 MiB base layer) is rejected by design; small images such as Alpine fit Dinoe's default
  16 MiB filesystem limit.
- **Tar/layer features not modeled:** xattrs/ACLs/SELinux/OS-specific PAX extensions are
  ignored; PAX subsecond mtime is floored to seconds; tar header mtime must fit `i64`
  non-negative seconds and mode must be within `07777`, uid/gid within `u32`; global PAX
  headers, PAX/GNU sparse forms, device/block/FIFO/socket/continuous/unknown entry types and
  non-UTF-8 paths/symlink targets are rejected; paths must be relative, NUL-free, `..`-free,
  canonicalized lexically with `.`/empty segments dropped and within `PATH_MAX`; symlink
  targets are verbatim UTF-8 (absolute/`..` allowed) within `PATH_MAX`; hard-link targets
  are layer-relative paths to existing non-directories. Zstd skippable frames are rejected
  clearly; only standard frames are decoded. Gzip trailing garbage is rejected by the
  decoder. Empty/invalid tar structure (less than two zero blocks, non-512-byte alignment,
  non-zero trailing bytes) is rejected.
- **Baseline image deviation:** layers are applied on Dinoe's standard empty image (root
  plus `/tmp` with default metadata, not a strictly empty directory). A layer root opaque
  whiteout or `.wh.tmp` removes `/tmp`; otherwise `/tmp` remains; root directory default
  metadata is Dinoe's unless a layer includes a root directory (`./`) entry.
- **Selection deviations:** only `sha256` digests are supported (other algorithms rejected);
  descriptor size/SHA-256 are verified before use; nested indexes are traversed in array
  order and the first `linux`/`arm64` (variant absent/`v8`) manifest wins; unknown media-type
  descriptors are skipped during scanning but unsupported layer/config media types reject at
  use; a reference matches only top-level `index.json` annotations or descriptor digests;
  annotations on nested indexes are not used for ref matching. Rust `serde_json` rejects
  floating/exponent tokens for integer fields while JS `JSON.parse` collapses them to
  numbers (integer-valued `2.0` can be accepted in TS), and TS rejects integer literals above
  `2^53-1` as layout errors while Rust accepts `u64` and rejects them at blob-size bounds;
  all oversized descriptors are still rejected before processing in both paths.
- **DAC/credentials:** M3a metadata remains stored/reported/persisted, not enforced. OCI
  import preserves file metadata for future DAC work; `User`/setuid semantics are not applied;
  device nodes and `/proc` remain out of scope.
- **Format/version:** snapshot v6, `DINOEFS` v2 and manifest format 1 unchanged; WASM ABI 3;
  version `0.7.0`.

### 14.3 Verification

- Local gates at M3b: `cargo fmt --all --check`; `cargo clippy --workspace --all-targets
  -- -D warnings`; `cargo clippy -p dinoe-wasm --target wasm32-unknown-unknown -- -D
  warnings`; `cargo test --workspace` (**210 tests**: 4 ABI, 10 memory, 12 ELF, 28 CPU,
  57 kernel, 49 core including 2 structural-image tests, 19 CLI including 2 OCI tests,
  7 control, 10 MCP, 14 `dinoe-oci` (10 layer + 4 layout)); WASM release build
  (**960,060 bytes**, zero imports, ABI version 3); SDK embed, `bun run typecheck`,
  `bun test` (**25 tests**: 18 engine SDK including `applyOciLayer` + 7 control-plane
  including OCI CLI↔SDK byte-identical parity); release CLI smoke (`hello.elf`).
- Committed `dinoe-oci` fixtures/tests cover raw/gzip/multi-member-gzip/zstd single-frame and
  multi-frame fixtures, PAX mtime/xattrs/uid/gid/path, GNU long names/links, whiteouts/opaque
  whiteouts/root opaque, metadata/directory replacement/symlinks/hard links/implicit parents,
  diff_id/media/digest/size/path/traversal/type/sparse/limit/atomicity errors, nested
  selection/refs/digests/platform/depth/descriptor bounds, layout/config validation, and
  focused cases for `.`/`..` whiteout marker targets, oversized PAX paths, file-to-directory whiteouts,
  zstd skippable/large-window frames, global PAX headers and trailing-slashed layout roots.
- CLI and TS tests cover `--oci`/`--oci-ref`/extras/exec, usage conflicts, no partial store
  state, nested index selection, digest ref selection and CLI↔SDK byte-identical
  `fs.dinoefs`/`meta.json` for the same layout/extras.
- Real-world smoke (not committed): local `docker save alpine:3.22` OCI layout imported with
  default limits via `dinoe create --oci`; `/bin/busybox echo hello-from-alpine` and
  `/bin/busybox ls -l /bin/sh` executed in the stored sandbox, reporting the imported symlink
  target and metadata. `python:3.11-slim`'s 103 MiB base layer is rejected at the documented
  64 MiB decompressed-layer bound. CI runs the same fmt/clippy/test/WASM/CLI/SDK gates on
  pushed `main`.

## 15. M3c addendum — DAC permissions, credentials and setuid/setgid (implemented, 0.8.0)

M3c is the permission-and-identity slice of the M3 "Capabilities & images" item in §8. It
turns M3a's stored inode metadata into an enforced Linux DAC boundary and adds Linux
per-thread credentials and setuid/setgid execution. Research, candidate comparison, verified
Linux probe facts and final scope decisions are in
`docs/research/2026-12-24-m3c-dac-credentials-setuid.md`; the implementation plan is
`docs/superpowers/plans/2026-12-24-dinoe-m3c-dac-credentials-setuid.md`.

### 15.1 Delivered

- **Kernel credentials (`dinoe-kernel::credentials`, `#![forbid(unsafe_code)]`)** —
  `Credentials { uid, euid, suid, fsuid, gid, egid, sgid, fsgid, groups }` with default
  uid/gid 1000 and empty groups, `MAX_SUPPLEMENTARY_GROUPS = 64`, `Credentials::new`
  setting all real/effective/saved/filesystem IDs, `is_valid`, `is_secure`, effective/real
  access contexts, group-membership/ownership helpers, and verified Linux transition rules
  for `setuid`/`setgid`/`setreuid`/`setregid`/`setresuid`/`setresgid`/`setfsuid`/
  `setfsgid`/`setgroups`. Effective uid 0 is treated as holding the required effective
  capabilities (`CAP_CHOWN`, `CAP_DAC_OVERRIDE`, `CAP_FOWNER`, `CAP_FSETID`, `CAP_SETUID`,
  `CAP_SETGID`, `CAP_KILL`); non-root holds none. `Thread` owns per-task credentials and
  `Kernel` gains explicit-credential construction, read-only accessors, clone inheritance
  and atomic `execve` credential commit. Added syscalls `getresuid` (148) and `getresgid`
  (150), bringing the implemented Linux ABI surface to **102 AArch64 asm-generic syscalls**;
  the set/get uid/gid/fsid and groups syscalls now implement real state and raw Linux
  semantics (`setfsuid`/`setfsgid` silent failure with previous-ID return; `getgroups`
  size/EFAULT/EINVAL handling; bounded `setgroups`).
- **DAC enforcement** — `MemFs::resolve_path_with` invokes a kernel search-permission
  callback for every traversed directory (including `.`/`..` and symlink targets) and
  `FsError::Access` maps to `EACCES`. `may_access` implements owner/group/supplementary/other
  bits using `fsuid`/`fsgid` plus groups, with root able to read/write/search anything but
  regular-file execute requiring at least one `0111` bit. Enforced across `openat` existing
  files/dirs and creation, `O_TRUNC`, `mkdirat`, `unlinkat`, `renameat`/`renameat2` (both
  parents and sticky rules), `linkat` (destination parent + protected-hardlink source rule),
  `symlinkat`, `fchmod`/`fchmodat`/`fchmodat2` (owner/root; non-member `S_ISGID` silently
  cleared), `fchown`/`fchownat` (root arbitrary; unprivileged owner group-membership/same-uid
  rules; on every successful non-directory chown including `(-1,-1)`, clear `S_ISUID` and
  clear `S_ISGID` when `S_IXGRP` is set or the caller is not in the inode group and lacks
  `CAP_FSETID`; directories keep their mode bits), `utimensat`/`futimens` (explicit times
  require owner/root `EPERM`; current-time updates allow write access else `EACCES`; both
  `UTIME_OMIT` stays an early success), `faccessat`/`faccessat2` (real credentials by
  default, `AT_EACCESS` effective/filesystem credentials, `AT_SYMLINK_NOFOLLOW`,
  `AT_EMPTY_PATH`), `chdir`/`fchdir` search checks, guest `execve` execute checks, and
  cross-parent directory moves requiring write permission on the source directory.
  Creation uses `fsuid`/`fsgid`, setgid parents supply gid to new files/dirs/symlinks and
  inherit `S_ISGID` only to subdirectories, non-directory creation applies Linux
  `mode_strip_sgid` before umask (a requested `S_ISGID|S_IXGRP` file in a setgid parent
  loses `S_ISGID` for callers not in the parent group and without `CAP_FSETID`), umask masks
  only `0777` bits (special bits preserved on files, sticky preserved on dirs), and writes/
  `ftruncate`/`O_TRUNC`/`sendfile` clear `S_ISUID` and `S_ISGID` (executable, or mandatory
  non-executable for non-members) for non-root writers while root retains them.
  `open(O_RDONLY|O_TRUNC)` performs the write-permission check and truncates writable regular
  files. `kill`/`tkill`/`tgkill` enforce sender real/effective uid against target
  real/saved uid or root, with the same-session `SIGCONT` exception; zombie processes retain
  their leader credentials for TGID signal permission checks.
- **Core execution and identity** — `SandboxBuilder` gains `.credentials(Credentials)`,
  `.uid()`, `.gid()`, `.groups()`, `.file_with_mode()` and `.dir_with_mode()`, validating the
  group bound and modes `<= 07777`, applying explicit metadata to preloads, and deriving
  initial auxv `AT_UID`/`AT_EUID`/`AT_GID`/`AT_EGID`/`AT_SECURE` from the configured
  credentials. Guest `execve` enforces execute permission on the program and shebang
  interpreter, checks traversal/execute permission for ELF `PT_INTERP` loaders, ignores
  script setuid/setgid bits while honoring interpreter bits, computes executable setgid only
  when `S_IXGRP` is set, copies effective IDs to saved IDs, syncs fsuid/fsgid, passes the
  post-transition auxv, and commits credentials only on successful image load (failed exec
  leaves credentials and RNG unchanged). Host-side initial program launch remains trusted
  host preload. `FilesystemImage` gains `add_file_with_mode`/`add_dir_with_mode`. Snapshot
  `DINOESNP` bumps to **version 7**, serializing per-thread credentials and leader exit
  credentials and validating credential validity/consistency on restore (v6 and earlier
  rejected).
- **Control plane, store and preload modes** — store manifests use **format 2**, canonical
  JSON `{"format":2,"name":"...","seed":"<u64>","uid":u32,"gid":u32,"groups":[...]}`;
  format 1 remains readable with default identity 1000/1000/empty. The parser enforces exact
  keys/types/ranges/group bound and rejects corrupt/duplicate/unknown forms; new writes are
  always format 2 while `SandboxInfo` keeps its `{name,seed,snapshots}` shape.
  `SandboxIdentity { uid, gid, groups }` (default 1000/1000/empty, validation,
  `to_credentials`), `IdentityOverrides { uid?, gid?, groups? }::apply`, and
  `ControlError::InvalidIdentity` are added; `SandboxStore::create_with_identity` persists an
  identity, `exec_with_identity` applies per-call overrides without persisting them, and
  `fork` copies the manifest identity (including forks from snapshots). Host rootfs
  collection records modes (`mode & 07777`), including the rootfs root directory, in
  `HostTree`; `build_image` preserves rootfs modes and
  `apply_image_extras_with_modes`/`build_image_with_modes` apply explicit extra modes
  (`Option<u32>` for dirs, where `None` creates missing dirs with `0755` and preserves
  existing metadata) while inline extras without modes stay 0644/0755, owner/group/timestamps
  deterministic and symlinks 0777.
- **CLI, MCP and WASM ABI v4** — `run`/`create` accept `--uid`, `--gid`, repeated
  `--group`; `exec` accepts optional `--uid`/`--gid`/`--group` overrides; `run`/`create`
  preserve host rootfs and `--file` mode bits (OCI layers unchanged). MCP `sandbox_create`
  and `sandbox_exec` accept optional bounded `uid`/`gid`/`groups` arguments with updated
  schemas and validation. WASM ABI bumps **3 -> 4** with additive exports
  `dinoe_sandbox_set_uid`, `dinoe_sandbox_set_gid`, `dinoe_sandbox_add_group`,
  `dinoe_sandbox_add_file_with_mode`, `dinoe_sandbox_add_dir_with_mode`,
  `dinoe_fsimage_add_file_with_mode` and `dinoe_fsimage_add_dir_with_mode`. TypeScript
  `SandboxBuilder` gains `.uid()`, `.gid()`, `.groups()` and optional file/dir modes;
  `SandboxRunOptions` gains `uid`/`gid`/`groups`; `FilesystemImage.addFile`/`addDir` gain
  optional modes; `LocalSandboxStore.create` accepts `uid`/`gid`/`groups` (persisted) and
  `exec` accepts overrides; TS manifest v2 parsing/writing and Node rootfs mode collection
  mirror Rust byte-for-byte (main SDK entry remains Node-free and WASM zero-import).
- **Fixture/tests** — new freestanding `guest/programs/cred.c` + committed
  `guest/fixtures/cred.elf` (`report`/`exec`/`try-exec`/`dac` modes: credentials, auxv,
  permission denials, creation/setgid inheritance, privilege clearing, sticky, exec denial)
  and new kernel/core credential contract suites, control identity/manifest tests, CLI/MCP
  identity tests and SDK credential/mode/control tests. Existing metadata/exec tests were
  updated for DAC/root identities/executable preloads and snapshot v7/manifest v2/ABI 4.
- **Compatibility/versioning** — workspace and SDK version `0.8.0`; snapshot v7; `DINOEFS`
  v2 unchanged; manifest format 2 (reads format 1); WASM ABI 4; store layout unchanged.

### 15.2 M3c deviations and explicit limits

- **Simplified capabilities:** effective uid 0 has the listed DAC/set/chown/fsetid/kill
  capabilities; non-root has none. No `capget`/`capset`, file capabilities, ambient
  capabilities, securebits, user namespaces, LSM/SELinux, ACLs or xattrs; no
  `no_new_privs`/`MS_NOSUID`/ptrace suppression (all guest filesystems are suid-enabled; no
  ptrace). Root can read/write despite mode bits but executing a regular file still requires
  at least one `0111` bit; `access(2)` with real uid 0 follows the same execute rule.
- **Credentials model:** per-thread Linux credentials with raw syscall semantics; libc
  multi-thread setxid broadcast helpers may rely on signals/syscalls outside Dinoe's surface
  and are not claimed. Numeric IDs/groups only; at most 64 supplementary groups; `setgroups`
  is root-only, rejects reserved `(gid_t)-1` (`u32::MAX`) group IDs, and stores the list
  sorted (duplicates preserved); zero-group `getgroups` with a NULL buffer returns 0;
  `getresuid`/`getresgid` write outputs sequentially like Linux; `setresuid`/`setresgid` use
  the exact Linux no-op test (including the filesystem ID for a supplied effective ID) and
  otherwise resynchronize `fsuid`/`fsgid`; `setreuid`/`setregid` retain saved IDs when the
  effective argument is `-1` and the real argument is absent. `access` uses real IDs/groups
  while `AT_EACCESS` uses effective/filesystem credentials. `setfsuid` can change
  ownership/access checks without granting root capabilities.
- **Filesystem limits:** no `statx`, xattrs/ACLs, file capabilities, `mknodat`, device/FIFO/
  socket nodes or `/proc`; only regular files/dirs/symlinks in MemFs. Protected hardlinks
  use root/owner or read+write-accessible non-suidexec regular-file source checks. Open file
  descriptors remain path-based: permissions are checked at open/create; later chmod/chown
  does not revoke an existing descriptor, and fd I/O follows the path if replaced. atime is
  not auto-updated (noatime).
- **Host-side launch distinction:** initial program launch (`dinoe run`, store `exec`,
  builder program bytes, and initial dynamic-loader resolution) is trusted host preload that
  runs as the configured identity without guest file execute/setuid checks; guest `execve(2)`
  enforces all DAC/setuid rules. Host preloads preserve permission bits but not host
  uid/gid/timestamps: owner/group remain 1000/1000 and timestamps deterministic (rootfs files
  with setuid bits keep the bit, but owner stays 1000 unless configured; the rootfs root
  directory mode is preserved too). Inline preloads without explicit modes stay 0644/0755;
  extra directories without an explicit mode create missing dirs with `0755` while leaving
  existing directory metadata untouched; symlinks stay 0777.
- **OCI runtime config:** `User`, `Entrypoint`, `Cmd`, `Env`, `WorkingDir`, etc. remain
  unapplied; layer file modes/owners are enforced by guest syscalls, and numeric
  `--uid`/`--gid`/`--group` or manifest identity configures execution. Store `exec` is a
  host-side launch as above.
- **Format/version:** snapshot v7 rejects v6 and earlier; manifest format 1 remains readable
  with default identity; `DINOEFS` v2 unchanged; WASM ABI 4; version `0.8.0`.

### 15.3 Verification

- Local gates: `cargo fmt --all --check`; native and wasm32 `cargo clippy ... -- -D warnings`
  clean; `cargo test --workspace` **237 tests pass** (4 ABI, 10 memory, 12 ELF, 28 CPU,
  72 kernel including 11 credential/DAC contract tests + 5 unit, 57 core including 7
  credential/exec/snapshot contract tests + 11 unit, 20 CLI including identity/OCI/MCP
  integration, 8 control, 11 MCP, 14 `dinoe-oci`, 1 WASM ABI v4 export/error-code unit);
  WASM release **1,019,751 bytes**, zero imports, ABI 4; SDK embed, `bun run typecheck`,
  `bun test` **28 tests pass** (19 engine SDK including credentials/auxv/modes/setuid-shebang
  exec/export, 9 control including manifest v2/overrides/v1 compat/host-mode parity/CLI
  interop and byte-identical CLI/SDK rootfs+identity creation); release CLI `0.8.0`
  `--version`, 102 syscalls.
- Kernel contract coverage: set*/getres*/fsid/groups transitions, bounds/EFAULT/EINVAL,
  clone per-thread copy, exec commit; owner/group/supplementary/other/root access; directory
  search including `.`/`..`/symlinks; open/create/mkdir/truncate/unlink/rename/link/sticky/
  protected hardlinks/chmod/chown/utimensat/access/faccessat/AT_EACCESS/AT_EMPTY_PATH/
  chdir/fchdir/sendfile/write/fchmod/fchown; setgid inheritance, privilege bit clearing,
  root execute rule, kill/tkill/tgkill/session SIGCONT; snapshot validation unit test rejects
  invalid supplementary groups on validate and restore.
- Core contract coverage: builder credentials/groups/mode validation and auxv/AT_SECURE,
  `cred.elf` DAC fixture (permission denial, creation/umask/special bits, setgid file/dir/
  symlink, sticky, exec denial, unprivileged credential denials), guest exec execute-mode,
  setuid/setgid/saved/fs update, setgid-without-xgrp ignored, script bits ignored vs
  interpreter bits, interpreter/PT_INTERP execute denial, failed-exec credential/RNG
  rollback, snapshot v7 credentials roundtrip/rejection; control manifest v2 canonical bytes,
  v1 read/fork migration, override non-persistence, fork identity copy, invalid identity
  leaves state unchanged, host rootfs (including root directory mode)/`--file` mode
  preservation with deterministic owners. Independent review against Linux 6.12 source
  caught and fixed `mode_strip_sgid` file creation in setgid parents, chown non-directory
  privilege-bit rules (directories preserved, `(-1,-1)` clearing, non-member mandatory SGID),
  exact `setresuid`/`setresgid` no-op/fsync and `setreuid`/`setregid` saved-ID rules, zombie
  kill permission retention, CLI `--dir` preserving existing directory metadata, cross-parent
  directory rename source write check, sorted/validated groups, sequential `getresuid`
  writes, `O_RDONLY|O_TRUNC` write-permission handling, host rootfs root mode, and stale ABI
  comments; regression tests were added for each.
- **Real-world smoke:** release CLI imported Alpine 3.22 OCI layout (`alpine-layout`) twice
  with `--uid 0 --gid 0` and default identity; root identity read/wrote `/etc` and `/tmp`,
  non-root BusyBox `id` reported `uid=1000 gid=1000`, writes to `/etc` and reads of
  `/etc/shadow` failed with permission denied, `/tmp` write succeeded, exec `--uid 0 --gid 0`
  overrides worked, and manifests wrote canonical format 2 identity JSON. CI runs
  fmt/clippy/tests/WASM/CLI/SDK gates on pushed `main`.


## 16. M3d addendum — deterministic timers (implemented, 0.9.0)

M3d implements the roadmap's deterministic-timer slice on top of M3c without changing the
manifest format, filesystem image format, or WASM ABI. Research, Linux v6.12 source review and
real AArch64 Alpine probes are recorded in
`docs/research/2026-12-24-m3d-deterministic-timers.md`; this addendum is authoritative where it
extends earlier clock/sleep/timer statements.

### 16.1 Delivered

- **ABI (`dinoe-abi`)** — 112 implemented AArch64 asm-generic syscalls (102 + 10):
  `timerfd_create(85)`, `timerfd_settime(86)`, `timerfd_gettime(87)`, `getitimer(102)`,
  `setitimer(103)`, `timer_create(107)`, `timer_gettime(108)`, `timer_getoverrun(109)`,
  `timer_settime(110)`, `timer_delete(111)`. Adds
  `CLOCK_PROCESS_CPUTIME_ID=2`, `CLOCK_THREAD_CPUTIME_ID=3`, `TIMER_ABSTIME=1` and the
  `timerfd` flag module (`TFD_TIMER_ABSTIME`, `TFD_TIMER_CANCEL_ON_SET`, `TFD_NONBLOCK`,
  `TFD_CLOEXEC`). `Limits` adds `max_timerfds=64` and `max_posix_timers=64`.
- **Kernel timer/clock model (`dinoe-kernel`)** — new `timer` module with serializable
  `TimerFd`, `PosixTimer`/`PosixNotify`, `IntervalTimer`, `TimerClock` and pure expiry/overrun
  arithmetic. `Kernel` gains a bounded timerfd table with reference counting (descriptors,
  epoll interests, blocked `TimerFdRead` waits) and `expire_wall_timers`;
  `Process` gains per-process POSIX timers, `next_posix_timer_id`, real/virtual/prof interval
  timers, deterministic `cpu_time_ns` and shared pending `SignalInfo`; `Thread` and
  `SignalState` gain `cpu_time_ns` and thread-directed pending `SignalInfo`. One retired guest
  instruction advances process/thread CPU time by exactly 1 ns; wall time advances only
  through scheduler/deadline jumps. Wall timers expire in deterministic timerfd-id/pid/timer-id
  order; CPU timers expire during `account_guest_instruction`.
- **Blocking sleeps and scheduler** — `nanosleep`/`clock_nanosleep` now block with
  `BlockReason::Sleep { clock, deadline, remaining_ptr, write_remaining }`; caught signals
  interrupt with `-EINTR` and write remaining time (invalid pointer on a required write yields
  `-EFAULT`), successful/zero-duration sleeps leave `rem` untouched, and `TIMER_ABSTIME`/
  NULL pointers ignore it. Unknown flag bits except `TIMER_ABSTIME` are ignored like the
  Linux kernel. `advance_next_deadline` considers blocked poll/epoll/futex/sleep deadlines,
  observed timerfd expiries (blocked read, `ppoll` watch, epoll interest), and wall
  POSIX/interval timers that can queue a non-ignored signal; non-wake-capable timers do not
  spin the scheduler. `clock_gettime`/`clock_getres` support clocks 0/1/2/3/7 with 1 ns
  resolution. Core `run_steps` accounts one CPU nanosecond per retired instruction.
- **`timerfd`** — supported clocks `REALTIME`/`MONOTONIC`/`BOOTTIME` (alarm clocks `EPERM`,
  others `EINVAL`), strict `TFD_CLOEXEC|TFD_NONBLOCK` flags, Linux validation ordering
  (`new` `EFAULT` → flags/timespec `EINVAL` → fd `EBADF`/`EINVAL`), `settime` old-pointer
  write after reprogramming (`EFAULT` leaves new state applied), disarm retaining interval,
  absolute-zero disarm, absolute-past immediate expiry, optimistic periodic tick accumulation
  for missed expirations, 8-byte tick `read`/scattered `readv` (short length `EINVAL`, empty
  nonblock `EAGAIN`, blocking `TimerFdRead`), `write`/`writev` `EINVAL`, noop `lseek` 0,
  synthetic `S_IFREG|0600` `fstat`, shared `O_NONBLOCK` through `fcntl`/dup/fork, and
  `POLLIN`/`EPOLLIN` readiness only while ticks are unread. `TFD_TIMER_CANCEL_ON_SET` is
  accepted no-op (no clock setters); `TFD_IOC_SET_TICKS` remains `ENOTTY`.
- **POSIX timers** — per-process IDs starting at 0, advancing modulo `INT_MAX`; not inherited
  by fork (child counter starts at 0) and deleted by exec while the counter continues;
  exact Linux error ordering/ID consumption including alarm-clock ID write followed by
  `EPERM`; `sigevent` `SIGNAL`/`NONE`/`THREAD` (raw process signal)/`THREAD_ID` validation
  with signo `1..=64` and same-process target tid; `timer_settime` validation order, ignored
  unknown flag bits, disarm clearing interval, absolute-past immediate firing, bad-old-pointer
  `EFAULT` after applying new setting; `timer_gettime` states for armed/pending/ignored/NONE;
  per-timer pending signal metadata, missed-period overrun formula, rearm on dequeue and
  `INT_MAX` clamp; `timer_delete` with pending signal left deliverable; target thread exit
  stops its timers; CPU-clock timers bind to the creating thread; `signal_is_ignored` stops
  queueing for ignored dispositions and `rt_sigaction` ignore flushes pending bits/timers.
  Signal frames now populate `si_code=SI_TIMER (-2)`, `si_timerid`, `si_overrun` and
  `si_value` for POSIX timer signals and `si_code=SI_KERNEL (128)` for interval timers.
- **Interval timers** — `getitimer`/`setitimer` validation order and null-new disarm, old
  pointer written after update, microsecond `itimerval` conversion, `ITIMER_REAL` periodic
  pending/rearm with `SIGALRM`, `ITIMER_VIRTUAL`/`ITIMER_PROF` deterministic process-CPU
  expiry with `SIGVTALRM`/`SIGPROF`, ignored-signal stop, and fork non-inheritance/exec
  preservation. `alarm(2)` remains a libc `setitimer` wrapper (no asm-generic syscall).
- **Persistence/format** — `DINOESNP` bumps to **version 8**, serializing timerfd objects/
  refs, POSIX/interval timers, CPU counters, pending `SignalInfo` and blocked sleeps/timerfd
  waits. Restore validates timer limits/clocks/target threads/pending-signal relationships/
  reference counts, signal metadata, blocked states and existing invariants; v7 and earlier are
  rejected. `DINOEFS` v2, manifest format 2, WASM ABI 4 (no new exports; TS `DEFAULT_LIMITS`
  mirrors the two timer limits), store layout and CLI verbs are unchanged.
- **Fixtures/tests/SDK** — committed freestanding `guest/programs/timer.c` +
  `guest/fixtures/timer.elf` (default timerfd/POSIX/itimer/sleep/fork suite, `exec` mode,
  `cpu` mode); kernel `timer_contract` (24 tests + timer/validation unit tests), core
  `timer_contract` end-to-end/snapshot/fork/determinism tests plus blocked/pending-state and
  dead-target rearm snapshot capture unit tests, and a WASM/TS SDK `timer.elf` default+exec
  test.

### 16.2 Deviations and limits

- **Fundamental virtual-time model:** wall clocks/timers advance only when all tasks block
  and the scheduler jumps to the earliest wake-capable deadline (or when arming an already-due
  absolute deadline); wall timers do not fire during a guest busy-loop. CPU time is exactly
  1 ns per retired guest instruction, with no user/system split, host sampling, tick
  quantization or Linux CPU-timer `+1` tick arming offset; `ITIMER_VIRTUAL` and `ITIMER_PROF`
  both use process CPU time.
- **Clock IDs:** clocks 0/1/2/3/7 are supported by `clock_gettime`/`clock_getres`/
  `clock_nanosleep` (1 ns resolution). `timer_create` returns `EOPNOTSUPP` for raw/coarse
  clocks 4/5/6, `EPERM` for alarm clocks 8/9 (simplified root capabilities omit
  `CAP_WAKE_ALARM`), and `EINVAL` for TAI 11/other IDs; `timerfd_create` supports 0/1/7,
  returns `EPERM` for 8/9 and `EINVAL` otherwise. `CLOCK_TAI`, raw/coarse and alarm clock
  behavior are not modeled.
- **Numeric bounds/quirks:** timespec/timeval durations must fit `u64` nanoseconds (overflow
  returns `EINVAL`; Linux clamps to `KTIME_MAX`); periodic arithmetic saturates at `u64`
  limits. Disarmed `SIGEV_NONE` timers report strict zero remaining/interval (avoiding Linux's
  stale hrtimer expiry quirk). `timer_settime`/`clock_nanosleep` ignore extra flag bits (like
  the verified Linux kernel; man pages stricter); `timerfd` flags are strict.
- **Signal model:** standard signals coalesce with no queued realtime payloads; `siginfo_t`
  carries timer fields but not sender pid/uid or fault `si_addr`. At most one signal is
  pending per timer; multiple timers with the same pending signal yield one handler delivery
  while all matching timers finalize/rearm and record overrun. `SIGEV_THREAD` is raw
  process-signal delivery (no libc helper thread creation); `SIGEV_THREAD_ID` requires a live
  same-process target and its timers stop on target thread exit. A pending timer signal whose
  disposition becomes `SIG_IGN` is flushed and periodic timers rearm past now; ignored timers
  stop at expiry (interval retained for interval timers). `SA_RESTART` remains unhonored.
- **Sleeps/timers:** `nanosleep`/`clock_nanosleep` block/yield/snapshot and follow Linux
  remaining-pointer rules (`EINTR` writes remaining, invalid pointer then `EFAULT`, success and
  `TIMER_ABSTIME` ignore it). Process-CPU sleep advances as siblings run; a thread sleeping on
  its own thread CPU clock cannot self-advance. Non-wake-capable timers do not keep an
  all-blocked scheduler alive, so such states become deterministic `Deadlock`. Blocked
  `TimerFdRead` retries by descriptor number like other blocked syscalls. `TFD_TIMER_CANCEL_ON_SET`
  never cancels (no clock setters); `TFD_IOC_SET_TICKS`, `signalfd`, `pselect6`/`select`
  remain absent. Limits are 64 timerfds system-wide and 64 POSIX timers per process.
- **Compatibility/versioning:** workspace/SDK version `0.9.0`; snapshot v8 rejects v7 and
  earlier; WASM ABI 4 unchanged; `DINOEFS` v2 and manifest format 2 unchanged; 112 syscalls.

### 16.3 Verification

- Local gates: `cargo fmt --all --check`; native and wasm32 `cargo clippy ... -- -D warnings`
  clean; `cargo test --workspace` **281 tests pass** (4 ABI, 10 memory, 12 ELF, 28 CPU,
  107 kernel including 24 timer/deterministic-clock contract + 16 unit, 66 core including 7
  timer end-to-end/snapshot/fork contract + 13 unit, 20 CLI, 8 control, 11 MCP, 14
  `dinoe-oci`, 1 WASM ABI v4 unit); WASM release **1,111,902 bytes**, zero imports, ABI 4;
  SDK embed, `bun run typecheck`, `bun test` **29 tests pass** (20 engine SDK including
  `timer.elf` timerfd/posix/itimer/sleep/exec, 9 control); release CLI `0.9.0` `--version`,
  112 syscalls.
- Kernel timer coverage: timerfd create/clock/flags/limits, settime validation order/old
  side effect/disarm interval/absolute past, periodic ticks/read/readv/nonblock/blocking,
  fcntl/lseek/fstat/ioctl/write/dup/refcounts/poll/ppoll/epoll, timerfd blocking pins;
  POSIX create IDs/order/alarm ID-write+sigevent matrix, settime/gettime/disarm/delete,
  pending/ignored/NONE/oneshot states, overrun+siginfo+periodic rearm, delete-pending,
  same-signal coalescing, absolute-past/zero, CPU process/thread timers, thread-target exit,
  `SIGEV_THREAD_ID`; interval timer validation/NULL/old pointer/periodic pending/ignored/
  CPU virtual+prof; blocking nanosleep/clock_nanosleep deadlines, EINTR rem/EFAULT, success/
  absolute rem untouched, unknown flags, CPU sleeps sibling progress, unobserved-timer
  deadlock; snapshot timer validation unit tests for refcounts/targets/pending signals/
  limits/zombies.
- Independent review fixes (regression-tested): wake-capability checks in the scheduler
  timerfd observation predicate (`POLLIN`/armed/`EPOLLIN`/`EPOLLET`/`EPOLLONESHOT`) so
  unwakeable periodic observers deadlock instead of looping; dead `SIGEV_THREAD_ID` wall-timer
  rearm allowed/validated with snapshot/restore/fork fixture mode `target-rearm`; timerfd
  relative-overflow validation before fd lookup; active-CPU-timer cache gating instruction
  scans with snapshot validation; added fork-shared timerfd, exec timer-ID counter and
  observer/overflow regression tests.
- Core/SDK coverage: `timer.elf` deterministic output/zero unsupported syscalls; snapshot
  restore/fork at initial/10/25/50/75/penultimate checkpoints and CPU-mode checkpoints;
  captured blocked TimerFdRead/Sleep/EpollWait/Poll plus pending POSIX and ITIMER_REAL states
  snapshot/restore/fork to identical output; exec preserves interval timers/deletes POSIX
  timers; v8 canonical bytes/version rejection/checksum rejection; WASM/TS default+exec
  timer fixture tests; release CLI timer fixture smoke.


## 17. M3e addendum — synthetic procfs and character devices (implemented, 0.10.0)

Research, verified Linux probes, option comparison and deviations are in
`docs/research/2026-12-24-m3e-proc-devices.md`; the step-by-step implementation plan is
`docs/superpowers/plans/2026-12-24-dinoe-m3e-proc-devices.md`.

### 17.1 Delivered

- **VFS device nodes (`dinoe-kernel::vfs`)** — `DeviceId` (12-bit major / 20-bit minor,
  Linux `new_encode_dev` encoding/decoding), `Node::CharDevice`, `FileKind::CharDevice`,
  `NodeInfo.device`, `NodeMeta::char_default`, builder/creation/validation methods and
  default `/dev` seeding (`/dev` dir, `null 1:3`, `zero 1:5`, `full 1:7`, `random 1:8`,
  `urandom 1:9`, `tty 5:0` mode 0666 root:root, plus `fd`/`stdin`/`stdout`/`stderr`
  symlinks to `/proc/self/fd*`). Device nodes support stat `S_IFCHR`/`st_rdev`,
  `getdents64` `DT_CHR`, hard links, rename/unlink, DAC, chmod/chown/utimensat. New
  `FilesystemImage::new()` includes the defaults; `MemFs::new()` stays root+`/tmp`.
- **Synthetic procfs (`dinoe-kernel::procfs`)** — always-mounted read-only `/proc` that
  shadows preloaded content and never mutates MemFs. Global entries (`uptime`, `version`,
  `stat`, `cpuinfo`, `meminfo`, `loadavg`, `filesystems`, `devices`, `misc`, `cmdline`,
  `mounts`, `self`, `thread-self`, `/proc/sys/kernel/{ostype,osrelease,hostname,version,pid_max}`),
  per-process `/proc/<pid>` and thread `/proc/<pid>/task/<tid>` entries (`cmdline`, `comm`,
  `status`, `stat`, `statm`, `maps`, `environ`, `mounts`, `mountinfo`, `limits`, `cgroup`,
  magic links `exe`/`cwd`/`root`, dirs `fd`/`fdinfo` and numeric fd links/files), modes/
  ownership/ptrace-style inspection policy (cross-uid denies `maps`/`environ`/`exe`/`cwd`/
  `root`/`fd*`) and `fd`/`fdinfo` directories; `fdinfo` reports the full `F_GETFL` status
  flags including `O_LARGEFILE`/`O_NONBLOCK`/`O_APPEND`; deterministic path-hash inodes;
  dynamic generation bounded to 1 MiB per read, and kernel path resolution across
  MemFs/procfs symlinks (bounded at 40, DAC checked per directory). Proc open writes return
  `EACCES`; mutations return `EACCES`/`EXDEV` and never touch hidden content; `lseek(END)`
  on proc files returns `EINVAL`. Preloaded content under `/proc` is never executable
  (`execve`/`#!` interpreters reject resolved `/proc` paths with `EACCES`).
- **Process metadata and VM regions** — `Process` gains `exe_path`, `comm`, `cmdline`,
  `environ` (64 KiB cap each), `start_time_ns` and `vm_regions`; `VmRegion` tracks
  page-aligned protections/labels/offsets through `mmap`/`munmap`/`mprotect`/`brk`, initial
  loader mappings (`[stack]` labelled), fork and atomic exec commit (canonical executable
  path; interpreter path for shebang; adjusted argv; failed exec rolls back). Zombies clear
  live exe/cmdline/environ/vm metadata while retaining comm; snapshot validation requires
  exact VM-region/address-space protection coverage plus canonical labels/offsets. VM
  tracking is capped at 16,384 regions per process; operations that would split beyond the
  cap fail atomically (`mprotect`/`mmap`/`munmap` `ENOMEM`; `brk` returns the old break).
- **Syscalls and device semantics** — `mknodat` (AArch64 asm-generic 33; `S_IFCHR` root-only,
  `S_IFREG` regular creation, block/FIFO/socket `EOPNOTSUPP`, proc `EACCES`) brings the
  surface to **113 syscalls**. Char devices implement verified null/zero/full/random/urandom/
  tty behavior (bad-pointer rules, ENOSPC, deterministic shared SplitMix64 entropy, ENXIO for
  tty/unknown, no-op lseek 0, `ftruncate` EINVAL, private `/dev/zero` mmap, poll readiness,
  epoll registration `EPERM`), proc files support offset reads, `/proc/self/fd/N` reopens
  path-backed descriptors at offset 0 and clones non-path descriptors with refcounts, and
  `/dev/fd` works. `stat`/`lstat` on `/proc/<pid>/fd/N` and `/dev/std{in,out,err}` reports
  `S_IFIFO|0600` for stdio and pipes with the same synthetic inode as `fstat`; cross-uid
  `fd`/`fdinfo` directory opens/listings return `EACCES`; `fdinfo` reports full status flags.
  `mknodat` applies setgid-parent stripping exactly like `open(O_CREAT)`. Path resolution
  treats a trailing slash as requiring a final directory (following a final symlink and
  rejecting file creation/deletion/rename with Linux `ENOTDIR`/`EISDIR`/`ENOENT` semantics).
  Fixed AArch64 `fcntl` flags to the real `arch/arm64` values
  (`O_DIRECTORY=0o40000`, `O_NOFOLLOW=0o100000`, `O_DIRECT=0o200000`,
  `O_LARGEFILE=0o400000`), which previously misdecoded musl `O_LARGEFILE` as `O_NOFOLLOW`;
  `F_GETFL`/`fdinfo` include `O_LARGEFILE` for file/dir/device/proc descriptors like Linux.
- **Formats and integration** — `DINOEFS` bumps **v2 -> v3** (canonical char-device groups;
  v1/v2 decode preserved); snapshot bumps **v8 -> v9** (process proc metadata, VM regions,
  char/proc fd entries, validation); host rootfs collection preserves char devices on
  Linux/macOS and rejects block/FIFO/socket nodes; OCI layers accept `EntryType::Char`
  (zero size, 12/20-bit bounds, replacement/whiteouts/hard links) while still rejecting
  block/FIFO/socket/other types; CLI `run`/`create` add `--device
  GUEST=MAJOR:MINOR[:OCTAL_MODE]`; control/image extras apply in deterministic
  dirs/files/devices/symlinks order and all image/rootfs/OCI builders seed `/dev` defaults
  only for paths still missing after preloads (so host `/dev/fd`-style symlinks and
  preloaded `/dev/null` files never collide or get overwritten); WASM ABI bumps **4 -> 5**
  with additive `dinoe_sandbox_add_char_device[_with_mode]`,
  `dinoe_fsimage_add_char_device[_with_mode]`, `dinoe_fsimage_new_empty` and
  `dinoe_fsimage_add_default_devices` exports; snapshot v9 validation requires canonical
  device paths (never `/proc`) and canonical synthetic proc-file paths; TS adds
  `SandboxBuilder.charDevice`, `SandboxRunOptions.devices`,
  `FilesystemImage.createEmpty`/`addDefaultDevices`/`addCharDevice`,
  `LocalSandboxStore.create({devices})` and rootfs device collection; main entry remains
  Node-free and WASM zero-import.
- **Fixture/tests/release** — `guest/programs/procdev.c` + `procdev.elf` (default check,
  `staged` snapshot split, `exec-script`, `show-meta`, `check-extra` modes); new kernel
  `proc_device_contract` (12 tests including setgid `mknodat`, hidden-`/proc` `execve`,
  fdinfo/flags/pipe-stat, trailing-slash and numeric-sort regressions + process/vfs/procfs
  unit tests), core `proc_device_contract` (6 tests + M3e validation unit tests), DINOEFS
  v3 malformed/roundtrip tests, OCI char layer
  tests, control/CLI/device tests (including rootfs `/dev/fd` symlink imports), WASM ABI 5
  unit tests and TS device/OCI/store parity tests; version **0.10.0**. Manifest format 2
  and store layout unchanged.

### 17.2 Deviations and limits

- **Procfs scope:** one read-only synthetic mount; no configurable mounts/namespaces/cgroups/
  sysfs/net, no `/proc/<tid>` root entries, `smaps`/`numa_maps`/`pagemap`/`kcore`/`mem`, no
  writable proc files or `PR_SET_NAME`/comm writes; unsupported names return `ENOENT`.
  Generated content formats follow Linux field names/order with deterministic synthetic
  values; caps are simplified to zeros. `cmdline`/`environ` are truncated at 64 KiB;
  generated files at 1 MiB; builder preloads without a guest executable path use
  `/memfd:dinoe`; initial ELF/loader segment names are not labelled in maps (guest `mmap`
  file names, `[heap]`, `[stack]` are). Proc write opens return `EACCES` for all files
  (Linux some pid files open then fail write with `EINVAL`); mutations return `EACCES` or
  `EXDEV` rather than exact per-file Linux errnos; cross-uid fd/fdinfo directories and
  entries return `EACCES`; open proc files are path-based and can
  fail after the target process/thread is reaped. Cross-uid inspection uses a simplified
  matching uid+group FSCREDS policy (no dumpable/ptrace LSM nuances, no gid-only matching).
- **Device model:** only char `null/zero/full/random/urandom/tty` behavior plus metadata-only
  unknown char ids (open `ENXIO`); no block/FIFO/socket nodes; `mknodat` supports char and
  regular nodes only; root = effective uid 0 with simplified capabilities. `ioctl` returns
  `ENOTTY` for every char device (Linux random/full driver-specific errors differ);
  random/urandom share SplitMix64 with `getrandom` and ignore writes (no entropy pool or
  blocking); `/dev/zero` mmap supports private mappings only (`MAP_SHARED` absent globally);
  no splice/sendfile device fast paths; devices/pipes/proc descriptors are path-based where
  applicable (open file offsets copied on dup/fork as before): unlinking or replacing the
  path behind an open device fd can make later I/O/fstat fail or observe the replacement.
  Default `/dev` nodes are
  seeded in new images and builder sandboxes without an image; `MemFs::new()` and old v2
  images keep their original tree until explicit nodes are added; explicit preloads win and
  fill defaults only for missing paths; a preloaded regular `/dev/null` overrides the
  built-in device and writes accumulate.
- **VM region table:** per-process VM regions are capped at 16,384 (the default page
  budget); configurable larger page budgets cannot create more regions, and operations that
  would exceed the cap fail with `ENOMEM` (or keep the old `brk`) atomically.
- **Snapshot/format/integration:** snapshot v9 rejects v8 and earlier; `DINOEFS` v3 encodes
  char groups canonically and decodes v1/v2; old images without defaults gain none
  implicitly at decode time. Host rootfs decodes host `dev_t` for Linux/macOS only and
  rejects out-of-range/other special entries; OCI char entries require zero size and
  12/20-bit ids and reject root paths; `--device` mode is octal and defaults 0666; MCP has
  no new device-extra args (rootfs/OCI images carry devices; inline MCP extras unchanged).
- **AArch64 fcntl correction:** `O_DIRECTORY`/`O_NOFOLLOW`/`O_DIRECT`/`O_LARGEFILE` now use
  the real `arch/arm64` values instead of asm-generic values; compiled guest fixtures using
  the old constants were rebuilt (`m1.elf`, `procdev.elf`).

### 17.3 Verification

- Full local gates: `cargo fmt --all --check`; native and wasm32 `cargo clippy ... -D
  warnings`; `cargo test --workspace` (counts in README); release WASM build zero imports
  ABI 5 (`1,240,909` bytes at M3e); SDK embed/typecheck/Bun tests (32 pass); release CLI
  `0.10.0`, 113 syscalls; `procdev.elf` default/root/staged/snapshot-split/exec-script modes;
  hidden `/proc` shebang exec rejected; rootfs `/dev` symlink import verified.
- Real Alpine 3.22 OCI smoke (root, default limits): `/dev` listing and `stat` show standard
  char nodes (null/zero/full/random/urandom/tty) and fd symlinks; `cat`/`head` of
  `/proc/version`, `/proc/uptime`, `/proc/mounts`, `/proc/self/{status,stat,maps,fd}`;
  readlink `exe` -> `/bin/busybox`, `cwd` -> `/`, fd0/1 pipes (BusyBox `test -p
  /proc/self/fd/0` succeeds); BusyBox `ps`, `mount`, redirections, `/dev/full` ENOSPC and
  `dd` from `/dev/zero` work; proc mutations are denied (`EACCES`); shell tooling no longer
  misreads musl `O_LARGEFILE` as `O_NOFOLLOW`.
- Malformed-input coverage: v3 char group bounds/empty paths/duplicates/missing
  parents/truncation, OCI char bounds/root/size/hardlinks/whiteouts/block rejection,
  snapshot VM-region/address-space mismatch and zombie cleanup, proc path traversal/hidden
  `/proc` shadowing/DAC/cross-uid/lifecycle, bad device pointers/flags/mmap/mknod privileges,
  CLI/SDK device bounds and atomic failure behavior.

## 18. M3f addendum — shared and write-back mappings (implemented, 0.11.0)

M3f implements the roadmap's shared/write-back mapping slice on top of M3e without changing
the manifest format 2, store layout, `DINOEFS` v3 filesystem image format or WASM ABI 5.
Workspace/SDK version becomes **0.11.0**; snapshot bumps **v9 -> v10** and rejects v9 and
earlier; the syscall surface grows to **114** (`msync = 227`).

### 18.1 Delivered

- **Guest memory (`dinoe-mem`) —** plain serializable `SharedBacking::{File { inode, detached },
  Anonymous { id }}` and `SharedPage { backing, offset, dirty }` per page, with maintained
  shared/dirty counters, `map_shared`/`shared_page_at`/`shared_page_copy`/`shared_entries`/
  `dirty_shared_entries`/`refresh_shared_page`/`clear_shared_dirty`, shared-aware `regions()`
  and strict `validate()` (alignment, valid backing ids, counts). `write` marks shared pages
  dirty; `refresh_shared_page` updates data host-side while preserving per-mapping `prot`.
- **Filesystem/kernel (`dinoe-kernel`) —** `MemFs::{inode_info, read_inode_at,
  write_inode_existing_at, set_inode_mode, next_inode}` provide stable inode-id I/O that
  clamps writes to current file length, updates timestamps and exposes the allocator bound.
  `Kernel` tracks `next_anon_shared_id` and `fs_generation`; `shared_file_page_read`/
  `shared_file_page_write` implement zero-padded page reads and clamped write-back
  (privilege bits cleared with writer credentials when bytes are written). `sys_mmap`
  supports `MAP_SHARED` regular files, `MAP_SHARED|MAP_ANONYMOUS` and shared `/dev/zero`;
  permissions require readable fds (writable for shared `PROT_WRITE`), global page-aligned
  offset, page/region budgets; `MAP_SHARED_VALIDATE` is accepted as shared for
  files/`/dev/zero` and rejected for anonymous mappings; unknown flags/type remain `EINVAL`.
  File mappings prevalidate `offset + length` (`EOVERFLOW` like probed Linux), inode kind
  and initial bytes before replacing memory, so a failed `MAP_FIXED` preserves the old
  mapping. `VmRegion` carries `shared` and the backing `file_inode` (None for
  anonymous/zero/heap/stack/loader regions); merge requires matching shared flag and file
  inode, so recreated paths never merge with an older detached VMA, and `/proc/maps` prints
  `s` for shared and `p` for private mappings. `sys_msync` validates flags/alignment/zero
  length and walks VM regions using the verified Linux gap rules, flushing dirty file pages.
  `sys_munmap`/`MAP_FIXED` flush dirty file pages before dropping memory. File content/size
  and namespace mutations (`write`/`writev`, `sendfile`, `ftruncate`, `open(O_TRUNC)`,
  `unlink`, `rename`) bump `fs_generation`; `msync`/write-back paths flush dirty aliases.
- **Core (`dinoe-core`) —** `Sandbox` keeps `shared_synced_generation` and reconciles shared
  pages at every CPU instruction, syscall outcome/retry, signal/fault delivery and before
  returning from `run_steps`/`run`: dirty pages are written back by inode (or propagated for
  anonymous/detached backings) to every alias keyed `(backing, offset)` across all address
  spaces; when the kernel `fs_generation` changed since the last sync, clean attached file
  pages refresh from the current inode (zero-filling past EOF, detaching missing inodes).
  This gives immediate mapping/file/alias/fork coherence while preserving plain deterministic
  state. Snapshot v10 validation checks shared flags/protection coverage, VM-region file
  inode bounds, each shared file page backing matching its region inode, attached inode
  regular-file status, detached-inode absence with `0 < inode < MemFs::next_inode`,
  anonymous id `< next_anon_shared_id`, and a constant `offset - page_addr` layout relation
  per anonymous id across mprotect splits, partial unmaps and forks (covering duplicate
  offsets/nonlinear reuse) plus contiguous per-region offsets; `validate_machine` also
  rejects `next_anon_shared_id == 0` and invalid shared metadata. Restore initializes the
  synced generation from kernel state.
- **Fixture/verification —** new `guest/programs/shared.c` + `shared.elf` (default checks for
  permissions/flags/msync/alias/file visibility/fork shared vs private/anon/zero/
  `clear_child_tid` shared write/maps/truncate/EOF/unlink/rename/O_TRUNC/munmap and a
  `staged` mode with a recreated-path adjacent-inode `MAP_FIXED` VMA plus forked
  file/anon/detached shared mappings across snapshot split); kernel `shared_mapping_contract`
  (5 tests, including `MAP_FIXED` overflow preservation and maps `s`/`p`), core
  `shared_mapping_contract` (2 tests), mem contract shared tests, core M3f validation unit
  test (region inode mismatch, future detached inode, anonymous layout corruption), CLI
  `shared.elf` default/staged test, ABI 114-syscall count assertion, SDK/WASM `shared.elf`
  test and 33 Bun tests total.

### 18.2 Deviations and limits

- **Coherence/performance model:** no page-cache eviction/swap or fault-driven page-in;
  shared pages are per-address-space copies with deterministic reconciliation at
  instruction/syscall/signal/fault boundaries rather than a kernel CC/page cache. Single
  host thread execution makes those boundaries exact; guest threads/processes do not race.
- **EOF/SIGBUS:** mapping pages beyond EOF stay accessible zero-filled instead of raising
  `SIGBUS` (existing M1/M2b2 deviation); write-back never extends a file and clamps to the
  current EOF, so partial-tail bytes beyond EOF are discarded/cleared by truncate/extension
  refresh. `msync` validates flags/alignment/VMA gaps as probed; ranges whose `addr+len`
  overflows return `ENOMEM` instead of Linux's wrap edge; `MS_ASYNC`/flags 0 are accepted but
  write-back is immediate; `MS_INVALIDATE` is a validated no-op beyond normal refresh;
  `madvise` remains a no-op (no `DONTNEED` eviction).
- **Mapping types/backing:** no `memfd_create`, POSIX `shm_open` or SysV SHM; anonymous
  shared mappings exist only via `MAP_SHARED|MAP_ANONYMOUS` and `/dev/zero`, shared across
  `fork` only. Other char devices remain `ENODEV`. `MAP_SHARED_VALIDATE` accepts only the
  normal allowed flag set; no `MAP_SYNC`/validate-only flags. Shared file backing is stable
  by inode id (rename/hard links work); after the last link is removed mappings become
  `detached` and retain alias data/snapshot validity without a path, while the existing
  path-based descriptor deviations remain. VMAs record the backing file inode so only same-
  inode contiguous mappings merge; recreated paths never merge with an older detached VMA.
  Shared write-back clears setuid/setgid with the writer task's credentials and updates
  mtime/ctime; private mappings retain eager copy semantics. File offset+length overflow
  returns `EOVERFLOW` (probed Linux) and `MAP_FIXED` failures leave old mappings untouched.
  File-backed shares are bounded by the existing page/file/page-budget limits and the
  16,384-region VM cap.

### 18.3 Verification

- Full gates: `cargo fmt --all --check`; native and wasm32 `cargo clippy ... -D warnings`;
  `cargo test --workspace` (325 tests, counts in README); release WASM build zero imports
  ABI 5 (`1,272,900` bytes at M3f); SDK embed/typecheck/Bun tests (33 pass); release CLI
  `0.11.0`, 114 syscalls; `shared.elf` default/staged/snapshot-split smoke; real Alpine 3.22
  AArch64 probes (including mmap offset overflow `EOVERFLOW` + `MAP_FIXED` preservation) and
  smoke for shared file/anon/zero writeback/fork/msync/truncate/EOF/maps.
- Malformed-input coverage: shared metadata/count/backing/offset/region mismatch validation,
  detach/inode/anon-id corruption, region-inode mismatch, future detached inode ids,
  anonymous offset-address layout corruption across splits/forks, DINOEFS/OCI unchanged
  cases, CLI/SDK/TS shared fixture.


## 19. M3g addendum — host-mediated registry OCI pull and network policy (implemented, 0.12.0)

M3g implements the registry pull/policy slice of the M3 roadmap on top of M3f without
changing the WASM engine contract or guest ABI: snapshot stays **v10**, WASM ABI **v5**,
syscalls **114**, `DINOEFS` **v3** and manifest format **2**; workspace/SDK version becomes
**0.12.0**. Registry access happens only as an explicit host-side `create` action; guests and
MCP tools remain network-free.

### 19.1 Delivered

- **Reference/policy (`dinoe-oci::reference`, `registry` feature) —** bounded OCI/Docker
  reference parser `ImageReference::parse` (≤1024 bytes, ASCII, Docker Hub defaults
  `docker.io`/endpoint `registry-1.docker.io`, legacy `index.docker.io` alias, `library/`
  normalization, optional tag/digest with digest pull target, repository grammar ≤255,
  tag ≤128, host/label/port/IPv4/bracketed-IPv6 validation, loopback detection, canonical
  display). `RegistryPolicy` is deny-all by default with exact validated `host[:port]`
  allowlist entries (≤64), opt-in `allow_insecure_loopback_http` (permit HTTP loopback
  URLs), `loopback_http_endpoint` (select HTTP for the initial loopback registry endpoint;
  requires permission and otherwise endpoints stay HTTPS), and `require_digest`.
  Every constructed/resolved URL (registry, token realm, redirect) is checked for scheme,
  exact host/port match (default-port semantics), ASCII/control/userinfo/fragment/length
  (≤2048) rules before transport.
- **Shared importer (`dinoe-oci::importer`) —** extracted `BlobSource` trait and
  `apply_image_manifest` (manifest/schema/mediaType/config-descriptor/layer-mediaType/
  config architecture/os/rootfs/diff_ids/DiffID validation + bounded layer application)
  used by both `LayoutReader` and the registry source; existing M3b layout/layer semantics,
  messages and tests are preserved.
- **Registry protocol (`dinoe-oci::registry`) —** transport-agnostic pull client over
  `RegistryTransport` (`GET` request with URL/headers/`max_body`; response status, headers,
  bounded body). It implements manual redirect handling (301/302/303/307/308, ≤5 hops,
  absolute/root-relative Location, policy check per hop, permanent Authorization stripping
  after cross-origin), anonymous Bearer challenge parsing/token exchange
  (`token`/`access_token`, ≤2 acquisitions per request, token ≤16 KiB, response ≤64 KiB,
  challenge ≤8 KiB, memory-only per-pull cache, percent-encoded service/scope, no auth on
  token/cross-origin requests, explicit non-Bearer/malformed errors), status/error
  sanitization (bounded OCI `errors`/OAuth error extraction, no raw body dump), and
  Content-Type (`application/vnd.oci.image.index|manifest.v1+json`, parameters ignored)
  plus strict `Docker-Content-Digest`/requested-digest/descriptor-size/SHA-256 verification.
  Root index traversal mirrors M3b (first `linux`/`arm64` variant absent/v8, unknown media
  types skipped, depth ≤8, descriptors ≤4096, metadata ≤64 MiB, JSON ≤4 MiB, layer ≤64 MiB),
  then applies config/layers through the shared importer and validates the final image
  against `Limits`. `import_registry`/`import_registry_empty` add defaults or leave them to
  callers like layout import.
- **Native transport (`ureq` feature) —** `UreqTransport` using `ureq 3.6` (`rustls` feature,
  no HTTP gzip feature) with `http_status_as_error(false)`, `max_redirects(0)`, `proxy(None)`,
  60 s configurable global timeout, 64 KiB response-header cap and
  `BodyWithConfig::limit(max_body).read_to_vec()` mapping `BodyExceedsLimit` to
  `ResponseTooLarge`; unrelated obs-text/non-UTF-8 response headers are preserved lossily
  while protocol-consumed headers are parsed strictly; no TLS bypass/custom-CA or automatic
  compression; compiled only for native CLI/feature users, never into `dinoe-wasm`.
- **CLI —** `create` gains `--oci-image REF` (conflicts with `--oci`/`--oci-ref`/`--rootfs`),
  repeatable `--registry-allow HOST[:PORT]` (requires `--oci-image`),
  `--registry-allow-insecure-loopback-http` (permit loopback HTTP URLs),
  `--registry-loopback-http-endpoint` (use HTTP for the initial loopback registry endpoint;
  requires the permission) and `--registry-require-digest`. Pulled images
  apply extras (`--file`/`--dir`/`--symlink`/`--device`) in the same order as `--oci`,
  validate limits, and atomically persist the unchanged manifest format-2 store entry;
  failed pulls/policy errors create no sandbox/partial state.
- **TypeScript host SDK —** new `sdk/typescript/src/oci-registry.ts` implements the same
  reference/policy/URL/redirect/anonymous-Bearer/token/digest/size/streaming-body/header
  limits with direct HTTP/1.1 GETs over `node:net`/`node:tls` sockets (never ambient proxy
  environment or fetch, `Accept-Encoding: identity`, `Connection: close`, manual timeout,
  bounded header/body framing including Content-Length/chunked+trailer/close-delimited,
  TLS verification/SNI, cross-origin Authorization stripping) and exports
  `parseImageReference`/`openRegistryImage`/`RegistryPolicy`/bounds.
  `control.ts` adds `CreateOptions.ociImage`/`registryPolicy` (including
  `loopbackHttpEndpoint` separate from `allowInsecureLoopbackHttp`) with mutual-exclusion
  and required-policy checks, extracts shared `applyOciManifestBytes` reused by
  local-layout and registry paths (both enforcing ≤256 layers and ≤256 MiB cumulative
  declared layer blob size), preserves extras/default-device order, and leaves the main
  browser WASM entry unchanged.
- **Versions/tests/docs —** workspace/SDK `0.12.0`; new Rust reference/registry/transport/CLI
  contract tests and TS registry tests; updated READMEs, research §6 verification, plan and
  this addendum.

### 19.2 Deviations and limits

- **Pull-only, host-only:** GET manifests/blobs for `linux/arm64` with M3b's six OCI layer
  media types/digests only; no push, HEAD, Range/resume, tags/referrers/deletion, mirrors,
  retries, persistent cache/lockfile, descriptor `urls`, OCI runtime config or Docker
  schema 2 media types. No network path for guests (sockets remain M3h); MCP tools stay
  host-path/network-free. No registry metadata is persisted; tag pulls are mutable and
  digest references/`require_digest` pin content.
- **Explicit policy:** every registry, token-realm and redirect `host[:port]` must be
  explicitly allowlisted (no wildcards/defaults); HTTPS required except opt-in HTTP for
  literal loopback hosts, with permission (`allowInsecureLoopbackHttp`/flag) separate from
  initial-endpoint scheme selection (`loopbackHttpEndpoint`/flag, which requires
  permission); env proxy disabled; no custom CA/OS trust toggle/TLS bypass; unrelated
  obs-text response headers are preserved lossily; allowlisted hosts are caller-trusted
  (no DNS/IP pinning or wildcard suffix entries).
- **Auth scope:** anonymous Bearer challenge/token exchange and unauthenticated registries
  only; no Basic/private credentials, secret storage, refresh tokens/hints, push scopes or
  proxy auth; 401/404/429/5xx are explicit failures without hidden retries.
- **Bounds:** reference 1024 bytes, repository 255, tag 128, host 253/label 63, allowed hosts
  64, URL 2048 bytes, redirects 5, auth acquisitions 2, token response 64 KiB, token 16 KiB,
  challenge 8 KiB, response headers 64 KiB (Rust `ureq` enforces while reading; TS raw
  socket HTTP/1.1 requests measure header bytes and reject/stream-bound bodies without
  ambient proxies; Bun 1.3.14 Linux `node:http` was found to honor and cache proxy env),
  sanitized/truncated errors, one 60 s request timeout,
  plus M3b JSON 4 MiB/blob 64 MiB/256 layers/256 MiB cumulative declared layer blob size/
  depth 8/descriptors 4096/metadata 64 MiB/final `Limits`.
  Snapshot v10, WASM ABI 5, 114 syscalls, `DINOEFS` v3 and manifest format 2 are unchanged.

### 19.3 Verification

- Full gates: `cargo fmt --all --check` clean; `cargo clippy --workspace --all-targets --
  -D warnings` and wasm32 `dinoe-wasm` clippy clean; `cargo test --workspace` **340 tests
  pass** (4 ABI, 12 memory, 12 ELF, 28 CPU, 129 kernel, 78 core, 26 CLI, 11 control-plane,
  11 MCP, 28 `dinoe-oci` [11 layer, 4 layout, 2 reference, 8 registry protocol, 2 `ureq`
  transport, 1 unit], 1 WASM); Bun **40 tests pass** across 3 files (22 engine, 11
  `LocalSandboxStore`, 7 registry) with clean typecheck; release WASM **1,273,195 bytes**,
  **0 imports**, ABI **5**; release CLI `dinoe 0.12.0`.
- Real registry smoke: release CLI and TS `LocalSandboxStore` pulled Docker Hub
  `alpine:3.22` using explicit allowed hosts `registry-1.docker.io`, `auth.docker.io`,
  `production.cloudfront.docker.com`; both produced `fs.dinoefs` byte-identical to M3b
  local `--oci` layout import and executed BusyBox printing `3.22.8`/`aarch64`. CLI local
  loopback HTTP auth/token/extras tests pass; redirect/cross-origin Authorization stripping
  is covered by Rust registry contract and TS loopback tests; policy denial creates no sandbox.
- Malformed-input/security coverage: reference grammar/defaults/limits, policy denial before
  transport (default deny, require_digest, allowlist cap, port/scheme/loopback-HTTP/token-
  realm/redirect restrictions), cross-origin Authorization stripping and same-origin
  retention, token cache/refresh/acquisition cap, combined Basic+Bearer challenge headers,
  malformed/oversized challenges/tokens, C1 control sanitization, same-origin redirect auth,
  `access_token` fallback, response-header byte cap/cancel,
  sanitized OCI/OAuth error extraction, Content-Type/Docker-Content-Digest/pinned-root/
  descriptor digest+size/blob mismatch, streaming body caps for manifest/config/layer/token,
  layer-count/cumulative-layer-size caps, non-ASCII obs-text response headers, decoupled
  loopback HTTP permission vs initial-endpoint scheme, nested index depth/descriptor/metadata
  caps, shared layout/registry apply byte parity and failed-create no-partial-state assertions.


## 20. M3h1 addendum — deterministic AF_UNIX sockets and local IPC (implemented, 0.13.0)

M3h1 implements the first socket/local-IPC slice of the M3 roadmap without changing the
WASM engine contract or host control-plane API: workspace/SDK version becomes **0.13.0**;
implemented ABI grows from 114 to **128** AArch64 asm-generic syscalls (`socket=198`,
`socketpair=199`, `bind=200`, `listen=201`, `accept=202`, `connect=203`, `getsockname=204`,
`getpeername=205`, `sendto=206`, `recvfrom=207`, `setsockopt=208`, `getsockopt=209`,
`shutdown=210`, `accept4=242`); snapshot bumps **v10 -> v11** and rejects v10/earlier.
WASM ABI stays **5** (no new imports/exports), `DINOEFS` stays **v3**, manifest format **2**;
guests/MCP never access host filesystems, host sockets or host networks. Research, real
Linux 6.8 arm64 probes, comparisons and detailed deviations are in
`docs/research/2026-12-24-m3h1-unix-sockets-ipc.md`.

### 20.1 Delivered

- **ABI (`dinoe-abi`) —** `Sysno` variants/names/values above; new Linux errno values
  (`EPROTO=71`, `ENOTSOCK=88`, `EDESTADDRREQ=89`, `EMSGSIZE=90`, `EPROTOTYPE=91`,
  `ENOPROTOOPT=92`, `EPROTONOSUPPORT=93`, `ESOCKTNOSUPPORT=94`, `EOPNOTSUPP=95`,
  `EAFNOSUPPORT=97`, `EADDRINUSE=98`, `EADDRNOTAVAIL=99`, `ECONNRESET=104`, `ENOBUFS=105`,
  `EISCONN=106`, `ENOTCONN=107`, `ECONNREFUSED=111`, `EALREADY=114`, `EINPROGRESS=115`) with
  return decoding; pinned `socket` constants `AF_UNIX`, stream/dgram/seqpacket, nonblock/cloexec,
  `SOL_SOCKET`/`SO_*` subset, `SHUT_*`, `MSG_*`, sockaddr path/abstract limits and fixed
  bounds (`SOCKET_STREAM_BUFFER_BYTES=64 KiB`, `SOCKET_PACKET_MAX_BYTES=32 KiB`,
  `SOCKET_PACKET_QUEUE_PACKETS=32`, `SOCKET_PACKET_QUEUE_BYTES=64 KiB`,
  `SOCKET_MAX_BACKLOG=127`).
- **VFS (`dinoe-kernel::vfs`) —** `Node::Socket(Option<u64>)`, `FileKind::Socket`,
  `create_socket_at`/owner lookup/set by inode, `socket_bindings` for snapshot validation;
  S_IFSOCK stat, `DT_SOCK` getdents, hardlink/rename/unlink owner semantics. Socket nodes are
  runtime-only: `DINOEFS` export rejects them; image wire format remains v3.
- **Socket kernel module (`dinoe-kernel::socket`) —** bounded `Kernel.sockets` table (64
  default `Limits.max_sockets`), endpoint objects (`Socket`, `SocketKind`,
  `SocketState::{Unconnected,Listening,Stream,Seqpacket,Dgram}`, `UnixAddress`,
  `PeerCred`, `Packet`, `Datagram`, `DgramPeer`) with deterministic ids/autobind counters;
  `FdEntry::Socket { id }` integrated across fd/dup/dup3/fork/fcntl/lseek/fstat/stat/procfs
  fd (`socket:[id]`, flags/stat), epoll interests, sendfile/mmap/fchdir/ftruncate
  rejections and `read`/`write`/`readv`/`writev`. `O_NONBLOCK` is a shared socket status
  flag across dup (pipes unchanged).
- **Address/binding semantics:** pathname addresses raw as supplied (relative paths created
  relative to cwd, raw name returned by getname; max 107 UTF-8 bytes + NUL; final symlink
  not followed on bind, followed on connect; DAC create/traverse/write checks, umask,
  setgid parent rules); abstract names per socket type (Linux-verified: different types may
  share a name; same-type duplicate `EADDRINUSE`; lookup matches name+type; missing matching
  type `ECONNREFUSED`); empty explicit abstract name (`addrlen=3`) distinct from deterministic
  autobind (`addrlen=2`, `\0` + five lowercase hex digits from `next_autobind_id`).
  Pathname unlink/rename/hardlink/stale-node/rebind behavior matches probes; closing a bound
  socket clears live node ownership leaving stale paths (`ECONNREFUSED`, `EADDRINUSE`).
- **Stream/seqpacket lifecycle:** `socket`/`socketpair` type+protocol+flag validation
  (protocol 0/1 accepted, others `EPROTONOSUPPORT`; domain `AF_UNIX` only; raw/inet rejected),
  nonblocking/cloexec fd flags; bind/listen (bound required, backlog+1 effective capacity,
  re-listen allowed, connected/dgram errors)/accept/accept4 (flags validation, address
  truncation output, nonblocking `EAGAIN`, blocking wait, queue ref transfer, accepted
  local/peer names and credentials); connect (unbound client keeps empty local name,
  connected `EISCONN`, listener `EINVAL`, bound non-listener `ECONNREFUSED`, pathname
  `EPROTOTYPE` mismatch, abstract type lookup, full-backlog nonblock `EAGAIN`/blocking wait,
  listener close/unlink wakeups); half-close `shutdown` flags (`SHUT_RD` keeps buffered data
  readable then EOF and rejects peer send with EPIPE; `SHUT_WR` peer EOF/half-close RDHUP;
  `SHUT_RDWR` HUP+RDHUP; idempotent, persistent across later connect); peer close buffered
  drain then EOF; listener close resets queued unaccepted clients (`ECONNRESET` + poll
  `POLLERR|POLLHUP|POLLRDHUP`); EPIPE queues `SIGPIPE` unless `MSG_NOSIGNAL`.
- **Data plane/options:** stream byte queues with `MSG_PEEK`/`MSG_TRUNC`, zero-length send,
  nonblocking partial writes and atomic blocking small writes (≤64 KiB), full-buffer EAGAIN;
  seqpacket/dgram message boundaries, zero-length packets, PEEK/TRUNC full-length returns,
  `EMSGSIZE` >32 KiB, 32-packet/64 KiB queue caps, blocking queue waits, datagram explicit
  destination resolution/self-send/connected default send/reconnect/peer-close
  (`ECONNREFUSED` then `ENOTCONN`)/SHUT_WR/SHUT_RD semantics, source addresses (empty for
  unbound), readv/writev packet gather/scatter; stream/seqpacket `recvfrom` source address
  (empty/0 length when unnamed); getsockname/getpeername/accept address truncation rules;
  `getsockopt`/`setsockopt` optlen/copy/truncation/NULL/EFAULT/ENOPROTOOPT/ENOTSUP matrix
  (`SO_TYPE`, `SO_DOMAIN`, `SO_PROTOCOL`, `SO_ACCEPTCONN`, `SO_ERROR`, `SO_PEERCRED`
  12-byte `struct ucred` captured from effective uid/gid + tgid on creation/listen/connect/
  accept, `SO_SNDBUF`/`SO_RCVBUF` fixed 65536, `SO_REUSEADDR`/`SO_PASSCRED` booleans).
- **Readiness/blocking:** `ppoll`/`epoll` socket readiness masks matching probes
  (unconnected stream `POLLOUT|POLLHUP`, listener queue `POLLIN`, stream/seqpacket data/
  half-close/RDHUP/full-close HUP/reset ERR, full buffer no POLLOUT, dgram queue/source/read
  shutdown RDHUP); `EPOLLIN/OUT/RDHUP/HUP/ERR` mapping and epoll interest clone/release refs;
  `BlockReason::{SocketRead,SocketAccept,SocketWrite,SocketConnect}` with wake readiness,
  reference pinning (read/accept/write; connect unpinned), accept/backlog-close wakes,
  listener pin persistence on closed-fd retry, signal delivery releasing the pin and
  returning `EINTR` after handler return, and deterministic retry-by-fd semantics consistent
  with existing pipes/eventfds.
- **Snapshot v11/validation —** serializes socket table, `next_socket_id`,
  `next_autobind_id`, queues/peers/addresses/credentials/bindings/pins; validates socket
  limit, ids/autobind counter, refs exact against fds+epoll+accept queues+blocked pins,
  kind/state compatibility, address validity, per-type abstract uniqueness, peer symmetry,
  close flags, packet/stream/queue bounds, dgram targets, pathname inode ownership in both
  directions, no exposed queued children, blocked-wait bounds/targets and id bounds; rejects
  v10/earlier; core validation calls it for every restore; snapshot/restore/fork roundtrips
  deterministic.
- **Guest fixture (`guest/programs/socket.c` -> `socket.elf`) —** freestanding deterministic
  fixture covering stream socketpair data/peek/flags/readv/writev/nonblocking partial/full
  queue, shutdown half-close/SHUT_RD/EPIPE/SIGPIPE suppression/poll masks, pathname
  stream bind/listen/connect/accept/names/peercred/DAC permissions/unlink/stale/rebind,
  abstract namespace per-type sharing/autobind, datagram paths/unbound sources/connect/
  reconnect/peer close/zero-length/PEEK/TRUNC/readv/shutdown, seqpacket boundaries/trunc/
  zero/EOF/type mismatch, epoll readiness, option validation and dup/cloexec shared flags.
  Verified under the WASM engine, native core/CLI, and real Linux 6.8 arm64 Alpine 3.22
  (including as non-root uid 65534) with identical output.
- **Versions/tests/docs —** workspace/SDK `0.13.0`; ABI pinned **128** syscalls; new kernel
  unit/socket contract tests, core snapshot/validation and fixture tests, CLI/SDK tests,
  updated READMEs, research verification, plan and this addendum.

### 20.2 Deviations and limits

- **Local IPC only, host-free:** only `AF_UNIX`; `AF_INET`/`AF_INET6`/`AF_NETLINK` and raw
  sockets rejected (`EAFNOSUPPORT`/`ESOCKTNOSUPPORT`); no host socket/path/network access,
  no host syscalls; MCP remains network/path-free. Host-mediated TCP/UDP is M3h2.
- **Unsupported socket API:** no `sendmsg`/`recvmsg`/`sendmmsg`/`recvmmsg`, ancillary data,
  `SCM_RIGHTS`/`SCM_CREDENTIALS`, `SO_PASSCRED` delivery (get/set boolean only), socket
  credentials beyond static `SO_PEERCRED`, `SO_RCVTIMEO`/`SO_SNDTIMEO`, linger, scatter-gather
  `sendmsg`, `AF_UNSPEC` connect disconnect, `/proc/net/unix`, or `/proc/<pid>/fd`
  high-level socket info beyond `socket:[id]`. Unknown flags ignored like AF_UNIX probes
  except `MSG_OOB` receive `EINVAL`; `MSG_WAITALL` ignored. `SO_SNDBUF`/`SO_RCVBUF` fixed
  65536 and sets validated no-ops.
- **Exact deterministic bounds:** `max_sockets=64`; stream receive 64 KiB per endpoint;
  packet payload 32 KiB; 32 packets/64 KiB packet queue; listen backlog cap 127 (+1
  queue); sockaddr 110, pathname 107 UTF-8 bytes + NUL (108-byte unterminated Linux quirk
  rejected `ENAMETOOLONG`), abstract ≤107 raw bytes, non-UTF-8 pathnames `EINVAL`; autobind
  deterministic 5-hex counter instead of Linux random; one socket table entry per fd/queue/
  epoll clone/blocked pin.
- **Semantics deviations:** blocking stream sends ≤64 KiB wait atomically for full space
  (`>64 KiB` partial/blocked at zero); blocking send/recv/accept/connect retry by descriptor
  number like existing pipes/eventfds (closing another thread's fd yields `EBADF` on retry
  rather than hidden Linux file-ref completion; intermediate states snapshot-valid);
  datagram queue limits fixed rather than Linux dynamic `SO_SNDBUF`/`rcvbuf`/`max_dgram_qlen`;
  per-type abstract namespaces and connect/sendto type lookup follow Linux 6.8 probes (path
  targets still `EPROTOTYPE` on mismatch, abstract mismatch `ECONNREFUSED`); `SO_PEERCRED`
  records effective uid/gid + tgid at creation/listen/connect (not dynamic updates); dgram
  connect leaves peercred unset; `listen` captures own credentials on first listen; listener
  accept queue and socket objects persist through blocking waits; no `/proc/net/unix`; socket
  nodes absent from `DINOEFS`/manifest/store import (wire export errors explicitly).
- **Bounds/version matrix:** `cargo fmt`/clippy native+wasm clean; workspace tests **370**
  pass (ABI 5, memory 12, ELF 12, CPU 28, kernel 152, core 83, CLI 27, control-plane 11,
  MCP 11, `dinoe-oci` 28, WASM 1); Bun **42** tests pass (24 engine, 11 `LocalSandboxStore`,
  7 registry) with clean typecheck; WASM release **0 imports**, ABI **5**, size **1,362,194
  bytes**; release CLI `dinoe 0.13.0`.
  Snapshot v11, WASM ABI 5, `DINOEFS` v3, manifest format 2 unchanged; workspace/SDK 0.13.0.

### 20.3 Verification

- Full gates: `cargo fmt --all --check`; `cargo clippy --workspace --all-targets -- -D warnings`;
  wasm32 `dinoe-wasm` clippy; workspace tests **370**; Bun typecheck/tests **42**; release
  WASM imports 0/ABI 5/size **1,362,194 bytes**; release CLI `dinoe 0.13.0`.
- Real fixture verification: `socket.elf` runs under native core, release CLI and WASM
  engine with deterministic output (`stream_pair=1`, `stream_shutdown=1`,
  `pathname_stream=1`, `abstract_autobind=1`, `dgram=1`, `seqpacket=1`,
  `epoll_options_fd=1`, `done=1`), zero unsupported syscalls, and on real Linux 6.8 arm64
  Alpine 3.22 (root and uid 65534) with identical output; snapshot split at step 100
  restores/forks and produces byte-identical stdout/stderr/status; failed creates leave no
  partial store state (existing M3g parity).
- Malformed/security coverage: invalid/path/abstract addresses, per-type abstract conflicts
  and mixed-type lookup, symbolic links, DAC create/connect permissions, stale/unlinked
  paths, hardlink/rename ownership, backlog+1/full-backlog wait, listener close reset/alarm,
  queue exact caps and EMSGSIZE, zero-length messages, PEEK/TRUNC, SIGPIPE/MSG_NOSIGNAL,
  shutdown combinations, datagram peer-close errors, self-send, option optlen/NULL/error
  matrix, epoll/ppoll masks and wakeups, signal EINTR pin release, close-while-blocked
  retry, and v11 validation rejection of ref/id/limit/address/peer/queue/binding/credential/
  blocked-wait corruption plus v10 rejection and DINOEFS socket-export rejection.

- Independent review: kernel/security and integration/QA reviewers checked the complete
  slice; all findings were fixed with regressions and reverified (writev partial progress,
  unpinned write-peer validation, backlog shrink snapshot, local SHUT_RDWR HUP, EPOLLRDHUP
  pipe compatibility, global queued-child uniqueness/binding checks, trailing-slash bind,
  dgram SHUT_RD poll/recv contract, 1-byte poll threshold, `write_inode_existing_at`, SDK
  `DEFAULT_LIMITS`, fork/CLOEXEC/proc-fd/blocked-snapshot coverage and doc parity).

## 21. M3h2a addendum — host-mediated TCP client, network policy and transport pump (authoritative)

### 21.1 Scope and architecture

M3h2a delivers the first host-mediated network slice without putting any host
network call in the guest kernel or in the WASM engine:

- **Guest-visible surface:** `AF_INET` (2) and `AF_INET6` (10), `SOCK_STREAM` TCP
  client only: `socket`, `connect`, `getsockname`, `getpeername`, `sendto`/`recvfrom`,
  `read`/`write`/`readv`/`writev`, `shutdown`, `setsockopt`/`getsockopt`, `fcntl`
  `O_NONBLOCK`, `dup`/`dup3`, `CLOEXEC`, `fork(2)`, `fstat`, `/proc/<pid>/fd` and
  `ppoll`/`epoll` readiness/blocking with `EINTR` and `SIGPIPE`. `bind`, `listen`,
  `accept`/`accept4` return `EOPNOTSUPP`; `SOCK_DGRAM`/`SOCK_SEQPACKET`/`SOCK_RAW`
  are rejected (`ESOCKTNOSUPPORT`); `socketpair` on `AF_INET*` returns `EOPNOTSUPP`
  (probed Linux behavior).
- **Deterministic kernel state:** a separate `NetSocket` table in
  `dinoe-kernel::net` with bounded 64 KiB send/receive buffers, at most one
  outstanding Connect/Send/Recv/ShutdownWrite request per socket, deterministic
  request ids, and a serializable `NetworkPolicy` (default deny, exact canonical
  IPv4/IPv6 literal + port + TCP rules, maximum 64 entries; no hostnames, DNS,
  wildcards, CIDR, proxies or environment inputs). Loopback/private/link-local/
  metadata destinations are allowed only by an explicit rule.
- **Availability of host access:** the kernel only emits transferable
  `NetworkRequest` values and consumes `NetworkCompletion` values; it never opens a
  socket, reads a host path, resolves a name or performs a host syscall. Host code
  owns real sockets through a `NetworkTransport` abstraction and pumps requests/
  completions between guest runs. This keeps the engine usable without a transport
  (default deny) and keeps WASM free of imports (host JS pumps through ABI 6 exports).
- **Policy double enforcement:** the kernel validates policy before enqueueing any
  host request (`EACCES` on denial); native `TcpTransport` and the SDK transport
  re-check the same explicit allowlist before touching an OS socket. Requests carry
  only canonical literal endpoints.
- **Address model:** `sockaddr_in` (16 bytes minimum) and `sockaddr_in6` (24 bytes
  minimum read, 28 bytes output; flowinfo accepted/ignored, scope ignored for
  non-link-local, outputs zero). IPv4-mapped IPv6 destinations canonicalize to IPv4
  for policy/transport and format back as mapped `AF_INET6` addresses; `IPV6_V6ONLY`
  set rejects mapped destinations `ENETUNREACH`. Unspecified (`0.0.0.0`, `::`),
  multicast, broadcast, IPv6 link-local and port 0 destinations are rejected;
  `EACCES` is the explicit policy denial errno.
- **Timeouts:** blocking connect has an explicit host transport timeout (CLI
  `--net-connect-timeout-ms`, default 10000 ms; bounded 1..=300000) mapped from
  transport `TimedOut` to `ETIMEDOUT`. Guest `SO_RCVTIMEO`/`SO_SNDTIMEO` are stored
  as validated 16-byte timevals and enforced as deterministic virtual deadlines for
  blocking recv/send (`EAGAIN`/partial `MSG_WAITALL` on expiry). Host networking is
  external input: the engine's determinism guarantee holds for a given sequence of
  host completions; real CLI/SDK drivers wait real time toward virtual deadlines.
- **Run loop and limits:** when all guest tasks are blocked on network waits (or on
  poll/epoll watches that include network sockets) and pending host requests can
  make progress, `run_steps` returns `RunStatus::NetworkWait` without advancing the
  virtual clock or persisting a terminal status. Host drivers pump transport, apply
  completions, and wait toward `next_wait_deadline_ns()` before calling
  `expire_next_deadline()`. Native drivers slice guest execution and pump nonblocking
  between slices so busy-polling guests still make host progress.
- **Snapshot/fork:** snapshot v12 serializes the network table, policy, options,
  counters and request map. **Taking a snapshot or host `Sandbox::fork()` rejects
  live network state** (any non-unconnected network socket, pending request or host
  attachment) with a clear error; restoring a crafted/dirty snapshot also rejects it.
  Unconnected network sockets with options and policy snapshot/fork roundtrip
  byte-identically. Guest `fork(2)` continues to share socket file descriptions.
  `Sandbox::fork()` now returns `Result<Sandbox, Error>`; `Sandbox` is no longer
  `Clone` so the guard cannot be bypassed.
- **ABI/transport protocol:** WASM ABI 6 adds explicit policy-configuration, pending
  request export, completion import, `run_steps`, wait-deadline and deadline-expiry
  exports plus status code 4 (`network_wait`); no imports are added. The request/
  completion binary protocol is versioned/documented, little-endian, length-bounded
  and length-validated. TypeScript SDK adds builder `allowTcp`, low-level pump APIs,
  a promise-based `NetworkTransport` interface, built-in Node/Bun `TcpTransport`
  (`@mavec/dinoe/network`), and an async pumped `Sandbox.run({ networkTransport })`.
  Default-deny remains when no policy/transport is configured. MCP and named-store
  control-plane operations remain network-free/default-deny in M3h2a.
- **Version matrix:** workspace/SDK 0.14.0; snapshot v12; WASM ABI 6 (0 imports);
  128 syscalls unchanged; `DINOEFS` v3 and manifest format 2 unchanged.

### 21.2 Deviations and explicit non-goals

- TCP client only: no bind/listen/accept, no UDP, no raw/ICMP, no ancillary data or
  `sendmsg`/`recvmsg`, no hostname/DNS resolution, no proxy/environment network
  configuration, no TCP server or keepalive probing (`SO_KEEPALIVE` stored only). Non-stream
  `AF_INET*` types (including `SOCK_DGRAM`/`SOCK_SEQPACKET`/`SOCK_RAW`) are rejected
  `ESOCKTNOSUPPORT`; Linux `SOCK_RAW` protocol-0 probe returned `EPROTONOSUPPORT`, a
  documented errno deviation. No `ZERO_WINDOW`/`TCP_INFO`/`TCP_MAXSEG` options (unsupported
  -> `ENOPROTOOPT`), no `SO_LINGER`, no `SO_REUSEPORT` semantics. Options supported
  client-side:
  `SO_TYPE`, `SO_DOMAIN`, `SO_PROTOCOL`, `SO_ERROR` (read clears), `SO_ACCEPTCONN=0`,
  `SO_SNDBUF`/`SO_RCVBUF` fixed 65536, `SO_REUSEADDR`, `SO_KEEPALIVE`,
  `SO_RCVTIMEO`/`SO_SNDTIMEO`, `TCP_NODELAY`, `IPV6_V6ONLY` (`ENOPROTOOPT` for
  `SO_REUSEPORT`/others). Unsupported option/level errors follow probes.
- Nonblocking connect returns `EINPROGRESS` when a policy-approved request is
  enqueued; while `Connecting` a second connect returns `EALREADY` (deterministic;
  Linux loopback may race to success), after success `EISCONN`; failure is delivered
  via `Failed` state, poll `POLLERR|POLLHUP|POLLRDHUP` (+ requested IN/OUT) and
  `SO_ERROR` once-read-clear; recv/send on unconnected return `ENOTCONN`/`EPIPE`.
  Local address is available once the host completion arrives; before that
  `getsockname` reports the family unspecified address port 0.
- Unconnected fresh TCP socket poll is `POLLOUT|POLLHUP` (0x14) as probed; local read
  shutdown yields EOF/POLLIN/POLLRDHUP; local write shutdown leaves POLLOUT set until
  peer close; full local shutdown or peer close after write shutdown raises POLLHUP;
  RST maps to ERR/HUP/RDHUP with one-shot `ECONNRESET` then EOF.
- `MSG_TRUNC` on TCP stream follows Dinoe's stream copy semantics (accepted, data
  copied, returns copied count) rather than Linux's unusual no-copy stream quirk;
  `MSG_WAITALL` blocks up to the 64 KiB kernel receive buffer and may return partial
  on timeout/EOF. Address-family mismatch returns `EAFNOSUPPORT` after minimum
  length validation. Port 0/unspecified/non-unicast destinations fail early instead
  of Linux's implementation-dependent route behavior.
- **Linux 6.8 TCP `recvfrom` probe:** a non-NULL source address and length pointer writes
  source length 0 without modifying the address storage; a non-NULL source address with
  NULL length pointer returns `EFAULT`; NULL source address succeeds and leaves the length
  untouched. Dinoe implements this exact behavior. Unconnected/failed-connect `shutdown`
  on Linux can mutate internal shutdown bits affecting later poll/recv; Dinoe keeps failed
  `shutdown` side-effect-free and the differential fixture checks unconnected recv/send
  before shutdown. Wrong-family `sockaddr` padded to 28 bytes returns `EAFNOSUPPORT`
  (`sockaddr_in6` at 16 bytes returns `EINVAL` first). Nonblocking read-after-write needs
  poll readiness before read, as exercised by the fixture.
- **Host runtime caveat (not kernel semantics):** only Bun 1.3.14 was available in the
  verification environment (no Node binary). Bun's `node:net` does not preserve TCP
  half-open reading after local `end()` the way a full Node runtime does (`allowHalfOpen`
  is not honored on the client after `end()`, and the peer's accepted socket reported
  `allowHalfOpen=false`). `TcpTransport.shutdownWrite` therefore uses `socket.end()`, and
  the differential fixture reads the peer's `"bye"` response before guest
  `shutdown(SHUT_WR)`, then verifies `EPIPE` on send and EOF on recv. Guest kernel
  `shutdown(SHUT_WR)` semantics remain verified natively and on real Linux; custom SDK
  transports can provide full half-close behavior.
- **Request budget/write errors/timeouts:** pending host requests are capped at 4096 with
  per-host-attached-socket reservations for standing Recv, Send/ShutdownWrite and eventual
  Close; a guest `socket`/`connect`/`close` loop cannot exceed the codec bound and the next
  connect fails with `ENOBUFS` until Close requests drain. Read-side `reset` and write-side
  `write_error` are separate: failed Send/ShutdownWrite completions surface through later
  sends/shutdown without discarding buffered receive data or poisoning recv. `NetError`
  wire codes are 1..=11 (`BrokenPipe=11` for host EPIPE/ENOTCONN). Virtual
  `SO_RCVTIMEO`/`SO_SNDTIMEO` timeouts are tracked across host completions in native/TS
  drivers (progress must not restart a blocked timeout); `MSG_WAITALL` waits for its byte
  target and returns partial data on timeout/EOF without spinning. Codec decode rejects
  noncanonical mapped endpoints, and snapshot validation rejects blocked network waiters
  whose socket state does not match the wait reason.
- No snapshots or host-branch forks with live network state (explicit rejection);
  no live migration of TCP connections. No persistence of network policy in named
  store manifests or MCP. No DNS, no automatic allow rules, no ambient host network.

### 21.3 Verification

- Gates: `cargo fmt --all --check`; `cargo clippy --workspace --all-targets -- -D warnings`;
  `cargo clippy -p dinoe-wasm --target wasm32-unknown-unknown -- -D warnings`; all clean.
- `cargo test --workspace`: **422 tests pass** (ABI 5, memory 12, ELF 12, CPU 28, kernel
  179, core 86, CLI 31, control-plane 11, MCP 11, OCI 28, `dinoe-net` 17, WASM 2).
  Kernel coverage includes policy/address/codec/canonicality/blocked-waiter unit validation,
  13 `net_contract` tests, and 17 `socket_contract` regression tests. Core unit tests cover
  snapshot v12 unconnected roundtrip/live-state rejection/crafted live-state blob
  rejection/v11 rejection, `NetworkWait`, manual completion, and `netwaitall.elf` MSG_WAITALL
  no-spin/partial EOF. `dinoe-net` covers policy/endpoint double-check (no OS connect on
  denial), refused mapping, loopback send/recv/shutdown/close, IPv6 loopback when
  available, cancellation of a pending recv, huge-timeout fail-closed behavior, pump
  idempotence/stale completions/Close drain, mock connect/recv/close, short deadline expiry,
  timeout progress tracking, deadlock Close draining, and real fixture tests (`net.elf` full
  flow, `netdeny.elf`, `netfork.elf` guest-fork shared connection). CLI tests cover allow
  flags/validation/help/default-deny/real loopback fixture.
- Bun: `bun run typecheck` clean; **55 tests pass** across 4 files (13 network tests:
  codec/IP/canonicality parsing, default-deny `netdeny.elf`, low-level `network_wait`/
  completion/fork guard, mock successful/refused/EPIPE pump, builder validation, large
  timeout chunking, progress-timeout tracking, deadlock Close draining, static-run option
  forwarding, real loopback `net.elf` over `TcpTransport`, `TcpTransport` allowlist/string
  validation and dispose cleanup; existing engine/control/registry tests remain green).
- Release WASM: **1,473,086 bytes**, **0 imports**, **70 exports**, ABI **6**; release CLI
  `dinoe 0.14.0`, 128 syscalls; snapshot v12, `DINOEFS` v3, manifest format 2 unchanged.
- Differential fixture: `net.elf <echo_port> <refused_port>` prints the exact nine check
  lines and exits 0 under native core + `TcpTransport`, CLI with explicit `--net-allow` for
  both ports, WASM SDK + Bun `TcpTransport`, and real Linux 6.8 arm64
  (`python:3.11-alpine3.22`, Alpine 3.22.4) as root and uid 65534; `netdeny.elf` prints
  `deny=1`/`done=1` under core/CLI/WASM default deny with zero requests; `netwaitall.elf`/
  `netfork.elf`/`netrcvtimeout.elf`/`netchunks.elf`/`netdeadlock.elf`/`netlongtimeout.elf`
  exercise MSG_WAITALL partial wakeups, shared connection after guest fork, deadline expiry/
  progress tracking, deadlock Close draining and long-timeout chunking; `netfork.elf` and
  `netwaitall.elf` also match on real Alpine 3.22.4 arm64 Linux.
- Docs parity: README, SDK README, research note and this §21 record the same scope,
  deviations, version matrix and counts.
- Independent review: two fresh read-only reviewers checked kernel/security/transport/
  snapshot and integration/ABI/TS/fixtures/docs; all findings were fixed with regression
  tests and reverified (MSG_WAITALL wake spin, Close tombstone request bound, deadline
  restart across host progress, write-error state poisoning, blocked-waiter snapshot
  validation, TS/Rust allowlist/codec validation parity, codec canonicality, retry-marker
  clearing, connect-deadline overflow, TS dispose/drain cleanup, WASM error/phase precedence,
  static-run option forwarding and docs/plan parity).

## 22. M3h2b addendum — host-mediated UDP datagram client, UDP policy and transport (authoritative)

### 22.1 Scope and architecture

M3h2b adds outbound UDP datagrams on the same host-mediated seam as M3h2a, without adding
any host network/socket call to the kernel or WASM imports:

- **Guest-visible surface:** `AF_INET` (2) and `AF_INET6` (10), `SOCK_DGRAM` (2), protocol
  `0` or `IPPROTO_UDP` (17): `socket`, `connect`, `sendto`, `send`/`write`, `recvfrom`/
  `recv`/`read`, `readv`/`writev`, `shutdown`, `getsockname`/`getpeername`, socket
  options, `fcntl` `O_NONBLOCK`, `dup`/`dup3`, `CLOEXEC`, `fork(2)`, `fstat`,
  `/proc/<pid>/fd`, `ppoll`/`epoll`, blocking/EINTR/`SIGPIPE`. `SOCK_STREAM` remains the
  M3h2a TCP client; `SOCK_SEQPACKET`/`SOCK_RAW` and protocol mismatches are rejected per
  probes (`ESOCKTNOSUPPORT`/`EPROTONOSUPPORT`); `socketpair(AF_INET*)` stays
  `EOPNOTSUPP`. `bind`/`listen`/`accept`/`accept4` remain `EOPNOTSUPP` for UDP and TCP
  (explicit guest UDP `bind` is deferred to the server/listener slice; host transport
  auto-binds an ephemeral wildcard UDP socket when first needed).
- **Explicit policy:** `NetworkProtocol::{Tcp,Udp}` and `NetworkPolicy::{allow_tcp,
  allow_udp}` share one exact canonical literal endpoint rule set (max 64 combined
  entries; duplicates deduplicated; no DNS/hostnames/wildcards/CIDR/proxy/env). Loopback,
  private, link-local and metadata destinations require explicit rules. Kernel checks
  destination policy before enqueueing host requests (`EACCES` on denial); host transports
  independently re-check outbound endpoints and their own allowlists. Received datagrams
  are accepted only when their canonical source endpoint is allowed by a UDP rule
  (connected sockets additionally require source == peer); disallowed sources are dropped
  and the standing receive re-armed. Source filtering is enforced in kernel and native/TS
  datagram transports.
- **Address model:** existing `sockaddr_in`/`sockaddr_in6` parsing plus UDP probes:
  family-aware minimum lengths (AF_INET >=16, AF_INET6 >=24; short 15/16/23 `EINVAL`,
  wrong-family after minimum `EAFNOSUPPORT`), AF_INET6 dual-stack (`IPV6_V6ONLY=0`) accepts
  AF_INET sockaddr and v4-mapped addresses with mapped formatting on output/source;
  `IPV6_V6ONLY=1` returns `EAFNOSUPPORT` for AF_INET sockaddr connect and `ENETUNREACH`
  for AF_INET sendto / mapped destinations. Remote endpoints use M3h2a deterministic
  validation (port 0 `EINVAL`, unspecified/multicast/broadcast/IPv6 link-local
  `ENETUNREACH`, no broadcast/multicast/multicast sends even if `SO_BROADCAST` stored).
  `connect` with `AF_UNSPEC` length >=2 disconnects peer; destination NULL in sendto means
  use peer (`EDESTADDRREQ` if unconnected); malformed pointers/lengths follow probes.
- **UDP kernel state:** `NetSocketKind::{Stream,Datagram}` and `NetState::Datagram` reuse
  `FdEntry::NetSocket`, fd/dup/epoll/procfs/fstat/refcount machinery and shared
  `max_sockets`. Per-socket bounded queues hold at most **32 datagrams / 64 KiB** in each
  direction; maximum payload is **65507 bytes (IPv4)** / **65527 bytes (IPv6)** (excess
  `EMSGSIZE`); zero-length datagrams are real datagrams. At most one in-flight `UdpOpen`,
  `UdpSend`, `UdpRecv` per socket plus the shared 4096 pending-request budget with the
  existing per-host-attached-socket Close reservation (`ENOBUFS` at cap). Host open is
  lazy on policy-approved `connect` or `sendto` (not on fresh `recvfrom`/`read`, matching
  Linux not binding an unbound socket on receive); queued sends/standing receives are
  armed via rescan-on-completion. `UdpOpen` returns the host-bound wildcard local endpoint
  (`0.0.0.0`/`::` + assigned port) which becomes visible through `getsockname`/peer names
  after completion; auto-bind/connect is asynchronous host state.
- **Data plane semantics:** one datagram per receive; `recvfrom` source rules (NULL addr
  ignores addrlen; non-NULL addr+lenptr writes `min(cap,16/28)` and full outlen; non-NULL
  addr with NULL lenptr `EFAULT`; data/source memory faults consume non-PEEK datagram as
  probed). `MSG_PEEK` leaves datagram/source, `MSG_TRUNC` returns full length while
  copying prefix, `MSG_TRUNC|MSG_PEEK` leaves it queued, `MSG_WAITALL` ignored, count 0
  consumes and returns 0 (or full length with `MSG_TRUNC`). `readv` scatters prefix across
  iovecs and discards remainder; `writev` gathers one datagram (empty total returns 0
  without sending, over max `EMSGSIZE`); `write`/`sendto` len 0 sends zero-length datagram.
  `sendto` with explicit destination while connected overrides that datagram only; peer
  filter drops non-peer datagrams; `connect` again replaces peer; disconnect clears peer
  but keeps local host binding/port (documented deviation from Linux unbind).
- **Blocking/readiness/timeouts/options:** unbound/bound/connected/fresh/datagram poll and
  epoll masks follow probes: requested `POLLOUT` always set for UDP; `POLLIN` when queue
  non-empty or read shutdown; requested `POLLRDHUP` when read shutdown; `POLLHUP` when
  both read and write shutdown; `POLLERR` when async UDP error pending. Connected UDP
  `shutdown(RD)` marks read shutdown (queued data still readable; empty recv returns 0
  with zero-length source; poll IN/RDHUP), `shutdown(WR)` makes later sends `EPIPE`/
  `SIGPIPE` while receive still works, `shutdown(RDWR)` both; unconnected/failed shutdown
  returns `ENOTCONN` side-effect-free (Linux failed-shutdown poll mutation documented
  deviation). `SO_RCVTIMEO`/`SO_SNDTIMEO` are virtual-clock deadlines enforced by native/TS
  drivers tracking real wait across host progress (M3h2a tracker); timeout returns `EAGAIN`
  (partial/datagram semantics); `SO_RCVBUF`/`SO_SNDBUF` fixed 65536; stored booleans
  `SO_REUSEADDR`/`SO_KEEPALIVE`/`SO_BROADCAST`; `IPV6_V6ONLY` settable only before host
  open (after `EINVAL`); `SO_TYPE=2`, `SO_PROTOCOL=17`, `SO_DOMAIN`, `SO_ACCEPTCONN=0`,
  `SO_ERROR` read-clear of one-shot `udp_error`. Unsupported UDP options (`UDP_CORK`,
  `SO_RCVLOWAT`/`SO_SNDLOWAT`, `SO_REUSEPORT`, `TCP_NODELAY` on UDP) return
  `ENOPROTOOPT`/probed level errors; Linux `TCP_NODELAY` getsockopt AF_INET/6 difference is
  normalized to `ENOPROTOOPT` (documented).
- **Host protocol/codec:** additive request ops on the existing `NetworkRequest` batch
  (little-endian, length-bounded, strict validation): 6=`UdpOpen{socket_id,family,v6only}`,
  7=`UdpSend{endpoint,data(0..=family max: 65507 v4/65527 v6)}`, 8=`UdpRecv{max_len 1..=65536}`,
  9=`UdpClose`. Completions: 11/12=`UdpOpen` done (canonical wildcard/unicast local
  endpoint with nonzero port allowed) / error; 13/14=`UdpSend` done / error; 15/16=
  `UdpRecv` data (canonical remote source endpoint + 0..=max_len bytes, family max
  enforced) / error; `UdpClose` ack reuses CloseDone tag 10. Error codes extend through
  `NetError::MessageTooLarge=12` (`EMSGSIZE`); malformed/noncanonical/oversized/trailing
  data rejected without panic; unknown future/stale completions rejected/ignored as in
  M3h2a. `NetworkCompletion` validation rejects mismatched request kinds, invalid source
  endpoints, oversized payloads and wrong-family local endpoints before state mutation.
- **Native/CLI:** `dinoe-net` adds `UdpTransport` (safe nonblocking `socket2`/std
  `UdpSocket`, wildcard ephemeral bind, `IPV6_V6ONLY`, mapped v4 destinations on udp6,
  pending send/recv retry, policy double-check, host-side source allowlist filter, Close
  cancellation, Drop cleanup, error mapping) and `HostTransport` composing `TcpTransport` +
  `UdpTransport` by request variant; wrong-protocol requests fail closed. CLI `dinoe run`
  keeps `--net-allow` for TCP and adds repeatable `--net-allow-udp IP:PORT` (IPv4 or
  `[IPv6]:PORT`, exact literal, combined policy max 64, default deny), uses
  `HostTransport` for non-empty policy. Named-store `create`/`exec`, MCP and
  `LocalSandboxStore` remain network-free/default-deny.
- **WASM ABI 7/TypeScript SDK:** ABI version 7 adds `dinoe_sandbox_add_net_allow_udp`
  (same builder-only literal/host/port validation + error slot semantics as TCP allow),
  reuses pending/completion/codec/run_steps/deadline exports; no imports; 70+1=71 exports
  (measured in verification). TS SDK adds UDP request/completion types and codec,
  `.allowUdp(host,port)`, static `networkUdpAllows`, `DatagramTransport` interface, built-in
  `UdpTransport` using `node:dgram` (bounded persistent message queue, wildcard bind,
  mapped destination handling, canonical source decoding, own allowlist/source filter,
  dispose), pumped `Sandbox.run({ networkTransport?, datagramTransport? })` routing request
  kinds and `close` vs `udp_close`, clear config errors for missing protocol transport,
  and static-run option forwarding. Browser-safe root remains free of `node:*` imports.
- **Core/snapshot v13:** `SNAPSHOT_VERSION=13`; snapshot/fork/restore reject all live UDP
  state (host open pending/attached, local/peer, queues, requests, pending errors, blocked
  network waiters); unconnected UDP sockets with options and shared TCP+UDP policy
  roundtrip byte-identically; snapshot v13 rejects v12 and earlier. `RunStatus::
  NetworkWait`, virtual deadlines, request capacity/Close reservation, validation of
  blocked NetRead/NetWrite on Datagram (NetWrite `needed` 0..=65527 allowed for zero-length
  datagrams) and guest `fork(2)` shared UDP descriptors/queues work as in M3h2a.
- **Version matrix:** workspace/SDK 0.15.0; snapshot v13; WASM ABI 7 (0 imports); 128
  syscalls unchanged; `DINOEFS` v3/manifest format 2 unchanged.

### 22.2 Deviations and explicit non-goals

- **UDP client only:** no `bind`/`listen`/`accept` (all `EOPNOTSUPP`); host UDP socket is
  always bound wildcard ephemeral, so guest cannot select local address/port and
  `getsockname` after auto-bind/connect reports wildcard address+assigned port (Linux
  connect reports concrete route-selected local address). No UDP server/listener or
  explicit local bind until a later listener slice with an inbound policy model.
- **No DNS/raw/ICMP/ancillary:** no hostname resolution, multicast/broadcast/destination
  routes, raw sockets, ICMP errors/error queue, `sendmsg`/`recvmsg`, ancillary data,
  `IP_PKTINFO`, `UDP_CORK`, `SO_RCVLOWAT`/`SO_SNDLOWAT`, `SO_REUSEPORT`. `SO_BROADCAST` is
  stored but broadcast/multicast/unspecified/port-0 destinations fail deterministic
  `ENETUNREACH`/`EINVAL`; exact source policy filter requires UDP allow rules (Linux
  unconnected UDP receives any source; replies from a different source port are dropped
  unless allowed by a UDP rule).
- **Async host model:** `connect`/`sendto` return without waiting for host open/send;
  local endpoint updates when `UdpOpen` completes via pump; host open/send/recv errors are
  one-shot `udp_error` surfaced through `SO_ERROR`, poll `POLLERR` and next recv/send
  (originating syscall already returned success). Asynchronous ICMP port-unreachable is
  not modeled; connected UDP to a closed port does not produce Linux's ECONNREFUSED/error
  queue. `connect(AF_UNSPEC)` keeps the host/local binding (Linux unbinds/reset port 0).
  Failed write on unconnected UDP and failed shutdown are side-effect-free (Linux
  auto-binds on failed write and mutates poll bits on failed shutdown; fixture orders
  checks accordingly). Unbound blocking recv with no timeout ends as deterministic
  `Deadlock` (no host request can wake it).
- **Option/buffer deviations:** `SO_SNDBUF`/`SO_RCVBUF` fixed 65536 (Linux dynamic
  212992/doubling not modeled); `TCP_NODELAY` getsockopt on UDP returns ENOPROTOOPT
  consistently; unsupported UDP options return ENOPROTOOPT/probed level errors;
  `SO_BROADCAST` stored only. Bounds: 32 datagrams/64 KiB per direction, max datagram
  65507 v4/65527 v6 in kernel/codec/host pre-checks, 64 combined policy rules, 4096 pending
  requests, shared 64 sockets. Host OS datagram limits can be stricter than the protocol
  maxima (macOS default `net.inet.udp.maxdgram=9216`): OS `EMSGSIZE` maps to
  `NetError::MessageTooLarge` (code 12) asynchronously; Linux default loopback supports
  full-size datagrams, while macOS defaults reject 65507/65527 sends even though the
  kernel/codec accept them (fixture checks synchronous kernel boundary returns).
- **Snapshot/fork/control plane:** snapshot v13 rejects live UDP state; no UDP migration;
  guest `fork(2)` shares descriptors/queues; named store/MCP remain default-deny/network-
  free with no UDP policy/transport.
- **Versions:** workspace/SDK **0.15.0**, snapshot **v13**, WASM ABI **7**, 128 syscalls,
  `DINOEFS` v3, manifest format 2.

### 22.3 Verification

All gates were run on the final tree (macOS arm64 workspace; release artifacts rebuilt
after version bump; Linux differential in Docker arm64 `python:3.11-alpine3.22` = Alpine
3.22.4 `/etc/alpine-release`, `uname -m` aarch64):

- `cargo fmt --all -- --check` — clean.
- `cargo clippy --workspace --all-targets -- -D warnings` and
  `cargo clippy -p dinoe-wasm --target wasm32-unknown-unknown -- -D warnings` — clean.
- `cargo test --workspace` — **452 tests pass**, 0 failures (ABI 5, memory 12, ELF 12,
  CPU 28, kernel 189 including 42 unit tests with codec batch bound and 9 UDP kernel
  contract tests, core 93 including 29 unit tests with snapshot v13/UDP pump/deadline/
  fork/deadlock coverage, CLI 35 including 8 network tests with real loopback TCP+UDP
  fixtures, control 11, MCP 11, `dinoe-net` 25 including 5 UDP transport/composite and 2
  UDP fixture contract tests, OCI 28, WASM ABI 7 unit 3).
- Bun 1.3.14 in `sdk/typescript`: `bun run typecheck` clean; `bun test` — **67 tests pass**
  across 4 files (25 network tests including UDP codec/bounds/batch guard, mock UDP pump,
  missing transport errors, static option forwarding, real `node:dgram` `UdpTransport`
  loopback/source filter/zero-length dual-stack mapped/v6only/in-flight open cancellation/
  host-maxdgram mapping, and `netudp.elf`/`netudpdeny.elf` over real loopback).
- Release WASM ABI 7 (`cargo build -p dinoe-wasm --target wasm32-unknown-unknown
  --release`, embedded via `scripts/build.ts`): **1,528,559 bytes**, **0 imports**,
  **71 exports** (includes `dinoe_sandbox_add_net_allow_udp`), ABI version **7**; snapshot
  **v13**; 128 syscalls unchanged; `DINOEFS` v3/manifest format 2 unchanged.
- Release CLI `dinoe 0.15.0` (`--version`): `guest/fixtures/netudp.elf` passes all 28
  checks with zero unsupported syscalls under release CLI + `HostTransport`, native
  `UdpTransport` + `NetworkPump`, WASM ABI 7 + Bun `UdpTransport`, and real Linux arm64
  Alpine 3.22.4 as root and uid 65534 with byte-identical stdout; `netudpdeny.elf` prints
  `deny=1`/`done=1` under core/CLI/TCP-only-rule/WASM default deny. Linux differential:
  root, uid65534 and release CLI outputs are byte-identical (28 lines). Existing TCP
  `net.elf` differential and all other workspace/Bun gates remain green.
- Independent review findings/fixes are recorded in
  `docs/research/2026-12-24-m3h2b-host-mediated-udp.md` §7: eight concrete findings were
  fixed with regression tests — TS `UdpTransport` in-flight open cancellation on close/
  dispose/reopen, kernel one-shot `udp_error` consumption re-arming `UdpRecv`/queued sends,
  `readv`/`writev` iovec descriptor validation ordering/consumption, Linux-compatible UDP
  `sockaddr` signed/128-byte upper bound and full declared-length copy, Rust+TS request
  batch size bound for worst-case IPv6 `UdpSend`, host OS `maxdgram` mapping/platform
  tests and docs, TS `validatePort` `EINVAL` code, and stale ABI 7/TCP+UDP docs/codec-bound
  wording. All gates were rerun green after fixes (final counts/size above).

## 23. M3h2c addendum — host-mediated TCP server/listener sockets and explicit inbound policy (authoritative; implemented in 0.16.0)

### 23.1 Scope and architecture

M3h2c adds guest-visible TCP servers on the same host-mediated seam as M3h2a/M3h2b,
without adding any host network/socket/path/process/DNS call to the kernel or WASM imports:

- **Guest-visible surface:** `AF_INET` (2) and `AF_INET6` (10), `SOCK_STREAM` protocol
  `0|IPPROTO_TCP` (0/6): `socket`, `bind`, `listen`, `accept`, `accept4`,
  `getsockname`/`getpeername`, `sendto`/`recvfrom`/`send`/`recv`/`read`/`write`/`readv`/
  `writev`, `shutdown`, socket options, `fcntl` `O_NONBLOCK`, `dup`/`dup3`, `CLOEXEC`,
  guest `fork(2)`, `fstat`, `/proc/<pid>/fd`, `ppoll`/`epoll`, blocking/wakeup/`EINTR`/
  `SIGPIPE`. Accepted sockets reuse the existing `Connected` stream data plane, 64 KiB
  buffers, options, timeouts and close semantics. UDP `bind`/`listen`/`accept`/`accept4`
  remain `EOPNOTSUPP` (M3h2d); existing TCP client and UDP client behavior is preserved.
- **Explicit default-deny inbound policy:** `NetworkDirection::{Outbound, Inbound}` added
  to `NetworkRule { endpoint, protocol, direction }` in the existing single bounded rule
  set (max 64 combined rules, sorted/deduplicated). `NetworkPolicy::allow_tcp_inbound(ip,
  port)` accepts only exact canonical concrete literal local IPv4/IPv6 endpoints with port
  1..=65535 (no DNS, hostnames, wildcards, CIDR, ranges, proxy or environment inputs;
  unspecified/multicast/broadcast/IPv6 link-local/port 0 rejected; mapped IPv6 input
  canonicalizes to IPv4 as existing outbound rules). `allows(endpoint, protocol)` matches
  outbound rules only; `allows_tcp_inbound(endpoint)` matches inbound TCP rules only.
  `validate()` rejects non-canonical/invalid endpoints, inbound non-TCP rules and >64
  rules. An inbound rule authorizes binding/listening on that exact concrete local
  endpoint; it does not authorize outbound connections and vice versa. Accepted peers are
  not port-matched (TCP client source ports are ephemeral); kernel completion validation
  requires host-accepted local == listener local and peer canonical valid remote of the
  listener family; host transports independently re-check endpoint concreteness/canonical
  form and `allows_tcp_inbound` before creating a host listener (policy double enforcement).
- **Address/bind model:** `bind` is synchronous kernel-only reservation on a fresh
  Unconnected TCP stream. Sockaddr parsing follows fresh-socket Linux probes: declared
  length interpreted as signed 32-bit 0..=128 (`<0`/`>128` `EINVAL`); length 0 `EINVAL`;
  non-zero length copies all declared bytes (`EFAULT` on fault); v4 family mismatch
  `EAFNOSUPPORT`, v4 `len<16` `EINVAL`; v6 `len<24` `EINVAL` then wrong-family
  `EAFNOSUPPORT`, v6 `len>=24` accepted; flowinfo/scoped control ignored and output zero
  as in M3h2a; AF_UNSPEC rejected `EAFNOSUPPORT` (Linux v4 legacy wildcard quirk is a
  documented deviation). Local endpoint must be a native-family concrete canonical
  endpoint (no wildcard `0.0.0.0`/`::`, no IPv4-mapped IPv6, no port 0) and satisfy
  `allows_tcp_inbound` else `EACCES`; conflict with any live guest `Bound`/
  `ListenPending`/`ListenFailed`/`Listening` endpoint returns `EADDRINUSE` regardless of
  `SO_REUSEADDR`; success sets `Bound`, `local=Some(endpoint)`, forces `v6only=true` for
  IPv6, leaves `host_attached=false`, returns 0. Other states (bound/listening/connected/
  failed/connected child) return `EINVAL`. `SO_REUSEPORT` remains unsupported
  (`ENOPROTOOPT`); `SO_REUSEADDR` is stored and passed to host listener setup.
- **Listen model:** `listen` requires explicit `Bound`; unbound listen returns `EINVAL`
  (no wildcard auto-bind). Backlog is clamped from `args[1] as u32` to
  `NET_LISTEN_MAX_BACKLOG=127`; effective queue capacity is `backlog+1`, hard queue bound
  128. On first listen from `Bound` (when request/socket capacity allows, else `ENOBUFS`):
  emit `TcpListen { request_id, socket_id, endpoint, backlog, nodelay, keepalive,
  reuseaddr }`, set state `ListenPending { request_id }`, `host_attached=true`, and block
  the calling thread on `BlockReason::NetListen { sock }` (even for `O_NONBLOCK`
  sockets; bind/listen are synchronous Linux operations) until `TcpListen` completion.
  Success transitions to `Listening` and arms standing Accept; error transitions to
  `ListenFailed { error }`, `host_attached=false` (host drops partial listener) and wakes
  waiters; a woken/next `listen` returns the error once (transition to `Bound`).
  Repeated `listen` while `Listening` updates `listen_backlog` and returns 0 immediately
  without a host request (host OS backlog fixed at first listen); while `ListenPending`
  blocks/waits the existing request; other states return `EOPNOTSUPP` for Datagram,
  `EINVAL` otherwise. Signal `EINTR` clears the blocked wait and returns `EINTR`, leaving
  `ListenPending` coherent for later wait/close/completion. `listen` on connected/dgram
  errors follow probes (`EINVAL`/`EOPNOTSUPP`).
- **Accept model and queue:** listener state carries `listen_backlog`, bounded
  `accept_queue: VecDeque<u64>`, `pending_accept: Option<PendingAccept { request_id,
  child_socket_id }>`, `listener_error: Option<NetError>`. When `Listening`, no pending
  accept/error, `accept_queue.len() < capacity`, a socket slot is reserved
  (`total_socket_count` includes pending accepts < `max_sockets`) and request budget
  allows a prospective host-attached child + request (`net_can_attach_host_socket()`),
  allocate an increasing request id and pre-allocated child socket id (skipping live and
  reserved ids) and emit `TcpAccept { request_id, socket_id: listener_id,
  accepted_socket_id }`. A listener has at most one pending Accept. `TcpAcceptDone
  { local, peer }` validation requires pending request/listener match, child id not live,
  local canonical concrete equal to listener local, peer canonical valid remote of the
  listener family; malformed/mismatched completions are rejected without mutation. On
  success create child `NetSocket { refs: 1, state: AcceptedPending, local, peer,
  host_attached: true }` with listener options copied (keepalive, nodelay, reuseaddr,
  recv/send timeouts, `v6only=true` for IPv6; fixed 65536 buffers), append child to
  accept queue, clear pending and arm next Accept. `AcceptedPending` children are not
  armed for Recv/Send until guest accept; queue holds their single ref. `TcpAcceptError`
  clears pending and sets `listener_error` (stops further Accept arming until consumed).
  `accept`/`accept4`: validate fd (`EBADF`), flags (`EINVAL` outside
  `SOCK_NONBLOCK|SOCK_CLOEXEC`), kind (`Datagram` `EOPNOTSUPP`), then state: `Listening`
  consumes `listener_error` once (returning its errno and re-arming Accept), empty queue
  returns `EAGAIN` when nonblocking or retry timeout expired, otherwise blocks on
  `BlockReason::NetAccept { sock, deadline: net_deadline(recv_timeout_ns) }` (Linux
  `SO_RCVTIMEO` accept timeout); `ListenPending` nonblock `EAGAIN` / blocking waits state
  change; `ListenFailed` consumes error once to `Bound` and returns errno; other states
  `EINVAL`. On child selection allocate fd first (`EMFILE` leaves queue intact), pop
  front, write peer sockaddr with Linux rules (NULL addr ignores lenptr including invalid
  pointer; non-NULL addr + NULL/bad lenptr or bad addr `EFAULT`; both valid write
  `min(cap,16/28)` raw prefix bytes leaving bytes beyond cap untouched and write full
  16/28 to lenptr); **any address-copy fault releases the popped child queue ref and
  queues Close(child) (consumes/drops connection like Linux)**; on success set child
  nonblock from accept4 `SOCK_NONBLOCK`, install fd with optional `CLOEXEC`, transition
  child `AcceptedPending` -> `Connected`, arm child Recv and next Accept. Listener
  `O_NONBLOCK` does not propagate; accepted child defaults blocking with no CLOEXEC.
- **Listener operations/options/poll:** `connect` on `Listening` -> `EISCONN` (other
  reserved/bound states `EINVAL`); `send` -> `EPIPE` (+SIGPIPE without `MSG_NOSIGNAL`);
  `recv` -> `ENOTCONN`; `shutdown(SHUT_RD)` on `Listening` -> 0 without side effects,
  `shutdown(SHUT_WR|RDWR)` and non-listening `shutdown` -> `ENOTCONN` side-effect-free
  (Linux failed-shutdown poll mutation is a documented deviation); `getpeername` on
  non-connected -> `ENOTCONN`; `getsockname` reports bound/local endpoint (wildcard 0:0
  for fresh unconnected). Options: `SO_TYPE=1`, `SO_DOMAIN=2/10`, `SO_PROTOCOL=6`,
  `SO_ACCEPTCONN=1` only in `Listening` (0 Bound/ListenPending/ListenFailed/accepted),
  `SO_ERROR` consumes `ListenFailed`/`listener_error` and re-arms Accept where
  applicable, otherwise 0; `SO_SNDBUF/RCVBUF` fixed 65536; `SO_REUSEADDR`/`SO_KEEPALIVE`/
  `TCP_NODELAY`/`SO_RCVTIMEO`/`SO_SNDTIMEO` stored (timeouts validated 16-byte timevals);
  `IPV6_V6ONLY` on IPv6 settable only before bound/listening (`EINVAL` after bind,
  effective true forced at concrete IPv6 bind; getsockopt reports true afterward);
  unsupported options/levels follow M3h2a. Poll/epoll: fresh/`Bound`/`ListenPending`
  follow fresh masks (`POLLOUT|POLLHUP` when requested, `POLLHUP` for IN-only);
  `Listening` empty/no error -> 0/`[]`, `listener_error` -> `POLLERR`, queued
  connection -> `POLLIN` only when requested; `ListenFailed` -> `POLLERR`;
  `AcceptedPending` not exposed. After guest accept, child readiness follows existing
  Connected semantics (underlying host data arrives via standing Recv).
- **Blocking/wait/snapshot validation:** add `BlockReason::NetListen { sock }` and
  `BlockReason::NetAccept { sock, deadline }`; both pin/release a net socket ref,
  participate in `has_network_waiter`, `poll_wakeups` (accept deadline sets
  `retry_timed_out`) and `next_wake_deadline_ns`. `NetListen` validation requires
  `ListenPending`; `NetAccept` requires `Listening` or `ListenPending`. Listener close/
  last-ref cleanup cancels pending `TcpListen`/`TcpAccept` requests, queues
  `Close(listener)` then a preemptive `Close(pending child id)` if any, then releases each
  queued child (queue ref -> removal/Close(child)); active connected children remain
  independent. `total_socket_count` includes pending accepts for every socket-allocation
  limit (including AF_UNIX `connect` child creation); request budget uses the existing
  3-per-host-attached-socket reservation with in-flight pending-accept children counted as
  reserved host attachments from arming time, and `net_can_attach_host_socket()` gates
  first listen and each Accept. Unrelated closes (including AF_UNIX socket teardown),
  repeated `listen` backlog growth and empty-queue `accept` paths re-arm a standing Accept
  when slot/capacity becomes available. `validate_network_state` exhaustively checks
  states/requests/refcounts/queue bounds/queued-child exposure/pending accept ids/endpoint
  and v6only options/no UDP-only state on stream sockets/listener errors (accepted-child
  and pending-listen option snapshots may legitimately differ from later listener socket
  options), and `validate_network_snapshotable` rejects every live listener/queued/
  accepted/host-attached/request/blocked-NetListen/NetAccept state.
- **Host protocol/codec:** additive requests on the existing batch (little-endian,
  length-bounded, strict): op 10 `TcpListen { request_id, socket_id, endpoint, backlog:
  u16, nodelay, keepalive, reuseaddr }` (endpoint = family 4/6 + bytes + u16 port; u16
  backlog <=127; flags bit0 nodelay, bit1 keepalive, bit2 reuseaddr; invalid trailing/
  noncanonical/mapped/wildcard/port0/flag bits rejected), op 11 `TcpAccept { request_id,
  socket_id: listener_id, accepted_socket_id }` (u64 body; both ids nonzero and distinct).
  Completions: tag 17 `TcpListenDone` (`u8 0`), 18 `TcpListenError` (code+reserved),
  19 `TcpAcceptDone` (local endpoint + peer endpoint; both canonical concrete
  remote-valid same-family non-mapped endpoints), 20 `TcpAcceptError`. Error codes extend
  through `NetError::AddrInUse=13` (`EADDRINUSE`); unknown codes/tags/malformed endpoints/
  trailing bytes rejected. `Close` tag 10 acknowledges listener/child closes. Request
  batch bound remains the worst-case IPv6 `UdpSend` formula.
- **Native/CLI:** `dinoe-net::TcpTransport` gains listener map and handling for
  `TcpListen`/`TcpAccept`/listener `Close`; policy/endpoint/backlog re-check; exact
  concrete bind with nonblocking stream socket, `set_only_v6(true)` for IPv6,
  `set_reuse_address` when requested, `listen(backlog)`, stores nodelay/keepalive for
  accepted streams; `TcpAccept` registers one pending accept and retries nonblocking OS
  accept in `poll`, inserts accepted stream keyed by `accepted_socket_id` into existing
  connections map, returns canonical local/peer; `Close(listener)` cancels pending accept
  and closes listener without touching active accepted streams; `Close(child)` removes its
  stream/pending accept; OS EADDRINUSE maps `AddrInUse`; errors drop partial socket.
  `HostTransport` routes new variants to TCP (wrong protocol fails closed) and polls
  pending accepts. CLI `dinoe run` adds repeatable `--net-allow-tcp-inbound IP:PORT`
  (exact literal IPv4/`[IPv6]`, port 1..=65535, combined max 64 with `--net-allow` and
  `--net-allow-udp`, default deny) and passes the combined policy to `HostTransport`;
  named-store/MCP remain network-free/default-deny.
- **WASM ABI 8/TypeScript SDK:** ABI version 8 adds
  `dinoe_sandbox_add_net_allow_tcp_inbound(handle, host_ptr, host_len, port)` with the
  existing builder-phase/UTF-8/NULL/error-slot/literal/64-combined-rule semantics; reuses
  pump/completion/deadline exports, **0 imports**, 72 exports measured. TS codec adds
  `NetErrorCode=13`, `listen`/`accept` request parse (op 10/11) and `listen_ok`/
  `listen_error`/`accept_ok`/`accept_error` completion encode (tags 17..20) with matching
  checks; `NetworkTransport` gains optional `listen(request): Promise<void>` and
  `accept(request): Promise<NetworkAcceptResult>` methods (custom client-only transports
  remain type-compatible; missing methods yield a clear `DinoeError` when a listener
  request is dispatched); built-in `TcpTransport` adds `allowedInbound` constructor
  allowlist (default deny), literal policy re-check, exact `node:net` server listen with
  IPv6 `ipv6Only:true`, bounded per-listener accepted-socket queue (capacity backlog+1,
  excess destroyed), pending accept delivery, accepted sockets inserted into `#sockets`
  so existing send/recv/shutdownWrite/close work, synchronous listener close that stops
  accepting/destroys queued undelivered sockets/settles pending listen/accept/leaves
  delivered streams, and dispose cleanup. Builder `allowTcpInbound`, static option
  `networkTcpInboundAllows`, pump routing through `tcpDispatch` with clear missing-method/
  missing-transport errors; browser-safe root remains free of `node:*` imports.
- **Core/snapshot v14:** `SNAPSHOT_VERSION=14`; snapshot/fork/restore reject all live
  TCP server state (Bound/ListenPending/Listening/ListenFailed/AcceptedPending, accept
  queues/pending accepts/listener errors, host attachments/requests/queues, blocked
  NetListen/NetAccept waiters, close tombstones) and remain compatible with M3h2b pumped
  TCP/UDP client behavior; unconnected TCP/UDP option sockets and outbound+inbound policy
  roundtrip/fork byte-identically; snapshot v14 rejects v13 and earlier; crafted dirty
  v14 blobs rejected; guest `fork(2)` shares listener and accepted descriptors/queues;
  `RunStatus::NetworkWait`, virtual deadlines, request/budget reservations and `Send/Recv`/
  `MSG_WAITALL` behavior unchanged for connected/accepted streams.
- **Version matrix:** workspace/SDK 0.16.0; snapshot v14; WASM ABI 8 (0 imports);
  128 syscalls unchanged; `DINOEFS` v3/manifest format 2 unchanged.

### 23.2 Deviations and explicit non-goals

- **TCP server/listener slice only:** UDP `bind`/`listen`/`accept` remain
  `EOPNOTSUPP` (UDP server deferred to M3h2d). No DNS/hostnames, raw/ICMP, multicast/
  broadcast, ancillary/`sendmsg`/`recvmsg`, `SO_REUSEPORT`, peer-address/subnet filtering,
  proxy/env network configuration, or client local-source bind/connect-after-bind.
- **Concrete literal listeners only:** wildcard `0.0.0.0`/`::`, IPv4-mapped IPv6, scoped
  link-local, and port-0 binds are denied (`EACCES`); no unbound `listen` auto-bind
  (`EINVAL`); IPv6 listeners are single-stack `IPV6_V6ONLY=1`, forced at concrete bind,
  `setsockopt(IPV6_V6ONLY)` after bind/listen `EINVAL`; dual-stack mapped accepted/local
  names are not produced. Linux accepts wildcard/mapped/port0/dual-stack binds; excluding
  them keeps every listener an explicit exact literal capability with no ambient exposure.
- **Async host timing and backlog limits:** guest-vs-guest `EADDRINUSE`, malformed
  sockaddr and policy `EACCES` are synchronous at `bind`; host OS bind/listen errors
  (external process conflict/nonlocal interface) surface synchronously from blocking
  `listen` (kernel state `ListenPending`; `EINTR` leaves it coherent), unlike Linux where
  `bind` may report a host conflict immediately. Backlog clamps to 127 (effective capacity
  `backlog+1`, hard 128) instead of Linux `somaxconn=4096`; repeated `listen` updates
  kernel capacity only (host backlog fixed at first listen); excess host connections
  follow OS backlog (native) or bounded host queue with excess dropped (TS runtime).
  Accepted options inherit listener values at host accept completion (host nodelay/
  keepalive/reuseaddr captured at first listen); buffers stay fixed 65536 rather than
  Linux dynamic sizes.
- **Listener edge deviations:** failed listener `shutdown` is side-effect-free (Linux
  mutates poll bits); `shutdown(SHUT_RD)` listener returns 0 without side effects; closing
  a listener resets/drops queued unaccepted children via host Close (client may observe
  FIN/EOF or reset depending host OS unread data; Linux probe showed reset), while active
  accepted children remain usable; `SO_REUSEADDR` does not permit two live guest
  listeners on one endpoint; Node/Bun `net.Server` always enables reuse-address and
  auto-accepts connections (TS transport bounds its own queue), and Bun's M3h2a half-open
  caveat applies to differential fixtures using Bun transports.
- **Snapshot/fork/control plane/versions:** live listener/accepted state cannot be
  snapshotted or host-forked; only unconnected sockets and policy roundtrip v14; guest
  `fork(2)` shares descriptors/queues; named store/MCP remain network-free/default deny.
  Workspace/SDK 0.16.0, snapshot v14, WASM ABI 8, 128 syscalls, `DINOEFS` v3, manifest 2.

### 23.3 Verification (implemented 0.16.0)

Final gates (all clean, including after review fixes):

- `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`
  and `cargo clippy -p dinoe-wasm --target wasm32-unknown-unknown -- -D warnings`: clean.
- `cargo test --workspace`: **486 tests pass** across 65 test binaries/doc-test suites
  (0 failed, 0 ignored): ABI 5; memory 12; ELF 12; CPU 28; kernel 206 (45 unit including
  policy/codec/batch/state validation, 11 credential/DAC, 25 kernel contract, 13 TCP
  client contract, 14 `net_server_contract` including 4 review regression tests, 9 UDP
  contract, 12 proc/device, 18 process, 5 shared-mapping, 17 socket, 13 thread/event/
  epoll, 24 timer); core 95 (31 unit including snapshot v14 policy/unconnected roundtrip,
  live listener/queued/accepted/blocked-waiter rejection, crafted dirty blob/v13
  rejection and NetworkWait/deadline/fork/cleanup; 18 M0/M1; 7 credential/exec/snapshot;
  8 filesystem image; 6 proc/device; 6 process; 2 shared; 2 socket fixture; 2 structural
  image; 6 thread/event; 7 timer); CLI 41 (1 unit; 15 run/rootfs/fixture; 7 control; 14
  network including loopback TCP/UDP and server fixtures; 2 OCI layout; 2 registry);
  control 11; MCP 11; `dinoe-oci` 28; `dinoe-net` 33 (3 unit; 3 net fixture; 4 TCP
  server fixture contract; 5 pump/mock/timeout; 11 TCP transport including listener
  lifecycle; 2 UDP fixture; 5 UDP transport/composite); WASM ABI 8 unit 4.
- Bun: `bun run typecheck` clean; `bun test` **81 tests pass** across 4 files (network 39
  including listener codec/bounds/roundtrip, mock listener pump, missing optional
  listener errors, real `node:net` loopback lifecycle/queue/policy/IPv6/dispose, server
  fixtures, and 4 review regression tests for queued-connection close before accept,
  bounded queue/excess destruction, listener close/rebind, pending-listen cancellation
  and mapped allowlist canonicalization; engine 24; control 11; registry 7).
- Release WASM ABI 8 rebuilt and embedded (`bun run scripts/build.ts`) after review
  fixes: **1,545,317 bytes**, sha256
  `ec475f59ffc74a1cc9488bdba24aad06a6d2dfa3578c4be74c9150687b642fae`, **0 imports**,
  **72 exports** (69 functions + memory + `__data_end`/`__heap_base`),
  `dinoe_abi_version() == 8`.
- Release CLI `dinoe 0.16.0` (`--version`); snapshot v14; 128 syscalls; `DINOEFS` v3/
  manifest format 2; `DINO_WASM_ABI_VERSION=8`.
- Real Linux Alpine 3.22.4 arm64 (`python:3.11-alpine3.22`, apparmor unconfined) root and
  uid 65534 stdout byte-identical to release CLI 0.16.0 and WASM/Bun SDK outputs:
  `netserver` 106 bytes (`111a966945cfbcc170c90c150823e4ef7fdfe23775fb7401616216b3384891e0`),
  `netserver6` 34 bytes (`5e6f9859b1923bdeca39fcdd2fa158ff75f59465470b7180a5c8f76e501cac36`),
  `netservertimeout` 27 bytes (`b837d3de896026276af09f73323ba01bfdea3cb54d189886781ec384e782eb88`),
  `netserverfork` 14 bytes (`c7cc7688eaee3b2031a520fb66516d00809ec5ffd59f1b0aae72347242fc16ee`).
  `netserverdeny.elf` prints `deny=1\ndone=1\n` with no policy, outbound-only policy and
  WASM default deny, issuing zero host requests.
- Independent read-only reviews (two fresh reviewers at commit `0185e99`), all concrete
  findings fixed with regression tests and all gates rerun:
  - **Kernel/snapshot reviewer (3 medium, 2 low):** (1) AF_UNIX `connect` counted only
    the AF_UNIX table instead of `total_net_socket_count()`, allowing `max_sockets`
    overrun with network listeners/pending accepts — fixed + regression test; (2)
    pending-accept children were not counted in `net_host_attached_count()`/request
    budget, allowing accept completions to reach 4097 pending requests and skip child
    Recv — fixed by reserving pending children from arming time + saturation regression
    test (connect/close tombstones stop at ENOBUFS, third listen ENOBUFS, both accepts
    complete validly and children get standing Recv); (3) standing Accept was not
    re-armed after AF_UNIX close freed a slot, repeated `listen` growth or empty-queue
    `accept` — fixed in `release_socket_ref`/`listen`/`accept` + regression tests; (4)
    `IPV6_V6ONLY` stayed settable in Connecting/Connected/Failed — fixed to `EINVAL`
    (verified against Linux probe) + regression test; (5) stream validation now also
    rejects UDP-only fields (`open_request`, UDP queues/errors) + assertions. Comparing
    historical child/pending-listen option snapshots to current listener options was
    deliberately not added because listener `setsockopt` may legally change after accept
    arming; wording refined.
  - **Host/TS/WASM/docs reviewer (1 high, 4 low):** (1) TS `TcpTransport` read queued
    socket endpoints at `accept()` time; Bun clears them when the peer closes before
    accept, causing `EIO` instead of an accepted child with EOF/ECONNRESET — fixed by
    capturing/validating endpoints at connection time (`QueuedTcpConnection`) +
    regression tests for graceful close and reset; (2) added missing TS coverage for
    bounded accept queue/excess destruction, listener close dropping queued sockets with
    immediate rebind, pending-listen cancellation on close/dispose, and mapped
    `allowedInbound` canonicalization; (3) README table ABI v7 → v8; (4) WASM
    `dinoe_abi_version` doc comment → 8; (5) clarified `allowedInbound` JSDoc (mapped
    IPv6 canonicalizes to IPv4 like the kernel).
  Full finding/fix record with test names is mirrored in
  `docs/research/2026-12-25-m3h2c-host-mediated-tcp-server.md` §7.
- CI: GitHub Actions run `51663031208` for push of review-fix commit `7ae56fe` completed
  success at `2026-12-24T20:42:25Z` (2026-12-25 03:42 +07:00):
  https://github.com/mavec-ai/dinoe/actions/runs/51663031208 (`rust-and-sdk`: fmt,
  native+wasm clippy, workspace tests, release WASM/CLI builds, CLI smoke, Bun typecheck
  and SDK tests all green).

## 24. M3h2d addendum — host-mediated UDP server sockets and explicit inbound UDP policy (authoritative; implemented in 0.17.0)

### 24.1 Scope and architecture

M3h2d adds guest-visible UDP server sockets (`SOCK_DGRAM` `bind`) on the M3h2a/M3h2b/
M3h2c host-mediated seam, with an explicit default-deny inbound UDP policy, without
adding host socket/path/process/DNS calls to the kernel or WASM imports (still 0
imports):

- **Guest-visible surface:** `AF_INET` (2) / `AF_INET6` (10), `SOCK_DGRAM` protocol
  `0|IPPROTO_UDP` (0/17): `bind` to an exact concrete local endpoint, `getsockname`/
  `getpeername`, `connect` (including `AF_UNSPEC` disconnect), `sendto`/`recvfrom`/
  `send`/`recv`/`read`/`write`/`readv`/`writev`, `shutdown`, socket options, `fcntl`
  `O_NONBLOCK`, `dup`/`dup3`/`CLOEXEC`, guest `fork(2)`, `fstat`, `/proc/<pid>/fd`,
  `ppoll`/`epoll`, blocking/wakeup/`EINTR`/`SIGPIPE`. `listen`/`accept`/`accept4`
  remain `EOPNOTSUPP` for UDP; `accept4` validates invalid flags first (`EINVAL`).
  Existing TCP client/server and UDP client behavior is preserved.
- **Exact concrete inbound UDP policy:** `NetworkPolicy::allow_udp_inbound(ip, port)`
  and `allows_udp_inbound(endpoint)` add exact canonical concrete literal local IPv4/
  IPv6 + UDP rules to the existing single bounded rule set (combined max 64 rules across
  outbound TCP/UDP and inbound TCP/UDP; sorted/deduplicated). `NetworkPolicy::validate()`
  permits inbound rules with protocol TCP or UDP; rejects noncanonical/invalid endpoints
  and >64 rules. `allows()` remains outbound-only; `allows_tcp_inbound` and
  `allows_udp_inbound` are direction/protocol-specific and never cross-authorize.
  Inbound endpoints reject unspecified/wildcard, multicast, broadcast, IPv6 link-local
  and port 0 (`validate_remote`); mapped IPv6 inputs canonicalize to IPv4 as existing
  helpers. Same endpoint may be authorized independently for TCP and UDP, and TCP/UDP
  guest endpoints are independent.
- **Shared bind sockaddr parsing:** extract the M3h2c bind parser into a shared helper
  used by TCP and UDP. Preserve Linux-probed rules: declared `addrlen` interpreted as
  signed 32-bit `0..=128`; `<0`/`>128` `EINVAL`; `len=0` `EINVAL`; `NULL` pointer with
  `len>0` `EFAULT`; full declared-length copy before protocol checks (page-crossing copy
  fault `EFAULT`); non-NULL len `<2` invalid; on IPv4 sockets `len<16` is `EINVAL`
  before family handling, `len>=16` wrong family `EAFNOSUPPORT`; on IPv6 sockets
  `len<24` `EINVAL` before family handling, `len>=24` wrong family `EAFNOSUPPORT`;
  `AF_UNSPEC` rejected `EAFNOSUPPORT` (Linux v4 wildcard quirk is a documented
  deviation). Fix the existing M3h2c IPv4 family/length ordering edge when extracting.
- **UDP `bind` model:** `bind` is valid only on a fresh unconnected/unattached UDP socket
  with no local/peer/open/bind state and no pending queues; otherwise `EINVAL` (second
  bind, bind after connect/sendto open, bind on bound/connected, bind after failed
  kernel? failed host bind leaves fresh unbound state except one-shot error delivery).
  Parse sockaddr; endpoint must be canonical concrete native-family unicast with
  nonzero port and `allows_udp_inbound(endpoint)` (else `EACCES`; wildcard/mapped/
  broadcast/multicast/link-local/port-0 are `EACCES`). Any other live `Datagram` socket
  with the same `local` endpoint (bound, bind-pending, or connected) conflicts
  `EADDRINUSE` regardless of `SO_REUSEADDR`; TCP endpoints never conflict with UDP
  endpoints. Require `net_can_attach_host_socket()` (request budget, 3-slot host
  reservation + +1 request) else `ENOBUFS`. Emit explicit `UdpBind` request (op 12):
  `{ request_id, socket_id, endpoint }` (concrete canonical endpoint), set
  `bind_request=Some(request_id)`, `host_attached=true`, `local=Some(endpoint)`,
  `inbound_bound=true`, leaving stored `v6only` unchanged while pending; block the
  calling thread on new `BlockReason::NetBind { sock }` even for `O_NONBLOCK` (bind is a
  synchronous host operation). A thread wake marker `net_bind_completed` distinguishes
  the blocked syscall retry; retry returns 0 on success or the one-shot host error on
  failure. `EINTR` clears the blocked wait and leaves `bind_request`/state coherent for a
  later `bind`/close/completion. Other UDP I/O syscalls (`connect`, `sendto`/write/
  writev, `recvfrom`/read/readv) on a socket while `bind_request.is_some()` return
  `EINVAL`; `getsockname` reports the reserved endpoint, `getpeername` `ENOTCONN`,
  poll reports the bound UDP mask, options remain accessible, `IPV6_V6ONLY`
  `setsockopt` returns `EINVAL` (pending counts as bound), and close cancels the
  pending request and queues host `UdpClose` cleanup. Completion validation requires
  matching request/socket/endpoint and pending state; on `Ok(())` clear
  `bind_request`, set `v6only=true` for IPv6 (single-stack), keep `local`/
  `host_attached`/`inbound_bound`, and call `net_enqueue_due_requests()` (which arms the
  standing `UdpRecv` immediately). On `Err(error)` clear pending/host attachment/local/
  inbound state (leaving stored `v6only` unchanged so a failed bind preserves
  Linux-probed `IPV6_V6ONLY` and retry/`setsockopt` behavior), clear learned/queues, and
  store one-shot `udp_bind_error=Some(error)` consumed by the blocked retry (or next
  `bind`); mapped errno: `AddrInUse -> EADDRINUSE`, `AddrNotAvail -> EADDRNOTAVAIL`,
  `Denied -> EACCES`, `NoBuffer -> ENOBUFS`, `Other -> EIO`. Failed bind leaves a usable
  unbound socket allowing a later `bind`.
- **Bound UDP operation model:** after bind success the socket is host-attached with a
  bound host socket; `UdpOpen` is never emitted for it. `connect`/disconnect/`sendto`/
  `recvfrom`/read/readv/write/writev/shutdown/options/poll/epoll/timeouts/queue bounds
  reuse the existing UDP data plane and M3h2b semantics:
  - `connect` to a success destination still requires outbound `allows(endpoint, Udp)`
    and family/v6only compatibility; connect on a bound socket keeps the concrete local
    endpoint/port. `AF_UNSPEC` disconnect clears peer/shutdown flags while preserving the
    bound local endpoint/host binding/port (M3h2b documented deviation; Linux resets the
    bound port to 0 and rebinds ephemeral on next send). Second connect updates peer;
    `bind` after connect `EINVAL`; connected receive filters datagrams to the peer only
    (existing M3h2b peer filter; non-peer datagrams dropped) while allowing explicit
    `sendto` override to an allowed destination.
  - **Source filtering and bounded learned-peer replies:** for an `inbound_bound` socket,
    received datagrams may come from any valid canonical remote endpoint of the socket
    family (the host socket is bound to the exact local endpoint; source is not required
    to be in outbound policy; still peer-filtered when connected and still validated as
    canonical remote with nonzero port, not unspecified/multicast/broadcast/link-local;
    IPv6 sockets are v6only so mapped sources never occur). Non-inbound auto-open client
    sockets retain M3h2b `allows(source, Udp)` source filtering. To support normal UDP
    replies without cross-authorizing arbitrary outbound sends, maintain a bounded
    deterministic learned-peer set per inbound-bound socket:
    `NET_UDP_MAX_LEARNED_PEERS = 64` distinct canonical valid remote endpoints in FIFO
    order (`VecDeque<NetworkEndpoint>`; adding a new source when full evicts the oldest
    learned source not referenced by a queued/in-flight `UdpSend`, so already-authorized
    replies are never invalidated by later inbound traffic; the 32-packet send queue is
    smaller than the 64-peer cap, guaranteeing a candidate; duplicate existing source is
    not reordered/duplicated). On processing a valid `UdpRecv` completion for an
    inbound-bound socket with peer filter satisfied, insert the datagram source into the
    learned set (unique, bounded) before queue-room handling; queue enqueue still obeys
    existing 32-datagram/64 KiB bounds (full queue drops without error). Destination
    authorization helper for a UDP socket:
    `policy.allows(endpoint, Udp) || (inbound_bound && learned_peers.contains(endpoint))`.
    Use it for `sendto`/writev/queued send validation; `connect` still requires outbound
    policy, prunes learned peers except destinations of already-queued/in-flight sends
    (recorded in the internal `NetSocket::queued_learned_peers` subset, retained until
    those sends complete, then pruned even if `AF_UNSPEC` disconnects first), and denies
    new learned-only send destinations while connected (connected replies follow
    outbound policy/peer rules; accepted peer sources may repopulate the set; after
    `AF_UNSPEC` disconnect arbitrary sources are accepted and learned again).
    `NetSocket::learned_peers` is empty unless inbound-bound and non-empty; it is
    rejected while bind-pending; validation checks uniqueness, canonical remote-valid
    family endpoints, the 64 cap and that retained queued peers are a unique subset of
    learned peers referenced by the send queue (at most 32). Host transports mirror source tracking for
    inbound-bound sockets (`UDP_MAX_LEARNED_PEERS=128` host capacity to cover host queue
    slack; same FIFO-unique rule; host sends allowed if outbound policy allows or inbound
    learned contains destination; host receive for inbound requires only valid canonical
    remote source/family, not outbound policy; client auto-open keeps existing policy
    filtering). Host transports never know kernel UDP peer state (host sockets remain
    unconnected), so kernel continues to enforce connected-peer filtering.
  - `sendto`/`sendto` override destination from inbound-bound socket uses the helper
    above; unbound/auto-open client behavior unchanged; `send`/`write` without peer
    remains `EDESTADDRREQ`; zero-length datagrams, max payload 65507/65527, `MSG_PEEK`/
    `MSG_TRUNC`/count0/`MSG_WAITALL`/readv/writev, copy/fault sockaddr rules, async
    `udp_error` one-shot semantics, nonblocking/blocking send/recv backpressure,
    timeouts/deadlines and `SIGPIPE`/`MSG_NOSIGNAL` remain as M3h2b. `shutdown` bound but
    unconnected returns `ENOTCONN` side-effect-free (Linux poll-bit mutation is a
    deviation); connected bound socket shutdown behaves as M3h2b.
  - Socket options: `SO_TYPE=2`, `SO_DOMAIN=2/10`, `SO_PROTOCOL=17`, `SO_ACCEPTCONN=0`,
    `SO_ERROR` one-shot error read-clear, `SO_REUSEADDR`/`SO_BROADCAST`/`SO_KEEPALIVE`
    stored (no live endpoint sharing; `SO_REUSEADDR` is never passed to host UDP bind;
    `SO_REUSEPORT` remains `ENOPROTOOPT`), fixed 65536 send/recv buffers, timeouts
    validated, `IPV6_V6ONLY` settable only before bound/bind-pending/open/peer (`EINVAL`
    after; successful concrete IPv6 bind forces true; failed bind preserves previous
    value). `SO_BROADCAST` remains stored-only (broadcast destinations policy-invalid).
  - Poll/epoll: bound UDP follows existing UDP poll masks (`POLLOUT` when requested,
    `POLLIN` when queue nonempty/read-shutdown requested, errors `POLLERR`); bind-pending
    uses bound-like UDP mask; bound socket after bind arms standing Recv via
    `net_enqueue_due_requests`. Close/last-ref cleanup cancels pending requests, removes
    host socket via `UdpClose`, releases port immediately; guest `dup`/`fork(2)` share
    socket/learned state; `EMFILE` not applicable to bind; validation rejects stream
    sockets with any new UDP-only fields.
- **Request budget/slots/cleanup:** `total_net_socket_count()` unchanged; explicit UDP
  bind counts as host attachment (`host_attached=true`) from request emission, and
  `net_can_attach_host_socket()` gates bind emission. `UdpBind` request counts toward
  the 4096 request budget; close while pending removes stale `UdpBind` and queues
  `UdpClose` to clean up a late host bind; M3h2c review invariants (pending attachment
  reservation, `net_request_capacity_used`, `net_enqueue_due_requests`) stay intact.
  `BlockReason::NetBind` pins/releases the socket ref, participates in
  `has_network_waiter`, `poll_wakeups` (`net_bind_wake_ready` when socket missing or
  `bind_request.is_none()`), wake marker `net_bind_completed` clearing after dispatch,
  and blocked-wait validation/snapshot rejection.
- **Snapshot/fork/control plane:** `SNAPSHOT_VERSION=15`; snapshot/fork/restore reject
  every live UDP bind-pending/bound/connected/queued/request/learned/`udp_bind_error`/
  blocked-`NetBind` state and reject v14 and earlier; unconnected TCP/UDP option sockets
  with full outbound TCP/UDP + inbound TCP/UDP policy roundtrip/fork byte-identically;
  crafted dirty v15 blobs rejected by exhaustive validation; guest `fork(2)` shares
  bound UDP descriptors and learned peers within the deterministic kernel; named-store
  `exec`/MCP remain network-free/default-deny. Core `validate_machine` validates
  `BlockReason::NetBind` targets; `validate_network_snapshotable` rejects them.
- **Host protocol/codec:** additive request op 12 `UdpBind { request_id, socket_id,
  endpoint }` (endpoint wire encoding family byte 4/6 + bytes + u16 port; endpoint must
  be canonical concrete remote-valid native-family non-mapped nonzero port; no flags).
  Completions tag 21 `UdpBindDone` (`u8 0`) and tag 22 `UdpBindError` (error code 1..13 +
  reserved `u8 0`); unknown tags/codes/trailing/malformed endpoints rejected. Error codes
  stay 1..13 (`AddrInUse=13`); request batch bound formula unchanged (worst-case IPv6
  `UdpSend` largest). `Close`/`UdpClose` acknowledge cleanup as existing.
- **Native/CLI:** native `UdpTransport` gains `UdpBind` handling: policy validate +
  `allows_udp_inbound(endpoint)`, endpoint concrete canonical native family, create
  nonblocking `socket2` UDP socket, `set_only_v6(true)` for IPv6, **no**
  `set_reuse_address`, bind exact `SocketAddr` (port non-zero), verify local equals
  requested, insert connection with `inbound=true` and empty bounded learned peers;
  errors map through `map_io_error` (`EADDRINUSE`/`EADDRNOTAVAIL`/`EACCES`/...);
  `UdpOpen` remains wildcard ephemeral with `inbound=false`; bound `submit_send` uses
  outbound-policy-or-inbound-learned destination check; `attempt_recv` inbound accepts
  any valid canonical remote source (no outbound-policy requirement) and records learned
  peers FIFO-unique cap 128, while client open retains policy source filtering; peer
  filtering stays kernel-side; `UdpClose` removes map entry; stale socket ids replaced;
  wrong-protocol requests (including `UdpBind` in `TcpTransport`) fail closed.
  `HostTransport` routes `UdpBind` to UDP. CLI adds repeatable
  `--net-allow-udp-inbound IP:PORT` (IPv4 or `[IPv6]:PORT`, exact literal, port
  1..=65535, combined max 64 across all four lists, default deny), help text, and new
  `policy_from_allow_literals_with_udp_inbound` helper (existing helpers kept
  compatible); named-store/MCP unchanged.
- **WASM ABI 9/TypeScript SDK:** ABI version 9 adds
  `dinoe_sandbox_add_net_allow_udp_inbound(handle, host_ptr, host_len, port)` with the
  existing builder-phase/UTF-8/NULL/error-slot/literal/64-combined-rule semantics;
  reuses pump/completion/deadline exports; 0 imports; 73 exports measured at
  completion. TS `EXPECTED_ABI=9`, builder `allowUdpInbound(host, port)` and static
  `networkUdpInboundAllows`, WASM builder invocation; codec adds `udp_bind` request
  (op 12; flat `family`/`address`/`port` fields after parsing endpoint, canonical
  validation matching Rust) and `udp_bind_ok`/`udp_bind_error` completions (tags 21/22),
  with existing error-code bounds; pump dispatch recognizes `udp_bind` as a UDP request;
  `DatagramTransport` gains optional `bind?(request): Promise<void>` (client-only custom
  transports stay compatible; missing method yields clear `DinoeError` "UDP network
  request udp_bind requires datagramTransport.bind"; missing transport reports requires
  a datagramTransport); built-in `UdpTransport` adds
  `UdpTransportOptions.allowedInbound` (UDP-specific exact literal local allowlist,
  default deny, mapped canonicalizes to IPv4 like kernel), `bind()` validates
  family/address/port/mapped/violation/allowlist/default-deny, creates `node:dgram`
  socket with `ipv6Only:true` for IPv6 and default `reuseAddr:false` (never exposes
  reuse sharing), binds exact address/port, verifies reported address/family/port match
  requested (else EIO and closes), tracks pending bind cancellation on
  close/dispose/reopen (late bind completion closes socket, rejects ENOTCONN), inserts
  state with `inbound=true`/empty learned set only on success; `#deliverMessage` for
  inbound sockets skips outbound source allowlist (still validates canonical remote/
  family/v6only) and records learned peers FIFO-unique cap 128 when accepting/delivering
  (queue bounds 64 datagrams/256 KiB preserved), while client auto-open still requires
  `#allowed` source; `send` allows outbound `#allowed` OR inbound learned destination
  (rejecting otherwise `EACCES`) with same payload/family/v6only behavior; `close()`/
  `dispose()` cancel pending bind/open and close tracked sockets. Browser-safe root
  stays free of `node:*` imports and exposes types/codec/helpers.
- **Version matrix:** workspace/SDK **0.17.0**; snapshot **v15**; WASM ABI **9** (0
  imports, 73 exports measured); 128 syscalls unchanged; `DINOEFS` v3/manifest format 2
  unchanged.

### 24.2 Deviations and explicit non-goals

- **UDP bind slice only:** no UDP `listen`/`accept`/`accept4` (remain `EOPNOTSUPP`;
  `accept4` invalid flags `EINVAL` first); no DNS/hostnames, raw/ICMP, multicast/
  broadcast sends or membership, `sendmsg`/`recvmsg`/ancillary data, `IP_PKTINFO`,
  `SO_REUSEPORT`, proxy/env input, or client local-source bind/connect-after-bind.
- **Concrete literal binds only:** Dinoe denies wildcard `0.0.0.0`/`::`, IPv4-mapped
  IPv6, link-local, multicast/broadcast and port-0 UDP binds `EACCES`; Linux accepts
  wildcard/broadcast/multicast/mapped (v6only=0) and port 0 (ephemeral assignment).
  Dinoe requires exact concrete canonical local endpoint rules; nonlocal syntactically
  valid unicast endpoints pass policy and surface host `EADDRNOTAVAIL` synchronously.
- **Blocking host bind:** `bind` blocks on the host `UdpBind` roundtrip so host
  `EADDRINUSE`/`EADDRNOTAVAIL` surface as bind errno (kernel guest conflict is
  synchronous before host request). Other UDP I/O on a socket with bind pending returns
  `EINVAL`; `EINTR` leaves pending state coherent. Linux bind is a local kernel operation
  without this host roundtrip split.
- **No live port sharing:** Dinoe rejects two live guest UDP endpoints with `EADDRINUSE`
  even when both set `SO_REUSEADDR`; host UDP bind never passes `SO_REUSEADDR` (UDP
  reuse permits concurrent live binds and cross-sandbox/host datagram sharing; Linux
  probe shows both reuse-enabled binds succeed with order-dependent delivery).
  `SO_REUSEPORT` unsupported (`ENOPROTOOPT`). Linux reuse sharing/delivery order is a
  documented deviation. Failed UDP bind preserves prior `IPV6_V6ONLY` and leaves it
  settable; successful concrete IPv6 bind forces `IPV6_V6ONLY=1` (matching Linux) and
  setsockopt after bind/connect returns `EINVAL`.
- **Source/reply policy:** non-inbound client sockets keep M3h2b exact outbound source
  policy; inbound-bound sockets accept any valid remote source and may reply only to
  outbound-policy destinations or bounded learned peers (kernel cap 64, host cap 128),
  whereas Linux accepts/replies to arbitrary sources freely on unconnected bound UDP.
  Learned-peer overflow evicts the oldest source not targeted by a queued/in-flight send
  deterministically; connecting requires outbound policy, prunes stale learned peers
  except pending queued send destinations, and denies new learned-only sendto while
  connected; connected sockets still filter receives to the peer.
- **Disconnect/shutdown:** `connect(AF_UNSPEC)` on a bound socket preserves the Dinoe
  local endpoint/port/host binding (M3h2b deviation); Linux resets bound port to 0 while
  retaining address and auto-binds ephemeral on next send (wildcard-bound Linux
  getsockname narrowing on connect is moot since Dinoe rejects wildcard bind).
  Unconnected failed UDP shutdown remains side-effect-free (Linux mutates poll bits).
- **Bounds/timing:** kernel UDP queues stay 32 datagrams/64 KiB per direction and payload
  limits 65507/65527; TS host persistent queue 64/256 KiB; host OS/eBPF/etc may drop
  packets externally; host bind conflicts with external/Linux reuse-enabled processes
  surface host errors (Dinoe transport binds exclusively).
- **Snapshot/fork/control plane:** live UDP bind/bound/learned/bind-error state cannot be
  snapshotted or host-forked; only unconnected sockets + full 4-protocol/direction policy
  roundtrip v15; v14/earlier rejected; guest `fork(2)` shares descriptors/learned state;
  named-store/MCP remain network-free/default-deny. Workspace/SDK 0.17.0, snapshot v15,
  WASM ABI 9 (0 imports, 73 exports measured), 128 syscalls, `DINOEFS` v3/manifest 2.

### 24.3 Verification (implemented 0.17.0)

All gates were run on the final tree (macOS arm64 workspace; release artifacts rebuilt
after the final kernel fixes and version bump; Linux differential in Docker arm64
`python:3.11-alpine3.22` = Alpine 3.22.4 `/etc/alpine-release`, `uname -m` aarch64):

- `cargo fmt --all -- --check` — clean.
- `cargo clippy --workspace --all-targets -- -D warnings` and
  `cargo clippy -p dinoe-wasm --target wasm32-unknown-unknown -- -D warnings` — clean.
- `cargo test --workspace` — **518 tests pass** across 66 test binaries/doc-test suites (0
  failed, 0 ignored): ABI 5, memory 12, ELF 12, CPU 28, kernel 222 (48 unit including
  policy/codec/batch-bound/canonicality/UDP-server validation; 11 credential/DAC; 25
  kernel contract; 13 TCP client contract; 14 `net_server_contract`; 9 UDP client contract;
  13 `net_udp_server_contract` bind state-machine/parser/policy/conflict/source/learned/
  eviction/connect-disconnect/budget/v6only/recv-copy/poll/timeout/close/review
  regressions; 12 proc/device; 18 process; 5 shared-mapping; 17 socket; 13 thread/event/
  epoll; 24 timer), core 97 (33 unit including snapshot v15 four-kind policy/unconnected
  roundtrip, live UDP server/TCP listener rejection, crafted dirty/v14 rejection, guest
  fork shared bound UDP descriptor/learned peers and NetworkWait/deadline/fork/cleanup;
  18 M0/M1; 7 credential/exec/snapshot; 8 filesystem-image; 6 proc/device; 6 process; 2
  shared; 2 socket-fixture; 2 structural-image; 6 thread/event; 7 timer), CLI 46 (1 unit;
  15 run/rootfs/fixture; 7 control; 19 network including real loopback TCP/UDP, TCP server
  and UDP server/deny fixtures; 2 OCI layout; 2 registry), control-plane 11, MCP 11,
  `dinoe-oci` 28 (11 layer + 4 layout + 2 reference + 8 registry protocol + 2 `ureq`
  transport + 1 unit), `dinoe-net` 41 (3 unit; 3 TCP fixture; 6 pump/mock including mock
  UDP bind/recv/send; 4 TCP server fixture; 12 TCP transport including listener lifecycle
  and wrong-protocol close; 5 UDP fixture including `udpserver`/`udpserver6`/
  `udpserverdeny`; 8 UDP transport including bind/source/learned/IPv6/FIFO 128/
  wrong-protocol close), WASM 5.
- Bun 1.3.14 in `sdk/typescript`: `bun run typecheck` clean; `bun test` — **92 tests
  pass** across 4 files (50 network/transport tests including ABI 9 UDP bind op 12/tags
  21-22 codec, builder/static `allowUdpInbound` + combined 64, mock bind pump/missing
  bind/transport, `UdpTransport` exact no-reuse bind/duplicate/sources/learned replies/
  FIFO 128/queue-overflow learning/pending cancellation/close/dispose/IPv6 and real
  `udpserver`/`udpserver6`/`udpserverdeny` fixtures, plus maintained TCP/UDP suites; 24
  SDK engine; 11 control-plane; 7 registry).
- WASM ABI 9 release module measured after final rebuild: **0 imports**, **73 exports**
  (70 functions + memory + `__data_end`/`__heap_base`), **1,567,328 bytes**, sha256
  `11eb98781661a3e528143bcbf380ec164e38716d9e24a04d29d13b935d439ec6`, ABI version 9 with
  `dinoe_sandbox_add_net_allow_udp_inbound`; release CLI `dinoe 0.17.0`, 128 syscalls,
  snapshot v15, `DINOEFS` v3/manifest 2.
- Kernel/core regression evidence: shared bind parser matrix/full-copy page-fault/family-
  length ordering (including M3h2c IPv4 parser fix); policy UDP inbound/64/dedupe/no
  cross-auth; UdpBind op 12/tags 21-22 malformed/roundtrip; bind blocking/retry/host error
  EADDRINUSE/EADDRNOTAVAIL/retry/close cancellation/ENOBUFS budget/v6only normalization/
  failed-bind preservation; guest conflict/reuseaddr/TCP-UDP independence; arbitrary
  source/learned cap 64/FIFO/protected eviction/connected peer filtering/connect clear +
  queued-send retention/AF_UNSPEC pruning/disconnect local preservation; recvfrom copy/
  fault/cap/zero; poll/epoll/timeout/shutdown/close; snapshot v15 roundtrip full four-kind
  policy + unconnected sockets, v14/earlier rejection, live server/TCP/live-state
  rejection, crafted dirty v15 rejection, guest fork shared bound descriptor+learned
  peers verified with `udpserverfork.elf`; fake datagram transport pump
  `udpserverwait.elf`.
- Linux/Alpine differential (root and uid 65534 in Alpine 3.22.4 arm64) is byte-identical
  across Linux root/nobody, native `UdpTransport`/`HostTransport`, release CLI 0.17.0,
  and WASM ABI 9 + Bun `UdpTransport` for both positive UDP server fixtures:
  `udpserver.elf` 121 bytes sha256 `8a518c47430ecc447d17c05e442a124deb3d04b7dc67a1fc39715bb1252c2ae9`
  (14 port-independent check lines) and `udpserver6.elf` 72 bytes sha256
  `ee62790bf3f31fb81949031e92a6eb7e605d27a61c700d5fb11d29d283d4f405` (8 lines).
  `udpserverdeny.elf` prints exactly `deny=1\ndone=1\n` (14 bytes, sha256
  `ca5ef4ab5e9392273ce425a8af42d7a74d080fc925611fc2d62a66b6204b6723`) with no policy,
  outbound TCP, outbound UDP, TCP-inbound, WASM default/TCP-inbound/outbound-UDP policies,
  issuing zero host requests. Existing M3h2c TCP differential fixtures and M3h1/M3h2a/
  M3h2b differentials remain green.
- Two independent fresh read-only reviewers (kernel/policy/snapshot and
  host/TS/WASM/ABI/fixtures/docs; base `824891b` + Task 7 working tree) found 14 concrete
  issues (1 high, 2 medium, 11 low), all fixed with regression tests and confirmed by
  read-only follow-up; complete finding/fix table in
  `docs/research/2026-12-25-m3h2d-host-mediated-udp-server.md` §7:
  - K1 High: bind accepted sockets with pending `udp_error`, producing invalid
    bind-pending state and permanently rejecting UdpBind completion — freshness now
    rejects pending errors/all retained state (`udp_bind_rejects_pending_open_error_and_allows_after_consume`).
  - K2 Medium: stale `udp_bind_error` survived non-bind UdpOpen — cleared after budget gate
    in `net_udp_ensure_open` (`udp_bind_error_is_consumed_when_non_bind_operation_opens_socket`,
    `udp_stale_bind_error_survives_budget_failure`).
  - K3 Low: learned-peer eviction invalidated queued/in-flight sends — evict oldest
    non-referenced destination (`udp_bound_learned_peer_eviction_preserves_pending_send_destination`).
  - K4 Low: second bind on bind-pending socket blocked/succeeded — non-retry bind returns
    EINVAL (`udp_bind_pending_rejects_second_bind_without_duplicate_request`).
  - K5 Low: connect clearing learned peers while queued replies targeted learned-only
    destinations broke state validation — `queued_learned_peers` retains only queued-send
    destinations, pruning on completion; new learned-only sendto while connected denied.
  - K6 Low (follow-up): `net_udp_ensure_open` consumed stale bind error before budget
    failure — capacity check now precedes clearing.
  - H1 Medium: TS learned dropped queue-overflow sources then denied kernel-authorized
    replies — learn only pending-delivered or queue-admitted sources
    (`UdpTransport bind does not learn sources dropped at the queue bound`).
  - H2 Low: host learned non-peer connected sources could evict authorized learned peers —
    kernel connect pruning/connected learned-send rules remove divergence (kernel
    regressions), host cap >= kernel+queue maintained.
  - H3 Low: wrong-protocol Close/UdpClose acknowledged without releasing live host socket/
    listener — both transports release state (`udp_transport_denied_oversized_malformed_close_and_wrong_protocol`,
    `tcp_transport_wrong_protocol_close_releases_live_socket_and_listener`).
  - H4 Low: WASM doc contradicted mapped IPv6 policy-literal canonicalization — corrected
    docs plus mapped-literal assertion in ABI 9 test.
  - H5 Low: IPv4 UDP test probes could silently skip — 127.0.0.1 probes now expect/panic
    (only IPv6 `::1` remains optional).
  - H6 Low: missing native host learned cap/FIFO regression —
    `udp_transport_bind_learns_128_peers_fifo_without_reorder_on_duplicate`.
  - H7 Low: stale README/SDK/spec/research M3h2c/ABI-8/version evidence — updated to
    0.17.0/v15/ABI 9/73 exports.
  - H8 Low (follow-up): AF_UNSPEC before queued-send completion left retained learned peer
    unpruned — `queued_learned_peers` prune works regardless of current peer and
    legitimate relearn clears retention
    (`udp_bound_disconnect_before_queued_send_completion_prunes_retained_peer`, plus
    corrupt-state validation coverage).
- CI: GitHub Actions run `51689210624` for push of review-fix commit
  `196fe79d08faf68ea17a052c84d8693c035d10d0` completed success at
  `2026-12-24T23:54:15Z` (2026-12-25 06:54:15 +07:00):
  https://github.com/mavec-ai/dinoe/actions/runs/51689210624 (`rust-and-sdk`: fmt,
  native+wasm clippy, workspace tests, release WASM/CLI builds, CLI smoke, Bun typecheck
  and SDK tests all green). This docs-only follow-up commit records the run and is pushed
  to `main`; its CI run is verified green before final delivery.


## 25. Phase 0 security hardening (2026-12-25)

Three independent read-only audits of the 0.17.0 baseline (`cc675fc`) plus new
deterministic fuzz/malformed-input corpora produced 27 findings (2 high, 9
medium, 15 low, 1 informational). All 26 actionable findings were fixed with
regression tests; the informational trusted-host FFI allocation/pointer note
remains a documented residual risk. Highlights: read-only `MAP_SHARED` file
mappings can no longer gain write through `mprotect` (`VM_MAYWRITE`), `openat`
`O_CREAT|O_EXCL` no longer follows dangling final symlinks, TCP peer read EOF no
longer breaks writes/SIGPIPE, UDP connect purges stale peer datagrams, a real
per-thread exclusive monitor backs LL/SC, crafted W^X/RWX snapshot state is
rejected, ELF/wasm32 casts and WASM FFI handle/phase precedence are hardened,
TS registry pulls ignore ambient proxy environment, shared transports fail
closed on duplicate socket ids, TS resumable network runs retain in-flight
requests, CLI host reads are bounded regular files, MCP tool errors do not leak
host store paths, MSRV 1.87 is truthful (let-chains removed and checked with
Rust 1.87.0), and CI pins action SHAs/Bun with `--locked`. WASM ABI 9 (0
imports, 73 exports), snapshot v15 wire format (new host-only fields are
serde-skipped) and 128 syscalls are unchanged. Full record, fixes, tests and
residual trust-model limits: `docs/research/2026-12-25-phase0-security-audit.md`.
Phase 0 performance/DX research and the proposed next-milestone recommendation
are in `docs/research/2026-12-25-phase0-*.md`; roadmap status is unchanged
pending user approval.

### 25.1 Phase 0 final verification (2026-12-25)

All gates passed on the final tree before commit: `cargo fmt --all -- --check`;
`cargo clippy --workspace --all-targets --locked -- -D warnings`; wasm32
`dinoe-wasm` clippy `-D warnings`; `cargo test --workspace --locked` (**552
tests pass** across 70 binaries/doc-test suites, 0 failed/ignored);
`cargo +1.87.0 check --workspace --all-targets --locked`; release CLI/bench and
wasm32 release builds; Bun 1.3.14 `tsc --noEmit` and `bun test` (**101 tests
pass** across 5 files after the registry transport follow-up). Final release
WASM: **1,575,478 bytes**, sha256
`16c9e4823b37370cdc713fbbcbd912d9b6056cb0147770b8f37291ddd5666b4b`, **0
imports**, **73 exports**, ABI 9. The Dinoe benchmark suite was rerun on this
final build (`bench/results/summary.{md,json}`, all stdout checksums matched).
§24.3's 518-test/92-test/hash figures are the historical M3h2d milestone
record; current verification is in README and this section. Delivery commits
`ec1c478` and `c957bde` are pushed to `main`; GitHub Actions CI run
`51715090696` for `c957bde` completed success at 2026-12-25T03:16:52Z (`msrv`
and `rust-and-sdk`, including 101 Bun tests). The docs follow-up records the
green run and its docs-only CI is verified green before final delivery.


## 26. Phase 0.5 security guardrails (2026-12-25)

Phase 0.5 turns the one-time audit into continuous, executable guardrails so
M4a features cannot regress into ad-hoc patching:

- **Coverage-guided fuzzing:** standalone `fuzz/` Cargo workspace (cargo-fuzz
  0.13.2 / libfuzzer-sys 0.4.13 on pinned nightly-2026-07-02) with eight thin
  targets backed by reusable bounded harnesses in `fuzz/src/lib.rs`: `elf`,
  `cpu`, `network`, `snapshot`, `fsimage`, `oci_layer`, `mcp`, `sandbox`.
  Committed deterministic seeds live in `fuzz/seeds/`; mutations/crashes stay
  gitignored. CI `fuzz-smoke` builds/checks all targets and runs a bounded
  smoke pass on push/PR; `.github/workflows/fuzz.yml` runs a daily/manual timed
  campaign with corpus cache and crash-artifact upload.
- **Miri:** pinned nightly-2026-07-02 matrix job (`ubuntu-latest` + `ubuntu-24.04-arm`) runs
  `cargo miri test --locked -p dinoe-wasm --lib` over the only `unsafe` crate
  (WASM FFI boundary; 8 tests including deterministic hostile-call corpus) on
  both x86_64 (`ubuntu-latest`) and aarch64 (`ubuntu-24.04-arm`) Linux runners;
  the aarch64 job validates the forced soft sha2 backend builds/runs there and
  would catch removal of the override (hardware path disabled until MSRV allows
  sha2 >=0.11.1).
- **Dependency policy:** cargo-deny 0.22.3 runs on root (`deny.toml`) and fuzz
  (`fuzz/deny.toml`) workspaces with `yanked = "deny"`,
  `unmaintained = "all"`, `unsound = "all"`, `multiple-versions = "deny"`,
  `wildcards = "deny"`, crates.io-only sources, and a permissive-only SPDX
  allowlist. New Phase 0.5 findings fixed:
  - `postcard` default `heapless-cas` pulled `heapless 0.7.17` (nine RustSec
    unsound advisories RUSTSEC-2026-0574..0582) and unmaintained
    `atomic-polyfill 1.0.3` (RUSTSEC-2023-0089); disabling postcard defaults
    (`use-std` only) removes that dead tree and `cargo-deny` advisories pass.
  - Miri found `sha2 0.11.0` aarch64 hardware SHA-256 UB (4-byte `&K32[i]`
    provenance passed to 16-byte `vld1q_u32`). Upstream fixed it in releases
    requiring Rust 1.88; to preserve MSRV 1.87, `.cargo/config.toml` forces
    sha2's documented `sha2_backend="soft"` backend and the workspace pins
    `sha2 = "=0.11.0"`. Because cargo-fuzz always sets its own `RUSTFLAGS`
    (overriding Cargo config), `fuzz/run.sh` propagates the soft cfg via
    `RUSTFLAGS` and `scripts/check-fuzz-sha2-soft.py` verifies the release
    fingerprint in CI. Digests and snapshot v15/ABI 9 are unchanged.
  - Explicit documented `skip` entries cover older Windows-only duplicate
    transitive crates (`windows-sys`/`windows-link`) and the license allowlist
    is exact (no unused allowances/warnings).
- **Feature security Definition of Done & triage:** `docs/security/README.md`
  documents trust model, commands, per-feature requirements (threat-model
  delta, fail-closed bounds, tests first, fuzz target/seed for new parsers,
  FFI/Miri, snapshot/ABI checks, dependency review, docs truth), and triage
  workflow. New parsers/codecs/state decoders must add or extend a fuzz target
  and seed; semantic authorization bugs require invariant regression tests.
  CI also runs `scripts/check-unsafe-policy.sh` (forbid unsafe outside
  `dinoe-wasm`, require `unsafe_op_in_unsafe_fn`) and
  `scripts/check-wasm-abi.py` (0 imports + exact 73-export allowlist).

Full research/comparison (why cargo-fuzz/libFuzzer over AFL++/honggfuzz,
cargo-deny over cargo-audit, Miri vs sanitizers/Loom/Kani), findings, measured
fuzz results and residual limits:
`docs/research/2026-12-25-phase0.5-security-guardrails.md`; plan/evidence ledger:
`docs/superpowers/plans/2026-12-25-security-guardrails.md`.

### 26.1 Phase 0.5 local verification (2026-12-25)

- fmt root+fuzz clean; clippy workspace + wasm32 + fuzz `-D warnings` clean;
  `cargo test --workspace --locked` **552 tests / 70 suites** (0 failed/ignored);
  `cargo +1.87.0 check --workspace --all-targets --locked` clean; release
  CLI/bench/WASM builds succeed. Final WASM **1,575,478 bytes**, sha256
  `16c9e4823b37370cdc713fbbcbd912d9b6056cb0147770b8f37291ddd5666b4b`,
  **0 imports**, **73 exports**, ABI 9 (same size/exports as Phase 0; rebuilt
  after dependency changes); Bun typecheck + **101 tests / 5 files** pass;
  Dinoe benchmarks rerun/aggregated.
- `cargo-deny --locked check -D warnings` (root) and on `fuzz/Cargo.toml` with
  `fuzz/deny.toml`: advisories/bans/licenses/sources all ok.
- Miri pinned `nightly-2026-07-02`: `cargo miri test --locked -p dinoe-wasm
  --lib` **8/8** pass on macOS arm64 and in an Ubuntu 24.04 arm64 container;
  CI matrix covers x86_64 + aarch64 Linux (x86_64 via `ubuntu-latest` jobs).
- `scripts/check-unsafe-policy.sh` and `scripts/check-wasm-abi.py` pass on the
  final tree (0 imports, 73 exact exports = 70 functions + memory + 2 globals).
- Fuzz workspace fmt/clippy clean; 8 targets pass fresh smoke on macOS and in
  an Ubuntu 24.04 arm64 container (`FUZZ_RUNS=16`, fingerprint check verified);
  a 10s/target campaign
  on macOS arm64 executed **909,752 inputs, 0 crashes/timeouts** (including a
  live 1 MiB snapshot seed, decompressed OCI tar paths, and multi-line MCP
  legacy/modern tool sequences). Benchmark
  evidence was refreshed on the Phase 0.5 working tree (`raw/dinoe.json`
  records base `2dad553`, `git_dirty=true`); final WASM sha matches. Details in
  the Phase 0.5 research note. Delivery commit `4c8a7fd` pushed to `main`; CI
  run `51776398646` succeeded (x86_64+aarch64 Miri, dependency-policy,
  fuzz-smoke, rust-and-sdk, msrv), and manual Fuzz campaign run `51776925117`
  succeeded with corpus cache/fingerprint check.


## 27. Phase 1 interpreter performance optimization (2026-12-25)

Phase 1 followed the Phase 0 profiling recommendation with safe-Rust hot-path
optimizations, no JIT, no new `unsafe`, no new dependencies and no ABI/snapshot
format change:

- **Scheduler/accounting fast paths:** `Kernel::poll_wakeups` idle fast path and
  skipped idle threads; `ignored_mask` zero-pending fast path and set-bit
  iteration; cached timer-active accounting plus batched guest-instruction
  accounting that falls back to per-instruction expiry whenever CPU timers are
  active (`thread_has_active_cpu_timers`/`account_guest_instructions`);
  `Sandbox::select_task` fast path and syscall-only `total_mapped_pages`.
- **Bounded instruction batching:** `Sandbox::run_steps` executes up to the
  remaining step budget/quantum when the running thread has no active CPU timers
  and no address space has shared mappings. Any syscall, fault, quantum/step
  boundary, pending signal or syscall retry still exits/checks at the exact
  boundary; batched accounting/reconciliation happen before boundary handling.
  Shared mappings intentionally disable batching after a regression test caught
  cross-address-space alias staleness (`map_alias=0`), preserving exact
  per-instruction reconciliation.
- **Memory/CPU hot paths:** scalar no-allocation `read_u8/u16/u32/u64` and
  `write_u8/u16/u32/u64` fast paths with validate-before-mutate cross-page
  semantics; aligned single-page `fetch_u32` with a serde-skipped,
  `exec_generation`-invalidated page cache (bumped on map/unmap/protect/refresh
  and executable-page writes); CPU load/store/exclusive/atomic paths use
  scalar/pair stack buffers instead of per-access `Vec` allocations.
  Snapshot v15 wire bytes are unchanged (`#[serde(skip)]` cache/generation
  fields); WASM ABI 9 remains 0 imports/73 exports. `GuestMemory`'s `RefCell`
  cache makes it `!Sync` (single-threaded engine state; no repository contract
  requires `Sync`). Pair loads/exclusives preserve the original base-address
  fault reporting when the second element faults. New regression tests cover
  cross-page atomic failures, shared dirty/write-generation, cache invalidation
  and page switching/permission loss, pair-load faults, and chunked shared/
  CPU-timer exact step/output equivalence (8 new tests).
- **Measured results** (host Apple M3 arm64 macOS 27.3.1; comparators in arm64
  Linux Docker VM kernel 6.8.0-117-generic; full tables in
  `bench/results/summary.md` and
  `docs/research/2026-12-25-phase1-performance-optimization.md`):
  - Native canonical medians: `bench_cpu` 54.788 ms (from 1,537.143; 28.1×),
    `bench_mem` 50.582 ms (18.2×), `bench_sys` 6.361 ms (17.4×), `bench_fork`
    6.375 ms, `bench_fs` 10.425 ms (23.5×); 146.0 M guest steps/s on
    `bench_cpu`. CLI end-to-end: 55.516 / 49.785 / 8.867 / 8.894 / 12.478 ms.
    WASM/Bun in-process: 65.642 / 59.688 / 7.735 / 6.975 / 12.027 ms.
  - Snapshot/restore/fork: 1,060,004-byte blob, 1.603/1.635/0.034 ms; resume
    10.424 ms (from 298.823 ms). WASM module 1,585,995 bytes, sha256
    `aa324276044ed937c4af5d8ddff709f1304710e2090168ae106a7606d7a1e592`,
    0 imports/73 exports/ABI 9, compile 2.851 ms, instantiate 0.174 ms, cold
    Bun process 24.515 ms.
  - Comparator canonical medians: Linux 2.938/0.549/7.878/7.601/0.576 ms; gVisor
    12.761/9.977/116.807/39.757/12.863 ms; nixvm 169.901/137.180/41.034/20.123/
    28.977 ms; unkernel 3.788/1.961/2.415/3.404/1.043 ms (noop 0.654 ms);
    microsandbox 15.594/12.756/18.557/15.115/12.845 ms. Dinoe beats nixvm on
    all canonical workloads (excluding noop: native 2.7–6.5×, WASM 2.3–5.3×,
    CLI 2.3–4.6×; noop also faster in all modes) and on the three representative
    Alpine BusyBox shell tasks (Dinoe CLI `shell_math` 518.387 vs 1,080.262 ms,
    `archive_manifest` 83.683 vs 155.027 ms, `log_analyze` 604.232 vs
    1,062.546 ms; on `rootfs_true` nixvm is faster, 9.656 vs 11.879 ms). It
    remains behind native/JIT engines for CPU/memory and shell compute (gVisor
    17.148/29.628/35.555 ms, unkernel warm 74.980/8.235/64.785 ms, Linux
    2.770/2.912/3.640 ms), while startup/syscall/fork/snapshot properties stay
    strong. All canonical, large and agent stdout checks match (agent compares
    stripped stdout; unkernel BusyBox 1.37.0 and microsandbox Alpine 3.25.1/
    BusyBox 1.38.0 use their base images, recorded in metadata).
  - Phase 1 added a reproducible agent harness (`bench/run_agent_workloads.py`,
    `bench/agent/scripts/`, `bench/agent_driver.py`,
    `bench/agent/comparators/unkernel_agent.mjs`) over a pinned Alpine 3.22.8
    rootfs with deterministic tar.gz/log fixtures. It asserts Docker image
    digests, the rootfs tree digest/size, comparator artifact SHA-256 values,
    and records Dinoe binary SHA-256 values; `bench/aggregate.py` re-verifies
    agent stdout and stored statistics from `raw_ms`. Evidence lives in
    `bench/results/raw/agent_workloads.json`.
  - JIT decision: not implemented in Phase 1; remaining measured gaps are
    interpreter decode/fetch and native/JIT compute. A deterministic block
    translator/JIT would need exact AArch64 semantics, W^X/self-modifying-code
    invalidation, snapshot/fork code-cache identity rules, and a separate
    audit/unsafe boundary; deferred until CPU-heavy workloads justify it.
- Research/comparison and detailed limits:
  `docs/research/2026-12-25-phase1-performance-optimization.md`; plan/evidence
  ledger: `docs/superpowers/plans/2026-12-25-phase1-performance-optimization.md`.

### 27.1 Phase 1 local verification (2026-12-25)

- fmt (root + fuzz workspace), `scripts/check-unsafe-policy.sh`,
  `scripts/check-fuzz-sha2-soft.py`, native/wasm/fuzz clippy `-D warnings`:
  clean.
- `cargo test --workspace --locked`: **560 passed, 0 failed, 0 ignored** across
  70 binaries/doc-test suites; MSRV `cargo +1.87.0 check --workspace
  --all-targets --locked`: clean.
- `cargo-deny --locked check -D warnings` on root and `fuzz/Cargo.toml`:
  advisories/bans/licenses/sources all ok.
- Fuzz smoke `FUZZ_RUNS=16` all 8 targets passed (3,468 executed inputs,
  fingerprint check passed); Miri `cargo +nightly-2026-07-02 miri test --locked
  -p dinoe-wasm --lib` **8/8** passed in 63.34 s.
- Bun 1.3.14 `typecheck` clean; `bun test` **101 pass / 0 fail** across 5 files.
- Release CLI (`a90fb42c…`), bench (`ce4f546a…`), WASM (1,585,995 bytes, sha256
  `aa324276044ed937c4af5d8ddff709f1304710e2090168ae106a7606d7a1e592`, 0 imports /
  73 exports) and SDK embed builds succeeded; WASM ABI check passed; CLI smoke
  via benchmarks; all canonical/large/agent stdout and recomputed statistics
  checks matched.
- Final gate log: `target/phase1_gates_final.log` (all stages exit 0).
- Delivery commit `8eaec68` pushed to `main`; GitHub Actions CI run
  `51805070423` completed success at 2026-12-25T15:15:07Z
  (https://github.com/mavec-ai/dinoe/actions/runs/51805070423): `msrv`,
  `rust-and-sdk` (560 workspace tests, 0/73 ABI, 101 Bun tests),
  `dependency-policy`, `miri` on x86_64 + aarch64, and `fuzz-smoke` all
  succeeded. This docs follow-up records the run.


## 28. M4a comparative gap study (2026-12-25)

Research-only follow-up after Phase 1; no engine ABI, snapshot format, WASM ABI
or product command was changed. An in-repo task battery
(`bench/run_gap_probes.py`, `bench/gap_probes/`, `bench/gap_harness.py`, raw
`bench/results/raw/gap_probes.json`) ran deterministic shell/file/process probes
across Dinoe, Linux, gVisor, nixvm, unkernel and microsandbox with matching
stdout; capability probes isolated concrete gaps:

- Dinoe's offline `apk` path reaches `apk-tools 2.14.13` but fails database
  lock/open with `ENOSYS` for AArch64 syscalls 32 (`flock`) and 44 (`fstatfs`)
  (9,131,091 guest steps); Linux/gVisor/nixvm with the same rootfs reach the
  expected missing-file error. These are small, testable compatibility quick
  wins (with `statfs`).
- Dinoe's explicit literal-IP `--net-allow 127.0.0.1:<port>` HTTP probe fetches
  successfully (`gap-http-ok`), while `localhost` fails (`wget: bad address`);
  the host transport seam works but DNS/hostname/TLS policy and offline
  package/template preparation are missing.
- Base Alpine images contain only BusyBox (`apk`/`wget`; no Python/Node/gcc/
  curl/git); Dinoe has no one-command image/template/doctor flow, no PTY/
  session/streaming API, and no live snapshot artifact in CLI/TS/MCP.

Deep dives (gVisor architecture/security/platforms/compatibility/checkpoint,
nixvm README, microsandbox README/CLI, E2B/Daytona docs snapshots, unkernel
README) reject cloning gVisor or porting Linux and preserve Dinoe's no-import
WASM/determinism/snapshot/clean-room boundaries. Recommended sequence:
M4a1 content-addressed image/template cache + one-command `dinoe run` +
`doctor`/errors/agent docs + `flock`/`statfs` quick wins; M4a2 host-mediated
package/network provisioning (offline template preparation first, explicit
pinned gateway only if needed) + PTY/persistent sessions; M4a3 live
`.dinoesnap` artifact end-to-end (CLI/TS/WASM/MCP, optional authenticated
envelope); M4b Linux/x86-64 compatibility and M4c deterministic JIT remain
evidence-gated. Full evidence, gap matrix and plan:
`docs/research/2026-12-25-m4a-comparative-gap-study.md` and
`docs/superpowers/plans/2026-12-25-m4a-gap-study.md`.

### 28.1 Comparative gap study local verification and delivery (2026-12-25)

- `python3 -m unittest bench/test_gap_probes.py -v`: **28 tests pass** (strict
  deterministic status/exit/stdout checks, special literal/hostname semantics,
  payload/runtime-bundle/special-check validation, delivery-gate write guard,
  malformed Dinoe JSON rejection, non-UTF-8 driver output isolation, static
  unkernel ETIMEDOUT/guest_busybox check).
- `python3 bench/run_gap_probes.py`: exit 0; wrote
  `bench/results/raw/gap_probes.json` with six engines × five probes plus two
  Dinoe special probes; deterministic/special checks all true; rootfs, images,
  comparator artifacts, runtime bundle hashes (`gvisor-bin`, `unkernel dist`,
  `libkrunfw`), Dinoe binary hash and script hashes verified; host paths
  sanitized; raw write gated by delivery checks.
- `python3 bench/aggregate.py` still validates canonical/agent raw; `cargo fmt
  --all -- --check`, `scripts/check-unsafe-policy.sh`, `scripts/check-wasm-abi.py`
  and `git diff --check` clean. No Rust engine code changed; full Rust
  tests/clippy/Miri/fuzz/CI ran on GitHub Actions.
- Two independent read-only review rounds found no remaining blocker/high/
  medium/low issues after fixes (strict status/exit and special checks,
  delivery gate, ETIMEDOUT, sanitized commands, runtime bundle hashes, cleanup/
  timeout/UTF-8 isolation, doc/plan consistency).
- Delivery commit `0a846c4` pushed to `main`; GitHub Actions CI run
  `51812357175` completed success at 2026-12-25T16:14:01Z
  (https://github.com/mavec-ai/dinoe/actions/runs/51812357175): `msrv`,
  `rust-and-sdk`, `dependency-policy`, `miri` x86_64+aarch64 and `fuzz-smoke`
  all succeeded. This docs follow-up records the run.

## 29. M4a1 addendum — content-addressed image cache, one-command run, doctor/errors and compatibility syscalls (authoritative; implemented in 0.18.0)

**Version matrix:** workspace/SDK **0.18.0**; snapshot **v15** unchanged (no
serialized fields added); WASM ABI **9** unchanged (**0 imports, 73 exports**);
`DINOEFS` **v3** and sandbox manifest format **2** unchanged; implemented
AArch64 syscalls **128 → 131** (`Flock=32`, `Statfs=43`, `Fstatfs=44`).
`#![forbid(unsafe_code)]` outside `dinoe-wasm` and MSRV 1.87 are unchanged.
Research/evidence: `docs/research/2026-12-25-m4a1-image-cache-compat.md`;
plan/ledger: `docs/superpowers/plans/2026-12-25-m4a1-image-cache-run-doctor.md`.

### 29.1 Host-side content-addressed image cache

`dinoe-control` adds `ImageStore` rooted at the existing store root. The guest
engine remains host-I/O-free; the cache is host-side persistence only:

```text
<store>/images/
  refs.json
  manifests/sha256/<64 lowercase hex>.json
  blobs/sha256/<64 lowercase hex>
```

- `refs.json`: compact canonical JSON
  `{"format":1,"refs":[{"reference":"<canonical>","digest":"sha256:<64 hex>"}]}`
  strictly sorted ascending by canonical reference (format 1, max 1024 refs,
  max 512 KiB). Duplicate/unsorted/non-canonical refs or bad digests are
  corruption.
- Manifest bytes: compact canonical JSON
  `{"format":1,"architecture":"linux/arm64","rootfs":"sha256:<64 hex>","provenance":{...}}`
  (max 16 KiB, unknown fields rejected); filename/digest is SHA-256 over the
  exact bytes and is verified on every load.
- Blob: exact canonical `FilesystemImage::encode` v3 bytes (max
  `MAX_ENCODED_FILESYSTEM_BYTES`); filename/digest is SHA-256 over the bytes
  and is verified on every `get`, which rejects legacy v1/v2 or non-canonical
  encodings by comparing the re-encoded v3 bytes; decoded and validated
  against `Limits::default()`.

References are parsed/canonicalized with the existing OCI grammar from
`dinoe-oci` (`alpine` → `docker.io/library/alpine:latest`); methods canonicalize
input and exact-match canonical keys. References are never used as path
components. Every cache directory component (`images`, `images/manifests`,
`images/manifests/sha256`, `images/blobs`, `images/blobs/sha256`) is checked
with no-follow metadata and created one component at a time; symlinked
intermediate or leaf directories and symlinked/non-regular/oversized files are
rejected. File reads use a no-follow, non-blocking open and validate the opened
descriptor (regular file, length bound) before reading, closing leaf
TOCTOU/FIFO-block caveats for the final component on Unix hosts; concurrent
directory swaps are outside the documented single-writer model. Missing cache
directories mean empty `ls` and not-found `get`/`info`/`rm`; `put` creates them
only component-wise.

Provenance (`ImageProvenance { source, reference?, license? }`): source is
`oci-registry`, `oci-layout` or `rootfs`. Registry source requires
`reference == Some(canonical cache ref)`; rootfs forbids `reference` (host paths
are never stored); layout allows a bounded logical OCI-style name or digest
(max 1024 bytes: ASCII alphanumerics and `. _ - : @ +`, no leading `.`, no
`/` or `\`, no URL scheme or drive prefix). `license` is operator-supplied
verbatim metadata (1–256 bytes, no control characters), not verified legal
information. Digest-pinned references (`@sha256:...`) are accepted only for
`oci-registry`; local `--rootfs`/`--oci` imports reject them. A digest-pinned
ref mapping to a different manifest digest returns `ImagePinConflict` before
any write.

`put` validates image limits/provenance/reference first, checks pin conflicts
and reference count bounds before writing, ensures real directories
component-wise, writes content objects exclusively/idempotently (synced temp +
hard link, verifying an existing object's digest), and atomically replaces
`refs.json` (synced temp + rename); it removes objects created by the call if
the ref update fails. After the ref commit, pruning unreferenced
manifests/blobs is **best-effort** and never turns a committed `put`/`rm` into a
reported failure; close-to-live garbage remains until a later successful prune
or manual cleanup. Unreferenced regular-file content objects are removed and
unexpected/symlinked entries are left untouched (never followed). Tag updates
replace the mapping and attempt pruning. `rm` validates only the reference and
index, removes the ref atomically even when its manifest/blob is corrupt or
missing (returning the removed canonical reference string), then attempts
pruning. `references()` returns the validated sorted ref/digest index without
loading manifests, so diagnostics can inspect partially corrupt caches. `get`
returns `CachedImage { info, image }`; `info`/`ls` validate
index/manifest digests and blob metadata without decoding the blob; `get` fully
hashes/decodes/validates the blob and checks canonical v3 encoding. New
`ControlError` variants: `ImageNotFound`, `InvalidImageReference`,
`InvalidImageMetadata`, `ImagePinConflict`, `CorruptImageStore`.

**Concurrency:** the image cache is single-writer host state. Per-operation
files/index writes are atomic, but `refs.json` read-modify-write and pruning
are not serialized across processes; concurrent image mutations require
external synchronization and otherwise can lose reference updates or race
pruning (unlike the sandbox store's last-writer-wins same-entry behavior).
This is documented in README/agent docs and is not claimed as concurrency-safe.

### 29.2 CLI image verbs and cached-image `run`

- `dinoe pull <REFERENCE>` accepts either `--oci DIR [--oci-ref REF]`,
  `--rootfs DIR`, or (default) an allowlisted registry pull using the same
  `RegistryPolicy`/`UreqTransport` flags as `create --oci-image`
  (`--registry-allow`, `--registry-allow-insecure-loopback-http`,
  `--registry-loopback-http-endpoint`, `--registry-require-digest`; registry
  flags conflict with local source flags, `--oci` conflicts with `--rootfs`,
  `--oci-ref` requires `--oci`). Optional `--license TEXT`, `--json` emits
  `ImageInfo`; human mutating success is silent. Local imports reject
  digest-pinned refs before reading source state; layout provenance records only
  the logical `--oci-ref`/digest, never the host layout path; rootfs provenance
  has no reference. Default `/dev` entries are added and validated for all
  sources.
- `dinoe image ls [--json]`: human lists canonical references sorted one per
  line; JSON emits `[{reference, manifestDigest, rootfsDigest, architecture,
  provenance:{source, reference?, license?}}]` (camelCase).
- `dinoe image rm <REFERENCE> [--json]`: human silent; JSON emits
  `{"reference":"<canonical>","removed":true}`.
- `dinoe run <TARGET> ...`: host-program mode is used when `--rootfs` is
  present, the target is non-UTF-8, absolute, starts with `.`, ends with
  `.elf`, or any filesystem entry exists at the target; this preserves existing
  `run <host-ELF>` and `run --rootfs DIR PROGRAM` behavior. Otherwise a valid
  OCI reference selects a cached image (not found → typed error with
  pull/image-list hint); an invalid reference falls through to the existing
  host-program error path. In cached-image mode, no command after `--` runs
  `/bin/sh`; a command containing `/` is a guest path; a bare command searches
  absolute directories from the last explicit `--env PATH=...` or the fixed
  guest `PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`,
  never the host environment. When no explicit `PATH` env is supplied, image
  mode injects the default guest `PATH`. The executable bytes are read from the
  cached image, `argv[0]` is the resolved guest path, and the sandbox uses
  `.filesystem_image(image)`. Existing stdin/env/file/device/identity/seed/
  limits/network/JSON flags apply. Image runs are ephemeral and never mutate
  the cache or any named sandbox. OCI runtime config fields are still ignored.

### 29.3 Typed errors, JSON contract and doctor

- `CliError { kind, message, hint? }` with stable kinds: `invalid_input`,
  `not_found`, `conflict`, `corrupt_store`, `limit_exceeded`, `io`, `policy`,
  `invalid_image`, `execution`, `internal`.
- Runtime failures in any command invoked with `--json` write exactly one
  stdout line `{"status":"error","error":{"kind":"...","message":"...","hint":"..."}}`
  (`hint` omitted if absent), nothing to stderr, and exit 1. Human mode writes
  `dinoe: <message>` and optional `dinoe: hint: <hint>` to stderr and exits 1.
  Clap usage/parse errors remain clap text on stderr with exit 2. Existing
  host error messages are preserved (hints are additive).
- Hints cover missing cached images (pull/list), missing host programs/rootfs
  (cached-image workflow/path checks), missing sandboxes/snapshots/programs
  (`dinoe ls`/`create`/`snap --list`), corrupt stores/caches
  (`dinoe doctor --json`), registry policy allowlists/loopback flags, invalid
  references/inputs and limit reductions.
- `JsonReport` (run/exec guest outcome) gains optional `hint` for `step_limit`
  (`rerun with a larger --max-steps`) and `network_wait` (host network pump);
  human diagnostics print the same hint line. Guest outcomes remain normal
  reports, never JSON error objects.
- `dinoe doctor [--json]` is read-only (never creates dirs) and uses global
  `--store`. Output fields (camelCase JSON): `ok`, `version`, `wasmAbi` (9),
  `snapshotVersion` (15), `syscalls` (131), `limits` (all default `Limits`
  fields), `network` (`defaultPolicy:"deny"`, `hostMediated:true`,
  `literalIpRules:["tcp","udp","tcp-inbound","udp-inbound"]`, `guestDns:false`,
  `ambientProxy:false`), `pty` (`supported/guestPty/devPts/termios/
  persistentSessions:false`, reason pointing to M4a2), `store` (`root`,
  `sandboxes` count), `images` (`count`, `hasShell`, `references` with
  `reference`, `manifestDigest`, optional `rootfsDigest`/`architecture`/
  `provenance`, `hasShell` and `ok`), and `issues` (`{kind,message,hint?}`) in
  deterministic order (sandbox store with sorted entry names, image index,
  sorted refs). Diagnostics read the validated ref/digest index with
  `ImageStore::references()` and then fully load each reference individually
  (`ImageStore::get`), so a corrupt manifest/blob is reported per reference
  without hiding healthy entries or blocking `dinoe image rm <ref>` recovery;
  corrupt `refs.json` itself yields one deterministic issue. Exit 0 if `ok`, 1
  if issues; JSON mode prints one report object and no stderr; human mode prints
  the summary and issue/hint lines.

### 29.4 Compatibility syscalls (deterministic, stateless)

`dinoe-abi` adds modules `flock` (`LOCK_SH=1`, `LOCK_EX=2`, `LOCK_NB=4`,
`LOCK_UN=8`) and `statfs` (`STATFS_SIZE=120`, `TMPFS_MAGIC=0x01021994`,
`STATFS_BSIZE=4096`, `STATFS_NAMELEN=255`); `Sysno` adds `Flock=32`,
`Statfs=43`, `Fstatfs=44`, with `SYSCALL_COUNT=131`. No serialized kernel state
is added, preserving snapshot v15.

- `flock(fd, op)`: validate fd first (`EBADF` on missing/overflow fd), then
  accept `op & !LOCK_NB` in `{LOCK_SH, LOCK_EX, LOCK_UN}` (`EINVAL` otherwise).
  All valid operations return 0 immediately. This is a documented deterministic
  advisory **no-op**: no lock table, no blocking, no exclusion between guest
  processes, no host locking. Single-process offline `apk` lock acquisition
  works; Linux advisory locks are not a mandatory security boundary.
- `statfs(path, buf)` / `fstatfs(fd, buf)`: arm64 120-byte little-endian
  `struct statfs` layout: offset 0 `f_type=TMPFS_MAGIC`, 8 `f_bsize=4096`,
  16 `f_blocks=ceil(max_fs_bytes/4096)`, 24 `f_bfree=f_bavail=f_blocks -
  ceil(total_bytes/4096)` clamped at 0, 40 `f_files=max_files+1` (root is one
  inode), 48 `f_ffree=f_files-(entry_count+1)` clamped at 0, 56 fixed
  `f_fsid=[0x64696e6f, 1]` (two little-endian i32), 64 `f_namelen=255`,
  72 `f_frsize=4096`, 80 `f_flags=0`, 88..120 `f_spare[4]` zeros. Counters come
  from configured limits and the sandbox's current reachable regular-file
  bytes/entries, never host `statfs`. `statfs` reads the guest path (`EFAULT` on
  bad path pointer, `ENOENT` on empty/missing, follows symlinks, resolver
  `ENOTDIR`/`ELOOP`, existing proc nodes allowed), then writes the buffer
  (`EFAULT` on fault, no state mutation). `fstatfs` validates fd (`EBADF`) then
  writes. `statfs` on a regular file succeeds. Memory errors do not mutate
  state.
- New fixture `guest/fixtures/flockfs.elf` (source `guest/programs/flockfs.c`)
  checks both syscalls; copies seed `fuzz/seeds/elf` and `fuzz/seeds/sandbox`.
  ABI/kernel/core/CLI tests pin constants, layout, bounds, error order,
  snapshot v15 roundtrip, and `unsupportedSyscalls: []`.

### 29.5 Threat model, limits and verification

- **Cache/run threat delta:** the host cache is untrusted local data; Dinoe
  validates canonical refs, bounded/symlink-free files, SHA-256 content
  digests, strict JSON/architecture/provenance, decoded image limits,
  canonical v3 re-encode verification, component-wise no-follow directory
  checks, no-follow/non-blocking bounded file opens and pin-protected atomic
  index updates; `rm` works on corrupt/missing content for recovery; pruning is
  best-effort after ref commit; concurrent image mutations are explicitly
  single-writer (external synchronization required); `run` never persists
  cache/sandbox state and never consults host PATH/env/network beyond explicit
  flags. Registry/local import reuses existing bounded OCI/rootfs/policy gates;
  no new network or DNS path is introduced. Doctor is read-only,
  timestamp-free and deterministic, scanning refs individually. Syscalls add no
  snapshot fields/host exposure/unsafe code.
- **Known limits:** no MCP/TS image-cache API in M4a1; OCI runtime
  config/entrypoint not applied (default `/bin/sh`); no multi-process `flock`
  exclusion; `statfs` is synthetic; at M4a1 PTY/sessions, package/network
  provisioning and live `.dinoesnap` CLI/TS/WASM/MCP artifacts were future work
  (M4a2/M4a3; both delivered in §30/§31); x86-64 remains future. Refreshed gap battery: `apk` now hits unsupported `[39,40]`
  (`umount2`/`mount`) and reports the non-repository package warning rather
  than lock failure; no package mirror/network was added.
- **Verification:** added image-cache/control tests, ABI/kernel/core/CLI
  syscall tests, CLI image/diagnostics tests, Python DX harness tests (8) and
  gap harness (28), refreshed `bench/results/raw/{m4a1_dx,gap_probes}.json`;
  full workspace/MSRV/clippy/deny/Miri/fuzz/WASM ABI/Bun gates and CI run
  records are in the plan ledger and research note.

## 30. M4a2 addendum — offline pinned templates, deterministic PTY and sessions (historical 0.19.0; implemented; current behavior in §31)

**Version matrix:** workspace/SDK **0.19.0**; snapshot **v17** (v16 added PTY
table, `Process.ctty`, `Limits.max_ptys`, PTY block reasons/fd entries/
`PtyWait`; v17 adds persistent canonical `input_line_lens` metadata; v16 and
earlier rejected); WASM ABI **10** (**0 imports, 78 exports** = 75 C
functions + memory + `__data_end`/`__heap_base`); `DINOEFS` **v3**, sandbox
manifest **2** and image manifest/index **1** unchanged; implemented AArch64
syscalls **131** unchanged (existing `ioctl`/`read`/`write`/`poll`/`epoll`
surface extended for PTYs); `#![forbid(unsafe_code)]` outside `dinoe-wasm` and
MSRV 1.87 unchanged. Research/evidence:
`docs/research/2026-12-26-m4a2-templates-pty-sessions.md`; plan/ledger:
`docs/superpowers/plans/2026-12-26-m4a2-templates-pty-sessions.md`.

### 30.1 Template-capable bounded defaults and offline templates

- `Limits::default()`: `max_guest_pages=32768` (128 MiB),
  `max_output_bytes=4 MiB`, `max_fs_bytes=128 MiB`, `max_file_bytes=32 MiB`,
  `max_files=16384`, `max_processes=64`, `max_pipes=64`, `max_threads=256`,
  `max_eventfds=64`, `max_epolls=64`, `max_timerfds=64`, `max_sockets=64`,
  `max_posix_timers=64`, **`max_ptys=16`**. `MAX_ENCODED_FILESYSTEM_BYTES=384
  MiB` (above the 128 MiB data budget with metadata headroom for worst-case
  entry/path/symlink records, so every default-limits filesystem is encodable;
  structural image entry cap remains 65,536). TS `DEFAULT_LIMITS` and control
  `MAX_ENCODED_FILESYSTEM_BYTES` mirror these values.
- Template preparation remains host-side and verified: `dinoe pull <ref>
  --rootfs DIR`, `--oci DIR [--oci-ref REF]`, or allowlisted registry pull
  (`--registry-allow`, `--registry-require-digest`). Provenance stays
  host-path-free and records source/reference/optional license plus
  content-addressed manifest/rootfs SHA-256 digests. No guest network, DNS,
  proxy, `apk` online installation, `mount`/`umount2` or third-party binaries
  are added; no rootfs/binary is committed.
- CPU compatibility additions (ordinary AArch64 AdvSIMD): `SMLAL/UMLAL` and
  `SMULL/UMULL`, `SADDL/UADDL/SSUBL/USUBL`, `SADDW/UADDW/SSUBW/USUBW`, `TBL/TBX`,
  `INS` element-to-element, scalar `DUP` (element), and correct `UZP1/2`,
  `ZIP1/2`, `TRN1/2` dispatch (previously the mask included `Rm`); unallocated
  Q=0 `INS` element/general encodings trap as illegal instructions. Table-driven
  regression coverage in `dinoe-cpu/tests/isa_contract.rs` spans all widening
  families, Q halves, six permutes and multiple `Rm` values. This enables real
  Python 3.11 Alpine templates to run offline (see §30.5).

### 30.2 Deterministic PTY subset (`dinoe-kernel` / `dinoe-abi`)

- `dinoe-abi::termios` defines arm64 asm-generic `termios` (36 bytes,
  `NCCS=19`), `winsize` (8 bytes), flags/cc indices and ioctl request numbers.
- `dinoe-kernel::pty` adds bounded serializable `Pty` objects with
  `master_refs`, `slave_refs`, `host_attached`, `input_open`, `slave_opened`,
  `locked`, `termios`, `winsize`, `fg_pgrp`, `session`, 64 KiB input/edit-line/
  output buffers and 1024 queued canonical EOF markers (`PTY_BUFFER_BYTES=64 KiB`,
  `PTY_EOF_PENDING_MAX=1024`).
- New images seed `/dev/ptmx` (5:2) and `/dev/pts/` (0755). `open("/dev/ptmx")`
  allocates the lowest free id `< max_ptys`, creates `/dev/pts/<id>` (136:`id`,
  mode 0620, owner = opener fsuid/fsgid), and returns a master descriptor;
  `TIOCSPTLCK(0)` unlocks the slave; locked/missing-master slave opens return
  `EIO`; `/dev/pts` mutations are denied (`EACCES`/`EXDEV`); the last close
  removes the node; `/dev/tty` opens the controlling slave or `ENXIO`.
- `FdEntry::Pty { id, side: Master|Slave, access, nonblock }` participates in
  `dup`/`fork`/`exec`/`close` refcounts, epoll interests and blocked-wait pins;
  `epoll_ctl` ADD/MOD/DEL compare targets by `(id, side)`. `read`/`write`/
  `readv`/`writev` honor PTY buffers (`BlockReason::PtyRead/PtyWrite`),
  `O_NONBLOCK` (`EAGAIN`), `ESPIPE` for `lseek`, `EIO` on closed peers, EOF
  semantics, and consistent synthetic `fstat`/`/proc/self/fd` stat/access
  metadata (master 5:2 mode 0666 inode `0x900+2*id`; slave 136:`id` mode 0620
  inode `0x900+2*id+1`).
- `ioctl` on PTY descriptors supports `TCGETS`, `TCSETS/W/F` (`TCSETSF` flushes
  pending input; line discipline must be N_TTY=0), `TIOCGWINSZ/SWINSZ`
  (changed size raises `SIGWINCH` to fg pgrp), `TIOCGPGRP/SPGRP` (same-session
  pgrp), `TIOCGSID`, `TIOCSCTTY/NOTTY`, `TIOCGPTN`, `TIOCSPTLCK`, `FIONREAD`;
  non-tty/unknown requests remain `ENOTTY`. `TIOCSCTTY` requires a session
  leader and returns `EPERM` if another session owns the terminal unless the
  caller is privileged with `arg == 1`; a successful steal or detach clears
  the old pty session/foreground group and old ctty holders. `setsid`,
  session-leader exit and last-session-member exit prune stale session/ctty
  links; closing the last PTY ref clears any process `ctty` naming it, and
  `/dev/tty` returns `ENXIO` when unattached/missing.
- Line discipline (deterministic): canonical line buffering with ordered
  input flags (`IGNCR` before `ICRNL`; `INLCR` applies only to original `\n`),
  echo (`ECHO/ECHOE/ECHOK/ECHONL/ECHOCTL`), `VERASE` (complete UTF-8 character
  erase with `IUTF8`), `VKILL`, `VEOF` (partial-line delivery or zero-length
  read), and `VEOL/VEOL2` (actual delimiter byte stored/returned and canonical
  reads scan all active delimiters); raw mode delivers immediately; `ISIG`
  `VINTR/VQUIT/VSUSP` deliver `SIGINT/SIGQUIT/SIGTSTP` to the foreground pgrp,
  flush input unless `NOFLSH` and echo control chars; slave output applies
  `OPOST|ONLCR`. Echo is bounded by the output cap; master writes may return
  partial acceptance/backpressure.
- `ppoll`/`epoll` readiness and wakeups cover PTY input/output/hangup (queued
  canonical VEOF reports `POLLIN`, not `POLLHUP`; hangup is peer closure).
  Blocked `PtyWrite` carries the exact byte need of its first pending byte
  (2 for a newline under `OPOST|ONLCR`) and an EOF-slot sentinel encoding the
  blocked first byte when all 1024 canonical EOF slots are full; wake
  predicates re-evaluate changed termios (`OPOST`/`ONLCR`, `cc[VEOF]`) and
  check the need so retries cannot spin or miss a termios-change wake. An
  all-blocked state with a host-attached waiter (PTY read/write, indefinite
  `ppoll` directly or via an armed epoll interest watching the host tty, or
  `epoll_pwait`) yields resumable `RunStatus::PtyWait`; disarmed one-shot and
  already-recorded edge-triggered epoll interests do not count, and the
  scheduler advances pending virtual deadlines/timers before returning
  `PtyWait`, so timers still fire while a shell waits for host input. Without
  host attachment the same blocked state remains `Deadlock`. `setpgid` prunes
  an emptied foreground group; snapshots with `fg_pgrp=None` remain valid.
- Snapshot v17 adds PTY table/next id and persistent canonical line lengths
  (`input_line_lens`, summing to buffered input in canonical mode/empty in raw
  mode) and validates buffers/termios/refs (`slave_refs>0 => slave_opened`,
  raw mode has no edit line/EOF markers), fd/wait/epoll refcounts, `ctty`
  against a live pty whose session equals the process `sid`, live pty
  session/foreground-group owners, blocked `PtyWrite.needed` (master exactly
  1 or a valid encoded VEOF sentinel matching current termios/state; slave
  1|2), single host-attached terminal and exact bidirectional `/dev/pts/<id>`
  node correspondence (no orphan or unexpected entries).
  `Sandbox::filesystem_image()` strips synthetic devpts char nodes (major 136)
  before export.

### 30.3 Host-attached session API and CLI

- `SandboxBuilder::attach_tty(rows, cols)` allocates host-attached PTY 0,
  materializes `/dev/pts/0`, wires initial fds 0/1/2 to the slave, sets
  `ctty=Some(0)`, `session=Some(1)`, `fg_pgrp=Some(1)`.
- `Sandbox` adds `has_tty`, `write_tty(bytes) -> Result<usize, Error>`
  (accepted prefix; 0 = full), `close_tty_input` (stdin EOF, pending canonical
  line flushed, idempotent), `read_tty_output(max)`/`drain_tty_output`/
  `tty_output_pending`, `resize_tty(rows, cols)` (SIGWINCH on change), and
  `Error::Terminal`. `RunStatus::PtyWait` is resumable and preserved by
  snapshot/restore/fork; host methods work after restore/fork. The scheduler
  advances due virtual timers/deadlines before yielding `PtyWait`.
- CLI driver `dinoe-cli/src/tty.rs`: interactive stdin uses safe `rustix`
  termios raw-mode RAII + `poll` slices + host window-size detection; non-TTY
  stdin/`--stdin` scripts are staged one line or one control byte per host turn;
  output streams immediately; host stdin EOF calls `close_tty_input`; total
  `--max-steps` enforced (CLI default **500,000,000**; engine/SDK default stays
  10,000,000; MCP cap 10,000,000).
- `dinoe run --tty` (host ELF/rootfs/cached image; cached image default `/bin/sh`)
  and `dinoe exec --tty NAME PROGRAM ...` attach a PTY; `--rows/--cols` default
  to host window size or 24×80; `--tty` rejects `--json`, `--max-output-bytes`
  and host network allowlist flags with typed hints. `exec --tty` persists the
  resulting guest filesystem on completion.
- `dinoe shell NAME` starts/resumes a durable daemonless interactive session
  (`/bin/sh -i` default; new-session `--program/--env/args/--rows/--cols`
  rejected while resuming). Ctrl-] (`0x1d`) detaches: `Sandbox::snapshot()` is
  written atomically to `<store>/sandboxes/<name>/session.dinoesnap` (max
  384 MiB, regular-file/no-symlink validation, full restore + host-tty check)
  and printed to stderr. Resume restores exact live process/fd/clock/RNG/PTY
  state. Guest exit validates/encodes the filesystem, prepares a synced temp
  image, removes the session marker, then commits the image rename (a
  transient rename failure best-effort restores the detached snapshot), and
  returns the guest code; a crash/failure cannot leave a stale session
  snapshot that later overwrites newer filesystem state (though a crash
  between marker removal and rename may lose unsaved session changes).
  `step_limit` saves a resumable snapshot (exit 124); faults/deadlocks leave
  prior persisted state unchanged (new sessions create no session file);
  driver I/O errors best-effort save a resumed/current session snapshot. While
  a detached session exists, `exec`/`snap`/`fork` (current filesystem) return
  `ControlError::SessionActive` -> typed `conflict` with `dinoe shell`/`dinoe
  rm` hint; `ls`/`rm` still work. The store is single-writer per sandbox:
  overlapping shell/exec/snap/fork or control-plane writers across processes
  are not serialized by a lock and may race/lose updates.
- `dinoe doctor --json` reports `pty: {supported:true, guestPty:true,
  devPts:true, termios:true, persistentSessions:true, reason:"bounded
  deterministic PTY subset: ..."}`, `store.sessions` count, and validates each
  detached snapshot through `SandboxStore::resume_session` (corrupt sessions
  become deterministic `corrupt_store` issues). `wasmAbi` reports 10,
  `snapshotVersion` 17, `limits.maxPtys` 16.

### 30.4 WASM ABI 10, TypeScript SDK and MCP session tools

- WASM ABI 10 is zero-import with **78 exports** (75 C functions). New exports:
  `dinoe_sandbox_attach_tty(handle, rows, cols)`,
  `dinoe_sandbox_tty_write(handle, ptr, len)`,
  `dinoe_sandbox_tty_read(handle, dst, cap)`,
  `dinoe_sandbox_tty_close_input(handle)`,
  `dinoe_sandbox_tty_resize(handle, rows, cols)`. `run`/`run_steps` return
  status code 5 for `PtyWait`; `ERR_TTY=-6` reports terminal misuse including
  `tty_read` without an attached tty, invalid rows/cols return
  `ERR_INVALID_ARGUMENT`, phase violations `ERR_WRONG_PHASE`, null read
  destination with non-zero cap `ERR_NULL_POINTER`. `scripts/check-wasm-abi.py`
  exposes `inspect()` and pins the exact names/kinds/counts and 0 imports.
- TS SDK: `SandboxBuilder.attachTty(rows=24, cols=80)` (u16 validation);
  `Sandbox.ttyWrite(input) -> number`, `ttyRead(maxBytes=65536) -> Uint8Array`,
  `ttyCloseInput()`, `ttyResize(rows, cols)`; `RunStatus` adds `"pty_wait"`;
  `DEFAULT_LIMITS` adds `maxPtys:16` and new defaults; control
  `MAX_ENCODED_FILESYSTEM_BYTES=384 MiB`. `ttyRead` drains at most
  `min(maxBytes, 64 KiB)` per call and clamps its allocation accordingly (no
  GiB allocation for large `maxBytes`); all tty methods including `ttyRead`
  throw without `attachTty`; `ttyWrite` returns accepted prefix (0 = full).
  Async `sandbox.run({networkTransport?})` returns `"pty_wait"` with cumulative
  steps instead of spinning; one-shot `Sandbox.run(opts)` does not expose
  `attachTty` (use the builder). `LocalSandboxStore` rejects
  `exec`/`snap`/current-FS `fork` when `<sandbox>/session.dinoesnap` exists
  (snapshot-based fork remains allowed) and mirrors the 384 MiB encoded cap.
- MCP (`dinoe-mcp`) tool count 6 -> **10**, adding `sandbox_session_start`,
  `sandbox_session_send`, `sandbox_session_resize`, `sandbox_session_close`.
  In-memory bounded sessions (`MAX_TOOL_SESSIONS=4`) are pull-polled: start
  builds a host-attached PTY session for a named sandbox (`args` max 256
  entries) and returns `{sessionId, sandbox, status, exitCode, steps,
  output(base64), outputTruncated, pendingInputBytes, fault}`; `send` accepts
  UTF-8 or strict base64 input (max 1 MiB decoded per send; total queued
  pending input capped at `MAX_SESSION_PENDING_INPUT_BYTES=1 MiB`), stages one
  line/control byte per guest wait, runs up to `steps` (<=10M, default 10M)
  and returns drained output (max 16 MiB per call; status may be `pty_wait`,
  `step_limit` or `output_limit` to resume). `run_session` keeps draining
  while output unblocks guest progress until idle or the 16 MiB cap. A
  canonical line exceeding the 64 KiB kernel buffer closes host input, clears
  the pending queue and returns a model-facing error so the session never
  wedges and remains live for output/close. `resize` updates
  rows/cols/SIGWINCH; `close` discards or (`save:true`) validates/writes the
  current guest filesystem to `fs.dinoefs`; persistence errors keep the
  session live for retry. Guest exit/fault/deadlock writes the filesystem and
  retires the id; live sessions reject conflicting
  `exec`/`snap`/`fork`/duplicate start; `sandbox_rm` removes the store sandbox
  before dropping live sessions. MCP sessions are non-durable in memory; CLI
  `shell` is the durable detach/attach path. No network or host paths are
  exposed; `sandbox_exec` remains network-free/default-deny.

### 30.5 Threat model, known limits and verification

- New host boundary is bytes on stdin/stdout plus window-size queries; the
  guest engine remains host-I/O-free and receives no host fd/path/network. Host
  terminal input is external input; snapshots capture exact kernel/PTY state.
  Synthetic devpts nodes cannot be created/linked/renamed/metadata-mutated;
  all PTY/session objects and buffers are bounded and snapshot-validated.
  Templates remain bounded (128 MiB filesystem, 384 MiB encoded image with
  metadata headroom, 32 MiB file, 16,384 entries, OCI limits unchanged) and
  host-side verified; no guest DNS/proxy/network or third-party artifacts are
  added. Session snapshots are FNV/SHA-integrity trusted local state, not
  authentication. The store is single-writer per sandbox without a
  cross-process lock or ownership claim: overlapping shell/exec/snap/fork or
  control-plane writers across processes, MCP servers, or TS control instances
  can race/lose updates and must be serialized externally.
- Not modeled/known limits: job-control stopped/continued state, packet-mode/
  injection/console ioctls, non-N_TTY line disciplines, baud/flow-control/
  `VMIN`/`VTIME` timing, `SIGHUP` on hangup (`TIOCNOTTY` detaches without
  SIGHUP), PTY master/slave beyond `/dev/ptmx` + `/dev/pts/N`; `/dev/tty`
  synthetic; old cached images without `/dev/ptmx` still work for host `--tty`
  but need a new image for nested guest PTY allocation. Online guest `apk add`
  / `mount`/`umount2`/DNS/TLS gateway remains unimplemented. MCP sessions are
  in-memory/non-durable and output/input/step bounded; CLI one-shot `--tty`
  has no JSON report and rejects network flags. `mremap(216)` remains
  unsupported (Python records it but completes). No MCP/TS image-cache API;
  OCI runtime config still ignored; at M4a2 live `.dinoesnap` CLI/TS/WASM/MCP
  artifacts were future M4a3 work (delivered in §31); x86-64 remains M4b.
- Verification: `bench/results/raw/m4a2_templates.json` (clean-tree
  `git_head 7f7da54` after review-hardening commits `a9701e3`/`7f7da54`) records pinned Python
  template pull 338.72 ms, cached offline `python3 -S` 5-run median 1282.3631
  ms (55,781,537 steps, `unsupportedSyscalls:[]`), 50-line scripted PTY median
  2.886 ms and shell detach/attach 1,076,122-byte session roundtrip; binary
  metadata records CLI 6,569,824 bytes sha256 `8da60df7…e38212` and WASM
  1,652,199 bytes sha256 `86dafa87…f1977` (ABI 10, 0 imports/78 exports/75
  functions), with runner/harness hashes and derived checks. The raw scripted
  PTY entry contains no fabricated step/status/unsupported fields. An
  additional local check on the same release ran full Python `import sys,json`,
  exiting 0 in 409,816,291 steps. Local gates on `7f7da54`: fmt, unsafe policy,
  sha2-soft check, native/wasm/fuzz clippy `-D warnings`, cargo-deny root+fuzz,
  MSRV 1.87, workspace **619 tests / 78 suites** (583 prior + 36 new M4a2
  tests), Miri **9/9** (79.57 s), fuzz smoke **8/8 targets / 3,473 inputs**
  (v17 snapshot seeds, `ptytool` arg `ptmx` sandbox execution, MCP session
  seed), release WASM **1,652,199 bytes** sha256
  `86dafa87b13e7605f94f81c6e3b44553a1ce20c7d11d3ff85a2ace2b01ff1977` (0/78),
  release CLI `0.19.0` **6,569,824 bytes** sha256
  `8da60df735b0d43513d32133b0f067ad3ad14781a96c35712b87520074e38212`, Bun
  **106 tests / 5 files**, Python **40 tests**. Review/CI delivery links are
  recorded in the plan ledger and research note.


## 31. M4a3 addendum — live `.dinoesnap` artifacts across CLI, WASM ABI 11 and MCP (historical 0.20.0; implemented; current behavior in §32)

**Status:** implemented in workspace/SDK **0.20.0**; clean-tree measured evidence
and the full local gate matrix are recorded below (§31.6) at
`bench/results/raw/m4a3_live_snapshot.json`; reviews are closed (fresh A/B,
final whole-branch with four minor fixes, scoped re-review PASS on
`a1ae6ce..9652421`), and the branch merged to `main` as `dd26410` (branch tip
`0884cfe`) with green GitHub Actions delivery run `51933113775` across `msrv`,
`rust-and-sdk`, `dependency-policy`, `miri` x86_64+aarch64 and `fuzz-smoke`;
docs-only follow-up CI verified green before final delivery (see
`docs/superpowers/plans/2026-12-26-m4a3-live-snapshot-artifact.md` and
`docs/research/2026-12-26-m4a3-live-snapshot-artifact.md`). This addendum
supersedes the M4a3 gaps left open by §29/§30.

**Version matrix:** workspace/SDK **0.20.0**; `.dinoesnap` artifact format **1**;
core snapshot wire **v17 unchanged** (v16 and earlier rejected); WASM ABI **11**
(**0 imports, 82 exports** = 79 C functions + memory + `__data_end`/`__heap_base`);
`DINOEFS` **v3**, sandbox manifest **2**, image manifest/index **1** and **131**
AArch64 syscalls unchanged; MCP **16** tools with the **32 MiB** JSON-RPC line
bound unchanged.

### 31.1 `.dinoesnap` artifact format version 1

A pure, host-I/O-free `dinoe-artifact` crate (`#![forbid(unsafe_code)]`, no
dependency beyond `dinoe-core`/serde/serde_json/sha2/thiserror) wraps the exact
core snapshot v17 bytes in a deterministic envelope; CLI, store, MCP and WASM
share it. All integers little-endian; no host paths, hostnames, timestamps, PIDs,
OS or tool versions enter the artifact; equivalent machine states encode
byte-identically (native/WASM) and restore→re-encode is stable.

| Field | Size | Rule |
|---|---:|---|
| magic | 8 | `DINOSNAP` (distinct from raw snapshot magic `DINOESNP`) |
| format | 2 | `1`; unknown format versions rejected explicitly |
| flags | 2 | `0`; any nonzero bit rejected |
| manifest length | 4 | `1..=65536` (`MAX_MANIFEST_BYTES`) |
| snapshot length | 8 | `1..=384 MiB` (`MAX_SNAPSHOT_BYTES`) |
| manifest | manifest length | canonical compact UTF-8 JSON, exact field order |
| payload | snapshot length | raw core snapshot v17 bytes |
| sha256 | 32 | SHA-256 over all preceding artifact bytes |

Canonical manifest JSON is exactly
`{"format":1,"kind":"live-machine","snapshotVersion":17,"snapshotBytes":N}`.
Maximum artifact size is `MAX_SNAPSHOT_BYTES + 24 + 65536 + 32` (`384 MiB +
65,592`); lengths use checked arithmetic and validate before slicing/allocating.
Magic, format, flags, exact total (short → truncated, extra → trailing bytes),
manifest length, canonical JSON (re-encode byte equality; unknown/missing/
duplicate fields rejected), manifest `format`/`kind`/`snapshotVersion`/
`snapshotBytes`, inner snapshot magic/version and SHA-256 trailer all fail
closed with typed `ArtifactError`s. `inspect` validates the envelope/integrity;
`validate` adds full `Sandbox::restore` validation; `restore` returns a restored
sandbox; `encode` rejects payloads above 384 MiB and live host-mediated network
state (core validation). Core `Sandbox::snapshot()`/`restore()` retain their raw
v17 contract; portable APIs speak `.dinoesnap`. Core also exposes
`Sandbox::step_limit()` and `Sandbox::init_credentials()` for consumers.

**Trust:** artifacts are **unauthenticated trusted-local blobs**. SHA-256 detects
corruption only; canonical manifest + core FNV/structural validation reject
malformed/noncanonical/unsupported/truncated/trailing/live-network state, but
neither authenticates origin. There is no HMAC, signature, key management or
secret in the artifact; untrusted artifacts must not be restored. Optional
authenticated envelopes remain separate future design. Live host-mediated
network state cannot be exported/restored.

### 31.2 Store compatibility and migration

`<store>/sandboxes/<name>/session.dinoesnap` is written as a format v1 artifact
for newly saved sessions (`save_session` wraps the live sandbox; bounded by
`MAX_ARTIFACT_BYTES`). Reading accepts both v1 artifacts (preferred) and legacy
M4a2 raw core snapshot v17 bytes for read compatibility: resume/doctor/export/
fork can read legacy files, but only the next `save_session` rewrites the stored
file as v1. `export_live` returns a v1 wrapper for a legacy session without
mutating the stored file; `import_live` accepts only v1 artifacts (legacy raw
v17 import is rejected); `fork_live` installs the destination as v1 while
leaving the source file unchanged.
`resume_session`, `doctor` session checks, `export_live` and `fork_live` use one
validated loader; `finish_session` validates/encodes the passed sandbox's
filesystem image into `fs.dinoefs`, removes the detached session marker and
renames the image into place; `import_live` validates artifacts via
`dinoe_artifact::restore` directly. Corrupt/truncated/foreign session files
remain typed `corrupt_store` diagnostics and block `exec`/`snap`/current-FS
`fork`. Raw snapshot payload cap stays 384 MiB; artifact storage adds only the
bounded envelope overhead. `export_live` requires a detached session and tty;
`import_live` requires a tty-attached artifact (non-tty rejected with an
ephemeral-restore hint), derives manifest identity from `init_credentials()` with
`DEFAULT_SEED`, and commits store metadata/fs/session via temp-directory + rename
so source/destination are never mutated on failure. `fork_live` validates/
exports the source then transactionally installs an independent destination
with exact artifact bytes, leaving the source paused/untouched. Existing
destinations are rejected before writes.

### 31.3 CLI contract

`dinoe snapshot` is a top-level group distinct from filesystem `dinoe snap NAME
SNAPSHOT`:

- `dinoe snapshot export NAME FILE [--force] [--json]` — validate/read the named
  sandbox's detached live session and atomically write the portable artifact;
  refuses existing `FILE` unless `--force`; `--json` emits
  `{sandbox, formatVersion, kind, snapshotVersion, snapshotBytes, artifactBytes,
  sha256}` without host paths. Missing session → `not_found` with `dinoe shell
  NAME` hint.
- `dinoe snapshot inspect FILE [--json]` — bounded read, envelope + full
  restore validation, metadata plus explicit unauthenticated/trusted-local
  notice (`authenticated:false` in JSON); never writes state.
- `dinoe snapshot import FILE NAME [--json]` — validate tty-attached artifact and
  transactionally create named sandbox `NAME` with paused stored session;
  rejects existing `NAME`/non-tty artifacts.
- `dinoe snapshot fork SOURCE NAME [--json]` — clone validated detached live
  session of `SOURCE` into new detached independent sandbox `NAME`; source
  paused/untouched; rejects existing `NAME`.
- `dinoe snapshot restore FILE [--max-steps N] [--json]` — ephemeral restore
  without store writes. Tty artifacts use the existing host terminal driver
  (`--json` rejected); non-tty artifacts run to a stop and emit the normal
  `run`/`exec` result/exit codes (124 step limit, guest status, 1 typed error).
  Default budget is restored `step_limit`, overridable by `--max-steps`.

CLI reads are bounded by `MAX_ARTIFACT_BYTES` and regular-file guarded; writes
are atomic temp+sync+rename/hard-link with no-clobber unless `--force`.
Artifact-file decode/validation/import/restore errors and non-tty durable import
rejection map to `invalid_snapshot` with trusted-local hints; corrupt stored
session markers remain `corrupt_store`, missing sessions/sandboxes are `not_found`
and existing destinations `conflict`; typed `--json` errors follow existing
`{status:"error",error:{kind,message,hint}}` conventions.

### 31.4 WASM ABI 11 and TypeScript SDK

WASM ABI bumps 10 → 11 (snapshot wire stays v17) with four new no-import C
exports (allowlist 79 functions + memory + 2 globals = **82 exports**):
`dinoe_sandbox_snapshot_len(handle) -> i32`,
`dinoe_sandbox_snapshot_copy(handle, dst, cap) -> i32` (bounded by
`MAX_ARTIFACT_BYTES`; null pointer/phase/invalid-handle precedence tested),
`dinoe_sandbox_load_snapshot(handle, ptr, len) -> i32` (only on fresh unmodified
builder handle, validates/restores artifact and transitions to `Built`;
non-fresh-builder and decode/restore failures store/overwrite the handle error
slot, precheck rejections like invalid handle/wrong phase/null pointer/oversize
do not touch it, and success clears it) and `dinoe_sandbox_step_limit(handle) ->
f64` (`-1` when unavailable). `dinoe-cli` doctor reports `wasmAbi: 11`; `scripts/check-wasm-abi.py`
checks ABI 11 and the exact 82-export allowlist.

TypeScript `@mavec/dinoe` exports `SNAPSHOT_ARTIFACT_FORMAT = 1`,
`SNAPSHOT_VERSION = 17`, adds `Sandbox#snapshot(): Uint8Array` (copied
`.dinoesnap` artifact; typed `DinoeError` on failure/live network state) and
`static async Sandbox.restore(snapshot: Uint8Array | ArrayBuffer):
Promise<Sandbox>` (validates artifact and returns independent sandbox with
restored tty/status/state and embedded step limit; malformed/truncated/oversize/
foreign input throws `DinoeError`). Restored sandboxes support existing
operations (`run`, `runSteps`, `fork`, `filesystemImage`, `tty*`, network runtime
where state permits); `fork()` yields independent branches. `LocalSandboxStore`
API is unchanged (interoperates with CLI v1 artifacts and legacy raw v17);
one-shot `Sandbox.run()` still does not attach tty or expose snapshot.

### 31.5 MCP chunked snapshot tools

MCP (dual-era JSON-RPC, 32 MiB line bound unchanged) grows 10 → **16 tools**,
with strict `deny_unknown_fields` schemas and canonical standard-base64 chunks:

1. `sandbox_session_snapshot_start {sessionId}` — require live session with zero
   pending queued input (else actionable error), encode `.dinoesnap`, allocate
   export transfer, return `{transferId,totalBytes,chunkBytes,formatVersion,
   snapshotVersion}`.
2. `sandbox_snapshot_export_read {transferId,offset,maxBytes?}` — export-only;
   `maxBytes` default 512 KiB (`MAX_TRANSFER_CHUNK_BYTES`), must be
   `1..=512 KiB`; returns `{transferId,offset,bytes,nextOffset,totalBytes,data,
   done}`; final byte removes transfer.
3. `sandbox_snapshot_import_start {totalBytes}` — `1..=MAX_ARTIFACT_BYTES`,
   reserves declared bytes without preallocation, returns `{transferId,
   totalBytes,chunkBytes}`.
4. `sandbox_snapshot_import_write {transferId,offset,data}` — import-only; exact
   `offset == receivedBytes`; strict canonical base64 decoded `1..=512 KiB`;
   never exceeds declared total; returns `{transferId,receivedBytes,
   totalBytes}`.
5. `sandbox_snapshot_import_finish {transferId}` — requires exact declared length
   and fewer than `MAX_TOOL_SESSIONS = 4` live sessions (otherwise transfer
   retained); consumes transfer, validates/restores artifact, requires a
   tty-attached artifact (non-tty artifact consumes transfer and fails with a
   `dinoe snapshot restore` hint without creating a session), creates ephemeral
   unbound session (`sandbox:null`) and returns `{sessionId,sandbox:null,
   formatVersion,snapshotVersion}`; invalid artifact consumes transfer and fails
   descriptively.
6. `sandbox_snapshot_transfer_abort {transferId}` — removes an export or import
   transfer and reports `{transferId,aborted:true}`.

Bounds: at most 4 active transfers (`MAX_TOOL_TRANSFERS`) and 4 live sessions;
reserved transfer bytes (export sizes + import declared totals) capped at
`MAX_ARTIFACT_BYTES`; base64 chunks raw max 512 KiB; all sessions/transfers are
in-memory/non-durable across restarts. Restored unbound sessions require a
tty-attached artifact (non-tty import finish is rejected and consumes the
transfer) and work with `session_send`/`resize`/`close`; terminal outcomes
discard them; `session_close {save:true}` on a restored/unbound session fails
closed (save:false/omitted closes). Export rejects pending queued input, so no queued host input is silently
lost. Bound-session behavior and `MAX_TOOL_SESSIONS` remain unchanged.

### 31.6 Threat delta, limits and verification

- **Threat delta:** new host input is `.dinoesnap` bytes from files, store
  sessions, WASM FFI buffers and MCP base64 chunks; all parsers/codecs are pure
  safe Rust with bounded reads, checked arithmetic, canonical manifest equality,
  SHA-256 trailer, core restore validation and typed fail-closed errors. No
  host paths/timestamps/OS enter artifacts; no new host network/filesystem access
  exists in engine/TS/MCP; CLI file writes are atomic and bounded; store import/
  fork transactions roll back temp directories. FFI adds only audited null/
  phase/handle/oversize precedence in `dinoe-wasm`; local aarch64 Miri covers
  pointer/phase/error paths (heavy 1 MiB success roundtrips are ignored under
  Miri; local result 11 passed, 0 failed, 2 ignored of 13); CI Miri passed on
  both x86_64 (`ubuntu-latest`) and aarch64 (`ubuntu-24.04-arm`) in delivery run
  `51933113775`.
- **Known limits:** artifacts are unauthenticated trusted-local blobs (no HMAC/
  signature/key management); snapshots with live host-mediated network state are
  rejected; no x86-64, online guest package provisioning/DNS/TLS gateway or
  cross-process store lock (single-writer external serialization required); MCP
  sessions/transfers non-durable; PTY subset, OCI runtime config, private
  registry auth and MCP/TS image-cache APIs remain as documented in §30/README.
- **Verification:** unit/integration tests cover deterministic encode/restore/
  re-encode, malformed/oversize/header/manifest/digest/version/trailing failures,
  state fidelity (PTY/credentials/timers/fds/cwd), live-network rejection, store
  legacy read compatibility/next-save rewrite/atomicity, CLI export/inspect/import/fork/restore/TTY/JSON/
  errors, WASM ABI 11 pointer/phase/roundtrip and TS snapshot/restore/cross-host
  parity, MCP 16 tools/chunks/offsets/bounds/abort/ephemeral lifecycle, audit
  malformed corpus, fuzz snapshot mode 2 + seeds and Miri.
- **Local measured verification (2026-12-26, clean tree at
  `1a17531003d0f5ddb8415932859304ac2ae4281c`, evidence commit `d882029`,
  macOS-27.3.1-arm64 Apple M3; refreshed after final whole-branch review fixes):**
  `bench/run_m4a3_live_snapshot.py` wrote validated
  `bench/results/raw/m4a3_live_snapshot.json` (15,150 bytes sha256
  `411ecf01…`; `git_dirty:false`, `timestamp_utc:2026-12-26T03:45:21Z`; all 8
  checks true; validator `test_m4a3.py` 6/6). Release CLI `dinoe 0.20.0`
  **6,735,904 bytes** sha256
  `efb514f96725321f9a18217ef8d11bb773eeded514a7d72283def4b07a59df1b`; release
  WASM **2,149,076 bytes** sha256
  `c8a6f04e82a84bd86257bb2117e3ca27f8d9939140ead30ae6c62851c3bf9c24` (ABI 11,
  0 imports, 82 exports = 79 functions + memory + 2 globals), matched byte-for-byte
  by the TS SDK embedded module (2,865,652-byte `wasm.generated.ts`, sha256
  `11d059b9ba2c7f922ddd6f0dc34f4277052ce84cc1e2ffd1cbf02261ab61488e`) and
  `dinoe_wasm.wasm` copy. CLI `.dinoesnap` **1,076,257 bytes** sha256
  `71f6c846a7e60202709d2926e911ba35d518c220f5a5d60c7bb3068be5f4f89a` (format 1,
  live-machine, snapshot v17; 1,076,122 payload + 79 manifest), identical to
  stored `session.dinoesnap`; CLI export/inspect/tty-restore medians
  18.3007/6.8761/6.7756 ms, import 17.6396 ms, fork 24.2445 ms with source
  unchanged; corrupt/foreign inspect exit 1 `invalid_snapshot` with exact
  SHA-256/magic messages. TS restore/snapshot medians 6.4173/11.4905 ms byte-equal
  to the CLI artifact; fork branches independent; post-input TS artifact 1,076,257
  bytes sha256 `ecdd330b…` re-imported/re-exported byte-equal by CLI; non-tty
  echo artifact 1,060,166 bytes sha256 `a17fb504…` with deterministic 44-step CLI
  restore (median 6.8197 ms, `echo:hello\n`). MCP 16 tools; 3 chunks of 524,288
  bytes for 1,076,257 bytes (import median 8.8235 ms), restored session median
  0.047 ms (`mcp-ok`, exit 0), abort and invalid-finish consumption verified;
  non-tty MCP import rejection is covered by the MCP snapshot regression test.
  Local gates all PASS: workspace **639
  passed, 0 failed, 0 ignored** across 84 test-result suites (72 test binaries + 12
  doc-test suites; baseline UDP flake absent, no reruns), Bun typecheck + **110
  passed / 6 files**, Python **46 passed** (test_gap_probes 28, test_m4a1_dx 8,
  test_m4a2 4, test_m4a3 validator 6),
  fmt/clippy workspace+wasm+fuzz/MSRV 1.87/deny root+fuzz/ABI/unsafe/sha2-soft
  clean, local aarch64 Miri **11 passed, 0 failed, 2 ignored of 13** (harness
  95.97 s; heavy 1 MiB roundtrips ignored under Miri), fuzz smoke **8/8 targets**
  (`FUZZ_RUNS=16`, 16 executed units each = 128, no crash artifacts). Timings are
  single-host measurements; reviews are closed (fresh A/B, final whole-branch
  with four minor fixes, scoped re-review PASS on `a1ae6ce..9652421`); branch
  `m4a3-live-snapshot-artifact` (tip `0884cfe`) merged to `main` as
  `dd26410` and GitHub Actions delivery run `51933113775`
  (https://github.com/mavec-ai/dinoe/actions/runs/51933113775) succeeded on
  `dd26410` across `msrv`, `rust-and-sdk`, `dependency-policy`, `miri`
  x86_64+aarch64 and `fuzz-smoke`; docs-only follow-up CI verified green before
  final delivery.
  Recorded in the plan ledger and
  `docs/research/2026-12-26-m4a3-live-snapshot-artifact.md`.


## 32. M4b1 addendum — read-only cached template access across CLI, MCP and TypeScript and shared 500M template budget (authoritative; implemented in 0.21.0)

**Status:** delivered in workspace/SDK **0.21.0**; Tasks 1–7 complete
(Task 1–4 code/runner commits `25f9fef`, `c23ba38`, `fb84226`, `f9e70fa`; Task 5
version/docs/spec/security/ledger commit `55f221c`; Task 6 evidence
`54e4a24`, measured docs `8041c4a`; Task 7 review docs `2439b45`/`da6e23f`).
Full local gate matrix and clean-tree measured evidence:
`bench/results/raw/m4b1_template_access.json` (raw `git_head 55f221c`, evidence
commit `54e4a24`, `2026-12-26T12:42:26Z`, `git_dirty:false`, all 10 checks true)
recorded (§32.6). Reviews closed: fresh read-only reviews A/B, final
whole-branch review (Ready to merge, no Critical/Important; 3 Minor docs wording
fixes applied) and scoped re-review PASS. Branch `m4b1-template-access` (tip
`da6e23f`) merged to `main` as merge commit
`f7924451a6e39835e7e3b859aeee2d229b5c69db`; GitHub Actions delivery run
`51954091632` succeeded on `f792445`; docs-only follow-up CI verified green
before final delivery. Historical M4a1/M4a2/M4a3 measured evidence and §31
remain unchanged. This addendum supersedes the image-cache read gap left open
by §29/§30/§31.

**Version matrix:** workspace/SDK/fuzz **0.21.0**; snapshot wire **v17
unchanged**; WASM ABI **11 unchanged** (**0 imports, 82 exports** = 79
functions + memory + 2 globals); `DINOEFS` **v3**, sandbox manifest **2**,
image manifest/index **1**, **131** AArch64 syscalls unchanged; MCP **17 tools**
(adds read-only `image_ls`; `sandbox_create` schema adds optional `image`);
MCP 32 MiB JSON-RPC line bound, output/session/transfer bounds and
`MAX_TOOL_SESSIONS = 4` unchanged. Cache layout stays `images/refs.json`
format 1, manifests `images/manifests/sha256/<hex>.json` format 1, blobs
`images/blobs/sha256/<hex>` canonical `DINOEFS` v3.

### 32.1 Shared template step budget

- `dinoe_control::TEMPLATE_DEFAULT_STEP_LIMIT = 500_000_000`, documented as the
  bounded template execution budget used by the CLI default `--max-steps`, MCP
  `MAX_TOOL_STEPS` (sandbox_exec/session defaults, validations and schema
  maxima), and TypeScript `TEMPLATE_DEFAULT_MAX_STEPS`
  (`LocalSandboxStore.exec` default when `options.maxSteps` is omitted).
- Core `DEFAULT_STEP_LIMIT` and SDK `DEFAULT_MAX_STEPS` stay **10,000,000**.
  Explicit user limits remain honored; smaller budgets stop deterministically
  with `step_limit`; no automatic fallback or retry hides a step-limit result.
- Rationale: the M4a2-measured `python:3.11-alpine3.22` template startup
  (`python3 -S -c ...`, 55,781,537 steps) exceeded the previous 10M MCP cap
  and TS store default, so read-only cache access alone would leave cached
  Python templates unusable outside CLI `run`. The budget is finite,
  deterministic and matches the existing CLI default; MCP output/session/
  transfer and filesystem bounds are unchanged.

### 32.2 CLI `create --image`

`dinoe create NAME --image REF` (mutually exclusive with `--rootfs`, `--oci`,
`--oci-ref`, `--oci-image` and registry flags; clap conflict exit 2) loads the
canonicalized cached image through `ImageStore::get` (cache-only; no pull or
network), applies existing `--file`/`--dir`/`--device`/`--symlink` overlays in
the established order via shared helpers, and persists the named sandbox.
With no overlays the stored `fs.dinoefs` equals the cached canonical blob
bytes; cache files are never modified. Missing/invalid/corrupt cache states use
existing typed CLI errors (`not_found`/`invalid_input`/`corrupt_store`) with
`dinoe image ls`/`dinoe pull` hints and create no sandbox on failure.

### 32.3 MCP `image_ls` and cached `sandbox_create`

- **`image_ls`** (17th tool, appended to the deterministic tool order): no
  arguments; returns `{"images": ImageInfo[]}` in sorted reference order from
  `ImageStore::ls` (validates refs/manifests/blob metadata; empty array on an
  absent/empty cache). Read-only, no host paths, no network, never pulls.
- **`sandbox_create`** adds optional `image: string`. Non-empty references load
  via `ImageStore::get` from the shared cache; inline `files`/`dirs`/`symlinks`
  overlays apply over the cached base with the same defaults/order/bounds as CLI
  cached create. Non-image creation keeps its existing behavior byte-identically.
- **Errors:** `ImageNotFound(reference)` returns a message naming `image_ls`
  and host-side `dinoe pull <reference>`; `CorruptImageStore(_)` maps to
  `"image cache is corrupt"`; existing store/host I/O categories stay generic
  and no store/host path is exposed. Empty/invalid `image` values are rejected.
- MCP fuzz seed `fuzz/seeds/mcp/image_ls.jsonl` covers legacy init, empty
  `image_ls`, and a missing cached `sandbox_create` error.

### 32.4 TypeScript read-only cache and cached create

Internal `sdk/typescript/src/host-io.ts` (not a package export) shares
`DinoeControlError`, `errno`, strict UTF-8 decoding, real-directory checks,
bounded regular-file reads, duplicate-key detection (including nested objects)
and non-integer-number scanning with `control.ts`; behavior of existing control
APIs is unchanged.

`sdk/typescript/src/image-cache.ts` is re-exported from `@mavec/dinoe/control`:
types `ImageSource = "oci-registry" | "oci-layout" | "rootfs"`,
`ImageProvenance`, `CachedImageInfo`, `CachedImage`, and class
`LocalImageCache(storeDir)` with `list()`, `info(reference)` and
`get(reference)` (returns `{ info, image: FilesystemImage }`; caller must close
`image`; failure paths close handles and never write cache files).

Validation mirrors Rust `ImageStore`: bounded canonical reference parsing;
`images`/`manifests/sha256`/`blobs/sha256` as real directories and all files as
bounded regular files (no symlinks/short reads/oversized files); strict
`refs.json` ≤512 KiB (format 1, ≤1024 refs, strictly sorted canonical refs,
64-hex digests, no unknown/duplicate keys or non-integer numbers); strict
manifests ≤16 KiB (format 1, `linux/arm64`, `sha256:` rootfs, provenance
source/pinned-reference/canonical-registry/logical-layout/bounded license rules,
manifest SHA-256 equals filename); blob metadata ≤384 MiB for `list`/`info`;
`get()` reads the bounded blob, verifies SHA-256, decodes/validates via WASM
`FilesystemImage`, re-encodes canonical v3 bytes and rejects noncanonical blobs.
Missing cache/refs yields `list() == []` and `get`/`info` `image "<canonical>"
not found in cache`; corruption errors use `corrupt image store: ...`. TS cache
metadata omits store paths, while TS errors follow existing local-store
conventions and can include resolved cache/store paths.

`LocalSandboxStore.create` accepts `image?: string`, mutually exclusive with
`rootfs`, `ociLayout`, `ociRef`, `ociImage` and `registryPolicy` (validated
before I/O); cached base loading uses `LocalImageCache.get`, then existing
inline overlays in order, default `/dev` devices and validation. Failed
overlay/validation closes the image handle and writes no sandbox. Non-image
create behavior is unchanged. `LocalSandboxStore.exec` uses
`TEMPLATE_DEFAULT_MAX_STEPS` when `maxSteps` is omitted; explicit overrides are
unchanged.

### 32.5 Trust, determinism and limits

- **Read-only cache consumers:** CLI `create --image`, MCP `image_ls`/
  `sandbox_create({image})` and TS `LocalImageCache`/`LocalSandboxStore.create({image})`
  never write/pull/mutate the cache and make no network requests. Only host CLI
  `dinoe pull` writes the cache (plus CLI `image rm`/best-effort prune).
- **Trusted-local content-addressed state:** SHA-256 integrity is not
  authentication; provenance stores bounded metadata and never host paths;
  readers enforce no symlinks, bounded regular files, strict JSON/digests,
  canonical references and canonical `DINOEFS` v3. MCP accepts no host paths
  from callers and MCP cache metadata/errors omit store/host paths. TS cache
  metadata omits store paths, while TS errors follow existing local-store
  conventions and can include resolved cache/store paths. TypeScript
  `LocalImageCache`/`LocalSandboxStore` constructors still accept a local host
  store path and existing `rootfs`/`ociLayout` options remain host-path
  inputs.
- **Cross-surface determinism:** the same cached image and overlay sequence
  yields byte-identical named sandbox `fs.dinoefs` across CLI, MCP and TS; no
  overlay case equals the cached canonical blob bytes; failed/missing/invalid/
  corrupt cases leave no sandbox or cache mutation.
- **Out of scope/remaining gaps:** MCP/TS cache writes or pulling (host CLI
  `dinoe pull` only); OCI runtime config (`Entrypoint`/`Cmd`/`Env`/`WorkingDir`/
  `User`) remains unapplied; cache remains single-writer with no cross-process
  lock; MCP sessions/transfers non-durable; authenticated artifacts, guest
  online package/DNS/TLS, x86-64 remain future work.

### 32.6 Verification ledger

- **Deterministic tests implemented:** CLI cached create/overlay/conflict/
  missing/corrupt/no-mutation/budget constant (`crates/dinoe-cli/tests/images.rs`);
  invalid-image-reference rejection is covered by shared `dinoe-control` store
  tests plus the raw runner CLI rejection, the CLI no-network branch check is
  structural (not a runtime network-block probe), and the conflict test samples
  rootfs/oci-image (declarative clap covers the rest); MCP 17-tool schema/`image_ls`/
  cached-create byte parity/overlay parity/safe errors/non-image unchanged/
  `MAX_TOOL_STEPS = 500_000_000`/schema max/budget behavior
  (`crates/dinoe-mcp/tests/image_contract.rs`, `mcp_contract.rs`, fuzz seed);
  TS `LocalImageCache` happy path + strict corruption matrix + cache
  immutability, `create({image})` parity/conflicts/errors, `exec` default
  template budget vs core 10M default (`sdk/typescript/test/image-cache.test.ts`;
  normal-path `get()` handle closes are exercised, while failure-path handle
  cleanup is reviewed without a direct handle-close test — deferred minor);
  Python evidence runner/validator
  (`bench/run_m4b1_template_access.py`, `bench/m4b1_harness.py`,
  `bench/m4b1_ts_probe.ts`, `bench/test_m4b1.py`).
- **Task 5 quick gates (historical, local, 2026-12-26, macOS arm64) — PASS:**
  workspace `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets
  --locked -- -D warnings`, `cargo test --workspace --locked` (**643 passed, 0
  failed, 0 ignored** across 85 test-result suites); TS `scripts/build.ts
  --skip-cargo` + `typecheck` clean and `bun test` (**115 passed / 0 failed,
  11,380 expect calls / 7 files**, Bun 1.3.14); Python unittest
  `test_gap_probes` + `test_m4a1_dx` + `test_m4a2` + `test_m4a3` + `test_m4b1`
  **56 tests OK** (28/8/4/6/10). These quick gates used baseline generated WASM
  and are superseded by the Task 6 matrix below.
- **Task 6 full gates and clean-tree evidence (2026-12-26, macOS 27.3.1 arm64,
  clean tree at `55f221c`) — PASS:** release CLI `dinoe 0.21.0` **6,735,936
  bytes** sha256 `e86cdcb0d6a4425115bb3c65acbeea16c30b0c6f7b24cfde898fff849130cc5d`;
  release WASM **2,149,076 bytes** sha256
  `099fb82c9d52bf166d9f35bc6ce350d9881bd3a07941430506bb156f3f222598` (ABI 11,
  0 imports, 82 exports = 79 functions + memory + 2 globals); embedded TS
  `wasm.generated.ts` 2,865,652 bytes sha256
  `940c290bca1953751855835cd9ebc6b25ab363cb21c470380ddb1906eb73a5e0` matches
  release WASM bytes/sha256; `check-wasm-abi.py`, `check-unsafe-policy.sh`,
  `check-fuzz-sha2-soft.py` (1 fingerprint), workspace+fuzz fmt, native/wasm/
  fuzz clippy `-D warnings`, MSRV 1.87 check, cargo-deny root+fuzz
  (advisories/bans/licenses/sources ok) all PASS; `cargo test --workspace
  --locked` **643 passed / 0 failed / 0 ignored** across 85 suites; Bun 1.3.14
  typecheck clean and **115 tests / 7 files** (11,380 expect calls, 2.54 s);
  Python **56 tests OK** (28/8/4/6/10; standalone `test_m4b1.py` 10 tests OK);
  unfiltered Miri `dinoe-wasm --lib` **11 passed / 0 failed / 2 ignored of 13**
  on host aarch64 and x86_64-unknown-linux-gnu (95.97 s / 95.77 s); fuzz smoke
  **8/8 targets**, 16 runs each = **128 inputs**, no crashes.
- **Task 6 raw evidence:** `bench/results/raw/m4b1_template_access.json`
  (15,311 bytes sha256
  `674c269c83971b774bd90ed6e2a01c6cf7d6f28f4e3d862a23e62393823d2e45`, raw
  `git_head 55f221c`, evidence commit `54e4a24`, timestamp
  `2026-12-26T12:42:26Z`, `git_dirty:false`, no host-path leaks, all 10 checks
  true: `cacheReadOnly`, `cliCacheParity`, `mcpImageParity`, `tsImageParity`,
  `overlayParity`, `templatePythonParity`, `templateBudget`, `invalidRejected`,
  `noHostPaths`, `abiSurface`). Pinned `python:3.11-alpine3.22`
  (`python@sha256:a4fc589b32e824f3f02ed9d7e7be19518aa47e105b80416336af9f202275a489`)
  pulled once via CLI (462.8341 ms); cache `refs.json` 146 bytes, manifest 157
  bytes, canonical `DINOEFS` v3 blob 58,782,471 bytes sha256
  `17fe6c00c742eae59ee4b4352ba464ea59be6365d7ad37d547ab01d5358e37d9`,
  unchanged after all consumers. CLI create base 484.5871 ms / overlay 516.4089
  ms / cached Python exec 1323.8389 ms; MCP 17 tools, `image_ls` median 0.112
  ms, create 507.15 ms / overlay 431.6421 ms / exec 1323.3244 ms; TS
  `LocalImageCache.list` median 1.2305 ms / `info` 1.055 ms / `get` 493.1577
  ms, create 547.8791 ms / overlay 569.0733 ms / exec 1974.2762 ms. All three
  surfaces produce byte-identical base `fs.dinoefs` (58,782,471 bytes sha256
  `17fe6c…e37d9`), identical overlay `fs.dinoefs` (58,782,701 bytes sha256
  `56e820fecc4f5000b6e0b640bae7314dccac580d932e2ba705de3f1651274f66`) and
  `py-ok (3, 11)\n` stdout with **55,776,036 steps**, `unsupportedSyscalls:[]`;
  CLI/MCP/TS defaults/schema max 500,000,000 vs TS core default 10,000,000;
  raw missing/invalid rejection messages leave no sandbox and expose no store
  paths (corrupt-cache rejection is covered by deterministic CLI/MCP/TS tests,
  not the raw runner).
- **Task 7 — complete/closed:** fresh read-only reviews A/B and the final
  whole-branch review are complete (Ready to merge, no Critical/Important;
  3 Minor docs wording fixes applied), with scoped re-review PASS. Branch
  `m4b1-template-access` (tip `da6e23f4248871a372298cc682c7e11e877f25c3`)
  merged to `main` as merge commit
  `f7924451a6e39835e7e3b859aeee2d229b5c69db`; GitHub Actions delivery run
  `51954091632` succeeded on `f792445` (created `2026-12-26T13:25:17Z`,
  completed `2026-12-26T13:30:32Z`; all six jobs green: `msrv` 13:26:32Z,
  `rust-and-sdk` 13:30:31Z, `dependency-policy` 13:25:48Z,
  `miri (ubuntu-latest)` x86_64 13:26:56Z, `miri (ubuntu-24.04-arm)` aarch64
  13:27:37Z, `fuzz-smoke` 13:26:46Z); docs-only follow-up CI verified green
  before final delivery. Evidence relationship unchanged: raw `git_head
  55f221c`, timestamp `2026-12-26T12:42:26Z`, evidence commit `54e4a24`,
  measured docs `8041c4a`, review docs `2439b45`/`da6e23f`, branch tip
  `da6e23f`, merge `f792445`.
