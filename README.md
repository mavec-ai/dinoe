# Dinoe

**A portable Linux ABI sandbox engine in Rust — gVisor-style, Apache-2.0, WebAssembly-first.**

Dinoe runs a real AArch64 Linux ELF inside a user-space kernel and CPU interpreter, with no
guest Linux kernel, no hypervisor, no daemon, and no account. The engine is plain Rust data
all the way down, so `fork()` and `snapshot()`/`restore()` are exact, and the whole thing
compiles to a **no-import WebAssembly module** for Bun, Node, and browsers.

> **Status: M1 (0.2.0) — single-task real-userland milestone.**
> Dinoe runs statically and dynamically linked AArch64 Linux userlands that fit a single
> task: freestanding fixtures, musl static/dynamic executables, PIE (`ET_DYN`) programs, the
> real `ld-musl-aarch64.so.1` dynamic linker, and Alpine BusyBox applets (`ls`, `stat`,
> `sha256sum`, `awk`, `sed`, `grep`, `cat`, `id`, `sleep`, shell builtins, …). It implements
> 78 Linux asm-generic syscalls, a rootfs preloader with symlinks, file-backed private
> `mmap`, scalar FP, an AdvSIMD (NEON) subset, and atomics.
>
> **Not yet implemented (M2+):** guest processes/threads (`clone`/`fork`/`execve`/`wait`),
> signal delivery/`sigreturn`, pipes/futex/epoll, sockets/networking, shared file mappings,
> file permission metadata, OCI images, x86-64, and KVM/HVF. A shell in the sandbox can run
> builtins but cannot fork external applets yet. Dinoe is not yet a drop-in replacement for
> gVisor, nixvm, microsandbox, or unkernel; it is a clean-room Apache-2.0 engine built to get
> there.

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
  `.symlink()` entries into the guest root filesystem.
- **Linux ABI (78 syscalls, AArch64 asm-generic numbers)** — `openat`, `close`, `getcwd`,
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
  `rt_sigprocmask` (bookkeeping stubs; no signal delivery), `brk`, `mmap`, `munmap`,
  `mprotect`, `mlock`, `mlockall`, `madvise`, `membarrier`, `getrandom`.
  Unknown syscalls return `-ENOSYS` and are recorded.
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
  overlap/overflow/bounds checks, zeroed BSS, and Linux initial stack/auxv
  (`AT_PHDR`, `AT_PHENT`, `AT_PHNUM`, `AT_PAGESZ`, `AT_BASE`, `AT_ENTRY`, `AT_PLATFORM`,
  `AT_RANDOM`, `AT_EXECFN`, UID/GID, `AT_HWCAP`, `AT_CLKTCK`, `AT_SECURE`). Dynamic
  relocation is performed by the real guest dynamic linker (`ld-musl`), not by the kernel.
- **In-memory VFS** — files, directories, and symlinks resolved entirely inside the tree
  (40-link expansion limit, `ELOOP` on loops), directory descriptors, `getdents64`,
  `newfstatat`/`fstat`/`lstat` with aarch64 `struct stat` layout, `readlinkat`, `symlinkat`,
  `mkdirat`, `unlinkat`, `renameat`/`renameat2`, cwd-aware relative paths, and bounded file
  entry/size/total budgets. File-backed private `mmap` copies the initial contents at map time.
- **Deterministic sandbox** — virtual monotonic/realtime clock, seeded SplitMix64 guest
  entropy, in-memory filesystem, captured stdout/stderr, and plain serializable state.
- **fork / snapshot / restore** — independent deep-clone branches; versioned (version 3),
  checksummed, page-validated snapshot blobs; resumable step budgets (`StepLimit`).
- **Resource limits** — guest pages, instruction budget, stdout+stderr bytes, file and
  filesystem bytes, filesystem entry count, open fds, iovec count, per-call I/O, getrandom
  chunk, path length. W^X and non-mappable page zero.
- **CLI (`dinoe run`)** — byte-accurate stdio, `--file`/`--rootfs` preloading (files, dirs,
  symlinks), env/stdin/seed/limits, JSON report with base64 streams, shell-style fault exit
  codes, no daemon/account.
- **WASM + TypeScript SDK (`@mavec/dinoe`)** — ~271 KB no-import `wasm32-unknown-unknown`
  module; typed `Sandbox.builder()` with `program`/`arg`/`stdin`/`file`/`dir`/`symlink`/
  `maxSteps`, `Sandbox.run()`, `fork()`, `replaceStdin()`, `close()`; guest faults/exits are
  returned as typed data, configuration errors throw `DinoeError`.

### Verified locally

- `cargo fmt --all --check` — clean.
- `cargo clippy --workspace --all-targets -- -D warnings` and the `dinoe-wasm` target clippy —
  clean.
- `cargo test --workspace` — **101 tests pass**: 4 ABI, 10 memory, 11 ELF, 28 CPU interpreter,
  20 kernel syscall/VFS, 18 core integration (compiled AArch64 fixtures), 10 CLI
  (9 integration + 1 unit).
- `bun run typecheck` clean; `bun test` — **11 tests pass** against the real WASM module.
- WASM module imports: none (`WebAssembly.Module.imports` → `[]`).
- **Real-userland check (not committed; third-party binaries are downloaded locally):** musl
  1.2.5 static and dynamic zig-built programs, the real Alpine `ld-musl-aarch64.so.1` dynamic
  linker, and Alpine 3.22 dynamic PIE BusyBox applets (`ls`, `stat`, `sha256sum`, `awk`,
  `sed`, `grep`, `cat`, `id`, `readlink`, `sleep`, `seq`, `wc`, `find`, `printf`, shell
  builtins) run with zero unsupported syscalls. Static Alpine BusyBox applets (`seq`,
  `sha256sum`, `md5sum`, `awk`, `sed`, `grep`, `sort`, `wc`, `expr`, `printf`, `sh` builtins)
  also run. Guest binaries are not stored in this repository; the committed `m1.elf` fixture
  exercises the same FP/NEON/LSE/VFS paths with our own C source.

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

`status` is `"exited" | "step_limit" | "fault"`. `stdout`/`stderr` are base64 so binary output
is never corrupted by lossy text conversion.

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
  `RunStatus::{Exited(i32), StepLimit, Fault(Fault)}`;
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
dinoe-core: Sandbox loop · budgets · fork/snapshot/restore
        │ svc (X8, X0..X5)                     ▲ CpuState::step → Continue / Syscall / CpuError
        ▼                                        │
dinoe-kernel: user-space Linux ABI        dinoe-cpu: AArch64 interpreter
  MemFs (files/dirs/symlinks) · fd table    (integer + atomics + FP + NEON subset)
  brk/mmap/mprotect · virtual clock/RNG
        │ checked byte reads/writes only
        ▼
dinoe-mem: sparse 4 KiB page map (permissions, bounds, W^X, snapshot validation)
dinoe-elf: transactional ELF64 loader (ET_EXEC/ET_DYN/PT_INTERP) + Linux stack/auxv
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
  `clock_nanosleep` advance the virtual clock. `getrandom` and `AT_RANDOM` are derived from
  the builder seed.
- `fork()` deep-clones CPU (including FP/SIMD registers, FPCR/FPSR, TLS), memory, filesystem,
  fds, cwd/umask, outputs, clock, RNG and limits.
- Snapshot format: `DINOESNP` magic · version 3 (`u16` LE) · FNV-1a 64 checksum LE ·
  postcard payload `{ step_limit, state }`. Re-snapshotting an untouched restored machine is
  byte-identical. Restore validates magic/version/checksum, page-table invariants (non-zero
  aligned keys, exact 4 KiB frames) and the page limit before accepting the machine.
- The checksum detects corruption only; **snapshots are trusted host artifacts**, not
  authenticated messages. Do not feed untrusted snapshot blobs to `restore()`.

## Security model (M1)

- **Threat model:** the host/embedder and guest ELF are trusted; the guest program is not.
  Guests never name host paths, sockets, processes, env vars, or host clocks. `--rootfs` is a
  host-side copy into the private in-memory tree; as with preloaded files, its contents and
  symlink targets are treated as trusted host input. All syscall pointers are checked against
  `GuestMemory`; writes are atomic across pages; C strings stop at page boundaries and enforce
  `PATH_MAX=4096`; guest path strings must be UTF-8; symlink expansion is bounded at 40 and
  stays inside the tree.
- ELF loading is transactional and rejects W^X, overlap, overflow, malformed `PT_INTERP`, and
  entry-not-executable. Page zero is never mapped. `mmap`/`mprotect` reject writable+executable
  mappings (`EACCES`); `MAP_SHARED` is rejected.
- Work is bounded: instruction budget per `run` (default 10M steps; `StepLimit` is resumable),
  16,384 guest pages (64 MiB including ELF, interpreter, stack, heap, mmap), 4 MiB captured
  output, 8 MiB per guest file, 16 MiB and 4,096 entries total filesystem, 1024 fds, 1024
  iovecs, 1 MiB per read/write/sendfile call, 64 KiB per `getrandom`. See the design doc for
  exact errno behavior.
- Audit scope M1: single-task deterministic execution on a single host thread; no concurrency,
  signals, or networking exists yet. The interpreter is not constant-time; deterministic RNG
  is not for secrets. This code has not had an independent production security audit.

## Known gaps and deviations

Not yet implemented (see the design doc roadmap): guest processes/threads
(`clone`/`fork`/`execve`/`wait4`), signal delivery/`sigreturn`, pipes/futex/epoll/eventfd/
poll, sockets/networking, shared or write-back file mappings, permission/ownership metadata
(files synthesize 0644, dirs 0755, symlinks 0777; `chmod`/`chown` validate but do not change
bits), hard links/`linkat`, `/proc` and device nodes, `O_PATH`/`O_TMPFILE`, OCI images, x86-64,
KVM/HVF, wall-clock cancellation, a browser demo page, MCP server, named persistent sandboxes,
and hosted/remote backends. glibc dynamic binaries are untested and not claimed; dynamic
userland support is verified for AArch64 musl (`ld-musl`, PIE and non-PIE) only.

Intentional M1 deviations and limits:

- W^X is enforced (Linux permits `PROT_WRITE|PROT_EXEC`). `mmap` supports anonymous-private and
  read-only/private file mappings by eagerly copying initial bytes; `MAP_SHARED` is rejected,
  mapping past EOF zero-fills instead of raising `SIGBUS`, and hints are ignored unless
  `MAP_FIXED` (deterministic arena).
- Single task: pid/tid=1, ppid=0, uid/gid=1000. `sigaltstack`, `rt_sigaction`, and
  `rt_sigprocmask` validate arguments and report default/empty state but deliver no signals;
  `setuid`/`setgid` family and `setgroups` accept as no-ops; `getgroups` reports no
  supplementary groups; `prlimit64`/`setrlimit` authenticate and validate but limits stay
  fixed at their configured synthetic values; `umask` is stored/returned but file modes are
  synthesized (not applied).
- `dup`/`dup3`/`fcntl(F_DUPFD)` copy the descriptor's current offset instead of sharing one
  open-file-description offset (deviation from Linux).
- Open of a directory with read-only access returns a directory descriptor (Linux-like;
  changed from M0's `EISDIR`); `O_WRONLY`/`O_RDWR`/`O_TRUNC` on a directory still return
  `EISDIR`. `getdents64` uses deterministic path-hash inode numbers and synthetic `d_type`.
- `sendfile` is a bounded in-process copy (up to 1 MiB per call), not zero-copy.
- Scalar FP uses host IEEE-754 arithmetic in round-to-nearest-even; `FPCR` rounding modes and
  `FPSR` exception flags are stored but not modeled, and fused multiply-add is evaluated as a
  multiply followed by an add. NaN payload propagation follows the host.
- `getrandom` is a deterministic SplitMix64 stream capped at 64 KiB per call;
  `set_tid_address` returns 1 without dereferencing; `ioctl` returns `ENOTTY`; snapshot
  checksum is FNV-1a (not cryptographic); exit status is truncated to 8 bits as observed by a
  Linux parent.
- The ELF loader loads the main image and its `PT_INTERP` interpreter only; the guest dynamic
  linker resolves and maps `DT_NEEDED` libraries itself (through the normal `openat`/`mmap`
  syscalls and the private rootfs).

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
NEON, and `-mcpu=generic+lse` without `-mgeneral-regs-only`; the other fixtures stay
general-registers-only:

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
  testing, roadmap, and the M1 implementation addendum.
- [`docs/superpowers/plans/2026-12-23-dinoe-m0.md`](docs/superpowers/plans/2026-12-23-dinoe-m0.md)
  — the task-by-task M0 implementation plan and verification record.

## License

Apache License 2.0 — see [`LICENSE`](LICENSE). Copyright 2026 Mavec.

Dinoe is a clean-room implementation. No source code from gVisor, nixvm, microsandbox,
unkernel, or Linux was copied. Linux syscall numbers, errno values, flag values and
`struct` sizes are ABI facts; AArch64 instruction encodings follow the public Arm architecture
specification. Guest fixtures under `guest/` are our own Apache-2.0 C programs, compiled with
zig cc. Dependencies are permissively licensed (serde, postcard, thiserror, clap, base64,
serde_json: MIT/Apache-2.0; dev-only TypeScript and @types/bun: Apache-2.0/MIT).
