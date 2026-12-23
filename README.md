# Dinoe

**A portable Linux ABI sandbox engine in Rust — gVisor-style, Apache-2.0, WebAssembly-first.**

Dinoe runs a real AArch64 Linux ELF inside a user-space kernel and CPU interpreter, with no
guest Linux kernel, no hypervisor, no daemon, and no account. The engine is plain Rust data
all the way down, so `fork()` and `snapshot()`/`restore()` are exact, and the whole thing
compiles to a **no-import WebAssembly module** for Bun, Node, and browsers.

> **Status: M0 (0.1.0) — a tested vertical slice, not yet a full Linux runtime.**
> Dinoe currently runs **statically linked, freestanding AArch64 ELF64 `ET_EXEC`** programs
> that use the implemented Linux ABI subset. Dynamically linked musl/glibc binaries (Alpine
> busybox, Node.js, Python), guest processes/threads/signals, networking, OCI images, x86-64
> and KVM/HVF are **not implemented yet**. See [What works today](#what-works-today) and
> [Known gaps](#known-gaps-and-deviations). Dinoe is not yet a drop-in replacement for gVisor,
> nixvm, microsandbox, or unkernel; it is a clean-room Apache-2.0 engine built to get there.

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
  `snapshot()` / `restore()` / `replace_stdin()`.
- **Linux ABI subset (27 syscalls, AArch64 asm-generic numbers)** — `openat`, `close`, `lseek`,
  `read`, `write`, `readv`, `writev`, `exit`, `exit_group`, `set_tid_address`,
  `set_robust_list`, `nanosleep`, `clock_gettime`, `clock_getres`, `uname`, `getpid`, `getppid`,
  `getuid`, `geteuid`, `getgid`, `getegid`, `gettid`, `brk`, `mmap`, `munmap`, `mprotect`,
  `getrandom`. Unknown syscalls return `-ENOSYS` and are recorded.
- **AArch64 interpreter** — integer subset emitted by Clang/Zig for freestanding
  `-mgeneral-regs-only` code: moves, add/sub (imm/shifted/extended/carry, flags), logical
  register/immediate + bitfields, conditional select/compare, multiply/divide, variable
  shifts, bit operations, loads/stores (literal, pair, all common addressing modes), branches,
  `SVC`, `BRK`, hints, `TPIDR_EL0`/`NZCV`. Unsupported instructions trap as `SIGILL`.
- **Transactional ELF64 loader** — `ET_EXEC` AArch64, W^X enforcement, overlap/overflow/bounds
  checks, zeroed BSS, Linux initial stack with `argc/argv/envp/auxv` (`AT_RANDOM`, `AT_EXECFN`).
- **Deterministic sandbox** — virtual monotonic/realtime clock, seeded SplitMix64 guest
  entropy, in-memory filesystem, captured stdout/stderr, and plain serializable state.
- **fork / snapshot / restore** — independent deep-clone branches; versioned, checksummed,
  page-validated snapshot blobs; resumable step budgets (`StepLimit`).
- **Resource limits** — guest pages, instruction budget, stdout+stderr bytes, file and
  filesystem bytes, filesystem entry count, open fds, iovec count, per-call I/O, getrandom
  chunk, path length. W^X and
  non-mappable page zero.
- **CLI (`dinoe run`)** — byte-accurate stdio, files/env/stdin/seed/limits, JSON report with
  base64 streams, shell-style fault exit codes, no daemon/account.
- **WASM + TypeScript SDK (`@mavec/dinoe`)** — 171 KB no-import `wasm32-unknown-unknown`
  module; typed `Sandbox.builder()`, `Sandbox.run()`, `fork()`, `replaceStdin()`, `close()`;
  guest faults/exits are returned as typed data, configuration errors throw `DinoeError`.

### Verified locally

- `cargo fmt --all --check` — clean.
- `cargo clippy --workspace --all-targets -- -D warnings` and the `dinoe-wasm` target clippy —
  clean.
- `cargo test --workspace` — **80 tests pass**: 4 ABI, 10 memory, 8 ELF, 18 CPU interpreter,
  16 kernel syscall/VFS, 15 core integration (compiled AArch64 fixtures), 9 CLI.
- `bun run typecheck` clean; `bun test` — **10 tests pass** against the real WASM module.
- WASM module imports: none (`WebAssembly.Module.imports` → `[]`).

## CLI

```text
dinoe run [OPTIONS] <PROGRAM> [ARGS]...

Options:
  --stdin <TEXT>              supply UTF-8 text as guest stdin (conflicts with --stdin-file)
  --stdin-file <PATH>         supply a host file's bytes as guest stdin
  --file <GUEST=HOST>         preload a host file at a guest path (repeatable)
  --env <KEY=VALUE>           set a guest environment variable (repeatable)
  --seed <U64>                deterministic entropy seed, decimal or 0x hex
  --max-steps <N>             instruction budget (default 10,000,000)
  --max-output-bytes <BYTES>  override the combined stdout+stderr capture budget
  --json                      one JSON object on stdout; stdout/stderr are base64
  <PROGRAM>                   path to an AArch64 Linux ELF64 executable (argv[0] = this path)
  [ARGS]...                   guest arguments; put `--` before args that begin with `-`
```

Options may appear before `--`. Everything after `--` is passed to the guest, so use it before
a guest argument that begins with `-` (for example `dinoe run exit_code.elf -- -5`).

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

- `SandboxBuilder`: `program`, `program_name`, `arg`, `env`, `stdin`, `file`, `seed`, `limits`,
  `max_steps`, `build`.
- `Sandbox`: `builder`, `run`, `run_steps`, `status`, `exit_code`, `stdout`, `stderr`,
  `unsupported_syscalls`, `replace_stdin`, `fork`, `snapshot`, `restore`.
- `RunResult { status, steps, stdout, stderr, unsupported_syscalls }`;
  `RunStatus::{Exited(i32), StepLimit, Fault(Fault)}`;
  `Fault { kind, pc, address, signal }`.

### TypeScript (`@mavec/dinoe`)

```ts
import { Sandbox } from "@mavec/dinoe";

const echo = new Uint8Array(await Bun.file("guest/fixtures/echo.elf").arrayBuffer());

const base = await Sandbox.builder()
  .program(echo)
  .arg("--any-guest-arg")
  .stdin("base\n")
  .file("/etc/motd", "hello\n")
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
  `stdin(bytes|string)`, `file(path, bytes|string)`, `maxSteps(n)`, `create()`.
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
        │ builder bytes, limits, stdin, files
        ▼
dinoe-core: Sandbox loop · budgets · fork/snapshot/restore
        │ svc (X8, X0..X5)                     ▲ CpuState::step → Continue / Syscall / CpuError
        ▼                                        │
dinoe-kernel: user-space Linux ABI        dinoe-cpu: AArch64 interpreter
  MemFs · fds · stdio · brk/mmap/mprotect   (pure, deterministic, safe Rust)
  virtual clock · SplitMix64 RNG · limits
        │ checked byte reads/writes only
        ▼
dinoe-mem: sparse 4 KiB page map (permissions, bounds, W^X, snapshot validation)
dinoe-elf: transactional ELF64 loader + Linux initial stack/auxv
dinoe-abi: Linux asm-generic constants pinned by tests
```

| Crate | Role |
|---|---|
| `crates/dinoe-abi` | Linux ABI numbers/errno/flags/constants |
| `crates/dinoe-mem` | Checked sparse guest memory |
| `crates/dinoe-elf` | ELF64 loader + stack builder |
| `crates/dinoe-cpu` | AArch64 CPU state + interpreter |
| `crates/dinoe-kernel` | User-space kernel, MemFs, syscalls, limits |
| `crates/dinoe-core` | `Sandbox`, run loop, fork, snapshot/restore |
| `crates/dinoe-cli` | `dinoe` binary |
| `crates/dinoe-wasm` | Versioned C ABI compiled to `wasm32-unknown-unknown` |
| `sdk/typescript` | `@mavec/dinoe` TypeScript SDK |
| `guest/` | Freestanding AArch64 C test programs + committed ELF fixtures + `build.sh` |

Every engine crate is `#![forbid(unsafe_code)]`; `dinoe-wasm` is the only crate containing
`unsafe`, restricted to the JS-host FFI pointer contract.

### Determinism, fork, snapshot

- No host clock, host RNG, threads, or host filesystem during a run. `CLOCK_MONOTONIC` and
  `CLOCK_BOOTTIME` start at 0; `CLOCK_REALTIME` uses a fixed epoch; `nanosleep` advances the
  virtual clock. `getrandom` and `AT_RANDOM` are derived from the builder seed.
- `fork()` deep-clones CPU, memory, filesystem, fds, outputs, clock, RNG and limits.
- Snapshot format: `DINOESNP` magic · version 1 (`u16` LE) · FNV-1a 64 checksum LE ·
  postcard payload `{ step_limit, state }`. Re-snapshotting an untouched restored machine is
  byte-identical. Restore validates magic/version/checksum, page-table invariants (non-zero
  aligned keys, exact 4 KiB frames) and the page limit before accepting the machine.
- The checksum detects corruption only; **snapshots are trusted host artifacts**, not
  authenticated messages. Do not feed untrusted snapshot blobs to `restore()`.

## Security model (M0)

- **Threat model:** the host/embedder and guest ELF are trusted; the guest program is not.
- Guests never name host paths, sockets, processes, env vars, or host clocks. All syscall
  pointers are checked against `GuestMemory`; writes are atomic across pages; C strings stop
  at page boundaries and enforce `PATH_MAX=4096`; preloaded files live in a private in-memory
  tree (no host FS passthrough).
- ELF loading is transactional and rejects W^X, overlap, overflow and entry-not-executable.
  Page zero is never mapped. `mmap`/`mprotect` reject writable+executable mappings (`EACCES`).
- Work is bounded: instruction budget per `run` (default 10M steps; `StepLimit` is resumable),
  16,384 guest pages (64 MiB including ELF, stack, heap, mmap), 4 MiB captured output, 8 MiB
  per guest file, 16 MiB and 4,096 entries total filesystem, 1024 fds, 1024 iovecs, 1 MiB per
  read/write, 64 KiB per `getrandom`. See the design doc for exact errno behavior.
- Audit scope M0: single-task deterministic execution on a single host thread; no concurrency
  or networking exists yet. The interpreter is not constant-time; deterministic RNG is not for
  secrets. This code has not had an independent production security audit.

## Known gaps and deviations

Not yet implemented (see the design doc roadmap): dynamically linked/static musl/glibc
userlands, guest `fork`/`clone`/`execve`/threads/signals/futex, file-backed `mmap`, pipes,
sockets/networking, directory fds/`getdents`, `fstat`, `ioctl`, symlinks, OCI images,
x86-64, KVM/HVF, wall-clock cancellation, a browser demo page, MCP server,
named persistent sandboxes, hosted/remote backends.

Intentional M0 deviations: W^X is enforced (Linux permits `PROT_WRITE|PROT_EXEC`);
`mmap` is anonymous-private only and ignores the hint unless `MAP_FIXED` (deterministic arena);
opening a directory returns `EISDIR`; `getrandom` is a deterministic SplitMix64 stream capped
at 64 KiB per call; `set_tid_address` returns 1 without dereferencing; snapshot checksum is
FNV-1a (not cryptographic); exit status is truncated to 8 bits as observed by a Linux parent.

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

Rebuilding guest fixtures (requires zig 0.17; output is committed):

```sh
sh guest/build.sh
```

CI runs the same fmt/clippy/test/wasm/SDK gates.

## Research and design

- [`docs/research/2026-12-23-engine-landscape.md`](docs/research/2026-12-23-engine-landscape.md)
  — gVisor, nixvm, microsandbox, unkernel/nocket comparison and decisions.
- [`docs/research/2026-12-23-dx-landscape.md`](docs/research/2026-12-23-dx-landscape.md)
  — Daytona vs microsandbox DX analysis and what Dinoe adopts now vs later.
- [`docs/superpowers/specs/2026-12-23-dinoe-design.md`](docs/superpowers/specs/2026-12-23-dinoe-design.md)
  — full design: intent, non-goals, approaches, architecture, ABI contract, security model,
  testing, roadmap.
- [`docs/superpowers/plans/2026-12-23-dinoe-m0.md`](docs/superpowers/plans/2026-12-23-dinoe-m0.md)
  — the task-by-task M0 implementation plan and verification record.

## License

Apache License 2.0 — see [`LICENSE`](LICENSE). Copyright 2026 Mavec.

Dinoe is a clean-room implementation. No source code from gVisor, nixvm, microsandbox,
unkernel, nocket, or Linux was copied. Linux syscall numbers, errno values, flag values and
`struct` sizes are ABI facts; AArch64 instruction encodings follow the public Arm architecture
specification. Guest fixtures under `guest/` are our own Apache-2.0 C programs, compiled with
zig cc. Dependencies are permissively licensed (serde, postcard, thiserror, clap, base64,
serde_json: MIT/Apache-2.0; dev-only TypeScript and @types/bun: Apache-2.0/MIT).
