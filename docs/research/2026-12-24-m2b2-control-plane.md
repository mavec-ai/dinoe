# M2b2 research: named sandboxes, control plane, SDK parity and MCP

**Date:** 2026-12-24
**Scope:** design road map item 4 (`docs/superpowers/specs/2026-12-23-dinoe-design.md` §8):
long-lived named sandboxes, CLI `create/exec/fork/snap/ls/rm`, SDK control-plane parity,
and an MCP server. M2b2 adds no guest syscalls; M2b1 already provides processes, threads,
pipes, signals, futex, eventfd, epoll, `fork`/`execve`, and deterministic machine snapshots.

## 1. Inputs reviewed

- `docs/superpowers/specs/2026-12-23-dinoe-design.md` §3–§8 (intent, non-goals, DX model,
  roadmap, M2b2 boundary).
- `docs/research/2026-12-23-dx-landscape.md` (local-first, no daemon/account, short verbs,
  typed errors, `create/exec/ls/rm`, `snap`/`fork`, later `.dinoesnap` artifacts, MCP).
- `docs/research/2026-12-23-engine-landscape.md` (state-first engine, plain snapshots,
  clean-room, no hidden host syscalls).
- Current CLI (`crates/dinoe-cli/src/main.rs`), core builder/snapshot API
  (`crates/dinoe-core/src/lib.rs`), kernel `MemFs` (`crates/dinoe-kernel/src/vfs.rs`), WASM
  ABI (`crates/dinoe-wasm/src/lib.rs`), TypeScript SDK (`sdk/typescript/src/index.ts`).
- MCP official specification pages fetched 2026-12-24:
  - `https://modelcontextprotocol.io/specification/2026-07-28/changelog.md`
  - `https://modelcontextprotocol.io/specification/2026-07-28/basic/index.md`
  - `https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/stdio.md`
  - `https://modelcontextprotocol.io/specification/2026-07-28/basic/lifecycle.md`
    (versioning/backward-compatibility page linked as lifecycle)
  - `https://modelcontextprotocol.io/specification/2026-07-28/server/discover.md`
  - `https://modelcontextprotocol.io/specification/2026-07-28/server/tools.md`
  - `https://modelcontextprotocol.io/specification/2025-11-25/changelog.md`
  - `https://modelcontextprotocol.io/specification/2025-06-18/basic/lifecycle`
  - `https://modelcontextprotocol.io/specification/2025-06-18/basic/transports`
  - `https://modelcontextprotocol.io/specification/2025-06-18/server/tools`

## 2. Semantic model decisions

### 2.1 No daemon: directory-backed local store (chosen)

`dinoe` stays a single local binary with no daemon/account. Named sandboxes live in a
host directory store (default `$XDG_STATE_HOME/dinoe` or `$HOME/.local/state/dinoe`;
overridable with `--store DIR` / `DINOE_STORE`). Each CLI or SDK invocation opens the
store, performs one operation, writes atomically, and exits.

Rejected: a long-lived daemon/session. It conflicts with the local-first/no-daemon DX and
adds socket authentication, lifecycle, crash recovery, and streaming surfaces outside M2b2.
Tradeoff: no live PTY/stdin streaming and no concurrent arbiter; concurrent mutations of
the same sandbox are last-writer-wins (atomic file replacement prevents corruption, not
lost updates). Documented explicitly.

### 2.2 Persistent filesystem image, fresh guest machine per `exec` (chosen)

A named sandbox persists a **guest filesystem image** (files, directories, symlinks) and
its config (`seed`). `exec` starts a fresh deterministic machine (pid 1) with that
filesystem image and the requested guest program/args/env/stdin, runs to a terminal
`RunStatus`, exports the resulting filesystem image, and atomically saves it. Guest writes
persist even when the guest exits nonzero, faults, hits the step limit, or deadlocks;
host/configuration failures before execution leave the sandbox unchanged.

- `cwd` starts at `/`; `umask` and virtual clock reset per `exec`; RNG seed comes from the
  sandbox manifest unless overridden by `--seed` for one call (override is not persisted).
- Process state (tasks, CPU, fds, pipes, eventfds, epoll instances, zombie table) is not
  persisted between `exec` calls. Named `snap`/`fork` are immutable filesystem checkpoints.
- Full live-machine snapshots remain available in the engine API and are deferred as CLI
  artifacts to M4 (`.dinoesnap`), as the M0 research table already anticipated.

Rejected: storing full live machine snapshots in M2b2. After a command exits, the machine
is terminal; restoring it cannot accept a new command without a core "restart process
keeping state" API, and it does not help the main control-plane workflow. Filesystem state
is the durable artifact users and agents expect from sandbox CLI operations. This is
documented as an M2b2 scope decision, not silently equated with live checkpoints.

### 2.3 Store layout and cross-language parity (chosen)

A canonical directory layout shared by Rust CLI/MCP and the TypeScript SDK:

```
<store>/
  sandboxes/
    <name>/
      meta.json                 {"format":1,"name":"<name>","seed":"<u64 decimal>"}
      fs.dinoefs                versioned checksummed FilesystemImage blob
      snapshots/
        <snapshot>.dinoefs      immutable filesystem checkpoint
```

- Names and snapshot names are lowercase ASCII `[a-z0-9][a-z0-9_-]{0,63}` (no dots, no
  path separators, case-safe on macOS/Windows, no traversal).
- `fs.dinoefs` is encoded by `dinoe-core` with magic `DINOEFS\0`, version `1`,
  FNV-1a-64 checksum (corruption detection, not authentication), and a length-prefixed
  sequence of canonical directory/file/symlink entries. Each file is bounded by
  `Limits::default().max_file_bytes` (8 MiB), total bytes 16 MiB, entries 4096, paths/
  symlink targets <= `PATH_MAX` (4096). The blob is opaque to TypeScript; the WASM ABI v2
  exports `FilesystemImage` create/load/read/add/validate/encode operations so both languages
  use the same core encoder/decoder.
- `seed` is a decimal JSON string to preserve `u64` across JavaScript's 2^53 limit.
- Writes use temp files/directories in the same directory plus atomic rename; snapshot
  creation uses write-temp + hard-link exclusive creation so an existing snapshot is never
  overwritten; create uses temp directory + rename so a sandbox appears atomically.
- Store is local trusted user data; blobs are still decoded with strict length/UTF-8/version/
  checksum validation and bounded reads (no panic/OOM on malformed input).

Rejected: host filesystem tree mirroring (guest symlinks/paths would map onto host
symlinks/platform differences; symlink attacks), and full JSON/base64 images (large
overhead; still need cross-language parser). Rejected: independent TS store format
(breaks CLI↔SDK interoperability).

### 2.4 Command semantics

| Verb | Behavior |
|---|---|
| `dinoe create <name> [--rootfs DIR] [--file GUEST=HOST]... [--dir GUEST]... [--symlink GUEST=TARGET]... [--seed U64]` | Build a filesystem image from host rootfs/files (bounded by default limits), validate, atomically create sandbox. Duplicate/invalid names fail without writing. |
| `dinoe exec <name> [--stdin TEXT \| --stdin-file PATH] [--env KEY=VALUE]... [--seed U64] [--max-steps N] [--max-output-bytes BYTES] [--json] <PROGRAM> [ARGS]...` | Resolve `<PROGRAM>` inside the sandbox filesystem (following symlinks; must be a regular file; argv[0] is the lexical program argument), build fresh machine with stored image, run, persist updated image, emit the same human/JSON report and exit codes as `run`. Host errors exit 1; missing program/config error leaves state unchanged. |
| `dinoe snap <name> <snapshot>` / `dinoe snap <name> --list [--json]` | Create an immutable copy of current filesystem image, or list snapshots (human: sorted names; JSON: sandbox info). Duplicate snapshot fails. |
| `dinoe fork <name> <new-name> [--snapshot <snapshot>]` | New sandbox with source seed and filesystem state (current or snapshot); destination must not exist; snapshots are not copied. |
| `dinoe ls [--json]` | Sorted sandbox list. Human: names one per line. JSON: array of `{name, seed, snapshots}` with seed as decimal string. |
| `dinoe rm <name>` | Remove sandbox and its snapshots. Missing sandbox fails. |
| `dinoe mcp` | Run the stdio MCP server against the store. |

Mutating verbs are silent on success in human mode (Unix-style); `--json` emits structured
results (`SandboxInfo`). `exec` follows `run` output rules: human mode forwards stdout/
stderr and maps guest status to exit codes 124/125/128+signal/exit code; JSON mode emits
the existing report (`status`, `exitCode`, `steps`, base64 `stdout`/`stderr`,
`unsupportedSyscalls`, `fault`).

### 2.5 SDK control-plane parity

The TypeScript SDK gains a Node/Bun-only `@mavec/dinoe/control` entry point with
`LocalSandboxStore(storeDir)` exposing `create`, `exec`, `fork`, `snap`, `snapshots`, `ls`,
`rm` with the same store layout and semantics. The browser-safe `@mavec/dinoe` entry point
gains:

- `FilesystemImage` (create/load, add file/dir/symlink, read file, encode, close) over new
  WASM ABI v2 exports, plus `SandboxBuilder.filesystemImage(bytes)`, `.programName()`,
  `.env()`, `.seed()`, `.maxOutputBytes()` and `Sandbox.filesystemImage()`.
- `DinoeError` for host/config failures; guest `RunResult` stays data. Async file errors
  are wrapped in `DinoeError`.

WASM ABI bumps from 1 to 2 because exports are additive (existing ABI v1 APIs retain their
symbols; TS checks version 2).

### 2.6 MCP server (dual-era stdio)

Verified protocol facts (2026-12-24):

- **Legacy era** (2025-06-18 and 2025-11-25): JSON-RPC 2.0 over newline-delimited stdio;
  client sends `initialize` (`protocolVersion`, capabilities, clientInfo), server responds
  with negotiated `protocolVersion`, `capabilities`, `serverInfo`; client sends
  `notifications/initialized`; `tools/list` returns `tools` with `name`, `description`,
  `inputSchema`; `tools/call` returns `content` text items and optional `isError`; unknown
  tool is JSON-RPC `-32602`; malformed JSON is `-32700`.
- **Modern era** (2026-07-28): stateless; every request has `_meta` with
  `io.modelcontextprotocol/protocolVersion` and `io.modelcontextprotocol/clientCapabilities`;
  servers implement `server/discover` (returns `resultType:"complete"`,
  `supportedVersions`, `capabilities`, `serverInfo` in `_meta`, `ttlMs`, `cacheScope`);
  every result has `resultType`; `tools/list` has deterministic order, `ttlMs`,
  `cacheScope`; unknown/unsupported protocol version returns JSON-RPC `-32022` with
  `data.supported`; missing required `_meta` returns `-32602`; tool input/business errors
  are tool results with `isError:true`; server must write nothing to stdout except MCP
  messages, logs only to stderr; exit promptly on stdin EOF.

Dinoe implements **dual-era** stdio: legacy `initialize`/`notifications/initialized`
supporting requested `2025-11-25` or `2025-06-18` (echoing the requested supported
version; latest legacy `2025-11-25` otherwise) and modern `2026-07-28` per-request flow
with `server/discover`. Tool list is fixed/deterministic:

- `sandbox_create` (`name`, optional `seed`, optional inline `files` with utf8/base64
  content, `dirs`, `symlinks`) — **no host filesystem paths**, to avoid model-controlled
  host reads. Rootfs-from-host creation remains a CLI/SDK operation sharing the same store.
- `sandbox_exec` (`name`, `program`, optional `args`, `stdin`, `env` object, `seed`,
  `maxSteps`, `maxOutputBytes`) — returns structured run result including base64 streams.
- `sandbox_snap` (`name`, `snapshot`), `sandbox_fork` (`name`, `into`, optional `snapshot`),
  `sandbox_ls` ({}), `sandbox_rm` (`name`).

Tools never expose host paths; all inputs are byte/path-length bounded and validated by the
control plane (same error semantics as CLI/SDK). Tool execution errors return `isError:true`
text; protocol shape errors/unknown tools use JSON-RPC errors.

## 3. Deferred / explicit limits

- Live process state is not persisted across CLI `exec`; `snap`/`fork` checkpoint the
  filesystem image only. Full live snapshots/export artifacts remain M4.
- No daemon, streaming exec, PTY, wall-clock timeout or concurrent mutation arbitration;
  concurrent writes are atomic but last-writer-wins.
- MCP create does not read host rootfs/files paths; MCP tools mirror control operations
  only (no arbitrary host file access).
- MCP transport is stdio only (no Streamable HTTP/SSE).
- Store blob checksum is FNV-1a corruption detection, not authentication; store is trusted
  local state.
