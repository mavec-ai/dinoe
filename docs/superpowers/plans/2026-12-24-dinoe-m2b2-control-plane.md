# M2b2 — Control plane, named sandboxes, SDK parity and MCP Implementation Plan

> **For agentic workers:** follow task-by-task, keep tests failing-then-passing where practical, and verify with the full gates at the end. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** Deliver M2b2 control protocol: a daemonless directory-backed store for named persistent sandboxes, CLI verbs `create/exec/fork/snap/ls/rm`, TypeScript SDK control-plane parity over the same store format, and a dual-era stdio MCP server.

**Architecture:** Core gains a bounded, versioned `FilesystemImage` primitive exported through WASM ABI v2 so Rust and TypeScript share one opaque filesystem format. A native `dinoe-control` crate owns store layout, name validation, atomic filesystem updates and sandbox operations. `dinoe-mcp` exposes those operations as MCP tools over dual-era JSON-RPC stdio. The browser-safe SDK entry gains `FilesystemImage` and builder/export methods; `@mavec/dinoe/control` provides `LocalSandboxStore` using host `node:fs/promises`.

**Tech Stack:** Rust 1.96.1 workspace (base64, clap, serde/serde_json, thiserror), TypeScript/Bun, WASM `wasm32-unknown-unknown`, MCP JSON-RPC 2.0 over stdio.

**Spec:** `docs/superpowers/specs/2026-12-23-dinoe-design.md` §8 (M2b2) and §12 addendum; research/decisions in `docs/research/2026-12-24-m2b2-control-plane.md`.

## Global Constraints

- Apache-2.0 clean-room only; no GPL/Linux/upstream code copied; engine crates remain `#![forbid(unsafe_code)]` (only `dinoe-wasm` FFI has tightly scoped `unsafe`); new `dinoe-control`/`dinoe-mcp` crates also forbid unsafe.
- Deterministic plain serializable state; bounded resources; secure checked guest-memory access; no host syscalls from the engine; host filesystem access is confined to the CLI/control/store layer and NEVER exposed to guest code or model-controlled MCP arguments as host paths.
- Every error is explicit and typed; no panics on malformed store data, invalid names, corrupt images, malformed JSON-RPC, or malicious sizes; no silent truncation/fallback; safety is checked before allocation/read.
- Store layout and manifest/JSON schema must be identical between Rust control plane and TypeScript SDK: manifest `{"format":1,"name":"<name>","seed":"<u64 decimal>"}`, layout `<store>/sandboxes/<name>/{meta.json,fs.dinoefs,snapshots/<snap>.dinoefs}`.
- Names: lowercase ASCII `[a-z0-9][a-z0-9_-]{0,63}` for sandboxes and snapshots.
- M2b2 makes no guest syscall changes; snapshot version stays 5. Version bump to 0.5.0.
- Zero fmt/clippy warnings native+wasm; all tests pass; no unrelated project mentions; CI green.

## Review Focus

- Malformed/corrupt store data: truncated or wrong-magic checksummed filesystem image, oversized blob, bad UTF-8/path/target, duplicate entries, invalid manifest JSON/seed/name, symlinked store entries, directory traversal names (`../x`, dots, slashes, uppercase), missing snapshot/source.
- `FilesystemImage` round-trips: rootfs files/dirs/symlinks, empty files, /tmp preservation, symlink-to-program resolution, limits (file bytes, total bytes, entry count, path/target length), and exact manifest/blob persistence through create→exec→snap→fork→rm.
- Failure atomicity: invalid create leaves no sandbox; failed host/build config in exec leaves image unchanged; guest fault/step-limit/deadlock still persists guest writes; duplicate snapshots/fork destinations rejected without overwriting; temp files cleaned.
- WASM ABI v2: all new handles/phases validated, closed handles rejected, invalid FS image/env/seed/limits rejected without leaking handles, FS image export after run, env/programName/seed/maxOutputBytes actually cross the ABI, browser-safe index stays free of Node imports.
- MCP dual-era: legacy initialize/initialized echoed versions, modern 2026-07-28 `_meta` validation, `server/discover`, `resultType`, `ttlMs`/`cacheScope`, `-32022` supported list, `-32602` missing metadata/unknown tool, `isError:true` tool validation/business errors, deterministic tool order, newline-delimited stdout only, EOF shutdown, no host paths accepted.
- Cross-language parity: Rust CLI and TypeScript `LocalSandboxStore` mutate the same store; snapshot/fork isolation; seed string precision for u64; concurrency atomicity documented.

---

### Task 1: Core `FilesystemImage`, builder integration and per-file limits

**Files:**
- Create: `crates/dinoe-core/src/fsimage.rs`
- Modify: `crates/dinoe-core/src/lib.rs` (module export, `Error::FilesystemImage`, builder `filesystem_image`, per-file validation, `Sandbox::filesystem_image`)
- Modify: `crates/dinoe-kernel/src/vfs.rs` (`MemFs::max_file_size`)
- Test: `crates/dinoe-core/tests/core_contract.rs` (or new `fsimage_contract.rs`)

**Interfaces:**
- Produces: `FilesystemImage::{new, add_file, add_dir, add_symlink, read_file, validate, encode, decode, entry_count, total_bytes}`, `SandboxBuilder::filesystem_image(FilesystemImage)`, `Sandbox::filesystem_image() -> Result<FilesystemImage, Error>`, `Error::FilesystemImage(String)`, `MAX_ENCODED_FILESYSTEM_BYTES = 64 MiB`.
- Wire: magic `DINOEFS\0`, version u16 LE =1, FNV-1a-64 checksum u64 LE of payload; payload counts (u32 LE) + length-prefixed canonical paths/UTF-8 targets/file bytes; hard header+payload cap.

- [x] Step 1: Write failing tests for add/read/encode/decode roundtrip, symlink read_file, builder+export roundtrip preserving files and /tmp, per-file/total/entry/path limits, corrupt magic/version/checksum/truncation/oversized-claim/duplicate/invalid UTF-8 rejection.
- [x] Step 2: Run tests and verify failure.
- [x] Step 3: Implement `FilesystemImage`, `MemFs::max_file_size`, builder/export integration and validation.
- [x] Step 4: Run core tests (pass) and clippy.
- [x] Step 5: Commit.

### Task 2: WASM ABI v2 and TypeScript engine SDK additions

**Files:**
- Modify: `crates/dinoe-wasm/src/lib.rs` (ABI 2; phases; new exports)
- Modify: `sdk/typescript/src/index.ts` (`FilesystemImage`, builder methods `filesystemImage`, `programName`, `env`, `seed`, `maxOutputBytes`; `Sandbox.filesystemImage()`; `DEFAULT_LIMITS` exported for control)
- Test: `sdk/typescript/test/sdk.test.ts`

**Interfaces:**
- WASM ABI 2 exports: `dinoe_fsimage_new/load/add_file/add_dir/add_symlink/file_len/file_copy/encoded_len/encoded_copy`; `dinoe_sandbox_set_filesystem/set_program_name/add_env/set_seed(lo,hi)/set_max_output_bytes/filesystem_len/filesystem_copy`; existing `dinoe_sandbox_close` closes image handles too.
- TS `FilesystemImage`: `static open(bytes?)` (or `create`/`fromBytes`), `addFile`, `addDir`, `addSymlink`, `readFile(path): Uint8Array | undefined`, `toBytes(): Uint8Array`, `close()`.
- TS builder `.filesystemImage(bytes)`, `.programName(name)`, `.env(key,value)` / `.envs(record)`, `.seed(bigint|number|string)`, `.maxOutputBytes(bytes)`, `Sandbox.filesystemImage(): Uint8Array`.
- Produces for Task 3/5: encoded filesystem image bytes, env/seed/program-name behavior.

- [x] Step 1: Add failing SDK tests for filesystem image encode/load/read, builder filesystem image + programName + env + seed + maxOutputBytes, sandbox filesystem export after file writes, invalid image handle closed behavior.
- [x] Step 2: Implement core→WASM exports with safe pointer/phase/error validation; bump ABI version to 2.
- [x] Step 3: Implement TS wrapper methods/types; update `EXPECTED_ABI=2`; keep browser-safe runtime imports.
- [x] Step 4: Build WASM release, embed, typecheck, run Bun tests; verify zero imports and clippy native+wasm.
- [x] Step 5: Commit.

### Task 3: `dinoe-control` crate — store, host rootfs collection, operations

**Files:**
- Create: `crates/dinoe-control/Cargo.toml`, `src/lib.rs`, `src/store.rs`, `src/hostfs.rs` (module layout may combine)
- Modify: root `Cargo.toml` workspace members/dependencies/version 0.5.0
- Test: `crates/dinoe-control/tests/control_contract.rs` (and unit tests in modules)

**Interfaces:**
- `pub const MANIFEST_FORMAT: u32 = 1; pub const MAX_MANIFEST_BYTES: usize = 64 * 1024;`
- `pub fn validate_name(kind: NameKind, name: &str) -> Result<(), ControlError>` (lowercase regex-like).
- `pub struct SandboxStore { root: PathBuf }` with `new`, `root`, `create(name, image, seed) -> SandboxInfo`, `exec(name, program, &ExecOptions) -> Result<RunResult, ControlError>`, `fork(source, dest, Option<&str>) -> SandboxInfo`, `snap(name, snapshot) -> SandboxInfo`, `ls() -> Result<Vec<SandboxInfo>, ControlError>`, `snapshots(name) -> Result<Vec<String>, ControlError>`, `rm(name) -> Result<(), ControlError>`.
- `SandboxInfo { name, seed: u64, snapshots: Vec<String> }` with JSON serialization used by CLI/MCP (`seed` string).
- `ExecOptions { args, env, stdin, seed: Option<u64>, max_steps, max_output_bytes: Option<usize> }`.
- `HostTree { dirs, files, symlinks }` + `collect_rootfs(root, &Limits) -> Result<HostTree, ControlError>` bounded by limits/path lengths/regular files only; helper `build_image_from_parts(tree, extra_files, extra_dirs, extra_symlinks, &Limits)`.
- `ControlError` enum (InvalidName, InvalidSnapshotName, AlreadyExists, NotFound, SnapshotNotFound, SnapshotExists, InvalidManifest, CorruptImage, Io, Core, ProgramNotFound, etc.) with thiserror; Display clear.
- Atomic temp file/dir + rename; issue: `exec` reads `fs.dinoefs`, decodes/validates `FilesystemImage`, resolves program with `read_file`, builds/runs, exports/encodes/validates resulting image, atomically replaces `fs.dinoefs`; host/build error leaves unchanged.

- [x] Step 1: Write failing contract tests for create/list/exec persistence (guest writes across exec), snapshots isolation, fork current/snapshot isolation, rm, duplicate/missing errors, invalid names, manifest exact bytes, corrupt store/image detection, rootfs bounded collection (symlink/non-regular/too large/too many), exec guest fault/step-limit persistence and missing program unchanged.
- [x] Step 2: Implement crate/store/hostfs/operations with strict parsing and atomic writes; add guest fixture `persist.elf` if needed for persistence tests.
- [x] Step 3: Run tests + clippy; ensure no unsafe and no warnings.
- [x] Step 4: Commit.

### Task 4: CLI control verbs

**Files:**
- Modify: `crates/dinoe-cli/src/main.rs` (maybe split modules `control.rs`/`rootfs.rs`), `crates/dinoe-cli/Cargo.toml`
- Test: `crates/dinoe-cli/tests/control.rs`

**Interfaces:**
- Global `--store <DIR>` (`DINOE_STORE` env fallback; default `$XDG_STATE_HOME/dinoe` or `$HOME/.local/state/dinoe`; error if undeterminable for control commands).
- Commands: `CreateArgs` (`name`, `--rootfs`, `--file`, `--dir`, `--symlink`, `--seed`, `--max-output-bytes`? no), `ExecArgs` (name, program+args, stdin/stdin-file, env, seed, max-steps, max-output-bytes, json), `SnapArgs` (name, snapshot?, --list, --json), `ForkArgs` (source, name, --snapshot), `LsArgs` (--json), `RmArgs` (name), `McpArgs` (implemented Task 6).
- Human output: mutations silent; `ls` names; `snap --list` snapshot names; `exec` forwards streams and exit codes like `run`; JSON shapes documented in research. Errors `dinoe: <msg>` exit 1; usage errors clap exit 2.

- [x] Step 1: Write failing CLI integration tests for full lifecycle (`create` with rootfs/files/symlink, `ls` human/JSON, `exec` stdin/env/args/program symlink/persistence/nonzero exit/JSON, `snap`/`--list`, `fork` current+snapshot, `rm`, duplicates/missing/corrupt errors, invalid names, `DINOE_STORE` env, help/version).
- [x] Step 2: Implement CLI verbs and shared rootfs collection using `dinoe-control`.
- [x] Step 3: Run CLI tests and full workspace fmt/clippy.
- [x] Step 4: Commit.

### Task 5: TypeScript control-plane parity (`@mavec/dinoe/control`)

**Files:**
- Create: `sdk/typescript/src/control.ts`
- Modify: `sdk/typescript/package.json` exports (`"./control"`), README
- Test: `sdk/typescript/test/control.test.ts`

**Interfaces:**
- `LocalSandboxStore(storeDir: string)` methods `create(name, options)`, `exec(name, program, options?)`, `fork(source, into, options?)`, `snap(name, snapshot)`, `snapshots(name)`, `ls()`, `rm(name)`.
- Shared manifest/layout/name rules/atomic writes; host rootfs collection with limits; same guest outcome/error semantics and `DinoeError` wrapping; seed `bigint|number|string` → u64 decimal string.

- [x] Step 1: Write failing Bun tests for full lifecycle, shared manifest bytes/layout, persistence across exec, snapshot/fork isolation, inline files/dirs/symlinks, env/stdin/programName/seed, errors for invalid names/duplicates/missing/corrupt store, no browser Node imports in `index.ts`.
- [x] Step 2: Implement `control.ts` using WASM ABI v2 + `node:fs/promises` atomic stores.
- [x] Step 3: Typecheck/build/test; verify Rust CLI↔TS cross-interop locally (create CLI → exec SDK → snap → fork → CLI exec).
- [x] Step 4: Commit.

### Task 6: `dinoe-mcp` dual-era stdio server and CLI `mcp`

**Files:**
- Create: `crates/dinoe-mcp/Cargo.toml`, `src/lib.rs` (protocol types/handler), `src/tools.rs` maybe; CLI `mcp` command dispatch.
- Modify: workspace `Cargo.toml`, `crates/dinoe-cli/Cargo.toml`, `crates/dinoe-cli/src/main.rs`
- Test: `crates/dinoe-mcp/tests/mcp_contract.rs`, CLI stdio smoke test.

**Interfaces:**
- Pure handler: `McpServer::new(SandboxStore)` with `handle_message(&mut self, line: &str) -> Option<String>` and `serve<R: BufRead, W: Write>(...)`.
- Dual-era: legacy `initialize` (versions 2025-11-25/2025-06-18), `notifications/initialized`; modern 2026-07-28 `server/discover`, per-request `_meta` validation (`protocolVersion`, `clientCapabilities`), `-32022` error with `supported`, `resultType:"complete"`, `_meta.serverInfo`, `ttlMs`/`cacheScope` on discover/list; deterministic tool order; `tools/list` schemas 2020-12; `tools/call` structuredContent + JSON text + `isError` for input/business errors; unknown tool `-32602`; parse error `-32700`; newline-delimited stdout; bounded line length; EOF exit.
- Tools: `sandbox_create` (inline files/dirs/symlinks, seed; NO host paths), `sandbox_exec`, `sandbox_snap`, `sandbox_fork`, `sandbox_ls`, `sandbox_rm`.

- [x] Step 1: Write failing tests for legacy and modern discovery/init, list/call all six tools, persistence/snapshot/fork, inline files, unknown tool/method, malformed JSON, missing/unsupported protocol version, tool validation `isError`, stdout discipline/EOF.
- [x] Step 2: Implement crate and CLI dispatch.
- [x] Step 3: Run tests + clippy; binary stdio smoke.
- [x] Step 4: Commit.

### Task 7: Docs, version, gates, final verification

**Files:**
- Modify: `README.md`, `docs/superpowers/specs/2026-12-23-dinoe-design.md` (§12 M2b2 addendum + status/roadmap), `sdk/typescript/README.md`, `docs/superpowers/plans/2026-12-24-dinoe-m2b2-control-plane.md` (checkboxes/notes), `Cargo.toml`, `sdk/typescript/package.json`, `docs/research/...` if decisions refined.
- Test: full workspace, CLI, SDK, MCP, release smoke, cross-language smoke.

- [x] Step 1: Update docs with exact CLI/SDK/MCP usage, store layout, semantics, deviations (file-only snapshots, no daemon/concurrency, MCP no host paths, dual-era MCP), limits and test counts; bump 0.5.0.
- [x] Step 2: Run fmt, clippy native+wasm, full Rust tests, WASM release size/imports, SDK build/typecheck/test, release CLI smoke, cross-language CLI↔SDK smoke, grep unrelated names.
- [x] Step 3: Independent code review; fix findings; rerun gates.
- [x] Step 4: Commit, push, watch CI green.


## Implementation notes (final)

- All tasks delivered on `main` as incremental commits; M2b2 adds no guest syscalls and keeps
  snapshot version 5. Version bumped to `0.5.0` in workspace crates and `@mavec/dinoe`.
- **Core:** `FilesystemImage` (`DINOEFS\0` v1 + FNV-1a checksum + bounded custom
  length-prefixed wire format, 64 MiB / structural entry caps, canonical paths, strict
  decode, `validate` including `max_file_bytes`), `SandboxBuilder::filesystem_image`,
  `Sandbox::filesystem_image` (infallible export), and builder per-file `max_file_bytes`
  enforcement. `MemFs::max_file_size` added.
- **WASM ABI v2 / SDK:** added fsimage handles (`new/load/add_file/add_dir/add_symlink/
  file_len/file_copy/validate/encoded_len/encoded_copy`) and sandbox builder/export controls
  (`set_filesystem/program_name/add_env/set_seed/set_max_output_bytes/filesystem_len/
  filesystem_copy`); `Phase::Building` boxed to satisfy clippy. TS engine SDK adds
  `FilesystemImage`, `DEFAULT_LIMITS`, `DEFAULT_SEED`, builder `.programName/.env/.envs/
  .filesystemImage/.seed/.maxOutputBytes`, `Sandbox.filesystemImage`, and `Sandbox.run`
  options; `EXPECTED_ABI = 2`. Main entry remains free of Node imports.
- **Control plane:** `dinoe-control` implements the shared store layout/manifest/names,
  bounded host rootfs collection, atomic create/update/exclusive-snapshot persistence, and
  create/exec/snap/fork/snapshots/info/ls/rm with strict manifest/image validation and
  symlink-entry rejection. `exec` persists filesystem writes for all terminal guest statuses
  and leaves state unchanged on host/build errors.
- **CLI:** global `--store` (with `DINOE_STORE`/XDG/HOME resolution) and `create/exec/snap/
  fork/ls/rm/mcp` verbs; human mutations are silent, `--json` reports `SandboxInfo` (seed
  as decimal string) / run report / removal; `exec` shares `run` output and exit-code
  mapping. `run` uses the bounded control-plane rootfs/file loader.
- **TypeScript parity:** `@mavec/dinoe/control` exports `LocalSandboxStore` over
  `node:fs/promises` with identical store format/semantics, including atomic writes,
  exclusive snapshots, strict corrupt-store handling, rootfs bounds, and persistent exec
  writes; verified locally that CLI-created sandboxes can be executed/snapshotted/forked by
  SDK and vice versa.
- **MCP:** `dinoe-mcp` dual-era stdio server plus CLI `dinoe mcp`; legacy `initialize`
  (`2025-11-25`/`2025-06-18`), modern stateless `2026-07-28` (`_meta`, `server/discover`,
  `resultType`, `ttlMs`/`cacheScope`, `serverInfo`), deterministic six-tool list, structured
  results, `isError` tool errors, protocol error codes (`-32700/-32600/-32601/-32602/
  -32022`), newline-only stdout, 32 MiB line cap and EOF shutdown. Tools never accept host
  paths; `sandbox_create` accepts inline UTF-8/base64 files.
- **Fixtures/tests:** added `persist.elf` (`/tmp/count` counter plus `spin`/`fault` modes).
  Final counts: **179 Rust tests** (ABI 4, mem 10, ELF 12, CPU 28, kernel 52, core 42,
  CLI 16, control 6, MCP 9) and **22 Bun tests** (16 engine SDK + 6 `LocalSandboxStore`,
  including committed CLI↔SDK shared-store interop and symlinked-directory rejection);
  wasm release **579,214 bytes** with zero imports; native+wasm clippy and fmt clean.
- **Documented deviations:** filesystem-only persistence/fresh machine per `exec`;
  filesystem-only snap/fork (no live process checkpoints; `.dinoesnap` artifacts remain M4);
  no daemon/streaming/PTY/wall-clock timeout; atomic writes but last-writer-wins concurrency;
  FNV checksum not authentication and store trusted local state; SDK `u32` maxSteps/
  maxOutputBytes; `LocalSandboxStore` Bun/Node-only and explicit store directory; MCP
  stdio-only, no host paths, no file read/write/list tools, static tool list. See design
  §12.2 and README known gaps.
- **Verification:** fmt, clippy native+wasm, full workspace tests (179), WASM release
  build/size/imports (579,214 bytes, zero imports), SDK build/typecheck/tests (22), release
  CLI fixture/rootfs/control/MCP smoke, real musl pthread/eventfd/epoll/BusyBox regression,
  and committed cross-language store interop. Final independent review and CI run recorded
  before push.
- **Independent review fixes:** legacy requests carrying non-reserved `_meta`
  (`progressToken`/custom keys) stay on the legacy path while reserved
  `io.modelcontextprotocol/*` keys classify modern; legacy pre-init `ping` still allowed;
  MCP `sandbox_exec` enforces hard 10,000,000 `maxSteps` / 16 MiB `maxOutputBytes` ceilings
  (also schema maximums); `sandbox_create` pre-validates total entries and per-file/total
  bytes before image construction; Rust and TS reject symlinked `sandboxes/` and
  `snapshots/` directories (tests for both); `FilesystemImage::decode` maps MemFs conflicts
  to `Error::FilesystemImage` with a combined-entry-cap test; guest `resolve_path` rejects
  resolved paths past `PATH_MAX` with `ENAMETOOLONG`; host `collect_rootfs` clamps
  allocation/reads to encoded filesystem bounds; TS rejects invalid UTF-8 host names/
  symlink targets, retries temp-file collisions, fsyncs created manifest/image files, and
  no longer double-prefixes image errors; tests added for 64-bit seed crossing the WASM ABI,
  browser-safe main entry (no Node imports), MCP oversize-line `serve_stdio`, and TS/Rust
  store-directory symlink rejection. Docs corrected `fs.dinoefs` naming and CLI `--file`
  loader wording.
