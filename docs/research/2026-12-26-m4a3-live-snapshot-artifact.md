# M4a3 research record — live `.dinoesnap` artifacts across CLI, WASM and MCP

**Status:** implemented in workspace/SDK **0.20.0**; clean-tree measured
evidence and fresh read-only review are pending (recorded in the final ledger
and plan below).
**Plan/ledger:** `docs/superpowers/plans/2026-12-26-m4a3-live-snapshot-artifact.md`.
**Design spec:** `docs/superpowers/specs/2026-12-23-dinoe-design.md` §31.
**Basis:** `docs/research/2026-12-25-m4a-comparative-gap-study.md` §5.3/§6 and
the M4a2 research record
(`docs/research/2026-12-26-m4a2-templates-pty-sessions.md`).

## 1. Problems measured before M4a3

The M4a comparative gap study and the M4a2 slice left one agent-workflow
primitive incomplete: Dinoe's exact live-machine `snapshot()`/`restore()`/
`fork()` existed only in the Rust core API. CLI `dinoe snap`/`fork` are
immutable **filesystem** checkpoints, TS/WASM exposed `fork()` only, MCP
snapshots were filesystem-only, and detached `session.dinoesnap` files were
M4a2-specific raw core snapshots with FNV-1a corruption checks and no portable
envelope, format version or documented trust boundary.

That prevented moving a live machine state across host contexts (native
CLI ↔ TypeScript/WASM ↔ MCP), sharing a versioned artifact format across
languages, and bounding large transfers without changing the 32 MiB MCP JSON-RPC
line limit. A live raw snapshot may be up to 384 MiB, while MCP line frames and
base64-only chunk messages must stay bounded and fail closed on malformed,
truncated, trailing, oversized or noncanonical inputs.

## 2. Delivered behavior

### 2.1 `.dinoesnap` artifact format (format version 1)

A new pure, safe-Rust `dinoe-artifact` crate (`#![forbid(unsafe_code)]`, no host
I/O) wraps the exact core snapshot v17 bytes in a deterministic binary envelope
plus canonical JSON manifest and SHA-256 trailer:

- header: `DINOSNAP` magic (distinct from raw core `DINOESNP`), `u16` format
  `1`, `u16` flags `0`, `u32` manifest length (`1..=65536`), `u64` snapshot
  length (`1..=384 MiB`), all little-endian;
- canonical compact UTF-8 JSON manifest with exact field order:
  `{"format":1,"kind":"live-machine","snapshotVersion":17,"snapshotBytes":N}`;
- raw core snapshot v17 payload;
- 32-byte SHA-256 trailer over all preceding artifact bytes.

Maximum artifact size is `MAX_ARTIFACT_BYTES = 384 MiB + 24 + 65536 + 32`.
Decoding checks total size, magic, format, flags, manifest length, snapshot
length, exact total length (short = truncated, extra = trailing bytes), SHA-256
digest, canonical manifest JSON (re-encode equality; unknown/missing/duplicate
fields rejected), manifest format/kind/snapshot version/snapshot byte count,
and inner snapshot magic/version before restore. `inspect` validates the
envelope without restoring; `validate`/`restore` additionally run full core
`Sandbox::restore` structural validation. All failures are typed
`ArtifactError`s; lengths are checked with checked arithmetic before slicing or
allocation. Encoding rejects payloads above the cap and live host-mediated
network state via core validation. No timestamps, host paths, hostnames, PIDs,
OS names or tool versions enter an artifact; two encodings of the same machine
state are byte-identical across native and WASM hosts, and an untouched restored
machine re-encodes identically.

Core adds `Sandbox::step_limit()` and `Sandbox::init_credentials()` (and
`Kernel::process_credentials` visibility) for restored runtime budgets and
store manifest defaults. Raw `Sandbox::snapshot()`/`restore()` keep their v17
contract; portable APIs speak `.dinoesnap`.

### 2.2 Store session compatibility and legacy read handling

`<store>/sandboxes/<name>/session.dinoesnap` is written as a format v1 artifact
for new saves. Loading accepts both v1 artifacts (preferred) and legacy M4a2 raw
core v17 bytes for read compatibility; only the next `save_session` rewrites the
stored session as v1. `export_live` reads legacy bytes and returns a v1 wrapper
without mutating the stored file; `snapshot import` accepts only v1 artifacts
(raw legacy import is rejected); `fork_live` creates a v1 destination and leaves
the source stored file untouched. `resume_session`, `finish_session`, `doctor`
session checks, export and fork share one validated loader; corrupt/truncated/
foreign files remain `corrupt_store` diagnostics and block `exec`/`snap`/
current-FS `fork`. The raw snapshot payload cap stays
384 MiB; artifact storage adds bounded envelope overhead only.

Store `export_live`, `import_live` and `fork_live` are validated live operations:
export requires a detached tty session; import requires a tty-attached artifact
(non-tty rejected with an ephemeral-restore hint), derives manifest identity
from restored init credentials with the default seed, and commits
meta/fs/session through temp-directory + rename transactions. Existing
destinations are rejected before writes and failure never mutates source or
destination. `fork_live` validates/exports the source and installs an
independent destination with exact artifact bytes, leaving the source paused and
untouched.

### 2.3 CLI `dinoe snapshot`

`dinoe snapshot` is a new top-level group distinct from filesystem `dinoe snap
NAME SNAPSHOT`:

| Command | Behavior |
|---|---|
| `snapshot export NAME FILE [--force] [--json]` | Validate named sandbox's detached session and atomically write `.dinoesnap` to `FILE`; refuses existing file unless `--force`; JSON metadata has no host paths (`sandbox`, `formatVersion`, `kind`, `snapshotVersion`, `snapshotBytes`, `artifactBytes`, `sha256`). Missing session is `not_found` with a `dinoe shell NAME` hint. |
| `snapshot inspect FILE [--json]` | Bounded read, envelope + full restore validation, metadata plus explicit unauthenticated trusted-local notice (`authenticated:false` in JSON). Never writes state. |
| `snapshot import FILE NAME [--json]` | Validate tty-attached artifact and transactionally create named sandbox `NAME` with paused stored session (exact artifact bytes); rejects existing name/non-tty artifact. |
| `snapshot fork SOURCE NAME [--json]` | Clone validated detached live session of `SOURCE` into new detached independent sandbox `NAME`; source paused/untouched; rejects existing `NAME`. |
| `snapshot restore FILE [--max-steps N] [--json]` | Ephemeral restore without store writes. Tty artifacts use the existing host terminal driver (`--json` rejected); non-tty artifacts run to a stop and emit the normal `run`/`exec` JSON/human report and exit codes. Default step budget is restored `step_limit`, overridable with `--max-steps`. |

CLI reads are bounded by `MAX_ARTIFACT_BYTES` and reject non-regular files; file
writes are atomic (temp + sync + rename/hard-link, no-clobber without `--force`).
Malformed/corrupt/non-tty artifact/session errors map to typed `invalid_snapshot`
with trusted-local warnings, missing sessions to `not_found`, existing
destinations to `conflict`.

### 2.4 WASM ABI 11 and TypeScript SDK

WASM ABI bumps **10 → 11** (snapshot wire stays v17) with **0 imports** and
**82 exports = 79 functions + memory + 2 globals**:

- `dinoe_sandbox_snapshot_len(handle) -> i32`
- `dinoe_sandbox_snapshot_copy(handle, dst, cap) -> i32`
- `dinoe_sandbox_load_snapshot(handle, ptr, len) -> i32`
- `dinoe_sandbox_step_limit(handle) -> f64`

New exports follow precheck-then-copy discipline: invalid handles, wrong
phase, non-fresh builder, null pointers, oversize input and encode/decode
failures return typed negative codes and store descriptive handle errors; the
first error sticks until close; success clears stale error; documented
precedence is covered by WASM audit tests and locally by aarch64 Miri
(pointer/phase/error paths; heavy 1 MiB success roundtrips are ignored under
Miri), while the full x86_64+aarch64 final CI Miri matrix is pending Task 9.
`scripts/check-wasm-abi.py` enforces the exact ABI 11 export allowlist and
counts; `doctor` reports `wasmAbi: 11`.

`@mavec/dinoe` exports `SNAPSHOT_ARTIFACT_FORMAT = 1` and
`SNAPSHOT_VERSION = 17` and adds:

- `Sandbox#snapshot(): Uint8Array` — copied `.dinoesnap` artifact; throws typed
  `DinoeError` on FFI/engine failure or live network state;
- `static async Sandbox.restore(snapshot: Uint8Array | ArrayBuffer):
  Promise<Sandbox>` — validates/restores the artifact into an independent
  sandbox with restored tty/status/state and embedded step limit; malformed/
  truncated/oversize/foreign input throws `DinoeError` and does not poison
  later restores.

Restored sandboxes support normal operations (`run`, `runSteps`, `fork`,
`filesystemImage`, `tty*`, network runtime where state permits); `fork()` yields
independent branches. `LocalSandboxStore` API is unchanged and interoperates
with CLI-written format v1 `session.dinoesnap` files and legacy raw v17 files;
existing session guard behavior remains.

### 2.5 MCP chunked snapshot tools

MCP grows **10 → 16 tools** on its existing dual-era JSON-RPC protocol with the
32 MiB line bound unchanged:

- `sandbox_session_snapshot_start {sessionId}` — requires live session with zero
  pending queued input (otherwise error with drain hint), encodes artifact,
  opens export transfer.
- `sandbox_snapshot_export_read {transferId, offset, maxBytes?}` — returns next
  canonical base64 chunk, exact `offset`/`bytes`/`nextOffset`/`done`; default
  and max `maxBytes` 512 KiB; final byte removes transfer.
- `sandbox_snapshot_import_start {totalBytes}` — validates
  `1..=MAX_ARTIFACT_BYTES`, reserves declared bytes without preallocation.
- `sandbox_snapshot_import_write {transferId, offset, data}` — exact received
  offset, strict canonical standard base64, decoded chunk `1..=512 KiB`, never
  exceeds declared total.
- `sandbox_snapshot_import_finish {transferId}` — requires exact total and fewer
  than 4 live sessions (else transfer retained); validates/restores artifact into
  an ephemeral unbound session (`sandbox: null`); invalid artifact consumes the
  transfer and returns a descriptive error.
- `sandbox_snapshot_transfer_abort {transferId}` — removes either transfer type
  and reports `{transferId, aborted: true}`.

Limits: max 4 active transfers (`MAX_TOOL_TRANSFERS`), max 4 live sessions
(`MAX_TOOL_SESSIONS`), raw chunks max `MAX_TRANSFER_CHUNK_BYTES = 512 KiB`,
reserved bytes (export sizes + import declared totals) max `MAX_ARTIFACT_BYTES`,
strict argument schemas with unknown fields rejected, all sessions/transfers
in-memory/non-durable across server restarts. Restored sessions work with
`session_send`/`resize`/`close`; terminal outcomes discard them; `close
{save:true}` on a restored/unbound session fails closed (`save:false` closes);
bound-session behavior unchanged. Export never silently drops queued input
because zero pending input is required.

### 2.6 Determinism, trust and remaining gaps

- **Determinism:** identical machine states produce identical artifact bytes
  across native/WASM hosts; restore→re-encode is stable. Guest RNG/clock/timers/
  credentials/PTY/VM/memory state is the existing deterministic snapshot v17.
- **Trust boundary:** `.dinoesnap` artifacts are **unauthenticated trusted-local
  blobs**. SHA-256 + canonical manifest + core FNV/structural validation detect
  corruption, truncation and malformed/unsupported data, and canonical
  envelopes contain no host paths/timestamps/OS. They do **not** authenticate
  origin; there is no HMAC, signature, key management or secret in the format.
  Untrusted artifacts must not be restored.
- **Rejected/out of scope:** live host-mediated network state cannot be
  snapshotted/restored; no x86-64; no cross-process store lock (stores/sessions/
  transfers remain single-writer/in-memory with external serialization
  required); MCP sessions/transfers non-durable; optional authenticated
  envelopes; PTY subset, OCI runtime config, private registry auth, online guest
  package provisioning and MCP/TS image-cache APIs remain documented gaps in
  README/spec §31.
- **Bounds/DoS:** raw payload max 384 MiB, manifest max 64 KiB, artifact max
  `MAX_ARTIFACT_BYTES`, bounded MCP chunks/transfers/sessions/reserved bytes,
  bounded CLI reads and atomic file writes, transactional store import/fork,
  checked arithmetic and no allocation from unvalidated lengths.

## 3. Verification and evidence ledger

### 3.1 Deterministic coverage implemented

- `dinoe-artifact` contract tests: deterministic encode/restore/re-encode,
  manifest exactness, all malformed/truncation/trailing/bad-magic/format/flags/
  version/manifest/digest/length/oversize failures, live-network rejection,
  state fidelity.
- Store tests: session wrapper roundtrip, legacy raw v17 read compatibility/next-save rewrite, export/
  import/fork, tty/non-tty rejection, transactional failure behavior, corrupt
  markers/doctor.
- CLI tests: export/inspect/import/fork/restore happy paths, JSON fields/
  trust notice, `--force`/conflict, corrupt/truncated/foreign files, missing
  session hints, scripted tty restore, non-tty JSON restore and `--max-steps`,
  legacy raw read compatibility (export does not mutate stored file), cross-language artifact parity.
- WASM/TS tests: ABI 11 counts, pointer/phase/null/oversize/error precedence,
  snapshot/restore roundtrip, tty/fork/non-tty parity, live-network rejection,
  corrupted/foreign inputs, cross-language CLI artifact byte equality,
  `LocalSandboxStore` compatibility.
- MCP tests: 16-tool list/schema count, chunked export/import parity, exact
  offsets/chunk bounds, `done` auto-release, abort, pending-input block,
  invalid-artifact cleanup, transfer/session/reserved-byte caps, restored
  session save:true rejection and lifecycle.
- Audit/fuzz/Miri: malformed artifact corpus, fuzz snapshot mode 2 with
  `artifact_hello.snapshot` seed and MCP `snapshot_transfer.jsonl` seed; local
  aarch64 Miri passed pointer/phase/error coverage for the new WASM FFI tests
  (heavy success roundtrips ignored under Miri), with full x86_64+aarch64 final
  CI evidence pending Task 9.

### 3.2 Implementation commits (Tasks 1–7)

- `e9bb427` — feat: add versioned dinoesnap artifact codec (Task 1)
- `ea3466d` — feat: store live snapshot artifacts with legacy session migration (Task 2)
- `2979d3e` — feat: add dinoe snapshot CLI commands (Task 3)
- `633e770` — feat: expose live snapshot artifacts over WASM ABI 11 and TypeScript (Task 4)
- `6e466ae` — feat: add bounded chunked snapshot tools to MCP (Task 5)
- `97128e4` + `98d63a1` — test: cover dinoesnap artifact parsing in fuzz, audit and Miri; split Miri snapshot success path (Task 6)
- `7a2ac8d` + `2468421` — bench: add M4a3 live snapshot evidence runner/validator; verify embedded TS WASM and harden evidence checks (Task 7)

### 3.3 Release metadata and documentation (Task 8)

Workspace/SDK version bumped to **0.20.0**; `dinoe-artifact` workspace
dependency added; Cargo/fuzz lockfiles regenerated with only expected
version/package changes; tests/docs updated to 0.20.0, snapshot v17, WASM ABI
11 (0 imports/82 exports/79 functions), 131 syscalls, 16 MCP tools and artifact
format 1. Task 8 quick local gates passed: workspace + fuzz `cargo fmt` check;
`cargo clippy --workspace --all-targets --locked -- -D warnings`;
`cargo test --workspace --locked` (638 passed, 0 failed, 0 ignored); TS
`typecheck` + `bun test` (110 passed / 6 files); `python3 -m unittest
bench/test_m4a3.py -v` (6 passed). The Task 8 commit subject is
`docs: document M4a3 live snapshot artifacts and prepare 0.20.0` (commit hash
recorded in the Task 9 delivery ledger along with final clean-tree state). Full
gate matrix, clean-tree raw evidence, fresh reviews and CI remain Task 9.

### 3.4 Clean-tree measured evidence and delivery (Task 9 — pending)

The following fields are intentionally left pending; only measured clean-tree
values may be recorded here after Task 9 runs the evidence runner and full gate
matrix.

- Raw evidence: `bench/results/raw/m4a3_live_snapshot.json` — **pending (Task 9,
  clean tree)**.
- Release CLI/WASM hashes, sizes and ABI 11 surface (0 imports / 82 exports /
  79 functions): **pending (Task 9)**.
- Artifact sizes, SHA-256 digests, deterministic CLI/TS/WASM/MCP outputs and
  timings (export/inspect/import/fork/restore, TS restore/snapshot/fork, MCP
  chunk restore) plus corrupt/foreign rejection codes: **pending (Task 9)**.
- Full gate matrix counts (workspace/MSRV/clippy/deny/Miri x86_64+aarch64/fuzz
  smoke/ABI/unsafe/sha2/Bun/Python): **pending (Task 9)**.
- Fresh read-only review rounds, findings/closure, green CI run and
  `HEAD == origin/main`: **pending (Task 9)**.
