# M4a3 — Live `.dinoesnap` artifact end-to-end

**Status:** delivered in workspace/SDK 0.20.0; local full gates and clean-tree measured evidence recorded (`bench/results/raw/m4a3_live_snapshot.json`, raw `git_head 1a17531`, evidence commit `d882029`, `2026-12-26T03:45:21Z`); reviews closed (fresh A/B, final whole-branch, scoped re-review PASS on `a1ae6ce..9652421`); branch `m4a3-live-snapshot-artifact` (tip `0884cfe`) merged to `main` as `dd264104831a7faa140257ebfa8591b6fecfe5e2` and GitHub Actions delivery run `51933113775` (https://github.com/mavec-ai/dinoe/actions/runs/51933113775) succeeded across `msrv`, `rust-and-sdk`, `dependency-policy`, `miri` x86_64+aarch64 and `fuzz-smoke`; docs-only follow-up CI verified green before final delivery (see `docs/superpowers/plans/2026-12-26-m4a3-live-snapshot-artifact.md` and `docs/research/2026-12-26-m4a3-live-snapshot-artifact.md`)
**Basis:** `docs/research/2026-12-25-m4a-comparative-gap-study.md` §5.3 and
§6; `docs/superpowers/specs/2026-12-23-dinoe-design.md` roadmap §8 and M4a2
addendum §30.
**Decisions taken 2026-12-26:** integrity first without authentication;
MCP uses chunked transfer rather than raising the 32 MiB JSON-RPC line bound.

## 1. Goal and non-goals

Expose Dinoe's exact machine `snapshot()` / `restore()` / `fork()` as a
portable, versioned, integrity-checked `.dinoesnap` artifact across CLI,
TypeScript/WASM and MCP, without confusing it with filesystem `dinoe snap`
(`DINOEFS` images).

In scope:

- New pure `.dinoesnap` artifact format wrapping the existing core snapshot
  v17 payload, with bounded metadata and SHA-256 integrity.
- Core/store session interoperability, including reading M4a2 raw session
  snapshots for legacy compatibility (rewritten as v1 on next session save;
  export wraps without mutating the stored file; import accepts only v1).
- CLI `dinoe snapshot export|inspect|import|fork|restore`.
- TypeScript `Sandbox.snapshot()` / `Sandbox.restore()` over WASM ABI 11,
  with snapshot/restore validated across native and WASM.
- MCP tools to export a live in-memory session and restore an artifact into
  an ephemeral live MCP session using bounded chunked base64 transfer.
- Deterministic demo/evidence runner, fuzz/Miri/corpus coverage, docs and
  release metadata.

Out of scope (documented as remaining gaps):

- Authenticated envelopes (HMAC, signatures, host keys, key rotation) are a
  separate trust-model design. M4a3 artifacts are **unauthenticated trusted
  blobs**; SHA-256 detects corruption, not tampering by an attacker who can
  rewrite and re-hash the file.
- Snapshots containing live host-mediated network state remain rejected by
  the core encoder/validator.
- No snapshot-format version bump (`SNAPSHOT_VERSION` stays 17), no
  `DINOEFS`/manifest/image-format change, no new syscalls, no x86-64/HVF/KVM,
  no daemon or cross-process store locking.
- No MCP/TS durable attachment to an existing named sandbox session beyond
  existing CLI/store behavior; MCP artifact transfers and restored sessions
  are in-memory and non-durable.

## 2. `.dinoesnap` artifact format (format version 1)

The artifact is a deterministic binary envelope around the exact core
snapshot v17 bytes. No timestamps, hostnames, host paths, tool versions or
source store metadata appear in it; two encodings of the same machine state
are byte-identical.

Layout (all integers little-endian):

| Field | Size | Value/rule |
|---|---:|---|
| magic | 8 | `DINOSNAP` (distinct from raw core snapshot magic `DINOESNP`) |
| format | 2 | `1` |
| flags | 2 | `0`; any nonzero bit is rejected |
| manifest length | 4 | `1..=65536` |
| snapshot length | 8 | `1..=384 MiB` (`MAX_SNAPSHOT_BYTES`, same as M4a2 session cap) |
| manifest | `manifest length` | canonical compact UTF-8 JSON, exact field order |
| payload | `snapshot length` | raw core snapshot v17 blob |
| sha256 | 32 | SHA-256 over all preceding artifact bytes |

Canonical manifest:

```json
{"format":1,"kind":"live-machine","snapshotVersion":17,"snapshotBytes":N}
```

Rules, all fail-closed with typed errors:

- Maximum artifact size is `MAX_SNAPSHOT_BYTES + 64 KiB + 56` bytes; lengths
  are checked with checked arithmetic before slicing/copying/restoring.
- Magic, format, flags, total size (no trailing/short data), manifest length,
  canonical JSON (re-encode and byte-compare; unknown/missing/duplicate
  fields rejected), `format`, `kind`, `snapshotVersion`, `snapshotBytes`,
  inner snapshot magic/version, and the SHA-256 trailer must all validate.
- The payload is restored through `Sandbox::restore`, which applies core
  structural validation (including rejecting non-snapshotable network state).
- `Sandbox::snapshot()` / `Sandbox::restore()` keep their raw v17 contract.
  Portable APIs always speak the artifact wrapper.
- Format version is independent of snapshot version. Unknown format versions
  are rejected explicitly; snapshot-version changes are reported separately.

### 2.1 Shared implementation

Add a pure, host-I/O-free, `#![forbid(unsafe_code)]` crate `dinoe-artifact`
depending only on `dinoe-core`, `serde`, `serde_json`, `sha2`, `thiserror`.
It exposes constants, `ArtifactManifest`/`ArtifactInfo`, `encode(&Sandbox)`,
`inspect(&[u8])` (envelope/integrity validation), `validate(&[u8])` (full
restore validation), and `restore(&[u8]) -> Sandbox`. CLI, control store,
MCP and WASM all use this single implementation.

Core exposes two read-only pieces of machine metadata needed by consumers:
- `Sandbox::step_limit()` for CLI restore budget and TS/WASM restored runtime.
- The restored init process's credential summary for deriving store manifest
  defaults (`uid`, `gid`, sorted supplementary groups) when importing a live
  artifact into a named sandbox. `seed` in the new manifest uses
  `DEFAULT_SEED`; the artifact's live machine state (including current
  credentials and RNG stream) is authoritative while the session exists.

## 3. Store session compatibility

`<store>/sandboxes/<name>/session.dinoesnap` becomes a portable artifact file
for newly saved sessions (`save_session` encodes an artifact around the live
sandbox, bounded by `MAX_ARTIFACT_BYTES`). Reading accepts both:

- v1 artifact bytes (preferred), and
- legacy M4a2 raw core snapshot v17 bytes for read compatibility (resume/
  doctor/export/fork). Only the next `save_session` rewrites the stored
  `session.dinoesnap` as v1; `snapshot export` returns a v1 wrapper for a legacy
  file without mutating it, `snapshot fork` creates a v1 destination without
  modifying the source file, and `snapshot import` accepts only v1 artifacts
  (legacy raw v17 import is rejected as invalid).

`resume_session`, `doctor` session checks, `export_live` and `fork_live` use one
validated loader. `finish_session` validates/encodes the passed sandbox's
filesystem image into `fs.dinoefs`, removes the detached session marker and
renames the image into place; store `import_live` validates artifacts via
`dinoe_artifact::restore` directly (then rejects non-tty for durable import).
Invalid/truncated/foreign session files keep returning the existing corrupt-store
diagnostics and still block `exec`/`snap`/current-FS `fork`. The public `MAX_SESSION_SNAPSHOT_BYTES`
(raw payload cap) remains 384 MiB; new artifact storage adds only the bounded
envelope overhead. TS `LocalSandboxStore` guard behavior is unchanged.

Store import/fork operations derive a manifest with init-process identity and
default seed, reject non-tty artifacts for durable store import (named
`shell` sessions require a host-attached terminal), validate everything,
and commit with the existing temp-directory + rename transaction pattern.
Source sessions and existing destinations are never modified on failure.

## 4. CLI contract

`dinoe snapshot` is a new top-level group; help/docs distinguish it from
filesystem `dinoe snap NAME SNAPSHOT`.

| Command | Behavior |
|---|---|
| `dinoe snapshot export NAME FILE [--force] [--json]` | Read and validate named sandbox's detached live session, then write a portable artifact atomically to `FILE`. Fails with a hint when no detached session exists. Refuses an existing destination unless `--force`. Human success is quiet; `--json` emits deterministic metadata without host paths (`sandbox`, `formatVersion`, `snapshotVersion`, `snapshotBytes`, `artifactBytes`, `sha256`). |
| `dinoe snapshot inspect FILE [--json]` | Read boundedly, validate envelope + full restore, and print/emit manifest and size metadata plus the unauthenticated trust notice. Never writes state. |
| `dinoe snapshot import FILE NAME [--json]` | Validate a tty-attached artifact and create a new named sandbox whose filesystem matches the snapshot and whose live session is stored paused; `dinoe shell NAME` resumes it. Rejects existing `NAME` and non-tty artifacts. |
| `dinoe snapshot fork SOURCE NAME [--json]` | Clone validated detached live session of `SOURCE` into a new named sandbox `NAME` (detached, independent), leaving `SOURCE` paused and untouched. Rejects missing source session or existing `NAME`. |
| `dinoe snapshot restore FILE [--max-steps N] [--json]` | Restore ephemerally without store writes. If the machine has a host-attached tty, drive it via the existing host terminal driver (no detach, scripted input supported; `--json` rejected as with `run --tty --json`). Otherwise run to a stop and emit captured result like `exec/run` (`--json` supported). Default budget is the restored snapshot's stored `step_limit`; `--max-steps` overrides. |

CLI file operations are bounded (`MAX_ARTIFACT_BYTES`), reject non-regular
files where applicable, and write atomically (temp in destination directory,
sync, rename; no-clobber unless `--force`). `snapshot restore` never mutates
the store; `import`/`fork` are the durable paths. Exit codes follow existing
run/exec conventions (guest status, 124 step limit, 1 typed CLI error).

Artifact/session error kinds and hints are explicit: `not_found` for missing
session/sandbox (missing live session includes a `dinoe shell NAME` hint),
`conflict` for existing destinations, `invalid_snapshot` for malformed/
truncated/trailing/foreign/non-tty artifact-file inputs, artifact decode/import/
restore validation failures, and non-tty durable import rejection; corrupt stored
session markers remain `corrupt_store`; `invalid_input` for bad CLI/builder/tty-JSON states,
`limit_exceeded` for bound violations where applicable, and `io`/`not_found` for
host file I/O errors, with concise messages and no host paths in artifact
metadata.

## 5. TypeScript/WASM contract (ABI 11)

WASM ABI bumps 10 → 11 because new no-import imports, explicit export
allowlist, count checks and docs change. Snapshot wire version stays 17.

New C exports (four functions; allowlist becomes 79 functions + memory + two
globals = 82 exports):

- `dinoe_sandbox_snapshot_len(handle) -> i32`: artifact byte length, negative
  error codes on wrong phase/invalid handle/engine failure.
- `dinoe_sandbox_snapshot_copy(handle, dst, cap) -> i32`: copy artifact bytes
  (bounded by `MAX_ARTIFACT_BYTES`); caller allocates exact length.
- `dinoe_sandbox_load_snapshot(handle, ptr, len) -> i32`: valid only on a
  fresh, unmodified builder handle; validates/copies the artifact and turns
  the handle into `Built` with the restored sandbox. Non-fresh-builder and
  decode/restore failures store/overwrite the handle error slot (readable before
  close); precheck rejections (invalid handle/wrong phase/null pointer/oversize)
  return negative codes without writing the slot (prior error untouched), and
  success clears the slot. Invalid data/phase precedence is tested, including
  pointer/null/oversize checks before mutation.
- `dinoe_sandbox_step_limit(handle) -> f64`: restored/stored instruction
  budget for host-side runtime loops, `-1` when unavailable.

TypeScript (`@mavec/dinoe`):

- `Sandbox#snapshot(): Uint8Array` returns a copied `.dinoesnap` artifact
  (throws typed `DinoeError`; live network state makes it fail closed).
- `static async Sandbox.restore(snapshot: Uint8Array | ArrayBuffer):
  Promise<Sandbox>` validates the artifact and returns an independent sandbox
  with the restored tty/status/state and embedded step limit. Invalid,
  truncated, foreign or oversize input throws `DinoeError` with the engine
  message.
- Restored sandboxes support every existing operation (`run`, `runSteps`,
  `fork`, `filesystemImage`, `tty*`, network runtime where state permits);
  `fork()` yields independent branches. `LocalSandboxStore` API is unchanged
  except it interoperates with CLI-written `session.dinoesnap` artifacts.
- Export mirrored constants `SNAPSHOT_ARTIFACT_FORMAT = 1`,
  `SNAPSHOT_VERSION = 17`; docs/examples show cross-host export/restore and
  fork. One-shot `Sandbox.run()` still does not attach tty/expose snapshot.

## 6. MCP contract

MCP stays on dual-era JSON-RPC with the 32 MiB line bound. Add six bounded
tools (10 → 16 total), all using strict argument schemas (`deny_unknown_fields`
and explicit maxima), base64 standard encoding without ambient host paths:

1. `sandbox_session_snapshot_start {sessionId}` — require an existing live
   session with **zero pending queued host input** (otherwise fail with a
   hint to drain input first), encode and snapshot the machine, allocate an
   export transfer, and return `{transferId, totalBytes, chunkBytes,
   formatVersion, snapshotVersion}`.
2. `sandbox_snapshot_export_read {transferId, offset, maxBytes?}` — return
   the next base64 chunk at `offset` (`maxBytes` default/max
   `MAX_TRANSFER_CHUNK_BYTES = 512 KiB`, exact bounds validation), plus
   `{offset, bytes, nextOffset, done}`; remove the transfer when the final
   byte is returned.
3. `sandbox_snapshot_import_start {totalBytes}` — validate
   `1..=MAX_ARTIFACT_BYTES`, reserve total transfer bytes, return
   `{transferId, totalBytes, chunkBytes}` without preallocating the full
   artifact.
4. `sandbox_snapshot_import_write {transferId, offset, data}` — require
   `offset == receivedBytes`, strict base64, decoded chunk
   `1..=MAX_TRANSFER_CHUNK_BYTES`, never exceed declared total; append and
   return `{transferId, receivedBytes, totalBytes}`.
5. `sandbox_snapshot_import_finish {transferId}` — require exact total
   length, validate/restore artifact, reject when four live sessions already
   exist (transfer retained for retry), require a tty-attached artifact (a
   non-tty artifact consumes/removes the transfer and returns a descriptive
   error with a `dinoe snapshot restore` hint without creating a session),
   otherwise create an ephemeral live session (`sandbox: null`) and return
   `{sessionId, sandbox: null, formatVersion, snapshotVersion}`. Invalid
   artifacts likewise consume/remove the transfer and return a descriptive
   error; restored session participates in the existing `MAX_TOOL_SESSIONS = 4`
   limit.
6. `sandbox_snapshot_transfer_abort {transferId}` — remove either an export
   or import transfer and report `{transferId, aborted: true}`.

Transfer bounds: at most 4 active transfers and at most
`MAX_ARTIFACT_BYTES` total reserved bytes (export artifact size plus declared
import totals) per server. Sessions/transfers are in-memory, non-durable
across MCP server restarts. Restored ephemeral sessions require a tty-attached
artifact (non-tty import finish is rejected and consumes the transfer) and work
with `sandbox_session_send`/`resize`/`close`; terminal outcomes simply discard
them. `sandbox_session_close` with `save: true` on a restored/unbound
session fails closed with a clear error (`save:false`/omitted closes).
`session_result_value` keeps `sandbox` as the bound name for existing
sessions and uses `null` for restored sessions. Export never includes
host-queued `pending_input`; the zero-pending precondition makes that loss
impossible.

## 7. Determinism, trust, and documented limits

- **Byte determinism:** identical machine states produce identical artifact
  bytes across native/WASM hosts; restore→re-encode is stable for supported
  fixtures. No host time, hostname, PID, path, locale or host RNG enters the
  envelope or manifest. Guest RNG/clock/timers/credentials/PTY/VM/memory
  state is the existing deterministic v17 snapshot.
- **Cross-host caveats:** snapshot version 17/AArch64 is required; host
  terminal byte arrival/timing, network transports, wall-clock cancellation
  and host CPU timing are outside the machine. Live network requests/sockets
  cannot be exported (core snapshot validation). CPU/timer semantics and
  kernel-machine equivalence remain documented rather than claimed as
  real-Linux checkpoint parity.
- **Trust:** SHA-256 + canonical manifest + core FNV/structural validation
  detect corruption/truncation and reject malformed/noncanonical/unsupported
  artifacts. They do **not** authenticate origin. Help/docs/security docs
  state `.dinoesnap` is a trusted-local artifact and untrusted artifacts
  must not be restored; optional HMAC/signature envelope remains a separate
  design. No secrets are added to the artifact.
- **Bounds/DoS:** raw snapshot cap 384 MiB, manifest cap 64 KiB, bounded
  artifact overhead, strict length arithmetic and no allocation based on
  unvalidated lengths; MCP line bound 32 MiB remains, chunk/transfer/session
  caps above; CLI bounded reads and atomic writes; store transactions roll
  back temp directories; single-writer/no-cross-process-lock limitation
  stays documented.
- **FFI/unsafe:** only `dinoe-wasm` has unsafe; new pointer/phase/error
  checks follow existing precheck-then-copy discipline. Local aarch64 Miri
  passed pointer/phase/error coverage (heavy 1 MiB success roundtrips ignored
  under Miri); CI Miri passed on both x86_64 and aarch64 in delivery run
  `51933113775`. `scripts/check-wasm-abi.py` expects ABI 11 and the exact
  82-export allowlist.

## 8. Verification and delivery plan

Implementation follows the repo's test-first/guardrail workflow:

- **Artifact tests:** deterministic encode/restore roundtrip; stable
  restore→re-encode; exact byte equality for equivalent native/WASM states;
  reject bad magic/format/flags/version, truncated/trailing bytes, length
  overflow, oversize, noncanonical/unknown/missing manifest fields, digest
  mismatch, inner snapshot version mismatch, corrupt payload; state fidelity
  for cwd, credentials, processes/threads, fds, pipes, PTY/termios/readiness,
  timers/virtual clock, RNG, private/shared/file-backed mappings; live network
  state rejected; branch independence after restore/fork.
- **CLI tests:** export/inspect/import/fork/restore happy paths, scripted TTY
  restore, JSON non-tty restore, missing session, non-tty import rejection,
  destination exists/`--force`, atomic failure leaves old destination/store
  unchanged, legacy raw session read compatibility/next-save rewrite, corrupt session doctor behavior,
  conflict guards unchanged, cross-language artifact restore and exact export
  size/version parity.
- **TS tests:** snapshot/restore/tty/fork roundtrips, wrong-phase/null/oversize
  FFI errors, corrupted artifacts, restored `run`/`runSteps`/tty/network
  rejection, snapshot copy lifetime after `close()`, cross-language
  CLI↔SDK artifacts, existing store guard compatibility, static typecheck.
- **MCP tests:** tools list/schema count 16, chunked export→import parity,
  exact chunk boundaries/offsets, abort, pending-input rejection, invalid
  artifact cleanup, transfer/session/byte caps, restored session send/resize/
  close/save rejection, bound session behavior unchanged, invalid-params
  precedence, updated MCP fuzz seed.
- **Fuzz/audit/Miri:** extend `snapshot` fuzz target with artifact
  inspect/validate/restore mode and valid/malformed artifact seeds; add
  artifact malformed corpus tests; Miri runs new WASM FFI tests.
- **Evidence:** clean-tree `bench/run_m4a3_live_snapshot.py` (plus validator
  tests) records release CLI/WASM hashes, ABI 11/82-export check, artifact
  sizes and export/restore/fork timings, pause/fork/restore deterministic
  output demo, CLI/TS/MCP cross-restore parity, and corrupt/foreign
  rejection. Only measured values are claimed in docs.
- **Versions/compat:** workspace and SDK `0.20.0`; snapshot v17, DINOEFS v3,
  sandbox manifest 2, image manifest/index 1, syscalls 131 unchanged; WASM
  ABI 11 / 82 exports. Update README, design §31 addendum, research note,
  plan ledger, security docs, TS README, agent quickstart/llms.txt/skill,
  bench/fuzz docs as applicable.
- **Gates before delivery:** fmt, clippy native/wasm/fuzz with `-D warnings`,
  cargo-deny root+fuzz, MSRV 1.87, full workspace tests, Bun tests, Python
  bench validator tests, Miri both platforms, fuzz smoke, ABI/unsafe/sha2
  scripts, release/raw evidence on clean tree, fresh read-only review rounds
  with all actionable findings fixed, green CI and `HEAD == origin/main`
  (delivered via merge `dd26410` and green run `51933113775`).
