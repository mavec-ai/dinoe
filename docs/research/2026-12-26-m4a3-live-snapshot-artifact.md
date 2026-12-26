# M4a3 research record — live `.dinoesnap` artifacts across CLI, WASM and MCP

**Status:** delivered in workspace/SDK **0.20.0**; branch
`m4a3-live-snapshot-artifact` merged to `main` as merge commit
`dd264104831a7faa140257ebfa8591b6fecfe5e2` (branch tip `0884cfe`). Clean-tree
measured evidence and the full local gate matrix are recorded below
(2026-12-26). Reviews are closed: fresh branch reviews A/B, final whole-branch
review (no Critical/Important; four minor pre-push fixes) and scoped re-review
PASS on `a1ae6ce..9652421` (§3.5). GitHub Actions delivery run `51933113775`
succeeded on `dd26410` across all jobs including x86_64+aarch64 Miri (§3.6);
the docs-only follow-up CI is verified green before final delivery.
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
the source stored file untouched. `resume_session`, `doctor` session checks,
`export_live` and `fork_live` share one validated loader; `finish_session`
validates/encodes the passed sandbox's filesystem image into `fs.dinoefs`,
removes the detached session marker and renames the image into place; store
`import_live` validates the artifact via `dinoe_artifact::restore` directly
(then rejects non-tty for durable import). Corrupt/truncated/foreign files remain
`corrupt_store` diagnostics and block `exec`/`snap`/current-FS `fork`. The raw snapshot payload cap stays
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
Malformed/truncated/foreign/non-tty artifact-file inputs and artifact decode/
import/restore validation failures map to typed `invalid_snapshot` with
trusted-local warnings; corrupt stored session markers remain `corrupt_store`;
missing sessions map to `not_found` and existing destinations to `conflict`.

### 2.4 WASM ABI 11 and TypeScript SDK

WASM ABI bumps **10 → 11** (snapshot wire stays v17) with **0 imports** and
**82 exports = 79 functions + memory + 2 globals**:

- `dinoe_sandbox_snapshot_len(handle) -> i32`
- `dinoe_sandbox_snapshot_copy(handle, dst, cap) -> i32`
- `dinoe_sandbox_load_snapshot(handle, ptr, len) -> i32`
- `dinoe_sandbox_step_limit(handle) -> f64`

New exports follow precheck-then-copy discipline: invalid handle, wrong phase,
non-fresh builder, null pointer, oversize input and encode/decode failures
return typed negative codes. Precheck rejections (invalid handle, wrong phase,
null pointer, oversize input) do not write the handle error slot and leave any
prior slot error untouched; non-fresh-builder rejection, encode failures and
decode/restore failures store/overwrite the descriptive error slot; successful
snapshot/load calls clear the slot. Documented precedence is covered by WASM
audit tests and locally by aarch64 Miri
(pointer/phase/error paths; heavy 1 MiB success roundtrips are ignored under
Miri; local result 11 passed, 0 failed, 2 ignored of 13); x86_64+aarch64 CI
Miri passed in delivery run `51933113775` (§3.6).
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
  than 4 live sessions (else transfer retained); validates/restores a
  tty-attached artifact into an ephemeral unbound session (`sandbox: null`);
  non-tty or invalid artifacts consume the transfer and return a descriptive
  error (non-tty hint: use `dinoe snapshot restore`), without creating a session.
- `sandbox_snapshot_transfer_abort {transferId}` — removes either transfer type
  and reports `{transferId, aborted: true}`.

Limits: max 4 active transfers (`MAX_TOOL_TRANSFERS`), max 4 live sessions
(`MAX_TOOL_SESSIONS`), raw chunks max `MAX_TRANSFER_CHUNK_BYTES = 512 KiB`,
reserved bytes (export sizes + import declared totals) max `MAX_ARTIFACT_BYTES`,
strict argument schemas with unknown fields rejected, all sessions/transfers
in-memory/non-durable across server restarts. Restored sessions require a
tty-attached artifact (non-tty import finish is rejected and consumes the
transfer) and work with `session_send`/`resize`/`close`; terminal outcomes discard
them; `close {save:true}` on a restored/unbound session fails closed (`save:false`
closes); bound-session behavior unchanged. Export never silently drops queued
input because zero pending input is required.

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
- Store tests: session wrapper roundtrip, legacy raw v17 read compatibility/
  next-save rewrite, legacy export non-mutation of the stored file, export/
  import/fork, tty/non-tty rejection, transactional failure behavior, corrupt
  markers/doctor.
- CLI tests: export/inspect/import/fork/restore happy paths, JSON fields/
  trust notice, `--force`/conflict, corrupt/truncated/foreign artifact files,
  missing session hints, scripted tty restore, non-tty JSON restore and
  `--max-steps`, legacy raw v17 session resume/doctor/next-save rewrap via shell
  detach (the CLI test does not test cross-language parity or legacy-export
  non-mutation).
- WASM/TS tests: ABI 11 counts, pointer/phase/null/oversize/error precedence,
  snapshot/restore roundtrip, tty/fork/non-tty parity, live-network rejection,
  corrupted/foreign inputs, `LocalSandboxStore` compatibility; cross-language
  CLI artifact restore/re-encode/import/restore parity is covered by
  `sdk/typescript/test/snapshot.test.ts` (when the CLI binary is present) and the
  clean-tree evidence runner (`bench/run_m4a3_live_snapshot.py`).
- MCP tests: 16-tool list/schema count, chunked export/import parity, exact
  offsets/chunk bounds, `done` auto-release, abort, pending-input block,
  invalid-artifact cleanup, non-tty artifact import rejection consuming the
  transfer without inserting a session, transfer/session/reserved-byte caps,
  restored session save:true rejection and lifecycle.
- Audit/fuzz/Miri: malformed artifact corpus, fuzz snapshot mode 2 with
  `artifact_hello.snapshot` seed and MCP `snapshot_transfer.jsonl` seed; local
  aarch64 Miri passed pointer/phase/error coverage for the new WASM FFI tests
  (**11 passed, 0 failed, 2 ignored of 13**; heavy success roundtrips ignored
  under Miri). Local fuzz smoke passed **8/8 targets** (`FUZZ_RUNS=16`);
  x86_64+aarch64 CI Miri passed in delivery run `51933113775` (§3.6).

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
`docs: document M4a3 live snapshot artifacts and prepare 0.20.0` (`c2258af`)
plus its review-fix follow-up `docs: correct M4a3 review findings` (`ebfe861`).
The Task 8 quick-gate counts above were superseded by the full local gate matrix
and clean-tree evidence recorded below. Fresh reviews A/B and the final
whole-branch review and scoped re-review PASS are recorded in §3.5 (reviews
closed); delivery/CI closure is recorded in §3.6.

### 3.4 Clean-tree measured evidence and local gate matrix (Task 9 local phase)

Measured on 2026-12-26 from a clean tree at
`1a17531003d0f5ddb8415932859304ac2ae4281c` (raw evidence commit `d882029`;
raw JSON records `git_dirty:false`, `timestamp_utc:2026-12-26T03:45:21Z`), host
macOS-27.3.1-arm64 (Apple M3, aarch64). This refreshes the evidence after the
final whole-branch review fixes (`1a17531`: MCP close description, WASM
error-slot wording, quickstart wording and review-closure records) and supersedes
earlier raw values. Timings are single-host wall-clock measurements, not portable
performance claims; local Miri evidence is arm64-only while CI Miri passed on
both x86_64 and aarch64 in delivery run `51933113775` (§3.6).

- **Raw evidence:** `bench/results/raw/m4a3_live_snapshot.json` (15,150 bytes,
  sha256 `411ecf0162c75bdb70b663f8de9136842706c1a2990c0d9bd5d8a3eac079d4cd`)
  validated by `python3 -m unittest bench/test_m4a3.py -v` (**6 tests pass**);
  all 8 checks true: `artifactFormatValid`, `cliWasmByteEqual`,
  `cliWasmTtyParity`, `forkIndependent`, `mcpParity`, `invalidRejected`,
  `noHostPaths`, `abiSurface`.
- **Release artifacts:** CLI `dinoe 0.20.0` **6,735,904 bytes**, sha256
  `efb514f96725321f9a18217ef8d11bb773eeded514a7d72283def4b07a59df1b`;
  release WASM **2,149,076 bytes**, sha256
  `c8a6f04e82a84bd86257bb2117e3ca27f8d9939140ead30ae6c62851c3bf9c24` (**0 imports,
  82 exports = 79 functions + memory + 2 globals**, ABI 11); embedded
  `sdk/typescript/src/wasm.generated.ts` (2,865,652 bytes, sha256
  `11d059b9ba2c7f922ddd6f0dc34f4277052ce84cc1e2ffd1cbf02261ab61488e`) and
  `sdk/typescript/dinoe_wasm.wasm` both match the release module bytes/sha256
  (`matches_release:true`).
- **Artifact and CLI workflow:** `.dinoesnap` **1,076,257 bytes** (format 1,
  kind `live-machine`, snapshot v17; snapshot payload 1,076,122 bytes, manifest
  79 bytes), sha256 `71f6c846a7e60202709d2926e911ba35d518c220f5a5d60c7bb3068be5f4f89a`,
  identical to the stored `session.dinoesnap`. CLI create 17.1997 ms; shell
  detach 10.7471 ms; export median 18.3007 ms (runs 18.376/17.3073/18.3007);
  inspect median 6.8761 ms (7.2511/6.8761/6.7998, `authenticated:false`); tty
  restore median 6.7756 ms (6.8772/6.7756/6.7309) with identical
  `ts-ok\r\nline:ts-ok\r\n> ` output; import 17.6396 ms (sandbox count 2);
  fork 24.2445 ms (sandbox count 3, source unchanged);
  corrupt/foreign inspect exit 1 `invalid_snapshot` with
  `artifact SHA-256 integrity check failed` / `artifact magic must be DINOSNAP`.
- **TS/WASM parity:** restore median 6.4173 ms (8.7326/6.4173/5.4434),
  snapshot median 11.4905 ms (16.5667/11.4905/11.2845), byte-equal to the CLI
  artifact (`71f6c846…`, 1,076,257 bytes); fork baseline byte-equal, branches
  independent (0.0571 ms median over 2 runs); after tty input `ts-ok\n`, TS
  final artifact 1,076,257 bytes sha256
  `ecdd330b7524248ed68aba7e8f8e30963ddea2c76a9b66e8d52bf55ec83819b6`,
  CLI re-import/re-export byte-equal (import 16.0802 ms, export 18.0902 ms).
  Non-tty `echo.elf` artifact 1,060,166 bytes (snapshot 1,060,031, manifest 79),
  sha256 `a17fb504a570ef24d171f35903b214aa50a24468971b247835414bd17e23a58c`,
  restore/re-snapshot byte-equal, `stdout:"echo:hello\n"`, CLI JSON restore
  median 6.8197 ms (7.6506/6.8197/6.7788), deterministic 44 steps, status
  `exited`, exit 0, no unsupported syscalls.
- **MCP parity:** 16 tools; chunked import of the 1,076,257-byte artifact in
  524,288-byte chunks = 3 chunks, total 1,076,257 bytes, median 8.8235 ms
  (9.5019/8.8235/8.7783), format 1/snapshot v17, `sandbox:null`; restored
  session `mcp-ok\nexit\n` exited 0 with 29 output bytes, median 0.047 ms
  (0.0995/0.047/0.0402); abort reports released with
  `unknown transfer "t4"`; invalid artifact import finish returns `isError:true`
  `invalid snapshot artifact: artifact magic must be DINOSNAP` and consumes the
  transfer (`unknown transfer "t5"`).
- **Local gate matrix (all PASS):**
  `scripts/check-wasm-abi.py` 0 imports/82 exports (79 functions + memory + 2
  globals), ABI 11; `check-unsafe-policy.sh` and `check-fuzz-sha2-soft.py`
  clean (1 fingerprint); workspace + fuzz `cargo fmt --check`; workspace,
  wasm32 and fuzz `cargo clippy -D warnings`; `cargo +1.87.0 check --workspace
  --all-targets --locked`; `cargo test --workspace --locked` **639 passed, 0
  failed, 0 ignored** across 84 test-result suites (72 test binaries + 12
  doc-test suites; the previously noted host-network UDP flake did not recur
  and no reruns were needed); Bun 1.3.14 `typecheck` clean and `bun test`
  **110 passed / 6 files** (9,501 `expect()` calls, 2.58 s); Python unittest
  **46 passed** (`test_gap_probes` 28, `test_m4a1_dx` 8, `test_m4a2` 4,
  `test_m4a3` validator 6, 0.072 s); `cargo deny`
  root and fuzz **advisories/bans/licenses/sources ok**; local aarch64 Miri
  (`cargo +nightly-2026-07-02 miri test --locked -p dinoe-wasm --lib`)
  **11 passed, 0 failed, 2 ignored** of 13 (test harness reported 95.97 s; the
  two ignored 1 MiB success roundtrips remain covered natively); fuzz smoke
  `FUZZ_RUNS=16` **8/8 targets** (`elf`, `cpu`, `network`, `snapshot`,
  `fsimage`, `oci_layer`, `mcp`, `sandbox`), 16 executed units per target =
  128, no crash artifacts.
- **Delivery:** branch merged to `main` as `dd26410` (branch tip `0884cfe`);
  GitHub Actions delivery run `51933113775` succeeded across all jobs including
  x86_64+aarch64 Miri; see §3.6.

### 3.5 Fresh reviews and final whole-branch review

- Fresh branch review A: clean.
- Fresh branch review B: one Important functional gap (MCP snapshot import
  accepted non-tty artifacts, creating unusable sessions) plus docs-truth
  minors; fixed in `3228c1d` with a non-tty import regression test and doc
  corrections, then full gates and clean-tree evidence refreshed (`e7198a9`) and
  measured docs updated (`a1ae6ce`).
- Task 9 local-phase review fix round: stale "clean-tree evidence pending"
  wording and plan wording corrected in `b671b62`.
- Final whole-branch review: no Critical/Important findings; four minor pre-push
  fixes applied in final code commit `1a17531` — accurate WASM error-slot
  wording, quickstart wording deduplication, `sandbox_session_close` tool
  description documenting restored-session `save:true` rejection, and this
  review-closure record. Full gates and clean-tree evidence were rerun after
  these fixes: refreshed raw evidence commit `d882029`
  (`bench/results/raw/m4a3_live_snapshot.json`, `git_head "1a17531"`,
  `timestamp_utc "2026-12-26T03:45:21Z"`, all 8 checks true) and measured docs
  commit `9652421`.
- Scoped re-review: **PASS on `a1ae6ce..9652421`**; reviews are closed.
- Delivery/CI closure: branch merged to `main` as `dd26410` and delivery run
  `51933113775` succeeded; see §3.6.

### 3.6 Delivery and CI closure

- Branch `m4a3-live-snapshot-artifact` (tip `0884cfe`) merged to `main` as merge
  commit `dd264104831a7faa140257ebfa8591b6fecfe5e2`.
- GitHub Actions delivery run `51933113775`
  (https://github.com/mavec-ai/dinoe/actions/runs/51933113775) on head
  `dd264104831a7faa140257ebfa8591b6fecfe5e2`: created
  `2026-12-26T10:13:33Z`, completed **success** `2026-12-26T10:18:47Z`.
- Jobs all succeeded: `msrv` (`10:14:47Z`), `rust-and-sdk` (`10:18:46Z`),
  `dependency-policy` (`10:13:57Z`), `miri (ubuntu-latest)` x86_64
  (`10:15:42Z`), `miri (ubuntu-24.04-arm)` aarch64 (`10:16:02Z`), `fuzz-smoke`
  (`10:15:29Z`).
- Evidence relationship unchanged: raw evidence `git_head 1a17531`, timestamp
  `2026-12-26T03:45:21Z`, evidence commit `d882029`, measured docs commits
  `9652421`/`203cb2d`/`0884cfe`; branch tip `0884cfe`; merge commit `dd26410`.
- This docs-only closure follow-up is verified green by its docs-only CI and
  final `HEAD == origin/main`/clean-tree state after that push before final
  delivery.
