# M4a3 Live `.dinoesnap` Artifact Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver versioned, integrity-checked live `.dinoesnap` artifacts end-to-end across core/store, CLI, TypeScript/WASM ABI 11 and chunked MCP transfer, with deterministic restore/fork evidence.

**Architecture:** A new pure `dinoe-artifact` crate wraps core snapshot v17 bytes in a canonical binary envelope + JSON manifest + SHA-256 trailer. The store reuses it for `session.dinoesnap` (accepting legacy raw v17 during migration), CLI exposes `dinoe snapshot ...`, WASM/TS expose `Sandbox.snapshot()/Sandbox.restore()` plus four FFI exports, and MCP streams artifacts through bounded 512 KiB base64 chunks with ephemeral restored sessions.

**Tech Stack:** Rust 2024 workspace (MSRV 1.87, `#![forbid(unsafe_code)]` outside `dinoe-wasm`), serde/postcard/serde_json/sha2, existing clap/rustix CLI, WASM C ABI, TypeScript/Bun SDK, stdio MCP JSON-RPC, libFuzzer/Miri/cargo-deny.

**Spec:** `docs/superpowers/specs/2026-12-26-m4a3-live-snapshot-artifact.md`

**Status:** delivered; branch `m4a3-live-snapshot-artifact` merged to `main` as merge commit `dd264104831a7faa140257ebfa8591b6fecfe5e2` (branch tip `0884cfe`); local gates and clean-tree measured evidence recorded (workspace/SDK **0.20.0**, clean tree at `1a17531`, evidence commit `d882029`); reviews closed (fresh A/B, final whole-branch, scoped re-review PASS on `a1ae6ce..9652421`); GitHub Actions delivery run `51933113775` green on `dd26410`; docs-only follow-up CI verified green before final delivery

**Delivery ledger:**

| Task | Implementation commit(s) | State |
|---|---|---|
| 1. Pure `dinoe-artifact` codec | `e9bb427` | implemented and locally tested |
| 2. Core getters + store live artifacts/legacy migration | `ea3466d` | implemented and locally tested |
| 3. CLI `dinoe snapshot` commands | `2979d3e` | implemented and locally tested |
| 4. WASM ABI 11 + TypeScript snapshot/restore | `633e770` | implemented and locally tested |
| 5. MCP chunked snapshot transfer tools | `6e466ae` | implemented and locally tested |
| 6. Fuzz/audit seeds + Miri coverage | `97128e4`, `98d63a1` | implemented and locally tested |
| 7. M4a3 evidence runner + validator tests | `7a2ac8d`, `2468421` | implemented; validator unit tests pass; clean-tree runner evidence recorded in Task 9 |
| 8. Release 0.20.0 metadata/docs/spec/security/ledger | `c2258af`, `ebfe861` | implemented; quick gates recorded below; superseded by Task 9 local gates/evidence |
| 9. Full gates, clean-tree evidence, fresh reviews, CI closure | `8b4fac7`, `b671b62`, `3228c1d`, `e7198a9`, `a1ae6ce`, `1a17531`, `d882029`, `9652421`, `203cb2d`, `0884cfe`, merge `dd26410` | **delivered** — fresh A/B, final whole-branch review and scoped re-review PASS on `a1ae6ce..9652421`; full gates PASS and clean-tree raw evidence recorded at `bench/results/raw/m4a3_live_snapshot.json`; branch merged to `main` as `dd26410` (branch tip `0884cfe`) and GitHub Actions delivery run `51933113775` succeeded across `msrv`, `rust-and-sdk`, `dependency-policy`, `miri` x86_64+aarch64 and `fuzz-smoke`; docs-only follow-up CI verified green before final delivery |

**Task 8 quick gates:** PASS — `cargo fmt --all -- --check` and fuzz-workspace
fmt; `cargo clippy --workspace --all-targets --locked -- -D warnings`;
`cargo test --workspace --locked` (638 passed, 0 failed, 0 ignored);
`(cd sdk/typescript && bun run typecheck && bun test)` (110 passed / 6 files);
`python3 -m unittest bench/test_m4a3.py -v` (6 passed). Full gate matrix and
clean-tree measured evidence were run/recorded on a clean tree in the Task 9
local phase (below); fresh reviews A/B and the final whole-branch review
completed with four minor fixes and scoped re-review PASS on
`a1ae6ce..9652421` (reviews closed); delivery closed on merge commit `dd26410`
with green CI run `51933113775`.

**Task 9 local phase measured evidence (2026-12-26, clean tree at
`1a17531003d0f5ddb8415932859304ac2ae4281c`, evidence commit `d882029`, macOS
27.3.1 arm64 Apple M3; refreshed after final review fixes):** raw
`bench/results/raw/m4a3_live_snapshot.json` (15,150 bytes sha256
`411ecf0162c75bdb70b663f8de9136842706c1a2990c0d9bd5d8a3eac079d4cd`;
`git_dirty:false`, `timestamp_utc:2026-12-26T03:45:21Z`, all 8 checks true;
validator 6/6) records release CLI `dinoe 0.20.0` **6,735,904 bytes** sha256
`efb514f96725321f9a18217ef8d11bb773eeded514a7d72283def4b07a59df1b`, release WASM
**2,149,076 bytes** sha256
`c8a6f04e82a84bd86257bb2117e3ca27f8d9939140ead30ae6c62851c3bf9c24` (ABI 11, 0
imports, 82 exports = 79 functions + memory + 2 globals; embedded TS
`wasm.generated.ts` 2,865,652 bytes sha256 `11d059b9…` matches release bytes),
and `.dinoesnap` **1,076,257 bytes** sha256 `71f6c846…` (format 1, snapshot v17;
1,076,122 payload + 79 manifest) identical in stored session; CLI export/inspect/
tty-restore medians 18.3007/6.8761/6.7756 ms, import 17.6396 ms, fork 24.2445 ms
(source unchanged); TS restore/snapshot medians 6.4173/11.4905 ms byte-equal to CLI
artifact; TS post-input artifact 1,076,257 bytes sha256 `ecdd330b…` CLI
re-import/re-export byte-equal; non-tty echo artifact 1,060,166 bytes sha256
`a17fb504…` with deterministic 44-step CLI restore (median 6.8197 ms); MCP 16
tools, 3×524,288-byte chunks for 1,076,257 bytes (median 8.8235 ms), restored
session 0.047 ms, abort/invalid-finish rejections verified (non-tty import
rejection covered by the MCP snapshot regression test). Final whole-branch review
fix commit `1a17531` added the accurate MCP close description, WASM error-slot
wording and review-closure records; earlier fix wave `3228c1d` added MCP non-tty
snapshot import rejection with transfer consumption and docs truth fixes. Local
gates all PASS: workspace **639 passed / 0 failed / 0 ignored** across 84
test-result suites (72 test binaries + 12 doc-test suites; baseline UDP flake
absent, no reruns), Bun typecheck + **110 passed / 6 files** (9,501 `expect()`
calls, 2.58 s), Python **46 passed** (test_gap_probes 28, test_m4a1_dx 8, test_m4a2 4, test_m4a3 validator 6; 0.072 s),
fmt/clippy workspace+wasm+fuzz/MSRV 1.87/deny root+fuzz/ABI/unsafe/sha2-soft
clean, local aarch64 Miri **11 passed, 0 failed, 2 ignored of 13** (harness
95.97 s; heavy 1 MiB roundtrips ignored under Miri), fuzz smoke **8/8 targets**
(`FUZZ_RUNS=16`, 16 executed units each = 128, no crash artifacts). Timings are
single-host measurements; reviews closed (fresh A/B, final whole-branch review
with four minor fixes, scoped re-review PASS on `a1ae6ce..9652421`); delivery
closed on merge commit `dd264104831a7faa140257ebfa8591b6fecfe5e2` (branch tip
`0884cfe`) with green GitHub Actions run `51933113775` (see Steps 6–7).

## Global Constraints

- Clean-room Apache-2.0 only: no copied gVisor/nixvm/microsandbox/unkernel source, no third-party/GPL binaries or rootfs committed; use the existing own `guest/fixtures/*.elf` fixtures.
- `.dinoesnap` format version **1**, snapshot wire version **17 unchanged**; raw session artifacts max **384 MiB** (`384 * 1024 * 1024`), manifest max **64 KiB**, artifact max `384 MiB + 24 + 65536 + 32`; layout `DINOSNAP` magic, `u16` format, `u16` flags(0), `u32` manifest len, `u64` snapshot len, manifest, payload, 32-byte SHA-256 trailer.
- Artifacts are **unauthenticated trusted-local blobs**: SHA-256 detects corruption only; no HMAC/signature/key management; reject live host-mediated network state via core validation; no host paths/timestamps/OS in artifacts.
- `DINOEFS` **v3**, sandbox manifest **v2**, image manifest/index **v1**, **131** syscalls unchanged; workspace/SDK **0.20.0**; WASM ABI **11**, 0 imports, **82 exports = 79 functions + memory + 2 globals**.
- MCP JSON-RPC line bound stays **32 MiB**; chunk transfer raw max **512 KiB**, max **4** active transfers, max **4** live sessions, reserved transfer bytes max `MAX_ARTIFACT_BYTES`.
- Only `dinoe-wasm` may contain `unsafe`; preserve MSRV 1.87, soft sha2 backend config, `cargo-deny` root+fuzz, Miri x86_64+aarch64, fuzz smoke, ABI/unsafe scripts.
- Stores/sessions/transfers remain single-writer in-memory/on-disk with no cross-process lock; MCP sessions/transfers are non-durable.
- Docs only claim measured evidence; record clean-tree raw evidence, fresh read-only review rounds, green CI, clean tree and `HEAD == origin/main`.

## Review Focus

1. **Malformed/oversize artifacts:** truncated, trailing, bad magic/format/flags, length overflow, noncanonical/unknown manifest fields, digest mismatch and >max lengths must fail closed with typed errors and no oversized allocation or panic.
2. **Store migration and atomicity:** legacy raw v17 `session.dinoesnap` must resume/export/doctor; corrupt markers stay corrupt; failed import/fork must not create partial sandboxes or mutate source/destination.
3. **Cross-host state parity:** CLI artifact restored and immediately re-snapshotted by TS/WASM must be byte-identical and preserve PTY/credentials/timers/fds/cwd; non-tty and tty paths both covered.
4. **MCP transfer/session boundaries:** pending input blocks snapshot export; chunk offsets/lengths/done auto-release/abort are exact; restored session rejects `save:true`; session/transfer/reserved-byte caps fail closed.
5. **FFI safety/phase precedence:** null pointers, wrong phase, non-fresh builder, oversize input, stale errors and successful roundtrip behave deterministically and pass Miri.

---

### Task 1: Pure `dinoe-artifact` codec

**Files:**
- Create: `crates/dinoe-artifact/Cargo.toml`
- Create: `crates/dinoe-artifact/src/lib.rs`
- Create: `crates/dinoe-artifact/tests/artifact_contract.rs`
- Modify: `Cargo.toml` (add workspace member + `dinoe-artifact` workspace dep, version `0.19.0` until Task 8)
- Modify: `Cargo.lock` (generated by cargo)

**Interfaces:**
- Consumes: `dinoe_core::{Sandbox, Error, SNAPSHOT_MAGIC, SNAPSHOT_VERSION}`.
- Produces:
```rust
pub const ARTIFACT_MAGIC: &[u8; 8] = b"DINOSNAP";
pub const ARTIFACT_FORMAT_VERSION: u16 = 1;
pub const MAX_MANIFEST_BYTES: usize = 64 * 1024;
pub const MAX_SNAPSHOT_BYTES: usize = 384 * 1024 * 1024;
pub const ARTIFACT_OVERHEAD_BYTES: usize = 24 + MAX_MANIFEST_BYTES + 32;
pub const MAX_ARTIFACT_BYTES: usize = MAX_SNAPSHOT_BYTES + ARTIFACT_OVERHEAD_BYTES;
pub enum ArtifactKind { LiveMachine } // serde kebab-case -> "live-machine"
pub struct ArtifactManifest { pub format: u16, pub kind: ArtifactKind, pub snapshot_version: u16, pub snapshot_bytes: u64 }
pub struct ArtifactInfo { pub manifest: ArtifactManifest, pub artifact_bytes: usize, pub sha256: [u8; 32] }
pub enum ArtifactError { TooLarge, Truncated, TrailingBytes, BadMagic, UnsupportedFormat(u16), UnsupportedFlags(u16), InvalidManifestLength(u32), InvalidManifest(String), InvalidSnapshotLength(u64), Integrity, SnapshotVersion { found: u16, expected: u16 }, Snapshot(#[from] dinoe_core::Error) }
pub fn encode(sandbox: &Sandbox) -> Result<Vec<u8>, ArtifactError>;
pub fn inspect(bytes: &[u8]) -> Result<ArtifactInfo, ArtifactError>;
pub fn validate(bytes: &[u8]) -> Result<ArtifactInfo, ArtifactError>;
pub fn restore(bytes: &[u8]) -> Result<Sandbox, ArtifactError>;
```

- [ ] **Step 1: Write failing contract tests** in `crates/dinoe-artifact/tests/artifact_contract.rs` using `guest/fixtures/echo.elf`, `netwait.elf`, `ptytool.elf` via `Path::new(env!("CARGO_MANIFEST_DIR")).join("../../guest/fixtures")`:
```rust
#[test]
fn artifact_roundtrip_is_deterministic_and_restores_state() {
    // Build echo sandbox with stdin "hello\n", snapshot, restore, re-encode,
    // run both and assert identical stdout/status; assert bytes.ends_with(sha256(&bytes[..len-32])).
    // Assert manifest fields: format=1, kind=LiveMachine, snapshot_version=17, snapshot_bytes=payload len.
}
#[test]
fn inspect_and_validate_accept_canonical_artifact_and_reject_bad_envelope() {
    // Mutate valid bytes: magic, format=2, flags=1, manifest_len=0/>64KiB,
    // snapshot_len=0/>MAX_SNAPSHOT_BYTES, truncate prefix, append byte,
    // flip trailer/manifest/payload byte; assert specific ArtifactError variants.
}
#[test]
fn noncanonical_or_mismatched_manifest_is_rejected() {
    // Re-serialize manifest with whitespace/wrong field order/unknown field/extra bytes,
    // recompute SHA-256 trailer; assert InvalidManifest;
    // change snapshotVersion or snapshotBytes in manifest and recompute trailer;
    // assert SnapshotVersion/InvalidManifest; replace payload with raw non-v17 header;
    // assert SnapshotVersion/Snapshot.
}
#[test]
fn snapshot_constants_and_live_network_state_are_enforced() {
    assert_eq!(MAX_ARTIFACT_BYTES, 384 * 1024 * 1024 + 65_592);
    // netwait.elf + NetworkPolicy::new().allow_tcp(127.0.0.1:8080) until RunStatus::NetworkWait;
    // encode -> Err(ArtifactError::Snapshot(_)) and message includes "live network".
}
```
Also assert `MAX_ARTIFACT_BYTES == 384 * 1024 * 1024 + 65_592`, and `inspect` rejects a 0-byte/24-byte artifact without panic.

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test --locked -p dinoe-artifact`  
Expected: FAIL — package/crate and functions do not exist.

- [ ] **Step 3: Create crate and implement format**

`crates/dinoe-artifact/Cargo.toml`:
```toml
[package]
name = "dinoe-artifact"
version.workspace = true
edition.workspace = true
rust-version.workspace = true
license.workspace = true
repository.workspace = true
authors.workspace = true
description = "Versioned .dinoesnap live-machine artifact codec."

[dependencies]
dinoe-core = { workspace = true }
serde = { workspace = true }
serde_json = { workspace = true }
sha2 = { workspace = true }
thiserror = { workspace = true }
```
Implementation rules:
- `encode`: call `sandbox.snapshot()`; reject payload `> MAX_SNAPSHOT_BYTES` with `TooLarge`; serialize `ArtifactManifest` with exact field order compact JSON using `serde_json::to_vec`; verify manifest len `<= MAX_MANIFEST_BYTES`; write 24-byte header (`DINOSNAP`, format=1, flags=0, manifest_len LE, payload_len LE), manifest, payload, SHA-256 trailer over all preceding bytes.
- Decoder: check total length `>= 56` and `<= MAX_ARTIFACT_BYTES`; magic/format/flags; `manifest_len` in `1..=MAX_MANIFEST_BYTES`, `snapshot_len` in `1..=MAX_SNAPSHOT_BYTES`, exact total `24 + manifest_len + snapshot_len + 32` (short -> `Truncated`, extra -> `TrailingBytes`); verify SHA-256 of prefix before parsing; parse JSON into `ArtifactManifest` with `deny_unknown_fields`, re-encode and require exact byte equality (`InvalidManifest`); require manifest `format == 1`, `kind == LiveMachine`, `snapshot_version == SNAPSHOT_VERSION`, `snapshot_bytes == snapshot_len`; require payload starts with `SNAPSHOT_MAGIC` and its header version equals manifest/snapshot version. `inspect` performs these envelope checks only; `validate` then calls `restore`; `restore` calls `Sandbox::restore(payload)` mapping `ArtifactError::Snapshot`.
- Manifest JSON exactly: `{"format":1,"kind":"live-machine","snapshotVersion":17,"snapshotBytes":N}`.

- [ ] **Step 4: Run tests and formatting**

Run: `cargo test --locked -p dinoe-artifact && cargo fmt --all -- --check`  
Expected: all `dinoe-artifact` tests PASS, fmt clean.

- [ ] **Step 5: Commit**

```bash
git add Cargo.toml Cargo.lock crates/dinoe-artifact
git commit -m "feat: add versioned dinoesnap artifact codec"
```

---

### Task 2: Core metadata getters and store live-artifact operations/migration

**Files:**
- Modify: `crates/dinoe-kernel/src/lib.rs` (`process_credentials` visibility)
- Modify: `crates/dinoe-core/src/lib.rs` (`step_limit`, `init_credentials`)
- Modify: `crates/dinoe-control/Cargo.toml` (add `dinoe-artifact`)
- Modify: `crates/dinoe-control/src/lib.rs` (constants, errors)
- Modify: `crates/dinoe-control/src/store.rs` (session wrapper/legacy load, export/import/fork)
- Modify: `crates/dinoe-cli/src/error.rs` (map new `ControlError` variants so workspace still compiles)
- Create: `crates/dinoe-control/tests/live_artifact_contract.rs`
- Modify: `crates/dinoe-core/tests/core_contract.rs` (metadata test)

**Interfaces:**
- Consumes: `dinoe_artifact::{encode, restore, ARTIFACT_MAGIC, MAX_ARTIFACT_BYTES, MAX_SNAPSHOT_BYTES}`; existing `fsutil` helpers/transactions.
- Produces:
```rust
// dinoe-kernel
pub fn process_credentials(&self, tgid: u64) -> Option<Credentials>;
// dinoe-core
impl Sandbox {
    pub fn step_limit(&self) -> u64;
    pub fn init_credentials(&self) -> Option<Credentials>; // kernel.process_credentials(GUEST_PID)
}
// dinoe-control
pub const MAX_SESSION_ARTIFACT_BYTES: usize = dinoe_artifact::MAX_ARTIFACT_BYTES;
pub enum ControlError { /* existing + */ NoLiveSession(String), InvalidArtifact(String) }
impl SandboxStore {
    pub fn export_live(&self, name: &str) -> Result<Vec<u8>, ControlError>;
    pub fn import_live(&self, name: &str, artifact: &[u8]) -> Result<SandboxInfo, ControlError>;
    pub fn fork_live(&self, source: &str, name: &str) -> Result<SandboxInfo, ControlError>;
    // existing save_session/resume_session/finish_session signatures unchanged
}
```
Error text: `NoLiveSession` displays `sandbox {0:?} has no detached live session`; `InvalidArtifact` displays `invalid live snapshot artifact: {0}`. CLI mapping (added in this task so the workspace compiles): `NoLiveSession` -> `not_found` with `dinoe shell NAME` hint; `InvalidArtifact` -> `invalid_snapshot` with trusted-local hint (Task 3 reuses the mapping).

- [ ] **Step 1: Write failing tests**
  - Core test in `crates/dinoe-core/tests/core_contract.rs`:
```rust
#[test]
fn sandbox_exposes_snapshot_step_limit_and_init_credentials() {
    let sb = Sandbox::builder().program(echo_fixture()).max_steps(123_456)
        .uid(7).gid(8).groups([10, 9]).build().unwrap();
    assert_eq!(sb.step_limit(), 123_456);
    let creds = sb.init_credentials().unwrap();
    assert_eq!((creds.uid, creds.gid), (7, 8));
    assert_eq!(creds.groups, vec![9, 10]);
}
```
  - Control tests in `crates/dinoe-control/tests/live_artifact_contract.rs`:
```rust
#[test]
fn session_artifact_roundtrip_migration_and_live_fork() {
    // Image /bin/sh = ptytool.elf mode 0755; create "box"; build_session("box","/bin/sh",["-i"],env,24,80);
    // run_steps(200_000) reaches PtyWait; write_tty("hi\n"), run_steps(200_000);
    // save_session -> file starts ARTIFACT_MAGIC; validate succeeds; export_live == file bytes.
    // import_live("copy",&artifact) -> SandboxInfo name "copy", seed DEFAULT_SEED, session file == artifact bytes.
    // fork_live("box","forked") -> source file unchanged; forked session file == artifact bytes.
    // resume_session("copy")/("forked") -> Some; init_credentials uid/gid match restored machine.
    // Replace box session file with legacy raw Sandbox::restore(artifact).snapshot() bytes:
    // doctor path resume_session succeeds, export_live returns wrapper == original artifact,
    // next save_session rewrites wrapper magic.
}
#[test]
fn live_import_and_fork_reject_bad_inputs_transactionally() {
    // Non-tty echo artifact -> import_live Err(InvalidArtifact) mentioning "terminal"; no sandbox dir created.
    // Corrupt/truncated artifact -> Err(InvalidArtifact); no dir.
    // Existing destination: bytes/meta unchanged after import_live/fork_live AlreadyExists.
    // Missing source session -> export_live/fork_live Err(NoLiveSession) with hint-ready message.
}
```
- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test --locked -p dinoe-core -p dinoe-control sandbox_exposes_snapshot_step_limit_and_init_credentials session_artifact_roundtrip_migration_and_live_fork live_import_and_fork_reject_bad_inputs_transactionally`  
Expected: FAIL — methods/variants not defined.

- [ ] **Step 3: Implement getters, store wrappers and methods**
  - Make `Kernel::process_credentials` public (doc it); add `Sandbox::step_limit` and `Sandbox::init_credentials` using `GUEST_PID`.
  - In store, centralize session decode:
    - `save_session`: `dinoe_artifact::encode(sandbox)`; map `ArtifactError::Snapshot(core)` through `map_core`, `TooLarge` to existing `LimitExceeded` session message, other to `InvalidArtifact`; atomic write wrapper with existing helper.
    - `resume_session`: bounded read up to `MAX_SESSION_ARTIFACT_BYTES`; if bytes start `ARTIFACT_MAGIC` use `dinoe_artifact::restore`, else if length `<= MAX_SESSION_SNAPSHOT_BYTES` use legacy `Sandbox::restore`; map errors to `CorruptStore("invalid session snapshot for sandbox {name:?}: {err}")`; require `has_tty` with existing error text.
    - `export_live`: validate name, read manifest/session existence (missing sandbox -> `NotFound`, missing session -> `NoLiveSession`); decode artifact/legacy; require tty; return exact wrapper bytes when already artifact, or `dinoe_artifact::encode(&restored)` for legacy (keep `dinoe_artifact::validate` before returning).
    - `import_live`: validate name; `dinoe_artifact::restore(artifact).map_err(|err| InvalidArtifact(err.to_string()))?`; require `has_tty()` else `InvalidArtifact("artifact has no host-attached terminal; use `dinoe snapshot restore` for ephemeral non-tty machines")`; identity from `sandbox.init_credentials()` -> `SandboxIdentity { uid, gid, groups }` else default; seed `dinoe_core::DEFAULT_SEED`; encode `sandbox.filesystem_image()`; validate limits; commit temp dir with `meta.json`, `fs.dinoefs`, `snapshots/`, `session.dinoesnap`=exact artifact bytes; rename; cleanup on failure; reject existing name before writes.
    - `fork_live`: validate source/name; `let artifact = self.export_live(source)?;` (validates/tty); same transactional install to `name` preserving exact artifact bytes and derived manifest; source untouched.
    - `export_live`/`fork_live` should not hold state across store writes; no partial cleanup leaks.
  - Add the two new `CliError::from_control` arms in `crates/dinoe-cli/src/error.rs` (mappings fixed above) so the full workspace still compiles.
- [ ] **Step 4: Run tests**

Run: `cargo test --locked -p dinoe-kernel -p dinoe-core -p dinoe-control && cargo check --workspace --all-targets --locked`  
Expected: all PASS/clean compile.

- [ ] **Step 5: Commit**

```bash
git add crates/dinoe-kernel/src/lib.rs crates/dinoe-core/src/lib.rs crates/dinoe-core/tests/core_contract.rs \
  crates/dinoe-control/Cargo.toml crates/dinoe-control/src/lib.rs crates/dinoe-control/src/store.rs \
  crates/dinoe-control/tests/live_artifact_contract.rs crates/dinoe-cli/src/error.rs Cargo.lock
git commit -m "feat: store live snapshot artifacts with legacy session migration"
```

---

### Task 3: CLI `dinoe snapshot` commands

**Files:**
- Modify: `crates/dinoe-cli/Cargo.toml` (add `dinoe-artifact`)
- Modify: `crates/dinoe-cli/src/main.rs` (`mod snapshot`, `Snapshot(SnapshotArgs)`, dispatch/json_requested, expose helpers `pub(crate)`)
- Modify: `crates/dinoe-cli/src/error.rs` (add `CliError::from_artifact`; control mappings were added in Task 2)
- Create: `crates/dinoe-cli/src/snapshot.rs`
- Create: `crates/dinoe-cli/tests/snapshot.rs`

**Interfaces:**
- Consumes: `SandboxStore::{export_live, import_live, fork_live}`, `dinoe_artifact::{inspect, validate, restore, ArtifactError, MAX_ARTIFACT_BYTES}`, `tty::{drive, TtyOptions, TtyInput}`.
- Produces CLI:
  - `dinoe snapshot export NAME FILE [--force] [--json]`
  - `dinoe snapshot inspect FILE [--json]`
  - `dinoe snapshot import FILE NAME [--json]`
  - `dinoe snapshot fork SOURCE NAME [--json]`
  - `dinoe snapshot restore FILE [--max-steps N] [--json]`
  - JSON: `export` -> `{"sandbox":NAME,"formatVersion":1,"kind":"live-machine","snapshotVersion":17,"snapshotBytes":N,"artifactBytes":M,"sha256":"<64hex>"}`; `inspect` same minus `sandbox` plus `"authenticated":false`; `import`/`fork` -> existing `SandboxInfo` JSON; `restore --json` (non-tty only) -> existing `JsonReport` shape.
  - Error kinds: `ControlError::NoLiveSession` -> `not_found` with `dinoe shell NAME` hint; `InvalidArtifact` and `ArtifactError` -> `invalid_snapshot` with trusted-local hint; existing `ControlError` mappings unchanged.

- [ ] **Step 1: Write failing CLI integration tests** in `crates/dinoe-cli/tests/snapshot.rs` (helpers mirror `tests/tty.rs`: temp dir, rootfs `/bin/sh` = ptytool 0755, `dinoe_with_store`):
```rust
#[test]
fn snapshot_export_inspect_import_fork_restore_and_overwrite() {
    // create box rootfs; shell box stdin b"hello\n\x1d" -> exit 0 and session file starts DINOSNAP.
    // export box art.dinoesnap --json -> fields + sha256; bytes == session marker bytes; stderr empty.
    // export to existing path fails code 1 kind "conflict" unless --force; --force replaces.
    // inspect art --json -> authenticated false, versions 1/17, sizes match; human inspect contains "unauthenticated".
    // restore art with stdin b"again\nexit\n" -> exit 0 stdout contains "line:again"; store box session still exists.
    // import art copy --json -> SandboxInfo seed default; ls includes copy; shell copy stdin b"third\nexit\n" -> line:third; box unchanged.
    // fork box forked; shell forked stdin b"fourth\nexit\n" works; box still detached.
    // corrupt/truncated/foreign files: inspect/import/restore exit 1 kind "invalid_snapshot".
    // export plain no-session sandbox -> exit 1 kind "not_found" + hint mentions `dinoe shell`.
}
#[test]
fn snapshot_restore_non_tty_json_and_legacy_session_migration() {
    // Write non-tty artifact via dinoe_artifact::encode(Sandbox::builder().program(echo)...):
    // snapshot restore --json -> exited/exitCode 0/stdout base64 "echo:hi\n"; --max-steps 0 -> code 124/status step_limit.
    // Restore --json on tty artifact -> code 1 invalid_input hint mentions tty.
    // Replace box session.dinoesnap with raw Sandbox::restore(artifact).snapshot(); doctor --json ok sessions 1;
    // shell box resumes; detach again rewrites wrapper magic; export works.
    // import non-tty artifact -> invalid_snapshot mentioning terminal; existing target -> conflict unchanged.
}
```
- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test --locked -p dinoe-cli --test snapshot`  
Expected: FAIL — unknown subcommand `snapshot`.

- [ ] **Step 3: Implement CLI module**
  - Add clap structs/enums above; `SnapshotArgs::json_requested`; `run(args, cli_store)` opens store only for export/import/fork.
  - Bounded read helper calls `read_regular_file_bounded(file, "snapshot artifact ...", MAX_ARTIFACT_BYTES as u64)` and maps `ArtifactError` through new `CliError::from_artifact`.
  - Atomic writer `write_artifact_file(path, bytes, force)`: parent dir must exist; temp file `create_new` in parent, write_all+sync_all; `force` -> `rename(temp,path)`; non-force -> `hard_link(temp,path)` mapping `AlreadyExists` to kind `conflict` ("already exists; pass --force"), remove temp on all failures; cleanup temp on error.
  - `export`: `store.export_live(name)`; derive info via `dinoe_artifact::validate` (full validation) or `inspect` (already validated in store); write; print JSON/human quiet.
  - `inspect`: read; `dinoe_artifact::validate`; print JSON or human lines, including an explicit unauthenticated/trusted-local notice.
  - `import`/`fork`: read file (import), call store methods, emit `SandboxInfo` if `--json`.
  - `restore`: read; `dinoe_artifact::restore`; budget `args.max_steps.unwrap_or_else(|| sandbox.step_limit())`; if `has_tty()` reject `--json` kind `invalid_input` hint "use a non-tty artifact for JSON or import into a named sandbox"; otherwise drive with `TtyInput::Host`, `allow_detach:false`, `out: stdout.lock()`, then `emit_tty_outcome`. Non-tty: `sandbox.run_steps(budget)`, `emit_result(&result, args.json)`, return `exit_code_for(&result)`.
  - Add `CliError::from_artifact` mapping artifact errors to `invalid_snapshot` with trusted-local hint; control error arms are already present from Task 2.
- [ ] **Step 4: Run tests**

Run: `cargo test --locked -p dinoe-cli`  
Expected: all CLI tests PASS (including updated error/report assertions).

- [ ] **Step 5: Commit**

```bash
git add crates/dinoe-cli/Cargo.toml crates/dinoe-cli/src/main.rs crates/dinoe-cli/src/error.rs \
  crates/dinoe-cli/src/snapshot.rs crates/dinoe-cli/tests/snapshot.rs Cargo.lock
git commit -m "feat: add dinoe snapshot CLI commands"
```

---

### Task 4: WASM ABI 11 and TypeScript snapshot/restore

**Files:**
- Modify: `crates/dinoe-wasm/Cargo.toml` (add `dinoe-artifact`)
- Modify: `crates/dinoe-wasm/src/lib.rs` (ABI 11, exports, tests)
- Modify: `scripts/check-wasm-abi.py` (allowlist/counts/ABI 11)
- Modify: `crates/dinoe-wasm/src/audit_tests.rs` (new invalid-handle/null-pointer/phase entries)
- Modify: `crates/dinoe-cli/src/doctor.rs` (`WASM_ABI_VERSION = 11`)
- Modify: `crates/dinoe-cli/tests/diagnostics.rs` (`wasmAbi: 11`, human `"WASM ABI 11"`)
- Modify: `sdk/typescript/src/index.ts`
- Create: `sdk/typescript/test/snapshot.test.ts`

**Interfaces:**
- Consumes: `dinoe_artifact::{encode, restore, MAX_ARTIFACT_BYTES}`; `Sandbox::step_limit`.
- Produces WASM exports (ABI 11):
```rust
pub const DINOE_WASM_ABI_VERSION: u32 = 11;
const ERR_SNAPSHOT: i32 = -7;
pub extern "C" fn dinoe_sandbox_snapshot_len(handle: u32) -> i32;
pub unsafe extern "C" fn dinoe_sandbox_snapshot_copy(handle: u32, dst: *mut u8, cap: u32) -> i32;
pub unsafe extern "C" fn dinoe_sandbox_load_snapshot(handle: u32, ptr: *const u8, len: u32) -> i32;
pub extern "C" fn dinoe_sandbox_step_limit(handle: u32) -> f64;
```
- Precedence: `snapshot_len/copy` -> built precheck (`ERR_INVALID_HANDLE=-1`/`ERR_WRONG_PHASE=-2`), then for copy `cap>0 && dst.is_null()` -> `ERR_NULL_POINTER`; encode errors set slot error and return `ERR_SNAPSHOT`; success clears slot error; copy returns `min(len,cap)` copied bytes. `load_snapshot` -> building precheck, require `*spec == BuildSpec::default()` (else set error/`ERR_INVALID_ARGUMENT`), reject `len as usize > MAX_ARTIFACT_BYTES` with `ERR_INVALID_ARGUMENT`, reject null ptr via `ERR_NULL_POINTER`; decode; on error store message/`ERR_INVALID_ARGUMENT`; on success replace phase with `Built` and reset `last_steps=0`; `step_limit` returns `-1.0` unless Built.
- Produces TS:
```ts
export const SNAPSHOT_ARTIFACT_FORMAT = 1;
export const SNAPSHOT_VERSION = 17;
class Sandbox {
  snapshot(): Uint8Array;
  static restore(snapshot: Uint8Array | ArrayBuffer): Promise<Sandbox>;
}
```
- ABI checker allowlist includes new 4 exports; total 79 functions, 82 exports, 0 imports, ABI 11.

- [ ] **Step 1: Write failing WASM/TS tests**
  - WASM unit test in `crates/dinoe-wasm/src/lib.rs`:
```rust
#[test]
fn snapshot_artifact_exports_validate_abi_phases_pointers_and_roundtrip() {
    assert_eq!(DINOE_WASM_ABI_VERSION, 11);
    // Build HELLO; snapshot_len > 0; copy into exact vec; snapshot bytes start b"DINOSNAP";
    // step_limit == 10_000_000.0; new handle load_snapshot(bytes) == OK;
    // restored snapshot bytes equal original; close handles.
    // Wrong phase: load into built -> ERR_WRONG_PHASE; len/copy on Image -> ERR_WRONG_PHASE;
    // invalid handle -> ERR_INVALID_HANDLE; copy null cap>0 -> ERR_NULL_POINTER; cap<len returns cap.
    // Fresh-handle requirement: builder set_uid(1) then load -> ERR_INVALID_ARGUMENT and error contains "fresh";
    // load null pointer -> ERR_NULL_POINTER; corrupt bytes -> ERR_INVALID_ARGUMENT error slot nonempty;
    // invalid builder pointer/error precedence and retry valid snapshot succeeds.
}
```
  - Update ABI/count assertions in existing WASM tests/checker; diagnostics test expects `"wasmAbi": 11`.
  - TS `sdk/typescript/test/snapshot.test.ts` tests:
```ts
test("snapshot and restore roundtrip non-tty state byte-deterministically", ...)
// echo fixture stdin "hello\n"; snapshot starts DINOSNAP; restored.snapshot() equals bytes;
// both run exited/exitCode 0/stdout "echo:hello\n"; restored.fork() independent; tty methods throw on restored non-tty.
test("restored tty sandbox resumes termios bindings and independent forks", ...)
// ptytool attachTty; run to pty_wait; write "hello\n" + run; snapshot; restored snapshot equals;
// drive both original/restored with next input, compare outputs; fork restored and send different inputs independently.
test("snapshot rejects live network state and restore rejects malformed artifacts", ...)
// netwait allowTcp(127.0.0.1,8080) run -> network_wait; snapshot throws /live network|snapshot/;
// corrupt/truncated/foreign input to Sandbox.restore throws DinoeError; failed restores do not poison later valid restore.
test("cross-language CLI artifact restores and re-encodes byte-identically", ...)
// findCli() like control.test.ts; skip if absent.
// Temp rootfs /bin/sh=ptytool; CLI create box; shell stdin "cli\n\x1d"; snapshot export box artifact.
// Sandbox.restore(artifactBytes): restored.snapshot() equals artifactBytes;
// write tty input "ts\nexit\n" and run; result output contains "line:ts";
// final snapshot bytes written back; CLI `snapshot import`/`restore` reads and accepts them.
```
- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test --locked -p dinoe-wasm && cargo test --locked -p dinoe-cli --test diagnostics`  
Expected: FAIL — ABI still 10/new exports missing; then build WASM + `cd sdk/typescript && bun run scripts/build.ts --skip-cargo && bun test` fails with missing methods/ABI mismatch.

- [ ] **Step 3: Implement WASM exports + checker + TS API**
  - Add `#[derive(PartialEq)]` to `BuildSpec`; implement functions with precheck/copy discipline and handle error slot; update docs comments.
  - Add to `crates/dinoe-wasm/src/audit_tests.rs` hostile-call coverage for `dinoe_sandbox_snapshot_len`, `dinoe_sandbox_snapshot_copy`, `dinoe_sandbox_load_snapshot`, `dinoe_sandbox_step_limit` on invalid/closed handles, null pointers, wrong phases and non-fresh builder; assert no panic.
  - Update `scripts/check-wasm-abi.py`: EXPECTED_EXPORTS add `dinoe_sandbox_load_snapshot`, `dinoe_sandbox_snapshot_copy`, `dinoe_sandbox_snapshot_len`, `dinoe_sandbox_step_limit`; expected 79 functions / 82 exports; ABI 11.
  - TS: `EXPECTED_ABI = 11`; add export function types; constants; `snapshot()` using len/copy with exact length check and `readError` on failure; `Sandbox.restore` allocating new handle, `withBytes`, error message read, `step_limit` passed to `new Sandbox(engine, handle, stepLimit)`, close handle on failure; check finite/nonnegative.
  - Update doctor constant/docs/tests.
- [ ] **Step 4: Run tests/build**

Run:
```bash
cargo build --locked -p dinoe-wasm --target wasm32-unknown-unknown --release
python3 scripts/check-wasm-abi.py target/wasm32-unknown-unknown/release/dinoe_wasm.wasm
(cd sdk/typescript && bun run scripts/build.ts --skip-cargo && bun run typecheck && bun test)
cargo test --locked -p dinoe-wasm -p dinoe-cli --test diagnostics
```
Expected: ABI checker reports ABI 11/0 imports/82 exports/79 functions; all tests/typecheck PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/dinoe-wasm crates/dinoe-cli/src/doctor.rs crates/dinoe-cli/tests/diagnostics.rs \
  scripts/check-wasm-abi.py sdk/typescript/src/index.ts sdk/typescript/test/snapshot.test.ts Cargo.lock
git commit -m "feat: expose live snapshot artifacts over WASM ABI 11 and TypeScript"
```

---

### Task 5: MCP chunked artifact transfer tools and ephemeral restored sessions

**Files:**
- Modify: `crates/dinoe-mcp/Cargo.toml` (add `dinoe-artifact`)
- Modify: `crates/dinoe-mcp/src/lib.rs`
- Create: `crates/dinoe-mcp/tests/snapshot_contract.rs`
- Modify: `crates/dinoe-mcp/tests/mcp_contract.rs` if existing tool-list count assertions exist

**Interfaces:**
- Consumes: `dinoe_artifact::{encode, restore, MAX_ARTIFACT_BYTES, ARTIFACT_FORMAT_VERSION}`; `dinoe_core::SNAPSHOT_VERSION`; `McpSession`.
- Produces constants/tools:
```rust
pub const MAX_TRANSFER_CHUNK_BYTES: usize = 512 * 1024;
pub const MAX_TOOL_TRANSFERS: usize = 4;
const MAX_TRANSFER_RESERVED_BYTES: usize = dinoe_artifact::MAX_ARTIFACT_BYTES;
// TOOL_NAMES adds, in order:
// sandbox_session_snapshot_start, sandbox_snapshot_export_read,
// sandbox_snapshot_import_start, sandbox_snapshot_import_write,
// sandbox_snapshot_import_finish, sandbox_snapshot_transfer_abort
```
- `McpSession { id, sandbox_name: Option<String>, sandbox, pending_input }`; existing bound sessions Some(name), restored sessions None (`sandbox:null` in results); `sandbox_session_close(save:true)` on None fails closed and reinserts session. Terminal outcomes of unbound sessions simply discard them.
- Tools/args/results:
  - `sandbox_session_snapshot_start {sessionId}` -> reject `pending_input` nonempty; encode session sandbox; allocate export transfer; return `{transferId,totalBytes,chunkBytes,formatVersion,snapshotVersion}`.
  - `sandbox_snapshot_export_read {transferId,offset,maxBytes?}` -> export transfer only; `offset < total`; maxBytes default `MAX_TRANSFER_CHUNK_BYTES`, must be `1..=MAX_TRANSFER_CHUNK_BYTES`; return `{transferId,offset,bytes,nextOffset,totalBytes,data(base64),done}`; if `nextOffset==total` remove transfer.
  - `sandbox_snapshot_import_start {totalBytes}` -> `1..=MAX_ARTIFACT_BYTES`; enforce `transfers.len()<4` and `reserved + totalBytes <= MAX_ARTIFACT_BYTES`; reserve declared bytes without preallocation; return `{transferId,totalBytes,chunkBytes}`.
  - `sandbox_snapshot_import_write {transferId,offset,data}` -> import only; `offset == received`; strict standard base64; `1..=MAX_TRANSFER_CHUNK_BYTES` decoded; `received+len <= total`; append; return `{transferId,receivedBytes,totalBytes}`.
  - `sandbox_snapshot_import_finish {transferId}` -> import only; require full length (else keep transfer); require `sessions.len()<4` (else keep transfer); remove transfer; `dinoe_artifact::restore`; require tty-attached (`!has_tty` rejected with clear terminal hint; non-tty/invalid consumes transfer and returns error without inserting a session); create unbound session with next `s{n}` id; return `{sessionId,sandbox:null,formatVersion,snapshotVersion}`.
  - `sandbox_snapshot_transfer_abort {transferId}` -> remove either transfer; `{transferId,aborted:true}`.
  - Error strings must contain limits/bounds words for tests (`"maxBytes"`, `"offset"`, `"base64"`, `"live sessions"`, `"transfer"`).
- Transfer accounting: sum export bytes len + import declared total; transfer IDs `t{n}` monotonic wrap max 1.

- [ ] **Step 1: Write failing MCP integration tests** in `crates/dinoe-mcp/tests/snapshot_contract.rs`:
```rust
#[test]
fn chunked_snapshot_roundtrip_pending_input_and_ephemeral_lifecycle() {
    // Store image /bin/sh=ptytool 0755; legacy initialize; tools/call session_start sh -i.
    // Drain prompt via session_send steps.
    // session_send input "queued\n" steps 0 -> pendingInputBytes 6; session_snapshot_start -> error "pending".
    // session_send steps to drain; session_snapshot_start -> transferId/bytes/chunkBytes.
    // Read export chunks with varied maxBytes (1, 7, MAX_TRANSFER_CHUNK_BYTES); concatenate;
    // check bytes start DINOSNAP; read with bad offset / maxBytes 0 / >512KiB -> errors.
    // Import start(total), write chunks out of order/wrong offset -> error; write exact chunks;
    // finish -> sessionId + sandbox null; drive restored via send "ts\nexit\n" -> output contains "line:ts";
    // restored session gone/bound close save:true on fresh restored session -> error, save:false succeeds.
}
#[test]
fn snapshot_transfer_bounds_invalid_artifacts_and_session_limit() {
    // Import start total 0 / MAX_ARTIFACT_BYTES+1 -> error; start 3, write "bad", finish ->
    // invalid artifact error and transfer removed (abort/read unknown).
    // Start 4 tiny transfers -> ok; 5th -> "at most 4"; abort one -> start succeeds.
    // Reserved bytes: start total MAX_ARTIFACT_BYTES -> ok; another -> reserved cap error; abort.
    // Incomplete finish keeps transfer; then complete/fail behavior.
    // Fill 4 live sessions using restored imports of a small valid artifact:
    // 5th finish -> "live sessions" error and transfer retained; close one restored session save:false;
    // retry finish succeeds. tools/list has 16 exact tool names; schemas additionalProperties false.
}
```
- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test --locked -p dinoe-mcp --test snapshot_contract`  
Expected: FAIL — unknown tools/args.

- [ ] **Step 3: Implement transfers and session Option**
  - Add `Transfer` enum/map and helpers `reserved_transfer_bytes`, `next_transfer_id`, `take_transfer`; keep `McpServer` fields initialized.
  - Update `McpSession.sandbox_name` to `Option<String>` and all uses: `live_session_for` matches `Some(name)`, `session_result_value` takes `Option<&str>`, `rm` retain `as_deref()!=Some(&args.name)`, close/save logic, finish_session calls only on Some, terminal unbound discard.
  - Add arg structs `#[serde(deny_unknown_fields, rename_all="camelCase")]`: `SessionSnapshotStartArgs`, `ExportReadArgs`, `ImportStartArgs`, `ImportWriteArgs`, `ImportFinishArgs`, `TransferAbortArgs`; add six tool definitions with exact schemas/limits; dispatch in `tools_call`; `TOOL_NAMES` 16.
  - Strict base64 helper for transfer chunk: decode with `BASE64.decode`, reject empty/oversize, optionally require canonical re-encode; errors prefixed clearly.
  - Transfer cleanup guarantee on every finish/abort/done path; no partial transfer leaks on errors; ensure `reserved` computed from stored bytes/declared total (not JSON).
- [ ] **Step 4: Run tests**

Run: `cargo test --locked -p dinoe-mcp`  
Expected: all MCP tests PASS (including updated tool-list/count expectations).

- [ ] **Step 5: Commit**

```bash
git add crates/dinoe-mcp/Cargo.toml crates/dinoe-mcp/src/lib.rs crates/dinoe-mcp/tests Cargo.lock
git commit -m "feat: add bounded chunked snapshot tools to MCP"
```

---

### Task 6: Fuzz, audit corpus, seeds and Miri coverage

**Files:**
- Modify: `fuzz/Cargo.toml` (add `dinoe-artifact` path dependency)
- Modify: `fuzz/Cargo.lock` (generated)
- Modify: `fuzz/src/lib.rs` (artifact snapshot mode)
- Create: `fuzz/seeds/snapshot/artifact_hello.snapshot`
- Create: `fuzz/seeds/mcp/snapshot_transfer.jsonl`
- Modify: `fuzz/README.md`, `fuzz/seeds/README.md`
- Modify: `crates/dinoe-audit/Cargo.toml` (dev-dep `dinoe-artifact`), `crates/dinoe-audit/tests/phase0_fuzz_contract.rs`
- Modify: `crates/dinoe-wasm/src/lib.rs` tests only if Miri-specific pointer/phase cases missing

**Interfaces:**
- Consumes: `dinoe_artifact::{inspect, restore}` in fuzz harness; `dinoe-artifact` dev-dep in audit.
- Produces: `fuzz` snapshot mode `2` = `inspect(rest)` then `restore(rest)` (and run restored sandbox ≤5000 steps if Ok); existing modes 0/1/other unchanged; seed file begins `0x02` followed by valid artifact for `hello.elf`.

- [ ] **Step 1: Write failing/regression audit test** in `crates/dinoe-audit/tests/phase0_fuzz_contract.rs`:
```rust
#[test]
fn artifact_decoder_rejects_malformed_inputs_deterministically() {
    // Valid echo artifact via dinoe_artifact::encode; for every truncation at
    // header/manifest/payload/trailer boundaries and bit flips in each region,
    // inspect/validate/restore return Err without panic; result stable on repeat;
    // unknown format/flags, noncanonical manifest, bad digest, trailing bytes rejected.
}
```
- [ ] **Step 2: Run audit test to verify it fails**

Run: `cargo test --locked -p dinoe-audit artifact_decoder_rejects_malformed_inputs_deterministically`  
Expected: FAIL — dev-dependency/test absent.

- [ ] **Step 3: Extend fuzz harness and add seeds**
  - Add `dinoe-artifact` workspace/path dep to fuzz; update `snapshot` mode:
```rust
2 => {
    let _ = dinoe_artifact::inspect(rest);
    dinoe_artifact::restore(rest)
}
```
  - Generate `fuzz/seeds/snapshot/artifact_hello.snapshot` via a temporary helper/test using `dinoe_artifact::encode` on a `hello.elf` sandbox, prefix byte `0x02`; verify with a small check that `restore(&seed[1..])` succeeds; remove helper, commit seed only.
  - Add `fuzz/seeds/mcp/snapshot_transfer.jsonl` (legacy initialize, initialized, then tools/call for `sandbox_snapshot_import_start` totalBytes 3, `sandbox_snapshot_import_write` offset 0 data `"YmFk"`, `sandbox_snapshot_import_finish`, and `sandbox_snapshot_transfer_abort` on a missing ID) under 64 KiB.
  - Update `fuzz/README.md` snapshot row/limits/seeds, `fuzz/seeds/README.md` snapshot and mcp seed rows/provenance; mention MCP valid snapshots exceed 64 KiB fuzzer cap so seed exercises error/lifecycle parsers and valid artifact path is covered by tests/Miri/bench.
- [ ] **Step 4: Run audit + fuzz smoke + Miri targeted**

Run:
```bash
cargo test --locked -p dinoe-audit
FUZZ_RUNS=16 ./fuzz/run.sh smoke
cargo +nightly-2026-07-02 miri test --locked -p dinoe-wasm --lib snapshot_artifact_exports
```
Expected: audit tests PASS; all 8 fuzz targets smoke PASS with new seeds (record target/input counts); Miri new FFI test PASS on host target configured in repo. (If full Miri test is heavy, keep success test and confirm both x86_64/aarch64 in final gates; do not ignore required pointer/phase checks.)

- [ ] **Step 5: Commit**

```bash
git add fuzz crates/dinoe-audit/Cargo.toml crates/dinoe-audit/tests/phase0_fuzz_contract.rs Cargo.lock
git commit -m "test: cover dinoesnap artifact parsing in fuzz, audit and Miri"
```

---

### Task 7: M4a3 evidence runner and validator tests

**Files:**
- Create: `bench/m4a3_harness.py` (pure validation helpers, no fixes/cheating)
- Create: `bench/m4a3_ts_probe.ts` (Bun helper importing `sdk/typescript/src/index.ts` for WASM snapshot/restore parity; run from repo with `bun`)
- Create: `bench/run_m4a3_live_snapshot.py`
- Create: `bench/test_m4a3.py`
- Modify: `bench/README.md` (document M4a3 runner)

**Interfaces:**
- Consumes: release `target/release/dinoe`, release `target/wasm32-unknown-unknown/release/dinoe_wasm.wasm`, `scripts/check-wasm-abi.py`, `guest/fixtures/ptytool.elf`, `guest/fixtures/echo.elf`, CLI snapshot commands, TS SDK built embedded module, MCP stdio CLI.
- Produces raw evidence JSON at `bench/results/raw/m4a3_live_snapshot.json` (only written in Task 9 on clean tree) containing:
  - metadata: timestamp UTC, host info, git head/dirty false, CLI version/sha/bytes, WASM sha/bytes/ABI 11/0 imports/82 exports/79 functions, fixture/script/harness hashes/overwrite, script/harness SHA-256.
  - CLI workflow: create/shell detach timing + artifact bytes/sha256, `snapshot inspect` validation, `snapshot export` timing, `snapshot restore` deterministic output/exit, `snapshot import` + `snapshot fork` counts/bytes, corrupt/foreign rejection codes.
  - WASM/TS parity: TS `Sandbox.restore(CLI artifact).snapshot()` byte-equality, tty input/output deterministic result, restored fork independent outputs, timings (restore/snapshot/fork), final TS artifact hash/bytes; CLI re-import/export retains exact bytes.
  - MCP parity: bounded chunk import of CLI artifact (or TS artifact) into ephemeral MCP session, drive input + output check, export chunk reassembly via MCP? At minimum import chunks from file and run restored session, plus transfer abort/invalid rejection; record timings/chunk count.
  - checks: `artifactFormatValid`, `cliWasmByteEqual`, `cliWasmTtyParity`, `forkIndependent`, `mcpParity`, `invalidRejected`, `noHostPaths`, `abiSurface`.
- `bench/test_m4a3.py` tests validator accepts fixture payload, rejects wrong ABI/count/hash/dirty/git head/missing fields, timing inconsistencies, path leaks, non-deterministic outputs, byte mismatch, failed checks.
- Runner requires clean git tree and exact version `dinoe 0.20.0`; writes raw JSON only after all checks pass; no host path strings in payload (use logical `<tmp>/...` labels).

- [ ] **Step 1: Write validator tests first** in `bench/test_m4a3.py`:
```python
class M4a3HarnessTest(unittest.TestCase):
    def test_valid_payload_roundtrip(self): ...
    def test_rejects_abi_version_counts_and_dirty_tree(self): ...
    def test_rejects_timing_checksum_and_path_leaks(self): ...
    def test_rejects_byte_mismatch_and_failed_checks(self): ...
```
Use `m4a3_harness.validate_payload`; run `python3 -m unittest bench/test_m4a3.py -v` -> FAIL (module missing).
- [ ] **Step 2: Implement validator + runner**
  - Port reusable helpers from `m4a2_harness.py` (`summarize_durations`, forbidden path fragments, timing checks) with M4a3 checks; enforce metadata version/ABI/exports/functions, SHA lengths, sizes match, durations list/summary, all boolean checks true, deterministic output strings exactly.
  - Runner builds isolated temp rootfs with ptytool `/bin/sh`, runs CLI commands, parses JSON, drives TS probe via Bun subprocess writing JSON/base64 files in workdir, drives MCP stdio with chunked requests, validates all outputs and cleans temp; records actual measured bytes/sha/timings only.
  - TS probe loads CLI artifact file, restores, checks re-snapshot equality, drives tty input (`"ts-ok\n"` then maybe exit or detach state), forks restored branch and runs different input/exit, writes artifacts/results JSON; must close sandboxes.
  - MCP runner spawns `dinoe --store <store> mcp` (or MCP over temp store) and sends legacy initialize/initialized + import_start/write chunks/finish, session_send with `"mcp-ok\nexit\n"` steps, checks output; maybe export? Keep scoped to import/restore parity; if doing export need start ptytool session first. Document exact fields.
- [ ] **Step 3: Run validator tests**

Run: `python3 -m unittest bench/test_m4a3.py -v && python3 -m py_compile bench/m4a3_harness.py bench/run_m4a3_live_snapshot.py`  
Expected: tests PASS; py_compile clean. Runner execution was deferred to the Task 9 clean-tree build/evidence step (now executed; see Task 9 local phase above).

- [ ] **Step 4: Commit**

```bash
git add bench/m4a3_harness.py bench/m4a3_ts_probe.ts bench/run_m4a3_live_snapshot.py bench/test_m4a3.py bench/README.md
git commit -m "bench: add M4a3 live snapshot evidence runner and validator"
```

---

### Task 8: Release 0.20.0 metadata, docs, spec, security and plan ledger

**Files:**
- Modify: `Cargo.toml`, `Cargo.lock`, `fuzz/Cargo.toml`, `fuzz/Cargo.lock`, `sdk/typescript/package.json` (version `0.20.0`, add new crate versions)
- Modify: `crates/dinoe-cli/tests/cli.rs`, `crates/dinoe-cli/tests/diagnostics.rs`, `crates/dinoe-mcp/tests/mcp_contract.rs` (version/ABI expectations `0.20.0`/ABI 11)
- Modify: `README.md` (status, version matrix, CLI table `dinoe snapshot ...`, TS/WASM API ABI 11/82 exports, MCP 16 tools/chunk limits, artifact format/trust, known gaps removing M4a3, roadmap)
- Modify: `docs/superpowers/specs/2026-12-23-dinoe-design.md` (§ status/roadmap + new authoritative §31 M4a3 addendum matching spec)
- Create/Update: `docs/research/2026-12-26-m4a3-live-snapshot-artifact.md` (problems, delivered behavior, trust limits, measurements placeholders filled in Task 9, verification ledger)
- Modify: `docs/research/2026-12-25-m4a-comparative-gap-study.md` (post-M4a3 update / remaining gaps)
- Modify: `docs/security/README.md` (unauthenticated artifact, versions/export count, FFI/MCP bounds)
- Modify: `docs/agent-quickstart.md`, `llms.txt`, `skills/dinoe-sandbox/SKILL.md`, `sdk/typescript/README.md`
- Modify: `docs/superpowers/plans/2026-12-26-m4a3-live-snapshot-artifact.md` (this file: status, implementation commits, gates/evidence ledger)
- Modify: `.github/workflows/ci.yml` only if ABI checker/exports count is hard-coded there (verify; normally script only)

**Interfaces:**
- Produces workspace/SDK `0.20.0`; docs/doctor/ABI all report snapshot v17, WASM ABI 11, 0 imports/82 exports/79 functions, 131 syscalls, 16 MCP tools, artifact format 1.

- [ ] **Step 1: Bump versions and regenerate locks**
  - Update root workspace version + all `dinoe-*` dependency versions to `0.20.0` (add `dinoe-artifact` workspace dep), fuzz manifest deps to `0.20.0`, `sdk/typescript/package.json` `0.20.0`; update the version/ABI test assertions listed above.
  - Regenerate lockfiles by running `cargo check --workspace --all-targets` and `cargo metadata --manifest-path fuzz/Cargo.toml >/dev/null` without `--locked`, then verify with `cargo check --workspace --all-targets --locked`, `cargo metadata --locked --manifest-path fuzz/Cargo.toml >/dev/null`; inspect `git diff Cargo.lock fuzz/Cargo.lock` for only expected version/package changes.
- [ ] **Step 2: Update docs truthfully**
  - README top status 0.20.0 M4a3; command table new `snapshot` commands with trusted-local warning; store session wrapper/legacy note; CLI examples; TS API snippet `snapshot()/restore()`; ABI 11/82/79; MCP tool table/limits 16 tools/512KiB chunks/4 transfers; artifact format table; determinism and non-auth caveats; known gaps remove M4a3 and keep auth envelope etc.; verification/evidence links later.
  - Add §31 to design spec authoritative M4a3 addendum; update header status list/roadmap lines; preserve historical M4a2.
  - Research note initial structure with measured fields to fill after raw evidence; do not insert unmeasured numbers.
  - Security docs trust-model/residual risks/DoD version line (ABI 11/82 exports) and MCP transfer bounds.
  - Agent quickstart/skill/llms/TS README show `dinoe snapshot export/import/restore/fork`, `Sandbox.snapshot()/restore()`, MCP chunk flow and warnings.
  - Plan status placeholder and commit ledger placeholders (updated by Task 9 evidence).
- [ ] **Step 3: Run fmt/clippy/typecheck/tests quick gates**

Run:
```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
(cd sdk/typescript && bun run typecheck && bun test)
python3 -m unittest bench/test_m4a3.py -v
```
Expected: all clean/PASS. Fix any failures before commit.

- [ ] **Step 4: Commit**

```bash
git add Cargo.toml Cargo.lock fuzz/Cargo.toml fuzz/Cargo.lock sdk/typescript/package.json \
  crates/dinoe-cli/tests/cli.rs crates/dinoe-cli/tests/diagnostics.rs crates/dinoe-mcp/tests/mcp_contract.rs \
  README.md docs llms.txt skills sdk/typescript/README.md bench/README.md .github/workflows/ci.yml
git commit -m "docs: document M4a3 live snapshot artifacts and prepare 0.20.0"
```

---

### Task 9: Full gates, clean-tree evidence, fresh reviews and CI closure

**Files:**
- Create/modify: `bench/results/raw/m4a3_live_snapshot.json`
- Modify: `README.md`, `docs/research/2026-12-26-m4a3-live-snapshot-artifact.md`, `docs/superpowers/plans/2026-12-26-m4a3-live-snapshot-artifact.md`, `docs/security/README.md` (final measured evidence, review closure, CI)
- Modify code/tests only for review findings with regression tests.

**Interfaces:**
- Consumes: all prior tasks, clean git tree, release builds and pinned tools.
- Produces: measured evidence, verified gates, fresh review closure, pushed `main`.

- [x] **Step 1: Build release artifacts and run local gate matrix**
```bash
cargo build --locked --release -p dinoe-cli
cargo build --locked -p dinoe-wasm --target wasm32-unknown-unknown --release
(cd sdk/typescript && bun run scripts/build.ts --skip-cargo)
python3 scripts/check-wasm-abi.py target/wasm32-unknown-unknown/release/dinoe_wasm.wasm
./scripts/check-unsafe-policy.sh
python3 scripts/check-fuzz-sha2-soft.py
cargo fmt --all -- --check
cargo fmt --manifest-path fuzz/Cargo.toml --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy --locked -p dinoe-wasm --target wasm32-unknown-unknown -- -D warnings
cargo clippy --manifest-path fuzz/Cargo.toml --all-targets --locked -- -D warnings
cargo +1.87.0 check --workspace --all-targets --locked
cargo test --workspace --locked
(cd sdk/typescript && bun run typecheck && bun test)
python3 -m unittest bench/test_gap_probes.py bench/test_m4a1_dx.py bench/test_m4a2.py bench/test_m4a3.py -v
cargo deny --locked check -D warnings
cargo deny --locked --manifest-path fuzz/Cargo.toml --config fuzz/deny.toml check -D warnings
cargo +nightly-2026-07-02 miri test --locked -p dinoe-wasm --lib
FUZZ_RUNS=16 ./fuzz/run.sh smoke
```
Expected: all clean/PASS; record exact counts (workspace tests/suites, Bun tests/files, Python tests, Miri duration/count, fuzz targets/inputs, ABI 0 imports/82 exports/79 functions).
- [x] **Step 2: Commit code/docs state before evidence** (if tree dirty) so evidence can be recorded on clean commit.
  Tree was clean at `1a17531` after applying the final whole-branch review fixes (WASM wording, quickstart wording, MCP close description, review closure); full gates and evidence were rerun on that clean commit.
- [x] **Step 3: Run clean-tree evidence**
```bash
cargo build --locked --release -p dinoe-cli
cargo build --locked -p dinoe-wasm --target wasm32-unknown-unknown --release
(cd sdk/typescript && bun run scripts/build.ts --skip-cargo)
python3 bench/run_m4a3_live_snapshot.py
python3 -m unittest bench/test_m4a3.py -v
```
Expected: runner exits 0 and writes `bench/results/raw/m4a3_live_snapshot.json` with `git_dirty:false`, all checks true; validator passes on raw JSON.
- [x] **Step 4: Fill measured evidence into docs and plan ledger** (release hashes/sizes, artifact sizes/sha/timings, CLI/WASM/MCP parity results, gate counts, evidence path); update plan status. Commit evidence/docs.
- [x] **Step 5: Fresh read-only reviews**
  - Completed: fresh branch reviews A/B (A clean; B one Important MCP non-tty
    import gap plus docs-truth minors fixed in `3228c1d`) and final whole-branch
    review (no Critical/Important; four minor pre-push fixes applied in
    `1a17531`). Full gates and clean-tree evidence rerun after code changes
    (`d882029`, measured docs `9652421`).
  - Closure: scoped re-review PASS on `a1ae6ce..9652421`; all actionable
    findings were fixed with regression tests/evidence refresh and review
    closure is recorded.
  - Run at least two fresh independent read-only reviews over the implementation commit(s): one focused on format/decoder/trust/determinism/FFI/MCP bounds, one on CLI/store migration/transactions/interop/tests/docs truth. Record findings; fix every actionable blocker/high/medium/low with failing regression test first; rerun full gates and clean-tree evidence after code changes (commit code before raw runner); record review closure.
- [x] **Step 6: Push and verify CI**
  - Push `main`; wait for GitHub Actions CI (MSRV, rust-and-sdk, dependency-policy, Miri x86_64 + aarch64, fuzz-smoke) green; record run URL/id/time and final `HEAD == origin/main`, clean tree, evidence commit/git head relationship. Fix and repeat if CI finds anything.
  - Closed: branch `m4a3-live-snapshot-artifact` merged to `main` as merge
    commit `dd264104831a7faa140257ebfa8591b6fecfe5e2` (branch tip `0884cfe`).
    GitHub Actions delivery run `51933113775`
    (https://github.com/mavec-ai/dinoe/actions/runs/51933113775) on head
    `dd264104831a7faa140257ebfa8591b6fecfe5e2` was created
    `2026-12-26T10:13:33Z` and completed success `2026-12-26T10:18:47Z`; all
    jobs succeeded: `msrv` `10:14:47Z`, `rust-and-sdk` `10:18:46Z`,
    `dependency-policy` `10:13:57Z`, `miri (ubuntu-latest)` x86_64 `10:15:42Z`,
    `miri (ubuntu-24.04-arm)` aarch64 `10:16:02Z`, `fuzz-smoke` `10:15:29Z`.
    Evidence relationship unchanged: raw evidence `git_head 1a17531`, timestamp
    `2026-12-26T03:45:21Z`, evidence commit `d882029`, measured docs commits
    `9652421`/`203cb2d`, branch tip `0884cfe`.
- [x] **Step 7: Final commit/status**
```bash
git status -sb
git log --oneline -5
git rev-parse HEAD origin/main
```
Expected: clean tree; `HEAD == origin/main`; final docs state measured evidence + review closure + green CI.
  - Closed on merge commit `dd26410`: branch integrated and tree clean.
    Final tree/`HEAD == origin/main` and clean state are verified after this
    docs-only closure follow-up push; the docs-only follow-up CI is verified
    green before final delivery (matching repo precedent).

---

## Self-Review Notes

- Spec coverage: artifact format/trust/bounds (Tasks 1–2), store legacy migration (Task 2), CLI commands/files/errors (Task 3), ABI 11/TS/cross-language parity (Task 4), MCP 16 tools/chunked transfer/ephemeral sessions (Task 5), fuzz/audit/Miri/seeds (Task 6), measured evidence (Tasks 7, 9), compatibility/version/docs/security/spec (Task 8), review/CI closure (Task 9).
- Interfaces checked across tasks: `dinoe_artifact::{encode,inspect,validate,restore,MAX_ARTIFACT_BYTES,ARTIFACT_MAGIC,...}`, `SandboxStore::{export_live,import_live,fork_live}`, CLI command/JSON fields, WASM exports + TS methods/constants, MCP tool names/args/results, fuzz mode 2, `MAX_SESSION_ARTIFACT_BYTES`/`MAX_TRANSFER_*`.
- No step leaves names/values to guess; test bodies specify assertions while implementation bodies are intentionally left to the implementer where signatures/tests determine them.
