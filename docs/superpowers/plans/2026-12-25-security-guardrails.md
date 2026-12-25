# Security Guardrails (Phase 0.5) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add permanent, automated security guardrails (coverage-guided fuzzing, dependency policy, Miri, feature security checklist) so new features do not regress into ad-hoc patching.

**Architecture:** A standalone `fuzz/` Cargo workspace contains thin libFuzzer binaries backed by a small reusable `dinoe-fuzz` library of bounded attack-surface harnesses, committed seeds, and a runner script. Root CI adds pinned `cargo-deny` and Miri jobs; a separate workflow runs fuzz smoke checks on PR/push and scheduled campaigns. Root production dependencies are adjusted only to remove unsound/unmaintained transitive code and to neutralize a dependency UB path while preserving MSRV 1.87, ABI 9, snapshot v15, and Apache-2.0 boundaries.

**Tech Stack:** Rust 1.87 MSRV / 1.96.1 stable / nightly-2026-07-02, cargo-fuzz 0.13.2 (libFuzzer), libfuzzer-sys 0.4.13, cargo-deny 0.22.3, Miri, GitHub Actions pinned SHAs.

**Spec:** Approved user request (2026-12-25): implement the Step 0.5 guardrail package recommended after Phase 0, with thorough research/comparison, no shortcuts, and full verification.

## Global Constraints

- Engine crates `#![forbid(unsafe_code)]`; only `dinoe-wasm` may contain FFI unsafe.
- WASM ABI 9 (0 imports, 73 exports) and snapshot v15 wire format remain unchanged (new `pub const`s are additive Rust API only).
- Apache-2.0 clean-room: no GPL/AGPL/unknown-license dependencies.
- MSRV 1.87 must stay truthful (`cargo +1.87.0 check --workspace --all-targets --locked`).
- No warnings/errors in fmt, clippy native+wasm `-D warnings`, tests, cargo-deny, Miri, or fuzz smoke.
- Pin external tools/actions by version + SHA/checksum; never use floating `latest`.

## Review Focus

- Snapshot fuzz target must reach postcard/validation beyond the FNV header checksum without accepting corrupted blobs.
- `postcard` default-feature removal must not change snapshot v15 serialization or any existing behavior.
- Forcing sha2 soft backend must not introduce unexpected-cfg warnings on Rust 1.87/1.96/wasm.
- Fuzz targets must bound memory/time (input limits, small guest limits) and must not create persistent host files or state.
- CI workflow YAML must be valid, pinned, least-privilege, and not make PR CI flaky/slow beyond reasonable limits.

---

### Task 1: Dependency policy and soundness hardening

**Files:**
- Modify: `Cargo.toml`, `Cargo.lock`
- Create: `.cargo/config.toml`, `deny.toml`
- Verify: `cargo deny check` (root + fuzz workspace later)

**Interfaces:**
- Produces: `cargo deny check` clean; MSRV-compatible dependency graph without `heapless`/`atomic-polyfill`; sha2 0.11.0 pinned + soft backend cfg.

- [x] **Step 1:** Run `cargo deny check` against baseline; record findings (`heapless` 0.7.17 unsound advisories, `atomic-polyfill` unmaintained, Windows duplicate transitive crates, unused license allowances).
- [x] **Step 2:** Disable postcard default features (`heapless-cas`) while keeping `use-std`; pin sha2 `=0.11.0`; add `.cargo/config.toml` soft backend for the aarch64 provenance UB detected by Miri; update lockfile.
- [x] **Step 3:** Finalize `deny.toml` (advisories deny unmaintained/unsound/yanked; bans deny duplicates/wildcards with explicit skips; permissive license allowlist; crates.io only) and verify `cargo deny check` prints no warnings and exits zero.
- [x] **Step 4:** Verify `cargo +1.87.0 check --workspace --all-targets --locked`, `cargo test --workspace --locked`, and clippy native+wasm `-D warnings`; confirm snapshot round-trip tests still pass.

### Task 2: Reusable fuzz harness and targets

**Files:**
- Create: `fuzz/Cargo.toml`, `fuzz/Cargo.lock`, `fuzz/src/lib.rs`, `fuzz/fuzz_targets/{elf,cpu,network,snapshot,fsimage,oci_layer,mcp,sandbox}.rs`, `fuzz/.gitignore`, `fuzz/run.sh`, `fuzz/README.md`, `fuzz/seeds/**`
- Modify: `crates/dinoe-core/src/lib.rs` (export snapshot wire constants for fuzz target)

**Interfaces:**
- Produces: `dinoe_fuzz::{elf, cpu, network, snapshot, fsimage, oci_layer, mcp, sandbox}` bounded byte-input harness functions; `./fuzz/run.sh smoke|campaign`.

- [x] **Step 1:** Export snapshot header constants (`SNAPSHOT_MAGIC`, `SNAPSHOT_VERSION`, `SNAPSHOT_HEADER_LEN`) with docs; add/extend unit test that helper-generated envelope matches `Sandbox::snapshot` header/version (or existing snapshot tests validate; add test if needed).
- [x] **Step 2:** Implement reusable harness library with bounds and deterministic setup; add per-target thin `fuzz_target!` wrappers.
- [x] **Step 3:** Generate committed seeds for all 8 targets; verify every seed parses as expected.
- [x] **Step 4:** Run `cargo +nightly fuzz build` and smoke each target (`-runs` small) locally; fix any crashes/harness mistakes; run a short local campaign for each and record stats; verify no workspace file dirt/state leaks.
- [x] **Step 5:** Run `cargo deny` on `fuzz/` manifest + `cargo fmt --manifest-path fuzz/Cargo.toml --all --check`; ensure warnings-free.

### Task 3: CI guardrails (cargo-deny, Miri, fuzz smoke, nightly campaign)

**Files:**
- Modify: `.github/workflows/ci.yml`
- Create: `.github/workflows/fuzz.yml`
- Verify: YAML parse, pinned SHAs/checksums, local Linux container checks where feasible.

- [x] **Step 1:** Add `dependency-policy` job downloading pinned cargo-deny 0.22.3 release asset with SHA-256 verification, running root + fuzz checks.
- [x] **Step 2:** Add `miri` job with pinned nightly-2026-07-02 + miri component running `cargo miri test --locked -p dinoe-wasm --lib` via `.cargo/config.toml` soft sha2 backend.
- [x] **Step 3:** Add `fuzz-smoke` job (or PR workflow) pinned nightly + cargo-fuzz 0.13.2 Linux tarball SHA-256, running `./fuzz/run.sh smoke`.
- [x] **Step 4:** Add `.github/workflows/fuzz.yml` with scheduled + workflow_dispatch campaign (60s/target default), corpus cache/artifact upload pinned SHAs, least-privilege permissions, timeout.

### Task 4: Documentation and feature security DoD

**Files:**
- Create: `docs/security/README.md` (trust model, guardrail commands, DoD checklist, triage, adding a fuzz target), `docs/research/2026-12-25-phase0.5-security-guardrails.md`
- Modify: `README.md`, `docs/superpowers/specs/2026-12-23-dinoe-design.md`, `docs/research/2026-12-25-phase0-security-audit.md`, `docs/superpowers/plans/2026-12-25-dinoe-phase0-audit-benchmark-dx.md`, `docs/superpowers/plans/2026-12-25-security-guardrails.md`

- [x] **Step 1:** Write research note comparing cargo-fuzz/libFuzzer vs afl.rs/AFL++/honggfuzz, cargo-deny vs cargo-audit, Miri/sanitizers/loom/kani; document new Phase 0.5 findings (heapless unsound, atomic-polyfill unmaintained, sha2 0.11.0 aarch64 UB) and chosen fixes/rationale/MSRV tradeoff.
- [x] **Step 2:** Write security guardrail/DoD docs with concrete checklist for new features/boundaries and limits.
- [x] **Step 3:** Update README/spec/audit/plan docs with verified evidence, tool versions/pins, target list, commands, results, and limitations.
- [x] **Step 4:** Rebuild release CLI/bench/WASM and re-embed SDK; rerun Dinoe benchmark + aggregate if WASM/size/hash changes; update hash/size/test counts wherever documented.

### Task 5: Final verification and delivery

- [x] **Step 1:** Run full local gates: fmt root+fuzz, clippy workspace+wasm `-D warnings`, fuzz workspace fmt/clippy/build, `cargo test --workspace --locked`, MSRV 1.87 check, cargo-deny root+fuzz, Miri dinoe-wasm, fuzz smoke all targets, release CLI/bench/WASM builds, Bun typecheck/tests.
- [x] **Step 2:** Run fresh read-only review of the guardrail diff (dependencies, fuzz targets, CI pins, docs); fix any findings with regression tests.
- [x] **Step 3:** Commit, push `main`, verify GitHub Actions CI including new security jobs and scheduled/manual fuzz smoke; record run/commit/hash in docs.
- [x] **Step 4:** Confirm clean tree, final CI green, and report results honestly including residual limits.

---

## Local execution record (2026-12-25)

- **Dependency/soundness:** `cargo-deny` 0.22.3 initially found `heapless 0.7.17`
  unsound advisories (RUSTSEC-2026-0574..0582) and unmaintained
  `atomic-polyfill` via postcard default features; `postcard` now uses
  `default-features = false, features = ["use-std"]` (lockfile pruned).
  Miri found `sha2 0.11.0` aarch64 hardware backend provenance UB; pinned
  `sha2 = "=0.11.0"` + `.cargo/config.toml` `sha2_backend="soft"` override
  (MSRV 1.87 preserved). `deny.toml` / `fuzz/deny.toml` pass with `-D warnings`.
- **Fuzz workspace:** `fuzz/` standalone workspace with 8 targets
  (`elf`, `cpu`, `network`, `snapshot`, `fsimage`, `oci_layer`, `mcp`,
  `sandbox`), thin targets + reusable bounded `src/lib.rs`, committed seeds
  (including live 1,059,959-byte snapshot, 36,421-byte fsimage, MCP legacy and
  modern `_meta` sequences), `run.sh` with explicit host target triple, env
  validation, locked metadata precheck, and sha2 soft cfg propagated through
  `RUSTFLAGS` (verified by `scripts/check-fuzz-sha2-soft.py`). MCP supports
  multi-line sequences; OCI gzip/zstd compute matching decompressed-tar
  digests. Fresh-corpus smoke passes all targets locally (`FUZZ_RUNS=16`) and
  in an Ubuntu 24.04 arm64 container (`FUZZ_RUNS=16`, fingerprint check
  verified); 10s/target local campaign
  executed 909,752 inputs with 0 crashes/timeouts. First Ubuntu dry-run caught
  the cargo-fuzz prebuilt-musl default target problem and reviewer audit caught
  cargo-fuzz RUSTFLAGS bypassing Cargo's soft sha2 cfg; both fixed and
  re-verified.
- **Miri:** exact `nightly-2026-07-02` toolchain; 8/8 `dinoe-wasm --lib` tests
  pass on macOS arm64 and Ubuntu 24.04 arm64 (~78s each); CI matrix adds
  `ubuntu-24.04-arm` so the forced soft sha2 backend is validated on aarch64
  and removal of the override would be caught.
- **Additional checks:** `scripts/check-unsafe-policy.sh` (forbid unsafe
  outside `dinoe-wasm`, `unsafe_op_in_unsafe_fn`), `scripts/check-wasm-abi.py`
  (0 imports + exact 73-export allowlist), both wired into `rust-and-sdk` CI.
- **Gates:** fmt root+fuzz clean; clippy native+wasm+fuzz `-D warnings` clean;
  `cargo test --workspace --locked` 552 passed / 70 suites / 0 failed/ignored;
  MSRV 1.87 check clean; release CLI/bench/WASM rebuilt; final WASM 1,575,478
  bytes sha256 `16c9e4823b37370cdc713fbbcbd912d9b6056cb0147770b8f37291ddd5666b4b`
  (0 imports, 73 exports, ABI 9); Bun typecheck + 101 tests / 5 files pass;
  benchmark rerun/aggregated and docs updated.
- **Workflows:** `.github/workflows/ci.yml` adds `dependency-policy`, `miri`,
  `fuzz-smoke`; new `.github/workflows/fuzz.yml` adds scheduled/manual campaign
  with cache + failure artifact upload; all action SHAs/checksums verified
  against remote tags/releases; YAML parses cleanly.

### Read-only review follow-ups (2026-12-25)

Two fresh read-only reviewers checked the guardrail diff. Findings fixed:
- HIGH: cargo-fuzz sets its own `RUSTFLAGS` and bypassed `.cargo/config.toml`
  sha2 soft-backend override -> `fuzz/run.sh` propagates `--cfg
  sha2_backend="soft"`, `scripts/check-fuzz-sha2-soft.py` verifies fingerprints
  in both fuzz CI jobs, docs record direct-invocation caveat.
- MEDIUM: MCP target only sent one line with a fresh server, so tool dispatch
  was unreachable -> multi-line (≤16) sequence support + legacy sequence and
  modern `_meta` seeds; cleanup uses unique timestamped dir, pre-clear, error
  logging.
- MEDIUM: fuzz caps below harness/production sizes -> raised effective caps,
  added live 1,059,959-byte snapshot seed and 36,421-byte fsimage seed, docs
  state harness vs effective caps and production-size residual.
- MEDIUM: Miri CI only x86_64 -> matrix adds `ubuntu-24.04-arm` (aarch64);
  wording clarified that it validates the forced soft backend and would catch
  removal of the override.
- MEDIUM: no automated unsafe-boundary / WASM ABI gates ->
  `scripts/check-unsafe-policy.sh` and `scripts/check-wasm-abi.py` added to CI.
- LOW: OCI compressed modes stopped at digest mismatch -> harness decompresses
  gzip/zstd with same flate2/ruzstd caps to compute matching diff_id so valid
  compressed layers reach tar parse/application; cargo-fuzz `--target`/seeds
  docs fixed; env validation/`--locked` metadata precheck added; `-D warnings`
  enforced on cargo-deny; triage skip policy clarified; container evidence
  corrected to Ubuntu 24.04 arm64 (`FUZZ_RUNS=16`, smoke+fingerprint+Miri
  passed; x86_64 covered by Ubuntu CI jobs); `check-unsafe-policy.sh` also
  rejects `allow(unsafe_op_in_unsafe_fn)`; shellcheck/actionlint clean;
  performance provenance updated to base `2dad553` + Phase 0.5 working tree.
Re-review confirmed no remaining blocking/high/medium issues; final campaign
stats refreshed to 909,752 inputs / 0 crashes.

### Final delivery evidence (2026-12-25)

- Commit `4c8a7fd` (Phase 0.5) pushed to `main`. GitHub Actions CI run
  `51776398646` completed **success** at 2026-12-25T11:20:01Z
  (https://github.com/mavec-ai/dinoe/actions/runs/51776398646): `msrv` (1.87.0),
  `rust-and-sdk` (unsafe policy, fmt, native/wasm clippy `-D warnings`, 552
  workspace tests, release WASM + exact ABI check, CLI smoke, Bun 1.3.14
  typecheck + 101 tests), `dependency-policy` (root + fuzz cargo-deny with
  `-D warnings`), `miri (ubuntu-latest)` and `miri (ubuntu-24.04-arm)` (8/8
  tests each), and `fuzz-smoke` (fuzz fmt/clippy, 8 targets × 16 runs,
  fingerprint check) all succeeded.
- Manual `Fuzz` workflow dispatch run `51776925117` (`seconds=5`) completed
  **success** at 2026-12-25T11:22:50Z
  (https://github.com/mavec-ai/dinoe/actions/runs/51776925117), validating
  scheduled/manual campaign execution, corpus cache restore/save, fingerprint
  check, and crash-artifact step wiring.
- Docs follow-up commit records these runs; docs-only CI verified green before
  final delivery; working tree clean.
