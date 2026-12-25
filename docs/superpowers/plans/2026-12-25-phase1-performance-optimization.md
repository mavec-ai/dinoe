# Phase 1 performance optimization plan and verification ledger

**Date:** 2026-12-25
**Scope:** profile and optimize the interpreter/kernel hot path after Phase 0.5
guardrails; benchmark canonical and representative agent workloads against
pinned comparators; evaluate the nixvm/gVisor/unkernel question honestly;
document and verify all gates. Base commit `633975b`.

## Goals and constraints

- Beat nixvm with measured evidence before considering a JIT; never claim
  unmeasured performance.
- Preserve determinism (instruction/syscall/step/timer/shared-mapping order),
  snapshot v15 wire compatibility, WASM ABI 9 (0 imports, 73 exports), MSRV
  1.87, Apache-2.0 clean-room dependencies, and `#![forbid(unsafe_code)]`
  outside `dinoe-wasm`.
- Keep Phase 0.5 security guardrails green: cargo-deny (root + fuzz), Miri,
  cargo-fuzz workspace/seeds/smoke/fingerprint, unsafe/WASM ABI scripts.
- Prefer small, reusable, profile-driven safe-Rust changes; no JIT until a
  separate design addresses determinism, code-cache invalidation, safety and
  snapshot/fork semantics.

## Implementation checklist

- [x] Capture baseline profile (`sample`, release debug-info build): per-step
  `poll_wakeups`/`ignored_mask`/scheduler bookkeeping ~87% of samples.
- [x] Remove idle signal/block scan allocations and O(NSIG) bit scans
  (`dinoe-kernel`: `poll_wakeups`, `ignored_mask`).
- [x] Add timer-aware batched CPU accounting with exact per-instruction
  fallback when CPU timers are active (`dinoe-kernel`: `sys_timer.rs`).
- [x] Add bounded `run_steps` instruction batching with exact boundaries for
  step limit, quantum, syscall, fault, signal, and shared-mapping
  reconciliation; keep `select_task` fast path; compute `total_mapped_pages`
  only on syscall paths (`dinoe-core`).
- [x] Disable batching when any address space has shared mappings after a
  regression test caught stale alias visibility (`map_alias=0`).
- [x] Add no-allocation scalar/pair memory accessors with cross-page
  validate-before-mutate, shared dirty tracking, and aligned single-page
  `fetch_u32` page cache with `exec_generation` invalidation (`dinoe-mem`).
- [x] Replace `Vec` per-access helpers in CPU load/store and atomics paths
  (`dinoe-cpu`: `load_store.rs`, `atomics.rs`).
- [x] Add 8 regression tests: cross-page scalar correctness/atomic permission
  failures, shared dirty/write-generation, fetch-cache invalidation and page
  switching/permission loss, pair-load fault address/register atomicity,
  chunked shared-fixture exact steps/output, chunked CPU-timer exact steps/
  output.
- [x] Re-profile post-change CPU/memory paths; record remaining hotspots and
  JIT tradeoffs in the research note.
- [x] Add reproducible representative agent workload harness/scripts with a
  pinned Alpine 3.22.8 rootfs, deterministic tar.gz/log fixtures, exact stdout
  checks, and Dinoe/Linux/gVisor/nixvm/unkernel/microsandbox runners
  (`bench/agent/`, `bench/agent_driver.py`, `bench/run_agent_workloads.py`).
- [x] Rerun canonical Dinoe suite (native/CLI/WASM/snapshot/RSS/module),
  comparators (Linux/gVisor/nixvm/unkernel/microsandbox), and aggregate into
  `bench/results/`.
- [x] Write research/comparison/verification notes and update docs/README/spec.

## Correctness safeguards

- Guest virtual clock advances only when all tasks are blocked; batching is
  disabled whenever the running thread's process has active CPU timers, so
  timer expiry cannot be skipped.
- Shared mappings (including cross-address-space aliases and file writeback)
  keep per-instruction reconciliation; the batch path is never used with any
  shared page present.
- A batch ends before any syscall/fault/signal/retry/quantum/step-limit
  boundary; returned step counts remain exact.
- New host-only memory fields are `#[serde(skip)]`; snapshot/restore and fork
  retain deterministic wire bytes and clone-owned cache state.
- No `unsafe` added; WASM exports/imports and dependency set unchanged.

## Verification checklist

Measured/verified results are recorded below and in
`docs/research/2026-12-25-phase1-performance-optimization.md`.

- [x] `cargo fmt --all -- --check` and fuzz workspace fmt check
- [x] `./scripts/check-unsafe-policy.sh`; `python3 scripts/check-fuzz-sha2-soft.py`
- [x] `cargo clippy --workspace --all-targets --locked -- -D warnings`
- [x] `cargo clippy --locked -p dinoe-wasm --target wasm32-unknown-unknown -- -D warnings`
- [x] `cargo +nightly-2026-07-02 clippy --manifest-path fuzz/Cargo.toml --all-targets --locked -- -D warnings`
- [x] `cargo test --workspace --locked` — 560 tests / 70 suites (0 failed, 0 ignored)
- [x] `CARGO_TARGET_DIR=target/msrv187 cargo +1.87.0 check --workspace --all-targets --locked`
- [x] `target/tools/cargo-deny --locked check -D warnings` and fuzz manifest check (both clean)
- [x] `FUZZ_RUNS=16 ./fuzz/run.sh smoke` (8 targets, 3,468 executed inputs, 0 failures; final log) + fuzz smoke fingerprint check
- [x] `cargo +nightly-2026-07-02 miri test --locked -p dinoe-wasm --lib` (8/8, 63.34 s; final log)
- [x] Bun `typecheck` + `bun test` (SDK) (101 pass / 5 files)
- [x] Release CLI/bench/WASM builds; WASM ABI check (`0 imports`, `73 exports`;
  1,585,995 bytes, sha256 `aa324276…`); SDK embed build
- [x] Canonical + comparator + agent benchmark rerun and aggregate all stdout
  checks (`canonical=true`, `large=true`, `agent=true`)
- [x] Commit `8eaec68` pushed to `main`; CI run `51805070423` success (all jobs: msrv, rust-and-sdk, dependency-policy, miri x86_64+aarch64, fuzz-smoke)
- [x] Final docs follow-up commit records the run; docs-only CI verified before final delivery

## Evidence paths

- Measurements: `bench/results/raw/*.json`, `bench/results/summary.md`,
  `bench/results/summary.json`.
- Research/comparison: `docs/research/2026-12-25-phase1-performance-optimization.md`.
- Harness: `bench/README.md`, `bench/agent/`, `bench/run_agent_workloads.py`,
  `bench/agent_driver.py`.
- Verification logs (ignored): `target/phase1_gates_final.log`,
  `target/phase1_gates.log`, `target/prof/*`.

## Local verification log

- `cargo fmt --all -- --check`, fuzz workspace fmt: clean.
- `scripts/check-unsafe-policy.sh`, `scripts/check-fuzz-sha2-soft.py`: clean.
- Native/WASM/fuzz clippy with `-D warnings`: clean.
- Workspace tests: **560 passed, 0 failed, 0 ignored** across 70 binaries/doc-test
  suites (final log `target/phase1_gates_final.log`).
- MSRV `1.87.0` workspace check: clean.
- cargo-deny root and fuzz policies (`-D warnings`): advisories/bans/licenses/
  sources all ok.
- Fuzz smoke `FUZZ_RUNS=16`: all 8 targets ran, sha2-soft fingerprint verified.
- Miri `nightly-2026-07-02`, `dinoe-wasm --lib`: 8/8 passed.
- Bun 1.3.14: `bun run typecheck` clean, `bun test` 101 pass / 0 fail across
  5 files.
- Release builds: CLI (sha256 `a90fb42c…`), bench (sha256 `ce4f546a…`), WASM
  (`1,585,995` B, sha256 `aa324276…`, 0 imports/73 exports) and SDK embed
  built; CLI smoke via benchmarks; WASM ABI script passed.
- Benchmarks: `run_dinoe.py`, `run_comparators.py linux gvisor nixvm unkernel
  microsandbox`, `run_agent_workloads.py`, `aggregate.py` all passed with
  `canonical/large/agent` stdout and recomputed-statistics checks true.
- Read-only review findings fixed: unkernel speedup ratio, agent rootfs
  labeling/metadata, nixvm range/rootfs-baseline qualifications, asserted
  rootfs/comparator/binary hashes, aggregate stdout+stats re-verification,
  unkernel even-n median, pair-load fault address preservation, eight targeted
  regression tests, and documentation wording/numbers.
- Final local gate run (`target/phase1_gates_final.log`) exit 0: fmt/policy/
  clippy clean; 560 workspace tests / 70 suites; MSRV clean; cargo-deny root+
  fuzz clean; fuzz smoke 8/8 targets / 3,468 inputs + fingerprint; Miri 8/8
  (63.34 s); release CLI/bench/WASM + ABI 0/73 + SDK embed; Bun typecheck +
  101 tests / 5 files.
- Delivery commit `8eaec68` pushed to `main`; GitHub Actions CI run
  `51805070423` completed success at 2026-12-25T15:15:07Z
  (https://github.com/mavec-ai/dinoe/actions/runs/51805070423): `msrv`,
  `rust-and-sdk` (fmt, native+wasm clippy, 560 workspace tests, release
  WASM/CLI, ABI 0/73, CLI smoke, Bun typecheck + 101 tests),
  `dependency-policy`, `miri` x86_64+aarch64 and `fuzz-smoke` all succeeded.
  This docs follow-up commit records the run; its docs-only CI is verified
  green before final delivery.
