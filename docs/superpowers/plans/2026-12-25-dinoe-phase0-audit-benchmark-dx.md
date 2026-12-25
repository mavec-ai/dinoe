# Dinoe Phase 0 — Audit, Benchmark, Comparison, and DX Study Plan

> **For agentic workers:** Execute task-by-task with checkable evidence. No product
> feature changes are in scope until this plan completes and the next milestone is
> selected from the evidence.

**Goal:** Establish a verified security, performance, Linux-parity, competitor, and
developer-experience baseline for Dinoe 0.17.0 before selecting the next milestone.

**Architecture:** Keep the deterministic engine and M3h2d feature surface frozen. Add
independent read-only security audit coverage plus deterministic fuzz/property/malformed
corpora; build a reusable release benchmark harness that runs the same static AArch64
fixtures across Dinoe native, Dinoe WASM/Bun, real Linux arm64, and feasible comparator
engines; produce architecture/feature/performance/DX comparisons with pinned upstream
revisions and explicit measured-vs-unmeasured boundaries; finish with a ranked DX gap
matrix and evidence-based roadmap recommendation.

**Tech Stack:** Rust 1.96.1 workspace, Bun 1.3.14, Zig 0.17.1, Docker arm64 Linux Alpine
3.22.4/Ubuntu, static AArch64 guest ELF benchmark fixtures, Criterion-free deterministic
wall-clock/instruction-count harnesses, upstream gVisor/unkernel/nixvm/microsandbox
feasibility probes, and public DX docs for Daytona/E2B/Docker/microsandbox/gVisor.

**Spec:** User-approved Phase 0 direction (2026-12-25) following M3h2d 0.17.0 / spec §24
and the existing engine/DX landscape notes in `docs/research/2026-12-23-*.md`.

## Global Constraints

- No feature expansion before the audit gate: only security/correctness fixes with
  regression tests, benchmark/audit tooling, research docs, and CI/doc updates.
- Preserve Apache-2.0 clean-room boundaries; never copy code from unkernel (GPL) or other
  projects; all comparison work is black-box/architecture/API-level with pinned sources.
- Engine crates stay `#![forbid(unsafe_code)]`; `dinoe-wasm` remains the only `unsafe` FFI
  boundary; WASM stays 0 imports with 73 exports at ABI 9; kernel performs no host
  socket/path/process/DNS calls; MCP/named-store stay network-free/default-deny.
- All security findings must be verified against code or a reproduction before claiming
  a bug; every accepted fix gets a regression test; no unresolved critical/high/medium
  findings at completion.
- Benchmarks must be reproducible, release-profile, multiple-run (warmup + median/p95),
  record host/tool/version details, and distinguish measured results from assumptions or
  N/A comparisons. Do not gate CI on noisy wall-clock numbers.
- No shortcut, no fabricated comparison numbers, no unverified upstream claims. Record
  exact URLs/commit SHAs/license observations where public sources are used.
- Finish with `cargo fmt --all -- --check`, workspace + wasm clippy `-D warnings`,
  `cargo test --workspace`, Bun typecheck/tests, clean working tree, and, if code/docs are
  committed, push + CI verification consistent with repository discipline.

## Review Focus

1. **Audit false negatives:** host/WASM FFI pointer or length errors, snapshot validation
   bypasses, malformed ELF/CPU/syscall/network parser panics, path/symlink escapes, and
   unbounded resource use.
2. **Benchmark fairness:** same guest binary/workloads across engines, startup vs execution
   isolation, warmup/median/p95, release builds, architecture/platform limitations stated
   explicitly, and no comparing clouds to local processes as raw numbers.
3. **Comparator feasibility:** gVisor/unkernel/nixvm/microsandbox/Docker can only be measured
   where the host/runtime actually permits; infeasible comparisons must include exact
   blockers/probe logs and still provide architecture/feature/DX evidence.
4. **DX quality:** actual commands/API steps for a realistic agent task (run/exec, package
   install/network, persistence, snapshot/fork, errors, docs/MCP); measure Dinoe friction
   against Daytona/E2B/Docker/microsandbox instead of hypothesizing.
5. **Roadmap discipline:** recommendations must follow from audit/benchmark/DX evidence,
   keep deterministic core guarantees, and explicitly state tradeoffs (compatibility,
   network/DNS/TLS, persistence, performance/JIT, x86-64).

---

### Task 1: Security audit, fuzz/property corpus, and fixes

**Files:** audit report `docs/research/2026-12-25-phase0-security-audit.md`; new
fuzz/property/corpus harness under `crates/` or `scripts/` as appropriate; regression tests
in affected crates; README/spec claims corrected only where evidence requires.

- [x] **Step 1:** Freeze baseline `cc675fc`; write scope/threat model and audit checklist
  covering WASM FFI, ELF, CPU, memory, kernel/syscalls, snapshot/restore, network policy/
  codecs/transports, control/store, OCI/registry, MCP, CLI, TS SDK, dependencies/licenses.
- [x] **Step 2:** Run three independent read-only security audits; triage every finding as
  confirmed bug / intentional-documented / false positive with code or reproduction.
- [x] **Step 3:** Add and run deterministic fuzz/property/malformed-input coverage for the
  highest-risk parsers/validators (ELF, CPU decoder, network codec/policy, snapshot
  envelope/state, WASM FFI bounds, OCI/MCP JSON/path surfaces) with bounded runtime; keep
  reproducible corpus/scripts.
- [x] **Step 4:** Fix every confirmed security/correctness bug with a regression test;
  update docs/claims if needed; run targeted + full gates.
- [x] **Step 5:** Re-audit confirmed fixes read-only; record findings/fixes/residual risks
  in the audit report; commit only after no unresolved critical/high/medium finding.

### Task 2: Reusable benchmark harness and Dinoe baseline

**Files:** benchmark guest sources/ELF fixtures under `bench/`; Rust/Bun/Python benchmark
runner(s) under `bench/`; results under `bench/results/` or docs; no production feature
changes.

- [x] **Step 1:** Define metrics/workloads: startup/noop, integer CPU loop (fixed
  iterations + checksum), memory copy/sum, syscall loop (`getpid`/`getuid`/`clock_gettime`),
  fork/process create, TCP/UDP loopback echo if feasible, snapshot/restore/fork cost/size,
  memory/RSS, WASM module size/instantiation. Record deterministic step/instruction counts
  where available plus multiple-run wall time.
- [x] **Step 2:** Build reproducible static AArch64 benchmark guest binaries (Zig/guest C,
  committed with source/build script) and a release benchmark runner for Dinoe native
  in-process and Dinoe CLI, plus Dinoe WASM/Bun in-process and end-to-end.
- [x] **Step 3:** Run warmup + multiple measured iterations; record host/CPU/OS/versions,
  raw results, median/p95, and methodology limitations; validate checksums/outputs match
  real Linux guest execution.
- [x] **Step 4:** Profile Dinoe hot spots if results show large gaps; document interpreter/
  syscall/memory/startup breakdown and whether optimization/JIT/native backend becomes a
  milestone candidate. Do not implement feature/JIT changes in Phase 0.
- [x] **Step 5:** Commit benchmark harness/sources/results summary; run tests/gates.

### Task 3: Real-Linux oracle and comparator feasibility/benchmarks

**Files:** `bench/` comparator scripts, pin files/logs; research report
`docs/research/2026-12-25-phase0-performance-comparison.md`.

- [x] **Step 1:** Run Linux arm64 Docker baseline (Alpine 3.22.4, root/uid where relevant)
  on the exact guest benchmark binaries; compare results/checksums and record host/container
  overhead methodology (in-container repeated execution, noop subtraction where justified).
- [x] **Step 2:** Feasibility probes for gVisor `runsc`, unkernel, nixvm, microsandbox,
  Docker/Firecracker/E2B/Daytona local paths as available on this host; pin upstream
  commits/versions and licenses; capture exact blockers/logs when a runtime cannot execute.
- [x] **Step 3:** Run apples-to-apples SAM guest workloads on every feasible engine/backend;
  otherwise provide architecture/feature/limit comparison marked N/A with evidence. Include
  Dinoe JIT/interpreter discussion based on measured hotspots and comparator execution
  models (KVM/HVF/ptrace/WASM JIT/kernel-WASM).
- [x] **Step 4:** Produce detailed tables: performance per workload, startup, memory,
  snapshot/fork capability, Linux compatibility, sandbox/network model, license, portability;
  separate measured numbers from qualitative comparison.
- [x] **Step 5:** Commit reproducible scripts/pins/report; verify no unverified claims.

### Task 4: DX study and roadmap recommendation

**Files:** `docs/research/2026-12-25-phase0-dx-study.md` and
`docs/research/2026-12-25-phase0-comparison-and-roadmap.md`.

- [x] **Step 1:** Inspect current public docs/quickstarts/APIs for Daytona, E2B,
  microsandbox, Docker, gVisor, and Dinoe (pinned date/source URLs); capture actual
  commands/SDK shapes for common agent workflows: run/exec, interactive/persistent session,
  files, package install/network, snapshots/fork, errors, MCP/agent docs.
- [x] **Step 2:** Run an honest Dinoe DX friction assessment: concrete attempts/steps for
  hello/echo/shell, rootfs/OCI/package provisioning, network/DNS, persistence/session,
  snapshot/fork, SDK/Bun/CLI errors; record failure modes and operator/agent effort.
- [x] **Step 3:** Build evidence-backed gap matrix and ranked top DX fixes/milestone options
  (e.g., host-side package/network gateway, clock/RNG/TLS mode, persistent session/PTY,
  templates/rootfs, x86-64/perf, `.dinoesnap`); include expected impact/effort/risk.
- [x] **Step 4:** Deliver recommendation for next milestone with rationale grounded in
  audit/perf/DX evidence; explicitly decide position vs head-on agent computer goal and
  update spec/roadmap status only if accepted/approved by user.
- [x] **Step 5:** Final verification: all gates green, working tree clean, docs consistent,
  fresh read-only review of research/fixes, commit/push and record CI if code/docs changed.

---

## Acceptance criteria for Phase 0

- Security audit report has no unresolved critical/high/medium findings; all fixes have
  regression tests and full gates pass.
- Benchmark harness is reproducible and results (native, WASM/Bun, Linux arm64, feasible
  comparators) are recorded with raw methodology/measurements; infeasible comparisons
  include verified blockers.
- DX study contains concrete workflow comparisons and a ranked gap/roadmap recommendation.
- No production features added; repository docs/claims match evidence; final commit/push/CI
  (if made) green and working tree clean.


---

## Phase 0 execution record (2026-12-25)

- **Security audit (Task 1):** 3 fresh independent read-only audits at baseline
  `cc675fc` found 27 findings (2 high, 9 medium, 15 low, 1 informational); all
  26 actionable findings fixed with regression tests; informational FFI
  allocation/pointer hardening accepted as documented trusted-host residual
  risk. New deterministic fuzz/malformed corpus:
  `crates/dinoe-audit/tests/phase0_fuzz_contract.rs`,
  `crates/dinoe-wasm/src/audit_tests.rs`,
  `sdk/typescript/test/phase0_fuzz.test.ts`. Full record:
  `docs/research/2026-12-25-phase0-security-audit.md`.
- **Benchmark harness (Task 2):** `bench/` guest sources (`bench_noop`,
  `bench_cpu`, `bench_mem`, `bench_sys`, `bench_fork`, `bench_fs`), committed
  static fixtures, `crates/dinoe-bench` native runner,
  `bench/run_dinoe.py` + `run_dinoe_wasm.ts` + `wasm_module.ts`, raw results
  and `bench/results/summary.{md,json}`. Final release WASM: 1,575,478 bytes,
  sha256 `16c9e4823b37370cdc713fbbcbd912d9b6056cb0147770b8f37291ddd5666b4b`,
  0 imports, 73 exports, ABI 9; Dinoe suite rerun on the final build and
  aggregated with the pinned comparator results.
- **Real Linux + comparator feasibility (Task 3):** Linux arm64 Alpine 3.22.4
  in Docker measured; gVisor release-20261224.0 (`runsc -ignore-cgroups do`),
  nixvm v0.0.18 (`run-elf` rsemu), unkernel npm 0.3.0-261211-8c60aa6 (Node 24
  in Docker; Bun 1.3.14 crash documented), microsandbox v0.8.7 (local HVF)
  measured with identical stdout checksums; Daytona/E2B N/A (hosted).
  Results/report: `docs/research/2026-12-25-phase0-performance-comparison.md`.
- **DX + roadmap (Task 4):** `docs/research/2026-12-25-phase0-dx-study.md`,
  `docs/research/2026-12-25-phase0-comparison-and-roadmap.md`; recommendation
  Option A (agent-ready Linux runtime & DX foundation) pending user approval.
  Ranked DX gaps: image/rootfs/template + package/network provisioning,
  shell/PTY/streaming sessions, live snapshot artifact end-to-end, then
  compatibility/perf tracks.
- Final gates, read-only re-review confirmations, commit/push and CI evidence
  are recorded below after completion.

### Final verification evidence (2026-12-25)

- Read-only re-reviews: engine and host/TS/control/CI reviewers verified all 26
  actionable fixes and raised only low follow-ups (restored-VMA `may_write`
  reconstruction, stale CPU comments, explicit clone reservation clearing,
  `network_complete` precheck, empty rootfs/layout path rejection, terminal
  network-run cleanup in `finally`, bounded bench load, sanitized RSS command
  paths); all fixed with additional tests (`552` workspace tests, `101` Bun
  tests after the CI Linux-proxy follow-up below). No unresolved
  critical/high/medium findings.
- Final gates on the post-re-review tree: `cargo fmt --all -- --check`;
  `cargo clippy --workspace --all-targets --locked -- -D warnings`; wasm32
  `dinoe-wasm` clippy `-D warnings`; `cargo test --workspace --locked` (552
  passed / 70 suites / 0 failed / 0 ignored); `cargo +1.87.0 check --workspace
  --all-targets --locked`; release CLI/bench and wasm32 release builds; Bun
  `tsc --noEmit` and `bun test` (101 passed / 5 files after the registry
  transport follow-up). Final WASM: 1,575,478
  bytes, sha256 `16c9e4823b37370cdc713fbbcbd912d9b6056cb0147770b8f37291ddd5666b4b`,
  0 imports, 73 exports, ABI 9.
- Final Dinoe benchmark rerun on that build (`bench/results/raw/dinoe.json`
  sanitized of developer absolute paths; `summary.{md,json}` regenerated; all
  engine stdout checksums matched).
- **Delivery:** commits `ec1c478` (Phase 0 implementation/docs) and `c957bde`
  (raw `node:net`/`node:tls` registry transport after first CI surfaced Bun
  1.3.14 Linux proxy-env behavior) pushed to `main`. CI run `51715090696` for
  `c957bde` completed **success** at 2026-12-25T03:16:52Z; both `msrv` and
  `rust-and-sdk` jobs green (workspace tests, native+wasm clippy, release
  builds, CLI smoke, Bun typecheck, 101 SDK tests). First run `51713572603`
  failed only the 7 TS registry tests before the transport fix. Docs follow-up
  records this run; its docs-only CI is verified green and working tree clean.

## Phase 0.5 follow-up (2026-12-25)

The Step 0.5 guardrail package recommended at the end of Phase 0 was approved
and implemented in a follow-up increment: `cargo-deny` dependency policy,
Miri over `dinoe-wasm`, a standalone `cargo-fuzz` workspace with eight bounded
targets/seeds, PR fuzz-smoke and scheduled campaign workflows, and the
new-feature security Definition of Done. It also fixed three dependency/tooling
findings (Miri sha2 0.11.0 aarch64 UB, postcard→heapless unsound advisories /
atomic-polyfill unmaintained, Windows duplicate skip hygiene). See
`docs/research/2026-12-25-phase0.5-security-guardrails.md`,
`docs/security/README.md`, and
`docs/superpowers/plans/2026-12-25-security-guardrails.md`.
