# M4a Comparative Gap Study Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** Produce an evidence-backed comparative gap study of Dinoe versus gVisor, nixvm, microsandbox, E2B/Daytona and unkernel, backed by a reusable agent-task probe battery, and turn it into a concrete M4a priority plan without cloning third-party code or weakening Dinoe's security/determinism guarantees.

**Architecture:** Keep runtime probes independent of engine code in `bench/`: an in-repo shell probe suite under `bench/gap_probes/scripts/`, pure validation helpers in `bench/gap_harness.py`, in-container execution in `bench/gap_probes_driver.py`, and host orchestration in `bench/run_gap_probes.py`. The runner records raw JSON under `bench/results/raw/gap_probes.json` and verifies deterministic probe outputs. Research synthesis lives in `docs/research/` and updates the benchmark/roadmap docs; engine source code is not modified.

**Tech Stack:** Python 3 stdlib, POSIX shell probes, existing pinned Alpine 3.22.8 rootfs and comparator artifacts (`target/phase0/engines/`, `target/phase1/alpine-rootfs`), Docker on the arm64 Colima profile, microsandbox `msb` 0.8.7, Node 24 unkernel SDK, Markdown docs.

**Spec:** `docs/superpowers/specs/2026-12-23-dinoe-design.md` and `docs/research/2026-12-25-phase0-comparison-and-roadmap.md` (M4a scope), with Phase 1 evidence in `docs/research/2026-12-25-phase1-performance-optimization.md`.

## Global Constraints

- Apache-2.0 clean-room boundary: do not copy third-party source; use black-box execution, official docs and architecture notes only; GPL unkernel stays black-box; no GPL/third-party binaries committed.
- Default-deny/security invariants and Phase 0.5 guardrails remain untouched: no new `unsafe`, no dependency changes, no network calls from the guest beyond explicit tests, no ambient proxies/DNS.
- All deliverables must be reproducible and honest: missing/unavailable engines are reported as N/A, not fabricated; probe outputs are recorded verbatim (truncated) with status/errors.
- No warning/error/failed test; Python code passes stdlib unittest + `py_compile`, shell scripts pass `sh -n`, docs/claims match raw evidence, existing benchmark raw output remains valid.
- Keep the working tree clean of generated rootfs, comparator binaries, `__pycache__`, and downloaded docs; only committed probes/harness/docs/raw evidence belong in git.

## Review Focus

- Probe harness hanging or leaking processes on package/network probes (must enforce per-probe timeouts and clean up containers/sandboxes/HTTP servers in `finally` blocks).
- Misleading cross-engine comparisons (different guest images/harness environments, stripped stdout, `/dev` chroot artifacts) must be labeled with the exact rootfs/environment; deterministic checks only apply where expected output is truly engine-independent.
- Missing capability probes silently dropped; every engine result must include every declared probe or an explicit error/NA status, and deterministic comparisons must fail on mismatch.
- Raw JSON must include host/date/git/artifact/rootfs/image digests and exact probe commands, and must reject drift like `run_agent_workloads.py` does.
- Documentation recommendations must be traceable to observed evidence or cited official docs; no claims that Dinoe already implements M4a features, and no suggestion to clone code or break determinism/clean-room boundaries.

---

### Task 1: Probe suite and pure gap-harness helpers

**Files:**
- Create: `bench/gap_probes/scripts/{shell_basic,files_edit,process_pipeline,tool_inventory,package_offline}.sh`
- Create: `bench/gap_harness.py`
- Test: `bench/test_gap_probes.py`

**Interfaces:**
- `bench/gap_harness.py` exposes:
  - `PROBES: tuple[str, ...]` = deterministic probes plus capability probes; `DETERMINISTIC_PROBES: tuple[str, ...]`; `EXPECTED_STDOUT: dict[str, str]` for deterministic probes; `PROBE_TIMEOUT_SECONDS = 20`.
  - `validate_probe_layout(scripts_dir: Path) -> list[str]` returning missing/invalid script names (empty = valid).
  - `normalize_result(*, status: str, exit_code: int | None, stdout: str, stderr: str, duration_ms: float, steps: int | None = None, unsupported_syscalls: list[int] | None = None, command: str | None = None) -> dict` (strips trailing whitespace/newlines on stdout/stderr, truncates to 4096 chars, sets optional fields).
  - `status_for_exit`, `check_special_probes`, `sanitize_command`; `validate_payload` also recomputes deterministic output status/exit-code checks and `special_checks`.
  - `check_deterministic_outputs(engine_cases: dict[str, dict[str, dict]]) -> dict` returning `{"all_match": bool, "details": [...]}` by comparing `.stdout.strip()` to `EXPECTED_STDOUT` for declared deterministic probes across every engine/case.
  - `validate_payload(payload: dict) -> list[str]` checking metadata keys, all engines have all probes, and deterministic checks agree with recomputation.
- Script contracts: each script exports `PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`, uses only BusyBox/Alpine base commands, and exits 0 for capability probes even when a tool is absent (reports `tool=0` or `no-apk`).

- [x] **Step 1: Write failing tests for the pure helpers/layout**

Create `bench/test_gap_probes.py` with unittest cases asserting:
- `validate_probe_layout` reports missing `package_offline.sh` for an empty temp dir and reports no issues for a directory containing all probe scripts.
- `normalize_result` trims trailing whitespace, truncates >4096 chars to 4096, preserves exit/steps/unsupported fields, and rejects unknown status values with `ValueError` (statuses: `ok`, `nonzero`, `timeout`, `error`, `skipped`).
- `check_deterministic_outputs` succeeds for matching deterministic outputs and reports engine/case detail on mismatch (ignores capability probes).
- `validate_payload` accepts a minimal valid payload with all engines/probes and rejects missing probe keys or declared deterministic mismatch.

Run: `python3 -m unittest bench/test_gap_probes.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'bench.gap_harness'` (or missing functions).

- [x] **Step 2: Create the in-repo shell probe scripts**

Write `bench/gap_probes/scripts/shell_basic.sh`, `files_edit.sh`, `process_pipeline.sh`, `tool_inventory.sh`, `package_offline.sh` exactly as specified in Interfaces. Deterministic expected values:
- `shell_basic`: `shell-ok`
- `files_edit`: `grep_count=1\nsha256=b0d5fcac7492427d0767380786c6d7843c342299a8a447ac2ccc8deaa78ca153`
- `process_pipeline`: `a,b,c,\nchild-job\nwait=ok`
- `tool_inventory`: reports `apk|python3|node|gcc|make|curl|wget|git` as `name=1/0` using `command -v`
- `package_offline`: `no-apk` if absent; otherwise prints `apk_version=...` and up to 3 lines of `apk add --no-cache --no-network --repositories-file /tmp/gap-empty-repos /nonexistent-gap.apk` output (empty local repo prevents network access), ending `package_probe=done`.

Verify syntax: `for f in bench/gap_probes/scripts/*.sh; do sh -n "$f"; done`
Expected: exit 0, no output.

- [x] **Step 3: Implement `bench/gap_harness.py`**

Implement constants and pure functions above with stdlib-only typing/imports; no side effects at import time. Keep error messages explicit and ASCII. Use a single `VALID_STATUSES = frozenset({"ok", "nonzero", "timeout", "error", "skipped"})`.

- [x] **Step 4: Run unit tests**

Run: `python3 -m unittest bench/test_gap_probes.py -v`
Expected: all tests PASS; `python3 -m py_compile bench/gap_harness.py` exits 0.

### Task 2: Runtime probe runner across engines

**Files:**
- Create: `bench/gap_probes_driver.py` (inside Linux/gVisor/nixvm containers)
- Create: `bench/gap_probes/comparators/unkernel_probe.mjs`
- Create: `bench/run_gap_probes.py` (host orchestrator)
- Test: integration run + `bench/test_gap_probes.py` payload/special/status checks (28 tests)

**Interfaces:**
- `bench/run_gap_probes.py` CLI: `python3 bench/run_gap_probes.py` (no required args; needs local `target/release/dinoe`, rootfs, pinned engines; prints `wrote <path>`, exits non-zero on deterministic mismatch or missing required assets). Writes `bench/results/raw/gap_probes.json` with:
  - `metadata`: host/git/dinoe binary hash/rootfs tree digest/images/comparator artifact hashes/probe definitions/expected deterministic outputs/tool command notes.
  - `engines`: keys `dinoe_cli`, `linux`, `gvisor`, `nixvm`, `unkernel`, `microsandbox`; each has `metadata` and `cases` keyed by every probe in `PROBES`.
  - `special_probes`: `dinoe_literal_http` and `dinoe_hostname_http` results (local host HTTP server on loopback, explicit `--net-allow 127.0.0.1:PORT`), with status/stdout/stderr/exit/steps/unsupported syscalls.
  - `deterministic_checks`: result of `check_deterministic_outputs` on all engines/cases; runner returns exit 1 if not all_match.
- Each case row shape: `{"status": ..., "exit_code": ..., "stdout": ..., "stderr": ..., "duration_ms": ..., "steps": optional, "unsupported_syscalls": optional}` plus `command` description.
- `bench/gap_probes_driver.py ENGINE --rootfs-source /src-root --workdir /agent-work --timeout-seconds 20` runs each script once with a process-group timeout using `chroot` for linux/gvisor and nixvm `run --root`, catches spawn/timeout errors per probe, and returns JSON with `engine`, `metadata`, `cases`.
- `bench/gap_probes/comparators/unkernel_probe.mjs`: mounts `/work` from `/agent-work`, boots `createKernel`, runs `sh /work/<script>.sh` for each probe with 20s timeout, returns JSON `{engine:"unkernel", metadata, cases}`.
- Host runner normalizes all results via `gap_harness.normalize_result`, records `duration_ms` measured around each invocation, uses fixed timeout 20s, names Docker containers and force-removes them in `finally`, removes the microsandbox sandbox in `finally`, and shuts down/joins the local HTTP server in `finally`. It records repo-relative/sanitized commands, engine runner metadata, runtime bundle hashes and writes raw JSON only after all checks pass.

- [x] **Step 1: Write failing tests for new pure helpers** in `bench/test_gap_probes.py`:
  - `decode_dinoe_json` valid/malformed shapes; `sanitize_command`; strict special/deterministic checks; payload/runtime-bundle/special-checks validation; runner write-after-delivery-gate.
  - Driver `run_probe` non-UTF-8 output isolation.
  Run and observe expected failures before implementing.

- [x] **Step 2: Implement in-container driver and unkernel probe**, then run a **one-engine smoke** for Linux (`docker run ... python3 /driver.py linux ...`) and verify JSON has all 5 probes, deterministic outputs match expected, capability outputs are captured.

- [x] **Step 3: Implement host orchestrator `run_gap_probes.py`** for Dinoe, Linux, gVisor, nixvm, unkernel, microsandbox and Dinoe literal/hostname HTTP special probes; add metadata digest checks (reuse expected hashes/digests from `run_agent_workloads.py`; fail on mismatch).

- [x] **Step 4: Run full probe battery**
  Run: `python3 bench/run_gap_probes.py`
  Expected: writes `bench/results/raw/gap_probes.json`; deterministic_checks.all_match true; all 6 engines have all 5 probe cases; special HTTP literal succeeds (`gap-http-ok`) and hostname fails (DNS bad address or equivalent); exit 0.
  Run: `python3 -m unittest bench/test_gap_probes.py -v` → all pass.

- [x] **Step 5: Inspect and record** probe results for package/pty/tools/process/file findings; ensure no hangs/leaks (check `docker ps`/`ps` for stray server; cleanup in finally).

### Task 3: Comparative research, architecture dissection, and M4a plan

**Files:**
- Create: `docs/research/2026-12-25-m4a-comparative-gap-study.md`
- Modify: `docs/research/2026-12-25-phase0-comparison-and-roadmap.md` (Phase 2 addendum pointer/priorities)
- Modify: `bench/README.md` (task battery usage/results)
- Modify: `README.md` (link to new research doc + concise evidence summary, only verified results)
- Maybe modify `docs/superpowers/specs/2026-12-23-dinoe-design.md` if a durable design decision is recorded (append §28 comparative-gap findings/M4a direction if appropriate).

Content requirements for the research doc:
- Sources & method: versioned local artifacts, official docs URLs accessed 2026-12-25 (gVisor architecture/platform/compatibility, microsandbox v0.8.7 README, nixvm v0.0.18 README, local Daytona/E2B docs under `target/phase0/dx/`, unkernel README), clean-room statement.
- Measured task battery results table + raw file reference with exact findings:
  - shell/files/process baseline behavior and timing;
  - tool inventory differences per image;
  - package offline behavior and Dinoe unsupported syscalls (`flock=32`, `fstatfs=44`) observed;
  - Dinoe literal-IP HTTP allowlist works vs hostname failure; package manager/network gaps;
  - any PTY/device probe results with explicit harness caveats.
- Deep dives:
  - gVisor: Sentry/Gofer/Netstack/platforms, compatibility scope and published limitations, checkpoint/restore/rootfs snapshots, what to use as behavioral oracle vs what not to clone (Go/native-only/large surface; no source copy).
  - nixvm: closest peer; feature breadth vs Dinoe; software vs HVF/KVM; where Dinoe wins (Phase 1 interpreter/snapshot/determinism) and where nixvm leads (userland breadth, image/network/session/control/GUI etc); reusable seams/lessons without code copy.
  - microsandbox: local-first product surface (one-command OCI, doctor, sessions/exec, snapshots/fork, SDK/MCP/skills/secrets), measured battery; adopt ergonomics, not hypervisor/cloud control plane.
  - E2B/Daytona: API/domain primitives (templates, snapshots, pause/resume, forks, PTY/streaming, files, typed errors/lifecycle, MCP/skills), what maps to local-first Dinoe, what to defer (cloud/billing/accounts).
  - unkernel: brief black-box JIT/perf comparator reminder, GPL boundary, no code copy.
- Gap matrix: capability × Dinoe now × best peer × evidence (battery/doc) × priority/severity × M4a workstream; include statuses honestly; no fabricated N/A.
- Concrete M4a plan: M4a1 image/template cache + one-command run + doctor/errors + docs/skills; M4a2 package/network provisioning + PTY/sessions; M4a3 live snapshot artifact CLI/TS/WASM/MCP + optional auth envelope; sequence, acceptance criteria, security DoD per feature, architecture seams (`dinoe-control`/new image cache module, host gateway policy layer, kernel tty seam only if PTY in guest, snapshot envelope), benchmark gates, and anti-goals (no gVisor clone, no open DNS/default network, no GPL code, no premature JIT).
- Explicitly list current Dinoe gaps and what not to copy; call out quick-win candidates (e.g., flock/fstatfs compatibility + error hints) but do not claim implemented.

- [x] **Step 1:** Collect official gVisor architecture/platform/compatibility facts via webfetch and local docs; cite URLs and key facts accurately.
- [x] **Step 2:** Write research doc with measured tables from `gap_probes.json` and Phase 1/0 evidence.
- [x] **Step 3:** Update roadmap addendum, bench README, README links; keep historical docs consistent.
- [x] **Step 4:** Verify all numbers/paths against raw JSON; no stale/unverified claims.

### Task 4: Verification, review, commit/push/CI

- [x] Run `python3 -m unittest bench/test_gap_probes.py -v` (28 tests), `python3 -m py_compile bench/gap_harness.py bench/run_gap_probes.py bench/gap_probes_driver.py`, shell syntax checks, `python3 bench/run_gap_probes.py` (fresh), and verify deterministic checks + special probes.
- [x] Re-run `python3 bench/aggregate.py` (unchanged canonical/agent raw validates) and fast repo checks (`cargo fmt --all -- --check`, `./scripts/check-unsafe-policy.sh`, `python3 scripts/check-wasm-abi.py target/...`); no Rust code changed, so full Rust tests/lints/Miri/fuzz are covered by CI. No compiler warnings because no Rust changes.
- [ ] Dispatch independent read-only review of new harness/docs/raw evidence; fix all real findings; re-verify.
- [ ] Commit delivery (harness + probes + raw JSON + docs) and push `main`; watch CI run green; record CI run/commit in docs follow-up and push; verify docs-only CI green; confirm clean tree.

## Progress ledger

- Setup: plan saved 2026-12-25; work directly on `main` per user instruction (prior delivery commits on main); TDD for `bench/gap_harness.py`/tests and integration checks.
- Task 1: complete — probe scripts + `gap_harness.py` + 28 unittest cases pass (`python3 -m unittest bench/test_gap_probes.py -v`), shell syntax clean.
- Task 2: complete — driver/unkernel/host runner implemented; full battery run wrote `bench/results/raw/gap_probes.json` with deterministic_checks all_match=true, special_checks literal_ok=true/hostname_blocked=true, 6 engines × 5 probes + 2 Dinoe special probes.
- Task 3: complete — `docs/research/2026-12-25-m4a-comparative-gap-study.md`, roadmap addendum, spec §28, bench README, README bullet; deep dives and gap matrix recorded.
- Task 4: local verification + first review fixes complete — first read-only review found no blockers; fixed deterministic status/exit validation, special_checks strictness/recomputation, write-after-validation, ETIMEDOUT classification, unkernel metadata naming, prerequisite list, sanitized commands, runtime bundle hashes, driver process-group timeout/error isolation, Docker named-container cleanup, stale timings removed, doc caveats/splits synced, and expanded tests to 28. Re-verification pending; commit/push/CI pending.

## Local verification snapshot

- `python3 -m unittest bench/test_gap_probes.py -v` → 28 tests OK.
- `python3 -m py_compile bench/gap_harness.py bench/gap_probes_driver.py bench/run_gap_probes.py bench/test_gap_probes.py` → OK.
- `for f in bench/gap_probes/scripts/*.sh; do sh -n "$f"; done` → OK.
- `python3 bench/run_gap_probes.py` → wrote `bench/results/raw/gap_probes.json` (re-run after review fixes); exit 0; deterministic/special checks true, runtime bundle hashes verified, sanitized commands, no absolute host paths.
- `python3 bench/aggregate.py` → canonical/agent raw still validate (`stats_valid=true`, `agent=true`); summary unchanged.
- `cargo fmt --all -- --check`, `./scripts/check-unsafe-policy.sh`, `python3 scripts/check-wasm-abi.py target/wasm32-unknown-unknown/release/dinoe_wasm.wasm`, `git diff --check` → clean.
- Pending: reviewer findings triage/fixes, commit/push, CI verification, docs follow-up with run ID, final clean-tree check.
