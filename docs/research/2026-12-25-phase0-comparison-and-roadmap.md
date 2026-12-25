# Dinoe Phase 0 — comparison synthesis and next-milestone recommendation

**Date:** 2026-12-25
**Inputs:** `2026-12-25-phase0-security-audit.md`,
`2026-12-25-phase0-performance-comparison.md`,
`2026-12-25-phase0-dx-study.md`, `bench/results/summary.*`.
**Status:** recommendation only; roadmap/spec product status is not changed
until the user accepts a direction.

## 1. Executive verdict

Phase 0 supports the corrected product direction: Dinoe is aiming to be a
**general-purpose agent computer** that is offline-deployable anywhere, with
strong sandboxing; Linux compatibility and developer experience are table
stakes, while Dinoe differentiates on:

1. **Portability/offline:** native hosts plus a zero-import WebAssembly engine
   that runs in Bun/Node/browsers without a hypervisor or daemon.
2. **Deterministic exact state:** virtual clock, seeded guest RNG, exact
   in-process `snapshot()`/`restore()`/`fork()` (measured 1.06 MB blob,
   1.58/1.64/0.038 ms), deterministic multi-process/thread semantics.
3. **Apache-2.0 clean-room engine** with a narrow host boundary (kernel has no
   host file/socket/process/DNS I/O; default-deny literal network policy;
   WASM 0 imports; MCP/named-store network-free).
4. **Policy/audit boundaries:** explicit network allowlists and host-mediated
   transports, safe malformed-input behavior, trusted-store/snapshot model.

At the same time, Phase 0 found and fixed real security defects, measured a
large interpreter-performance gap, and documented baseline DX gaps that block
real agent workflows. The evidence-based next milestone should remove the
**agent workflow blockers** first while preserving the differentiated engine
properties; raw CPU performance and full Linux/x86 compatibility are explicit,
measured tracks that must not be ignored or hidden behind sandboxing claims.

## 2. Security gate result

Three independent read-only audits covered all engine and host surfaces. All
27 findings (2 high, 9 medium, 15 low, 1 informational — see the audit report
for triage and exact fixes) were triaged: the 26 actionable findings were fixed
with regression coverage; the informational FFI hardening note is a documented
trusted-host residual risk.

- **High:** `mprotect` could add write permission to a read-only `MAP_SHARED`
  file mapping bypassing file write authorization; `openat(O_CREAT|O_EXCL)`
  followed a dangling final symlink instead of returning `EEXIST`.
- **Medium:** TS registry pulls used ambient proxy env; shared host transports
  replaced/cross-wired same-id sockets; CLI performed unbounded host reads for
  PROGRAM/`--stdin-file`; FP 2-source mask mis-executed FMAX/etc.; SIMD shift
  `U` bit mis-executed SLI/SQSHRUN/SQRSHRUN; pair-exclusive size decoding
  mis-executed CASP-W; exclusive monitor (`STXR`/`CLREX`) was unimplemented
  under multi-threading; TCP peer read EOF wrongly failed writes with SIGPIPE;
  UDP connect kept stale queued datagrams.
- **Low/medium hygiene:** crafted snapshot W^X acceptance, `next_tid`
  validation/allocation collision, `readv`/`writev` cumulative 1 MiB cap,
  SMOV decoding, ELF wasm32 `usize` truncation, WASM FFI phase/pointer
  precedence and stale error slot, `GuestMemory` allocation-before-validation,
  TS handle leak/path symlink normalization, TS `step_limit` network resume
  state, MCP host-path leakage, truthful MSRV 1.87 by removing let-chains, CI
  pinning/`--locked`/Bun pin, stale docs.
- **Residual/documented risks:** path-based open descriptors, simplified procfs
  FSCREDS (no dumpable check), FNV-1a snapshots are integrity not
  authentication (trusted blobs), UDP learned-peer policy, Bun/Node host
  half-close caveat, WASM FFI trusted-host pointer contract/OOM behavior.
  These must remain documented and are inputs to future hardening (e.g.,
  optional authenticated snapshot envelope).

No unresolved critical/high/medium audit finding remains after fixes and
read-only re-review. Determinism and the WASM ABI/snapshot contracts were
preserved (ABI 9, 0 imports, 73 exports; snapshot v15 wire-compatible; new
fields skipped from serialization).

## 3. Performance verdict

> **Phase 1 update (2026-12-25):** the profiling + safe-Rust fast-path spike
> recommended below was executed and measured. Dinoe native now runs
> `bench_cpu` in 54.788 ms (28.1× faster; 146.0 M guest steps/s), `bench_mem`
> in 50.582 ms (18.2×), `bench_sys` 6.361 ms (17.4×), `bench_fork` 6.375 ms,
> `bench_fs` 10.425 ms (23.5×); WASM/Bun `bench_cpu` is 65.642 ms (16.1×).
> Dinoe now beats nixvm (`rsemu`/`run-elf`) on all canonical workloads and the
> three representative BusyBox shell tasks (nixvm is 1.23× faster on the
> `rootfs_true` startup baseline); it remains behind native/JIT engines on
> CPU/memory and agent shell compute (see Phase 1 research note). The DX
> blockers and recommended DX-first ordering below are otherwise unchanged.

> **Phase 2/M4a gap-study update (2026-12-25):** the follow-up task battery
> (`bench/results/raw/gap_probes.json`; research:
> `docs/research/2026-12-25-m4a-comparative-gap-study.md`) confirms that the next
> priority is M4a agent-ready workflow, not a gVisor clone or JIT:
> deterministic shell/files/process probes already pass across Dinoe/Linux/
> gVisor/nixvm/unkernel/microsandbox, while Dinoe's concrete blockers are
> one-command image/template/doctor UX, package/network provisioning (an offline
> `apk` probe fails with unsupported syscalls 32=`flock` and 44=`fstatfs`;
> literal-IP `--net-allow` HTTP works but hostnames fail without DNS/TLS),
> PTY/persistent sessions, and a live `.dinoesnap` artifact. Recommended
> sequencing: **M4a1** content-addressed image/template cache + `dinoe run
> <image> -- cmd` + `doctor`/errors/agent docs + `flock`/`statfs` compatibility
> quick wins; **M4a2** host-mediated offline package/template provisioning +
> explicit pinned DNS/TLS gateway only if needed + PTY/sessions; **M4a3** live
> snapshot/fork artifact CLI/TS/WASM/MCP. M4b Linux/x86-64 compatibility and
> M4c deterministic JIT remain evidence-gated; clean-room/determinism/WASM ABI/
> default-deny guardrails remain non-negotiable.

> **M4a1 delivery update (2026-12-26, 0.18.0):** M4a1 is implemented and
> verified in `docs/research/2026-12-25-m4a1-image-cache-compat.md`:
> content-addressed image cache + `dinoe pull` / `image ls|rm` / cached-image
> `run` + `doctor --json` + typed JSON errors/hints + agent docs +
> `flock`/`statfs`/`fstatfs` (131 syscalls). The refreshed 0.18.0 gap battery
> no longer hits unsupported 32/44; `apk` now hits unsupported 39/40
> (`umount2`/`mount`) and reports the non-repository package warning, so M4a2
> offline provisioning/PTY sessions and M4a3 live snapshot artifacts remain the
> next milestones.

- **Keep:** tiny native RSS (~3.3–4.3 MB), cold WASM process ~24.6 ms, fast
  in-process snapshot/restore/fork, consistent guest outputs across engines.
- **Gap (Phase 0 baseline):** guest CPU interpretation is **~6–9× slower than nixvm's pure
  software interpreter** and hundreds of times slower than native/JIT
  execution (CPU loop: Dinoe native 1,537 ms; Dinoe WASM 1,058 ms; nixvm rsemu
  173 ms; Linux 3.0 ms; unkernel JIT 4.1 ms). Dinoe WASM is ~1.45× faster than
  Dinoe native on this host and should be profiled before backend work.
  (Phase 1 closed the nixvm/software-interpreter gap; native/JIT gap remains.)
- **Fair comparisons:** gVisor is near-native for CPU/memory but ~1.7 µs per
  syscall, ~105 µs/fork, ~14.6 ms sandbox startup; microsandbox is ~14 ms warm
  exec, ~0.35–0.41 s cold, ~424 ms fork, with native guest speed; unkernel's
  real-kernel-in-WASM + guest JIT reaches native-class loop throughput.
- **Decision:** performance is a real product blocker for CPU-heavy guests but
  not the first workflow blocker (Dinoe cannot yet run a normal package-managed
  userland/PTY session end-to-end). Fund a focused profiling + deterministic
  fast-path/JIT feasibility spike alongside the DX milestone; do not rewrite
  the CPU blindly before profiling and before establishing which agent workloads
  matter.
  (Phase 1 delivered the profile/fast paths: 28.1× native CPU, beats nixvm;
  no deterministic JIT was justified yet — further block-decoder/JIT work is
  deferred until CPU-heavy workloads justify its audit/portability cost.)

## 4. DX verdict

Competitors have made **image → command → shell/PTY → files → package install →
snapshot/fork → MCP/SDK** a one-line, agent-readable flow (Daytona/E2B cloud,
microsandbox local microVM, Docker baseline). Dinoe currently has:

- a fast engine, named store, OCI/rootfs import and an MCP server;
- but no bundled/pullable rootfs/image default command, no shell/PTY/session
  streaming, no DNS/open network or package-install path (`apk add curl` hit
  step budget without progress in the live probe), no live-machine snapshot
  artifact in CLI/TS/MCP, high-friction registry flags, no Python SDK/agent
  skill/`llms.txt`, and terse error UX.

Dinoe's differentiators are real and worth preserving, but they do not excuse
missing table stakes. The next milestone should close the baseline agent
workflow gaps.

## 5. Ranked options for the next milestone

| Option | Scope | Impact | Effort / risk | Recommendation |
|---|---|---|---|---|
| **A. Agent-ready Linux runtime & DX foundation** | Local image/template cache + one-command run; host-mediated package/network provisioning (opt-in, audited); guest PTY/shell and streaming sessions; live `.dinoesnap` artifact end-to-end (CLI/TS/WASM/MCP); `doctor`/agent docs/error hints; interpreter profiling + JIT feasibility spike (profiling/fast-path part completed in Phase 1; comparative gap study completed in Phase 2 — prioritized M4a1→M4a3) | Very high: makes Dinoe usable for real agent tasks; unlocks evaluation against Daytona/E2B/microsandbox | High effort; medium risk if policy/trust boundaries are designed and audited per feature | **Recommended next milestone** (proposed M4a below) |
| **B. JIT/native backend first** | Fast-path interpreter + deterministic WASM JIT/native tier | High for CPU-heavy guests | Very high effort/risk; does not fix package install/shell/sessions/snapshots | Reject as sole next milestone; include profiling/spike in A and schedule real implementation after A (or parallel spike) |
| **C. Linux/x86-64 compatibility first** | x86-64 guest backend, missing syscalls/glibc/proc completeness, broad userland compatibility | Very high for “any agent workload” | Very high effort/risk; large audit surface; still needs A's provisioning/shell | Strong candidate for M4b after A; scope with real workloads + audit gates |
| **D. Live snapshot/fork productization only** | `.dinoesnap`, auth/integrity, CLI/TS/MCP, deterministic replay/fork UX | High differentiation, moderate effort | Medium risk (trust model, network snapshot policy) | Fold into A (not standalone; without images/shell/package install its value is under-used) |
| **E. Hosted cloud platform / open guest internet** | SaaS parity or default network/DNS | Low near-term leverage; conflicts with offline/default-deny focus | High operational/security risk | Reject for now; keep explicit host gateways opt-in |

## 6. Proposed next milestone: **M4a — Agent-ready Linux runtime & DX foundation**

**Goal:** Make a realistic agent session work end-to-end locally/offline-first,
with Dinoe's deterministic/no-hypervisor/clean-room guarantees intact, while
measuring the CPU backend gap.

**Scope (suggested stories):**

1. **One-command image/template workflow + local content cache.**
   - `dinoe pull/run <image|template> -- <cmd>` using a content-addressed local
     store; build templates from host rootfs, local OCI layout or allowlisted
     OCI pull; sensible cache reuse and `--digest`/pin support; documented
     clean-room/license boundary (no GPL/third-party binaries committed; pulls
     record digests/license metadata).
   - `dinoe run` default guest entry (`sh -c`/shell when present in the image)
     with host file/volume-like preloads; streaming `copy`/file APIs.
   - Registry UX simplification: named allowlist profiles/templates or
     guided `doctor` diagnostics while preserving explicit allowlisting and
     no ambient proxy/DNS.
2. **Host-mediated package/network provisioning (opt-in, default deny).**
   - Design and implement one or both explicit patterns: (a) host-side
     package/mirror preparation into the guest image/cache, and/or (b) pinned
     hostname/DNS/TLS egress gateway with exact allowlists, certificate
     handling, deterministic-clock/RNG caveats and audit logs. Prove `apk`/`pip`
     install works for a prepared template with explicit policy; no open guest
     DNS/host sockets; no ambient proxies; pure engine stays host-I/O free.
   - Decide determinism contract for gateway modes (deterministic local engine
     operations vs explicit host-timing/network mode); document it.
3. **Interactive shell/PTY and persistent sessions.**
   - Guest PTY (`/dev/ptmx`/pts or equivalent bounded implementation),
     `dinoe shell` / `exec -it` with signals, resize, streaming, detach/attach;
     named session lifecycle (`start/attach/stop`, timeouts, resource caps) in
     CLI and Node/TS control SDK; MCP streaming/progress-safe exec semantics.
   - Keep scripted/non-PTY deterministic behavior; isolate PTY host streaming
     as an explicitly non-deterministic mode when needed.
4. **Live machine snapshot artifact end-to-end.**
   - Versioned `.dinoesnap` CLI export/import/restore/fork; TS SDK + WASM ABI
     exports (ABI bump if needed) for snapshot/restore; MCP tools; explicit
     trusted-blob warning + optional authenticated envelope design (e.g.,
     host key/HMAC) and rejection of non-snapshotable live network state;
     tests for cross-host/native↔WASM restore determinism where supported.
   - Distinguish clearly in docs/CLI between filesystem `snap` and live
     machine snapshots.
5. **DX polish and diagnostics.**
   - `dinoe doctor` (engine/WASM version, ABI, limits, host network policy,
     snapshot/PTY prerequisites), shell completions, concise aliases, consistent
     JSON errors/hints (e.g., budget reached → suggest limits), Python SDK
     skeleton or documented REST/CLI contract if needed, `llms.txt`/agent
     skill/docs, example recipes for “agent runs a command, edits files, runs
     tests, snapshots/fork”.
6. **Performance profiling + deterministic backend spike (time-boxed).**
   - Profile native/WASM hot paths (CPU decode, `GuestMemory` page lookup,
     `run_steps` bookkeeping/reconcile shared, syscall copy); publish flamegraph
     breakdown and fast-path prototype measurements; evaluate deterministic
     WASM block JIT vs native tier against benchmark suite; produce a
     go/no-go plan (implementation likely M4c or parallel).
7. **Security/verification for every story.**
   - Threat-model update + independent read-only audits + deterministic
     malformed/fuzz corpora + regression tests; preserve default-deny, WASM
     0-import/ABI discipline, Apache-2.0 clean-room, CI pinned/locked/MSRV.

**Suggested split (updated by the Phase 2 addendum above):** M4a1 =
content-addressed image/template cache + one-command `dinoe run` +
`doctor`/errors/agent docs + `flock`/`statfs` compatibility quick wins (unblocks
`dinoe run <image>`); M4a2 = host-mediated offline package/network provisioning
(explicit pinned gateway only if needed) + PTY/persistent sessions; M4a3 = live
`.dinoesnap` artifact + TS/WASM/MCP exposure. x86-64/Linux compatibility and
interpreter/JIT implementation move to M4b/M4c, each gated by the same
audit/benchmark discipline.

**Explicit non-goals for M4a:** default open guest internet/DNS, ambient
proxy environment support, cloud SaaS/accounts, copying GPL/unkernel/gVisor
code, weakening determinism/snapshot integrity/audit gates, or claiming
competitive performance before the measured gaps close.

**Acceptance signals:**

- A new user can go from install to running a real shell command in an image
  and installing an explicitly allowed package in minutes, offline-first or via
  documented host gateway; `apk`/`pip` proof on a template with audit logs.
- An agent can run streaming shell sessions, upload/download files, take and
  restore/fork a live `.dinoesnap` from CLI/TS/MCP, and get actionable errors.
- All security/audit/fuzz gates green; benchmark suite reports alongside
  baseline so improvements/regressions are measured; no unresolved
  critical/high/medium findings.
- Clear plan/decision for Linux/x86-64 compatibility and CPU backend after
  profiling/real-workload benchmarks.

## 7. Decision requested

Approve **Option A (M4a)** as the next milestone, or choose a different
ordering (for example x86-64/compatibility first or JIT-first). Once approved,
update the spec/roadmap status and write the corresponding implementation
plan; until then Phase 0 remains research/audit evidence plus fixes.
