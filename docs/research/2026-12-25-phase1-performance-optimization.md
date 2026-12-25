# Dinoe Phase 1 — interpreter profiling and optimization (2026-12-25)

> Scope: profile-driven optimization of Dinoe's AArch64 interpreter/kernel hot
> path on top of Phase 0.5 (`633975b`), preserving determinism, snapshot v15,
> WASM ABI 9, `#![forbid(unsafe_code)]`, MSRV 1.87 and the security guardrails.
> Raw evidence: `bench/results/raw/{dinoe,linux,gvisor,nixvm,unkernel,microsandbox,agent_workloads}.json`;
> generated tables: `bench/results/summary.md` / `summary.json`; harness notes:
> `bench/README.md`; plan/verification ledger:
> `docs/superpowers/plans/2026-12-25-phase1-performance-optimization.md`.

## 1. Executive summary

Phase 1 profiled the interpreter and removed per-instruction bookkeeping,
allocation and lookup overhead rather than changing CPU architecture. No JIT,
AOT compiler, `unsafe` code or dependency change was introduced.

Measured on the same Apple M3 arm64 host (release builds; 5 measured iterations
unless noted; all expected stdout checks matched across engines):

| Metric (median) | Phase 0 baseline | Phase 1 | Change |
|---|---:|---:|---:|
| Native `bench_cpu` (1M loops) | 1,537.143 ms | **54.788 ms** | 28.1× faster |
| Native `bench_mem` (2 passes / 1 MiB) | 920.941 ms | **50.582 ms** | 18.2× faster |
| Native `bench_sys` (60k syscalls) | 110.943 ms | **6.361 ms** | 17.4× faster |
| Native `bench_fork` (200 forks) | 8.525 ms | **6.375 ms** | 1.34× faster |
| Native `bench_fs` (20 fs rounds) | 244.602 ms | **10.425 ms** | 23.5× faster |
| Native guest throughput (`bench_cpu`) | ~5.20 M steps/s | **146.0 M steps/s** | 28.1× |
| CLI `bench_cpu` / `bench_mem` / `bench_sys` | 1,549.616 / 923.120 / 114.372 ms | **55.516 / 49.785 / 8.867 ms** | 27.9× / 18.5× / 12.9× |
| WASM/Bun `bench_cpu` | 1,057.886 ms | **65.642 ms** | 16.1× faster |
| WASM/Bun `bench_mem` | 654.633 ms | **59.688 ms** | 11.0× faster |
| Snapshot resume (50k partial `bench_cpu`) | 298.823 ms | **10.424 ms** | 28.7× faster |
| WASM module size / imports / exports | 1,575,478 B / 0 / 73 | 1,585,995 B / 0 / 73 | ABI 9 preserved |

- **nixvm:** Dinoe now beats nixvm on every canonical workload and on all three
  representative BusyBox shell tasks. Excluding `bench_noop`, Dinoe native is
  2.7–6.5× faster, WASM/Bun 2.3–5.3× faster and CLI 2.3–4.6× faster; on
  `bench_noop` Dinoe is also faster in all modes (native 0.013 vs 2.878 ms,
  WASM 0.041 vs 2.878 ms, CLI 2.536 vs 2.878 ms). On the three agent shell
  tasks Dinoe CLI is 1.8–2.1× faster than nixvm; on the `rootfs_true` startup
  baseline nixvm is 1.23× faster (9.656 vs 11.879 ms). This compares against
  nixvm's software `rsemu`/`run-elf` and `run --root` paths in the arm64
  container; nixvm's HVF/KVM paths were not exercised.
- **gVisor / unkernel:** Dinoe still loses on native/JIT compute and memory:
  native `bench_cpu` is 4.3× slower than gVisor and 14.5× slower than
  unkernel; `bench_mem` is 5.1×/25.8× slower. On agent workloads Dinoe CLI is
  30×/17× slower than gVisor and 6.9×/9.3× slower than warm unkernel `vm.exec`
  on `shell_math`/`log_analyze`, and 2.8×/10.2× slower on `archive_manifest`.
  Dinoe is faster than gVisor on canonical syscalls/fork (18.4×/6.2× faster),
  canonical filesystem (1.23× faster) and startup (CLI noop 2.536 ms vs
  10.565 ms; native in-process 0.013 ms), and starts far before unkernel's
  cold boot (64.0 ms create / 175.6 ms boot-to-first-exec canonical; 58.7 ms
  agent boot-to-create). Dinoe is not approaching unkernel's JIT or gVisor's
  Linux-compatibility breadth overall.
- **Verdict:** the nixvm-beating objective is met with measured evidence; the
  gVisor/unkernel bar is partially met only for startup, syscall-heavy and
  snapshot/fork paths, not for CPU/JIT-style compute or full Linux compatibility.
  JIT remains an explicit, unstarted option with substantial determinism,
  safety and portability work required before it could be justified.

## 2. Method

- **Host:** Apple M3 (arm64), macOS 27.3.1, 8 logical CPUs (agent metadata:
  `platform=macOS-27.3.1-arm64-arm-64bit-Mach-O`, kernel 27.3.0). Dinoe
  native/CLI/Bun ran directly on macOS; Linux/gVisor/nixvm/unkernel ran in
  arm64 Linux Docker containers on the `colima-dh` profile (4 vCPU, 4 GiB, kernel
  `6.8.0-117-generic`); microsandbox v0.8.7 ran its HVF microVM directly on macOS.
- **Dinoe artifacts:** release `dinoe-cli` (SHA-256 `a90fb42c…`, 5,839,264 B)
  and `dinoe-bench` (SHA-256 `ce4f546a…`, 1,491,552 B); WASM module
  **1,585,995 bytes**, SHA-256
  `aa324276044ed937c4af5d8ddff709f1304710e2090168ae106a7606d7a1e592`,
  **0 imports**, **73 exports**, ABI 9, compiled 2.85 ms / instantiated
  0.17 ms in Bun/JSC; cold Bun process to noop run 24.52 ms.
- **Pinned comparator inputs (verified at run time):**
  - Linux / nixvm driver image `python:3.11-alpine3.22`
    (`sha256:a4fc589b…`), guest kernel `6.8.0-117-generic` aarch64.
  - gVisor `release-20261224.0`, spec 1.2.1, binary SHA-256 `53e58ff2…`,
    `runsc -ignore-cgroups do --quiet --`, image `python:3.11-slim-bookworm`
    (`sha256:239247b4…`).
  - nixvm v0.0.18 (linux-aarch64) binary SHA-256 `b9604ba1…`;
    canonical runner uses `run-elf` (`rsemu` backend), agent runner uses
    `nixvm run --root <full Alpine rootfs>`.
  - unkernel npm `0.3.0-261211-8c60aa6` (package metadata SHA-256 `33aa2d4e…`)
    on Node 24 (`node:24-bookworm-slim`, `sha256:57701ab7…`); canonical harness
    boot-to-create 63.99 ms / boot-to-first-exec 175.57 ms; the agent harness
    booted one VM in 58.73 ms. Guest is unkernel's base busybox image (no
    distro), BusyBox 1.37.0.
  - microsandbox `msb 0.8.7` binary SHA-256 `5f2392c9…`, Alpine base image
    digest `sha256:b5ac4df5…` (guest Alpine 3.25.1, BusyBox 1.38.0); warm
    `msb exec`; canonical `msb create` 384.22 ms / cold `msb run` 351.08 ms.
- **Representative agent workloads:** a pinned Alpine 3.22.8 aarch64 rootfs
  extracted from `alpine:3.22.8` (`sha256:49340b34…`; 524 filesystem entries,
  8,531,961 file bytes, tree SHA-256
  `53a025b0a3be29e2f15277abcdfb571b83b7a55a4ce7e7e660af25c012aa2a93`) with
  committed BusyBox shell scripts in `bench/agent/scripts/` and deterministic
  generated inputs (`input.tar.gz` 5,408 B, SHA-256 `d450195c…`; `input.log`
  49,033 B, SHA-256 `d333780a…`):
  - `shell_math`: 1,200-iteration shell arithmetic loop (`34,866,796` Dinoe steps).
  - `archive_manifest`: extract 32-file tar.gz, count files, hash all files and
    hash the manifest (`5,282,069` Dinoe steps).
  - `log_analyze`: grep/awk/sed/sort/uniq/head/sha256 pipeline over 1,000 log
    lines (`37,298,912` Dinoe steps).
  - `rootfs_true`: dynamic BusyBox startup baseline (`151,660` Dinoe steps).
  Dinoe (preload/rootfs), Linux (chroot), gVisor (chroot), and nixvm (`--root`)
  execute the exact pinned Alpine 3.22.8 rootfs; unkernel executes its base
  BusyBox 1.37.0 guest image and microsandbox its cached Alpine 3.25.1 /
  BusyBox 1.38.0 image. All engines matched expected stdout after stripping
  trailing whitespace (`bench/results/summary.json`
  `agent_workloads.output_checks.all_match=true`). The runner asserts Docker
  image digests, the rootfs tree digest/size, comparator artifact SHA-256
  values, and records Dinoe binary SHA-256 values; `bench/aggregate.py`
  additionally re-verifies agent stdout and stored statistics from `raw_ms`.
  Invocation semantics: fresh CLI/process per iteration for Dinoe CLI, Linux
  `chroot`, gVisor `runsc do` + `chroot`, nixvm `run --root` and microsandbox
  warm `msb exec`; unkernel times warm `vm.exec` inside one booted VM (its boot
  time is reported separately, not included in workload medians).
- **Statistics:** warmup then measured iterations; raw values are in
  `bench/results/raw/`; tables report medians and p95; aggregation recomputes
  stored median/mean/p95/n from `raw_ms` and fails on mismatch. Details and
  caveats are in `bench/README.md`.
- **Tree/artifact identity:** measurements were recorded on base commit
  `633975b` with the Phase 1 optimization working tree applied
  (`git_dirty=true` in raw metadata), before the delivery commit; the binary
  and WASM SHA-256 values, comparator hashes and fixture/rootfs hashes above
  identify the measured artifacts.

## 3. Profiling evidence and changes

### 3.1 Baseline profile (before Phase 1)

`sample` on the release benchmark binary (`target/prof/bench_cpu_sample_sym.txt`,
4 s; artifacts are ignored) attributed roughly **87% of samples** to
per-instruction `poll_wakeups`/`ignored_mask` work (`run_steps` ~1,764 of 2,024
samples) while `CpuState::step` itself was only ~407 samples. The root causes
were structural rather than CPU decode:

- `poll_wakeups` allocated a `tids()` vector and scanned signal/block state on
  every guest instruction, including the completely idle common case.
- `ignored_mask` looped all `NSIG` signals even with no pending bits.
- `account_guest_instruction` re-fetched process/timer state per instruction.
- `run_steps` called `total_mapped_pages` and `select_task` (collecting task IDs
  into a `Vec`) plus `reconcile_shared` on every instruction.
- Every guest load/store/fetch went through `GuestMemory::read`/`write` helpers
  that allocated `Vec`s or performed repeated `BTreeMap` lookups.
- After the first batching pass, re-profiling showed `run_steps` loop overhead,
  `CpuState::step`, `fetch_u32`, `poll_wakeups`, accounting/reconcile and
  `load_store`/`atomics` memory paths as the remaining hotspots.

### 3.2 Implemented changes

1. **`crates/dinoe-kernel/src/process.rs`** — `ignored_mask(pending, actions)`
   returns `0` immediately for no pending signals and iterates only set bits
   (`pending & !SIGKILL`).
2. **`crates/dinoe-kernel/src/lib.rs`** — `poll_wakeups` has an idle fast path
   (no pending shared/private signals or blocked threads → return without
   allocation) and skips idle threads on the slow path.
3. **`crates/dinoe-kernel/src/sys_timer.rs`** — `account_guest_instruction`
   captures timer-active state before mutable borrows; new
   `thread_has_active_cpu_timers(tid)` and `account_guest_instructions(tid, n)`
   batch CPU time accounting and fall back to exact per-instruction timer
   expiry whenever the process has active CPU timers.
4. **`crates/dinoe-core/src/lib.rs`** — `select_task` only builds the task-ID
   vector when a reschedule search is actually needed; `total_mapped_pages` is
   computed only on syscall paths; `run_steps` runs bounded instruction batches
   (up to remaining step budget and remaining `SCHED_QUANTUM`, 1024) when the
   current thread has no active CPU timers **and no address space has shared
   mappings**. Boundaries still handle signals, syscall retries, syscall
   traps, CPU faults, scheduler quantum and step limits exactly; batched
   accounting and shared reconciliation happen before any boundary handling.
5. **`crates/dinoe-mem/src/lib.rs`** — scalar no-allocation accessors
   `read_u8/u16/u32/u64` and `write_u8/u16/u32/u64` with `read_fixed`/
   `write_fixed` single-page fast paths and atomic validate-before-mutate
   cross-page paths; `fetch_u32` single-page aligned lookup with a
   `RefCell` per-address-space page cache invalidated by an
   `exec_generation` counter (bumped on map/unmap/protect/refresh and writes to
   executable pages); new host-only fields are `#[serde(skip)]` so snapshot
   v15 wire bytes are unchanged. Shared dirty-page marking and write-generation
   bumps are preserved. The `RefCell` cache makes `GuestMemory` `!Sync` (it
   remains single-threaded engine state; no repository contract or embedding
   requires `Sync`).
6. **`crates/dinoe-cpu/src/load_store.rs`** and **`atomics.rs`** — replace
   per-access `Vec` helpers with scalar/pair stack paths, preserving
   sign/zero extension, alignment, page-crossing, permission, exclusive/atomic
   error semantics and the original base-address fault reporting when a pair's
   second element faults.
7. **Correctness regression found and fixed during this phase:** an early
   batching implementation broke shared-mapping alias visibility
   (`map_alias=0` in `shared_mapping_contract` / CLI shared fixture): a write
   through one shared mapping was not reflected to an alias in the same batch
   before batch-end reconciliation. Batching is now disabled whenever any
   address space has shared mappings, restoring exact per-instruction
   reconciliation while keeping the fast path for ordinary guests.
8. **New regression tests (8 total):**
   `crates/dinoe-mem/tests/memory_contract.rs` covers scalar cross-page
   reads/writes, permission/error atomicity, fetch-cache invalidation across
   code writes/map/protect/unmap/remap/executable writes/shared executable-page
   refresh, scalar shared-dirty/write-generation behavior, and fetch-cache page
   switching plus permission denial; `crates/dinoe-cpu/tests/isa_contract.rs`
   pins pair-load second-element fault address/register atomicity;
   `crates/dinoe-core/tests/shared_mapping_contract.rs` runs the shared fixture
   in 333-step chunks and matches full-run steps/stdout exactly;
   `crates/dinoe-core/tests/timer_contract.rs` runs the CPU-timer fixture in
   37-step chunks and matches full-run steps/timer output exactly. Existing
   shared-mapping, timer, signal, snapshot, fork and CLI fixtures also exercise
   the batching boundaries.

### 3.3 Why this preserves determinism and security

- Instruction execution never changes guest virtual time (clock advances only
  when all tasks are blocked), so batching without active CPU timers cannot
  miss a discoverable deadline. Active CPU-clocked timers force the one-step
  path, preserving exact timer expiry/deadline semantics.
- Shared mappings disable batching so cross-address-space alias visibility and
  file writeback are reconciled at instruction granularity as before.
- Syscalls, faults, signals, step limits and quantum exhaustion terminate a
  batch before observable handling; `executed`/returned steps remain exact.
- No new `unsafe`, no dependency/license/registry change, no ABI bump, no
  snapshot format change; Miri-inspected crate boundary remains `dinoe-wasm`
  only. Snapshot v15 serialization ignores the new cache/generation fields.

### 3.4 Remaining profile and JIT assessment

Post-change profiles (`bench_cpu_sample3/4.txt`, ignored artifacts) show
remaining CPU in the interpreter loop itself: `CpuState::step`/`dp_reg::try_exec`
decode, `fetch_u32` (page-cache copy on page transitions), and `run_steps`
dispatch; memory remains in per-access scalar load/store paths. Candidate
next steps, in increasing risk/effort:

1. Multi-page/block fetch cache or decoded instruction cache inside the
   interpreter (deterministic, safe Rust, portable to WASM).
2. Compact page table or direct-mapped memory page lookup to replace
   `BTreeMap` lookups on hot loads/stores, with snapshot/fork equivalents.
3. Only if CPU-heavy workloads justify it: a deterministic block translator/JIT
   with exact AArch64 integer/FP/SIMD/atomic semantics, generation-based
   invalidation for W^X/self-modifying code, deterministic code-cache identity
   excluded from snapshot state or canonicalized on restore/fork, and an
   `unsafe`/exec-memory audit path (native JIT would break the current
   `forbid(unsafe_code)` engine boundary unless isolated behind a feature).

No JIT/AOT backend was added in Phase 1; interpreter improvements already
removed the measured scheduler/bookkeeping bottleneck.

## 4. Canonical results

### 4.1 Canonical workload medians (ms, lower is better)

| Engine | noop | cpu | mem | sys | fork | fs |
|---|---:|---:|---:|---:|---:|---:|
| Dinoe native in-process | 0.013 | **54.788** | **50.582** | **6.361** | **6.375** | **10.425** |
| Dinoe release CLI e2e | 2.536 | 55.516 | 49.785 | 8.867 | 8.894 | 12.478 |
| Dinoe WASM/Bun in-process | 0.041 | 65.642 | 59.688 | 7.735 | 6.975 | 12.027 |
| Linux arm64 (Docker) process | 0.207 | 2.938 | 0.549 | 7.878 | 7.601 | 0.576 |
| gVisor `runsc do` | 10.565 | 12.761 | 9.977 | 116.807 | 39.757 | 12.863 |
| nixvm `run-elf` (`rsemu`) | 2.878 | 169.901 | 137.180 | 41.034 | 20.123 | 28.977 |
| unkernel Node SDK | 0.654 | 3.788 | 1.961 | 2.415 | 3.404 | 1.043 |
| microsandbox warm `msb exec` | 12.733 | 15.594 | 12.756 | 18.557 | 15.115 | 12.845 |

p95 values and raw samples are in `bench/results/summary.md` / raw JSON.
Native in-process guest throughput is now `146.0 M` steps/s on `bench_cpu`
(was ~5.20 M), `90.7 M` on `bench_mem`, `91.2 M` on `bench_sys`, `118.0 M` on
`bench_fs`; WASM/Bun reaches `121.9 M`/`76.9 M`/`75.0 M`/`102.3 M` steps/s.
After the bookkeeping fix, native in-process is 1.1–1.2× faster than WASM/Bun on
all five non-noop canonical workloads. The release CLI is faster than WASM/Bun on
CPU/memory (1.18×/1.20×) but slower on syscall/fork/filesystem (0.78–0.96×;
process/startup overhead); Phase 0's overall WASM advantage was not retained.

### 4.2 Snapshot / WASM / footprint

| Metric | Phase 0 | Phase 1 |
|---|---:|---:|
| Snapshot/restore blob (`bench_cpu`, 50k partial) | 1,060,004 B | 1,060,004 B |
| Snapshot / restore | 1.579 / 1.636 ms | 1.603 / 1.635 ms |
| In-process fork | 0.038 ms | 0.034 ms |
| Resume remaining workload | 298.823 ms | **10.424 ms** |
| WASM module | 1,575,478 B, 0 imports, 73 exports | **1,585,995 B**, 0 imports, 73 exports |
| WASM compile / instantiate | 2.769 / 0.198 ms | 2.851 / 0.174 ms |
| Cold Bun process noop | 24.591 ms | 24.515 ms |
| `dinoe-bench` / CLI noop RSS | 3.33 / 4.31 MB | 3.34 / 4.31 MB |
| WASM/Bun noop / CPU RSS | 68.42 / 101.48 MB | 68.06 / 88.78 MB |

WASM size grew 10,517 B (~10.3 KiB) from the additional safe-Rust fast paths
and global invalidation/cache fields; the ABI surface is unchanged (0 imports,
73 exports, ABI 9). Snapshot wire bytes are unchanged.

### 4.3 Representative agent workloads (BusyBox shell, ms, lower is better)

| Engine | rootfs_true | shell_math | archive_manifest | log_analyze |
|---|---:|---:|---:|---:|
| Dinoe release CLI (`--rootfs`) | 11.879 | **518.387** | **83.683** | **604.232** |
| Linux arm64 chroot (Docker) | 0.320 | 2.770 | 2.912 | 3.640 |
| gVisor `runsc do` + chroot | 14.115 | 17.148 | 29.628 | 35.555 |
| nixvm `run` (full rootfs) | 9.656 | 1,080.262 | 155.027 | 1,062.546 |
| unkernel Node SDK (warm `vm.exec`) | 0.706 | 74.980 | 8.235 | 64.785 |
| microsandbox warm `msb exec` | 13.261 | 16.083 | 15.647 | 18.140 |

- Dinoe CLI is 1.8–2.1× faster than nixvm on the three shell workloads; on the
  `rootfs_true` startup baseline nixvm is faster (9.656 vs 11.879 ms, 1.23×).
  Its step rate on these BusyBox workloads is ~63–74 M steps/s after subtracting
  the ~11.9 ms rootfs/startup baseline, versus 146 M on the tight `bench_cpu`
  loop, consistent with page-transition/fetch and real-workload code effects.
- Against native/JIT engines the order is unchanged for shell-heavy work:
  Linux is ~2.8–3.6 ms per script, gVisor 17.1–35.6 ms, unkernel 8.2–75.0 ms
  warm (after 58.7 ms VM boot-to-create in this agent run / 64.0 ms create and
  175.6 ms boot-to-first-exec canonical), and microsandbox 15.6–18.1 ms on the
  three scripts (13.3 ms `rootfs_true` baseline). Dinoe's startup
  (`rootfs_true` 11.879 ms) is comparable to nixvm/gVisor
  and below unkernel's cold boot, but its interpreted `shell_math`/
  `log_analyze` workloads are 30×/17× slower than gVisor and 6.9×/9.3× slower
  than unkernel's warm JIT; `archive_manifest` is 2.8×/10.2× slower.
- microsandbox agent medians track its warm exec overhead (~13.3 ms baseline)
  in this run; HVF/agentd timings can vary with host load, so treat that row as
  environment-sensitive while canonical raw/p95 and fixed-configuration rows
  identify the spread.

## 5. Honest comparison: nixvm, gVisor, unkernel

### 5.1 Beat nixvm

Yes, in the measured configurations: excluding `bench_noop` (where Dinoe is
also faster in every mode), Dinoe native is 2.7–6.5× faster than nixvm across
canonical workloads, Dinoe WASM/Bun is 2.3–5.3× faster, and Dinoe CLI is
2.3–4.6× faster including rootfs load. On the three representative BusyBox
shell tasks Dinoe CLI is 1.8–2.1× faster than nixvm; on the `rootfs_true`
startup baseline nixvm is 1.23× faster. This is a strict software-interpreter
comparison (`nixvm run-elf`/`run --root` on `rsemu` inside an arm64 container);
nixvm's KVM/HVF accelerators, x86-64 interpreter and browser demo remain
different capability points and were not measured. Dinoe does not claim
universal superiority over nixvm, only the measured beat.

### 5.2 Approach gVisor?

Mixed and workload-dependent:

- **Where Dinoe is competitive/better:** startup (CLI noop 2.536 ms vs
  10.565 ms; native in-process 0.013 ms; agent `rootfs_true` 11.879 vs
  14.115 ms), canonical syscall-heavy workload (`bench_sys` 6.361 vs
  116.807 ms, 18.4× faster), canonical fork (6.375 vs 39.757 ms, 6.2× faster),
  canonical filesystem (10.425 vs 12.863 ms, 1.23× faster), snapshot/resume
  (1.603 ms snapshot, 10.424 ms resume vs gVisor experimental checkpointing
  not measured), and footprint (3–4 MB native vs 31 MB child RSS in Phase 0).
- **Where gVisor is far ahead:** native guest CPU execution with its Sentry
  (12.761 ms vs 54.788 ms canonical CPU, 4.3× faster; 9.977 vs 50.582 ms
  memory, 5.1× faster), agent shell/log execution (17.148/35.555 ms vs
  518.387/604.232 ms, 30×/17× faster), and broad Linux syscall/network/
  filesystem compatibility, gofer isolation and mature tooling. Dinoe remains
  an AArch64-only subset engine with a lexical path-based VFS, deterministic
  simplified `/proc`, no DNS and no x86-64; these are larger gaps than any
  remaining constant factor.

### 5.3 Approach unkernel?

Not yet. unkernel's real Linux kernel + AArch64 JIT is near-native on canonical
CPU (3.788 ms; 14.5× faster than Dinoe native), memory (1.961 ms; 25.8×),
syscalls (2.415 ms; 2.6×), fork (3.404 ms; 1.9×) and filesystem (1.043 ms;
10.0×), and far faster on warm agent scripts (74.98/8.24/64.79 ms vs Dinoe
518.39/83.68/604.23 ms). Dinoe wins on cold start (2.536 ms CLI noop /
11.879 ms rootfs startup vs unkernel's 63.99 ms create / 175.57 ms
boot-to-first-exec in the canonical harness, or 58.73 ms boot-to-create in
the agent harness), snapshot/fork determinism (unkernel save/restore is an SDK
feature not measured here) and Apache-2.0 clean-room design. unkernel is a real
Linux kernel in WASM (GPL kernel boundary, Node SDK measurements); matching its
CPU performance requires a deterministic JIT or block-translation tier Dinoe
does not have. Phase 1 closes the interpreter bookkeeping gap, not the JIT gap.

## 6. Limits / what is not claimed

- No JIT, AOT, x86-64 backend, hypervisor, DNS/TLS/package-manager or PTY was
  added; agent workloads exercise shell/file/text processing only.
- Comparator environments differ (macOS host vs arm64 Linux VM vs HVF microVM);
  absolute ratios are directional, especially noisy microsandbox exec timings.
- Agent workloads do not all use the same rootfs: Dinoe/Linux/gVisor/nixvm use
  the exact pinned Alpine 3.22.8 rootfs, while unkernel uses its base BusyBox
  1.37.0 guest and microsandbox its Alpine 3.25.1 / BusyBox 1.38.0 image.
  Outputs match the committed expected strings after trimming, but small
  BusyBox version differences remain a caveat.
- nixvm was measured only with registrable software runners; hardware backends
  were unavailable in the container. unkernel warm `vm.exec` excludes its VM
  boot; microsandbox warm `msb exec` includes its CLI/agentd floor.
- Shared-mapping guests deliberately stay on the conservative per-instruction
  reconciliation path in Phase 1; their optimization headroom is preserved for
  a dedicated safe alias-aware reconciliation design.
- `GuestMemory`'s `RefCell` fetch cache makes it `!Sync`; the engine is
  single-threaded and no repository contract requires `Sync`, but downstream
  embedders relying on `GuestMemory: Sync` would see an auto-trait change.
- No hosted cloud services (Daytona/E2B) were benchmarked; prior Phase 0 DX
  comparisons remain the source for those qualitative capability claims.

## 7. Reproduce

```sh
cargo build --locked --release -p dinoe-cli -p dinoe-bench
cargo build --locked -p dinoe-wasm --target wasm32-unknown-unknown --release
(cd sdk/typescript && bun run scripts/build.ts --skip-cargo)

python3 bench/run_dinoe.py
python3 bench/run_comparators.py linux gvisor nixvm unkernel microsandbox

# Alpine 3.22.8 rootfs from pinned image (not committed)
mkdir -p target/phase1/alpine-rootfs
docker create --platform linux/arm64 --name phase1-rootfs alpine:3.22.8
docker export phase1-rootfs | tar -x -C target/phase1/alpine-rootfs
docker rm phase1-rootfs
python3 bench/run_agent_workloads.py
python3 bench/aggregate.py
```

`bench/run_agent_workloads.py` requires Docker context `colima-dh` (arm64),
the pulled images listed in `bench/README.md`, the pinned comparator tree under
`target/phase0/engines/`, and microsandbox's cached `alpine` image. It rejects
image digest drift, rootfs tree-digest/size drift and comparator artifact hash
drift rather than silently measuring a different artifact.

## 8. Verification and delivery

Local final gate log `target/phase1_gates_final.log` (exit 0): fmt/policy/
clippy clean, **560 workspace tests / 70 suites**, MSRV 1.87 clean, cargo-deny
root+fuzz clean, fuzz smoke all 8 targets (3,468 inputs) + sha2-soft
fingerprint, Miri `dinoe-wasm --lib` **8/8** (63.34 s), release CLI/bench/WASM
+ ABI check (0 imports/73 exports), SDK embed + Bun typecheck + **101 tests / 5
files**, and all canonical/large/agent benchmark stdout/statistics checks.
Delivery commit `8eaec68` was pushed to `main`; GitHub Actions CI run
`51805070423` completed success at 2026-12-25T15:15:07Z
(https://github.com/mavec-ai/dinoe/actions/runs/51805070423) with `msrv`,
`rust-and-sdk`, `dependency-policy`, `miri` x86_64+aarch64 and `fuzz-smoke`
all green. A docs follow-up commit records this run and has its own docs-only
CI verified green before final delivery.
