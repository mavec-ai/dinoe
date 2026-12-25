# Dinoe Phase 0 — performance and comparator baseline (2026-12-25)

> **Historical baseline — superseded by Phase 1 (2026-12-25).** All numbers in
> this file are the pre-optimization Phase 0 measurements retained for
> traceability. Phase 1 profiling, safe-Rust interpreter/memory optimizations,
> refreshed canonical/comparator results, representative agent workloads and
> the JIT/gVisor/unkernel assessment are in
> `docs/research/2026-12-25-phase1-performance-optimization.md` and
> `bench/results/summary.md` (raw evidence `bench/results/raw/`). Headline
> Phase 1 medians: native `bench_cpu` 54.788 ms (was 1,537.143), `bench_mem`
> 50.582 ms (was 920.941), `bench_sys` 6.361 ms (was 110.943), `bench_fork`
> 6.375 ms (was 8.525), `bench_fs` 10.425 ms (was 244.602); WASM/Bun `bench_cpu`
> 65.642 ms (was 1,057.886); WASM module 1,585,995 bytes / 0 imports / 73
> exports; canonical and representative agent stdout checks match (agent compares
> stripped stdout; unkernel/microsandbox use their base images, not the pinned
> Alpine 3.22.8 rootfs). Dinoe beats nixvm's software runner on canonical workloads
> and the three shell tasks; nixvm is 1.23× faster on the `rootfs_true` baseline.

> Scope: reproducible release measurements for Dinoe 0.17.0 engine state on the
> final Phase 0.5 guardrail tree (measured before the Phase 0.5 commit; base
> commit `2dad553` with the Phase 0.5 dependency/guardrail changes applied in
> the working tree), feasible comparator engines, and an architecture/feature
> comparison.
> Raw evidence: `bench/results/raw/*.json`; generated tables:
> `bench/results/summary.md` / `.json`; harness and pins: `bench/README.md`.

## 1. Method (what was actually measured)

- **Host:** Apple M3 (arm64), macOS 27.3.1, 8 logical CPUs reported.
- **Dinoe binaries:** release profile, `dinoe 0.17.0`; WASM module
  `1,575,478 bytes`, SHA-256
  `16c9e4823b37370cdc713fbbcbd912d9b6056cb0147770b8f37291ddd5666b4b`, 0 imports,
  73 exports, ABI 9. Native/CLI/Bun ran directly on the macOS host.
- **Linux container baseline:** Docker Desktop Linux VM (aarch64 kernel
  `6.8.0-117-generic`), container `python:3.11-alpine3.22` (Alpine 3.22.4).
- **gVisor:** release-20261224.0 (`runsc version release-20261224.0`, spec
  1.2.1), commit `804a321515750e9662378e9983af1a0fd41adf1a`, Apache-2.0. Run
  inside a privileged Docker Desktop Debian bookworm arm64 container with
  `runsc -ignore-cgroups do --quiet --` (default `systrap` platform; native
  guest execution). `runsc do` is gVisor's testing entry point (host filesystem
  mounted read-only with a tmpfs overlay).
- **nixvm:** v0.0.18, commit `c7617c47e1a0f5f4949bcffde6f3b2fc3643c07e`, MIT.
  Linux-aarch64 release binary run in the Alpine arm64 container via `run-elf`
  (software `rsemu` backend; no KVM in the container). `run-elf` does not
  forward guest argv, verified by identical default-workload checksums, so only
  canonical no-argument workloads were measured.
- **unkernel:** npm `unkernel@0.3.0-261211-8c60aa6`, commit
  `8c60aa603a3e57e385b2abc7217702faf9a6cf81`, kernel GPL-2.0 / SDK MIT. Run on
  Node 24 (`node:24-bookworm-slim`) in Docker using the base busybox image (no
  distro). Running the unkernel SDK under Bun 1.3.14 crashed Bun with a bus
  error, so Node was used. Guest JIT was active and compiled 19 blocks /
  86,999 wasm bytes during the suite.
- **microsandbox:** v0.8.7, commit
  `0d33a45a4f2aaea690da2aeef0d5b8a81317dbd0`, Apache-2.0. `msb` arm64 macOS
  HVF microVM runtime; Alpine 3.25.1 image digest
  `sha256:b5ac4df5e99669dffdfe70f57cf3002dc86c84de66424814811c8c035428ed4a`.
  Warm `msb exec` timings include the CLI + agentd IPC roundtrip (~14 ms floor).
- **Not measured / N/A:** Daytona and E2B are hosted services requiring
  accounts/API keys; no local numbers were fabricated. Firecracker on bare
  Linux/KVM and bare-metal Linux were unavailable; Docker Desktop's Linux VM is
  a virtualized environment.
- **Workloads:** the same committed static AArch64 ELF is run on every engine:
  `bench_noop` (exit), `bench_cpu` (1M-iteration integer loop), `bench_mem`
  (2 streaming RMW passes over 1 MiB), `bench_sys` (20k loops × 3 raw syscalls
  = 60k syscalls), `bench_fork` (200 fork+exit+wait), `bench_fs` (20 rounds of
  small-file create/write/seek/read/stat/close/unlink). All engines produced
  **identical stdout checksums** for every canonical and large workload.
- **Statistics:** warmup then measured iterations; raw values in JSON;
  summary reports median and p95. Large native-class workloads use larger guest
  arguments; adjusted throughput subtracts the engine's no-argument noop
  median and is labeled an approximation (raw medians are preserved).

## 2. Startup, module, and memory footprint

| Path | Result |
|---|---:|
| Dinoe native in-process noop | 0.015 ms |
| Dinoe release CLI noop (process start + load + run) | 2.527 ms |
| Dinoe WASM/Bun in-process noop | 0.051 ms |
| Dinoe WASM cold Bun process (import + engine instantiate + noop) | 24.591 ms |
| Dinoe WASM module compile / instantiate (1.50 MiB) | 2.769 ms / 0.198 ms |
| Linux arm64 process noop | 0.225 ms |
| nixvm `run-elf` noop | 3.123 ms |
| gVisor `runsc do` noop (sandbox setup + exit) | 14.617 ms |
| microsandbox warm `msb exec` noop (IPC floor) | 14.357 ms |
| microsandbox cold `msb run` noop (boot + command + teardown) | 352.731 ms |
| microsandbox `msb create` named sandbox | 414.553 ms |
| unkernel boot to `createKernel()` / first guest exec | 84.610 ms / 205.549 ms |

**Memory / RSS (where measured):**

| Process | Peak RSS / memory |
|---|---:|
| `dinoe-bench` noop | 3.33 MB |
| `dinoe` CLI noop | 4.31 MB |
| Bun baseline (`bun -e ""` / import fs) | 3.16 MB / 26.56 MB |
| Dinoe WASM/Bun noop / CPU run | 68.42 MB / 101.48 MB |
| microsandbox guest (metrics, 512 MiB cap) | 54.8 MiB |
| Linux / gVisor / nixvm child max RSS (monotonic; directional only) | 15.0 / 31.1 / 14.9 MB |

`Dinoe`'s native footprint is small because the engine, guest filesystem, and
guest memory are plain Rust/WASM data; the WASM/Bun number includes the JS
runtime, engine memory, and guest pages. `dinoe-bench`/CLI RSS is a process
peak, not guest-only memory.

## 3. Canonical workload medians (ms)

| Engine | noop | cpu | mem | sys | fork | fs |
|---|---:|---:|---:|---:|---:|---:|
| Dinoe native in-process | 0.015 | 1,537.14 | 920.94 | 110.94 | 8.53 | 244.60 |
| Dinoe release CLI e2e | 2.527 | 1,549.62 | 923.12 | 114.37 | 11.04 | 248.64 |
| Dinoe WASM/Bun in-process | 0.051 | 1,057.89 | 654.63 | 75.96 | 7.51 | 172.41 |
| Linux arm64 (Docker) process | 0.225 | 3.01 | 0.62 | 7.96 | 7.93 | 1.15 |
| gVisor `runsc do` | 14.617 | 16.17 | 11.71 | 117.56 | 40.13 | 14.61 |
| nixvm `run-elf` (rsemu) | 3.123 | 173.34 | 137.25 | 39.10 | 18.61 | 28.74 |
| unkernel Node SDK (JIT) | 0.661 | 4.09 | 2.22 | 2.39 | 3.67 | 1.23 |
| microsandbox warm `msb exec` | 14.357 | 17.12 | 14.12 | 20.45 | 16.76 | 14.99 |

p95 values are in `bench/results/summary.md`. Canonical rows include each
engine's normal invocation overhead; for gVisor/microsandbox/nixvm/Linux this
is fresh process/sandbox/exec overhead, while Dinoe native/WASM are warm
in-process engine runs.

### Normalized interpretation (measured, not model estimates)

- **Guest CPU steps:** Dinoe native ~**5.20 M guest instructions/s**
  (`8,000,264` steps in 1.5371 s); Dinoe WASM/Bun ~**7.56 M steps/s**
  (`1.0579 s`). WASM/JSC executes the interpreter loop ~1.45× faster than the
  native Rust build on this host; the exact codegen reason was not profiled in
  Phase 0 and should be profiled before optimizing either backend.
- **Software interpreter peer:** nixvm `rsemu` runs the same 1M-iteration CPU
  workload in 173.3 ms (adjusted ~170.2 ms after noop), i.e. ~**5.9×10^6
  loops/s** and ~**47 M guest instructions/s**, roughly **9× faster than
  Dinoe native** (and ~6× Dinoe WASM). On `bench_mem` nixvm is ~6.7× faster
  than Dinoe native (137 ms vs 921 ms); on `bench_sys` ~2.8×; on `bench_fs`
  ~8.5×. On `bench_fork` Dinoe native (8.53 ms) is comparable to or faster
  than nixvm's 18.6 ms (startup-adjusted ~15.5 ms) because fork is a cheap
  plain-data kernel clone.
- **JIT/WASM peer:** unkernel's AArch64 user-code JIT runs the CPU loop in
  4.09 ms (adjusted ~3.4 ms; ~**292M loops/s**; large 50M loop 150.1 ms raw,
  ~**335M loops/s** adjusted), close to Linux native (large ~**371M loops/s**
  adjusted). Its syscall and fork deltas are also close to native
  (large syscalls ~28 ns/call, large forks ~12 µs/fork). This is not a
  like-for-like kernel: unkernel runs a real Linux kernel in WASM, while Dinoe
  interprets the AArch64 guest ISA in its own kernel.
- **gVisor:** native execution speed on CPU/memory (large CPU 148.9 ms raw,
  ~134 ms adjusted, ~372M loops/s), but per-syscall and fork costs are higher
  (large syscalls 2.62 s / 1.5M ≈ **1.74 µs/call**; large forks 224.6 ms /
  2,000 ≈ **105 µs/fork**) and each `runsc do` invocation carries ~14.6 ms
  sandbox setup overhead. gVisor's own docs note reduced compatibility and
  higher per-syscall overhead relative to native Linux.
- **microsandbox:** warm exec overhead ~14.4 ms; after subtracting it, guest
  syscalls are ~**110 ns/call** and forks ~**22 µs/fork** (large-adjusted),
  CPU ~**302M loops/s** (large-adjusted). Cold boot is ~0.35–0.41 s, and
  `msb fork` measured 424 ms median.
- **Dinoe syscall/FS loop caveat:** Dinoe's `bench_sys` 60k-syscall workload
  takes 110.9 ms, but those loops also retire ~580k guest instructions; at
  Dinoe's ~5.2 M steps/s, guest instruction dispatch dominates that wall time.
  The raw number must not be read as a 1.85 µs pure host-syscall cost. Likewise
  `bench_fs` (245 ms/20 rounds) is dominated by interpreting guest file
  syscalls and memory copies, not host syscalls (Dinoe performs no host file
  I/O for the guest).

## 4. Large native-class normalized throughput (approximate, overhead-adjusted)

| Engine | CPU ns/iteration | Mem ns / 1 MiB pass | Syscall ns/call | Fork µs/fork |
|---|---:|---:|---:|---:|
| Linux arm64 (Docker) | 2.70 | 58,973 (≈17.0k passes/s) | 126 | 38.1 |
| gVisor `runsc do` | 2.69 | 44,561 (≈22.4k passes/s) | 1,739 | 105.0 |
| unkernel Node SDK | 2.99 | 283,638 (≈3.5k passes/s) | 28.3 | 12.2 |
| microsandbox | 3.31 | 51,515 (≈19.4k passes/s) | 110 | 22.3 |
| Dinoe native (canonical, no adjustment) | 1,537.1 | 460,470,350 ns/pass | 110.9 ms/60k loop | 42.6 |
| Dinoe WASM/Bun (canonical) | 1,057.9 | 327,316,300 ns/pass | 76.0 ms/60k loop | 37.5 |
| nixvm rsemu (canonical, noop-adjusted) | 170.2 | 67,064,500 ns/pass | 600 | 77.5 |

The Dinoe and nixvm rows are in-process/interpreter workloads whose units are
dominated by guest instruction dispatch and are not directly comparable to the
native-class adjusted rows; they are included to show the measured magnitude.
The full raw/large values are in `bench/results/summary.json`.

## 5. Snapshot / restore / fork and WASM module

- Dinoe native: snapshot after **50,000** partial steps of `bench_cpu` with a
  200k-iteration final argument produced a **1,060,004-byte** blob; median
  **1.58 ms** snapshot, **1.64 ms** restore, **0.038 ms** in-process
  `Sandbox::fork`, and **298.82 ms** to resume/run the remaining workload.
  Snapshot/restore/fork are plain-data operations; blob size here is dominated
  by guest address-space pages and machine state.
- microsandbox: `msb fork` into a new named sandbox measured **424 ms** median;
  the persistent sandbox reported 54.8 MiB guest memory. gVisor
  checkpoint/restore is an experimental separate runtime path and was not
  measured via `runsc do`; nixvm `run-elf` has no snapshot option; unkernel
  exposes its own save/restore API in its SDK (not measured here). These are
  capability differences, not apples-to-apples snapshot numbers.
- WASM module: **1,575,478 bytes**, **0 imports**, **73 exports**, compile
  **2.769 ms**, instantiate **0.198 ms** in Bun/JSC. Cold Bun process to noop
  run is **24.59 ms**.

## 6. Why the interpreter gap matters (and JIT/native options)

The measured CPU gap is the largest performance finding:

| Runtime class | Approx. 1M-loop CPU time | Relative to Linux native |
|---|---:|---:|
| Linux native (large-adjusted) | ~2.8 ms/large-normalized | 1× |
| unkernel WASM + guest JIT | ~3.4 ms canonical (JIT warm) | ~0.8× |
| gVisor native | ~2.7 ns/iteration large | ~1× |
| nixvm rsemu software interpreter | ~170 ms | ~55× slower |
| Dinoe WASM/Bun interpreter | 1,058 ms | ~380× slower (loop canonical) |
| Dinoe native Rust interpreter | 1,537 ms | ~550× slower (loop canonical) |

Those ratios mix startup/measurement granularity; use the large-adjusted
native rows in §4 for the clean native-class comparison. The direction is
unambiguous: **Dinoe's interpreter is ~6–9× slower than nixvm's pure-software
rsemu on the same guest loop, and ~350× slower than native/JIT execution.**
Dinoe's WASM build being faster than its native build on this host is a
real measurement; candidate explanations to profile/verify include JSC's
wasm JIT optimizing the interpreter dispatch loop better than the native LLVM
codegen, and differences in compiled-inlining/bounds-check behavior. No JIT or
backend change was made in Phase 0.

Likely interpreter cost centers to profile next (structural candidates, not
yet flamegraph-verified): per-instruction `CpuState::step` decode dispatch,
`GuestMemory` `BTreeMap` page lookup/permission checks on every fetch/load/
store, per-step scheduler/bookkeeping and `reconcile_shared` work in
`Sandbox::run_steps`, and syscall-argument/guest-memory copy overhead. A
block-decoder/direct-threaded interpreter or a deterministic JIT/code-cache
tier is the main lever if agent workloads need CPU-heavy guest code.

JIT/native backend tradeoffs for Dinoe's product constraints:

- **Determinism:** a native host JIT or AOT backend must preserve exact
  AArch64 integer/FP/SIMD/NaN semantics, memory ordering, and snapshot/fork
  state; JIT code caches would need deterministic identity/validity rules or be
  excluded from snapshot state. WASM's own compilation is not part of Dinoe's
  guest-visible state, but guest code generation would be.
- **Portability/offline:** a native JIT (e.g. x86-64 host JIT for AArch64
  guest, or AArch64-to-WASM block JIT) adds architecture-specific code and
  attack surface; WASM-first remains the unique portability story. unkernel's
  measured JIT shows a WASM-hosted kernel/JIT can reach near-native CPU speed;
  a deterministic WASM-tier block JIT or interpreter fast-path is the most
  aligned first step, with native execution backends as a separate opt-in tier.
- **Priority vs DX:** even a perfect CPU backend would not fix Dinoe's larger
  product blockers measured in the DX study: no package-manager/DNS/TLS
  userland, no persistent PTY/session streaming, limited x86-64/Linux
  compatibility, and CLI/TS snapshot/DX gaps. Phase 0 therefore recommends
  treating performance as a measured roadmap track (profile → fast-path/JIT
  spike) rather than silently rewriting the CPU first.

## 7. Architecture / compatibility / capability comparison

| | Dinoe 0.17.0 | gVisor | nixvm 0.0.18 | unkernel 0.3.0 | microsandbox 0.8.7 | Docker/runc (baseline) | Daytona / E2B (cloud) |
|---|---|---|---|---|---|---|---|
| Execution model | AArch64 user-space kernel + CPU interpreter, Rust, no host syscalls by kernel | Go Sentry user-space kernel + Gofer; native guest via systrap/KVM/ptrace | Rust user-space syscall kernel; software rsemu or KVM/HVF | Real Linux 7.x kernel + AArch64 user emulator/JIT in WASM | libkrun/HVF/KVM microVM (real Linux kernel) | Host kernel namespaces/cgroups | Hosted sandboxes/VMs/containers |
| Portability | Native macOS/Linux + no-import WASM (Bun/Node/browser) | Linux only (needs host kernel) | Linux binary in this measurement; Rust code/WASM browser demo | WASM in Node/browser; Node SDK in this measurement | macOS Apple Silicon, Linux KVM, Windows WHP | Linux host | Remote cloud service |
| Linux compatibility | 128 syscalls, static + dynamic musl AArch64 subset; no x86-64; deliberately simplified proc/DAC; live network snapshots rejected | Broad Linux compatibility (unsupported syscalls/proc entries documented) | Static/dynamic Alpine AArch64 (and x86 via other harness); software interpreter | Full Linux kernel ABI (Alpine/Debian, apt/apk, networking, /proc, cgroups, systemd) | Standard OCI Linux arm64 images; full kernel | Full Linux | Full cloud containers/VMs/macOS/GPU |
| Guest networking/DNS | Exact literal IP:port TCP/UDP allowlists via host transports; no DNS/hostnames; default deny; no open internet from guest | Full Netstack networking/DNS in sandbox; policy via container runtime | Host-mediated networking with allow-host controls (README); our run-elf measurement did not exercise it | Real Linux TCP/IP/DHCP/DNS through direct or custom backends (Wisp/fetchRoutes) | Standard VM/container networking | Full Linux networking/DNS | Full networking, previews, SSH, secrets |
| Snapshot / fork | Core Rust: exact in-process snapshot/restore/fork (1.06 MB, 1.58/1.64/0.04 ms); CLI `snap`/`fork` are filesystem-image snapshots; WASM ABI 9 has fork but no snapshot exports | Experimental checkpoint/restore; rootfs/fs snapshots | CLI snapshot/restore/control socket; HVF/KVM paths | JS SDK save/restore machine + snapshot chunks | Full snapshots and live `msb fork` (424 ms measured); `.msb` archives | Image commit/export; no live process snapshot | Pause/resume (memory+FS), snapshots, forks (capability varies by class) |
| Isolation boundary | Guest never receives host fd; kernel has no host I/O; host transport only opt-in; WASM 0 imports | User-space Sentry + Gofer + seccomp/ptrace | User-space kernel; host sockets/files mediated by host | Real kernel in WASM; host calls via explicit WASM imports/SDK | Hardware virtualization (HVF/KVM/WHP) | Host kernel namespaces (shared kernel attack surface) | Cloud isolation (vendor-dependent) |
| License / clean-room | Apache-2.0 | Apache-2.0 | MIT | GPL-2.0 kernel + MIT SDK (clean-room boundary respected; black-box measurements only) | Apache-2.0 | Apache-2.0 | Proprietary SaaS |
| Measured first-exec/startup | 1.6 µs in-process; 2.5 ms CLI; 24.4 ms cold Bun | ~14.6 ms `runsc do` | ~3.1 ms `run-elf` | ~205 ms Node boot→first exec | ~353 ms cold run; 14.4 ms warm exec | 0.23 ms process | N/A (cloud) |
| Agent DX gaps | No bundled shell/package manager; rootfs/OCI provisioning; no DNS; no PTY/session streaming; CLI lacks live machine snapshot artifact; TS/WASM lacks snapshot API; MCP FS-only snapshots | Container integration; no local-first agent SDK/state model | Small project surface; docs/readme examples; no agent cloud | Strong shell/userland compatibility; SDK/CLI; GPL kernel boundary | Strong CLI/SDK/agent skills/MCP/snapshots; beta; hypervisor requirement | Ubiquitous, but no safe untrusted sandbox/state model | Rich cloud lifecycle, SDKs, PTY, files, snapshots, templates |

## 8. Limits of this baseline / what is N/A

- No direct cloud numbers for Daytona or E2B; they are evaluated in the DX
  study (`2026-12-25-phase0-dx-study.md`).
- No bare-metal Linux or KVM/Firecracker numbers. Docker Desktop and
  microsandbox run under virtualization; Dinoe native/WASM run on the macOS
  host. Cross-environment absolute ratios should be treated as directional
  until reproduced on the same host/CI hardware.
- No gVisor checkpoint/restore, nixvm snapshot, or unkernel save/restore
  measurements; only the capabilities were compared.
- Dinoe has no x86-64 or hypervisor backend; all Dinoe numbers are AArch64
  interpreted guests. WASM vs Node differences (JSC vs V8) are not isolated.
- The Dinoe benchmark reflects the Phase 0.5 guardrail working tree at base
  `2dad553` (metadata records `git_dirty: true`, measured before the Phase 0.5
  commit); the WASM hash and harness above identify the exact artifact used.

## 9. Phase 0 conclusions

1. Dinoe's architectural promises are real in measurement where it differs:
   tiny native memory footprint, no-import 1.5 MiB WASM module, cold process
   ~24 ms, fast deterministic in-process snapshot/restore/fork, and consistent
   guest semantics across native, CLI, WASM and real Linux.
2. Performance is not competitive for CPU/guest-instruction-heavy work yet:
   Dinoe is ~6–9× slower than nixvm's pure-software interpreter and hundreds
   of times slower than native/JIT engines. This is a known, measured
   optimization track (profile interpreter hot path → fast-path/decoder and
   memory lookup work → deterministic JIT spike), not something to hide behind
   sandboxing claims.
3. Native Linux compatibility and agent DX are more urgent for the
   “general-purpose agent computer” goal than micro-optimizing the interpreter
   first: Dinoe currently cannot provide a normal package-manager/DNS/TLS
   userland, persistent PTY sessions, broad image/template flows, or live
   machine snapshots through CLI/SDK/MCP. See the DX study and roadmap.
4. gVisor is a fair architectural reference for strong isolation, but its
   measured syscall overhead (~1.7 µs/call) and startup (~15 ms) show the
   tradeoff space; microsandbox demonstrates a local-first microVM DX with
   ~14 ms warm exec and ~0.35–0.42 s cold/fork costs; unkernel demonstrates
   that a real Linux kernel in WASM plus a guest JIT can approach native speed
   while giving up Dinoe's clean-room/Apache determinism boundary.
