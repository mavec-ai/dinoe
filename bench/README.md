# Dinoe benchmark harness (Phase 0 baseline + Phase 1 refresh)

Reusable release benchmark harness for Dinoe and pinned comparator engines. It
runs the same static AArch64 Linux ELF workloads across Dinoe (native
in-process, release CLI, WASM/Bun SDK), Linux arm64, gVisor, nixvm, unkernel
and microsandbox, then aggregates raw iterations into medians/p95 and
normalized throughput. Phase 1 added a representative agent-workload runner
(`bench/run_agent_workloads.py`) that executes deterministic BusyBox shell
tasks with a pinned Alpine 3.22.8 rootfs where supported (Dinoe/Linux/gVisor/
nixvm) and the base guest images for unkernel/microsandbox across the same
engines.

## Layout

- `guest/` — freestanding C benchmark guest sources (no libc, raw AArch64 Linux
  syscalls): `bench_noop`, `bench_cpu`, `bench_mem`, `bench_sys`, `bench_fork`,
  `bench_fs`.
- `fixtures/` — committed static AArch64 ELF fixtures built with Zig 0.17.x by
  `build.sh`; tests/runner do not require Zig.
- `run_dinoe.py` — host macOS/Linux runner: native in-process (`dinoe-bench`),
  release CLI end-to-end, WASM/Bun in-process, cold Bun process, snapshot/
  restore/fork, WASM module compile/instantiate, RSS via `/usr/bin/time -l`.
- `run_dinoe_wasm.ts` / `wasm_module.ts` — Bun SDK/raw-module runners.
- `run_linux.py` — canonical + large workloads on Linux arm64 (also used with
  `BENCH_ENGINE=gvisor`).
- `run_nixvm.py` — nixvm `run-elf` canonical runner.
- `comparators/unkernel.mjs` — unkernel Node SDK runner (base busybox image).
- `run_microsandbox.py` — local HVF microVM runner (persistent `msb exec` +
  cold `msb run` + fork).
- `run_comparators.py` — orchestrates Dockerized comparators and
  microsandbox with pinned image digests recorded in raw JSON.
- `agent/scripts/` — committed BusyBox shell workloads (`shell_math.sh`,
  `archive_manifest.sh`, `log_analyze.sh`) for the Phase 1 representative
  agent suite.
- `agent/comparators/unkernel_agent.mjs` — unkernel warm-VM agent runner.
- `agent_driver.py` — in-container Linux/gVisor/nixvm agent-workload driver.
- `run_agent_workloads.py` — host orchestrator for Dinoe CLI, Linux, gVisor,
  nixvm, unkernel and microsandbox agent workloads; generates deterministic
  `input.tar.gz`/`input.log` fixtures under `target/phase1/agent-work/` and
  verifies exact stdout on every engine.
- `gap_probes/scripts/` — in-repo shell probes for the M4a comparative gap
  battery (deterministic shell/file/process checks, tool inventory, offline
  package-manager behavior, and Dinoe literal-IP/hostname HTTP probes).
- `gap_probes/comparators/unkernel_probe.mjs` — unkernel VM probe runner.
- `gap_harness.py` — pure normalization/validation helpers; stdlib-only
  module with unit tests in `test_gap_probes.py`.
- `gap_probes_driver.py` — in-container Linux/gVisor/nixvm probe driver.
- `run_gap_probes.py` — host orchestrator for the comparative gap battery;
  asserts image/rootfs/comparator/binary hashes and writes
  `results/raw/gap_probes.json`.
- `m4a1_dx_harness.py` — pure validation helpers for the M4a1 time-to-first-task
  runner (run-report decoding, duration summaries, payload/leak checks); unit
  tests in `test_m4a1_dx.py`.
- `run_m4a1_dx.py` — M4a1 DX runner: imports the pinned Alpine 3.22.8 rootfs
  into a temporary store with `dinoe pull`, verifies cache digests and
  `doctor --json`, and times noop host / cached-image / manual-rootfs commands
  (10 sequential runs each), writing `results/raw/m4a1_dx.json`.
- `m4a2_harness.py` — pure validation helpers for M4a2 template/PTY evidence
  (run-report decoding, 50-line PTY output checks, shell detach/resume checks,
  payload leak/schema validation); unit tests in `test_m4a2.py`.
- `run_m4a2_templates.py` — historical M4a2 evidence runner: requires a clean
  git tree, release `dinoe` 0.19.0, release WASM ABI 10 and the pinned
  `python:3.11-alpine3.22` arm64 image; exports the image rootfs host-side,
  pulls it into a temporary cache with `dinoe pull --rootfs`, verifies
  manifest/blob SHA-256 digests and `doctor --json`, times 5 cached offline
  `python3 -S -c ...` runs (asserting `unsupportedSyscalls: []`), drives a
  50-line scripted `dinoe run --tty` session (3 runs), and verifies durable
  `dinoe shell` detach/resume (session snapshot roundtrip and removal on exit),
  writing `results/raw/m4a2_templates.json`.
- `m4a3_harness.py` — pure validation helpers for M4a3 live `.dinoesnap`
  artifact evidence: `.dinoesnap` envelope/manifest/trailer validation,
  duration summaries, host-path leak scanning, and exact payload schema checks
  for metadata/ABI surface, CLI workflow, TS/WASM parity, MCP parity and
  derived checks; unit tests in `test_m4a3.py`.
- `m4a3_ts_probe.ts` — Bun helper importing `sdk/typescript/src/index.ts`; run
  from the repo root by the M4a3 runner. Restores the CLI `.dinoesnap` artifact
  through WASM, verifies byte-identical re-snapshot (3 timed runs), drives
  restored tty input/output (`ts-ok`, `fork-a`, `fork-b`), checks independent
  restored forks and then exits each fork cleanly (`exit`, status `exited`,
  exit code 0), records restore/snapshot/fork timings and corrupt/foreign
  restore rejection messages, writes a final tty artifact, and covers a
  non-tty `echo.elf` snapshot/restore/re-snapshot/run parity path.
- `run_m4a3_live_snapshot.py` — M4a3 evidence runner: requires a clean git tree
  and exact release CLI `dinoe 0.20.0`, validates release WASM ABI 11 with 0
  imports and 82 exports (79 functions) via `scripts/check-wasm-abi.py`,
  verifies the TS SDK embedded module (`sdk/typescript/src/wasm.generated.ts`
  decoded `WASM_BASE64` plus `WASM_BYTES`/`WASM_SHA256` constants and the
  `sdk/typescript/dinoe_wasm.wasm` copy) is byte-identical to the release WASM
  before running the Bun probe, and records those hashes/bytes under
  `metadata.wasm.embedded`; builds an isolated temp rootfs with `ptytool.elf`
  as `/bin/sh`, exercises CLI `create`/`shell` detach/`snapshot
  export|inspect|restore|import|fork` plus corrupt/foreign rejection codes,
  runs the Bun TS probe and CLI re-import/export + non-tty restore parity
  checks, drives MCP stdio legacy initialize plus chunked snapshot import/
  restore session/abort/invalid rejection, checks all evidence invariants and
  writes `results/raw/m4a3_live_snapshot.json` only after every check passes
  (using logical `<tmp>/...` labels only). Artifact `sha256` fields are the
  `.dinoesnap` trailer digest over header+manifest+payload (matching
  `snapshot inspect/export`), not a whole-file hash.
- `m4b1_harness.py` — pure validation helpers for M4b1 cached-template access
  evidence: metadata/ABI/embedded WASM checks, cache/CLI, MCP and TS image
  parity, overlay and template Python output/500M-budget checks, rejection
  message checks, host-path leak scanning and exact payload schema validation;
  unit tests in `test_m4b1.py`.
- `m4b1_ts_probe.ts` — Bun probe importing `sdk/typescript/src/control.ts` and
  `index.ts`; lists/inspects/gets the cached image read-only, creates
  `ts-py` plus an `/opt/m4b1-dir` + `/etc/m4b1` + `/opt/m4b1-link` overlay
  sandbox from the shared cache, executes cached `/usr/local/bin/python3` via
  `LocalSandboxStore.exec` with the default template budget, captures
  missing/invalid image rejection messages, and emits JSON to stdout.
- `run_m4b1_template_access.py` — M4b1 evidence runner: requires a clean git
  tree and exact release CLI `dinoe 0.21.0`, validates release WASM ABI 11
  (0 imports, 82 exports, 79 functions) and that the TS SDK embedded module
  matches the release WASM before Docker work; exports the pinned
  `python:3.11-alpine3.22` arm64 rootfs host-side, pulls it once with
  `dinoe pull py:3.11 --rootfs`, validates cache files/digests, then runs
  CLI, MCP and TypeScript cached create/overlay/Python exec/rejection checks
  against the same store, verifies the cache stays byte-identical, and writes
  `results/raw/m4b1_template_access.json` only after every check passes.
- `aggregate.py` — reads `results/raw/*.json`, verifies output checksums across
  engines (including agent workloads), writes `results/summary.json` and
  `results/summary.md`.
- `results/raw/` — raw per-iteration/evidence JSON (including
  `agent_workloads.json`, `gap_probes.json`, `m4a1_dx.json`,
  `m4a2_templates.json` and `m4a3_live_snapshot.json`); `results/summary.*` —
  aggregated benchmark tables.

## Reproduce

```sh
# Build release Dinoe binaries and the wasm module embedded in the SDK
cargo build --locked --release -p dinoe-cli -p dinoe-bench
cargo build --locked -p dinoe-wasm --target wasm32-unknown-unknown --release
(cd sdk/typescript && bun run scripts/build.ts --skip-cargo)

# Run Dinoe benchmark suite (writes bench/results/raw/dinoe.json)
python3 bench/run_dinoe.py

# Rebuild fixtures only if you have zig 0.17+
sh bench/build.sh
```

Representative agent workloads (Phase 1) need an arm64 Docker context (the
local setup uses `colima start dh` / `docker context use colima-dh`), the
pinned images, a rootfs extracted from the pinned Alpine image, comparator
assets under `target/phase0/engines/`, and microsandbox's cached `alpine`
image:

```sh
docker pull --platform linux/arm64 alpine:3.22.8
docker pull --platform linux/arm64 python:3.11-alpine3.22
docker pull --platform linux/arm64 python:3.11-slim-bookworm
docker pull --platform linux/arm64 node:24-bookworm-slim
mkdir -p target/phase1/alpine-rootfs
docker create --platform linux/arm64 --name phase1-rootfs alpine:3.22.8
docker export phase1-rootfs | tar -x -C target/phase1/alpine-rootfs
docker rm phase1-rootfs
python3 bench/run_agent_workloads.py
python3 bench/aggregate.py

# Phase 2/M4a comparative gap battery (same prerequisites)
python3 -m unittest bench/test_gap_probes.py -v
python3 bench/run_gap_probes.py

# M4a1 time-to-first-task from the cached pinned rootfs (needs release CLI +
# pinned target/phase1/alpine-rootfs; no Docker/engine binaries needed)
python3 -m unittest bench/test_m4a1_dx.py -v
python3 bench/run_m4a1_dx.py

# M4a2 offline pinned template + PTY/session evidence (needs clean tree,
# release CLI/WASM, Docker arm64 python:3.11-alpine3.22 at the pinned digest)
python3 -m unittest bench/test_m4a2.py -v
python3 bench/run_m4a2_templates.py

# M4a3 live .dinoesnap artifact evidence (needs clean tree, release CLI
# 0.20.0, ABI 11 release WASM, built TS SDK embedded module, and Bun)
python3 -m unittest bench/test_m4a3.py -v
python3 bench/run_m4a3_live_snapshot.py

# M4b1 cached-template access evidence (needs clean tree, release CLI 0.21.0,
# ABI 11 release WASM, built TS SDK embedded module, Bun, and the pinned
# Docker arm64 python:3.11-alpine3.22 image)
python3 -m unittest bench/test_m4b1.py -v
python3 bench/run_m4b1_template_access.py
```

Pinned comparator inputs fetched under git-ignored `target/phase0/engines/`:

```sh
mkdir -p target/phase0/engines
# gVisor release-20261224.0, commit 804a321515750e9662378e9983af1a0fd41adf1a,
# Apache-2.0
curl -fsSL -o target/phase0/engines/gvisor-aarch64.tar.bz2 \
  https://github.com/google/gvisor/releases/download/release-20261224.0/gvisor-aarch64.tar.bz2
mkdir -p target/phase0/engines/gvisor
tar -xjf target/phase0/engines/gvisor-aarch64.tar.bz2 -C target/phase0/engines/gvisor

# nixvm v0.0.18, commit c7617c47e1a0f5f4949bcffde6f3b2fc3643c07e, MIT
curl -fsSL -o target/phase0/engines/nixvm.tar.gz \
  https://github.com/KarpelesLab/nixvm/releases/download/v0.0.18/nixvm-v0.0.18-linux-aarch64.tar.gz
mkdir -p target/phase0/engines/nixvm
tar -xzf target/phase0/engines/nixvm.tar.gz -C target/phase0/engines/nixvm

# unkernel npm 0.3.0-261211-8c60aa6, commit 8c60aa603a3e57e385b2abc7217702faf9a6cf81,
# GPL-2.0 kernel / MIT SDK
curl -fsSL -o target/phase0/engines/unkernel.tgz \
  https://registry.npmjs.org/unkernel/-/unkernel-0.3.0-261211-8c60aa6.tgz
mkdir -p target/phase0/engines/unkernel-pkg
tar -xzf target/phase0/engines/unkernel.tgz -C target/phase0/engines/unkernel-pkg --strip-components=1

# microsandbox v0.8.7, commit 0d33a45a4f2aaea690da2aeef0d5b8a81317dbd0, Apache-2.0
curl -fsSL -o target/phase0/engines/microsandbox-darwin-aarch64.tar.gz \
  https://github.com/superradcompany/microsandbox/releases/download/v0.8.7/microsandbox-darwin-aarch64.tar.gz
mkdir -p target/phase0/engines/microsandbox
tar -xzf target/phase0/engines/microsandbox-darwin-aarch64.tar.gz \
  -C target/phase0/engines/microsandbox
```

Pinned Docker image digests (verified by `image_info`/runner):
`alpine:3.22.8` `sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f`;
`python:3.11-alpine3.22` `sha256:a4fc589b32e824f3f02ed9d7e7be19518aa47e105b80416336af9f202275a489`;
`python:3.11-slim-bookworm` `sha256:239247b4474bd06f64928957080b8b3f0e6b889288c1d1c9cbe77ad489628254`;
`node:24-bookworm-slim` `sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202`.
microsandbox `alpine` image digest `sha256:b5ac4df5e99669dffdfe70f57cf3002dc86c84de66424814811c8c035428ed4a`
(guest Alpine 3.25.1, BusyBox 1.38.0).

Pinned artifact SHA-256 (observed 2026-12-25):

- `gvisor-aarch64.tar.bz2`: `3df13328996a10d7c1a33ff1c51f42ed27886e24ed1213e1833f95114565332d`
- `nixvm.tar.gz`: `484c991b9ecb8b019918ac30ba24f52524186768eef93695645bf1115a8a0ba4`
- `unkernel.tgz`: `8171889657a74a951d824f1bc9ab8b0347b3f124aa313a3cf4f6acd64ec75a74`
- `microsandbox-darwin-aarch64.tar.gz`: `1956b5435c507b37953a03042d4ef9b82a9874a7016432a893552cd927f8a37f`

Run the comparators and aggregate (sequential to avoid resource contention):

```sh
python3 bench/run_comparators.py linux gvisor nixvm unkernel microsandbox
python3 bench/aggregate.py
```

Container images pinned in raw JSON metadata:

- Linux/nixvm: `python:3.11-alpine3.22` digest `python@sha256:a4fc589b32e824f3f02ed9d7e7be19518aa47e105b80416336af9f202275a489`
  (Alpine 3.22.4 inside) on arm64 Linux VM kernel 6.8.0-117-generic (Phase 1: Colima `dh`).
- gVisor: `python:3.11-slim-bookworm` digest `python@sha256:239247b4474bd06f64928957080b8b3f0e6b889288c1d1c9cbe77ad489628254`.
- unkernel: `node:24-bookworm-slim` digest `node@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202`.

## Methodology and caveats

- Canonical workloads always use no guest arguments. Every engine's stdout
  checksum must match (`bench_cpu`, `bench_mem`, `bench_sys`, `bench_fork`,
  `bench_fs`); `bench_noop` prints nothing.
- Native-class large workloads pass larger guest arguments and derive normalized
  per-unit throughput by subtracting each engine's canonical no-arg noop median.
  Those values are approximations and raw medians are retained in
  `results/summary.json`.
- Dinoe native/CLI/Bun run directly on macOS arm64 (Apple M3); Linux, gVisor,
  nixvm and unkernel run inside an arm64 Linux Docker VM (Phase 1 used Colima
  `dh`; raw metadata records the kernel/uname); microsandbox runs an HVF
  microVM directly on macOS. These environment differences are recorded in raw
  JSON and must be considered when comparing close numbers.
- gVisor is run via `runsc -ignore-cgroups do --quiet --` inside a privileged
  arm64 container (cgroups are delegated inside the outer container).
  Default `systrap` platform executes native code; `runsc do` is gVisor's
  testing entry point (host FS mounted read-only, tmpfs overlay).
- nixvm `run-elf` uses the software `rsemu` backend and does not forward guest
  argv; only canonical no-argument workloads are measured.
- unkernel runs on Node 24 in Docker with the base busybox image; its SDK
  crashed Bun 1.3.14 with a bus error, so Node was used. Its guest JIT compiled
  19 blocks/86,999 wasm bytes during the canonical run.
- microsandbox warm `msb exec` includes the CLI + agentd roundtrip floor
  (~14 ms); cold `msb run` and `msb fork` include full microVM lifecycle costs.
- Cloud platforms (Daytona, E2B) are not benchmarked locally; no API keys or
  hosted accounts are used in Phase 0.
- Phase 2/M4a gap probes record deterministic shell/file/process checks,
  verbatim capability outputs (tool inventory, offline `apk` error path) and
  Dinoe-only literal-IP vs hostname HTTP against a host loopback server.
  Linux/gVisor chroot drivers stage standard `/dev/null,zero,tty` nodes so
  process probes are not penalized by raw rootfs-export artifacts; capability
  differences from base images remain recorded honestly. `gap_probes.json`
  includes host/git/binary/rootfs/image/artifact/script digests and probe
  commands; `run_gap_probes.py` rejects digest drift, deterministic mismatches
  and missing special-probe behavior. Results and recommendations:
  `docs/research/2026-12-25-m4a-comparative-gap-study.md` (original 0.17 study)
  and `docs/research/2026-12-25-m4a1-image-cache-compat.md` §4 (refreshed 0.18.0
  run: Dinoe `apk` no longer hits unsupported 32/44 and reports unsupported
  `[39 (umount2), 40 (mount)]` with the non-repository package warning).
- M4a1 DX (`run_m4a1_dx.py`/`m4a1_dx_harness.py`) times `pull --rootfs --json`,
  the first cached-image command, and 10 sequential runs each of the noop host
  fixture, cached-image `sh -c 'echo ok'`, and manual `--rootfs` BusyBox; it
  verifies stdout/stderr/exit, cache SHA-256 digests, `doctor --json`, exact
  `unsupportedSyscalls: []`, and rejects host/temp path leakage in raw JSON.
  Measured 2026-12-25 19:59 UTC on clean tree `45d26ed` (0.18.0 release CLI
  `1473c862…`): pull 67.17 ms; cached-image median 49.82 ms (first run 53.70 ms)
  vs manual rootfs median 14.25 ms and noop host median 3.20 ms. The cached path
  pays fail-closed blob SHA-256 verification (pure-Rust soft backend pinned for
  MSRV/Miri), `FilesystemImage` decode/validation and canonical v3 re-encode
  comparison; no JIT is involved. Raw evidence: `results/raw/m4a1_dx.json`.
- M4a2 template/PTY evidence (`run_m4a2_templates.py`/`m4a2_harness.py`):
  the Python template (`python:3.11-alpine3.22`,
  `python@sha256:a4fc589b32e824f3f02ed9d7e7be19518aa47e105b80416336af9f202275a489`)
  is exported from the pinned Docker arm64 image on the host, imported with
  `dinoe pull py:3.11 --rootfs`, and executed fully offline from the
  content-addressed cache. Raw metadata records git head/dirty state (runner
  rejects a dirty tree), CLI/WASM/fixture/script/rootfs digests, WASM
  ABI/import/export/function counts parsed from the binary via
  `scripts/check-wasm-abi.py`, the cached manifest/rootfs blob digests and the
  measured template/PTY/session results; `checks` are derived from the
  observations, host paths are scanned with expanded patterns, and the
  scripted `--tty` entry contains only measured fields (no fabricated
  step/status/unsupported-syscall markers because CLI `--tty` has no JSON
  report). Historical measured 2026-12-25 22:25 UTC on clean tree `7f7da54`
  (review-hardened 0.19.0 release CLI `8da60df7…` 6,569,824 bytes, ABI 10 WASM
  `86dafa87…` 1,652,199 bytes; preserved as historical 0.19.0 evidence): pull
  338.72 ms; cached offline `python3 -S` 5-run median 1282.3631 ms (55,781,537
  steps, no unsupported syscalls, stdout `py-ok (3, 11)`); 50-line scripted PTY
  3-run median 2.886 ms (867 bytes, all lines present, exit 0); `dinoe shell`
  detach wrote a 1,076,122-byte raw snapshot and resume exited 0 removing it.
  Raw evidence: `results/raw/m4a2_templates.json`; analysis:
  `docs/research/2026-12-26-m4a2-templates-pty-sessions.md`.
- M4a3 live snapshot artifact evidence (`run_m4a3_live_snapshot.py`/
  `m4a3_harness.py`/`m4a3_ts_probe.ts`): the runner requires a clean git tree,
  `dinoe 0.20.0`, release WASM ABI 11 with 0 imports / 82 exports (79
  functions), and a byte-identical TS SDK embedded WASM module (decoded
  `wasm.generated.ts` constants/base64 plus `dinoe_wasm.wasm`) before running
  the probe, then records metadata (git head/dirty, CLI/WASM/embedded-module/
  fixture/script/harness/TS probe SHA-256 and bytes), CLI workflow timings and
  artifact metadata, TS/WASM restore/snapshot/fork byte equality (including
  clean fork exits) and deterministic tty and non-tty outputs, CLI re-import/
  export exact-byte retention, and MCP chunked import/session/abort/
  invalid-artifact checks with chunk counts and timings. `checks` (`artifactFormatValid`, `cliWasmByteEqual`,
  `cliWasmTtyParity`, `forkIndependent`, `mcpParity`, `invalidRejected`,
  `noHostPaths`, `abiSurface`) must all be true; host paths are rejected and
  replaced by logical `<tmp>/...` labels. `.dinoesnap` `sha256` values are the
  artifact trailer digest (header+manifest+payload), matching
  `dinoe snapshot inspect/export`. Raw evidence:
  `results/raw/m4a3_live_snapshot.json` (clean-tree local run/measurements
  recorded at raw `git_head 1a17531`, evidence commit `d882029`,
  `2026-12-26T03:45:21Z`; reviews closed, merged to `main` as `dd26410` with
  green CI run `51933113775`; only measured values are recorded here).
- M4b1 cached-template access evidence (`run_m4b1_template_access.py`/
  `m4b1_harness.py`/`m4b1_ts_probe.ts`): the runner requires a clean git tree,
  exact release CLI `dinoe 0.21.0`, release WASM ABI 11 with 0 imports / 82
  exports (79 functions), and a byte-identical TS SDK embedded WASM module
  before Docker work; exports the pinned `python:3.11-alpine3.22` rootfs
  host-side, pulls it once with `dinoe pull py:3.11 --rootfs`, then exercises
  CLI/TS/MCP read-only cache access, cached create/overlay parity against the
  same store, and cached Python execution (`python3 -S -c ...` -> `py-ok
  (3, 11)`) under the shared 500,000,000-step template budget, plus
  missing/invalid image rejection and host-path leak checks (corrupt-cache
  rejection is covered by deterministic CLI/MCP/TS tests, not this raw
  runner). `checks`
  (`cacheReadOnly`, `cliCacheParity`, `mcpImageParity`, `tsImageParity`,
  `overlayParity`, `templatePythonParity`, `templateBudget`, `invalidRejected`,
  `noHostPaths`, `abiSurface`) must all be true; host paths are rejected.
  **Status: measured and recorded (0.21.0, Task 6, run 2026-12-26):**
  `results/raw/m4b1_template_access.json` is 15,311 bytes sha256
  `674c269c83971b774bd90ed6e2a01c6cf7d6f28f4e3d862a23e62393823d2e45`,
  recorded from a clean tree at raw `git_head 55f221c` (evidence commit
  `54e4a24`, timestamp `2026-12-26T12:42:26Z`, `git_dirty:false`, no host-path
  leaks, all 10 checks true). Pinned `python:3.11-alpine3.22` was pulled once via
  CLI (462.8341 ms); cache stayed unchanged (blob 58,782,471 bytes sha256
  `17fe6c…e37d9`). CLI create base 484.5871 ms / overlay 516.4089 ms / Python
  exec 1323.8389 ms; MCP (17 tools) `image_ls` median 0.112 ms / create 507.15 ms /
  overlay 431.6421 ms / exec 1323.3244 ms; TS list/info/get medians
  1.2305/1.055/493.1577 ms, create 547.8791 ms / overlay 569.0733 ms / exec
  1974.2762 ms. All surfaces matched base (58,782,471 bytes) and overlay
  (58,782,701 bytes sha256 `56e8…4f66`) `fs.dinoefs`, `py-ok (3, 11)\n` stdout
  and 55,776,036 steps under 500M defaults/schema max (TS core default 10M).
  Full local gates PASS (workspace 643 tests/85 suites, Bun 115 tests/7 files,
  Python 56 tests incl 10 validator, Miri 11/0/2 of 13 aarch64+x86_64, fuzz
  smoke 8/8 targets / 128 inputs, cargo-deny root+fuzz, MSRV 1.87, ABI/unsafe/
  sha2 checks). M4b1 is delivered: branch `m4b1-template-access` (tip
  `da6e23f`) merged to `main` as merge commit
  `f7924451a6e39835e7e3b859aeee2d229b5c69db`; measured docs `8041c4a`, review
  docs `2439b45`/`da6e23f`; reviews closed (fresh read-only reviews A/B, final
  whole-branch review Ready to merge, scoped re-review PASS); GitHub Actions
  delivery run `51954091632` succeeded on `f792445`; docs-only follow-up CI
  verified green before final delivery. Historical M4a1/M4a2/M4a3 raw evidence
  remains unchanged.
- Phase 1 agent workloads compare expected stdout after stripping trailing
  whitespace on every engine. Fresh CLI/process per measured iteration for
  Dinoe CLI, Linux `chroot`, gVisor `runsc do` + chroot, nixvm `run --root`,
  and microsandbox warm `msb exec`; unkernel times warm `vm.exec` inside one
  booted VM (boot time is recorded separately in `agent_workloads.json`).
  Dinoe preloads the pinned Alpine 3.22.8 rootfs, Linux/gVisor execute it via
  chroot, and nixvm runs it directly; unkernel uses its base busybox guest
  image (BusyBox 1.37.0, no distro) and microsandbox its cached Alpine 3.25.1
  / BusyBox 1.38.0 image (guest versions recorded in metadata). The runner
  asserts image digests, the rootfs tree digest/size, comparator artifact
  hashes and records Dinoe binary hashes; `bench/aggregate.py` re-verifies
  agent stdout and stored statistics. Shared-mapping guests stay on Dinoe's
  conservative per-instruction reconciliation path; no `.dinoe` artifacts or
  GPL rootfs binaries are committed.
