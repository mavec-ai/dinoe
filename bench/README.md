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
- `run_m4a2_templates.py` — M4a2 evidence runner: requires a clean git tree,
  release `dinoe` 0.19.0, release WASM ABI 10 and the pinned
  `python:3.11-alpine3.22` arm64 image; exports the image rootfs host-side,
  pulls it into a temporary cache with `dinoe pull --rootfs`, verifies
  manifest/blob SHA-256 digests and `doctor --json`, times 5 cached offline
  `python3 -S -c ...` runs (asserting `unsupportedSyscalls: []`), drives a
  50-line scripted `dinoe run --tty` session (3 runs), and verifies durable
  `dinoe shell` detach/resume (session snapshot roundtrip and removal on exit),
  writing `results/raw/m4a2_templates.json`.
- `aggregate.py` — reads `results/raw/*.json`, verifies output checksums across
  engines (including agent workloads), writes `results/summary.json` and
  `results/summary.md`.
- `results/raw/` — raw per-iteration/evidence JSON (including
  `agent_workloads.json`, `gap_probes.json`, `m4a1_dx.json` and
  `m4a2_templates.json`); `results/summary.*` — aggregated benchmark tables.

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
  report). Measured 2026-12-25 22:25 UTC on clean tree `a9701e3` (review-hardened
  0.19.0 release CLI `3812a1d6…` 6,553,216 bytes, ABI 10 WASM `901a528b…`
  1,644,613 bytes): pull 399.47 ms; cached offline `python3 -S` 5-run median
  1283.9975 ms (55,781,537 steps, no unsupported syscalls, stdout
  `py-ok (3, 11)`); 50-line scripted PTY 3-run median 2.8667 ms (867 bytes,
  all lines present, exit 0); `dinoe shell` detach wrote a 1,076,121-byte
  snapshot and resume exited 0 removing it. Raw evidence:
  `results/raw/m4a2_templates.json`; analysis:
  `docs/research/2026-12-26-m4a2-templates-pty-sessions.md`.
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
