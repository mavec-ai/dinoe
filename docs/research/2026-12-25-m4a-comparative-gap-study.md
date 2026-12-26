# Dinoe M4a comparative gap study (2026-12-25)

> Scope: evidence-backed comparison of Dinoe 0.17.0 against gVisor, nixvm,
> microsandbox, E2B/Daytona and unkernel to drive the M4a "agent-ready Linux
> runtime & DX foundation" milestone. This is research/planning input: no engine
> source or product behavior was changed. Raw probe evidence:
> `bench/results/raw/gap_probes.json`; harness: `bench/run_gap_probes.py`,
> `bench/gap_harness.py`, `bench/gap_probes/`; Phase 1 performance evidence:
> `docs/research/2026-12-25-phase1-performance-optimization.md`.
>
> **Post-M4b1 update (2026-12-26, Dinoe 0.21.0):** the M4b1 cached-template
> access slice closes the cache-read gap: CLI `create NAME --image REF`, MCP
> read-only `image_ls` (17 tools total) + `sandbox_create({image})`, and
> TypeScript read-only `LocalImageCache` + `LocalSandboxStore.create({image})`
> read the shared host-verified cache without pulling/writing or network access,
> with a shared 500,000,000-step template budget for CLI/MCP/TS store execution
> (core/SDK defaults stay 10,000,000). CLI `dinoe pull` is the only
> provisioning writer (`image rm`/best-effort prune removes entries); OCI
> runtime config, authenticated artifacts, online guest
> package/DNS/TLS provisioning and x86-64 remain open. Task 6 completed the
> clean-tree local gate matrix and measured evidence
> (`bench/results/raw/m4b1_template_access.json`, raw `git_head 55f221c`,
> evidence commit `54e4a24`, all 10 checks true; CLI/MCP/TS cached Python
> `py-ok (3, 11)` in 55,776,036 steps under 500M budget). M4b1 is delivered:
> branch `m4b1-template-access` (tip `da6e23f`) merged to `main` as merge commit
> `f7924451a6e39835e7e3b859aeee2d229b5c69db`; measured docs `8041c4a`, review
> docs `2439b45`/`da6e23f`; reviews closed (fresh read-only reviews A/B, final
> whole-branch review Ready to merge, scoped re-review PASS); GitHub Actions
> delivery run `51954091632` succeeded on `f792445`; docs-only follow-up CI
> verified green before final delivery (see §12, spec §32 and
> `docs/research/2026-12-26-m4b1-cached-template-access.md`).
>
> **Post-M4a2 update (2026-12-26, Dinoe 0.19.0):** the M4a2 vertical slice is
> implemented and verified; see §10 and
> `docs/research/2026-12-26-m4a2-templates-pty-sessions.md`. The executive
> verdict and matrix below describe the original 0.17.0 study and are
> preserved as historical evidence. Offline pinned templates now run real
> Python (`python:3.11-alpine3.22`) with bounded template defaults, and a
> deterministic PTY/devpts/termios subset plus host-attached sessions,
> durable CLI `shell` detach/attach, TS/WASM ABI 10 transport and bounded MCP
> session tools are delivered. Online guest `apk add` (no `mount`/`umount2`,
> DNS/TLS gateway or hostname allowlist), live `.dinoesnap` artifact APIs
> beyond CLI `shell`, and x86-64 remain future work.
>
> **Post-M4a3 update (2026-12-26, Dinoe 0.20.0):** the M4a3 live `.dinoesnap`
> artifact slice is implemented with local full gates and clean-tree measured
> evidence recorded at `bench/results/raw/m4a3_live_snapshot.json` (raw
> `git_head 1a17531`, evidence commit `d882029`, `2026-12-26T03:45:21Z`);
> reviews closed (scoped re-review PASS on `a1ae6ce..9652421`); branch merged to
> `main` as `dd26410` with green CI run `51933113775` across `msrv`,
> `rust-and-sdk`, `dependency-policy`, `miri` x86_64+aarch64 and `fuzz-smoke`;
> see §11, spec §31 and
> `docs/research/2026-12-26-m4a3-live-snapshot-artifact.md`.
> CLI `snapshot export|inspect|import|fork|restore`, store session wrapper
> with legacy raw v17 read compatibility (rewritten on next session save; export
> does not mutate the stored file; import accepts only v1), TS/WASM ABI 11 `snapshot()`/`Sandbox.restore()`
> and chunked 16-tool MCP snapshot transfer now exist. Artifacts are
> unauthenticated trusted-local blobs (SHA-256 integrity, not authentication),
> live network state snapshots and optional authenticated envelopes remain
> future work; online guest package install and x86-64 remain open.
>
> **Post-M4a1 update (2026-12-26, Dinoe 0.18.0):** see §9 and
> `docs/research/2026-12-25-m4a1-image-cache-compat.md` for the cached-image
> run/doctor/typed-error slice (`apk` reached unsupported 39/40; package
> provisioning and PTY/sessions were then future work).

## 1. Executive verdict

1. **Dinoe is no longer blocked by raw interpreter speed before nixvm, but it is
   still blocked by missing agent workflow primitives.** The task battery's
   deterministic shell/file/process probes pass on all six engines (expected
   stdout matches exactly). Dinoe's failures are at the next layer:
   - **Package manager offline path:** `apk --version` works in Dinoe, but
     `apk add` fails immediately with `Unable to lock database: Function not
     implemented` / `Failed to open apk database: Function not implemented`.
     The Dinoe probe records unsupported syscalls **32 (`flock`)** and
     **44 (`fstatfs`)** (`9,131,091` guest steps). Linux/gVisor/nixvm with the
     same Alpine 3.22.8 rootfs reach the expected missing-file error instead.
   - **Network:** Dinoe's explicit literal-IP allowlist works — a host loopback
     HTTP server at `127.0.0.1:<port>` fetched `gap-http-ok` through
     `--net-allow 127.0.0.1:<port>` (`446,047` steps). A hostname URL
     (`localhost`) fails `wget: bad address 'localhost:...'` (`438,041` steps):
     the transport exists, but there is no DNS/hostname/TLS path, so normal
     package mirrors and agent URLs cannot work without a host-side provisioning
     or pinned gateway design.
   - **One-command workflow:** `dinoe --help` exposes only
     `run/create/exec/snap/fork/ls/rm/mcp`; there is no image/template cache,
     `pull`, `run <image> -- <cmd>`, `doctor`, shell/PTY session, or live
     snapshot artifact. The base Alpine rootfs has only BusyBox tools
     (`apk=1`, `wget=1`; no `python3/node/gcc/make/curl/git`), so provisioning is
     mandatory for real agent tasks.
2. **Do not clone gVisor.** gVisor is a broad Go application kernel with Sentry,
   Gofer, Netstack, native syscall interception platforms and a huge Linux
   compatibility surface. Copying it would sacrifice Dinoe's differentiators
   (0-import WASM, deterministic virtual time/snapshot/fork, small clean-room
   Apache-2.0 engine) and add an unbounded compatibility burden. Use gVisor as a
   **behavioral compatibility oracle** and architecture reference for seams
   (kernel state, filesystem mediation, checkpoint state), not as source code.
3. **nixvm is the closest implementation peer, and it wins on breadth, not on
   the measured software interpreter.** Its README documents AArch64/x86-64/
   32-bit x86/ARM support, dynamic musl/glibc userlands, SMP/futex threads,
   overlay/passthrough/dev/proc/sys filesystems, host-mediated networking with
   `--allow-host`, OCI image pull/load, control-socket/session/snapshot
   management, GUI/Wayland/VNC/sound, and a browser WASM demo (505 tests;
   `unsafe` confined to five documented sites). Dinoe should borrow the
   *workflow and seams* (image/command/session/snapshot lifecycle, capability
   diagnostics, explicit host policy), not the code.
4. **microsandbox sets the local-first product bar.** It offers one-command OCI
   images, named sandboxes, exec/copy/fork/snapshot/image commands, Sandboxfile,
   doctor/context/tree help, metrics, five SDKs, MCP server, Agent Skills and
   secrets that never enter the VM — at the cost of a hypervisor and ~0.35–0.4 s
   cold starts. Dinoe should copy the ergonomics while keeping its deterministic
   no-hypervisor/WASM engine.
5. **E2B and Daytona define the agent API semantics.** They separate templates
   from snapshots, filesystem-only vs memory+filesystem captures, pause/resume
   from fork, and document typed failure/lifecycle costs; they provide PTY
   streaming, stateful command execution, file APIs and agent docs/MCP. Dinoe
   should adapt those semantics locally (`.dinoesnap`, live fork, sessions,
   typed errors/doctor) without building cloud accounts/regions/GPU fleets.
6. **unkernel remains the JIT/real-Linux performance bar (GPL boundary).** It
   runs a real Linux kernel compiled to WASM with kwemu interpreter + wasm JIT,
   full Alpine/Debian userlands, and near-native syscall/fork performance; its
   README explicitly lists network, SMP, and FP/SIMD JIT limits. Phase 1 already
   measured the gap (Dinoe native CPU 54.8 ms vs unkernel 3.79 ms canonical);
   it is a black-box benchmark competitor, not a code source.
7. **Recommended next discipline:** execute **M4a in three vertical slices**:
   - **M4a1:** content-addressed image/template cache + one-command
     `dinoe pull` / `dinoe run <image|name> -- <cmd>` + `doctor`/error hints +
     agent docs/skill; include small syscall quick wins (`flock`, `fstatfs`)
     under the compatibility track.
   - **M4a2:** host-mediated package/network provisioning (offline template
     preparation first, then explicit pinned DNS/TLS egress if needed) +
     guest PTY/persistent sessions/streaming.
   - **M4a3:** live `.dinoesnap` artifact end-to-end (CLI/TS/WASM/MCP, optional
     authenticated envelope, explicit trusted-blob policy).
   JIT/x86-64 remain M4b/M4c after M4a, gated by measured workloads and the
   existing security/fuzz/Miri/ABI process.

## 2. Method and sources

- **Host:** Apple M3 arm64, macOS 27.3.1; Docker arm64 Linux VM (Colima `dh`,
  kernel `6.8.0-117-generic`, 4 vCPU/4 GiB); microsandbox HVF microVM on macOS.
- **Date:** 2026-12-25. All timed/behavioral probe evidence was captured on this
  tree on that date; raw JSON includes digests for the rootfs, comparator
  binaries, Docker images and Dinoe binary (`git_dirty=true` because the study
  was measured before commit).
- **Pinned engines/images:**
  - Dinoe `0.17.0` release CLI, pinned Alpine 3.22.8 rootfs
    (`sha256:49340b34…` image; tree SHA-256 `53a025b0…`, 524 entries,
    8,531,961 file bytes).
  - Linux/nixvm driver image `python:3.11-alpine3.22`
    (`sha256:a4fc589b…`), exact Alpine 3.22.8 rootfs staged in-container.
  - gVisor `runsc release-20261224.0` (`spec: 1.2.1`, binary SHA-256
    `53e58ff2…`), image `python:3.11-slim-bookworm`.
  - nixvm `v0.0.18` linux-aarch64 (binary SHA-256 `b9604ba1…`), software
    `rsemu` path.
  - unkernel npm `0.3.0-261211-8c60aa6` on Node `v24.24.0`
    (`node:24-bookworm-slim`), base BusyBox 1.37.0 guest image.
  - microsandbox `msb 0.8.7` (binary SHA-256 `5f2392c9…`), cached Alpine
    3.25.1 / BusyBox 1.38.0 image (`sha256:b5ac4df5…`).
- **Task battery:** in-repo probes in `bench/gap_probes/scripts/` executed
  once per engine with a 20 s timeout and exact command recording:
  deterministic probes (`shell_basic`, `files_edit`, `process_pipeline`) and
  capability probes (`tool_inventory`, `package_offline`); Dinoe additionally
  runs literal-IP vs hostname HTTP against a host loopback server. Raw evidence
  and validation live in `bench/results/raw/gap_probes.json`; `bench/aggregate.py`
  is unchanged and still validates canonical/agent raw files.
- **Documentation sources (accessed 2026-12-25):**
  - gVisor architecture/security/platform/performance/compatibility pages:
    `gvisor.dev/docs/architecture_guide/{intro,security,platforms,performance}/`,
    `gvisor.dev/docs/user_guide/compatibility/` +
    `.../compatibility/linux/arm64/`,
    `gvisor.dev/docs/user_guide/checkpoint_restore/`.
  - nixvm `target/phase0/engines/nixvm/README.md` (v0.0.18 pinned checkout
    extracted to `target/phase0/engines/nixvm`).
  - microsandbox `target/phase0/engines/microsandbox-readme.md` (v0.8.7).
  - unkernel `target/phase0/engines/unkernel-readme.md` (npm package
    `0.3.0-261211-8c60aa6`).
  - Daytona/E2B docs snapshots in `target/phase0/dx/` (Daytona
    sandboxes/snapshots/process/pty/fs/persistence/mcp; E2B
    templates/snapshots/persistence/commands/fs/fork) plus Phase 0 DX study
    `docs/research/2026-12-25-phase0-dx-study.md`.
  - Dinoe: `README.md`, `dinoe --help`/`run --help`/`create --help`, and
    Phase 0/1 research/benchmark evidence.
- **Clean-room/licensing rule:** only public docs, CLI black-box probes and
  our own code/measurements were used. No third-party source was copied;
  unkernel remains black-box (GPL-2.0 kernel); gVisor/nixvm/microsandbox are
  Apache-2.0/MIT but Dinoe's clean-room provenance is preserved.

### 2.1 Task battery results

| Probe | Dinoe CLI | Linux chroot | gVisor `runsc do` | nixvm `run --root` | unkernel Node SDK | microsandbox `msb exec` |
|---|---|---|---|---|---|---|
| `shell_basic` | ok / `shell-ok` (203,854 steps) | ok / `shell-ok` | ok / `shell-ok` | ok / `shell-ok` | ok / `shell-ok` | ok / `shell-ok` |
| `files_edit` | ok / expected hash (1,377,411 steps) | ok | ok | ok | ok | ok |
| `process_pipeline` | ok / expected output (602,854 steps) | ok | ok | ok | ok | ok |
| `tool_inventory` | `apk=1,wget=1`, other tools `0` | same | same | same | `apk=0,wget=1` | `apk=1,wget=1` (BusyBox 1.38.0) |
| `package_offline` | guest stdout reports `apk` lock/open errors, `unsupported=[32,44]` (9,131,091 steps) | expected missing-file error | expected missing-file error | expected missing-file error | `no-apk` | apk 3.0.12 missing-package error |
| Dinoe special: literal HTTP `127.0.0.1` | ok / `gap-http-ok`, `wget_literal_rc=0` (446,047 steps) | n/a (Dinoe-only policy probe) | n/a | n/a | n/a | n/a |
| Dinoe special: `localhost` HTTP | **nonzero** / `bad address 'localhost:…'`, `wget_hostname_rc=1` (438,041 steps) | n/a | n/a | n/a | n/a | n/a |

All deterministic checks (`shell_basic`, `files_edit`, `process_pipeline`) are
`all_match=true`; `special_checks` are `literal_ok=true`,
`hostname_blocked=true`. Wall-clock durations vary per run and are recorded in
`bench/results/raw/gap_probes.json` (not duplicated in this table). The
`package_offline` capability probe deliberately exits 0 after capturing `apk`
output, so its `status:"ok"` row means the probe script completed; the Dinoe
failure is visible in captured stdout (`Unable to lock database` etc.). It uses
an empty local repository file and `/nonexistent-gap.apk` so it tests database/
open/offline semantics without network access; it is not an online install
benchmark.
Linux/gVisor chroot drivers stage standard `/dev/null,zero,tty` nodes for fair
process probes (recorded in each engine's metadata under `devices`); nixvm
records its synthetic devfs in metadata, while unkernel/microsandbox run their
base guest environments (embedded versions recorded in metadata).

**What this establishes (not just symptoms):**

- Dinoe's syscall ABI gap is now concrete and small enough to act on: `flock`
  (32) and `fstatfs` (44) block `apk` database access before any package
  resolution. `flock` is absent from Dinoe's `Sysno`; `fstatfs`/`statfs` are
  also absent. This is a high-leverage compatibility quick win, not a reason to
  rewrite the kernel.
- The network transport is not missing — explicit literal-IP allowlisting works
  end-to-end for a guest TCP HTTP request. The missing layer is hostname/DNS/TLS
  policy and host-side package/template preparation. `wget` to a hostname fails
  before any connection; `apk` and real agent URLs typically start with DNS.
- Base images are intentionally minimal: all Alpine 3.22.8 probes have only
  `apk`/BusyBox `wget` (no python3/node/gcc/curl/git). "Run arbitrary agent
  tools" therefore requires package provisioning/templates, not just a shell.
- No PTY/session exists in Dinoe's CLI/help; its device set is limited to
  `null/zero/full/random/urandom/tty`, and README limitations explicitly note
  no daemon, streaming exec, PTY, wall-clock timeout, or concurrent-mutation
  arbitration. This aligns with the gap matrix below.

## 3. Engine deep dives

### 3.1 gVisor: reference kernel, not a clone target

**Observed/architectural facts (official docs, accessed 2026-12-25):**

- gVisor is an **application kernel** run in userspace. Its **Sentry**
  reimplements the Linux system-call interface, memory management, VFS, network
  stack, process/signal handling and namespaces in memory-safe Go. No workload
  syscall is passed through to the host; the Sentry itself makes only a limited,
  explicitly bounded set of host calls (plus a **Gofer** sidecar for filesystem
  operations and **Netstack** for networking). It uses seccomp/namespaces/
  pivot_root as defense-in-depth, runs the Sentry with minimal capabilities, and
  forbids CGo/unsafe outside isolated `unsafe.go` files.
- **Platforms:** the two supported interception platforms are **Systrap**
  (default; seccomp-bpf `SECCOMP_RET_TRAP` + `SIGSYS`, works without
  virtualization, suited to VMs) and **KVM** (bare-metal performance, weaker
  under nested virtualization). The older **ptrace** platform is no longer
  supported and is expected to be removed.
- **Compatibility scope:** the arm64 compatibility page (accessed 2026-12-25)
  reports **327 syscalls, 259 with full/partial support, 68 unsupported**;
  application docs say runtime regression tests cover Python/Java/Node/PHP/Go
  libraries, while explicitly noting gaps: in-sandbox cgroup limits are not
  enforced between sandbox processes, block-device filesystems aren't natively
  supported, iptables is partial, `io_uring` is limited/disabled by default,
  device files are largely unsupported, KVM-in-sandbox isn't supported, and
  hardware side channels are out of scope.
- **Performance model:** gVisor's own performance guide distinguishes
  *structural* costs (Sentry layer, syscall interception, Gofer VFS, Netstack)
  from *implementation* costs (immature VFS/netstack paths). CPU instruction
  execution is native (no emulation); memory bandwidth is near-native; syscall,
  network and filesystem paths pay Sentry/Gofer overhead; startup is slower than
  runc.
- **Checkpoint/restore:** available through raw `runsc checkpoint/restore` with
  state files, compression/direct-I/O/background restore, app-driven
  `/proc/gvisor/checkpoint`, CPU-feature compatibility checks and network/clock
  caveats (host sockets reset, clocks jump/suspend semantics, GPU checkpointing
  unsupported on arm64). Docker integration has known limitations (Docker
  restores into the same container, etc.).

**Relevance to Dinoe:** Dinoe's existing clean-room seams (CPU/kernel split,
plain serializable state, user-space kernel with no host I/O, explicit
filesystem) are the right architecture. gVisor validates that deterministic
state-first kernel design pays off for checkpoint/restore and compatibility
testing. Dinoe should borrow **compatibility discipline** (black-box syscall
differentials, explicit implemented/unsupported ledger, fuzz/regression tests)
and later **gofer-like filesystem isolation ideas** if host filesystem support
is added; it should not copy Go code, its native-only platform model, or
attempt full Linux parity up front. The 128-syscall Dinoe ABI needs targeted
expansion from workload evidence (starting with `flock`/`fstatfs`).

### 3.2 nixvm: closest peer, breadth leader

From nixvm v0.0.18 README (pinned local copy):

- Single feature-gated Rust crate with software CPU interpreters
  (`rsemu`, AArch64 + x86-64) and **HVF/KVM** hardware backends, plus browser
  WASM build. `Vcpu`/`Exit` seams and PC-retention for blocking syscalls are
  well designed; Dinoe already has equivalent `CpuState::step`/`Step` seams in a
  modular workspace.
- **Userland breadth:** static/static-PIE/dynamic ELF (real `ld-musl`, large
  shared-library graphs, Node.js/V8 TurboFan under interpreter/HVF/KVM),
  `clone`/fork/exec/wait, `CLONE_VM` threads + futex, SMP worker pool,
  in-VM loopback networking plus opt-in host passthrough egress (`NIXVM_NET=host`)
  with DNS config and `--allow-host` hostname filtering, OCI registry/archive
  image pull/flatten/run, tmpfs/overlay/passthrough/devfs/procfs/sysfs
  filesystems, snapshots/control socket/session exec, limits/syscall policy,
  and very broad extras (Wayland/VNC/X11/sound/GPU/NVIDIA/Bluetooth/USB).
- **Known status limits in README:** custom signal handler frame/redirect is
  not implemented (terminate/ignore only); some optional subsystems
  (`fstoolfs` squashfs/ext reader, image cache pipeline) are feature/roadmap
  gated; software interpreter performance is what Dinoe beats in Phase 1.
- **Measured Phase 1:** Dinoe native CLI is faster than nixvm's software
  `rsemu`/`run --root` on canonical workloads and the three agent shell tasks
  (e.g. 518 vs 1,080 ms `shell_math`, 604 vs 1,063 ms `log_analyze`; nixvm is
  1.23× faster on the `rootfs_true` startup baseline, 9.656 vs 11.879 ms), while
  nixvm's feature surface and hardware backends remain ahead. nixvm is not the
  IP to copy; its **product vocabulary and vertical slices** (one-command image
  + network + sessions + snapshots + control) are the lesson.

### 3.3 microsandbox: local-first product surface bar

From microsandbox v0.8.7 README and Phase 1 measurements:

- **Engine:** libkrun/HVF/KVM microVM with its own guest kernel and agentd; no
  daemon/account needed locally, but hypervisor is required (macOS Apple
  Silicon/Linux KVM/Windows WHP). Cold boot ~0.35–0.4 s; warm `msb exec` ~13 ms
  in Phase 1 (HVF/host-sensitive); fork/snapshot lifecycle explicit.
- **Workflow surface:** `msb run <image> -- <cmd>`, `create/start/stop/rm`,
  `exec`, `copy`, `ls/ps/inspect/metrics`, `image ls/pull/rm`, `fork`,
  `snap create --full`, `create --from-snapshot`, `Sandboxfile` YAML,
  `doctor`, `context`, `--tree` help/JSON outputs; snapshots/fork preserve
  running state; SDKs for TypeScript/Rust/Python/Go/Ruby; MCP server and Agent
  Skills; secrets never enter the VM.
- **Takeaways for Dinoe:** copy the *ergonomics* (one-command image, doctor,
  doctor/tree help, named lifecycle, snapshot/fork vocabulary, agent
  docs/skills/MCP, clear JSON diagnostics) without adopting the hypervisor
  dependency or cloud control plane. Dinoe's differentiators remain 0-import
  WASM/browser portability, deterministic time/RNG/snapshot/fork and tiny
  footprint.

### 3.4 E2B and Daytona: cloud agent semantics to adapt locally

Docs-only (no API keys/cloud measurement; local snapshots in
`target/phase0/dx/`):

- **E2B:** Templates built via CLI/SDK (`e2b template init/build` with envd
  version constraints), sandbox create with template and timeout;
  commands.run with custom shell and streaming; filesystem API; PTY streaming;
  **snapshots** capture filesystem + memory (optional filesystem-only mode) and
  spawn new sandboxes; **pause/resume** is one-to-one (same sandbox ID, files +
  memory), **fork** creates independent one-to-many copies and explicitly warns
  active connections drop and network/credentials are inherited; lifecycle
  states, typed errors and docs MCP/skill. Failure-cost docs (pause/resume,
  fork reconnect) are part of the DX.
- **Daytona:** sandbox classes container/VM/Windows/macOS/GPU; snapshot from
  image/Dockerfile/declarative builder or from sandbox (cold filesystem-only vs
  hot filesystem+memory for VMs); warm pools; filesystem operations with
  streaming upload/download/metadata; process exec + stateful code interpreter;
  PTY create/connect/list/info/kill/resize; persistence stop/start/archive/
  volumes; MCP init/config/start;
  named secrets for runtime HTTPS headers with allowed hosts.
- **What Dinoe should adapt:** explicit domain distinctions (template vs
  snapshot vs fork vs pause/resume; filesystem-only vs live memory); stable
  local artifact for live snapshots (`.dinoesnap`) instead of cloud API;
  streaming exec/PTY and file APIs; typed errors and documented lifecycle/cost;
  agent-readable docs + MCP tools; optional authenticated snapshot envelope for
  sharing. **What to skip:** cloud accounts/billing/regions/GPU fleets, hosted
  control plane, remote APIs and vendor SDK breadth before local semantics are
  solid.

### 3.5 unkernel: black-box performance/real-Linux benchmark

From `unkernel-readme.md` and Phase 1 measurements: real Linux kernel compiled
to WASM with real MMU/page tables, kwemu AArch64 interpreter + wasm JIT for hot
user code, Alpine/Debian/Node/Python/OpenSSL etc; near-native syscall/fork
costs and much faster CPU/agent workloads than Dinoe's interpreter; known limits
include no IPv6/ICMP (beyond gateway), limited UDP on the page (DHCP/DNS), no
inbound network except vsock/tailnet, default 1 CPU (SMP snapshot caveat), FP/
AdvSIMD through interpreter, wasm trap ends session. License boundary: GPL-2.0
kernel/MIT SDK; use black-box only. Dinoe's Phase 1 already documents the CPU
gap: do not chase this with a clone; if CPU-heavy agent workloads justify a
deterministic JIT/block translator later, it is M4c.

## 4. Gap matrix (Dinoe today vs peers)

Legend: **Dinoe 0.17** = current measured/README behavior; evidence column
links to battery raw or docs; priority is for M4a unless noted.

| Capability | Dinoe today | Best peer pattern | Evidence | Priority / owner |
|---|---|---|---|---|
| One-command image/template run + cache | No `pull/run <image|name>`; requires `--rootfs <dir>` or `create --oci/--oci-image` + `exec` | `msb run alpine -- cmd`; `nixvm run --root/--image`; Docker `docker run`; E2B template / Daytona snapshot | `dinoe --help`, `run --help`, `create --help`; Phase 0 DX study §3; microsandbox README | **Critical — M4a1** |
| Package/network provisioning | Literal-IP:port TCP/UDP allowlist works; hostname/DNS/TLS absent; no mirror/cache; `apk` fails lock/open (`flock`/`fstatfs` ENOSYS) | nixvm `NIXVM_NET=host` + `--allow-host` DNS/SNI/Host narrowing; Docker/gVisor/msb full guest network; E2B/Daytona cloud network | `gap_probes.json` `package_offline` unsupported `[32,44]`; `dinoe_literal_http` ok / `dinoe_hostname_http` fail; Phase 0 DX probe `apk add curl` budget failure | **Critical — M4a2 (+ quick kernel syscalls)** |
| PTY / persistent sessions / streaming | No `shell`/`exec -it`/PTY/session API; MCP/TS exec are per-call; devices limited to `null/zero/full/random/urandom/tty` (README limitations) | nixvm control-socket sessions/shell; E2B/Daytona PTY/streaming APIs; msb persistent exec/detached sandboxes | `dinoe --help`; README control-store/device limitations; nixvm README control/exec; E2B/Daytona PTY docs; microsandbox README named sandboxes/exec | **Critical — M4a2** |
| Live snapshot/fork artifact | Core Rust `snapshot()/restore()/fork()` exact; CLI `snap`/`fork` are filesystem-image only; TS/WASM fork only, no snapshot; MCP snap FS-only | msb `snap create --full`/fork; E2B snapshots/forks/pause-resume; Daytona hot VM snapshots; gVisor raw checkpoint/restore; nixvm snapshot/control | README CLI/SDK/MCP; Phase 1 snapshot metrics (1.06 MB blob, 1.60/1.64/0.034 ms); peer docs | **High — M4a3** |
| Image/template ergonomics & diagnostics | Terse CLI errors/JSON; no `doctor`/completions/`--tree`; manual flags for registry allowlists | msb `doctor`/Sandboxfile/JSON/`--tree`; Daytona MCP/skills; E2B docs MCP/skill | Phase 0 DX study; `dinoe --help`; peer READMEs | **High — M4a1** |
| Agent surface/docs/SDK | MCP stdio with 6 store tools; TS/Rust SDK + WASM; no Python/Go SDK, no llms.txt/skill; docs README/spec | msb MCP+Agent Skills+5 SDKs; E2B/Daytona MCP/skills/OpenAPI/6 SDKs | Phase 0 DX study §4; peer docs | **Medium/High — M4a1/M4a2** |
| Linux syscall/userland breadth | 128 AArch64 syscalls; no x86-64; no PTY, `flock`, `statfs`/`fstatfs`; deliberate simplified DAC/proc; dynamic musl works | gVisor 259/327 arm64 syscalls; nixvm broad AArch64/x86-64 dynamic userland + SMP; msb/unkernel real Linux | `gap_probes.json`; gVisor arm64 compat page; nixvm README; README ABI list | **Critical follow-on — M4b / quick wins in M4a1** |
| Base runtime toolchains | Alpine rootfs only BusyBox (`apk,wget`); no python3/node/gcc/curl/git preinstalled | Templates/provisioning or images with tools; msb/Nixvm/OCI images; cloud templates | `gap_probes.json` `tool_inventory` | **Critical — M4a1/M4a2 via templates** |
| Performance | Native canonical faster than nixvm software; still 4.3×/14.5× slower CPU than gVisor/unkernel; on agent `shell_math`/`log_analyze` 17–30× slower than gVisor and 6.9–9.3× slower than unkernel warm (`archive_manifest` 2.8×/10.2×) | gVisor native Linux; unkernel JIT; nixvm HVF/KVM optional | Phase 1 research + `bench/results/summary.json` | M4c later (no premature JIT); minor interpreter cache/page-table follow-up possible |
| Determinism / portable snapshot / isolation | Unique strength: deterministic clock/RNG, exact snapshot/fork, 0-import WASM, clean-room Apache, default-deny/no host FD | gVisor strong Linux isolation but Go/native-only; msb hypervisor; unkernel GPL kernel; nixvm broad features/MIT | README; Phase 0.5 audit; engine docs | **Preserve as design constraints** |
| Cloud fleet/accounts/GPU/GUI | Not a goal | E2B/Daytona cloud, nixvm GUI/GPU/VNC/sound, msb cloud | peer docs | Explicit non-goal for M4a |

## 5. Recommended M4a execution plan

### 5.1 M4a1 — Image/template cache, one-command run, doctor & compatibility quick wins (implemented in 0.18.0, see §9)

**Goal:** a new user can run a real command in an image with one local-first
command, understand failures, and see what Dinoe supports before provisioning
packages.

**Vertical slice:**
- **Content-addressed local image/template store** (host-side control plane, no
  kernel changes): manifest with tag/digest, architecture (`linux/arm64`),
  rootfs filesystem image digest, provenance/license metadata, bounded size and
  path validation; reuse existing `dinoe-control` store layout/manifest v2 and
  `FilesystemImage`/OCI layout/registry import code where possible; never
  commit third-party binaries.
- **CLI/API:** `dinoe pull <ref>` (or documented local import/template build),
  `dinoe image ls/rm`, `dinoe run <image|name> [-- cmd...]` resolving a default
  `/bin/sh` or entry command when present; named sandbox workflow remains;
  `dinoe doctor [--json]` reporting version/ABI/limits/rootfs cache/network
  policy/PTY prerequisites; consistent JSON errors and actionable hints (e.g.
  rootfs missing -> how to pull/import; budget hit -> `--max-steps`).
- **Compatibility quick win (separate small kernel change, TDD + fuzz):**
  implement `flock` (32) and `fstatfs`/`statfs` (43/44) with deterministic,
  documented semantics (fixed filesystem stats; advisory locks stored in
  snapshot-serializable state or explicitly documented single-process behavior)
  so `apk` can open its database offline; add regressions/fuzz seeds and
  extend `Sysno`/ABI docs. This does not replace M4a2 network provisioning.
- **Docs/agent surface:** `llms.txt`/agent quickstart/skill draft, README
  workflow, error examples; benchmark time-to-first-task (noop/run from cache).
- **Acceptance:** `dinoe run <cached-alpine> -- sh -c 'echo ok'` works with no
  manual `--rootfs`; `doctor --json` gives deterministic machine-readable
  diagnostics; `.dinoe`/rootfs cache honors digest/pin and path safety; all
  existing gates green; no third-party code copied.

### 5.2 M4a2 — Host-mediated package/network provisioning + PTY/sessions

**Goal:** an agent can run shell sessions, edit files, and install packages via
an explicit, auditable path without giving the guest open DNS/host sockets.

**Network/package design (two opt-in modes, default deny):**
1. **Offline/template preparation first:** host-side tooling builds a rootfs
   template (download pinned Alpine/musl packages on the host under explicit
   registry/mirror allowlist, verify hashes, install into filesystem image via
   `apk add --root`/extraction or template scripts), then guest runs offline.
   This matches Dinoe's deterministic, no-host-I/O engine and avoids DNS/TLS
   nondeterminism. Prove `apk`/pip-equivalent prepared template with a real
   tool (`python3` or `curl`/`jq`) running inside Dinoe.
2. **Pinned host egress gateway (opt-in, non-deterministic mode):** if online
   package installs are needed, add an explicit gateway seam (host-side DNS
   resolver for exact allowed hostnames, TLS/SNI + HTTP Host allowlist,
   connect allowlist, audit log, byte/request caps, no ambient proxy/env
   fallback). Document that this mode depends on host time/network and is not
   part of deterministic replay/snapshot guarantees; keep the pure engine
   host-I/O-free (gateway lives in host/control or WASM host transport layer,
   consistent with current `dinoe-net` pump model).
- **PTY/persistent sessions:** guest PTY (bounded `/dev/ptmx`/pts, minimal
  termios/ioctl surface needed by shells/REPLs), host session lifecycle
  (`shell`/`exec -it`, attach/detach, stdin/stdout streaming, signals, resize,
  timeouts/resource caps), CLI + TS/Node transport + MCP streaming/progress-safe
  exec; isolate non-deterministic host streaming from deterministic engine
  replay. Tests: shell prompt roundtrip, Ctrl-C/SIGINT, resize, concurrent
  output, sandbox/session cleanup, no leaked host fds.
- **Acceptance:** prepared template runs a real package-installed tool; PTY
  session passes scripted interactive tests across native/WASM host transport;
  default-deny unchanged when no policy is passed; threat-model update + fuzz/
  Miri/ABI checks; task battery passes and package/network probes succeed.

### 5.3 M4a3 — Live `.dinoesnap` artifact end-to-end

**Goal:** expose Dinoe's existing exact snapshot/fork core as a first-class,
versioned artifact in CLI/TS/WASM/MCP without confusing it with filesystem
`snap`.

- **Artifact:** `.dinoesnap` wrapper around existing snapshot v15 payload with
  manifest/version/magic/checksum/integrity; optional authenticated envelope
  (host-key HMAC/signature) designed separately; clear trusted-blob warning
  (FNV-1a is integrity, not authentication); reject non-snapshotable live
  network state (already enforced by core), document cross-host/WASM
  determinism and CPU/timer semantics.
- **Surface:** `dinoe snapshot export/import/restore/fork --live` (naming
  distinct from filesystem `snap`), TS/WASM snapshot/restore API (ABI 10 bump if
  needed, explicit export allowlist update), MCP tools; demo of pause/fork/
  restore with deterministic outputs and timing.
- **Acceptance:** byte-deterministic snapshot/restore and independent fork across
  native/WASM on supported fixtures; CLI/TS/MCP parity tests; corrupted/
  truncated/foreign envelope rejected; no ABI/snapshot break without explicit
  version bump and migration tests.

### 5.4 M4b/M4c after M4a (deferred, evidence-gated)

- **M4b Linux compatibility:** expand from workload evidence, not a broad
  syscall checklist. Priority queue from this study: `flock`, `statfs`/
  `fstatfs` (quick wins), PTY/devpts, network/poll/socket gaps needed by
  Python/Node tooling, terminal ioctls/termios subset, then x86-64 guest
  backend only after native-source templates/userland evidence. Every addition
  needs fuzz/Miri/tests and snapshot/ABI updates.
- **M4c deterministic acceleration:** after M4a, if CPU-heavy workloads matter,
  start with safe-Rust interpreter improvements (multi-page fetch cache, compact
  page table, block decoder) and only then a deterministic block translator/JIT
  with code-cache invalidation/W^X/snapshot identity and a separate unsafe
  boundary. Do not clone gVisor/unkernel or weaken WASM/determinism for it.

## 6. Risks, non-goals, and guardrails

- **Risk:** scope explosion from nixvm/gVisor feature breadth. Mitigate with the
  vertical slices above and explicit non-goals: no Go/native-only gVisor clone,
  no kernel/GPL unkernel port, no open guest DNS/default network, no ambient
  proxy/env fallback, no cloud accounts/regions/GPU fleet, no GUI/audio/VNC.
- **Risk:** package/network provisioning weakening determinism/security.
  Mitigate with offline template preparation first, explicit policy/audit for
  any online gateway, byte/count/time caps, path traversal/digest validation,
  and separation of non-deterministic host time/network modes from deterministic
  replay.
- **Risk:** PTY/session kernel surface increases unsafe/compat risk. Mitigate
  with a bounded device/termios subset, tests first, fuzzers/seeds, Miri on
  `dinoe-wasm`, snapshot validation, and keeping scripted non-PTY runs
  deterministic.
- **Risk:** live snapshot artifacts treated as authenticated blobs. Keep the
  documented trusted-local artifact model; optional HMAC/signature envelope must
  be explicit; never overclaim FNV checksums as authenticity.
- **Guardrail:** preserve Apache-2.0 clean-room provenance, WASM ABI discipline
  (0 imports; deliberate export bumps), snapshot versioning, `#![forbid(unsafe_code)]`
  outside `dinoe-wasm`, MSRV 1.87, pinned/secure dependencies and the full
  Phase 0.5 security/fuzz/Miri gate set.

## 7. Reproduce

```sh
# local task battery (needs release dinoe, pinned rootfs, Docker arm64, pinned engines)
python3 bench/run_gap_probes.py
python3 -m unittest bench/test_gap_probes.py -v

# optional sanity of existing benchmark aggregates
python3 bench/aggregate.py
```

Raw probe output: `bench/results/raw/gap_probes.json`. Metadata records host,
timestamp, git head/dirty, Dinoe binary SHA-256, rootfs tree digest, Docker
image digests, comparator binary/package SHA-256, gVisor runtime bundle tree
digest, unkernel dist tree digest, microsandbox libkrunfw hash, script hashes,
expected deterministic stdout and per-probe guest/in-container commands (host
paths sanitized to repo-relative form; Docker wrapper commands recorded in
engine `runner` metadata). `bench/run_gap_probes.py` returns non-zero and does
not write the raw file on deterministic mismatch, special-probe validation
failure or payload validation issues.

## 8. Verification and delivery

- `python3 -m unittest bench/test_gap_probes.py -v` → **28 tests pass**;
  `python3 bench/run_gap_probes.py` → exit 0, raw written only after delivery
  gate, deterministic/special checks true, hashes/rootfs/images/scripts/
  runtime bundles verified; `python3 bench/aggregate.py`, `cargo fmt --all --
  --check`, unsafe-policy, WASM ABI check and `git diff --check` clean. No
  Rust engine code changed; full rust/sdk/fuzz/Miri CI ran on GitHub Actions.
- Two read-only review rounds found no remaining blocker/high/medium/low issues
  after fixes (strict probe status/exit/special validation, delivery-gated raw
  writes, ETIMEDOUT classification, sanitized commands, verified runtime
  bundles, cleanup/timeouts, docs wording/caveats).
- Delivery commit `0a846c4` pushed to `main`; GitHub Actions CI run
  `51812357175` completed success at 2026-12-25T16:14:01Z
  (https://github.com/mavec-ai/dinoe/actions/runs/51812357175) with `msrv`,
  `rust-and-sdk`, `dependency-policy`, `miri` x86_64+aarch64 and `fuzz-smoke`
  all green. This docs follow-up records the run; its docs-only CI is verified
  green before final delivery.

## 9. Post-M4a1 update (0.18.0, 2026-12-26)

M4a1 (`docs/research/2026-12-25-m4a1-image-cache-compat.md`) delivers the
content-addressed host image cache, `dinoe pull` / `image ls|rm` /
`dinoe run <cached-image> -- <cmd>` (default `/bin/sh`), read-only
`dinoe doctor --json`, typed JSON errors with actionable hints, `llms.txt` /
agent quickstart / skill draft, and deterministic `flock(32)`, `statfs(43)`,
`fstatfs(44)` (131 syscalls total). Snapshot v15, WASM ABI 9 and
`DINOEFS` v3/manifest 2 are unchanged.

Refreshed evidence (`bench/results/raw/gap_probes.json`, 0.18.0 release CLI):

- The offline `apk` probe no longer records unsupported `[32,44]`; it reaches
  unsupported `[39 (umount2), 40 (mount)]` after 10,310,130 steps and reports
  the non-repository package warning instead of `Unable to lock database`.
  Package/network provisioning and `mount`/`umount2` remain M4a2/future work.
- Literal-IP HTTP allowlist still succeeds (`gap-http-ok`), hostname HTTP still
  fails without DNS, and deterministic probes still match across all six
  engines.
- `bench/results/raw/m4a1_dx.json` records pull 67.17 ms and cached-image
  `sh -c 'echo ok'` median 49.82 ms (10 runs, digest-verified canonical-v3 cache).

The original 0.17.0 matrix above remains the historical pre-M4a1 baseline; the
0.18.0 status is reflected in that research note and spec §29, and the current
0.19.0 status is in §10 below and spec §30.

## 10. Post-M4a2 update (0.19.0, 2026-12-26)

M4a2 (`docs/research/2026-12-26-m4a2-templates-pty-sessions.md`,
`bench/results/raw/m4a2_templates.json` on clean tree `7f7da54`, after review
hardening on top of `1cc3261`) closes the two agent blockers this study
identified while preserving the clean-room, default-deny and deterministic
boundaries:

- **Offline pinned templates:** bounded template-profile defaults
  (`max_guest_pages=32768`/128 MiB, `max_fs_bytes=128 MiB`,
  `max_file_bytes=32 MiB`, `max_files=16384`, `max_ptys=16`, encoded image cap
  384 MiB with metadata headroom so every valid default-limits filesystem is
  persistable) accept real prepared toolchains via the existing host-side
  verified `pull --rootfs/--oci/--registry-allow` paths. The pinned
  `python:3.11-alpine3.22` image (58,319,759 file bytes, 4,074 entries) runs
  offline (`python3 -S -c ...`: 55,781,537 steps, median 1282.3631 ms, zero
  unsupported syscalls). Required AdvSIMD compatibility instructions were
  implemented and regression-tested (including trapping unallocated Q=0 INS
  forms). No guest network/DNS/proxy or in-guest package installation was
  added; host-side pull remains the provisioning boundary.
- **PTY/sessions/streaming:** a bounded deterministic PTY/devpts/termios kernel
  subset (`/dev/ptmx`, synthetic `/dev/pts/N`, termios/tty ioctls, canonical/
  raw line discipline with ordered CR/NL flags/UTF-8 erase/actual VEOL
  delimiters, echo, ISIG signals, winsize/`SIGWINCH`, session-safe
  foreground pgrp/ctty steal+exit cleanup, poll/epoll/blocking waits without
  ONLCR/VEOF retry spin, timers advancing before `pty_wait`) backs host-attached
  sessions in core, CLI `run --tty`/`exec --tty` and durable daemonless `shell`
  detach/attach (`session.dinoesnap`, stale-marker-safe finalization), TS SDK
  `attachTty`/`tty*` over WASM ABI 10 (0 imports, 78 exports; `ttyRead` capped
  at 64 KiB, no-tty throws `ERR_TTY`, async run returns `pty_wait`,
  `LocalSandboxStore` guards detached sessions), and four bounded in-memory
  pull-polled MCP session tools (10 tools total; 1 MiB per-send/pending input,
  256 args, 16 MiB output/call with resumable `output_limit`, overlong
  canonical input recovery). Snapshot wire format is v17 (v16 and earlier
  rejected).
- **Honest remaining gaps:** online guest `apk add` still lacks
  `mount`/`umount2` and a DNS/TLS gateway; PTY support is a subset (no
  job-control stop/continue, packet mode, non-N_TTY disciplines, baud/flow
  control or `VMIN`/`VTIME` timing); MCP sessions are non-durable across server
  restarts; CLI one-shot `--tty` has no JSON report; live `.dinoesnap`
  CLI/TS/WASM/MCP artifact APIs other than CLI `shell` remain M4a3; x86-64 and
  private registry auth remain future work. `flock` still has no
  cross-process exclusion and `statfs` stays synthetic; stores/caches/sessions
  remain single-writer with no cross-process lock, so overlapping
  shell/exec/snap/fork or control-plane writers can race and must be
  serialized externally. Delivery `5cb7d4b` passed GitHub Actions CI run
  `51859939979`
  (https://github.com/mavec-ai/dinoe/actions/runs/51859939979) across all jobs.

## 11. Post-M4a3 update (0.20.0, 2026-12-26)

M4a3 closes the live snapshot gap identified in §5.3 while preserving the
historical 0.17.0 matrix and the 0.18.0/M4a1 and 0.19.0/M4a2 records above.
Delivered in 0.20.0:

- **Versioned `.dinoesnap` format 1:** pure safe-Rust `dinoe-artifact` crate
  wrapping exact core snapshot v17 bytes in a canonical binary envelope
  (`DINOSNAP`, format 1, flags 0, bounded manifest/snapshot lengths, canonical
  compact JSON manifest, raw payload, 32-byte SHA-256 trailer), max artifact
  `MAX_ARTIFACT_BYTES` (384 MiB raw payload + 65,592 bounded overhead), typed
  fail-closed validation, no host paths/timestamps/OS, deterministic cross-host
  encoding. Live host-mediated network state remains rejected by core validation.
- **Trust boundary:** artifacts are **unauthenticated trusted-local blobs**;
  SHA-256 + manifest/core validation detect corruption and malformed/unsupported
  input but do not authenticate origin. No HMAC/signature/key management exists;
  untrusted artifacts must not be restored.
- **Store/CLI:** `session.dinoesnap` uses format 1 with legacy raw v17 read compatibility (rewritten on next session save; export does not mutate the stored file; import accepts only v1);
  `dinoe snapshot export|inspect|import|fork|restore` (atomic bounded file I/O,
  JSON metadata without host paths, trusted-local notice, transactional store
  import/fork, tty or non-tty restore paths).
- **TS/WASM:** WASM ABI 11 (0 imports, 82 exports = 79 functions + memory + 2
  globals), `Sandbox#snapshot()` / `Sandbox.restore()`,
  `SNAPSHOT_ARTIFACT_FORMAT = 1` / `SNAPSHOT_VERSION = 17`, restored tty/state/
  step-limit support and cross-language artifact parity.
- **MCP:** 16 tools total including six bounded chunked snapshot transfer tools
  (512 KiB raw chunks, 4 active transfers, 4 live sessions, reserved bytes max
  `MAX_ARTIFACT_BYTES`); restores ephemeral unbound sessions from tty-attached
  artifacts (non-tty imports rejected and consume the transfer), rejects pending
  queued input on export, rejects `save:true` on restored sessions and consumes
  invalid artifact transfers. Sessions/transfers remain in-memory/non-durable.

**Remaining gaps after M4a3:** optional authenticated snapshot envelopes
(HMAC/signatures/key management); live host-mediated network state snapshots;
online guest package provisioning (`apk add` still lacks `mount`/`umount2`,
DNS/TLS/SNI gateway and hostname allowlist; offline pinned templates remain the
provisioning path); full PTY/job-control parity; x86-64/KVM/HVF; raw/ICMP and
UDP server `listen`/`accept`; private registry credentials; capability sets/user
namespaces/ACLs/xattrs; MCP/TS image-cache APIs; OCI runtime config application;
cross-process store locking (stores remain single-writer with external
serialization required); daemon/remote backends. Clean-tree M4a3 local full
gates and measured evidence are recorded in
`bench/results/raw/m4a3_live_snapshot.json` (raw `git_head 1a17531`,
evidence commit `d882029`, `2026-12-26T03:45:21Z`), the M4a3 research note
and the plan ledger; reviews closed (scoped re-review PASS on
`a1ae6ce..9652421`); branch merged to `main` as `dd26410` with green CI run
`51933113775` across `msrv`, `rust-and-sdk`, `dependency-policy`, `miri`
x86_64+aarch64 and `fuzz-smoke`; docs-only follow-up CI verified green before
final delivery.


## 12. Post-M4b1 update (0.21.0, 2026-12-26)

M4b1 closes the image-cache read gap identified in §11 while preserving the
historical 0.17.0 matrix and the 0.18.0/M4a1, 0.19.0/M4a2 and 0.20.0/M4a3
records above. Delivered in 0.21.0:

- **CLI:** `dinoe create NAME --image REF` builds a named sandbox from a
  validated cached image (local cache only, never pulls), with existing
  `--file`/`--dir`/`--device`/`--symlink` overlays applied in order; mutually
  exclusive with rootfs/OCI/registry source flags. Cache reads are read-only;
  missing/invalid/corrupt states are typed errors with hints and no sandbox is
  created on failure.
- **MCP:** read-only `image_ls` lists validated cached images in sorted
  reference order (**17 tools total**), and `sandbox_create` accepts an optional
  cached `image` plus inline `files`/`dirs`/`symlinks` overlays. Cache
  I/O/corruption errors never expose store paths; missing images hint at
  `image_ls`/host-side `dinoe pull`; non-image create behavior is unchanged.
- **TypeScript:** `@mavec/dinoe/control` exports read-only `LocalImageCache`
  (`list`/`info`/`get`, caller closes `get()`'s `FilesystemImage`) over the
  same cache layout with independent strict validation (canonical refs, bounded
  regular files/no symlinks, strict refs/manifests, SHA-256 digests, canonical
  `DINOEFS` v3 decode/re-encode, handle cleanup on failures) and
  `LocalSandboxStore.create({image})` with the established overlay order and
  option conflicts; internal `host-io.ts` shares host-I/O helpers without a new
  package export.
- **Template step budget:** `dinoe_control::TEMPLATE_DEFAULT_STEP_LIMIT = MCP
  MAX_TOOL_STEPS = TS TEMPLATE_DEFAULT_MAX_STEPS = 500,000,000` for CLI/MCP/TS
  store execution; core `DEFAULT_STEP_LIMIT` and SDK `DEFAULT_MAX_STEPS` stay
  **10,000,000**. This lets the cached M4a2-measured Python template
  (`python:3.11-alpine3.22`, ~55.8M steps for `python3 -S -c ...`) run through
  CLI/MCP/TS; explicit smaller budgets still stop deterministically and MCP
  output/session/transfer bounds and `MAX_TOOL_SESSIONS=4` are unchanged.
- **Unchanged boundaries:** workspace/SDK/fuzz **0.21.0**; snapshot **v17**,
  WASM ABI **11** (0 imports, 82 exports = 79 functions + memory + 2 globals),
  `DINOEFS` **v3**, sandbox manifest **2**, image manifest/index **1**, **131**
  syscalls; no new guest syscalls, network policy, cache write/pull API or
  trust boundary. Cache layout/format stays `images/refs.json` + manifest/blob
  content addressing; cache remains trusted-local integrity-only state
  (SHA-256, not authentication), single-writer CLI-managed with no cross-process
  lock.

**Remaining gaps after M4b1:** MCP/TS cache writes or image pulling (cache
provisioning remains host-side CLI `dinoe pull`); OCI runtime config
application (`Entrypoint`/`Cmd`/`Env`/`WorkingDir`/`User`); optional
authenticated snapshot envelopes (HMAC/signatures/key management); live
host-mediated network state snapshots; online guest package provisioning
(`apk add` still lacks `mount`/`umount2`, DNS/TLS/SNI gateway and hostname
allowlist; offline pinned templates remain the provisioning path); full
PTY/job-control parity; x86-64/KVM/HVF; raw/ICMP and UDP server
`listen`/`accept`; private registry credentials; capability sets/user
namespaces/ACLs/xattrs; cross-process store locking; daemon/remote backends.

**M4b1 verification status:** deterministic CLI/MCP/TS tests and the Task 4
evidence runner/validator are implemented. Task 5 performed the version bump
(0.21.0), docs/spec/security/ledger updates and local quick gates. Task 6
passed the full local gate matrix (fmt/clippy workspace+wasm+fuzz, MSRV 1.87,
workspace **643 passed / 0 failed / 0 ignored across 85 suites**, Bun **115
passed / 0 failed / 11,380 expect calls / 7 files**, Python **56 tests OK**
including 10 validator tests, cargo-deny root+fuzz clean, unfiltered Miri
**11 passed / 0 failed / 2 ignored of 13** on aarch64 and x86_64-unknown-linux-gnu,
fuzz smoke **8/8 targets x 16 runs = 128 inputs**, ABI/unsafe/sha2 checks) and
recorded clean-tree raw evidence `bench/results/raw/m4b1_template_access.json`
(15,311 bytes sha256
`674c269c83971b774bd90ed6e2a01c6cf7d6f28f4e3d862a23e62393823d2e45`; raw
`git_head 55f221c`, evidence commit `54e4a24`, `2026-12-26T12:42:26Z`,
`git_dirty:false`, all 10 checks true, no host-path leaks). The pinned Python
template was pulled once (462.8341 ms) and ran `py-ok (3, 11)` in **55,776,036
steps** (`unsupportedSyscalls:[]`) across CLI/MCP/TS with byte-identical base
and overlay `fs.dinoefs` and read-only cache unchanged; measured timings/hashes
are in `docs/research/2026-12-26-m4b1-cached-template-access.md` §5.4. Reviews
are closed (fresh read-only reviews A/B, final whole-branch review Ready to
merge, scoped re-review PASS); branch `m4b1-template-access` (tip `da6e23f`)
merged to `main` as merge commit `f7924451a6e39835e7e3b859aeee2d229b5c69db`;
GitHub Actions delivery run `51954091632` succeeded on `f792445` (created
`2026-12-26T13:25:17Z`, completed `2026-12-26T13:30:32Z`; all six jobs green:
`msrv` 13:26:32Z, `rust-and-sdk` 13:30:31Z, `dependency-policy` 13:25:48Z,
`miri (ubuntu-latest)` x86_64 13:26:56Z, `miri (ubuntu-24.04-arm)` aarch64
13:27:37Z, `fuzz-smoke` 13:26:46Z); docs-only follow-up CI verified green
before final delivery.
