# Dinoe Phase 0 — developer-experience study (2026-12-25)

> Scope: learn concrete DX patterns from Daytona, E2B, Docker, microsandbox and
> gVisor, compare them against Dinoe 0.17.0's actual workflow, and produce an
> evidence-backed gap matrix and ranked recommendations. Product recommendations
> here are inputs to the next-milestone decision in
> `2026-12-25-phase0-comparison-and-roadmap.md`.

## 1. Sources checked (2026-12-25)

- **Daytona:** [docs root](https://www.daytona.io/docs/en/) (v0.251),
  [Sandboxes](https://www.daytona.io/docs/en/sandboxes.md),
  [Snapshots](https://www.daytona.io/docs/en/snapshots.md),
  [Process & Code Execution](https://www.daytona.io/docs/en/process-code-execution.md),
  [File System Operations](https://www.daytona.io/docs/en/file-system-operations.md),
  [PTY](https://www.daytona.io/docs/en/pty.md),
  [Persistence](https://www.daytona.io/docs/en/persistence.md),
  [MCP](https://www.daytona.io/docs/en/mcp.md).
- **E2B:** [docs root](https://e2b.dev/docs),
  [Sandbox lifecycle](https://docs.e2b.dev/sandbox.md),
  [Persistence / pause-resume](https://docs.e2b.dev/sandbox/persistence.md),
  [Commands](https://docs.e2b.dev/sandbox/commands.md),
  [Filesystem](https://docs.e2b.dev/sandbox/filesystem.md),
  [Snapshots](https://docs.e2b.dev/sandbox/snapshots.md),
  [Forking](https://docs.e2b.dev/sandbox/fork.md),
  [Templates](https://docs.e2b.dev/template/quickstart.md).
- **microsandbox:** [v0.8.7 README at commit `0d33a45a4f2aaea690da2aeef0d5b8a81317dbd0`](https://github.com/superradcompany/microsandbox/tree/v0.8.7)
  (CLI, snapshots/fork, images, Sandboxfile, SDK, MCP/agent skills links); local
  CLI/`msb doctor` probe of v0.8.7 (macOS arm64, HVF) and measured lifecycle in
  `bench/results/raw/microsandbox.json`.
- **Docker:** [Get started](https://docs.docker.com/get-started/) (container
  and Docker Sandboxes learning paths),
  [`docker container exec` reference](https://docs.docker.com/reference/cli/docker/container/exec/),
  plus local Docker Engine 29.5.2 arm64 usage for the Linux benchmark.
- **gVisor:** [What is gVisor?](https://gvisor.dev/docs/),
  [networking guide](https://gvisor.dev/docs/user_guide/networking/),
  [checkpoint/restore guide](https://gvisor.dev/docs/user_guide/checkpoint_restore/),
  plus local `runsc` release-20261224.0 `do` and version probes.
- **Dinoe:** `README.md`, `sdk/typescript/README.md`, CLI help (`dinoe --help`,
  `create --help`, `exec --help`, `mcp --help`) and live CLI attempts recorded
  in `target/phase0/dx/dinoe-dx.log` (rootfs from Alpine 3.22.8 arm64).

## 2. What the leaders make easy (observed surface)

### Daytona (cloud “full composable computers”)

- **First task:** `pip install "daytona[v0-sdk]>=2,<3"` or
  `npm install @daytona/sdk@2`, set `DAYTONA_API_KEY`, then
  `sandbox = daytona.v0.create()` + `sandbox.process.code_run('print("Hello")')`.
  CLI `daytona-v0 create`; curl API also documented. Docs lead with an
  agent-installable setup prompt.
- **Sandbox classes:** containers by default; Linux VM, Windows, macOS, GPU
  classes with explicit capability matrix (container: cold FS snapshots only;
  VM: fork, pause/resume, memory snapshots, nested virtualization). Resources
  CPU/memory/disk are first-class creation parameters.
- **Files/process/shell:** `sandbox.fs.list_files/upload_file/...`,
  `sandbox.process.exec`/`code_run`/stateful `code_interpreter`,
  `create_pty`/`connect_pty`/`list_pty_sessions`, session commands, log
  streaming, ports/preview, SSH/VNC/web terminal.
- **State:** snapshots from images/Dockerfile/declarative builder, snapshots
  from sandboxes (cold FS; hot memory for VM), warm pools, volumes, archive
  state, `create_snapshot`, and explicit snapshot lifecycle states.
- **Agent surface:** MCP server init/config/start (`daytona-v0 mcp init cursor`
  etc.), agent skills, LLM-readable docs, typed SDKs in six languages.
- **Lesson:** the platform reduces an agent run to a small set of verbs over a
  rich, explicit state machine; every capability gap (e.g., VM-only fork/hot
  snapshot) is documented right next to the feature.

### E2B (cloud sandboxes for agents)

- **First task:** `npm i e2b` / `pip install e2b`, `Sandbox.create()`, then
  `sandbox.commands.run('...')`; `E2B_API_KEY` required. Docs provide a machine
  skill and MCP/docs endpoints so agents can discover APIs.
- **Lifecycle:** `Sandbox.create({timeoutMs})`, `setTimeout`, `pause()`,
  `connect()` resume (filesystem + memory), `kill()`, listings/filtering by
  state, auto-pause/lifecycle policies and paused retention.
- **Files/commands/PTY:** `sandbox.files.write/read/...` (upload/download
  guides), `commands.run` with custom shell, PTY streaming, snapshots
  (`createSnapshot`, filesystem-only mode), forks
  (`sandbox.fork({count})`, fork timeout), templates (`e2b template init`,
  `Template.build`, `Sandbox.create("template-tag")`).
- **State details:** clear distinction snapshots vs pause/resume vs templates;
  fork inherits network/credentials with an explicit warning; pause/resume cost
  documented (~4 s/GiB pause, ~1 s resume); snapshotting failure semantics
  typed (`ServiceBusyError`, `GuestUnresponsiveError`, reboot-on-resume).
- **Lesson:** typed lifecycle outcomes and honest failure/cost documentation are
  part of DX; “pause/resume” is explained in terms of memory and filesystem.

### microsandbox (local-first microVM; closest local competitor)

- **Install/doctor:** one installer/Homebrew/npm/cargo; `msb doctor` validates
  host virtualization (`✓ msb`, `✓ libkrunfw`, `✓ Apple silicon`); no account
  or daemon required for local use (probe confirmed `Host setup is ready`).
- **CLI workflow:** `msb run alpine -- <cmd>` (ephemeral),
  `msb create --name app python`, `msb exec app -- ...`, `msb copy`, `msb ls`,
  `msb rm`, `msb stop/start`, `msb fork app --name app2`,
  `msb snap create --sandbox app --full -o snapshot.msb`,
  `msb create --from-snapshot ./snapshot.msb --name app3`, `msb image ls/rm`,
  Sandboxfile (`msb check`/`--file`), `msb doctor`, `msb context`, `--tree`
  help/completions, structured JSON modes. Our local measurement:
  `msb create` ~415 ms, cold `msb run` ~353 ms, warm `msb exec` noop ~14 ms,
  `msb fork` ~424 ms.
- **SDK/agent surface:** TypeScript, Rust, Python, Go, Ruby SDKs (builder
  shape), secrets that never enter the VM, MCP server (`microsandbox-mcp`),
  Agent Skills, agent-readable docs. Beta caveats are explicit.
- **Lesson:** Dinoe should copy the *ergonomics* (short verbs, doctor,
  local-first no-account, snapshot/fork naming, JSON/diagnostic separation,
  agent docs/MCP) while keeping its unique deterministic runtime.

### Docker (ubiquitous container baseline)

- **First task:** `docker run --rm alpine echo hi`, `docker run -it --name x
  alpine sh`, `docker exec -it x sh`, `docker cp`, `docker commit`, volumes,
  networks, `-e/-w/-u`, detached jobs; `docker exec` requires the container
  running and cannot attach a PTY in the same way as many agent SDKs but
  covers shell/file/package workflows natively.
- **Lesson:** familiarity is a feature: image/command/shell/volume terms,
  `run` ephemeral vs named/exec persistent, shell as default human entry point.
  Docker's docs now also promote dedicated “Docker Sandboxes” for agents,
  confirming that agent-first isolation is the category baseline.
- **Gap for Dinoe:** Docker has no deterministic snapshot/fork or strong
  untrusted-guest boundary, but it sets user expectations for package installs,
  shells, bind mounts, and one-line run commands.

### gVisor (isolation runtime)

- **Workflow:** install `runsc` as an OCI runtime for Docker/Kubernetes or use
  `runsc` directly; platform/Networking/checkpoint-restore guides. Our probe:
  `runsc -ignore-cgroups do --quiet -- <cmd>` ran inside a privileged Docker
  Desktop container; real Docker daemon integration is not available in this
  environment. Compatibility/application docs, rootfs snapshots, filesystem
  snapshots, rootless/containerd/CRI-O paths.
- **Lesson:** gVisor meets existing OCI/Docker tooling, not a new SDK world;
  for Dinoe, OCI image compatibility and “use my normal commands” are table
  stakes, while Dinoe's SDK/MCP can differentiate.

## 3. Dinoe 0.17.0 actual DX (measured flow)

Live attempts captured in `target/phase0/dx/dinoe-dx.log`:

| Attempt | Result | Operator friction |
|---|---|---|
| `dinoe run guest/fixtures/hello.elf` | works (`hello from dinoe`), release CLI ~2.5 ms noop, exit status mapped | Requires an AArch64 static ELF; no image/name/shell convenience; user must know fixture path/ABI. |
| `dinoe run --rootfs /tmp/alpine... bin/busybox -- sh -c 'echo hi | tr a-z A-Z; ls /'` | works (dynamic musl BusyBox, fork/exec/pipe, `HI` + root listing) after obtaining an AArch64 Alpine rootfs and exporting it from Docker | No bundled/pullable rootfs in CLI; user must source a compatible AArch64 rootfs manually. No `/bin/sh` default or image reference flow. |
| `dinoe run --rootfs ... busybox -- sh -c 'apk add curl'` | did **not** complete; hit 2,000,000-step budget (`guest reached the instruction budget`) with no package output | No DNS/hostnames/open internet; network policy is exact literal IP:port via host transports; TLS/CA/clock/entropy/auth/CDN also missing. Package install is a baseline agent workflow and currently impossible out of the box. |
| `dinoe --store ... create demo --file /bin/echo=guest/fixtures/echo.elf --json`; `exec`; `snap demo clean`; `fork demo copy --snapshot clean`; `ls` | works; JSON summary, `echo:hello`, `copy` listed | Store path must be remembered/repeated or env configured; no default shell; `snap`/`fork` are filesystem-image operations (not live machine snapshots); program paths are guest paths, host preload is CLI-side. |
| `dinoe mcp` stdio server | exists; tools `sandbox_create`, `sandbox_exec`, `sandbox_fork`, `sandbox_ls`, `sandbox_rm`, `sandbox_snap` | No network/OCI/host-rootfs tools by design; tools are sandbox-centric and path-free; agent docs discoverability weaker than competitors' MCP/skill/docs packaging. |
| TS SDK `Sandbox.run` / `LocalSandboxStore` | works via no-import WASM (Bun/Node/browser for core engine); control store/network adapters Node/Bun-only; 100 SDK tests | Needs build/embed step for local dev; snapshot/restore not exposed in TS/WASM ABI; named-store exec is per-call, not a persistent streaming shell; network requires writing a host transport policy and `NetworkTransport` implementation. |
| OCI pull/create (`--oci`/`--oci-image --registry-allow ...`) | works for linux/arm64 local layout or allowlisted registry; explicit host allowlist and optional digest requirement | High-friction flags for a first pull (`--registry-allow` registry+token+redirect hosts, loopback HTTP opt-ins); no credential/private-registry support; no templates/tagged image cache UX comparable to `msb run alpine` or `docker run`. |

Rootfs workflow note: creating the test rootfs required Docker (`docker
create/export` an arm64 `alpine:3.22` image) before Dinoe could run a shell.
That is a concrete time-to-first-task gap versus competitors' one-line
`msb run`, `docker run`, `Sandbox.create()` or `daytona.v0.create()`.

## 4. Gap matrix

Ratings are engineering judgment from the observed workflows; impact/effort
columns are for planning.

| Capability | Dinoe today | Daytona | E2B | microsandbox | Docker | gVisor | DX gap / impact |
|---|---|---|---|---|---|---|---|
| One-command first task | `dinoe run <elf>` only (needs known ELF) | SDK/CLI creates cloud sandbox + code run | SDK creates VM + command | `msb run alpine -- ...` | `docker run alpine ...` | OCI runtime / `runsc do` | **Critical** — no image/command default; requires ELF knowledge |
| Shell / PTY / interactive session | No shell entry; guest can run BusyBox sh if rootfs supplied; no PTY/session streaming | `process.create_pty`, sessions, web/SSH/VNC | PTY commands streaming, sessions | `msb exec`, interactive shell, jobs/attach | `docker run -it` / `exec -it` | Container/OCI tooling TTY | **Critical** — agents need persistent shells, signals, streaming stdin/stdout |
| Image/rootfs/template provisioning | Manual `--rootfs`, local OCI layout, allowlisted OCI pull flags, no cache/templates | Snapshots from image/Dockerfile/declarative builder, warm pools, volumes | `e2b template init/build`, templates, snapshots | `msb run/create <image>`, image cache, Sandboxfile, volumes | Docker Hub/registries, build/run/commit | OCI runtime and container tooling | **Critical** — no `dinoe run alpine -- sh` or cache; rootfs must be prepared externally |
| Package install / DNS / TLS / network | No DNS/hostnames, no open egress; exact literal TCP/UDP allowlists via host transports; apk install stalls on budget | Full cloud network/previews/secrets/policy | Full network, allowInternetAccess/network config | Standard Linux VM networking | Full Linux networking | Netstack full networking/DNS | **Critical** — baseline agent “install a package/curl” fails |
| Persistent sandbox lifecycle | Named store create/exec/snap/fork/ls/rm; no daemon | Full lifecycle, auto-stop/pause/archive/delete, warm pools | create/pause/connect/resume/kill/timeout/retention | create/start/stop/exec/rm, detached jobs, metrics | run/start/stop/exec/rm/commit/volumes | OCI container lifecycle | **High** — basic named sandbox works, but no sessions/timeouts/resources/detach/streaming |
| Live snapshot / restore / fork | Core Rust exact snapshot/restore/fork; CLI snap/fork only FS images; TS/WASM fork only, no snapshot; MCP snap FS-only | Cold FS snapshots; hot memory snapshots VM-only; fork VM-only | pause/resume (memory+FS), snapshots, forks | full snapshots, live fork, `.msb` archives | commit/export images (no live proc memory) | checkpoint/restore experimental + FS snapshots | **High** — unique engine strength not exposed end-to-end in CLI/TS/MCP; live snapshots need an artifact + policy story |
| Files API / upload/download | CLI `--file`, SDK `files`/`filesystemImage`, guest FS in engine; no streaming file API/FS server | `fs` module list/read/upload/download/stream | `files` read/write/upload/download/metadata | `msb copy`, volumes | `docker cp`, bind mounts/volumes | Gofer/OCI mounts | **Medium** — file transfer requires whole-image/inline copy; no streaming/sync |
| Error UX / typed outcomes | CLI exit codes 124/128+sig/1/2 + `RunResult`; terse strings; JSON reports | Typed SDK errors, lifecycle states, docs | Typed `ServiceBusyError`/`GuestUnresponsiveError`, documented failure modes | Typed SDK errors, doctor/update/context; beta warnings | Familiar stderr/exit codes | Runtime diagnostics/logs | **Medium** — improve hints/typed errors, doctor/limits diagnostics, consistent JSON errors |
| SDK breadth / embeddability | Rust + TypeScript/Bun/Node/browser WASM engine; no Python/Go/Java; no Python SDK | 6 SDKs + API + MCP | JS/TS + Python + CLI/MCP | 5 SDKs + MCP + skills | CLI/API across languages | Go/Python SDK + OCI | **Medium** — TypeScript/Rust is good start; Python and compatible APIs matter for agents |
| Agent surface/docs | MCP stdio (6 tools), LLM-readable docs? README/spec/research only; no skills/llms.txt | MCP + skills + LLM docs + many tools | Skills + docs MCP/llms.txt | MCP + skills + llms/docs | Docs + agent guides | Docs/architecture guides | **Medium** — publish agent-readable docs/skills and richer MCP tools once capabilities exist |
| Security/trust UX | Strong default-deny/no-host-FD/WASM 0-import; audit fixes; trusted-store/snapshot model explicit | Secrets, audit logs, org controls | Cloud isolation/typed lifecycle | HVF isolation, host-side secrets | Namespaces (not strong untrusted boundary) | Strong Sentry/Gofer isolation | **Strength to preserve** — Dinoe is unique on deterministic clean-room no-hypervisor runtime; document trust limits clearly |
| Speed/time-to-first-task | hello ELF ~2.5 ms CLI / 24 ms cold WASM; but setup steps (rootfs/provisioning) dominate user time | <90 ms claimed sandbox startup; API/account setup required | cloud create latency | ~0.4 s create/cold, ~14 ms warm exec | sub-second local container | ~15 ms `runsc do` setup | Dinoe engine startup is excellent; **onboarding workflow** is the bottleneck |
| Portability/offline/determinism | Native + 0-import WASM anywhere; deterministic clock/RNG/snapshot/fork; Apache-2.0 clean-room | Cloud-only (self-host option heavy) | Cloud-only | Local cross-platform with hypervisor required; beta | Local Linux (Docker Desktop VM on macOS) | Linux-only host runtime | **Unique differentiator** — keep deterministic/offline story central |

## 5. Ranked DX recommendations (input to roadmap)

Impact/effort/risk are relative; ordering follows agent time-to-first-task and
general-purpose usefulness.

1. **Host-side image/rootfs + package/network provisioning (highest impact; medium-high effort; medium security risk if not gated).**
   - Ship a simple, offline-first `dinoe` flow: `dinoe pull`/`run <image-ref>`
     (or `--rootfs`/local OCI cache) with a local content store, tag/digest
     cache, and a one-command default shell when a shell exists in the image
     (`dinoe run alpine -- sh -c ...`).
   - Add a *host-mediated* package/network gateway (or documented host-side
     “prepare rootfs” command) so package managers can run inside a prepared
     image without giving the guest open DNS/host sockets: e.g., host-side
     fetch of explicit mirrors/packages into the filesystem image, or a pinned
     allowlisted hostname/TLS/egress gateway with explicit policy and audit.
   - Preserve default-deny: no ambient DNS/network; every egress path explicit
     and audited; document the deterministic clock/RNG/TLS limits clearly.
2. **Persistent interactive sessions / PTY / streaming (highest impact; medium effort; medium kernel surface).**
   - Provide `dinoe shell`/`exec -it` with a real guest PTY, signal handling,
     streaming stdin/stdout, resize, detach/attach, and a way to keep a named
     sandbox session alive across calls (CLI and TS/Node SDK). Ensure WASM
     remains browser-compatible via host-provided stream slices.
3. **Expose live machine snapshot/restore/fork end-to-end (high impact; medium effort; low-medium risk).**
   - Turn the already-working core `snapshot()/restore()/fork()` into a
     versioned `.dinoesnap` artifact in CLI and TS/WASM/MCP (with explicit
     trusted-artifact warning, optional integrity/auth wrapper, and rejection
     of non-snapshotable live network state). Add `dinoe fork --live`/snapshot
     restore commands and clear naming vs existing filesystem `snap`/`fork`.
4. **Image/template ergonomics and defaults (high impact; medium effort; low risk).**
   - `dinoe run <image-or-name> -- <cmd>` with named default templates,
     `dinoe doctor` (engine/WASM/host limits/network policy), shell
     completions, short aliases/JSON output consistency, actionable error
     hints (e.g. budget reached → mention `--max-steps`/network policy), and
     `Sandboxfile`-style declarative sandbox definitions; add streaming
     file upload/download API.
5. **Linux compatibility expansion (high impact for general agent computer; high effort; high risk surface).**
   - Prioritize dynamic glibc/musl userlands, missing syscalls/`/proc`/ioctl
     needed by common Python/Node tooling, IPv4/IPv6 networking readiness
     (via host gateway), and x86-64 guest support (interpreter/JIT/native
     backend decision). Keep each expansion behind audit/fuzz gates and
     documented deviations.
6. **Performance: interpreter fast path → deterministic JIT spike (high impact for CPU-heavy workloads; high effort; high risk).**
   - Profile `CpuState::step`, guest-memory page lookups, `run_steps`
     bookkeeping/reconcile_shared; optimize interpreter dispatch/TLB/caches and
     compare against nixvm's ~9× software-interpreter lead. Evaluate a
     deterministic WASM-tier block JIT (following unkernel's measured JIT
     benefit) before any native-only JIT; do not weaken determinism/snapshot
     guarantees or the Apache-2.0 clean-room boundary.
7. **Agent surface and docs (medium impact; low-medium effort; low risk).**
   - Publish `llms.txt`/agent-readable docs, a skill, richer MCP tools
     (streaming exec/PTY/files, image/rootfs creation) that respect path-free
     and default-deny invariants; add Python SDK parity once CLI/engine surface
     stabilizes.
8. **Trust/security UX (medium impact; low effort; low risk).**
   - Keep audit fixes and add clear trust-model docs: snapshot blobs are
     trusted (FNV-1a is integrity, not authentication — consider optional
     signature/HMAC for sharing), store/rootfs are trusted local inputs,
     package/network gateway policy/audit boundaries, resource limits.

## 6. What Dinoe should preserve

The DX study reinforces the strategic correction: competitors win on
compatibility and convenience, while Dinoe's unique durable advantages are
**portable offline no-hypervisor execution (native + zero-import WASM),
deterministic virtual time/RNG and exact snapshot/fork, Apache-2.0 clean-room
implementation, and strict host/guest policy boundaries**. The next milestone
should spend its DX budget on removing the baseline workflow friction
(image/rootfs + package/network provisioning, shell/PTY/streaming, live
snapshot artifact, one-command defaults) while retaining those properties, and
should treat x86-64/full Linux compatibility and performance/JIT as explicitly
scoped, measured tracks rather than hidden assumptions.
