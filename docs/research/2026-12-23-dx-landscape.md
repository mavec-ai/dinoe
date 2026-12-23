# DX landscape: Daytona vs microsandbox (and what Dinoe adopts in M0)

> Historical note: these notes were written during M0; Dinoe M1 now adds dynamic musl userlands, PIE/PT_INTERP, rootfs with symlinks and file-backed private mmap. See README and design §9 for the current scope.

**Date:** 2026-12-23
**Sources checked:** Daytona docs (`daytona.com/docs`, CLI reference, TypeScript SDK reference,
v0.251 docs navigation) and microsandbox docs (`docs.microsandbox.dev/cli/overview`,
`sdk/overview`, `sandboxes/snapshots`, plus the 0.8.7 repository README).

## Daytona: cloud platform breadth

Observed surface:

- **Product model:** "composable computers" for AI agents. Sandboxes default to Linux
  containers; VM, Windows, macOS and GPU sandboxes are separate classes with different
  lifecycle capabilities. Container sandboxes do **not** support fork, pause/resume, or
  memory snapshots; those are VM-only.
- **Configuration surface:** regions, snapshots, warm pools, declarative builder, volumes,
  external storage, labels, resize, linked sandboxes, secrets, previews, VNC, SSH, web
  terminal, OpenTelemetry, webhooks, audit logs, enterprise controls.
- **Lifecycle:** auto-stop, auto-pause, auto-archive, auto-delete, wall-clock TTL, ephemeral
  and persistent modes. The `daytona sandbox` CLI group has ~26 subcommands; flags carry a lot
  of policy (network allow lists, lifecycle timeouts, resource bounds, persistent/KVM/spot).
- **SDKs:** Python, TypeScript, Ruby, Go, Java, plus API, MCP server and agent skills. The
  TypeScript `Sandbox` handle exposes services (`fs`, `git`, `process`, `pty`, `ports`,
  `volumes`, `mcp`, `computerUse`, `docker`) and lifecycle waits with typed errors.
- **DX feel:** complete and operationally serious, but cloud/account-first, heavyweight and
  verbose. Many concepts only make sense once a control plane, runner fleet and billing exist.

**Takeaway for Dinoe:** borrow specific platform ideas later (declarative image/sandbox
definition, network policy objects, preview/port concepts, lifecycle budgets), but do not copy
its surface into a local-first engine. A one-person/small-team product cannot out-breadth
Daytona; it can out-simplicity and portability.

## microsandbox: local-first, embedded DX

Observed surface (0.8.7 docs):

- **Install/run:** one binary via installer/Homebrew; `msb doctor` checks host virtualization
  prerequisites; no daemon/account for local use. `msb create python --name worker`,
  `msb exec worker -- ...`, `msb run alpine -- ...`; `run` without a name is ephemeral.
  Output discipline: command results on stdout, progress/diagnostics on stderr, JSON modes.
- **Ergonomics:** short verbs and aliases (`sbx`, `ls`, `rm`, `mod`), `Sandboxfile` YAML with
  `msb check sandboxfile`, `--tree` help, shell completions for five shells, `context` profiles
  switching local/remote via `MSB_BACKEND`/`MSB_API_KEY`, `doctor`/`update`/`downgrade`.
- **State primitives:** snapshot groups -> immutable checkpoints; disk snapshots vs full
  (disk + memory + running processes) snapshots; restore with optional `cowMemory`; live
  `fork`/`forkMany` with private CoW memory; archive `.msb` export/import with delta/base
  chains, verification and head handling. Clear documentation of cloud-vs-local limits.
- **SDKs:** TypeScript, Rust, Python, Go, Ruby share a builder shape
  (`Sandbox.builder("hello").image("python").create()`, `await using` in TS), typed errors,
  progress streams and a `configuredContext`-style explicit destination API. The Node TS SDK
  uses a native addon, with smaller local/remote packages in migration.
- **Agent-native:** MCP server (`microsandbox-mcp`), Agent Skills, `llms.txt` docs, docs pages
  with agent search endpoints.
- **DX weakness:** the surface is still large (sandboxes, snapshots, volumes, images,
  registries, secrets, SSH, services, context, metrics), local/remote feature matrices differ,
  and the product is beta. Local execution needs KVM / Apple Silicon Hypervisor.framework /
  Windows Hypervisor Platform.

**Takeaway for Dinoe:** microsandbox is the DX north star: no daemon, no account, local
first, short verbs, typed errors, plain-data snapshot/fork concepts, agent-readable docs.
Dinoe's difference is the engine beneath the DX: no hypervisor, runs wherever WASM runs,
deterministic state.

## What Dinoe adopts now vs later

| microsandbox concept | Dinoe M0 | Later milestone |
|---|---|---|
| `msb run` local-first, no daemon/account | `dinoe run <elf>` with `--stdin`, `--file GUEST=HOST`, `--env`, `--seed`, `--max-steps`, `--json` | `create`/`exec`/`ls`/`rm` once guest processes + control protocol exist |
| builder SDK shape | Rust `Sandbox::builder()...build()`; TS `Sandbox.builder()...create()` | named sandboxes, persistent snapshots, remote context |
| typed errors | `DinoeError` in TS; `dinoe_core::Error` / `RunStatus` / `Fault` in Rust; CLI exit codes 124/128+sig/1/2 | richer error codes/hints |
| snapshot/fork as primitives | Rust `fork()`, `snapshot()`, `restore()`, `replace_stdin()`; TS `fork()`, `replaceStdin()` | CLI `snap`/`fork`, snapshot artifacts `.dinoesnap`, live daemon/session |
| stdin after fork | `Sandbox::replace_stdin` rewinds input per branch | streaming stdin/PTY |
| deterministic behavior | virtual clock, seeded SplitMix64 guest RNG, `--seed`, `--max-steps` | deterministic replay logs |
| agent surface | docs written to be agent-consumable; engine is a no-import WASM module | MCP server + Agent Skills once create/exec/read/write exist |
| host diagnostics | CLI build errors and clear exit codes | `doctor` reporting WASM/engine versions and host limits |
| files/oci images | in-memory preloaded files only | OCI image pull -> rootfs overlay |
| cloud/remote | explicitly absent | optional remote backend behind a context abstraction |

## Non-negotiables

- Never advertise a command or method the engine cannot back. M0 has no `exec`, `snap` CLI,
  networking or container images, so those do not appear as working features.
- A failed guest exit or fault is data, not a crash of the host tooling. CLI maps faults to
  shell-style codes; TS SDK returns a typed `RunResult` with `status`, `exitCode`, `fault`.
- JSON output is unambiguous for binary data: stdout/stderr are base64, never lossy strings.
