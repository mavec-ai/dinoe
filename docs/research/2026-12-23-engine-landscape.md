# Engine landscape: gVisor, nixvm, microsandbox, and the unkernel/nocket line

**Date:** 2026-12-23
**Author:** Dinoe engineering (Mavec)
**Method:** shallow source checkouts and README/code reading on 2026-12-23. No source code from
any reviewed project was copied into Dinoe. API names and facts below are recorded from the
reviewed revisions; verify current upstream state before relying on them.

| Project | What we reviewed | License observed |
|---|---|---|
| gVisor | `google/gvisor` sparse checkout: `g3doc/architecture_guide`, `pkg/sentry/{kernel,platform,vfs,...}` | Apache-2.0 |
| nixvm | `KarpelesLab/nixvm` checkout; `Cargo.toml` version 0.0.17, `ROADMAP.md`, `src/{vcpu,kernel,loader,sandbox}` | MIT |
| microsandbox | `superradcompany/microsandbox` checkout; workspace version 0.8.7, `crates/runtime`, `crates/cli`, `sdk/node-ts`, docs | Apache-2.0 |
| unkernel | `pithings/unkernel` README and `THIRD-PARTY.md` (via GitHub) | GPL-2.0-or-later engine; SDK/page MIT |
| nocket | `mavec-ai/nocket` README and docs index (prior Mavec product) | MIT packages on a GPL-2.0 unkernel base |

## 1. gVisor: the reference model

gVisor calls itself an **application kernel** rather than a hypervisor or syscall filter.
The parts that matter for Dinoe:

- **Sentry** is a user-space kernel written in Go. It reimplements the Linux system-call
  interface, memory management, VFS, process model, and signals. Workload syscalls are
  serviced by Sentry; they are never passed through to the host kernel. Sentry may make
  limited host syscalls itself for capabilities the sandbox was granted.
- **Gofer** mediates filesystem access; **Netstack** implements networking; the **Platform**
  seam (`ptrace`, `KVM`, `systrap`) decides how guest code traps into Sentry.
- Sentry's task model is a run loop over task states with blocking points; checkpointing is a
  first-class design constraint in `pkg/sentry/kernel/README.md`.
- The security model assumes the host kernel is the thing being protected from the workload;
  the Sentry's own attack surface is minimized with seccomp/namespaces as defense in depth.

**Lesson for Dinoe:** make the syscall personality a real kernel with explicit state and seams
(CPU backend, memory, filesystem, descriptor table, process), not a bag of host wrappers. Make
state plain enough that checkpointing is not bolted on later. Dinoe keeps that shape at a much
smaller M0 scale.

## 2. nixvm: the closest engine to Dinoe

nixvm describes itself as a portable, VM-style sandbox that runs a real Linux userland by
emulating Linux syscalls directly, with no guest kernel and no device emulation. Observations
from the checked-out source (v0.0.17):

- One crate, modules `abi`, `vcpu`, `loader`, `fs`, `kernel`, `image`, `sandbox`.
- `vcpu::Vcpu` is a trait with `run(&mut GuestMemory) -> Result<Exit, VcpuError>`, syscall
  accessors (`syscall_nr`, `syscall_args`, `set_syscall_ret`) and register access. `Exit`
  distinguishes `Syscall`, `MemFault`, `IllegalInstruction`, `Breakpoint`, `Misaligned`,
  arithmetic/protection faults, `Interrupted`, etc.
- Backends: software interpreter (AArch64 + x86-64, compiled to `wasm32-unknown-unknown`),
  macOS Hypervisor.framework, Linux KVM. The interpreter is the portable/CI path.
- The kernel state is split between global kernel objects (mount table, process table, pipes)
  and a per-task `ServiceCtx`. A blocking syscall can be retried without advancing the guest
  PC.
- Snapshots, restore, control socket, image pulling, GPU/display/sound/networking are large
  feature-gated subsystems; the feature list is far broader than its small adoption.
- Licensing is MIT, which would permit reuse, but Dinoe is a clean-room implementation so its
  design and provenance stay unambiguous.

**Lesson for Dinoe:** the `Vcpu` trait, `Exit`/syscall trap contract, PC-retention rule for
syscalls, and backend/kernel split are the right seams. Split them into workspace crates with
small boundaries early instead of one growing crate; ship one deep vertical slice before
breadth.

## 3. microsandbox: a different isolation layer with a strong product surface

microsandbox (workspace 0.8.7, Apache-2.0) is a **local-first microVM runtime**, not a
user-space-kernel emulator:

- The workspace separates `runtime`, `cli`, `db`, `filesystem`, `image`, `metrics`, `network`,
  `protocol`, `utils`, `vsock`, and language SDKs.
- `crates/runtime/Cargo.toml` depends on `msb_krun` (libkrun) with feature `blk`; the runtime
  embeds/ downloads `libkrunfw` kernel firmware and an `agentd` guest agent. A sandbox is a
  hardware-isolated VM with its own kernel, not a WASM module.
- `crates/runtime/lib/checkpoint/` is a large subsystem covering disk and memory snapshots,
  TLS identities, network capture, local memory budgets, restore, compaction and archives.
- SDKs exist for TypeScript, Rust, Python, Go and Ruby; the Node TypeScript SDK has a native
  addon (`sdk/node-ts/native`) and tests for snapshots, lifecycle and CoW.
- Docs describe local sandboxes without a daemon/account, and a cloud/remote backend selected
  by environment/context.

**Lesson for Dinoe:** the product vocabulary (create/run/fork/snapshot/stop, local-first,
typed errors, agent-ready docs) is excellent, and snapshots/forks deserve explicit state
machines rather than ad-hoc files. Its engine is not a substitute for Dinoe's: it requires a
hypervisor and cannot run inside a browser or a plain WASM runtime. Do not rebuild its cloud
control plane in M0.

## 4. The unkernel / nocket line and the license constraint

- **unkernel** compiles a real Linux kernel to `wasm32` (`arch/wasm`, real MMU) and runs
  unmodified AArch64 Linux binaries on `kwemu`, an AArch64 CPU emulator/JIT written in Zig
  linked into the kernel. System calls, scheduler, filesystems, and TCP/IP are Linux's own
  code running as native WASM. The kernel bundle carries Linux (GPL-2.0) and BusyBox
  (GPL-2.0); unkernel's own code is GPL-2.0-or-later; its SDK and page are MIT.
- **nocket** (Mavec's prior portable Linux machine product) is a TypeScript package suite
  (`@nocket/node`, `@nocket/cli`, `@nocket/core`, `@nocket/web`, `@nocket/mcp`) built around
  the unkernel engine; its README explicitly notes the MIT-wrapper/GPL-engine boundary.

This is why Dinoe is **not** a kernel port and not a wrapper: a port of Linux code is a
derivative work under GPL-2.0 and cannot be shipped as an Apache-2.0 engine. Dinoe's answer
is a clean-room user-space kernel and interpreter in Rust, licensed Apache-2.0. unkernel and
nocket also demonstrate real demand for a portable Linux machine and the value of a clean
TypeScript/CLI/MCP surface, which Dinoe's DX borrows at the level of ideas.

## 5. Comparison

| Dimension | gVisor | nixvm | microsandbox | unkernel | Dinoe M0 |
|---|---|---|---|---|---|
| Isolation mechanism | Sentry user-space kernel + platform (ptrace/KVM/systrap) | user-space kernel + interpreter/KVM/HVF | microVM via libkrun, own guest kernel | real Linux kernel compiled to WASM + kwemu user emulator | user-space kernel in Rust + AArch64 interpreter compiled to WASM |
| Guest Linux kernel | none | none | full guest kernel | real Linux (arch/wasm) | none |
| Unmodified Linux binaries | yes (native ISA) | yes (AArch64/x86-64 subsets) | yes (in guest VM) | AArch64 userland | AArch64 static `ET_EXEC` M0 subset |
| Runs in browser/WASM | no | yes (interpreter build) | no | yes | yes (engine compiles with no imports) |
| Syscall semantics source | reimplemented | reimplemented | Linux kernel | Linux kernel | reimplemented (M0 subset) |
| Snapshot/fork | checkpoint/restore | snapshot/restore | disk/full snapshot, fork, CoW | save/restore machine | deterministic clone + versioned checksummed snapshot (in-process) |
| License | Apache-2.0 | MIT | Apache-2.0 | GPL-2.0 engine / MIT SDK | Apache-2.0 |
| M0 lesson taken | kernel seam + state-first | `Vcpu`/`Exit`/PC-retention, workspace split | DX vocabulary + local-first; don't fake cloud | avoid GPL kernel port; real demand | clean-room slice |

## 6. Decisions carried into Dinoe

1. **gVisor-style, clean-room Rust.** No guest kernel, no Linux source, no host syscalls for
   guest operations. Every engine crate is `#![forbid(unsafe_code)]`; only the WASM FFI crate
   contains tightly scoped `unsafe`.
2. **CPU/kernel seam.** `CpuState::step(&mut GuestMemory) -> Step::{Continue, Syscall}` is the
   equivalent of nixvm's `Vcpu::run` seam. `svc` leaves PC on the instruction so the kernel
   owns the advance/retry decision.
3. **Plain-data state.** CPU, memory, files, descriptors, virtual clock, RNG and output
   buffers are `Clone + Serialize + Deserialize`. `fork()` is a state clone; snapshots are
   postcard-encoded with a magic, version and FNV-1a checksum.
4. **AArch64 first, no libc dependency in the ABI path.** Guest fixtures are compiled
   freestanding with raw syscalls, which keeps the M0 contract testable without hiding bugs
   behind musl/glibc startup. Dynamic/musl support is explicitly future work.
5. **Local-first DX, agent-ready.** CLI and SDK follow the microsandbox vocabulary where the
   engine can back it (run now; create/exec/fork/snap once guest processes and a control
   protocol exist). No unimplemented commands are advertised.
6. **Bounded everything.** Step budgets, guest page limits, output caps, filesystem caps,
   syscall argument caps (PATH_MAX, iovec count, per-call IO) and W^X policy are part of M0,
   not later hardening.
