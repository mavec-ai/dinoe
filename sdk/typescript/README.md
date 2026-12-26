# `@mavec/dinoe` — TypeScript SDK

Typed, zero-runtime-dependency engine SDK over Dinoe WASM (ABI version 11, 0 imports,
82 exports = 79 functions + memory + 2 globals). The engine is compiled to
`wasm32-unknown-unknown` with no imports and embedded into the package at build time;
the same code path is tested in Bun against real AArch64 Linux ELF fixtures.

> M4b1 scope (SDK/engine 0.21.0, WASM ABI v11 unchanged, **82 exports / 79
> functions**, snapshot v17 unchanged): adds read-only cached-template access to
> `@mavec/dinoe/control` — `LocalImageCache` (`list()`, `info(reference)`,
> `get(reference)`) over the shared CLI cache layout and
> `LocalSandboxStore.create({ image })` (cache-only, conflicts with
> `rootfs`/OCI sources, applies inline overlays) — plus exported
> `TEMPLATE_DEFAULT_MAX_STEPS = 500_000_000`; `LocalSandboxStore.exec` uses that
> template budget when `maxSteps` is omitted, while core `Sandbox` /
> `DEFAULT_MAX_STEPS` stay **10,000,000**. Cache validation failure messages use
> `corrupt image store: ...`; readers never write the cache or use the network,
> and `FilesystemImage` handles from `get()` are caller-owned. Internal
> `src/host-io.ts` is shared with `control.ts` but not a package export.
> Clean-tree measured evidence for M4b1 (`bench/results/raw/m4b1_template_access.json`,
> raw `git_head 55f221c`, evidence commit `54e4a24`, `git_dirty:false`, all 10
> checks true) and full local gates passed: TS `LocalSandboxStore.create({image})`
> base/overlay `fs.dinoefs` match CLI/MCP bytes, and cached Python
> `LocalSandboxStore.exec` ran `py-ok (3, 11)` in 55,776,036 steps under the
> 500M template budget (`list`/`info`/`get` medians 1.2305/1.055/493.1577 ms;
> create 547.8791 ms, overlay 569.0733 ms, exec 1974.2762 ms). M4b1 is
> delivered: branch `m4b1-template-access` (tip `da6e23f`) merged to `main` as
> merge commit `f7924451a6e39835e7e3b859aeee2d229b5c69db`; measured docs
> `8041c4a`, review docs `2439b45`/`da6e23f`; reviews closed (fresh read-only
> reviews A/B, final whole-branch review Ready to merge, scoped re-review
> PASS); GitHub Actions delivery run `51954091632` succeeded on `f792445`;
> docs-only follow-up CI verified green before final delivery. MCP accepts no
> host paths and MCP cache
> metadata/errors omit store paths; TS cache metadata omits store paths, while
> TS errors follow existing local-store conventions (can include resolved
> cache/store paths). Constructors take a local host store directory and
> existing `rootfs`/`ociLayout` options remain host-path inputs.
>
> **Previously — M4a3 scope (SDK/engine 0.20.0, WASM ABI v11, 82 exports / 79
> functions, snapshot v17):** adds portable live `.dinoesnap` artifacts (format 1) via
> `Sandbox#snapshot(): Uint8Array` and `static async Sandbox.restore(snapshot:
> Uint8Array | ArrayBuffer): Promise<Sandbox>`, plus exported
> `SNAPSHOT_ARTIFACT_FORMAT = 1` and `SNAPSHOT_VERSION = 17`. Artifacts are
> **unauthenticated trusted-local blobs** (canonical manifest + SHA-256 trailer +
> core validation detect corruption/malformed/truncated/trailing/oversize/foreign/live
> network state, not origin; no HMAC/signature/key management — never restore
> untrusted artifacts). Restored sandboxes carry restored tty/status/state and the
> embedded `stepLimit`, support run/runSteps/fork/filesystemImage/tty/network where
> state permits, and reject live host-mediated network state on snapshot/restore/fork.
> Four new no-import WASM exports (`dinoe_sandbox_snapshot_len`,
> `dinoe_sandbox_snapshot_copy`, `dinoe_sandbox_load_snapshot`,
> `dinoe_sandbox_step_limit`) enforce pointer/null/phase/fresh-builder/oversize/error
> precedence; `LocalSandboxStore` API is unchanged and interoperates with CLI format v1
> `session.dinoesnap` artifacts and legacy raw v17 sessions. Local full gates and
> clean-tree measured evidence are recorded at `bench/results/raw/m4a3_live_snapshot.json`
> (raw `git_head 1a17531`, evidence commit `d882029`, `2026-12-26T03:45:21Z`);
> reviews closed (fresh A/B, final whole-branch, scoped re-review PASS on
> `a1ae6ce..9652421`); branch merged to `main` as `dd26410` with green CI run
> `51933113775` across msrv, rust-and-sdk, dependency-policy, miri
> x86_64+aarch64 and fuzz-smoke; docs-only follow-up CI verified green before
> final delivery.
>
> **Previously — M4a2 scope (SDK/engine 0.19.0, WASM ABI v10, 78 exports, snapshot
> v17):** adds
> `SandboxBuilder.attachTty(rows?, cols?)` (24×80 default, u16 bounds),
> `Sandbox.ttyWrite(input)`, `ttyRead(maxBytes?)`, `ttyCloseInput()`, `ttyResize(rows,
> cols)`, resumable `"pty_wait"` run status, `DEFAULT_LIMITS.maxPtys=16`/template limits
> (128 MiB fs, 32 MiB file, 16,384 files, 128 MiB guest pages) and matching control-plane
> bounds (384 MiB encoded image cap with metadata headroom); the wasm module stays
> **zero-import**. `ttyRead(maxBytes)` drains at most 64 KiB per call and clamps its
> allocation accordingly, all tty methods throw without `attachTty`, async network
> `run()` returns `"pty_wait"` instead of spinning, and `LocalSandboxStore` rejects
> `exec`/`snap`/current-FS `fork` when a detached `session.dinoesnap` exists (snapshot
> forks remain allowed). One-shot `Sandbox.run` does not expose `attachTty`. Input/output
> cross only as explicit byte buffers; host terminal raw mode belongs to the CLI/MCP
> host, never the engine.
> **Previously — M4a1 host-side image cache/doctor/CLI/syscall release and M3h2d
> host-mediated UDP server sockets with explicit default-deny inbound UDP policy**, plus
> M3h2c TCP servers/listeners and host-mediated TCP/UDP clients, on top of M3h1 deterministic
> `AF_UNIX` local IPC. Guests
> get `AF_INET`/`AF_INET6` TCP stream sockets (client connect/send/recv/shutdown plus server
> `bind`/`listen`/`accept`/`accept4`) and UDP datagram sockets (client send/recv plus
> server `bind`) with one shared exact literal IP+port+protocol allowlist
> (`builder.allowTcp` / `builder.allowUdp` / `builder.allowTcpInbound` /
> `builder.allowUdpInbound`, combined max 64 rules, default deny). Inbound rules match
> exact concrete literal local endpoints only (wildcard/mapped/link-local/multicast/
> broadcast/port 0 denied `EACCES`; IPv6 listeners and UDP binds force `IPV6_V6ONLY=1`;
> no unbound listen auto-bind); TCP backlog clamps to 127 with kernel queue capacity
> `backlog+1` (hard 128), a standing accept pre-allocates child socket ids, and UDP bind
> blocks on the host `UdpBind` roundtrip so host `EADDRINUSE`/`EADDRNOTAVAIL` surface
> synchronously. UDP server sockets reject live reuse sharing, accept any valid remote
> source (peer-filtered when connected), and reply only to outbound-policy destinations
> or bounded FIFO learned peers (kernel 64, host 128), while client sockets retain exact
> source policy. Bounded kernel buffers/queues remain (TCP 64 KiB; UDP 32 datagrams/64 KiB
> per direction, payload max 65507 IPv4/65527 IPv6) and host
> `NetworkTransport`/`DatagramTransport` pumps drive all I/O.
> `Sandbox.run({ networkTransport?, datagramTransport? })` pumps promise-based transports
> (mock or built-in Node/Bun `TcpTransport`/`UdpTransport` from
> `@mavec/dinoe/network`), routes request kinds (including optional `listen`/`accept` and
> `bind`), awaits host completions and expires virtual socket deadlines; low-level
> `runSteps`/`pendingNetworkRequests`/`completeNetworkRequest` expose the same state.
> `TcpTransport` adds `allowedInbound` (default deny) with a bounded per-listener queue;
> `UdpTransport` adds `allowedInbound`, exact no-reuse binds, pending-bind cancellation
> and bounded learned replies. Custom transports remain compatible because
> `NetworkTransport.listen?/accept?` and `DatagramTransport.bind?` are optional. The
> kernel never opens host sockets, performs DNS, or reads host paths; the main WASM module
> stays **no-import** with snapshot v17, current WASM ABI 11, **82 exports / 79
> functions** and **131 syscalls** at M4a3 (M4a1 added `flock`/`statfs`/`fstatfs` plus the
> host-side image cache/doctor CLI; M4a2 added the five tty exports, `PtyWait` status,
> snapshot v17 PTY state and template limits at ABI 10/78 exports; M4a3 adds the four
> snapshot/restore/step-limit exports and `.dinoesnap` artifact APIs at ABI 11/82
> exports); `DINOEFS` stays v3 (canonical v3 writes/reads), manifest format 2. `snapshot()`/host `fork()` reject live network
> state including UDP bind-pending/bound/learned state (unconnected
> policy/options roundtrip). Named-store `LocalSandboxStore` and MCP remain
> network-free/default-deny (no policy/transport exposed). M3g's host-side, policy-gated
> OCI registry pull remains available through
> `LocalSandboxStore.create({ ociImage, registryPolicy })` (explicit `allowedHosts`,
> HTTPS/opt-in loopback HTTP, anonymous Bearer token exchange, bounded manual redirects
> with cross-origin Authorization stripping, digest/size/Content-Type checks, shared
> bounded importer). It builds on M3h2c TCP servers, M3h2b/M3h2a's UDP/TCP clients, M3h1
> local IPC, M3f deterministic shared/write-back mappings, M3e synthetic read-only
> `/proc` and character device nodes, M3d deterministic timers, M3c DAC/credentials/setuid,
> M3b local OCI layout import and M3a inode metadata: AArch64 Linux ELF64 guests (static
> `ET_EXEC`, PIE/`ET_DYN`, dynamic musl binaries with a preloaded `PT_INTERP`, `#!`
> scripts), guest processes/threads via `clone`/`fork`/`execve`/`wait4`/`exit`/`exit_group`,
> blocking pipes, `futex`, `eventfd2`, `epoll`, `ppoll`, timing/timers and
> signal-interruptible sleeps, thread-aware POSIX signals with AArch64
> `rt_sigframe`/`rt_sigreturn`, deterministic round-robin scheduling with `Deadlock`
> detection, FP/NEON/LSE execution, preloaded files/dirs/devices/symlinks with optional
> modes, configurable initial credentials (`.uid()`/`.gid()`/`.groups()`/`Sandbox.run`
> options), enforced DAC with per-thread Linux credentials, setuid/setgid guest exec,
> private and shared file-backed/`/dev/zero` `mmap`, deterministic `AF_UNIX` local IPC,
> host-mediated TCP+UDP networking (explicit default-deny policy +
> `NetworkTransport`/`DatagramTransport`), and a host-side `LocalSandboxStore`
> (`@mavec/dinoe/control`) sharing the CLI store manifest format 2 and v3 filesystem
> images with local OCI layout import, host-side registry pull, persisted identity,
> per-call overrides and host rootfs mode/device preservation. Private registry
> credentials/auth, OCI runtime config application, raw/ICMP sockets, UDP
> `listen`/`accept`/`accept4` (remain `EOPNOTSUPP`), DNS, block/FIFO nodes and socket nodes
> in filesystem images, the full Linux `/proc` schema (including `/proc/net/unix`),
> capability sets/user namespaces and guest host-filesystem access are not implemented
> (see repository README and design doc §17–§24; root capabilities use the simplified
> model).

## Build and test

From this directory:

```sh
bun install
(cd ../.. && cargo build --release -p dinoe-cli)  # needed by the CLI/SDK store interop test
bun run build        # cargo build -p dinoe-wasm --target wasm32-unknown-unknown --release, then embed
bun run typecheck
bun test
```

The interop test locates `target/release/dinoe`, `target/debug/dinoe`, or `$DINOE_BIN`.

`bun run build` writes `dinoe_wasm.wasm` and `src/wasm.generated.ts` (both gitignored). To
rebuild the SDK from an existing cargo artifact without invoking cargo, pass
`bun run scripts/build.ts --skip-cargo`; to embed a specific wasm file, pass
`--wasm <path>`.

## Usage

```ts
import { Sandbox } from "@mavec/dinoe";

const echo = new Uint8Array(await Bun.file("guest/fixtures/echo.elf").arrayBuffer());

const sandbox = await Sandbox.builder()
  .program(echo)                    // required: AArch64 Linux ELF64 bytes
  .arg("guest-arg")                // appended after argv[0] (argv[0] defaults to "guest")
  .stdin("hello\n")               // Uint8Array | ArrayBuffer | string
  .file("/etc/motd", "hi\n")       // in-memory preloaded file (default mode 0644)
  .file("/bin/tool", toolBytes, 0o755) // explicit mode bits (<= 07777)
  .dir("/var/empty")               // in-memory preloaded empty directory
  .charDevice("/dev/custom", 1, 3, 0o600) // safe char node (major <= 4095, minor <= 1048575)
  .uid(1000)                       // initial guest uid (real/effective/saved/fs)
  .gid(1000)                       // initial guest gid (real/effective/saved/fs)
  .groups([4, 27])                 // up to 64 supplementary groups
  .symlink("/etc/alias", "motd")   // symlink resolved inside the guest root
  .env("DINOE_TEST", "yes")        // guest environment variable
  .programName("guest")            // argv[0] (default "guest")
  .seed(7n)                        // deterministic u64 RNG seed (bigint/number/string)
  .maxSteps(1_000_000)             // optional instruction budget (default 10,000,000)
  .maxOutputBytes(1_000_000)       // optional captured stdout+stderr budget
  .create();

const result = await sandbox.run();
// result.status: "exited" | "step_limit" | "fault" | "deadlock" | "network_wait"
// result.exitCode: number | null
// result.steps: number
// result.stdout / result.stderr: Uint8Array
// result.unsupportedSyscalls: number[]
// result.fault?: { kind, pc, signal, address? }
new TextDecoder().decode(result.stdout);
sandbox.close();

// One-shot:
const out = await Sandbox.run({ program: echo, stdin: "bye\n", uid: 1234, gid: 2345, groups: [7] });
```

### Network policy, TCP, UDP and TCP server transports

Network egress is **default deny** (connect/sendto return `EACCES` with no host request).
Allow only exact literal `(host, port)` endpoints/protocols (combined TCP+UDP max 64) and
supply the matching host transport(s) at run time:

```ts
import { Sandbox } from "@mavec/dinoe";
import { TcpTransport } from "@mavec/dinoe/network";

const sandbox = await Sandbox.builder()
  .program(netProgram)                 // guest AArch64 Linux ELF
  .arg(String(echoPort))
  .allowTcp("127.0.0.1", echoPort)     // repeatable; no hostnames/wildcards/CIDR
  .allowTcp("127.0.0.1", refusedPort)
  .create();

const transport = new TcpTransport({
  allowed: [
    { host: "127.0.0.1", port: echoPort },    // independent host-side allowlist
    { host: "127.0.0.1", port: refusedPort },
  ],
  connectTimeoutMs: 2_000,             // 1..=300000, default 10000
});
const result = await sandbox.run({ networkTransport: transport });
// result.status may be "network_wait" without a transport; with one, the SDK pumps
// completions and socket deadlines until exit/step_limit/fault/deadlock.
```

- Browser hosts stay browser-safe: `@mavec/dinoe` and `network-types` export the
  `NetworkTransport`/`DatagramTransport`/request/completion types, `parseNetworkRequests`,
  `encodeNetworkCompletion`, and literal IP helpers; the built-in
  `@mavec/dinoe/network` `TcpTransport`/`UdpTransport` use `node:net`/`node:dgram` and
  literal IPs only. A custom transport can bridge to any host networking API, but the
  kernel still enforces `allowTcp`/`allowUdp` and only emits canonical literal IP+port
  endpoints.
- `TcpTransport` keeps one host socket per kernel socket id, checks its own `allowed`
  list and destination validity (unspecified/multicast/broadcast/IPv6 link-local rejected
  like the kernel) before opening anything, maps Node errors to bounded `NetErrorCode`s,
  destroys sockets on `close()`, and uses `socket.end()` for `shutdownWrite`. Optional
  `allowedInbound` enables exact literal listener endpoints (see the TCP server/listener
  section below); default inbound policy is deny.
  Duplicate live socket ids fail closed (`EIO`) instead of replacing host state; use one
  transport/instance per sandbox (a `NetworkPump`/SDK network run is bound to one sandbox).
  `connectTimeoutMs` is bounded; no DNS/hostname lookup or proxy/environment input is used.
  `sandbox.run({ networkTransport, ... })` keeps in-flight network request bookkeeping
  across resumable `step_limit` runs: resume with the same transport objects (a changed
  transport or non-network `run()` fails closed while pending); call
  `transport.dispose()` (alias `closeAll()`) after an abandoned run or when closing a
  sandbox while host sockets may still be open; the optional `NetworkTransport.dispose?()`
  hook exists for custom transports.
- Long socket timeouts are handled with cancellable chunked timers in the SDK pump, so
  `SO_RCVTIMEO`/`SO_SNDTIMEO` values above the host 32-bit `setTimeout` limit wait the
  intended real duration instead of expiring after ~1 ms. The SDK pump awaits settlement or
  timeout, cancels losing timers, and drains terminal `Close` requests for exited, faulted
  and deadlocked runs.
- Bun 1.3 caveat: Bun's `node:net` does not preserve TCP half-open reading after local
  `end()` the way full Node does; the guest fixture receives the peer's response before
  calling `shutdown(SHUT_WR)`. Kernel shutdown semantics are unchanged and verified under
  native/Linux tests. Do not rely on half-open reads through Bun's `TcpTransport`
  `shutdownWrite`; custom transports can provide full half-close behavior.

#### TCP server/listener transport

Allow exact concrete literal local listener endpoints with `.allowTcpInbound(host, port)`
(or `networkTcpInboundAllows` in `Sandbox.run`); it shares the 64-rule limit with
`allowTcp`/`allowUdp`. `TcpTransport` independently requires the same endpoint in
`allowedInbound` (default deny):

```ts
import { Sandbox } from "@mavec/dinoe";
import { TcpTransport } from "@mavec/dinoe/network";

const sandbox = await Sandbox.builder()
  .program(serverProgram)                 // guest AArch64 Linux ELF
  .arg(String(port))
  .allowTcp("127.0.0.1", port)            // outbound loopback client used by fixture
  .allowTcpInbound("127.0.0.1", port)     // exact concrete local listener endpoint
  .create();

const transport = new TcpTransport({
  allowed: [`127.0.0.1:${port}`],
  allowedInbound: [`127.0.0.1:${port}`],
});
const result = await sandbox.run({ networkTransport: transport });
// Or one-shot: Sandbox.run({ program, args, networkAllows, networkTcpInboundAllows,
// networkTransport });
```

- Kernel semantics: `bind` is a synchronous reservation with no host request (wildcard
  `0.0.0.0`/`::`, IPv4-mapped IPv6, link-local and port-0 binds denied `EACCES`; live
  guest endpoint conflicts `EADDRINUSE`; no unbound `listen` auto-bind; IPv6 binds force
  `IPV6_V6ONLY=1`, `setsockopt` afterward `EINVAL`). `listen` blocks on the host
  `TcpListen` (bind+listen) roundtrip; backlog clamps to 127 and kernel queue capacity is
  `backlog+1` (hard 128); one standing `TcpAccept` pre-allocates each child socket id;
  accepted children inherit listener options and reuse the normal Connected stream data
  plane. At M3h2c UDP `bind`/`listen`/`accept` remained `EOPNOTSUPP`; M3h2d adds UDP
  `bind` and keeps UDP `listen`/`accept` `EOPNOTSUPP`.
- `TcpTransport.listen()` owns a `node:net` server (`allowHalfOpen: true`, `ipv6Only: true`
  for IPv6), queues accepted sockets up to `backlog+1` and destroys excess connections;
  `accept()` delivers one accepted socket inserted into the normal per-socket map so
  `send`/`recv`/`shutdownWrite`/`close` work unchanged. Closing a listener is synchronous,
  releases the host port, rejects pending listens/accepts, destroys queued undelivered
  sockets and leaves already-delivered accepted streams usable. `dispose()` cleans all
  listeners and sockets.
- `NetworkTransport.listen?`/`accept?` are optional so client-only custom transports stay
  type-compatible; a listener request against a transport missing either method rejects
  with a clear `DinoeError` (`networkTransport.listen` / `networkTransport.accept`).
  Request ops 10/11 and completion tags 17..20 follow ABI 8; `listen_ok`/`listen_error`
  and `accept_ok`/`accept_error` completions are exported, and `EADDRINUSE` is error code
  13. `NetworkTransport.dispose?()`/`closeAll()` and terminal close draining cover
  listeners and accepted children.

#### UDP server transport

Allow exact concrete literal local UDP server endpoints with `.allowUdpInbound(host, port)`
(or `networkUdpInboundAllows` in `Sandbox.run`); it shares the 64-rule limit with
`allowTcp`/`allowUdp`/`allowTcpInbound`. `UdpTransport` independently requires the same
endpoint in `allowedInbound` (default deny):

```ts
import { Sandbox } from "@mavec/dinoe";
import { UdpTransport } from "@mavec/dinoe/network";

const sandbox = await Sandbox.builder()
  .program(serverProgram)                 // guest AArch64 Linux ELF
  .arg(String(port))
  .allowUdp("127.0.0.1", port)            // outbound loopback client used by fixture
  .allowUdpInbound("127.0.0.1", port)     // exact concrete local UDP server endpoint
  .create();

const transport = new UdpTransport({
  allowed: [`127.0.0.1:${port}`],
  allowedInbound: [`127.0.0.1:${port}`],
});
const result = await sandbox.run({ datagramTransport: transport });
// Or one-shot: Sandbox.run({ program, args, networkUdpAllows, networkUdpInboundAllows,
// datagramTransport });
```

- Kernel semantics: UDP `bind` requires an explicit inbound rule and rejects
  wildcard/mapped/link-local/multicast/broadcast/port-0 endpoints (`EACCES`); guest live
  endpoint conflicts return `EADDRINUSE` regardless of `SO_REUSEADDR`, and TCP/UDP
  endpoints are independent. `bind` blocks on `UdpBind` (request op 12, completion tags
  21/22 `udp_bind_ok`/`udp_bind_error`) so host `EADDRINUSE`/`EADDRNOTAVAIL` return
  synchronously; concrete IPv6 binds force `IPV6_V6ONLY=1` and failed binds preserve the
  prior value. Other UDP I/O while bind is pending returns `EINVAL`; close cancels pending
  bind and queues host cleanup. `listen`/`accept`/`accept4` remain `EOPNOTSUPP` for UDP
  with `accept4` invalid flags `EINVAL` first.
- Inbound-bound sockets receive any valid canonical remote source (peer-filtered when
  connected) and may reply only to outbound-policy destinations or bounded FIFO learned
  peers (kernel cap 64, native/TS host cap 128; overflow evicts the oldest source not
  referenced by a queued/in-flight send); client sockets retain exact outbound source
  policy. `connect` still requires outbound policy, keeps only learned destinations of
  pending queued sends until they complete (then prunes them), and denies new learned-only
  sendto while connected; connected peer sources can repopulate the set, and after
  disconnect arbitrary sources are accepted again.
- `UdpTransport` creates `node:dgram` sockets with `ipv6Only: true` for IPv6 and never
  enables `reuseAddr`; it binds the exact address/port, verifies the host-reported endpoint,
  tracks pending-bind cancellation on `close()`/`dispose()`/reopen, drops disallowed
  client sources, accepts arbitrary valid inbound sources, records bounded learned peers
  for replies, and releases sockets on close/dispose. `UdpTransport.allowedInbound`
  validates concrete literal entries at construction; invalid/missing endpoints fail
  closed. `DatagramTransport.bind?` is optional so client-only custom transports remain
  compatible; a bind request against a missing method rejects with a clear `DinoeError`
  (`datagramTransport.bind`), and missing `datagramTransport` reports the transport error.

#### UDP datagram transport

Allow UDP destinations with `.allowUdp(host, port)` (or `networkUdpAllows` in
`Sandbox.run`) and supply a `DatagramTransport` via `datagramTransport`:

```ts
import { Sandbox } from "@mavec/dinoe";
import { UdpTransport } from "@mavec/dinoe/network";

const sandbox = await Sandbox.builder()
  .program(udpProgram)                  // guest AArch64 Linux ELF
  .arg(String(echoPort))
  .allowUdp("127.0.0.1", echoPort)      // shares the 64-rule limit with allowTcp
  .allowUdp("127.0.0.1", otherPort)
  .create();
const udp = new UdpTransport({
  allowed: [
    { host: "127.0.0.1", port: echoPort },
    { host: "127.0.0.1", port: otherPort },
  ],
});
const result = await sandbox.run({ datagramTransport: udp });
// Both protocols may be pumped together:
// await sandbox.run({ networkTransport: tcp, datagramTransport: udp });
```

- `DatagramTransport` methods are `open`, `send`, `recv`, `close` (+ optional `bind` and
  `dispose`). Built-in `UdpTransport` (`node:dgram`) binds wildcard ephemeral UDP sockets
  for `open` and exact concrete endpoints for `bind`, honors `IPV6_V6ONLY`, sends
  canonical IPv4 destinations as `::ffff:a.b.c.d` from dual-stack `udp6` client sockets,
  canonicalizes mapped incoming sources back to IPv4, and enforces its own literal
  allowlist for client destinations/sources and explicit server bind endpoints (default
  deny; disallowed client sources are dropped). A persistent message listener feeds a
  bounded per-socket queue (64 datagrams/256 KiB) so datagrams are not lost merely because
  no `recv()` promise was attached at arrival time. `close()`/`dispose()`/`closeAll()`
  release host sockets and cancel pending opens/binds and reject pending receives.
- UDP requests (`udp_open`/`udp_send`/`udp_recv`/`udp_bind`/`udp_close`) and completions
  (`udp_open_ok`/`udp_open_error`/`udp_send_ok`/`udp_send_error`/`udp_recv_data`/
  `udp_recv_error`/`udp_bind_ok`/`udp_bind_error`, with `close_ok` acknowledging
  `udp_close`) follow the UDP codec introduced in WASM ABI 9 (unchanged in ABI 10/11)
  and are exported from `@mavec/dinoe` and
  `@mavec/dinoe/network`. Zero-length datagrams are
  valid; payload max is 65507 (IPv4)/65527 (IPv6), excess maps to error code 12
  (`EMSGSIZE`). The protocol/codec maximum is enforced before sending, and a lower
  host OS UDP datagram limit (for example macOS default `net.inet.udp.maxdgram=9216`)
  surfaces as `code: "EMSGSIZE"` (mapped to error code 12) rather than succeeding; Linux
  default loopback round-trips the full 65507-byte IPv4 payload. Missing
  `datagramTransport` for a UDP request or missing `networkTransport`
  for a TCP request rejects with a clear `DinoeError` configuration message; terminal
  close draining covers both `close` and `udp_close`.

- Low-level control for embedders/tests:

```ts
const sandbox = await Sandbox.builder().program(netProgram).allowTcp("127.0.0.1", 8080).create();
const waiting = await sandbox.run();          // status: "network_wait"
const [request] = sandbox.pendingNetworkRequests();
// { kind: "connect", requestId, socketId, family: 4, address: "127.0.0.1",
//   port: 8080, nodelay: false, keepalive: false }
sandbox.completeNetworkRequest({ type: "connect_error", requestId: request.requestId, error: 2 });
const done = await sandbox.run();             // guest observes ECONNREFUSED (111)

// UDP examples: pending udp_open -> completeNetworkRequest({ type: "udp_open_ok",
//   requestId, localAddress: "0.0.0.0", localPort: 40000 });
// pending udp_bind -> completeNetworkRequest({ type: "udp_bind_ok", requestId }) or
//   { type: "udp_bind_error", requestId, error: 13 } for EADDRINUSE;
// pending udp_recv -> completeNetworkRequest({ type: "udp_recv_data", requestId,
//   sourceAddress: "127.0.0.1", sourcePort: 8080, data }); udp_close -> close_ok.

// TCP listener examples: pending listen -> completeNetworkRequest({ type: "listen_ok",
//   requestId }) or { type: "listen_error", requestId, error: 13 } for EADDRINUSE;
// pending accept -> completeNetworkRequest({ type: "accept_ok", requestId,
//   localAddress: "127.0.0.1", localPort: 8080, peerAddress: "127.0.0.1",
//   peerPort: 40000 }) or { type: "accept_error", requestId, error: 13 }.
```

The binary request/completion protocol is little-endian, length-bounded and validates
every field; malformed completions throw `DinoeError` without corrupting kernel state.
`Sandbox.fork()` throws a descriptive error while live network state exists. Named-store
`exec` and MCP expose no network policy/transport and remain default-deny.

### Fork and stdin

```ts
const base = await Sandbox.builder().program(echo).stdin("base\n").create();
const left = base.fork();
const right = base.fork();
left.replaceStdin("left\n");
right.replaceStdin("right\n");
const [a, b] = await Promise.all([left.run(), right.run()]);
left.close();
right.close();
base.close();
```

`fork()` deep-clones CPU, guest memory, filesystem, descriptors, captured output, virtual
clock, RNG state and limits. `replaceStdin()` rewinds the branch's input stream. Host
`fork()` rejects live network state (connecting/connected/failed sockets, pending requests
or host attachments) with `DinoeError`; guest `fork(2)` inside the sandbox continues to
share network connection descriptors.

### Filesystem images and named sandboxes

`FilesystemImage` (browser-safe) encodes guest files/dirs/char-devices/symlinks for
`sandbox.filesystemImage()` and builder preloading. The encoded v3 image carries inode
metadata, hard-link groups, character-device groups and standard `/dev` defaults (the
TypeScript builder API creates deterministic default metadata); existing v1/v2 images decode
with defaults:

```ts
import { FilesystemImage, Sandbox } from "@mavec/dinoe";

const image = await FilesystemImage.create();
image.addFile("/etc/motd", "hello\n");        // default mode 0644
image.addFile("/bin/tool", toolBytes, 0o755); // explicit mode
image.addDir("/var/empty");                    // default mode 0755
image.addDir("/private", 0o700);               // explicit mode
image.addCharDevice("/dev/custom", 1, 3, 0o600); // char device id/mode validated
image.addSymlink("/etc/link", "motd");
const bytes = image.toBytes();          // validated DINOEFS v3 image
image.close();

const loaded = await FilesystemImage.fromBytes(bytes);
const motd = loaded.readFile("/etc/link"); // Uint8Array | undefined
loaded.close();

// Apply an OCI layer blob directly (browser-safe shared layer engine):
const withLayer = await FilesystemImage.create();
withLayer.applyOciLayer(
  "application/vnd.oci.image.layer.v1.tar+gzip", // or tar/tar+zstd (incl. nondistributable)
  gzipLayerBytes,
  "sha256:<uncompressed-tar-diff_id>",
);
withLayer.close();

const sandbox = await Sandbox.builder()
  .program(hello)
  .filesystemImage(bytes)
  .create();
// ... sandbox.run() ...
const updated = sandbox.filesystemImage(); // encoded guest filesystem after run
sandbox.close();
```

For daemonless named sandboxes with the same on-disk layout as the `dinoe` CLI and MCP
server (`sandboxes/<name>/{meta.json,fs.dinoefs,snapshots/<snap>.dinoefs}`), use the
Bun/Node-only control export:

```ts
import { readFile } from "node:fs/promises";
import { LocalSandboxStore } from "@mavec/dinoe/control";

const store = new LocalSandboxStore("./store"); // explicit directory; shared with CLI
await store.create("dev", {
  rootfs: "./rootfs",                 // optional host rootfs (regular files/dirs/symlinks/char devices; modes preserved)
  files: { "/etc/msg": "hello" },     // or inline UTF-8/base64 extra files
  dirs: ["/var/empty"],
  devices: [{ path: "/dev/custom", major: 1, minor: 3, mode: 0o600 }],
  symlinks: { "/bin/e": "echo" },
  uid: 1000, gid: 1000, groups: [200], // persisted manifest format-2 identity (default 1000/1000/[])
  seed: "7",
});
const result = await store.exec("dev", "/bin/e", {
  stdin: "hi\n",
  env: { K: "V" },
  uid: 0, gid: 0, groups: [9],       // per-call overrides (not persisted)
});
await store.snap("dev", "clean");      // immutable filesystem checkpoint
await store.fork("dev", "copy", { snapshot: "clean" });
await store.snapshots("dev");          // ["clean"]
await store.ls();                      // [{ name, seed: "7", snapshots: ["clean"] }]
await store.rm("copy");

// Or create from a local OCI image layout (linux/arm64; filesystem layers only):
await store.create("oci", {
  ociLayout: "./image-layout",         // local oci-layout/index.json/blobs layout
  ociRef: "3.11-slim",                 // optional ref annotation or descriptor digest
  files: { "/etc/motd": "hi\n" },     // extras apply after imported layers
  dirs: ["/var/empty"],
  devices: [{ path: "/dev/custom", major: 1, minor: 5, mode: 0o666 }],
  symlinks: { "/etc/alias": "motd" },
});

// Or pull from an explicitly allowlisted registry (host-only, linux/arm64 filesystem layers):
await store.create("pulled", {
  ociImage: "alpine:3.22",
  registryPolicy: {
    allowedHosts: [
      "registry-1.docker.io",              // registry API
      "auth.docker.io",                    // anonymous Bearer token realm
      "production.cloudfront.docker.com",  // blob redirect CDN
    ],
    // allowInsecureLoopbackHttp: true,   // permit plain HTTP for loopback URLs only
    // loopbackHttpEndpoint: true,        // use HTTP for initial loopback endpoint (requires permission)
    // requireDigest: true,               // reject mutable tags before any request
  },
  files: { "/etc/motd": "hi\n" },
});
```

Read-only cached images shared with the CLI cache and cached named-sandbox creation
(M4b1):

```ts
import {
  LocalImageCache,
  LocalSandboxStore,
  TEMPLATE_DEFAULT_MAX_STEPS,
} from "@mavec/dinoe/control";

const cache = new LocalImageCache("./store");   // same store directory as the CLI
const images = await cache.list();              // sorted CachedImageInfo[], no host paths
const info = await cache.info("py:3.11");       // canonicalized metadata; missing -> error
const { info: loadedInfo, image } = await cache.get("py:3.11");
try {
  image.readFile("/etc/alpine-release");       // live FilesystemImage from canonical blob
} finally {
  image.close();                                // caller closes the handle
}

const store = new LocalSandboxStore("./store");
await store.create("pybox", {
  image: "py:3.11",                             // cache-only; never pulls; conflicts with rootfs/OCI
  dirs: ["/opt/work"],
  files: { "/etc/msg": "hello\n" },
  symlinks: { "/opt/link": "/etc/msg" },
});
const result = await store.exec("pybox", "/usr/local/bin/python3", {
  args: ["-S", "-c", "print('ok')"],
  // maxSteps omitted -> TEMPLATE_DEFAULT_MAX_STEPS (500_000_000, shared template budget);
  // core Sandbox / DEFAULT_MAX_STEPS stays 10_000_000.
});
TEMPLATE_DEFAULT_MAX_STEPS; // 500_000_000
```

`LocalImageCache` is strictly read-only: it validates canonical references, real
directories, bounded regular files (no symlinks/oversize/short reads), strict
`refs.json` (format 1, sorted refs, duplicate/unknown/non-integer guards),
≤16 KiB manifests (format 1, `linux/arm64`, provenance rules, manifest SHA-256
match), ≤384 MiB blob metadata, then `get()` verifies the blob SHA-256, decodes
and re-encodes canonical `DINOEFS` v3 (rejecting noncanonical blobs), closing
handles on failure. Corruption errors use `corrupt image store: ...`; cache
files are never written and no network access occurs. Without overlays the
stored `fs.dinoefs` equals the cached canonical blob bytes; overlays
(`dirs`/`files`/`devices`/`symlinks`) apply in the established order.
`LocalSandboxStore.exec` defaults `maxSteps` to `TEMPLATE_DEFAULT_MAX_STEPS`
(500,000,000) while `Sandbox.builder`/`Sandbox.run` keep `DEFAULT_MAX_STEPS`
(10,000,000).

`ociImage`/`registryPolicy` are mutually exclusive with `rootfs`/`ociLayout`/`ociRef`
and `image`;
`ociImage` requires `registryPolicy` with an explicit exact `allowedHosts` list (an empty
list denies every host). Every
registry, token-realm and redirect host must be allowed; proxies, automatic redirects,
custom CAs and TLS bypasses are not used. Loopback HTTP permission
(`allowInsecureLoopbackHttp`) is separate from selecting HTTP for an initial loopback
registry endpoint (`loopbackHttpEndpoint: true`, requires the permission; otherwise HTTPS
is used while HTTP loopback token realms/redirects remain permitted). Only anonymous Bearer
challenge exchange is supported (no private registry credentials). Pull runs entirely on the host; the WASM guest
still has no network path and MCP tools never accept host paths or network image references
(MCP `image_ls`/`sandbox_create {image}` accept only validated references from the shared
local cache, read-only, never pulling).

`LocalSandboxStore` persists guest filesystem writes after every terminal guest outcome
(`exited`, `step_limit`, `deadlock`, `fault`); host/config errors leave the stored image
unchanged. Each `exec` boots a fresh deterministic guest machine from the stored image; the
manifest seed (or per-call `seed`) is used for that run. `snap`/`fork` are filesystem
checkpoints (snapshots are not copied by `fork`), matching the CLI/MCP semantics in the
repository design §12. Host filesystem access lives only in this control module; the main
`@mavec/dinoe` entry remains browser-safe.

### Errors vs guest outcomes

- Configuration/build/FFI failures throw `DinoeError` (for example no program, invalid ELF,
  NUL in an argument, closed handle, invalid `maxSteps`, invalid network allow entry, invalid
  completion). `.maxSteps()`, `.arg()` and `.allowTcp()` validate their direct arguments
  synchronously (for `.allowTcp()`: non-empty host string with no NUL and port 1..65535);
  literal-IP/policy validation happens through the engine during `.create()`. `.run()`
  may reject/throw asynchronously where applicable.
- Guest exits, faults, step-limit stops, deterministic deadlocks and network waits are
  **data** in `RunResult`, not exceptions. A fault carries a Linux-like `signal` (SIGILL=4,
  SIGTRAP=5, SIGBUS=7, SIGSEGV=11), `pc`, and optional `address`. `status: "deadlock"` means
  every live guest task is blocked with no possible wakeup or pending deliverable signal.
  `status: "network_wait"` means every task is blocked on network I/O/deadline with pending
  host requests; call `run({ networkTransport })` to pump them (or use the low-level APIs).
  In both non-exit statuses `exitCode` is `null` and `fault` is absent.

### Runtime compatibility

The main `@mavec/dinoe` entry uses only `WebAssembly`, `atob`, `Uint8Array`, `TextEncoder`,
and `TextDecoder` (no Node filesystem or process APIs); network protocol types/helpers are
browser-safe. The generated engine is embedded as base64, so no bundler-specific wasm loader
is required. `@mavec/dinoe/network` is a Bun/Node export using `node:net`/`node:dgram` (literal
IPs only, no DNS). `@mavec/dinoe/control` is a separate Bun/Node export using `node:fs/promises`,
`node:path` and `node:crypto` (SHA-256); neither Node export runs in a browser. The build
script, tests, and examples use Bun.

## Host-attached PTY sessions

```ts
const tool = new Uint8Array(await Bun.file("guest/fixtures/ptytool.elf").arrayBuffer());
const sandbox = await Sandbox.builder()
  .program(tool)
  .programName("/bin/ptytool")
  .arg("host")
  .attachTty(24, 80)
  .create();

let result = sandbox.runSteps(100_000); // status "pty_wait"
const output: number[] = [...sandbox.ttyRead()];
sandbox.ttyWrite("hello\n");             // returns accepted bytes (0 = full)
result = sandbox.runSteps(100_000);       // run until "pty_wait" / "exited" / ...
sandbox.ttyResize(40, 100);               // raises SIGWINCH when changed
sandbox.ttyWrite("\x03");                // canonical ISIG -> SIGINT
sandbox.ttyWrite("exit\n");
sandbox.ttyCloseInput();                  // stdin EOF (idempotent)
sandbox.close();
```

`ttyWrite`/`ttyRead` exchange raw terminal bytes only (never host descriptors);
`ttyRead(maxBytes)` drains at most `min(maxBytes, 64 KiB)` per call (default and cap
64 KiB; larger logical limits are clamped so no oversized buffer is allocated) and
returns an empty array when nothing is pending. `run`/`runSteps` return `"pty_wait"`
when all tasks wait for host terminal progress (write more input, drain output,
resize or close input); async `run({ networkTransport?, datagramTransport? })` returns
`"pty_wait"` with cumulative steps instead of spinning. Calling any tty method,
including `ttyRead`, without `attachTty` throws `DinoeError` (`terminal session
error`); the WASM export returns `ERR_TTY`. `attachTty` uses fds 0/1/2 plus a
controlling terminal and takes precedence over captured `stdin`; scripted/interactive
host drivers live in the CLI and MCP. `Sandbox.run(opts)` one-shot does not accept
`attachTty`; use `Sandbox.builder().attachTty(...)` for terminals.

## Live `.dinoesnap` snapshot artifacts

```ts
const artifact = sandbox.snapshot(); // Uint8Array, portable .dinoesnap (format 1)
new TextDecoder().decode(artifact.slice(0, 8)); // "DINOSNAP"
const restored = await Sandbox.restore(artifact);
const branch = restored.fork();      // independent live branch
const result = await restored.run(); // restored tty/state/step budget
restored.close(); branch.close();

// CLI artifacts interchange byte-identically:
// const cliBytes = new Uint8Array(await Bun.file("box.dinoesnap").arrayBuffer());
// const fromCli = await Sandbox.restore(cliBytes);
```

`Sandbox#snapshot()` returns a copied artifact and throws `DinoeError` on engine/FFI
failure or live host-mediated network state. `Sandbox.restore(snapshot)` validates the
envelope (magic/format 1/flags 0/manifest/size limits/SHA-256 trailer), restores via
core v17 validation and returns an independent sandbox with restored tty/status/state
and embedded step limit; malformed, truncated, trailing, noncanonical, digest-mismatch,
foreign, oversized or live-network input throws `DinoeError` without poisoning later
restores. Exported constants: `SNAPSHOT_ARTIFACT_FORMAT = 1`, `SNAPSHOT_VERSION = 17`.
Artifacts contain no host paths/timestamps/OS and are **unauthenticated trusted-local
blobs** — SHA-256 detects corruption only, not origin. Raw payload max 384 MiB,
manifest max 64 KiB, artifact max `MAX_ARTIFACT_BYTES = 384 MiB + 65,592`; one-shot
`Sandbox.run()` does not expose snapshot/restore or `attachTty`.

## Engine ABI

The SDK targets `DINOE_WASM_ABI_VERSION = 11` (**0 imports, 82 exports = 79 functions +
memory + `__data_end`/`__heap_base`**). The raw exports in `crates/dinoe-wasm` are
documented at the top of `crates/dinoe-wasm/src/lib.rs`; the TS wrapper is the supported
interface. Handle lifecycle: `create()`/`FilesystemImage.create()` allocate handles;
`close()` is idempotent; using a closed sandbox/image throws `DinoeError`. `replaceStdin`,
`fork`, and `filesystemImage` after close also throw. ABI v2 added filesystem-image handles,
sandbox filesystem set/export, `programName`/`env`/`seed`/`maxOutputBytes` builder controls,
and filesystem-image validation; ABI v3 added
`dinoe_fsimage_apply_oci_layer`; ABI v4 added additive credential and explicit-mode exports
(`dinoe_sandbox_set_uid`, `set_gid`, `add_group`, `add_file_with_mode`,
`add_dir_with_mode`, `dinoe_fsimage_add_file_with_mode`, `add_dir_with_mode`); ABI v5 added
`dinoe_sandbox_add_char_device`, `dinoe_sandbox_add_char_device_with_mode`,
`dinoe_fsimage_add_char_device`, `dinoe_fsimage_add_char_device_with_mode`,
`dinoe_fsimage_new_empty` and `dinoe_fsimage_add_default_devices`; ABI v6 adds network
policy/pump exports `dinoe_sandbox_add_net_allow`,
`dinoe_sandbox_network_pending_len`/`_copy`, `dinoe_sandbox_network_complete`,
`dinoe_sandbox_run_steps`, `dinoe_sandbox_next_wait_timeout_ns` and
`dinoe_sandbox_expire_next_deadline`, plus `network_wait` status code 4; ABI v7 adds
`dinoe_sandbox_add_net_allow_udp` (shared TCP+UDP policy rules) and reuses the pump/codec/
deadline exports, with all existing symbols preserved and zero imports (71 exports);
ABI v8 adds `dinoe_sandbox_add_net_allow_tcp_inbound` (exact concrete literal inbound TCP
rules sharing the 64-rule policy, builder-phase/UTF-8/NULL/error-slot semantics) and
reuses the existing pump/codec/deadline exports, with all symbols preserved and zero
imports (72 exports); ABI v9 adds `dinoe_sandbox_add_net_allow_udp_inbound` (exact
concrete literal inbound UDP rules sharing the 64-rule policy, builder-phase/UTF-8/NULL/
error-slot semantics), reuses the pump/codec/deadline exports, keeps all symbols and zero
imports (73 exports total); ABI v10 adds
`dinoe_sandbox_attach_tty(handle, rows, cols)`,
`dinoe_sandbox_tty_write(handle, ptr, len)`,
`dinoe_sandbox_tty_read(handle, dst, cap)`,
`dinoe_sandbox_tty_close_input(handle)`,
`dinoe_sandbox_tty_resize(handle, rows, cols)`, and `run`/`run_steps` status code 5
(`pty_wait`), preserving all earlier symbols and zero imports (**78 exports total** =
75 functions + memory + `__data_end`/`__heap_base`); ABI v11 adds
`dinoe_sandbox_snapshot_len(handle)`,
`dinoe_sandbox_snapshot_copy(handle, dst, cap)`,
`dinoe_sandbox_load_snapshot(handle, ptr, len)` and
`dinoe_sandbox_step_limit(handle)` for `.dinoesnap` artifacts (precheck/copy discipline,
fresh-builder requirement, stored error slot and oversize/null/phase precedence),
preserving all earlier symbols and zero imports (**82 exports total** = 79 functions +
memory + `__data_end`/`__heap_base`). Builder/import paths create an empty
image, add rootfs/OCI/extras first, then call `addDefaultDevices()` so explicit entries
(including rootfs `/dev/fd`-style symlinks or a preloaded `/dev/null`) win over defaults;
`FilesystemImage.create()` includes defaults, while `FilesystemImage.createEmpty()` omits
them. M3e snapshot v9 (superseded by M3f snapshot v10) serialized process exec/argv/
comm/VM-region metadata, char-device/proc descriptors and VFS device inodes; M3f snapshot
v10 added shared page metadata/backings, `VmRegion.shared`/backing file inode,
`Kernel.next_anon_shared_id` and `Kernel.fs_generation` with strict shared/detached/
inode-layout validation; M3g added host-side registry pulls without changing snapshot v10;
M3h1 snapshot v11 added the AF_UNIX socket table/queues/bindings/blocked-wait pins with
strict reference/peer/queue/address/credential validation; M3h2a snapshot v12 adds the
network table/policy/options/counters/request map validation and rejects live network state
on snapshot/restore/fork (unconnected sockets with options roundtrip byte-identically);
M3h2b snapshot v13 adds UDP socket kind/queues/open/error/request/source-peer validation and
rejects live UDP state on snapshot/restore/fork, rejecting v12 and earlier; M3h2c snapshot
v14 adds listener state/queue/pending-accept/option/host-attachment validation, rejects all
live listener/accepted/pending/network state on snapshot/restore/fork, rejects v13 and
earlier, and roundtrips unconnected sockets plus full TCP+UDP policy byte-identically;
M3h2d snapshot v15 adds UDP bind-pending/bound/learned-peer/bind-error validation, rejects
all live UDP server/TCP server/client/pending state on snapshot/restore/fork, rejects v14
and earlier, and roundtrips unconnected sockets plus full four-kind TCP/UDP policy, with
128 syscalls unchanged at M3h2d (M4a1 later adds `flock`/`statfs`/`fstatfs` for 131).
M4a2 snapshot v17 adds bounded PTY table/`ctty`/`max_ptys`/host-attached terminal state
and rejects v16 and earlier; M4a3 keeps snapshot v17 unchanged inside the portable
`.dinoesnap` format v1 envelope (independent artifact version; live network state
rejected); `DINOEFS` v3 (v1/v2 decode), manifest format 2 remain unchanged.
`DEFAULT_LIMITS` has `maxSockets: 64` shared by AF_UNIX and network sockets (plus stream
64 KiB/packet 32 KiB/queue bounds; TCP send/recv 64 KiB each; UDP 32 datagrams/64 KiB per
direction with 65507/65527-byte payload limits; one in-flight request per operation,
pending request codec cap 4096, combined TCP+UDP direction/protocol network policy cap 64,
listener accept queue capacity `backlog+1` with backlog cap 127 / hard queue 128) and keeps
`maxTimerfds: 64` and `maxPosixTimers: 64`. Virtual wall time advances only when all guest
tasks block (or an already-due timer/sleep is armed); CPU clocks advance 1 ns per retired
guest instruction; wall timers do not fire during guest busy-loops. `/proc` is synthetic
read-only (no persisted mutable files; hidden preloaded content is shadowed and never
executable through `execve`/shebang paths); device nodes
are virtual with verified null/zero/full/random/urandom/tty behavior, ENXIO for unknown/tty
opens, private-only and shared `/dev/zero` mmap and `ENOTTY` ioctl except the bounded
PTY/termios/winsize/foreground-pgrp subset on `/dev/ptmx`, `/dev/pts/N` and `/dev/tty`. Shared file/anonymous
mappings are deterministic plain data reconciled at instruction/syscall boundaries;
write-back clamps to current EOF (never extends files) and pages past EOF remain zero-filled
instead of `SIGBUS`; origins on unlink-last-link detach and remain snapshot-valid. VMAs merge
only within the same backing inode (a recreated path stays separate), and file offset+length
overflow returns `EOVERFLOW` before `MAP_FIXED` can replace an existing mapping. Proc/device
descriptors are path-based
(device-path unlink/replacement affects later fd I/O/fstat; open proc fds can fail after
target reaping); cross-uid `fd`/`fdinfo` directories/entries deny access; `fdinfo` reports
full status flags and pipe/stdio fd-link stat reports `S_IFIFO`. Per-process VM-region
tracking is capped at 16,384 regions and overflowing splits fail atomically. Registry pulls
are pull-only OCI Distribution GETs through an explicit host allowlist (HTTPS except opt-in
loopback HTTP), anonymous Bearer tokens only, with bounded references/URLs/redirects/auth
attempts/headers/tokens/bodies/timeouts; private credentials, proxies, retries, Range/resume,
persistent cache/lockfiles, descriptor `urls` and Docker schema 2 media types are absent.
Tag pulls are mutable; digest references or `requireDigest` pin content. Guest TCP and UDP
networking (clients and TCP servers/listeners plus UDP server binds) is host-mediated via
explicit policy/transports in M3h2a/M3h2b/M3h2c/M3h2d (local `AF_UNIX` IPC is M3h1;
raw/ICMP, UDP `listen`/`accept`, and DNS remain future work; see design §17–§24), and
`docs/research/2026-12-24-m3f-shared-writeback-mappings.md`,
`docs/research/2026-12-24-m3g-registry-oci-pull.md`,
`docs/research/2026-12-24-m3h1-unix-sockets-ipc.md`,
`docs/research/2026-12-24-m3h2a-host-mediated-tcp.md`,
`docs/research/2026-12-24-m3h2b-host-mediated-udp.md` and
`docs/research/2026-12-25-m3h2c-host-mediated-tcp-server.md` and
`docs/research/2026-12-25-m3h2d-host-mediated-udp-server.md` for complete semantics and
deviations.

## Limits

See the repository README (`Security model`, `Known gaps and deviations`) and
`docs/superpowers/specs/2026-12-23-dinoe-design.md` §17–§24, §30 and §31. Defaults: 128 MiB
guest pages across all address spaces, 4 MiB captured stdout+stderr, 128 MiB filesystem,
32 MiB per file, 16,384 filesystem entries, 16 live PTY pairs (64 KiB input/edit/output
buffers each), 64 guest processes, 256 live threads, 64 live pipes (64 KiB
buffer each), 64 eventfd objects, 64 epoll instances (1024 interests each), 64 timerfd
objects, 64 POSIX timers per process, 16,384 tracked VM regions per process, 64 live
sockets shared by AF_UNIX (64 KiB stream buffers, 32 KiB max packet, 32-packet/64 KiB packet
queues, backlog cap 127 (+1)) and AF_INET/AF_INET6 (TCP 64 KiB send/receive buffers;
TCP listener backlog cap 127, accept queue capacity `backlog+1` hard 128, one standing
accept with pre-allocated child id; UDP 32-datagram/64 KiB queues per
direction with 65507/65527-byte payload bounds; one in-flight request per operation, max 64
combined TCP+UDP exact-endpoint policy rules, 4096-request codec cap),
and 10,000,000 steps per `run()` call.
`FilesystemImage` blobs are capped at 384 MiB (metadata headroom above the
128 MiB filesystem data budget) and validated with the same filesystem limits; `LocalSandboxStore` rootfs collection enforces those limits,
regular-file/dir/symlink/char-device entries (block/FIFO/socket nodes rejected), a 256-level depth
cap, and 4096-byte guest path/target lengths. `LocalSandboxStore.exec` defaults to the
500,000,000-step template budget (`TEMPLATE_DEFAULT_MAX_STEPS`); cache reads follow the
image-cache bounds above (refs ≤1024/≤512 KiB, manifest ≤16 KiB, blob ≤384 MiB,
canonical `DINOEFS` v3).
OCI `applyOciLayer` bounds blobs at 64 MiB and decompressed tars at 64 MiB with a 32 MiB
zstd window; layout import bounds JSON documents to 4 MiB, nested indexes to depth 8,
index descriptors to 4,096, cumulative JSON metadata to 64 MiB, and validates each layer
against the default filesystem limits. Host registry pulls add: reference <= 1024 bytes,
repository <= 255, tag <= 128, host <= 253/label <= 63, allowed hosts <= 64, URL <= 2048
bytes, redirects <= 5, Bearer acquisitions <= 2, token <= 16 KiB, token response <= 64 KiB,
challenge <= 8 KiB, response headers <= 64 KiB (Rust `ureq` enforces this while reading;
the TS host uses a bounded HTTP/1.1 client directly over `node:net`/`node:tls` sockets,
measures header bytes, handles Content-Length/chunked+trailer/close-delimited bodies, and
never consults ambient proxy environment settings — Bun 1.3.14 `node:http`/fetch do),
sanitized error text and a 60 s request timeout, plus the same layout metadata/layer bounds
and final filesystem validation.
Both sources cap manifests at 256 layers and 256 MiB cumulative declared layer blob size.
Neither layout nor registry import applies OCI runtime config or xattrs (layer modes/owners
are enforced by M3c DAC; OCI character-device entries are accepted with zero size and
12/20-bit bounds; `/tmp` baseline and other deviations are documented in repository README
and design doc §14–§21). Runtime socket nodes are never encoded in `DINOEFS` (export fails
explicitly), and snapshot v17 rejects v16 and earlier. `TcpTransport` requires an explicit
literal-IP allowlist (default deny) for outbound connections and an explicit
`allowedInbound` literal-IP allowlist (default deny) for listeners, never resolves DNS or
uses proxies/env, bounds `connectTimeoutMs` to 1..=300000 ms, keeps at most one host socket
per kernel socket id, and bounds each listener's accepted-socket queue to `backlog+1`
(excess destroyed).
`UdpTransport` requires an explicit literal-IP allowlist (default deny) for client
destinations/sources and an explicit `allowedInbound` allowlist for explicit server binds,
binds wildcard ephemeral host sockets for open and exact concrete endpoints (no reuse) for
bind, keeps at most one host socket per kernel socket id, cancels in-flight opens/binds on
close/dispose/reopen, drops disallowed client-source datagrams, accepts arbitrary valid
inbound sources with bounded learned reply peers (128 FIFO), maps a host OS UDP `EMSGSIZE`
to code 12, and uses a bounded 64 datagram/256 KiB persistent queue. Bun 1.3's `node:net` does not preserve half-open reads
after local `end()`, so the fixture sequence receives the peer response before guest
`shutdown(SHUT_WR)`; kernel shutdown semantics remain verified natively and on Linux.
At most 64 supplementary groups are accepted; modes must be `<= 07777`.
SDK `maxSteps`/`maxOutputBytes` are `u32`-bounded (engine/`Sandbox` default 10,000,000);
`LocalSandboxStore.exec` defaults to the shared 500,000,000-step template budget, and the
MCP server caps model-supplied `maxSteps` at 500,000,000 (`MAX_TOOL_STEPS`) and
`maxOutputBytes` at 16 MiB. Its four pull-polled in-memory session tools cap 4 live
sessions, 256 args, 1 MiB input/send and 1 MiB total queued input, 16 MiB output/call and
500M template steps/call (non-durable across server restarts; `close {save:true}`
persists the guest filesystem, and a >64 KiB canonical line closes host input/clears the
queue with a typed error instead of wedging). Six bounded chunked snapshot tools plus
read-only `image_ls` and cached `sandbox_create {image}` bring MCP to **17 tools**:
export
(`sandbox_session_snapshot_start`/`sandbox_snapshot_export_read`) and import
(`sandbox_snapshot_import_start`/`write`/`finish`) plus
`sandbox_snapshot_transfer_abort`; canonical base64 raw chunks up to 512 KiB, at most 4
active transfers and 4 live sessions, reserved transfer bytes max
`MAX_ARTIFACT_BYTES`, 32 MiB JSON-RPC line bound unchanged; export requires zero
pending queued input; import finish requires a tty-attached artifact (non-tty artifacts
are rejected and consume the transfer); restored sessions are ephemeral unbound
(`sandbox:null`) and reject `close {save:true}`; invalid import artifacts consume the
transfer; sessions/transfers non-durable. `.dinoesnap` files/artifacts are unauthenticated trusted-local
blobs (SHA-256 integrity, not authentication). `seed` accepts `bigint`, safe integer
`number`, or decimal/`0x` string within u64. The MCP server CLI (`dinoe mcp`) supports
legacy MCP `2025-11-25`/`2025-06-18` and modern `2026-07-28` over newline-delimited stdio
with a 32 MiB message cap and no host-path tools (17 tools including `image_ls`,
session and chunked snapshot transfer tools). Cache reads are read-only and never pull;
MCP missing/corrupt cache errors hide store paths.
