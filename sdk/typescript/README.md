# `@mavec/dinoe` — TypeScript SDK

Typed, zero-runtime-dependency engine SDK over Dinoe WASM (ABI version 5). The engine is
compiled to `wasm32-unknown-unknown` with no imports and embedded into the package at build
time; the same code path is tested in Bun against real AArch64 Linux ELF fixtures.

> M3h1 scope (SDK/engine 0.13.0, WASM ABI v5): **deterministic AF_UNIX sockets/local
> IPC in the guest engine** (stream/datagram/seqpacket, `socketpair`, pathname/abstract/
> autobind addresses, listen/accept/connect, bounded queues/backlogs, poll/epoll readiness,
> blocking/signal wakeups, shutdown/SIGPIPE, `SO_PEERCRED`/options, snapshot v11 validation).
> Everything is in-kernel and host-free: guests still have no network and never touch host
> sockets, paths or files; the main WASM module stays no-import with snapshot v11, WASM ABI
> 5 and **128 syscalls**; `DINOEFS` stays v3, manifest format 2. M3g's host-side,
> policy-gated OCI registry pull remains available through
> `LocalSandboxStore.create({ ociImage, registryPolicy })` (explicit `allowedHosts`,
> HTTPS/opt-in loopback HTTP, anonymous Bearer token exchange, bounded manual redirects
> with cross-origin Authorization stripping, digest/size/Content-Type checks, shared
> bounded importer). It builds on M3f deterministic shared/write-back mappings
> (`MAP_SHARED`, `msync`), M3e synthetic read-only `/proc` and character device nodes
> (`/dev/{null,zero,full,random,urandom,tty}`, `mknodat`, `DINOEFS` v3, additive WASM ABI 5
> exports), M3d deterministic timers, M3c DAC/credentials/setuid, M3b local OCI layout
> import and M3a inode metadata:
> AArch64 Linux ELF64 guests (static `ET_EXEC`, PIE/`ET_DYN`, dynamic musl binaries with a
> preloaded `PT_INTERP`, `#!` scripts), guest processes/threads via
> `clone`/`fork`/`execve`/`wait4`/`exit`/`exit_group`, blocking pipes, `futex`,
> `eventfd2`, `epoll`, `ppoll`, timing/timers and signal-interruptible sleeps, thread-aware
> POSIX signals with AArch64 `rt_sigframe`/`rt_sigreturn`, deterministic round-robin
> scheduling with `Deadlock` detection, FP/NEON/LSE execution, preloaded files/dirs/
> devices/symlinks with optional modes, configurable initial credentials
> (`.uid()`/`.gid()`/`.groups()`/`Sandbox.run` options), enforced DAC with per-thread
> Linux credentials, setuid/setgid guest exec, private and shared file-backed/`/dev/zero`
> `mmap`, and a host-side `LocalSandboxStore` (`@mavec/dinoe/control`) sharing the CLI store
> manifest format 2 and v3 filesystem images with local OCI layout import, host-side
> registry pull, persisted identity, per-call overrides and host rootfs mode/device
> preservation. Private registry credentials/auth, OCI runtime config application, guest
> network access (`AF_INET`/`AF_INET6`; host-mediated TCP/UDP is M3h2), block/FIFO nodes and
> socket nodes in filesystem images, the full Linux `/proc` schema (including
> `/proc/net/unix`), capability sets/user namespaces and guest host-filesystem access are
> not implemented (see repository README and design doc §17–§20; root capabilities use the
> simplified model).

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
// result.status: "exited" | "step_limit" | "fault" | "deadlock"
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
clock, RNG state and limits. `replaceStdin()` rewinds the branch's input stream.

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

`ociImage`/`registryPolicy` are mutually exclusive with `rootfs`/`ociLayout`/`ociRef`;
`ociImage` requires `registryPolicy` with an explicit exact `allowedHosts` list (an empty
list denies every host). Every
registry, token-realm and redirect host must be allowed; proxies, automatic redirects,
custom CAs and TLS bypasses are not used. Loopback HTTP permission
(`allowInsecureLoopbackHttp`) is separate from selecting HTTP for an initial loopback
registry endpoint (`loopbackHttpEndpoint: true`, requires the permission; otherwise HTTPS
is used while HTTP loopback token realms/redirects remain permitted). Only anonymous Bearer
challenge exchange is supported (no private registry credentials). Pull runs entirely on the host; the WASM guest
still has no network path and MCP tools do not accept image references or host paths.

`LocalSandboxStore` persists guest filesystem writes after every terminal guest outcome
(`exited`, `step_limit`, `deadlock`, `fault`); host/config errors leave the stored image
unchanged. Each `exec` boots a fresh deterministic guest machine from the stored image; the
manifest seed (or per-call `seed`) is used for that run. `snap`/`fork` are filesystem
checkpoints (snapshots are not copied by `fork`), matching the CLI/MCP semantics in the
repository design §12. Host filesystem access lives only in this control module; the main
`@mavec/dinoe` entry remains browser-safe.

### Errors vs guest outcomes

- Configuration/build/FFI failures throw `DinoeError` (for example no program, invalid ELF,
  NUL in an argument, closed handle, invalid `maxSteps`). `.maxSteps()` and `.arg()` validate
  synchronously; `.create()` and `.run()` reject/throw asynchronously where applicable.
- Guest exits, faults, step-limit stops and deterministic deadlocks are **data** in
  `RunResult`, not exceptions. A fault carries a Linux-like `signal` (SIGILL=4, SIGTRAP=5,
  SIGBUS=7, SIGSEGV=11), `pc`, and optional `address`. `status: "deadlock"` means every live
  guest task is blocked with no possible wakeup or pending deliverable signal; `exitCode` is
  `null` and `fault` is absent.

### Runtime compatibility

The main `@mavec/dinoe` entry uses only `WebAssembly`, `atob`, `Uint8Array`, `TextEncoder`,
and `TextDecoder` (no Node filesystem or process APIs). The generated engine is embedded as
base64, so no bundler-specific wasm loader is required. `@mavec/dinoe/control` is a separate
Bun/Node export using `node:fs/promises`, `node:path` and `node:crypto` (SHA-256); it never
runs in a browser. The build script, tests, and examples use Bun.

## Engine ABI

The SDK targets `DINOE_WASM_ABI_VERSION = 5`. The raw exports in `crates/dinoe-wasm` are
documented at the top of `crates/dinoe-wasm/src/lib.rs`; the TS wrapper is the supported
interface. Handle lifecycle: `create()`/`FilesystemImage.create()` allocate handles;
`close()` is idempotent; using a closed sandbox/image throws `DinoeError`. `replaceStdin`,
`fork`, and `filesystemImage` after close also throw. ABI v2 added filesystem-image handles,
sandbox filesystem set/export, `programName`/`env`/`seed`/`maxOutputBytes` builder controls,
and filesystem-image validation; ABI v3 added
`dinoe_fsimage_apply_oci_layer`; ABI v4 added additive credential and explicit-mode exports
(`dinoe_sandbox_set_uid`, `set_gid`, `add_group`, `add_file_with_mode`,
`add_dir_with_mode`, `dinoe_fsimage_add_file_with_mode`, `add_dir_with_mode`); ABI v5 adds
`dinoe_sandbox_add_char_device`, `dinoe_sandbox_add_char_device_with_mode`,
`dinoe_fsimage_add_char_device`, `dinoe_fsimage_add_char_device_with_mode`,
`dinoe_fsimage_new_empty` and `dinoe_fsimage_add_default_devices`, with all existing
symbols preserved and zero imports. Builder/import paths create an empty image, add
rootfs/OCI/extras first, then call `addDefaultDevices()` so explicit entries (including
rootfs `/dev/fd`-style symlinks or a preloaded `/dev/null`) win over defaults;
`FilesystemImage.create()` includes defaults, while `FilesystemImage.createEmpty()` omits
them. M3e snapshot v9 (superseded by M3f snapshot v10) serialized process exec/argv/
comm/VM-region metadata, char-device/proc descriptors and VFS device inodes; M3f snapshot
v10 added shared page metadata/backings, `VmRegion.shared`/backing file inode,
`Kernel.next_anon_shared_id` and `Kernel.fs_generation` with strict shared/detached/
inode-layout validation; M3g added host-side registry pulls without changing snapshot v10;
M3h1 snapshot v11 adds the AF_UNIX socket table/queues/bindings/blocked-wait pins with
strict reference/peer/queue/address/credential validation and 128 syscalls. `DINOEFS` v3
(v1/v2 decode), manifest format 2 and WASM ABI 5 are unchanged.
`DEFAULT_LIMITS` adds `maxSockets: 64` (plus stream 64 KiB/packet 32 KiB/queue bounds) and
keeps `maxTimerfds: 64` and `maxPosixTimers: 64`. Virtual wall time advances only when all guest
tasks block (or an already-due timer/sleep is armed); CPU clocks advance 1 ns per retired
guest instruction; wall timers do not fire during guest busy-loops. `/proc` is synthetic
read-only (no persisted mutable files; hidden preloaded content is shadowed and never
executable through `execve`/shebang paths); device nodes
are virtual with verified null/zero/full/random/urandom/tty behavior, ENXIO for unknown/tty
opens, private-only and shared `/dev/zero` mmap and `ENOTTY` ioctl. Shared file/anonymous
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
Tag pulls are mutable; digest references or `requireDigest` pin content. Guest
`AF_INET`/`AF_INET6` networking remains M3h2 (local `AF_UNIX` IPC is M3h1; see design
§17–§20), and `docs/research/2026-12-24-m3f-shared-writeback-mappings.md`,
`docs/research/2026-12-24-m3g-registry-oci-pull.md` and
`docs/research/2026-12-24-m3h1-unix-sockets-ipc.md` for complete semantics and deviations.

## Limits

See the repository README (`Security model`, `Known gaps and deviations`) and
`docs/superpowers/specs/2026-12-23-dinoe-design.md` §17–§20. Defaults: 64 MiB guest pages
across all address spaces, 4 MiB captured stdout+stderr, 16 MiB filesystem, 8 MiB per file,
4,096 filesystem entries, 64 guest processes, 256 live threads, 64 live pipes (64 KiB
buffer each), 64 eventfd objects, 64 epoll instances (1024 interests each), 64 timerfd
objects, 64 POSIX timers per process, 16,384 tracked VM regions per process, 64 live
AF_UNIX sockets (with 64 KiB stream buffers, 32 KiB max packet, 32-packet/64 KiB packet
queues and backlog cap 127 (+1)), and 10,000,000 steps per `run()` call.
`FilesystemImage` blobs are capped at 64 MiB and validated with the
same filesystem limits; `LocalSandboxStore` rootfs collection enforces those limits,
regular-file/dir/symlink/char-device entries (block/FIFO/socket nodes rejected), a 256-level depth
cap, and 4096-byte guest path/target lengths.
OCI `applyOciLayer` bounds blobs at 64 MiB and decompressed tars at 64 MiB with a 32 MiB
zstd window; layout import bounds JSON documents to 4 MiB, nested indexes to depth 8,
index descriptors to 4,096, cumulative JSON metadata to 64 MiB, and validates each layer
against the default filesystem limits. Host registry pulls add: reference <= 1024 bytes,
repository <= 255, tag <= 128, host <= 253/label <= 63, allowed hosts <= 64, URL <= 2048
bytes, redirects <= 5, Bearer acquisitions <= 2, token <= 16 KiB, token response <= 64 KiB,
challenge <= 8 KiB, response headers <= 64 KiB (Rust `ureq` enforces this while reading;
the TS host `fetch` implementation measures UTF-8 header bytes and rejects/cancels after
the host runtime receives headers, subject to the platform fetch header limit), sanitized
error text and a 60 s request timeout, plus the same layout metadata/layer bounds and final
filesystem validation.
Both sources cap manifests at 256 layers and 256 MiB cumulative declared layer blob size.
Neither layout nor registry import applies OCI runtime config or xattrs (layer modes/owners
are enforced by M3c DAC; OCI character-device entries are accepted with zero size and
12/20-bit bounds; `/tmp` baseline and other deviations are documented in repository README
and design doc §14–§20). Runtime socket nodes are never encoded in `DINOEFS` (export fails
explicitly), and snapshot v11 rejects v10 and earlier.
At most 64 supplementary groups are accepted; modes must be `<= 07777`.
SDK `maxSteps`/`maxOutputBytes` are `u32`-bounded; the MCP server additionally caps
model-supplied `maxSteps` at 10,000,000 and `maxOutputBytes` at 16 MiB. `seed` accepts `bigint`, safe integer
`number`, or decimal/`0x` string within u64. The MCP server CLI (`dinoe mcp`) supports
legacy MCP `2025-11-25`/`2025-06-18` and modern `2026-07-28` over newline-delimited stdio
with a 32 MiB message cap and no host-path tools.
