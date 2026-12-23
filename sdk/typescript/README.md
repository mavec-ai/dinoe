# `@mavec/dinoe` — TypeScript SDK

Typed, zero-runtime-dependency engine SDK over Dinoe WASM (ABI version 4). The engine is
compiled to `wasm32-unknown-unknown` with no imports and embedded into the package at build
time; the same code path is tested in Bun against real AArch64 Linux ELF fixtures.

> M3d scope (SDK/engine 0.9.0, WASM ABI v4): deterministic virtual timers
> (`timerfd_create`/`timerfd_settime`/`timerfd_gettime`, POSIX
> `timer_create`/`timer_settime`/`timer_gettime`/`timer_getoverrun`/`timer_delete`,
> `getitimer`/`setitimer`, process/thread CPU clocks) and blocking signal-interruptible
> `nanosleep`/`clock_nanosleep` with snapshot v8; snapshot v8 rejects v7 and earlier. AArch64
> Linux ELF64 guests (static
> `ET_EXEC`, PIE/`ET_DYN`, dynamic musl binaries with a preloaded `PT_INTERP`, and `#!`
> scripts), guest processes and threads via `clone`/`fork`/`execve`/`wait4`/`exit`/
> `exit_group`, blocking pipes, `futex`, `eventfd2`, `epoll_create1`/`epoll_ctl`/
> `epoll_pwait`/`epoll_pwait2`, `ppoll`, thread-aware POSIX signals with AArch64
> `rt_sigframe`/`rt_sigreturn`, a deterministic round-robin scheduler with `Deadlock`
> detection, FP/NEON/LSE execution, preloaded files/dirs/symlinks with optional modes,
> configurable initial credentials (`.uid()`/`.gid()`/`.groups()`/`Sandbox.run` options),
> enforced DAC permissions with per-thread Linux credentials, setuid/setgid guest exec
> (transactional credential commit, `AT_SECURE` auxv), file-backed private `mmap`,
> inode-based filesystem metadata and hard links, `FilesystemImage` export/preload/
> `addFile`/`addDir` explicit modes/`applyOciLayer` (v2 format, v1 decode compatible, raw
> tar/gzip/zstd OCI layers with whiteouts/metadata/hardlinks) and a host-side
> `LocalSandboxStore` (`@mavec/dinoe/control`) for daemonless named sandboxes sharing the
> CLI store manifest format 2 (create/exec/snap/fork/snapshots/ls/rm) with local OCI image
> layout import (`ociLayout`/`ociRef`, mutually exclusive with `rootfs`), persisted
> `uid`/`gid`/`groups`, per-call exec identity overrides and host rootfs mode preservation
> (including the root directory mode; explicit dirs leave existing metadata untouched).
> The CLI also ships a dual-era MCP stdio server (`dinoe mcp`). Registry/network OCI pull,
> OCI runtime config application, networking/sockets, capability sets/user namespaces and
> guest host-filesystem access are not implemented (see repository README and design doc
> §16; root capabilities use the documented simplified model).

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

`FilesystemImage` (browser-safe) encodes guest files/dirs/symlinks for
`sandbox.filesystemImage()` and builder preloading. The encoded v2 image carries inode
metadata and hard-link groups created by guest syscalls (the TypeScript builder API creates
deterministic default metadata); existing v1 images decode with defaults:

```ts
import { FilesystemImage, Sandbox } from "@mavec/dinoe";

const image = await FilesystemImage.create();
image.addFile("/etc/motd", "hello\n");        // default mode 0644
image.addFile("/bin/tool", toolBytes, 0o755); // explicit mode
image.addDir("/var/empty");                    // default mode 0755
image.addDir("/private", 0o700);               // explicit mode
image.addSymlink("/etc/link", "motd");
const bytes = image.toBytes();          // validated DINOEFS v2 image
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
  rootfs: "./rootfs",                 // optional host rootfs (bounded, regular files only; modes preserved)
  files: { "/etc/msg": "hello" },     // or inline UTF-8/base64 extra files
  dirs: ["/var/empty"],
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
  symlinks: { "/etc/alias": "motd" },
});
```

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

The SDK targets `DINOE_WASM_ABI_VERSION = 4`. The raw exports in `crates/dinoe-wasm` are
documented at the top of `crates/dinoe-wasm/src/lib.rs`; the TS wrapper is the supported
interface. Handle lifecycle: `create()`/`FilesystemImage.create()` allocate handles;
`close()` is idempotent; using a closed sandbox/image throws `DinoeError`. `replaceStdin`,
`fork`, and `filesystemImage` after close also throw. ABI v2 added filesystem-image handles,
sandbox filesystem set/export, `programName`/`env`/`seed`/`maxOutputBytes` builder controls,
and filesystem-image validation; ABI v3 added
`dinoe_fsimage_apply_oci_layer`; ABI v4 adds additive credential and explicit-mode exports
(`dinoe_sandbox_set_uid`, `set_gid`, `add_group`, `add_file_with_mode`,
`add_dir_with_mode`, `dinoe_fsimage_add_file_with_mode`, `add_dir_with_mode`), with all
existing symbols preserved and zero imports. ABI v4 is unchanged by M3d (timers work through
the existing engine/syscall surface; `DEFAULT_LIMITS` now also exposes `maxTimerfds: 64` and
`maxPosixTimers: 64`). Virtual wall time advances only when all guest tasks block (or an
already-due timer/sleep is armed); CPU clocks advance 1 ns per retired guest instruction;
wall timers do not fire during guest busy-loops. See design §16 for the complete M3d timer
semantics and documented deviations.

## Limits

See the repository README (`Security model`, `Known gaps and deviations`) and
`docs/superpowers/specs/2026-12-23-dinoe-design.md` §16. Defaults: 64 MiB guest pages
across all address spaces, 4 MiB captured stdout+stderr, 16 MiB filesystem, 8 MiB per file,
4,096 filesystem entries, 64 guest processes, 256 live threads, 64 live pipes (64 KiB
buffer each), 64 eventfd objects, 64 epoll instances (1024 interests each), 64 timerfd
objects, 64 POSIX timers per process, and 10,000,000 steps per `run()` call. `FilesystemImage` blobs are capped at 64 MiB and validated with the
same filesystem limits; `LocalSandboxStore` rootfs collection enforces those limits,
regular-file-only entries, a 256-level depth cap, and 4096-byte guest path/target lengths.
OCI `applyOciLayer` bounds blobs at 64 MiB and decompressed tars at 64 MiB with a 32 MiB
zstd window; layout import bounds JSON documents to 4 MiB, nested indexes to depth 8,
index descriptors to 4,096, cumulative JSON metadata to 64 MiB, and validates each layer
against the default filesystem limits. OCI import is local-layout/filesystem-only (no
registry pull, runtime config or xattrs; layer modes/owners are enforced by M3c DAC; `/tmp`
baseline and other deviations are documented in repository README and design doc §14–§16).
At most 64 supplementary groups are accepted; modes must be `<= 07777`.
SDK `maxSteps`/`maxOutputBytes` are `u32`-bounded; the MCP server additionally caps
model-supplied `maxSteps` at 10,000,000 and `maxOutputBytes` at 16 MiB. `seed` accepts `bigint`, safe integer
`number`, or decimal/`0x` string within u64. The MCP server CLI (`dinoe mcp`) supports
legacy MCP `2025-11-25`/`2025-06-18` and modern `2026-07-28` over newline-delimited stdio
with a 32 MiB message cap and no host-path tools.
