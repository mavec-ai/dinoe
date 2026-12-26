# Dinoe

**A portable Linux ABI sandbox engine in Rust — gVisor-style, Apache-2.0, WebAssembly-first.**

Dinoe runs a real AArch64 Linux ELF inside a user-space kernel and CPU interpreter, with no
guest Linux kernel, no hypervisor, no daemon, and no account. The engine is plain Rust data
all the way down, so `fork()` and `snapshot()`/`restore()` are exact, and the whole thing
compiles to a **no-import WebAssembly module** for Bun, Node, and browsers.

> **Status: M4b1 (0.21.0) — read-only cached template access across CLI, MCP and TypeScript plus a shared 500M-step template budget.**
> CLI `dinoe create NAME --image REF` creates a named sandbox from a validated
> cached image (local cache only, never pulls) with existing `--file`/`--dir`/
> `--device`/`--symlink` overlays; MCP adds read-only `image_ls` (sorted
> validated cache listing) and optional `sandbox_create {image}` with inline
> overlays (**17 tools total**); `@mavec/dinoe/control` adds read-only
> `LocalImageCache` (`list`/`info`/`get`) and
> `LocalSandboxStore.create({image})` over the shared cache layout. CLI, MCP
> and TypeScript store execution share a bounded **500,000,000**-step template
> budget (`dinoe_control::TEMPLATE_DEFAULT_STEP_LIMIT`, MCP `MAX_TOOL_STEPS`,
> TypeScript `TEMPLATE_DEFAULT_MAX_STEPS`); core/SDK defaults remain
> **10,000,000**, and explicit smaller budgets still stop deterministically.
> Cache consumers are read-only and never touch the network: only host-side
> provisioning via `dinoe pull` writes the cache (`images/refs.json`,
> manifest/index format 1, canonical `DINOEFS` v3 blobs); `image rm` and
> best-effort prune remove entries. Cache state is trusted-local content-addressed
> data (SHA-256 integrity, not authentication). Existing M4a3 live `.dinoesnap`
> artifacts remain: format **1** wrapping core snapshot **v17**, WASM **ABI 11**
> (**0 imports, 82 exports** = 79 functions + memory + 2 globals), six bounded
> chunked MCP snapshot tools (512 KiB raw chunks, at most 4 active transfers and
> 4 live sessions), typed CLI `snapshot export|inspect|import|fork|restore`, and
> TS `Sandbox#snapshot()`/`Sandbox.restore()`. M4a2 bounded template defaults,
> deterministic PTY/devpts/termios subset, host-attached sessions and durable
> CLI `shell` remain; **131** AArch64 syscalls, sandbox manifest 2 and image
> manifest/index 1 are unchanged. Workspace/SDK **0.21.0**. M4b1 is delivered:
> branch `m4b1-template-access` (tip `da6e23f`) merged to `main` as merge commit
> `f7924451a6e39835e7e3b859aeee2d229b5c69db`; clean-tree raw evidence
> `bench/results/raw/m4b1_template_access.json` (raw `git_head 55f221c`,
> evidence commit `54e4a24`, `2026-12-26T12:42:26Z`, `git_dirty:false`, all 10
> checks true), measured docs `8041c4a`, review docs `2439b45`/`da6e23f`, full
> local gate matrix PASS (see **Verified locally**) and reviews closed (fresh
> read-only reviews A/B, final whole-branch review Ready to merge, scoped
> re-review PASS). GitHub Actions delivery run `51954091632`
> (https://github.com/mavec-ai/dinoe/actions/runs/51954091632) succeeded on
> `f792445` across `msrv`, `rust-and-sdk`, `dependency-policy`, `miri`
> x86_64+aarch64 and `fuzz-smoke`; docs-only follow-up CI verified green before
> final delivery. Historical measured M4a3
> evidence remains `bench/results/raw/m4a3_live_snapshot.json`
> (`1a17531`, evidence commit `d882029`, 0.20.0, `2026-12-26T03:45:21Z`, all 8
> checks true); reviews closed (fresh A/B, final whole-branch, scoped re-review
> PASS on `a1ae6ce..9652421`); branch merged to `main` as `dd26410` (branch tip
> `0884cfe`) and GitHub Actions delivery run `51933113775`
> (https://github.com/mavec-ai/dinoe/actions/runs/51933113775) succeeded across
> `msrv`, `rust-and-sdk`, `dependency-policy`, `miri` x86_64+aarch64 and
> `fuzz-smoke`. Prior measured M4a2 evidence remains
> `bench/results/raw/m4a2_templates.json` (`7f7da54`, 0.19.0) and
> `docs/research/2026-12-26-m4a2-templates-pty-sessions.md`. M4b1 research/plan:
> `docs/research/2026-12-26-m4b1-cached-template-access.md`,
> `docs/superpowers/plans/2026-12-26-m4b1-cached-template-access.md`; spec §32.
>
> **Not yet implemented (future):** authenticated `.dinoesnap` envelopes
> (HMAC/signatures/key management) and snapshots containing live host-mediated
> network state; MCP/TS cache writes or image pulling (M4b1 cache access is
> read-only; provisioning remains host-side CLI `dinoe pull`); online guest
> package installation (`apk add` still reaches unsupported `mount`/`umount2`
> 39/40, no guest DNS, hostname allowlist, TLS/SNI gateway or ambient proxy),
> x86-64, raw/ICMP sockets, UDP `listen`/`accept`/`accept4`, proxy/environment
> network configuration, capability sets/user namespaces/ACLs/xattrs,
> block/FIFO/socket nodes in filesystem images, the full Linux `/proc` schema,
> private registry credentials/auth, KVM/HVF, hosted/remote backends, and OCI
> runtime config (`Entrypoint`/`Cmd`/`Env`/`WorkingDir`/`User`, still ignored).
> PTY job-control stop/continue state, packet mode, non-N_TTY line disciplines
> and realistic terminal timing are not modelled; MCP sessions and snapshot
> transfers are in-memory/non-durable; see
> `docs/superpowers/specs/2026-12-23-dinoe-design.md` §32 and the deviations
> section below.
>
> **Performance (Phase 1, 2026-12-25):** profile-driven safe-Rust interpreter and
> memory optimizations cut native CPU/memory/syscall/filesystem workloads 17–28×
> (`bench_cpu` 1,537.143 → 54.788 ms, `bench_mem` 920.941 → 50.582 ms,
> `bench_sys` 110.943 → 6.361 ms, `bench_fs` 244.602 → 10.425 ms; 146.0 M guest
> steps/s; `bench_fork` 8.525 → 6.375 ms) and refreshed WASM/Bun to 65.642 ms
> `bench_cpu`; Dinoe now beats nixvm's software runner on canonical workloads
> and the three representative BusyBox shell tasks (nixvm is 1.23× faster on the
> rootfs startup baseline). Native/JIT engines (gVisor/unkernel/Linux) still
> lead on compute, and Dinoe was not changed to a JIT. Evidence:
> `docs/research/2026-12-25-phase1-performance-optimization.md` and
> `bench/results/summary.md`.

## Quick start

Requirements: Rust (pinned toolchain in `rust-toolchain.toml`; MSRV 1.87), optionally
[zig](https://ziglang.org) 0.17 only if you want to rebuild guest fixtures, and
[Bun](https://bun.sh) 1.3 for the TypeScript SDK tests. Prebuilt guest fixtures are committed.
Security guardrail tooling is optional for normal development but required for the full gates:
cargo-deny 0.22.3, cargo-fuzz 0.13.2, and rustup nightly-2026-07-02 with Miri (see
`docs/security/README.md`).

```sh
# Native CLI
cargo build --release -p dinoe-cli
./target/release/dinoe run guest/fixtures/hello.elf
# hello from dinoe

# A fuller ABI demo: args, env, preloaded file, stdin, files, mmap, brk, clock, RNG, faults
./target/release/dinoe run guest/fixtures/abi.elf \
  --file /etc/motd=LICENSE --env DINOE_TEST=yes --stdin abcde -- arg1
```

To run a real dynamically linked userland, point `--rootfs` at a host directory containing
your AArch64 musl rootfs (at minimum the program, `lib/ld-musl-aarch64.so.1`, and any
`/lib/libc.so` symlink your binaries expect):

```sh
# Example: Alpine BusyBox from a local rootfs directory (AArch64 busybox + musl)
./target/release/dinoe run --rootfs ./rootfs ./rootfs/bin/busybox -- ls -la /
./target/release/dinoe run --rootfs ./rootfs ./rootfs/bin/ls -- -la /etc
./target/release/dinoe run --rootfs ./rootfs ./rootfs/bin/busybox -- sh -c 'echo hi | tr a-z A-Z; ls /'
```

`--rootfs` copies files, directories, symlinks and character devices (regular-file/char-node
entries) from the host directory into the guest's private in-memory filesystem before
execution; no host path remains reachable from the guest.
When the program path is inside the rootfs, its guest path becomes `argv[0]` (so a symlink
like `bin/ls -> busybox` selects the `${basename(argv[0])}` applet correctly).

Initial guest identity is configurable for fresh runs and named sandboxes; host preloads
keep permission bits while guest `execve` enforces DAC and setuid/setgid rules:

```sh
./target/release/dinoe run --uid 1000 --gid 1000 --group 200 guest/fixtures/cred.elf
./target/release/dinoe --store ./store create demo --oci ./alpine-layout --uid 0 --gid 0
./target/release/dinoe --store ./store exec demo /bin/busybox -- sh -c 'id; touch /etc/x'
```

```sh
# Import a local OCI image layout (linux/arm64) into the named-sandbox store
./target/release/dinoe --store ./store create alpine --oci ./alpine-layout
# Optional: select a top-level org.opencontainers.image.ref.name annotation or digest
./target/release/dinoe --store ./store create alpine --oci ./alpine-layout --oci-ref 3.22
./target/release/dinoe --store ./store exec alpine -- /bin/busybox echo hello-from-alpine
```

```sh
# Pull an OCI image from an explicitly allowlisted registry (Docker Hub example)
./target/release/dinoe --store ./store create alpine-net \
  --oci-image alpine:3.22 \
  --registry-allow registry-1.docker.io \
  --registry-allow auth.docker.io \
  --registry-allow production.cloudfront.docker.com
./target/release/dinoe --store ./store exec alpine-net /bin/busybox -- cat /etc/alpine-release
```


```sh
# Cached-image workflow (M4a1): cache once, then run commands with no --rootfs
./target/release/dinoe doctor --json
./target/release/dinoe --store ./.dinoe pull alpine:3.22.8 \
  --rootfs /path/to/alpine-rootfs          # or --oci ./layout [--oci-ref REF]
./target/release/dinoe --store ./.dinoe image ls --json
./target/release/dinoe --store ./.dinoe run alpine:3.22.8 -- sh -c 'echo ok'
# ok
./target/release/dinoe --store ./.dinoe run --json alpine:3.22.8 -- sh -c 'echo ok'
./target/release/dinoe --store ./.dinoe image rm alpine:3.22.8
```
References canonicalize to OCI names (`alpine:3.22.8` →
`docker.io/library/alpine:3.22.8`); `dinoe doctor --json` is read-only and
reports version/ABI/limits/network/PTY/session/cache health; `--json` runtime
errors emit one typed `{status:"error", error:{kind,message,hint}}` object on
stdout (exit 1). Registry pulls require explicit `--registry-allow` host flags.

```sh
# M4b1 cached template access: cache once (host-side pull), then create/run from the cache
./target/release/dinoe --store ./.dinoe create pybox --image py:3.11 --dir /opt/work
./target/release/dinoe --store ./.dinoe exec pybox /usr/local/bin/python3 -- \
  -S -c 'import sys; print("py-ok", sys.version_info[:2])'
# create/exec and MCP/TS cache readers are read-only; only host-side `dinoe pull`
# writes the cache (`image rm`/best-effort prune removes entries)
# MCP (17 tools): image_ls lists cached refs; sandbox_create accepts optional "image" + inline overlays
# TS: const cache = new LocalImageCache("./.dinoe"); await cache.list()/info(ref)/get(ref)
#     await store.create("pybox", { image: "py:3.11" }); store.exec default maxSteps = 500,000,000
```

```sh
# M4a2 offline pinned template (host-side import; guest runs with no network)
./target/release/dinoe --store ./.dinoe pull py:3.11 --rootfs /path/to/python-alpine-rootfs
./target/release/dinoe --store ./.dinoe run --json py:3.11 -- \
  python3 -S -c 'import sys; print("py-ok", sys.version_info[:2])'
# {"status":"exited","exitCode":0,...}  offline, no DNS/socket flags

# Host-attached terminal (scripted stdin or interactive TTY), durable shell
printf 'hello\nexit\n' | ./target/release/dinoe run --tty guest/fixtures/ptytool.elf -- host
./target/release/dinoe --store ./.dinoe shell mybox   # Ctrl-] detaches; rerun to resume

# Portable live .dinoesnap artifacts (trusted-local/unauthenticated; see CLI warning)
./target/release/dinoe --store ./.dinoe snapshot export mybox mybox.dinoesnap --json
./target/release/dinoe snapshot inspect mybox.dinoesnap --json
./target/release/dinoe --store ./.dinoe snapshot import mybox.dinoesnap mycopy
./target/release/dinoe --store ./.dinoe snapshot fork mybox myfork
printf 'again\nexit\n' | ./target/release/dinoe snapshot restore mybox.dinoesnap
```

```sh
# Named persistent sandboxes (daemonless local directory store)
./target/release/dinoe --store ./store create demo --file /bin/echo=guest/fixtures/echo.elf
./target/release/dinoe --store ./store exec demo /bin/echo --stdin 'hello\n'
./target/release/dinoe --store ./store snap demo clean
./target/release/dinoe --store ./store fork demo copy --snapshot clean
./target/release/dinoe --store ./store ls
./target/release/dinoe --store ./store rm copy
# MCP stdio server for the same store
./target/release/dinoe --store ./store mcp

# TypeScript SDK tests over the real WASM engine
cd sdk/typescript
bun install
bun run build          # builds dinoe-wasm for wasm32-unknown-unknown and embeds it
bun run typecheck
bun test
```

## What works today

- **Engine (`dinoe-core`)** — `Sandbox::builder()` + `run()` / `run_steps()` / `fork()` /
  `snapshot()` / `restore()` / `replace_stdin()`. Builders preload `.file()`, `.dir()`,
  `.char_device()`, `.file_with_mode()`, `.dir_with_mode()`, `.char_device_with_mode()` and
  `.symlink()` entries into the guest root filesystem (new sandboxes/images include the
  standard `/dev` nodes plus `/dev/ptmx` and `/dev/pts`), configure initial credentials with
  `.credentials()`, `.uid()`, `.gid()` and `.groups()` (at most 64 supplementary groups;
  modes `<= 07777`), and attach a host-controlled PTY with `.attach_tty(rows, cols)` plus
  `write_tty`, `read_tty_output`/`drain_tty_output`, `close_tty_input`, `resize_tty` and
  resumable `RunStatus::PtyWait`. A machine owns a task table and per-task address spaces,
  with a deterministic round-robin scheduler (`SCHED_QUANTUM=1024`) and explicit
  `RunStatus::Deadlock` detection; default limits are the bounded template profile
  (`128 MiB` guest pages/filesystem, `32 MiB` max file, `16,384` files, `16` PTYs).
- **Linux ABI (131 syscalls, AArch64 asm-generic numbers)** — `openat`, `close`, `getcwd`,
  `chdir`, `fchdir`, `mkdirat`, `mknodat` (character/regular nodes), `unlinkat`, `renameat`, `renameat2` (`RENAME_NOREPLACE`),
  `symlinkat`, `readlinkat`, `linkat`, `faccessat`, `faccessat2`, `fstat`, `newfstatat`,
  `stat`-layout metadata, `getdents64` on directory fds, `dup`, `dup3`, `fcntl`
  (`F_GETFD`/`F_SETFD`/`F_GETFL`/`F_SETFL`/`F_DUPFD`/`F_DUPFD_CLOEXEC`), `lseek`, `read`,
  `write`, `readv`, `writev`, `ftruncate`, `sendfile`, `utimensat`, `fchmod`, `fchmodat`,
  `fchmodat2`, `fchown`, `fchownat`, `ioctl` (tty/termios/winsize/foreground-pgrp subset on PTY fds; `ENOTTY` otherwise), `exit`, `exit_group`,
  `set_tid_address`,
  `set_robust_list`, `nanosleep`, `clock_gettime`, `clock_getres`, `clock_nanosleep`,
  `gettimeofday`, `uname`, `getpid`, `getppid`, `getuid`, `geteuid`, `getgid`, `getegid`,
  `gettid`, `getresuid`, `getresgid`, `setuid`/`setgid`/`setreuid`/`setregid`/`setresuid`/
  `setresgid`/`setfsuid`/`setfsgid`, `getgroups`, `setgroups`, `getrlimit`, `setrlimit`, `prlimit64`,
  `umask`, `prctl`, `sched_getaffinity`, `sched_yield`, `sigaltstack`, `rt_sigaction`,
  `rt_sigprocmask`, `rt_sigsuspend`, `rt_sigreturn`, `kill`, `tkill`, `tgkill`, `clone`,
  `execve`, `wait4`, `pipe2`, `ppoll`, `setpgid`, `getpgid`, `setsid`, `getsid`, `futex`,
  `eventfd2`, `epoll_create1`, `epoll_ctl`, `epoll_pwait`, `epoll_pwait2`, `timerfd_create`,
  `timerfd_settime`, `timerfd_gettime`, `getitimer`, `setitimer`, `timer_create`,
  `timer_gettime`, `timer_getoverrun`, `timer_settime`, `timer_delete`, `brk`, `mmap`,
  `munmap`, `mprotect`, `msync`, `mlock`, `mlockall`, `madvise`, `membarrier`, `getrandom`,
  `socket`, `socketpair`, `bind`, `listen`, `accept`, `accept4`, `connect`, `getsockname`,
  `getpeername`, `sendto`, `recvfrom`, `setsockopt`, `getsockopt`, `shutdown`, `flock`
  (validated advisory no-op without cross-process exclusion), `statfs` and `fstatfs`
  (deterministic synthetic arm64 `struct statfs` from limits/current image usage).
  Unknown syscalls and known calls returning `-ENOSYS` (for example thread-clone flags) are
  recorded in the unsupported-syscall set. M3e also corrected the AArch64 `fcntl` flag values
  (`O_DIRECTORY=0o40000`, `O_NOFOLLOW=0o100000`, `O_DIRECT=0o200000`,
  `O_LARGEFILE=0o400000`) to match `arch/arm64` rather than asm-generic.
- **Deterministic PTY/devpts/termios** — bounded `Pty` kernel objects (max 16) with
  `/dev/ptmx` + synthetic `/dev/pts/N` char nodes (136:N), `TIOCGPTN`/`TIOCSPTLCK`,
  `TCGETS`/`TCSETS/W/F`, `TIOCGWINSZ/SWINSZ`, `TIOCGPGRP/SPGRP`, `TIOCGSID`,
  `TIOCSCTTY/NOTTY`, `FIONREAD`, canonical/raw line discipline with echo/erase/kill/EOF,
  `ISIG` `SIGINT`/`SIGQUIT`/`SIGTSTP` to foreground pgrp, `OPOST|ONLCR`, bounded 64 KiB
  input/edit/output buffers, blocking `PtyRead`/`PtyWrite` waits, poll/epoll readiness and
  EOF/EIO peer-close semantics. `/dev/pts` mutations are denied; `/dev/tty` opens the
  controlling slave. Snapshot v17 validates PTY refcounts, buffers, ctty, host-terminal
  uniqueness and devpts node correspondence; exported filesystem images strip ephemeral
  devpts nodes.
- **Host-attached sessions and streaming** — core `attach_tty` + host methods and
  resumable `PtyWait`; CLI `run --tty` / `exec --tty` stream terminal bytes with safe
  `rustix` raw-mode host handling, resize detection and scripted line/control staging;
  `dinoe shell NAME` persists exact live sessions across invocations via atomic
  `session.dinoesnap` `.dinoesnap` artifacts (format v1 wrapping snapshot v17; Ctrl-]
  detaches, guest exit commits `fs.dinoefs`, legacy raw v17 sessions remain readable
  and are rewritten as v1 on the next session save—export returns a v1 wrapper without
  modifying the stored file and import accepts only v1 artifacts—corrupt sessions are
  typed `corrupt_store` and reported by `doctor`);
  TS SDK `attachTty`/`tty*` over WASM ABI 11; MCP 17-tool surface includes bounded
  pull-polled `sandbox_session_*` and chunked snapshot tools (1 MiB input, 16 MiB
  output/call, 500M template step budget/call, 4 live sessions, 4 active transfers,
  512 KiB chunks).
- **Live `.dinoesnap` artifacts (M4a3)** — pure `dinoe-artifact` codec: `DINOSNAP`
  header, format 1, canonical compact JSON manifest (64 KiB max), raw core snapshot
  v17 payload (384 MiB max), 32-byte SHA-256 trailer; typed fail-closed validation,
  no host paths/timestamps/OS. CLI `snapshot export|inspect|import|fork|restore`
  (`--json` metadata/results, atomic file writes, `--force` overwrite guard, ephemeral
  restore with `--max-steps`, tty artifacts driven through the host terminal or
  rejected for `--json`); named-store `session.dinoesnap` wrapper with legacy raw v17
  read compatibility (rewrite on next session save) and transactional import/fork; TS `Sandbox#snapshot()` /
  `Sandbox.restore()` plus `SNAPSHOT_ARTIFACT_FORMAT = 1` / `SNAPSHOT_VERSION = 17`
  over WASM ABI 11; MCP chunked export/import/abort tools restoring ephemeral unbound
  sessions from tty-attached artifacts (non-tty imports rejected and consume the
  transfer, reject `save:true`, pending queued input blocks export). Artifacts are
  **unauthenticated trusted-local blobs**: SHA-256 detects corruption only, and live
  host-mediated network state is rejected by core snapshot validation.
- **Guest processes, pipes and signals** — `clone`/fork creates a child process with a
  cloned address space, fd table (pipe refcounts), cwd/umask/heap and signal dispositions;
  `execve` is transactional (failed exec leaves image/fds/RNG/signals/credentials
  untouched), closes `FD_CLOEXEC` fds, resets caught handlers while keeping ignored ones,
  checks execute permission on the program and shebang/`PT_INTERP` interpreters, applies
  executable setuid/setgid bits (scripts' own bits are ignored; interpreter bits are
  honored), copies effective IDs to saved IDs, syncs fsuid/fsgid, reports post-transition
  auxv including `AT_SECURE`, and loads ELF or single-level `#!` scripts bounded by the page
  budget. Zombie processes retain their leader credentials for signal permission checks. `wait4` supports pid/process-group
  selectors, `WNOHANG`, blocking wakeups, status encoding and a 144-byte zeroed `rusage`.
  Pipes are bounded to 64 KiB, block readers/writers, honor `O_NONBLOCK`/`F_SETFL`, atomic
  4096-byte writes, EOF and `EPIPE`+`SIGPIPE`, and maintain exact reader/writer refcounts
  across fork/dup/dup3/F_DUPFD/close/exit/exec. Signals cover default-fatal/ignore
  dispositions, pending/blocked masks, altstack, `SA_NODEFER`, `SA_RESETHAND`,
  `SA_ONSTACK`, AArch64 `rt_sigframe` with FPSIMD state and `rt_sigreturn`, blocked-syscall
  interruption with `-EINTR`, and synchronous CPU faults (`SIGILL`/`SIGTRAP`/`SIGBUS`/
  `SIGSEGV`) delivered to handlers or turned into child zombies. `ppoll` watches up to 1024
  descriptors with virtual-clock deadlines and a temporary signal mask. Deterministic
  `Deadlock` is reported when every live task is blocked with no deliverable signal or
  deadline.
- **Threads, synchronization and event multiplexing** — `clone` creates real threads that
  share the process address space, fd table, cwd/umask, heap and signal actions while owning
  per-thread masks, private pending signals, altstack, TLS (`TPIDR_EL0`), stack pointer and
  `clear_child_tid`. `getpid` returns the TGID and `gettid` returns the TID; thread exit
  removes one task, `exit_group`/fatal signals kill the group, `wait4` reports only dead
  groups, `set_tid_address`/`CLONE_CHILD_CLEARTID` clear and futex-wake the tid word, and
  `execve` from any thread kills siblings and rekeys the caller to TID == TGID. `futex`
  implements WAIT/WAKE, WAIT_BITSET/WAKE_BITSET, REQUEUE and CMP_REQUEUE with relative and
  absolute virtual-clock timeouts, EAGAIN/ETIMEDOUT/EINTR and deterministic TID wake order.
  `eventfd2` implements counter/semaphore descriptors with blocking, nonblocking and
  overflow semantics, exact object refcounts across fork/dup/exec/epoll, and poll readiness.
  `epoll` implements `epoll_create1`, `epoll_ctl` ADD/MOD/DEL, level/edge/one-shot
  notification, round-robin ready delivery, AArch64 16-byte `epoll_event` layout, virtual
  timeouts and temporary signal masks. Signals now distinguish process-directed pending sets
  from thread-directed private pending sets and select a deterministic deliverable thread.
- **Deterministic timers and blocking sleeps** — `timerfd` objects support
  `CLOCK_REALTIME`/`CLOCK_MONOTONIC`/`CLOCK_BOOTTIME`, absolute/relative arming, disarm with
  retained interval, periodic tick accumulation (including missed expirations), blocking
  `read`/`readv` (8-byte count scattered across iovecs), nonblocking `EAGAIN`, `fcntl`,
  noop `lseek`, synthetic `fstat`, and `ppoll`/`epoll` `POLLIN` readiness. POSIX timers are
  per-process, not inherited by `fork`, deleted on `execve` (the timer-ID counter continues
  across exec), validate `sigevent` (`SIGNAL`/`NONE`/`THREAD`/`THREAD_ID`) with Linux error
  ordering and ID consumption, report `SI_TIMER` `siginfo_t` (`si_timerid`, `si_overrun`,
  `si_value`), coalesce one pending signal per timer while tracking overrun and rearming
  periodic timers on signal dequeue, and support `SIGEV_THREAD_ID` private delivery. Interval
  timers (`ITIMER_REAL`→`SIGALRM`, `ITIMER_VIRTUAL`→`SIGVTALRM`, `ITIMER_PROF`→`SIGPROF`)
  use microsecond `itimerval` conversion, pending/rearm semantics, ignored-signal stop and
  preserved state across exec (not inherited by fork). CPU clocks are deterministic: one
  retired guest instruction is 1 ns for `CLOCK_PROCESS_CPUTIME_ID`/`CLOCK_THREAD_CPUTIME_ID`;
  `clock_gettime`/`clock_getres` support clocks 0/1/2/3/7. `nanosleep`/`clock_nanosleep`
  block as scheduler tasks (yielding to sibling threads and snapshotable mid-sleep), wake
  at virtual deadlines, return `EINTR` with remaining time (or `EFAULT` when that write
  faults; `TIMER_ABSTIME` ignores the remaining pointer), leave the pointer untouched on
  success, and accept unknown flag bits except `TIMER_ABSTIME` like the Linux kernel.
- **AArch64 interpreter** — the M0 integer subset (moves, add/sub, logical, bitfields,
  conditional select/compare, multiply/divide, shifts, bit operations, loads/stores, branches,
  `SVC`, `BRK`, hints, TLS `TPIDR_EL0`, `NZCV`) plus M1:
  - **Atomics** — `LDXR`/`LDAXR`/`STXR`/`STLXR` (single and pair W/X), `LDAR`/`STLR`,
    `CAS`/`CASA`/`CASAL`/`CASL`, `LDADD`/`LDCLR`/`LDEOR`/`LDSET`/`LDSMAX`/`LDSMIN`/
    `LDUMAX`/`LDUMIN`/`SWP` and acquire/release aliases; `DMB`/`DSB`/`ISB`/`CLREX`.
    Exclusives use a real per-thread local monitor invalidated by memory mutations,
    `CLREX`, syscalls, scheduler switches, and fork clone clearing; `STXR` reports status 1
    without writing on a stale reservation. Unimplemented `CASP`/CASP-W trap as `SIGILL`.
  - **Scalar FP** — binary32/binary64 add/sub/mul/div, fused multiply-add family (evaluated
    non-fused), compare/select, negate/abs/sqrt/floor, int↔float conversions including the
    FP-register `FCVTZS`/`FCVTZU`/`SCVTF`/`UCVTF` forms, single↔double conversion, FMOV to/from
    general registers and scalar immediates. Unimplemented two-source forms (`FMAX`/`FMIN`/
    `FMAXNM`/`FMINNM`/`FNMUL`) trap as `SIGILL` rather than executing as another operation.
  - **Advanced SIMD (NEON) integer subset** — Q/D/S/H/B loads/stores, literal and pair forms,
    structured `LD1`/`ST1`/`LD2`/`ST2`/`LD3`/`ST3`/`LD4`/`ST4` (single and multiple
    structures, lane forms, `LD1R` replicate, post-index), `MOVI`/`MVNI`/`ORR`/`BIC`/`FMOV`
    immediates, `DUP` (general/element), `INS`/`UMOV`/`SMOV`/`FMOV` lane moves, vector logical
    ops, `EXT`, `CNT`, `UADDLP`/`UADALP`/`SADDLP`/`SADALP`/`ADDV`/`ADDP`, `XTN`/`UZP`/`ZIP`/
    `TRN`, widening shifts/multiplies, vector add/sub/compare, vector shifts, and immediate
    shifts (`SHL`/`SSHR`/`USHR`/`SRSHR`/`URSHR`/`SHRN`/`RSHRN`); unimplemented `U=1`
    variants (`SLI`/`SQSHRUN`/`SQRSHRUN`) trap as `SIGILL`.
  - **System registers** — `TPIDR_EL0`, `NZCV`, `FPCR`, `FPSR`, `DCZID_EL0`, `CTR_EL0`,
    `CLIDR_EL0`. `DCZID_EL0` advertises `DZP=1`, so libc string routines take the ordinary
    vector-store path. Unsupported encodings trap as `SIGILL` rather than mis-executing.
- **Transactional ELF64 loader** — `ET_EXEC` and `ET_DYN` (PIE), `PT_INTERP` loading through
  the guest filesystem, `PT_PHDR`/program-header discovery, W^X enforcement,
  overlap/overflow/bounds checks, page-budget checks before mapping, zeroed BSS, and Linux
  initial stack/auxv (`AT_PHDR`, `AT_PHENT`, `AT_PHNUM`, `AT_PAGESZ`, `AT_BASE`, `AT_ENTRY`,
  `AT_PLATFORM`, `AT_RANDOM`, `AT_EXECFN`, UID/GID, `AT_HWCAP`, `AT_CLKTCK`, `AT_SECURE`).
  Dynamic relocation is performed by the real guest dynamic linker (`ld-musl`), not by the
  kernel. `execve` additionally handles single-level `#!` scripts (optional argument kept
  as one trimmed string).
- **Inode-based in-memory VFS** — files, directories, symlinks and hard links resolved
  entirely inside the tree (40-link expansion limit, `ELOOP` on loops), directory descriptors,
  `getdents64`, `newfstatat`/`fstat`/`lstat` with aarch64 `struct stat` layout and real
  inode/mode/nlink/uid/gid/timestamp fields, `readlinkat`, `symlinkat`, `linkat` (default
  non-following source, `AT_SYMLINK_FOLLOW`, `AT_EMPTY_PATH`, same-inode rename no-op),
  `mkdirat`/`openat` creation mode + `umask`, `fchmod`/`fchmodat`/`fchmodat2`,
  `fchown`/`fchownat`, `utimensat` (`UTIME_NOW`/`UTIME_OMIT`, NULL-path futimens), `unlinkat`,
  `renameat`/`renameat2`, cwd-aware relative paths, and bounded file entry/size/total budgets.
  Every inode stores `mode` (`07777`), `uid`, `gid`, `atime`/`mtime`/`ctime` and a link count;
  writes/truncation/metadata/directory mutations update timestamps per Linux rules.
  **DAC is enforced:** per-thread credentials (`uid/euid/suid/fsuid`,
  `gid/egid/sgid/fsgid`, up to 64 supplementary groups) drive owner/group/supplementary/other
  checks and root capabilities (`euid == 0`); path traversal checks search permission on
  every directory including `.`/`..` and symlink targets. Open/create/truncate/mkdir/unlink/
  rename/link/symlink/chmod/chown/utimensat/access/faccessat/chdir/fchdir/kill/tkill/tgkill
  enforce DAC, sticky directories, setgid inheritance (`mode_strip_sgid` for requested
  setgid files), protected hardlinks, owner/root metadata rules, cross-parent directory-move
  source write checks, and `S_ISUID`/`S_ISGID` clearing on non-root writes/truncates and
  non-directory chowns (directories keep their bits); `open(O_RDONLY|O_TRUNC)` performs the
  write check and truncates writable files; `access` uses real IDs while `AT_EACCESS` uses
  effective/filesystem IDs. File-backed private `mmap` copies the initial contents at map
  time.
- **Deterministic sandbox** — virtual monotonic/realtime clock shared by `ppoll`/`epoll`/
  `futex` deadlines, blocking sleeps, `timerfd`, POSIX timers and interval timers, plus
  deterministic CPU time (1 ns per retired guest instruction). Wall time advances only when
  all tasks are blocked and the scheduler jumps to the earliest wake-capable deadline (or
  when a timer/sleep is armed with an already-due absolute deadline); wall timers do not
  fire during a guest busy-loop, while CPU timers do because CPU time advances per
  instruction. Seeded SplitMix64 guest entropy, in-memory filesystem, captured stdout/stderr,
  and plain serializable state; no host clock, RNG, threads, or filesystem are consulted at
  run time.
- **Synthetic `/proc` and device nodes** — `/proc` is an always-mounted read-only synthetic
  filesystem (it shadows preloaded `/proc`; hidden content is never reachable or mutated).
  Global entries include `version`, `uptime`, `stat`, `cpuinfo`, `meminfo`, `loadavg`,
  `filesystems`, `devices`, `misc`, `cmdline`, `mounts -> self/mounts`, `self`,
  `thread-self` and `/proc/sys/kernel/{ostype,osrelease,hostname,version,pid_max}`.
  Per-process `/proc/<pid>` (and thread `/proc/<pid>/task/<tid>`) entries include read-only
  `cmdline`, `comm`, `status`, `stat` (52 fields), `statm`, `maps`, `environ`, `mounts`,
  `mountinfo`, `limits`, `cgroup`, magic links `exe`/`cwd`/`root`, and dynamic `fd`/`fdinfo`
  directories with numeric symlink files. `self`/magic links resolve across MemFs/procfs;
  `/dev/fd`, `/proc/self/fd/N` reopening/cloning, `chdir`/`getcwd`, lseek/read, getdents,
  stat/DAC and cross-uid inspection policy work. Character devices are first-class MemFs
  inodes (`DeviceId` 12-bit major/20-bit minor, `S_IFCHR` + Linux `st_rdev`, hard links,
  DAC/metadata, `DT_CHR`) with verified null/zero/full/random/urandom/tty semantics
  (bad-pointer rules, `/dev/full` `ENOSPC`, deterministic shared SplitMix64 entropy,
  private `/dev/zero` mmap, poll readiness, `ENXIO` for tty/unknown devices); `mknodat`
  creates char nodes (root-only) and regular files. New images/builder sandboxes seed
  `/dev` defaults; explicit preloads override them. `DINOEFS` v3 carries char-device groups
  (v1/v2 decode preserved); host rootfs and OCI char entries import safely (block/FIFO/
  socket still rejected); CLI/SDK expose `--device`/`charDevice`/`addCharDevice`.
- **Shared and write-back mappings (M3f)** — `MAP_SHARED` regular-file mappings are backed
  by stable MemFs inode ids and write dirty pages back after each CPU/syscall/signal
  boundary; mapping writes are visible to `read(2)` and other mappings without `msync`, and
  file writes/`ftruncate`/`open(O_TRUNC)`/rename/unlink propagate to all aliases
  deterministically. `MAP_SHARED|MAP_ANONYMOUS` and shared `/dev/zero` create fork-shared
  zero objects; private mappings remain isolated copies. `msync` validates flags, alignment
  and VMA gaps like Linux; shared VMAs render `s` in `/proc/<pid>/maps`. Write-back uses
  stable inodes across rename/hard links, clears setuid/setgid with the writer task's
  credentials, never extends files beyond current EOF, and marks last-link-unlinked mappings
  detached while keeping alias data coherent and snapshot-valid. VM regions carry the stable
  backing file inode, so contiguous mappings merge only when their inode matches and a
  recreated path never merges with an older detached VMA. File mappings whose page-aligned
  offset+length overflows return `EOVERFLOW` before touching memory (`MAP_FIXED` failures
  preserve the old mapping). Mapping writes/config require readable fds (writable for shared
  `PROT_WRITE`); `/dev/zero` is the only shared device mapping and other devices return
  `ENODEV`.
- **AF_UNIX sockets and local IPC (M3h1)** — guest-visible stream, datagram and seqpacket
  endpoints plus `socketpair`, created/used only through the deterministic kernel:
  pathname nodes (`S_IFSOCK`, mode/umask/owner, hard links/rename/unlink, stale path after
  close, symlink follow on connect but not bind), per-type abstract namespace and `bind`
  autobind, listen backlog+1 accept queues, nonblocking/blocking connect/accept/read/write,
  partial nonblocking and atomic small blocking stream sends, message-boundary
  datagram/seqpacket queues with `MSG_PEEK`/`MSG_TRUNC`/zero-length packets/readv/writev,
  half-close/peer-close/reset semantics, `EPIPE`+`SIGPIPE`/`MSG_NOSIGNAL`, `ppoll`/epoll
  readiness and wakeups, `SO_PEERCRED` and bounded socket options, shared `O_NONBLOCK`
  across `dup`, `fstat`/`/proc/pid/fd` (`socket:[id]`), and snapshot validation of
  queues/peers/refs/bindings. See "Intentional M3h1 socket deviations and limits" below
  and spec §20.
- **Host-mediated TCP client and network policy (M3h2a)** — `AF_INET`/`AF_INET6`
  `SOCK_STREAM` TCP **client** sockets (`connect`, `getsockname`/`getpeername`, `sendto`/
  `recvfrom`, `read`/`write`/`readv`/`writev`, `shutdown`, socket options, `fcntl`,
  `dup`/`fork(2)`, `fstat`, `/proc/<pid>/fd`, `ppoll`/`epoll`). IPv4-mapped IPv6
  canonicalizes to IPv4 for policy/transport and formats back as mapped; `IPV6_V6ONLY`,
  `TCP_NODELAY`, `SO_RCVTIMEO`/`SO_SNDTIMEO` (virtual deadlines), `SO_ERROR` read-clear,
  nonblocking connect `EINPROGRESS`/`EALREADY`/`EISCONN`, poll/epoll masks, `EPIPE`+
  `SIGPIPE`, 64 KiB send/receive buffers and one outstanding request per operation. The
  explicit default-deny `NetworkPolicy` permits only exact canonical literal IP + port +
  TCP rules (max 64; loopback/private/link-local/metadata only when listed) and rejects
  with `EACCES` before enqueueing any host request; transports independently re-check the
  policy. The kernel never opens sockets, resolves names, reads host paths or performs host
  syscalls: it emits bounded `NetworkRequest` values and consumes validated
  `NetworkCompletion` values. Host pumps: native `dinoe-net` (`NetworkTransport`,
  `NetworkPump`, nonblocking `TcpTransport`, `run_with_network`), CLI
  `dinoe run --net-allow IP:PORT` (repeatable; IPv4 or `[IPv6]:PORT`) and
  `--net-connect-timeout-ms 1..300000` (default 10000), and TypeScript
  `.allowTcp`/`Sandbox.run({ networkTransport })` with `@mavec/dinoe/network`
  `TcpTransport`. Blocking network waits return `RunStatus::NetworkWait`; drivers pump
  completions or expire virtual deadlines. M3h2a introduced the TCP client; M3h2c adds
  listener sockets on the same seam (`socketpair(AF_INET*)` and raw sockets remain
  `EOPNOTSUPP`). Snapshots and host-branch forks reject live network state; named-store
  `exec` and MCP remain network-free/default-deny. See "Intentional M3h2a network
  deviations and limits" below and spec §21.
- **Host-mediated UDP datagram client and unified TCP+UDP policy (M3h2b)** — `AF_INET`/
  `AF_INET6` `SOCK_DGRAM` UDP **client** sockets (`connect`/`sendto`/`send`/`write`/
  `recvfrom`/`recv`/`read`/`readv`/`writev`/`shutdown`, options, `fcntl`, `dup`/`fork(2)`,
  `fstat`/procfs, `ppoll`/`epoll`, blocking/EINTR/`SIGPIPE`), with `NetworkPolicy::
  {Tcp,Udp}` sharing exact canonical literal IP+port rules (combined max 64, default
  deny). The deterministic kernel owns 32-datagram/64 KiB send and receive queues,
  65507/65527-byte payload bounds, zero-length datagrams, `MSG_PEEK`/`MSG_TRUNC`/count0/
  `MSG_WAITALL`/`readv`/`writev` datagram semantics, lazy `UdpOpen` on approved
  `connect`/`sendto`, wildcard ephemeral host binding, peer/policy source filtering, one
  in-flight `UdpOpen`/`UdpSend`/`UdpRecv` per socket plus the shared 4096-request budget,
  virtual `SO_RCVTIMEO`/`SO_SNDTIMEO`, connected `shutdown(RD/WR/RDWR)` poll masks, and
  one-shot async `udp_error` (`SO_ERROR`/POLLERR/next recv/send). Native host support adds
  `UdpTransport` (nonblocking `socket2`/`std::net::UdpSocket`, `IPV6_V6ONLY`, mapped-v4
  destinations on udp6, policy/source double-check, pending send/recv retry, close/drop
  cleanup) and `HostTransport` compositing TCP+UDP by request kind; CLI adds repeatable
  `--net-allow-udp IP:PORT`; TypeScript adds UDP request/completion codec,
  `.allowUdp(host,port)`, `networkUdpAllows`, `DatagramTransport`, `node:dgram`
  `UdpTransport` (bounded persistent message queue/source filter/mapped handling), and
  pumped `Sandbox.run({ networkTransport?, datagramTransport? })` with clear missing-
  transport errors. At M3h2b UDP client only: guest `bind`/`listen`/`accept` returned
  `EOPNOTSUPP` (M3h2d adds `bind`; `listen`/`accept` remain `EOPNOTSUPP`); raw/ICMP/DNS/
  multicast/broadcast/server listeners remain out of scope. See "Intentional M3h2b UDP
  deviations and limits" below and spec §22.
- **Host-mediated TCP server/listener sockets and explicit inbound policy (M3h2c)** —
  `AF_INET`/`AF_INET6` `SOCK_STREAM` `bind`/`listen`/`accept`/`accept4` with exact
  canonical literal local endpoints, default-deny inbound rules
  (`NetworkPolicy::allow_tcp_inbound(ip, port)`, TCP-only inbound direction, combined max
  64 with outbound `--net-allow`/`--net-allow-udp`; wildcard/mapped/port-0 denied
  `EACCES`, no unbound listen auto-bind, IPv6 listeners forced `IPV6_V6ONLY=1` and
  `setsockopt` after bind `EINVAL`). `bind` is a synchronous kernel reservation
  (`EADDRINUSE` for any live guest endpoint regardless of `SO_REUSEADDR`); `listen`
  blocks on `TcpListen` (host bind+listen, `SO_REUSEADDR` passed, backlog clamped to 127,
  capacity `backlog+1` hard 128), one standing `TcpAccept` pre-allocates each child
  socket id, accepted children inherit listener options and reuse the existing Connected
  stream data plane, accept sockaddr copy/cap/fault and timeout/`EINTR` rules follow Linux
  probes, and listener close cancels pending accepts/queued children while delivered
  accepted streams stay usable. Native `TcpTransport`/`HostTransport` implement listener
  setup/nonblocking accept/cleanup; CLI adds repeatable
  `--net-allow-tcp-inbound IP:PORT`; TypeScript adds listener request/completion codec,
  optional `NetworkTransport.listen?/accept?`, `TcpTransport.allowedInbound` with a
  bounded per-listener queue, builder `.allowTcpInbound(host, port)` and static
  `networkTcpInboundAllows`; WASM ABI 8 adds
  `dinoe_sandbox_add_net_allow_tcp_inbound` (0 imports, 72 exports) and snapshot v14
  rejects live listener/accepted state. At M3h2c UDP `bind`/`listen`/`accept` remained
  `EOPNOTSUPP` (M3h2d adds UDP `bind`; `listen`/`accept` remain `EOPNOTSUPP`). See
  "Intentional M3h2c TCP server deviations and limits" below and spec §23.
- **Host-mediated UDP server sockets and explicit inbound UDP policy (M3h2d)** —
  `AF_INET`/`AF_INET6` `SOCK_DGRAM` `bind` to one exact canonical concrete literal local
  endpoint with default-deny `NetworkPolicy::allow_udp_inbound(ip, port)` (combined max
  64 with outbound TCP/UDP and inbound TCP; no DNS/wildcards/mapped/link-local/multicast/
  broadcast/port-0, no direction/protocol cross-authorization). Guest endpoint conflicts
  are synchronous `EADDRINUSE` regardless of `SO_REUSEADDR`; `bind` blocks on host
  `UdpBind` (op 12 / completion tags 21/22) so host `EADDRINUSE`/`EADDRNOTAVAIL` surface
  synchronously, and concrete IPv6 success forces `IPV6_V6ONLY=1` (failed bind preserves
  prior value); `listen`/`accept`/`accept4` remain `EOPNOTSUPP` with `accept4` invalid
  flags `EINVAL`. Inbound-bound sockets receive any valid canonical remote source
  (peer-filtered when connected) and may reply only to outbound-policy destinations or
  bounded FIFO-unique learned peers (kernel 64, native/TS host 128); client sockets keep
  M3h2b source policy and `connect(AF_UNSPEC)` preserves a bound local endpoint/port.
  Native `UdpTransport`/`HostTransport` bind exact endpoints with no reuse and validate
  sources/replies; TS adds `UdpBind` codec, optional `DatagramTransport.bind?`, and
  `UdpTransport.allowedInbound`/bind/learned handling; WASM ABI 11 includes the
  M3h2d `dinoe_sandbox_add_net_allow_udp_inbound`, M4a2 tty exports and M4a3 snapshot/
  restore exports (0 imports, 82 exports = 79 functions); snapshot v17 rejects all live
  UDP/TCP server state and adds deterministic PTY state. See "Intentional M3h2d UDP
  server deviations and limits" below and spec §§24, 30, 31.
- **fork / snapshot / restore** — independent deep-clone branches; versioned (version 17),
  checksummed, consistency- and page-validated snapshot blobs that include tasks, shared
  address spaces, process/thread tables, per-process exec/cmdline/environ/comm metadata,
  `ctty` and tracked VM regions (protected exactly against the address space including
  shared flags), shared-mapping page metadata/backings, per-thread credentials (validated
  group bound), signals and pending timer `siginfo`
  metadata, futex waiters, pipes, eventfds, epoll interests/cursors, timerfd objects/
  refcounts, POSIX/interval timers, CPU time counters and blocked sleep/timerfd states,
  bounded PTY table/termios/winsize/session/buffers/fg-pgrp/EOF markers and PTY
  read/write hosts waits, AF_UNIX socket endpoints/queues/addresses/peer credentials/
  bindings, network sockets/options/policy/counters/request validation including full
  four-kind TCP/UDP policy, UDP queues/open errors/bind-pending/bound/learned-peer state
  and TCP listener/accepted/pending state (v17 rejects any live network state; v16 and
  earlier are rejected), inode/metadata/link-count/device/socket-node filesystem state,
  char-device/PTY/proc-file/socket descriptors and all fd/object refcounts; resumable step
  budgets (`StepLimit`, `PtyWait`). `Sandbox::fork()` returns `Result<Sandbox, Error>`;
  snapshot v17 rejects v16 and earlier.
- **Resource limits** — total guest pages across all address spaces, processes (64 default,
  zombies included until reaped), threads (256 default), live pipes (64 default, 64 KiB
  buffer each), eventfds (64 default), epolls (64 default, 1024 interests each), timerfd
  objects (64 default), POSIX timers per process (64 default), instruction budget,
  stdout+stderr bytes, file and filesystem bytes, filesystem entry count, open fds, iovec
  count, per-call I/O, getrandom chunk, path length, live sockets shared across AF_UNIX and
  AF_INET (64 default: AF_UNIX 64 KiB stream buffers, 32 KiB packet payload and
  32-packet/64 KiB packet queues; AF_INET TCP 64 KiB send/receive buffers; AF_INET UDP
  32-datagram/64 KiB queues per direction with 65507/65527-byte payload limits; one
  in-flight request per operation, at most 4096 pending requests, network policy max 64
  combined TCP+UDP rules).
  W^X and non-mappable page zero.
- **Content-addressed image cache + `dinoe doctor` (M4a1)** — host-side
  `ImageStore` under the existing `--store` root: `images/refs.json`,
  `images/manifests/sha256/<hex>.json`, `images/blobs/sha256/<hex>`. Canonical
  OCI references point at SHA-256-verified manifest/encoded-`FilesystemImage`
  blobs with bounded strict JSON, provenance (`oci-registry`/`oci-layout`/
  `rootfs`, optional logical reference and operator `--license`), no host paths,
  no symlink following, atomic temp+rename/hard-link writes, tag updates with
  pruning, immutable digest-pinned refs, and typed corruption errors. `pull`
  imports local rootfs, local OCI layout, or an explicitly allowlisted registry;
  `image ls|rm` list/remove; `run <cached-image> -- <cmd>` executes without
  `--rootfs` (default `/bin/sh`, fixed guest `PATH` or `--env PATH=...`, no host
  PATH/env leaks, cache never mutated). `doctor [--json]` is read-only and
  reports version/ABI/limits/network-policy/PTY/session capability/cache health,
  validates detached sessions and reports deterministic issues. `--json` runtime errors emit one typed object with
  kind/message/hint. Agent docs: `llms.txt`, `docs/agent-quickstart.md`,
  `skills/dinoe-sandbox/SKILL.md`.
- **Cached template access (M4b1)** — the host-verified content-addressed image cache is
  readable, read-only, from every surface: CLI `create NAME --image REF` (cached base +
  existing `--file`/`--dir`/`--device`/`--symlink` overlays), MCP `image_ls` +
  `sandbox_create({image})` with inline overlays, and TypeScript `LocalImageCache`
  (`list()`/`info()`/`get()`, caller closes `get()`'s `FilesystemImage`) plus
  `LocalSandboxStore.create({image})`. Readers never pull/write/contact the network;
  only host-side provisioning via `dinoe pull` writes the cache (`image rm`/best-effort
  prune removes entries). All readers validate canonical
  references, strict refs/manifests, bounded regular files/symlinks, SHA-256 digests
  and canonical `DINOEFS` v3 blobs; missing/invalid/corrupt errors are typed, with
  MCP/TS safety boundaries (no MCP host-path leaks). CLI/MCP/TS store execution share
  `TEMPLATE_DEFAULT_STEP_LIMIT` / `TEMPLATE_DEFAULT_MAX_STEPS = 500,000,000`
  (`MAX_TOOL_STEPS` in MCP) so cached Python templates run by default; core/SDK
  `DEFAULT_STEP_LIMIT`/`DEFAULT_MAX_STEPS` stay 10,000,000.
- **Named sandbox control plane (`dinoe-control` + `dinoe-mcp`)** — daemonless local store
  at `--store DIR` / `$DINOE_STORE` (default `$XDG_STATE_HOME/dinoe` or
  `$HOME/.local/state/dinoe`). Layout: `sandboxes/<name>/{meta.json, fs.dinoefs,
  snapshots/<snap>.dinoefs}` plus optional detached live-session snapshot
  `session.dinoesnap`; names are lowercase `[a-z0-9][a-z0-9_-]{0,63}`; manifests are
  exact canonical JSON
  `{"format":2,"name":"...","seed":"<u64 decimal>","uid":<u32>,"gid":<u32>,"groups":[<u32>,...]}`
  (format 1 remains readable with default identity 1000/1000/empty; new writes are format 2).
  `fs.dinoefs` is a validated,
  checksummed (`DINOEFS\0`, version 3; versions 1/2 still decode with default metadata) image of
  guest inodes/dirs/symlinks/char-devices with metadata and hard-link groups, bounded by the default limits
  (`max_file_bytes`, `max_fs_bytes`, `max_files`, path/target length).
  `create` builds from a local OCI image layout (`--oci [--oci-ref]`), a validated
  cached image (`--image REF`, cache-only read-only read; conflicts with rootfs/OCI/
  registry flags), bounded host rootfs/files/dirs/char-devices/symlinks, or inline
  extras (`--device`); `exec` resolves a guest ELF
  path inside the image (symlinks followed, argv[0] = lexical guest path), runs a fresh
  deterministic machine, and atomically persists guest filesystem writes for every terminal
  `RunStatus`; `snap`/`fork` checkpoint and clone filesystem images; `ls`/`rm` manage named
  sandboxes. Writes use temp-file/dir + atomic rename; snapshots use exclusive hard-link
  creation. The MCP server exposes seventeen tools: `sandbox_create`/`sandbox_exec`/
  `sandbox_fork`/`sandbox_ls`/`sandbox_rm`/`sandbox_snap`, read-only `image_ls`
  (validated cached-image listing for `sandbox_create {image}`), bounded in-memory
  `sandbox_session_start`/`sandbox_session_send`/`sandbox_session_resize`/
  `sandbox_session_close` (pull-polled PTY sessions), and chunked snapshot
  `sandbox_session_snapshot_start`/`sandbox_snapshot_export_read`/
  `sandbox_snapshot_import_start`/`sandbox_snapshot_import_write`/
  `sandbox_snapshot_import_finish`/`sandbox_snapshot_transfer_abort` (see below) over newline-delimited
  stdio for both legacy MCP clients (`initialize`, versions
  `2025-11-25`/`2025-06-18`) and modern stateless `2026-07-28` clients (`_meta`,
  `server/discover`, `resultType`, `ttlMs`/`cacheScope`). MCP tools never accept host
  paths (cached image references resolve only inside the shared local cache and never
  pull; MCP cache errors expose no store paths);
  `sandbox_create` accepts inline UTF-8/base64 files plus optional cached `image` and
  optional bounded `uid`/`gid`/`groups` (persisted) and pre-validates entry/file/total-byte
  limits before building an image; `sandbox_exec` accepts optional identity overrides and
  caps model-supplied `maxSteps` at the 500,000,000 template budget
  (`MAX_TOOL_STEPS`) and `maxOutputBytes` at 16 MiB. MCP session
  tools cap 4 live sessions, 256 args, 1 MiB decoded input/send and 1 MiB total queued
  input, 16 MiB output/call and 500M template steps/call, stage input one line/control byte per
  guest wait, return base64
  `output`/`pendingInputBytes`/`outputTruncated` plus status (`pty_wait`, `step_limit`,
  `output_limit`, terminal statuses), persist the filesystem on terminal exit or
  `close {save:true}`, discard on plain close, and block conflicting
  `exec`/`snap`/`fork`/duplicate-start while live; overlong canonical >64 KiB input
  closes host input/clears the queue with a typed error so the session cannot wedge,
  and save failures keep sessions live for retry; sessions are non-durable in memory
  (CLI `dinoe shell` is the durable detach/attach path). Host rootfs
  (including the root directory) and `--file` preloads preserve permission bits
  (`mode & 07777`) with deterministic 1000/1000 ownership and timestamps; inline preloads
  without modes stay 0644/0755; explicit `--dir`/`dirs` extras create missing dirs with
  0755 and leave existing directory metadata untouched (CLI/SDK parity).
- **CLI (`dinoe`)** — `run` (byte-accurate stdio, `--file`/`--rootfs`/`--device` preloading
  with host/mode/char-device support, cached-image target resolution with fixed guest PATH
  lookup, env/stdin/seed/limits, base64 JSON reports, shell-style fault exit codes), plus
  global `--store` and `pull`/`image ls|rm`/`doctor`/`create`/`exec`/`shell`/`snapshot`/`snap`/`fork`/`ls`/`rm`/`mcp`
  verbs with typed human/JSON errors and actionable hints. `run --tty`/`exec --tty` stream
  host-attached PTY sessions (scripted stdin is staged one line/control byte per turn;
  interactive stdin uses safe raw-mode handling, polled resize and immediate output);
  `shell` resumes or starts a durable session whose Ctrl-] detach writes
  `session.dinoesnap` (portable `.dinoesnap` format v1 artifact) atomically and whose
  exit commits `fs.dinoefs`.
  `create` supports starting from a validated cached image with `--image REF` (local
  cache only, never pulls; conflicts with rootfs/OCI/registry options, applies existing
  `--file`/`--dir`/`--device`/`--symlink` overlays in order). `create` and `pull` support
  local `--oci [--oci-ref]` layouts and host-side
  `--oci-image`/registry pulls with explicit `--registry-allow HOST[:PORT]` entries (plus
  `--registry-allow-insecure-loopback-http`, `--registry-loopback-http-endpoint` and
  `--registry-require-digest`).
  `--uid`/`--gid`/`--group` configure initial identity for `run` and persist it for
  `create` (and `--device` extras); `exec` accepts optional per-call `--uid`/`--gid`/`--group` overrides. `exec`
  forwards streams and guest exit codes like `run`; mutations are silent in human mode and
  structured with `--json`. `run` accepts repeatable `--net-allow IP:PORT` (outbound
  TCP), `--net-allow-udp IP:PORT` (outbound UDP), `--net-allow-tcp-inbound IP:PORT`
  (inbound TCP listener) and `--net-allow-udp-inbound IP:PORT` (inbound UDP server bind)
  literals (IPv4 or `[IPv6]:PORT`, exact, combined max 64, default deny) and
  `--net-connect-timeout-ms MS` (1..=300000, default 10000), pumping host TCP+UDP through
  `dinoe-net::HostTransport`; named-store `exec` and MCP expose no network policy or
  transport and remain default-deny/network-free.
- **WASM + TypeScript SDK (`@mavec/dinoe`)** — no-import `wasm32-unknown-unknown`
  module (ABI v11, 82 exports: 79 functions + memory + 2 globals; release sizes are
  recorded by the evidence ledger); typed `Sandbox.builder()` with
  `program`/`programName`/`arg`/`env`/`stdin`/`file`/`dir`/`charDevice`/`symlink`/
  `filesystemImage`/`seed`/`maxSteps`/`maxOutputBytes` plus `uid`/`gid`/`groups`, optional
  file/dir/device modes and network `.allowTcp(host, port)`/`.allowUdp(host, port)`/
  `.allowTcpInbound(host, port)`/`.allowUdpInbound(host, port)`; `Sandbox.run()`, `fork()`,
  `replaceStdin()`, `filesystemImage()`, `close()`, low-level `runSteps()`,
  `pendingNetworkRequests()`, `completeNetworkRequest()`, `attachTty(rows?, cols?)` plus
  `ttyWrite`/`ttyRead`/`ttyCloseInput`/`ttyResize`, `snapshot()` and static
  `Sandbox.restore()`, resumable `"pty_wait"` status and async pumped
  `Sandbox.run({ networkTransport?, datagramTransport? })`; browser-safe
  `FilesystemImage` create/load/add/read/encode/validate/`addCharDevice`/`applyOciLayer`
  with optional explicit modes; guest exits, faults, step limits, deadlocks and
  `network_wait` are typed data and configuration errors throw `DinoeError`.
  `@mavec/dinoe/network` provides the Bun/Node `TcpTransport` (outbound + listener
  support), `UdpTransport` (outbound + explicit server `bind` with `allowedInbound`,
  arbitrary-source receive and bounded learned replies), `DatagramTransport`/
  request/completion types and codecs (including `UdpBind` op 12/tags 21-22,
  `TcpListen`/`TcpAccept`, `AddrInUse` code 13, optional
  `NetworkTransport.listen?/accept?`, `DatagramTransport.bind?` and
  `TcpTransport.allowedInbound`/`UdpTransportOptions.allowedInbound`).
  `@mavec/dinoe/control` adds
  `LocalSandboxStore` (Bun/Node host adapter) with `create` (`image` cached reference,
  `rootfs`, `ociLayout`/`ociRef`, or host-side `ociImage` + `registryPolicy` with explicit
  `allowedHosts` and optional `allowInsecureLoopbackHttp`/`requireDigest`, persisted
  `uid`/`gid`/`groups`, optional `devices`)/`exec` (optional overrides, default 500M
  template `maxSteps`)/`snap`/`fork`/`snapshots`/`ls`/`rm` over the same store
  layout/manifest v2 as the Rust CLI and MCP server, preserving host rootfs modes, plus
  read-only `LocalImageCache` (`list`/`info`/`get`, caller closes `FilesystemImage`) and
  exported types/`TEMPLATE_DEFAULT_MAX_STEPS = 500_000_000`.

### Verified locally

- **M4b1 (0.21.0) verified locally (clean tree at `55f221c`, 2026-12-26,
  macOS 27.3.1 arm64 Apple M3):** full local gate matrix PASS — release CLI
  `dinoe 0.21.0` (**6,735,936 bytes**, sha256
  `e86cdcb0d6a4425115bb3c65acbeea16c30b0c6f7b24cfde898fff849130cc5d`); release
  WASM **2,149,076 bytes**, sha256
  `099fb82c9d52bf166d9f35bc6ce350d9881bd3a07941430506bb156f3f222598`, **0
  imports / 82 exports** (79 functions + memory + 2 globals; ABI 11); embedded
  TS `wasm.generated.ts` (2,865,652 bytes, sha256
  `940c290bca1953751855835cd9ebc6b25ab363cb21c470380ddb1906eb73a5e0`) and SDK
  WASM copy match release bytes/sha256. `scripts/check-wasm-abi.py`,
  `scripts/check-unsafe-policy.sh`, `scripts/check-fuzz-sha2-soft.py`
  (1 fingerprint), workspace+fuzz `cargo fmt --check`, native/wasm/fuzz clippy
  `-D warnings`, `cargo +1.87.0 check --workspace --all-targets --locked`
  (MSRV 1.87), `cargo-deny` 0.22.3 root+fuzz (`advisories/bans/licenses/sources
  ok`), `cargo test --workspace --locked` — **643 passed / 0 failed / 0 ignored
  across 85 test-result suites** (1:01.62), Bun 1.3.14 typecheck + `bun test`
  — **115 passed / 0 failed / 11,380 `expect()` calls across 7 files** (2.54 s),
  Python `test_gap_probes` + `test_m4a1_dx` + `test_m4a2` + `test_m4a3` +
  `test_m4b1` — **56 tests OK** (28/8/4/6/10, 0.125 s; standalone validator
  `test_m4b1.py` **10 tests OK**, 0.055 s) all clean; unfiltered Miri
  `cargo +nightly-2026-07-02 miri test --locked -p dinoe-wasm --lib` — **11
  passed / 0 failed / 2 ignored of 13** on host aarch64 (95.97 s) and after
  `miri setup --target x86_64-unknown-linux-gnu` also **11 passed / 0 failed /
  2 ignored of 13** on x86_64-unknown-linux-gnu (95.77 s); `FUZZ_RUNS=16
  ./fuzz/run.sh smoke` — **8/8 targets**, 16 executed units each = **128
  inputs**, no crashes. Clean-tree `bench/results/raw/m4b1_template_access.json`
  (raw `git_head 55f221c`, evidence commit `54e4a24`, `git_dirty:false`,
  `2026-12-26T12:42:26Z`, 15,311 bytes sha256
  `674c269c83971b774bd90ed6e2a01c6cf7d6f28f4e3d862a23e62393823d2e45`, all 10
  checks true, no host-path leaks) records pinned `python:3.11-alpine3.22`
  (`python@sha256:a4fc589b32e824f3f02ed9d7e7be19518aa47e105b80416336af9f202275a489`)
  pulled once via CLI (462.8341 ms), read-only cache unchanged (`refs.json` 146
  bytes, manifest 157 bytes, canonical `DINOEFS` v3 blob 58,782,471 bytes sha256
  `17fe6c00c742eae59ee4b4352ba464ea59be6365d7ad37d547ab01d5358e37d9`, total
  58,782,774 bytes), CLI create base 484.5871 ms / overlay 516.4089 ms / cached
  Python exec 1323.8389 ms; MCP 17 tools, `image_ls` median 0.112 ms, create
  507.15 ms / overlay 431.6421 ms / exec 1323.3244 ms; TS `LocalImageCache.list`
  median 1.2305 ms / `info` 1.055 ms / `get` 493.1577 ms, create 547.8791 ms /
  overlay 569.0733 ms / exec 1974.2762 ms. All surfaces produce byte-identical
  base `fs.dinoefs` (58,782,471 bytes sha256 `17fe6c…e37d9`), identical overlay
  `fs.dinoefs` (58,782,701 bytes sha256
  `56e820fecc4f5000b6e0b640bae7314dccac580d932e2ba705de3f1651274f66`) and
  `py-ok (3, 11)\n` stdout with **55,776,036 steps**, `unsupportedSyscalls:[]`;
  CLI/MCP/TS template budgets 500,000,000 vs TS core default 10,000,000;
  raw missing/invalid rejection messages create no sandbox and expose no store
  paths (corrupt-cache rejection is covered by deterministic CLI/MCP/TS tests,
  not the raw runner). Reviews closed (fresh read-only reviews A/B, final
  whole-branch review Ready to merge, scoped re-review PASS); branch
  `m4b1-template-access` (tip `da6e23f`) merged to `main` as merge commit
  `f7924451a6e39835e7e3b859aeee2d229b5c69db`; measured docs `8041c4a` and review
  docs `2439b45`/`da6e23f`. GitHub Actions delivery run `51954091632`
  (https://github.com/mavec-ai/dinoe/actions/runs/51954091632) succeeded on
  `f792445`: created `2026-12-26T13:25:17Z`, completed `2026-12-26T13:30:32Z`;
  all six jobs green (`msrv` 13:26:32Z, `rust-and-sdk` 13:30:31Z,
  `dependency-policy` 13:25:48Z, `miri (ubuntu-latest)` x86_64 13:26:56Z,
  `miri (ubuntu-24.04-arm)` aarch64 13:27:37Z, `fuzz-smoke` 13:26:46Z);
  docs-only follow-up CI verified green before final delivery. Full details:
  `docs/research/2026-12-26-m4b1-cached-template-access.md`.
- **M4a3 (0.20.0) local verification (clean tree at `1a17531`, 2026-12-26, macOS
  27.3.1 arm64 Apple M3):** `cargo fmt --all --check` and fuzz-workspace fmt clean;
  `scripts/check-unsafe-policy.sh`, `scripts/check-fuzz-sha2-soft.py` (1 fingerprint),
  native/wasm/fuzz clippy `-D warnings`, `cargo-deny` root+fuzz policies and
  `cargo +1.87.0 check --workspace --all-targets --locked` clean. `cargo test
  --workspace --locked` — **639 tests pass / 84 test-result suites (72 test binaries
  + 12 doc-test suites), 0 failed, 0 ignored** (the baseline host-network UDP flake
  did not recur; no reruns). Bun 1.3.14 SDK embed, `typecheck` clean, **110 tests /
  6 files pass** (9,501 `expect()` calls, 2.58 s); Python `test_gap_probes` +
  `test_m4a1_dx` + `test_m4a2` + `test_m4a3` **46 tests pass** (28/8/4/6, 0.072 s,
  including the 6 validator tests). Local aarch64 Miri (`nightly-2026-07-02`,
  `dinoe-wasm --lib`) **11 passed, 0 failed, 2 ignored of 13** (harness 95.97 s;
  heavy 1 MiB success roundtrips ignored under Miri; x86_64 CI Miri passed in delivery
  run `51933113775`); cargo-fuzz smoke **8/8 targets** (`FUZZ_RUNS=16`, 16 executed units each
  = 128, no crash artifacts). Release CLI `dinoe 0.20.0` (**6,735,904 bytes**, sha256
  `efb514f96725321f9a18217ef8d11bb773eeded514a7d72283def4b07a59df1b`); release WASM
  **2,149,076 bytes**, sha256
  `c8a6f04e82a84bd86257bb2117e3ca27f8d9939140ead30ae6c62851c3bf9c24`, **0 imports / 82
  exports** (79 functions + memory + 2 globals; ABI 11); embedded TS
  `wasm.generated.ts` (2,865,652 bytes, sha256
  `11d059b9ba2c7f922ddd6f0dc34f4277052ce84cc1e2ffd1cbf02261ab61488e`) and SDK WASM
  copy match release bytes/sha256. Clean-tree `bench/results/raw/m4a3_live_snapshot.json`
  (`git_head 1a17531`, evidence commit `d882029`, `git_dirty:false`,
  `2026-12-26T03:45:21Z`, all 8 checks true; raw 15,150 bytes sha256
  `411ecf0162c75bdb70b663f8de9136842706c1a2990c0d9bd5d8a3eac079d4cd`) records
  `.dinoesnap` **1,076,257 bytes** sha256
  `71f6c846a7e60202709d2926e911ba35d518c220f5a5d60c7bb3068be5f4f89a` (format 1,
  kind `live-machine`, snapshot v17; 1,076,122 payload + 79 manifest), identical to
  the stored `session.dinoesnap`; CLI export median 18.3007 ms / inspect 6.8761 ms /
  tty restore 6.7756 ms / import 17.6396 ms / fork 24.2445 ms (source unchanged);
  TS restore median 6.4173 ms / snapshot 11.4905 ms byte-equal to the CLI artifact;
  non-tty `echo.elf` artifact 1,060,166 bytes sha256
  `a17fb504a570ef24d171f35903b214aa50a24468971b247835414bd17e23a58c` with
  deterministic 44-step CLI restore (median 6.8197 ms); MCP 16 tools, 3×512 KiB
  chunks for 1,076,257 bytes (import median 8.8235 ms, restored session 0.047 ms)
  plus corrupt/foreign/invalid-transfer rejections; non-tty MCP import rejection
  is covered by the new MCP snapshot regression test. Reviews are closed (fresh
  A/B, final whole-branch, scoped re-review PASS on `a1ae6ce..9652421`); branch
  `m4a3-live-snapshot-artifact` (tip `0884cfe`) merged to `main` as `dd26410`
  and GitHub Actions delivery run `51933113775`
  (https://github.com/mavec-ai/dinoe/actions/runs/51933113775) succeeded in
  2026-12-26T10:18:47Z across `msrv`, `rust-and-sdk`, `dependency-policy`,
  `miri` x86_64+aarch64 and `fuzz-smoke`; this docs follow-up records the run
  and its docs-only CI is verified green before final delivery. Timings are
  single-host measurements. Full details:
  `docs/research/2026-12-26-m4a3-live-snapshot-artifact.md`.
- **M4a2 (0.19.0) local verification (review-hardened commit `7f7da54`):**
  `cargo fmt --all --check` and fuzz-workspace fmt clean; `scripts/check-unsafe-policy.sh`,
  `scripts/check-fuzz-sha2-soft.py`, native/wasm/fuzz clippy `-D warnings`, and
  `cargo-deny` root+fuzz policies clean. `cargo test --workspace --locked` — **619 tests
  pass / 78 test suites, 0 failed, 0 ignored** (583 prior + 36 new M4a2 CPU-SIMD, PTY
  kernel/VFS/poll/blocking/ctty/validation, core host-session/timer, CLI
  `--tty`/`shell`/session recovery, template limits/encoded headroom, WASM ABI 10 and
  MCP session/input/output/bounds tests); `cargo +1.87.0 check --workspace --all-targets
  --locked` clean (MSRV 1.87). Release WASM: **1,652,199 bytes**, sha256
  `86dafa87b13e7605f94f81c6e3b44553a1ce20c7d11d3ff85a2ace2b01ff1977`, **0 imports / 78
  exports** (75 functions + memory + 2 globals; ABI 10). Release CLI `dinoe 0.19.0`
  (6,569,824 bytes, sha256
  `8da60df735b0d43513d32133b0f067ad3ad14781a96c35712b87520074e38212`), smoke
  `hello from dinoe`. Miri `dinoe-wasm --lib` **9/9** (79.57 s); cargo-fuzz smoke **8/8
  targets** (3,473 executed inputs: v17 snapshot seeds, `ptytool.elf` through the sandbox
  target's `/dev/ptmx` mode, and an MCP PTY-session seed). Bun 1.3.14 SDK WASM embed,
  `typecheck` clean, **106 tests / 5 files pass**; Python `test_m4a2.py` +
  `test_gap_probes.py` + `test_m4a1_dx.py` **40 tests pass**; `bench/aggregate.py`
  validates existing raw. Clean-tree `bench/results/raw/m4a2_templates.json`
  (`git_head 7f7da54`, `git_dirty:false`) records offline Python template pull 338.72 ms /
  cached 5-run median 1282.3631 ms (55,781,537 steps, `unsupportedSyscalls: []`) /
  50-line scripted PTY median 2.886 ms / shell detach-resume 1,076,122-byte session;
  an additional local check (not in raw JSON) ran a full default `python3` script with
  `import sys,json`, exiting 0 (409,816,291 steps; records `mremap(216)` unsupported).
  Full details: `docs/research/2026-12-26-m4a2-templates-pty-sessions.md` and
  `docs/superpowers/plans/2026-12-26-m4a2-templates-pty-sessions.md`. Two fresh
  read-only review rounds found and resolved PTY/session/evidence defects in
  `a9701e3`/`7f7da54` (snapshot v17 adds persistent canonical line boundaries;
  cross-process single-writer store concurrency remains a documented
  limitation). Delivery `5cb7d4b` pushed to `main`; GitHub Actions CI run
  `51859939979`
  (https://github.com/mavec-ai/dinoe/actions/runs/51859939979) succeeded at
  `2026-12-25T22:54:55Z` across `msrv`, `rust-and-sdk`, `dependency-policy`,
  `miri` x86_64+aarch64 and `fuzz-smoke`; this docs follow-up records the run
  and its docs-only CI is verified green before final delivery.
- **M4a1 (0.18.0) local verification:** `cargo fmt --all --check` and fuzz-workspace fmt clean;
  `scripts/check-unsafe-policy.sh`, `scripts/check-fuzz-sha2-soft.py`, native/wasm/fuzz
  clippy `-D warnings`, and `cargo-deny` root+fuzz policies clean. `cargo test --workspace
  --locked` — **583 tests pass / 74 test binaries and doc-test suites, 0 failed, 0 ignored**
  (560 prior + 23 new/expanded M4a1 image-cache, CLI image/registry/diagnostics,
  ABI/kernel/core/CLI syscall and hardening regression tests). `cargo +1.87.0 check --workspace --all-targets --locked` clean (MSRV 1.87).
  Release WASM: **1,587,888 bytes**, sha256
  `854a6bf0114d38003e9a5167cb2706a9417ebc510b76dbac2ac96389108109ac`, **0 imports / 73
  exports** (ABI 9). Release CLI `dinoe 0.18.0` (6,004,640 bytes, sha256
  `1473c86253e1d3c39d3681c9c513025e784f80685e85091c356c2500b18a37f7`), CLI smoke
  `hello from dinoe`. Miri `dinoe-wasm --lib` **8/8**; cargo-fuzz smoke **8/8 targets**
  (3,470 executed inputs, including new `flockfs.elf` seeds). Bun 1.3.14 frozen install,
  SDK WASM embed, `typecheck` clean, **101 tests / 5 files pass** (control test updated for
  typed JSON errors). Python `test_gap_probes.py` + `test_m4a1_dx.py` **36 tests pass**,
  `bench/aggregate.py` validates canonical/agent raw, and both refreshed raw JSONs validate
  (`bench/results/raw/m4a1_dx.json`: pull 67.17 ms, cached-image median 49.82 ms, manual
  rootfs 14.25 ms, noop 3.20 ms; `gap_probes.json`: deterministic/special checks true,
  Dinoe offline `apk` now reports unsupported `[39,40]` `umount2`/`mount` and the
  non-repository package warning instead of the old `[32,44]` lock failure). Full details:
  `docs/research/2026-12-25-m4a1-image-cache-compat.md` and
  `docs/superpowers/plans/2026-12-25-m4a1-image-cache-run-doctor.md`. Fresh read-only
  review rounds 1/2 found one high/5 medium/4 low issues fixed in `63a6633` and only
  three low documentation corrections in `c647561`; delivery commit `c647561` CI run
  `51841067655` succeeded at 2026-12-25T20:11:42Z
  (https://github.com/mavec-ai/dinoe/actions/runs/51841067655) with `msrv`,
  `rust-and-sdk` (583 tests, ABI 0 imports/73 exports, Bun 101), `dependency-policy`,
  `miri` x86_64+aarch64 and `fuzz-smoke` all green. This docs follow-up records the run;
  its docs-only CI is verified green before final delivery.

- `cargo fmt --all -- --check` and fuzz workspace fmt — clean.
- `cargo clippy --workspace --all-targets --locked -- -D warnings`, wasm32 `dinoe-wasm`
  clippy, and fuzz workspace clippy — clean.
- `cargo test --workspace --locked` — **560 tests pass** across 70 test binaries/doc-test
  suites (0 failed, 0 ignored): all prior ABI/memory/ELF/CPU/kernel/core/net/OCI/control/
  MCP/CLI/WASM coverage plus the Phase 0 audit regressions, deterministic fuzz harness
  (`dinoe-audit`: ELF/CPU/network-codec/snapshot/FilesystemImage/OCI/MCP malformed corpora,
  6 tests), Phase 1 regression tests (8 new: 5 in `dinoe-mem/tests/memory_contract.rs`
  for cross-page/permission atomicity, shared dirty/write-generation and fetch-cache
  invalidation/page switching/permission loss; pair-load fault-address/register atomicity
  in `dinoe-cpu/tests/isa_contract.rs`; chunked shared-fixture and CPU-timer exact
  step/output tests in `dinoe-core/tests/`), WASM FFI audit tests (null/UTF-8/phase
  precedence/hostile scalar calls, 2 new), and CPU exclusive-monitor/FP/SIMD/SMOV, kernel
  symlink/mprotect/half-close/UDP-connect/readv-writev, transport duplicate-ID/
  pump-binding, TS resume fixture (`netresume.elf`) and CLI/MCP/control regressions.
  `cargo +1.87.0 check --workspace --all-targets --locked` is clean, proving the declared
  MSRV 1.87 (let-chains removed).
- `bun run typecheck` clean; `bun test` — **101 tests pass** across 5 files against the
  real WASM ABI 9 module: 52 network/transport tests (including duplicate-socket fail-closed
  and `step_limit` resume with the new `netresume` fixture), 24 SDK engine, 11 control-plane
  (including handle-leak/path-symlink regressions), 9 registry/OCI (including ambient-proxy
  egress immunity and raw HTTP/1.1 framing bounds) and 5 Phase 0 deterministic codec/parser
  fuzz tests.
- WASM module imports: none (`WebAssembly.Module.imports` → `[]`), release size
  `1,585,995` bytes (sha256 `aa324276044ed937c4af5d8ddff709f1304710e2090168ae106a7606d7a1e592`),
  **73 exports** (70 functions + memory + `__data_end`/`__heap_base`), ABI version **9**
  (`dinoe_sandbox_add_net_allow_udp_inbound` plus the existing explicit policy/pump
  exports; no socket/network imports); compile 2.85 ms, instantiate 0.17 ms, cold Bun
  process noop 24.52 ms. `dinoe_sandbox_run`/`run_steps` status code 4 is `network_wait`;
  TCP+UDP bind/listener/client completion codecs and malformed inputs are covered by
  WASM/native/TS tests.
- Release CLI `0.17.0` (`dinoe --version`), 128 syscalls, snapshot v15; UDP server fixtures
  `udpserver.elf` (14 checks including socket/malformed/bind/conflict/source/reply/zero/
  meta/poll/epoll/timeout/connect/rebind/done; 121 bytes, sha256
  `8a518c47430ecc447d17c05e442a124deb3d04b7dc67a1fc39715bb1252c2ae9`) and
  `udpserver6.elf` (8 checks including malformed/socket/bind/conflict/source/reply/rebind/
  done; 72 bytes, sha256 `ee62790bf3f31fb81949031e92a6eb7e605d27a61c700d5fb11d29d283d4f405`)
  produce byte-identical stdout across real Linux arm64 Alpine 3.22.4
  (`python:3.11-alpine3.22`) as root and uid 65534, release CLI 0.17.0, native
  `UdpTransport` and `HostTransport`, and WASM ABI 9 + Bun `UdpTransport` (six identical
  runs per fixture). `udpserverdeny.elf` prints `deny=1`/`done=1` under no policy,
  outbound-TCP/outbound-UDP/TCP-inbound rules and WASM default/TCP-inbound/outbound-UDP
  policies, issuing zero host requests; `udpserverwait.elf` drives the mock bind/recv/
  send pump and `udpserverfork.elf` verifies guest fork sharing of the bound descriptor
  and learned peers. Existing M3h2c TCP server fixtures/differentials (`netserver`,
  `netserver6`, `netservertimeout`, `netserverfork`, `netserverdeny`) and M3h1/M3h2a/
  M3h2b AF_UNIX/TCP/UDP-client differentials remain green.
- Two independent fresh read-only reviews (kernel/policy/snapshot and
  host/TS/WASM/ABI/fixtures/docs on M3h2d at base `824891b` plus the Task 7 working tree)
  found 1 high, 2 medium and 11 low concrete issues: kernel high pending-`udp_error`
  bind-state corrupt/invalid completion, medium stale `udp_bind_error` across non-bind
  opens, lows for learned-eviction pending-send invalidation, second bind while pending,
  connect-clears-learned pending-send/budget ordering and AF_UNSPEC retained-peer pruning;
  host/TS medium for learning dropped queue-overflow sources, lows for connected-host
  learned divergence, wrong-protocol close resource leaks, WASM mapped-literal docs,
  silent IPv4 probe skips, missing native learned-peer cap test and stale docs. All
  concrete findings were fixed with regression tests (follow-up reviewer confirmations),
  all gates and the Alpine differential were rerun green, and the complete record is in
  `docs/research/2026-12-25-m3h2d-host-mediated-udp-server.md` §7 and spec §24.3.
- GitHub Actions CI run `51689210624` for review-fix commit `196fe79d` completed success
  at 2026-12-24T23:54:15Z (2026-12-25 06:54:15 +07:00):
  https://github.com/mavec-ai/dinoe/actions/runs/51689210624 (`rust-and-sdk`: fmt,
  native+wasm clippy, workspace tests, release WASM/CLI builds, CLI smoke, Bun typecheck
  and SDK tests all green); this docs follow-up records the run and its CI is verified
  green before final delivery.
- Phase 0 (2026-12-25): three independent read-only audits of baseline `cc675fc` found 27
  findings (2 high, 9 medium, 15 low, 1 informational); all 26 actionable findings were
  fixed with regression tests and re-reviewed read-only, the informational FFI trusted-host
  pointer/allocation note remains documented residual risk. Details and residual limits:
  `docs/research/2026-12-25-phase0-security-audit.md`; benchmark baseline and comparator
  feasibility (Dinoe native/CLI/WASM, Linux arm64, gVisor, nixvm, unkernel, microsandbox):
  `docs/research/2026-12-25-phase0-performance-comparison.md` + `bench/README.md` +
  `bench/results/summary.md`; DX study and roadmap recommendation:
  `docs/research/2026-12-25-phase0-dx-study.md` and
  `docs/research/2026-12-25-phase0-comparison-and-roadmap.md`.
- Phase 0 delivery commits `ec1c478` (implementation/docs) and `c957bde` (registry
  transport follow-up after Linux CI) are pushed to `main`. GitHub Actions CI run
  `51715090696` for `c957bde` completed success at 2026-12-25T03:16:52Z
  (2026-12-25 10:16:52 +07:00):
  https://github.com/mavec-ai/dinoe/actions/runs/51715090696 — both `msrv`
  (`cargo check --workspace --all-targets --locked` on 1.87.0) and `rust-and-sdk`
  (fmt, native/wasm clippy `-D warnings`, workspace tests, release WASM/CLI,
  CLI smoke, Bun 1.3.14 embed/typecheck/101 SDK tests) succeeded. The first run
  `51713572603` for `ec1c478` failed only the TS registry tests on Ubuntu
  because Bun 1.3.14 Linux routed `node:http` through ambient proxy env; that
  was fixed in `c957bde` with the raw-socket transport recorded above. This
  docs follow-up records the green run and its docs-only CI is verified green
  before final delivery.
- Phase 0.5 security guardrails (2026-12-25): `cargo-deny` 0.22.3 passes with
  `-D warnings` on root `deny.toml` and fuzz `fuzz/deny.toml`
  (advisories/bans/licenses/sources all ok). `postcard` default features were
  disabled (removing unsound `heapless 0.7.17` RUSTSEC-2026-0574..0582 and
  unmaintained `atomic-polyfill`); `sha2` is pinned `=0.11.0` with the documented
  soft backend override after Miri found aarch64 provenance UB in its hardware
  path while preserving MSRV 1.87. Miri `cargo +nightly-2026-07-02 miri test
  --locked -p dinoe-wasm --lib` passes **8/8**; the new standalone `fuzz/`
  cargo-fuzz workspace checks fmt/clippy clean and its 8 bounded targets pass
  fresh smoke; a 10s/target local campaign on macOS arm64 executed **909,752
  inputs, 0 crashes** (live 1 MiB snapshot seed, decompressed OCI tar paths,
  multi-line MCP tool sequences). Fresh smoke (`FUZZ_RUNS=16`), fingerprint
  check, and Miri 8/8 were also confirmed in an Ubuntu 24.04 arm64 container;
  x86_64 Linux is covered by the `ubuntu-latest` CI jobs. CI runs Miri on both
  x86_64 and aarch64 Linux runners and enforces the unsafe-code boundary plus
  the exact 0-import/73-export WASM ABI surface via
  `scripts/check-unsafe-policy.sh` and `scripts/check-wasm-abi.py`; a fingerprint check
  (`scripts/check-fuzz-sha2-soft.py`) also proves cargo-fuzz builds keep the
  sha2 soft backend (`RUSTFLAGS` propagation). Details:
  `docs/research/2026-12-25-phase0.5-security-guardrails.md`,
  `docs/security/README.md`, `docs/superpowers/plans/2026-12-25-security-guardrails.md`.
- Phase 0.5 delivery commit `4c8a7fd` is pushed to `main`. GitHub Actions CI run
  `51776398646` completed success at 2026-12-25T11:20:01Z
  (https://github.com/mavec-ai/dinoe/actions/runs/51776398646): jobs `msrv`,
  `rust-and-sdk` (unsafe-code policy, fmt, native+wasm clippy, 552 tests,
  release WASM + exact ABI check, CLI smoke, Bun 101 tests), `dependency-policy`,
  `miri` on both `ubuntu-latest` (x86_64) and `ubuntu-24.04-arm` (aarch64), and
  `fuzz-smoke` all succeeded. A manual `Fuzz` workflow dispatch (run
  `51776925117`, `seconds=5`) completed success at 2026-12-25T11:22:50Z
  (https://github.com/mavec-ai/dinoe/actions/runs/51776925117), including
  corpus cache restore/save and the fuzz sha2-soft fingerprint check. This docs
  follow-up records the runs and its docs-only CI is verified green before
  final delivery.
- Phase 1 interpreter performance optimization (2026-12-25): native canonical medians
  dropped to `bench_cpu` 54.788 ms (from 1,537.143; 28.1×, 146.0 M guest steps/s),
  `bench_mem` 50.582 ms (from 920.941), `bench_sys` 6.361 ms (from 110.943),
  `bench_fork` 6.375 ms (from 8.525), `bench_fs` 10.425 ms (from 244.602); CLI
  55.516/49.785/8.867/8.894/12.478 ms; WASM/Bun 65.642/59.688/7.735/6.975/12.027 ms.
  Refreshed pinned comparators (Linux/gVisor/nixvm/unkernel/microsandbox), canonical
  large normalized workloads, representative BusyBox agent workloads (`shell_math`,
  `archive_manifest`, `log_analyze`, `rootfs_true`) and snapshot/WASM metrics all
  produced matching expected stdout (`bench/results/summary.md`/`.json`, raw JSON
  including `agent_workloads.json`; aggregate recomputes stored statistics from
  `raw_ms` and re-verifies agent stdout). Dinoe beats nixvm's measured software
  runner on all canonical workloads and the three representative shell tasks (nixvm
  is 1.23× faster on the `rootfs_true` startup baseline); gVisor/unkernel/Linux still
  lead native compute and shell pipelines (we did not add a JIT). Fixed shared-mapping
  batching by disabling batching whenever shared mappings are present; added 8
  regression tests (5 memory contract, pair-load fault address, chunked shared-fixture
  and CPU-timer exact step/output tests). Local gates: workspace tests **560/70
  suites**, MSRV 1.87 check clean, cargo-deny root+fuzz clean, Miri `dinoe-wasm --lib`
  **8/8**, fuzz smoke **8/8 targets** + sha2-soft fingerprint clean, unsafe-policy and
  WASM ABI checks clean (`0 imports`, `73 exports`), Bun typecheck + **101 tests / 5
  files**, release CLI/bench/WASM + SDK embed builds, and all benchmark stdout checks
  (`canonical`, `large`, `agent`, recomputed stats) pass. Details:
  `docs/research/2026-12-25-phase1-performance-optimization.md`,
  `docs/superpowers/plans/2026-12-25-phase1-performance-optimization.md`.
  Delivery commit `8eaec68` is pushed to `main`; GitHub Actions CI run
  `51805070423` completed success at 2026-12-25T15:15:07Z
  (https://github.com/mavec-ai/dinoe/actions/runs/51805070423): jobs `msrv`,
  `rust-and-sdk` (unsafe-code policy, fmt, native+wasm clippy, 560 workspace
  tests, release WASM + exact 0/73 ABI check, release CLI, CLI smoke, Bun
  typecheck and 101 SDK tests), `dependency-policy`, `miri` x86_64+aarch64,
  and `fuzz-smoke` all succeeded. This docs follow-up records the run and its
  docs-only CI is verified green before final delivery.
- M4a comparative gap study (2026-12-25; **pre-M4a1 / 0.17.0 historical, superseded by the
  M4a1 verification above**): in-repo reusable task battery
  (`bench/run_gap_probes.py`, `bench/gap_probes/`, `bench/gap_harness.py`,
  28 unit tests) ran deterministic shell/file/process probes successfully
  across Dinoe/Linux/gVisor/nixvm/unkernel/microsandbox and recorded capability
  differences in `bench/results/raw/gap_probes.json`. Key evidence: Dinoe
  offline `apk` fails with unsupported syscalls 32=`flock`/44=`fstatfs`;
  explicit literal-IP HTTP allowlist works (`gap-http-ok`) while hostname HTTP
  fails without DNS; base Alpine images contain only BusyBox tools; Dinoe lacks
  one-command image run/doctor, PTY/sessions and live snapshot CLI. Deep dives
  of gVisor, nixvm, microsandbox, E2B/Daytona and unkernel produce the gap matrix
  and M4a1→M4a3 roadmap (image/template cache + doctor + quick syscall wins;
  optional offline/pinned package-network provisioning + PTY/sessions; live
  `.dinoesnap` CLI/TS/WASM/MCP) while rejecting a gVisor clone. Details:
  `docs/research/2026-12-25-m4a-comparative-gap-study.md` and
  `docs/superpowers/plans/2026-12-25-m4a-gap-study.md`. Delivery commit `0a846c4`
  is pushed to `main`; GitHub Actions CI run `51812357175` completed success at
  2026-12-25T16:14:01Z (https://github.com/mavec-ai/dinoe/actions/runs/51812357175):
  `msrv`, `rust-and-sdk` (fmt, native+wasm clippy, 560 workspace tests, release
  WASM/ABI 0/73, release CLI, CLI smoke, Bun 101 tests), `dependency-policy`,
  `miri` x86_64+aarch64 and `fuzz-smoke` all succeeded. This docs follow-up
  records the run and its docs-only CI is verified green before final delivery.
- Registry pull verification: release CLI pulled real Docker Hub `alpine:3.22` with
  `--registry-allow registry-1.docker.io --registry-allow auth.docker.io --registry-allow
  production.cloudfront.docker.com`; the resulting `fs.dinoefs` was byte-identical to the
  M3b local `--oci` layout import, and BusyBox printed `3.22.8`/`aarch64`. The TypeScript
  host pull of the same image was also byte-identical, and local loopback servers exercise
  Bearer auth/token caching, cross-origin CDN redirect auth stripping, policy denial,
  descriptor/metadata/body/token caps and sanitized errors.
- **Control-plane verification:** CLI and `LocalSandboxStore` share the exact same store
  layout/manifest bytes; a committed Bun test runs cross-language CLI↔SDK create/exec/snap/
  fork/exec in both directions against one store using the release/debug CLI (or `$DINOE_BIN`),
  including byte-identical `--device`/`devices` image creation. MCP contract tests cover both
  protocol eras (including legacy `_meta.progressToken`), tool schemas, hard budget/create
  limits, tool execution errors, protocol errors, stdout discipline and EOF shutdown; CLI
  stdio smoke test runs `dinoe --store ... mcp` end to end. Metadata/hardlink and device
  persistence are exercised through `meta.elf`/`procdev.elf` across kernel/core/control/CLI/
  MCP and the TS WASM engine/store; legacy v1/v2 store image decode is covered in core/control
  tests.
- **Real-userland check (not committed; third-party binaries are downloaded locally):** musl
  1.2.5 static and dynamic zig-built pthread programs, eventfd/epoll programs, the real
  Alpine `ld-musl-aarch64.so.1` dynamic linker, and Alpine 3.22 dynamic PIE BusyBox shells
  run with zero unsupported syscalls: pthread create/join, normal/recursive mutexes,
  condvar wait/broadcast/timedwait, `pthread_once`, TLS, detached threads, `pthread_kill`
  signals, `epoll_pwait` with temporary sigmask/EINTR, eventfd semaphore/nonblock, epoll
  level/edge/one-shot; external applets over fork/exec/wait (`ls`, `stat`, `sha256sum`,
  `wc`, `sort`, `tr`, `cut`, `sed`, `grep`, `awk`, `head`, `seq`, `yes`, `cat`, `sleep`),
  pipelines, background jobs and `wait`, `read` builtins, redirections, `&&`/`||`, loops,
  functions, command substitution, subshells, `exec`, `trap`/`SIGUSR1` handlers, killing
  children, and `/tmp` scripts. Static BusyBox shells also run the same basic
  process/pipeline/trap paths with zero unsupported syscalls. For M3a, Alpine 3.22.8
  minirootfs dynamic PIE BusyBox was re-run through `--rootfs` for shell pipelines plus
  `mkdir`/`ln`/`chmod`/`ls -li`/`stat`; linked names reported the same inode, link count 2 and
  mode 600 as expected. For M3b, `docker save alpine:3.22` (Docker 29 OCI layout) was imported
  with default limits via `dinoe create --oci`, then `/bin/busybox echo` and
  `/bin/busybox ls -l /bin/sh` ran from the stored sandbox and reported the imported symlink
  target/metadata; `python:3.11-slim`'s 103 MiB decompressed base layer is rejected by the
  documented 64 MiB layer bound. Guest binaries are not stored in this repository; committed
  `m2b1.elf`, `thread_exec.elf`, `retry_signal.elf`, `mmap_budget.elf`, `close_blocked.elf`,
  `persist.elf`, `meta.elf`, `futex_deadlock.elf`, `epoll_deadlock.elf`,
  `eventfd_deadlock.elf`, `m2a.elf`, `deadlock.elf`, `pid1_exit.elf`, `shebang.elf` and
  `argv_dump.elf` fixtures exercise these paths with our own C source.

## CLI
Host-supplied `PROGRAM` and `--stdin-file` inputs are read only from regular files and are
capped at 64 MiB; non-regular files (FIFOs, devices, directories) and oversized files are
rejected before unbounded reads.

```text
dinoe run [OPTIONS] <TARGET> [ARGS]...

Options:
  --stdin <TEXT>              supply UTF-8 text as guest stdin (conflicts with --stdin-file)
  --stdin-file <PATH>         supply a host file's bytes as guest stdin
  --tty                       attach a host-controlled PTY (fds 0/1/2) and stream terminal I/O
  --rows <N>                  initial PTY rows for --tty (host window or 24 if omitted)
  --cols <N>                  initial PTY cols for --tty (host window or 80 if omitted)
  --file <GUEST=HOST>         preload a host file at a guest path (repeatable)
  --rootfs <DIR>              preload a host directory tree (files/dirs/symlinks/devices) as guest rootfs
  --device <GUEST=MAJOR:MINOR[:OCTAL_MODE]>  preload a character device node (repeatable; default mode 0666)
  --env <KEY=VALUE>           set a guest environment variable (repeatable)
  --seed <U64>                deterministic entropy seed, decimal or 0x hex
  --max-steps <N>             CLI instruction budget (default 500,000,000; engine/SDK default 10,000,000)
  --max-output-bytes <BYTES>  override the combined stdout+stderr capture budget
  --net-allow <IP:PORT>       allow outbound TCP to an exact literal IP:PORT (IPv4:PORT or
                              [IPv6]:PORT; repeatable; default deny)
  --net-allow-udp <IP:PORT>   allow outbound UDP to an exact literal IP:PORT (IPv4:PORT or
                              [IPv6]:PORT; repeatable; shares the 64-rule limit; default deny)
  --net-allow-tcp-inbound <IP:PORT>  allow inbound TCP listeners on an exact literal
                              local IP:PORT (IPv4:PORT or [IPv6]:PORT; repeatable; shares
                              the 64-rule limit; default deny)
  --net-allow-udp-inbound <IP:PORT>  allow inbound UDP server binds on an exact literal
                              local IP:PORT (IPv4:PORT or [IPv6]:PORT; repeatable; shares
                              the 64-rule limit; default deny)
  --net-connect-timeout-ms <MS>  host TCP connect timeout in ms (1..=300000, default 10000)
  --json                      one JSON object on stdout; stdout/stderr are base64
  <TARGET>                    host AArch64 ELF64 path, or a cached image reference
  [ARGS]...                   host-mode args, or cached-image command+args after `--`
```

Host-target detection is explicit: `--rootfs` present, non-UTF-8 target, an
absolute path, a path starting with `.`, a path ending with `.elf`, or any
existing filesystem entry selects host-program mode (existing behavior).
Otherwise a valid OCI reference selects a cached image; missing cached images
return a typed not-found error with `dinoe pull`/`dinoe image ls` hints. In
cached-image mode no command after `--` runs `/bin/sh`; a command containing `/`
is a guest path; a bare command resolves through the last explicit
`--env PATH=...` or fixed guest `PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`
(never host PATH). Image mode injects that default guest PATH when no explicit
PATH is supplied and never mutates the cache. OCI runtime config fields are not
applied.

`--tty` attaches a host-controlled pseudo-terminal: `--stdin`/`--stdin-file` or a
stdin pipe is fed as staged terminal input (one canonical line or one control byte per
host turn), while interactive stdin uses raw mode + resizes; output streams directly to
stdout. `--tty` cannot be combined with `--json`, `--max-output-bytes` or host network
allowlist flags (typed invalid-input hints); `--max-steps` still bounds total guest
instructions, and stdin EOF closes terminal input. `dinoe exec --tty` and `dinoe shell`
use the same driver for named sandboxes.

Options may appear before `--`. Everything after `--` is passed to the guest, so use it before
a guest argument that begins with `-` (for example `dinoe run exit_code.elf -- -5`,
`dinoe run --rootfs ./rootfs ./rootfs/bin/ls -- -la /`, or
`dinoe run alpine:3.22.8 -- sh -c 'echo ok'`).

| Outcome | Human stderr | Exit code |
|---|---|---|
| Guest exited | guest stderr bytes verbatim | guest status (low 8 bits) |
| Step limit reached | `dinoe: guest reached the instruction budget after N steps` | 124 |
| Deadlock | `dinoe: guest deadlocked: every task is blocked with no wakeup` | 125 |
| Network wait (unpumped) | `dinoe: guest is blocked on host-mediated network I/O without an active transport pump` | 126 |
| PTY wait (no driver) | `dinoe: guest is blocked on a host-attached terminal waiting for host input/output progress` | 127 |
| Fault (SIGILL/SIGTRAP/SIGBUS/SIGSEGV) | `dinoe: guest fault: <kind> at pc=… addr=… (signal N)` | 128 + signal (132/133/135/139) |
| Host/build/IO error (human) | `dinoe: <message>` plus `dinoe: hint: <hint>` when available | 1 |
| Host/config error (`--json`) | one stdout object `{"status":"error","error":{"kind","message","hint"?}}`; empty stderr | 1 |
| CLI usage error (clap) | clap usage message | 2 |

JSON mode (`--json`) writes exactly one object to stdout and no diagnostics to stderr:

```json
{
  "status": "fault",
  "exitCode": null,
  "steps": 42,
  "stdout": "",
  "stderr": "",
  "unsupportedSyscalls": [],
  "fault": { "kind": "memory_access", "pc": 16846832, "address": 3735879680, "signal": 11 }
}
```

`status` is `"exited" | "step_limit" | "fault" | "deadlock" | "network_wait" | "pty_wait"`.
`exitCode` is `null` for non-exited outcomes and `fault` is only present for `"fault"`;
`step_limit`, `network_wait` and `pty_wait` reports may include `hint` (`rerun with a larger
--max-steps`, host network pump, or host terminal driver).
Host/configuration failures instead emit `{"status":"error","error":{"kind":"...",
"message":"...","hint":"..."}}` on stdout with empty stderr and exit 1. Kinds are
`invalid_input`, `not_found`, `conflict`, `corrupt_store`, `limit_exceeded`, `io`,
`policy`, `invalid_image`, `invalid_snapshot`, `execution` and `internal`; human mode
adds a `dinoe: hint:` line. `invalid_snapshot` covers malformed/truncated/foreign/
non-tty artifact-file inputs and artifact decode/import/restore validation failures;
corrupt stored session markers remain `corrupt_store`. `stdout`/`stderr` are base64 so binary output is never corrupted by lossy text
conversion. With `--net-allow`/`--net-allow-udp`/`--net-allow-tcp-inbound`/
`--net-allow-udp-inbound` rules, `dinoe run` drives
`dinoe-net`'s `HostTransport` pump automatically (TCP+UDP); without any network transport
configuration, `network_wait` exits 126. Named-store `exec` and MCP expose no network
policy or transport, so guest `AF_INET` connects/sendto/bind default-deny (`EACCES`) with
no host requests. Example server run:
`dinoe run --net-allow 127.0.0.1:8080 --net-allow-tcp-inbound 127.0.0.1:8080 guest/fixtures/netserver.elf -- 8080`.

### Cached image and diagnostics verbs

| Command | Behavior |
|---|---|
| `dinoe pull REFERENCE [--oci DIR [--oci-ref REF] \| --rootfs DIR] [--license TEXT] [--registry-allow HOST[:PORT]]... [--registry-allow-insecure-loopback-http] [--registry-loopback-http-endpoint] [--registry-require-digest] [--json]` | Cache a `linux/arm64` filesystem image. With no local source flag the source is an allowlisted registry pull using the same explicit policy flags as `create --oci-image`; `--oci` imports a local layout (provenance stores only the logical `--oci-ref`, never the host path); `--rootfs` builds from a bounded host rootfs directory. References canonicalize as OCI names. Digest-pinned refs are registry-only and immutable; local imports reject them. `--license` records bounded operator metadata (not verified legal information). Human mutating success is silent; `--json` emits `ImageInfo`. |
| `dinoe image ls [--json]` | List cached references sorted in human mode, or `[{reference, manifestDigest, rootfsDigest, architecture, provenance}]` in `--json`. |
| `dinoe image rm REFERENCE [--json]` | Remove a cached ref atomically (even if its manifest/blob is corrupt or missing), best-effort prune unreferenced regular-file manifests/blobs after the ref commit, and emit `{"reference":"<canonical>","removed":true}` with `--json`. |
| `dinoe doctor [--json]` | Read-only deterministic diagnostics: version, `wasmAbi: 11`, `snapshotVersion: 17`, `syscalls: 131`, default limits (including `maxPtys: 16`), default-deny network policy, PTY/session status (`supported/guestPty/devPts/termios/persistentSessions: true` with bounded-subset reason), store/cache counts plus `store.sessions` (each detached `session.dinoesnap` validated via restore and corrupt sessions reported as issues), per-reference `{reference, manifestDigest, rootfsDigest?/architecture?/provenance?, hasShell, ok}` (corrupt refs reported per ref without hiding healthy ones), and deterministic `issues[]`. Exits 0 when healthy, 1 when issues are reported. Never creates or repairs state. |

Image cache layout: `<store>/images/refs.json` plus
`manifests/sha256/<hex>.json` and `blobs/sha256/<hex>`. Reads are bounded, check
every directory component with no-follow metadata (rejecting intermediate/leaf
symlinks), open files no-follow/non-blocking, validate the opened descriptor,
reject unknown JSON fields, verify SHA-256 content digests, require canonical
`DINOEFS` v3 blob encodings, and validate decoded images under the template-capable default
limits (`128 MiB` filesystem, `32 MiB` file, `16,384` entries).
Writes use temp+atomic rename/hard-link; `put`/`rm` commit `refs.json`
atomically then run best-effort pruning of unreferenced content (prune errors
never roll back a committed ref). The cache is **single-writer** host state:
concurrent image mutations require external synchronization because
read-modify-write of `refs.json` and pruning are not serialized across
processes. Run commands from a cached image with
`dinoe run <reference> -- <command> [args]`; no command runs `/bin/sh`.
Read-only consumers never mutate the cache: CLI `create NAME --image REF`,
MCP `image_ls`/`sandbox_create({image})` and TypeScript
`LocalImageCache`/`LocalSandboxStore.create({image})` all read the same
validated cache layout; only `dinoe pull` (and `image rm` prune) writes it.

### Named sandbox control verbs

All control verbs accept global `--store <DIR>` (or env `DINOE_STORE`; default
`$XDG_STATE_HOME/dinoe` or `$HOME/.local/state/dinoe`). Mutating verbs are silent on success
in human mode and emit structured JSON with `--json`.

| Command | Behavior |
|---|---|
| `dinoe create NAME [--image REF \| --oci DIR [--oci-ref REF] \| --oci-image REF [--registry-allow HOST[:PORT]]... [--registry-allow-insecure-loopback-http] [--registry-loopback-http-endpoint] [--registry-require-digest] \| --rootfs DIR] [--file GUEST=HOST]... [--dir GUEST]... [--symlink GUEST=TARGET]... [--device GUEST=MAJOR:MINOR[:OCTAL_MODE]]... [--uid U32] [--gid U32] [--group GID]... [--seed U64] [--json]` | Build and atomically persist a named sandbox filesystem image from a validated cached image (`--image REF`, local cache read-only, never pulls), a local OCI layout, a host-side pulled OCI registry image (`linux/arm64`, filesystem layers only), or a host rootfs directory, plus extra preloads. `--image`/`--oci`/`--oci-image`/`--rootfs` (and registry flags) are mutually exclusive; `--oci-ref` requires `--oci`; `--registry-allow` (repeatable exact `host[:port]`, including token/redirect hosts) requires `--oci-image`; loopback plain HTTP is opt-in (`--registry-allow-insecure-loopback-http`); using HTTP for the initial loopback registry endpoint also requires `--registry-loopback-http-endpoint`; `--registry-require-digest` requires `@sha256:...`. Host rootfs/`--file` mode bits are preserved; extra dirs/files/devices/symlinks apply in that order and standard `/dev` defaults fill only missing paths (with `--image` and no extras the stored `fs.dinoefs` equals the cached canonical blob bytes); missing/invalid/corrupt cached images are typed errors with no sandbox created; `--uid`/`--gid`/`--group` persist the initial identity in manifest format 2 (defaults 1000/1000/empty; at most 64 groups). |
| `dinoe exec NAME [--stdin TEXT \| --stdin-file PATH] [--tty [--rows N --cols N]] [--env KEY=VALUE]... [--seed U64] [--uid U32] [--gid U32] [--group GID]... [--max-steps N] [--max-output-bytes BYTES] [--json] PROGRAM [ARGS]...` | Resolve `PROGRAM` (guest path) in the sandbox filesystem, run a fresh guest pid 1 with that image, forward output/exit code like `run`, and persist resulting guest filesystem writes. `--uid`/`--gid`/`--group` override the stored identity for this call only (any `--group` replaces the stored list); `--seed` overrides the manifest seed for this call only. `--tty` attaches a host-controlled PTY and streams terminal I/O (rejects `--json`/`--max-output-bytes`; CLI default max steps 500M). |
| `dinoe shell NAME [--program GUEST] [--env KEY=VALUE]... [--rows N --cols N] [--max-steps N] [ARGS]...` | Start or resume a durable interactive host-attached PTY session for a named sandbox (`/bin/sh -i` default, fixed `PATH` plus `HOME=/tmp` unless `--env` overrides). Ctrl-] (`0x1d`) detaches and atomically saves the full live machine as a portable `.dinoesnap` artifact at `<store>/sandboxes/<name>/session.dinoesnap` (format 1, raw payload max 384 MiB; max artifact `MAX_ARTIFACT_BYTES = 384 MiB + 24 + 64 KiB + 32`); rerun `dinoe shell NAME` to resume exact processes/fds/clock/RNG/PTY state (legacy raw v17 session files still load and are rewritten as v1 on the next session save; `snapshot export` returns a v1 wrapper without modifying the stored file, while `snapshot import` accepts only v1 artifacts). Guest exit validates/writes `fs.dinoefs`, removes the session snapshot and returns the guest exit code; `step_limit` saves a resumable snapshot (124); faults/deadlocks keep prior persisted state. New-session options/args are rejected while resuming. |
| `dinoe snapshot export NAME FILE [--force] [--json]` | Validate a named sandbox's detached live session and atomically write a portable `.dinoesnap` artifact to `FILE` (refuses an existing file unless `--force`; parent directory must exist). `--json` emits `{sandbox, formatVersion:1, kind:"live-machine", snapshotVersion:17, snapshotBytes, artifactBytes, sha256}` without host paths. Missing detached session is `not_found` with a `dinoe shell NAME` hint. |
| `dinoe snapshot inspect FILE [--json]` | Bounded read, envelope/integrity + full restore validation, and metadata output (JSON includes `authenticated:false`; human output prints the unauthenticated trusted-local notice). Never writes state or the store. |
| `dinoe snapshot import FILE NAME [--json]` | Validate a tty-attached artifact and transactionally create a new named sandbox `NAME` whose stored session is the exact artifact (paused; resume with `dinoe shell NAME`). Rejects existing names and non-tty artifacts; host-derived manifest identity/seed defaults do not alter the live machine state. |
| `dinoe snapshot fork SOURCE NAME [--json]` | Clone `SOURCE`'s validated detached live session into a new named sandbox `NAME` (detached and independent; source session stays paused/untouched). Rejects existing `NAME` or missing source session. |
| `dinoe snapshot restore FILE [--max-steps N] [--json]` | Restore ephemerally (never mutates the store). Tty-attached artifacts are driven through the existing host terminal driver (scripted/interactive input; `--json` rejected); non-tty artifacts run to a stop and emit the normal `run`/`exec` report (`--json` supported; default budget is the snapshot's stored `step_limit`, overridable by `--max-steps`). Exit codes follow run/exec (guest status, 124 step limit, 1 typed CLI error). |
| `dinoe snap NAME SNAPSHOT` / `dinoe snap NAME --list [--json]` | Create an immutable filesystem snapshot (fails if it exists) or list snapshots. `--json` emits `{name, seed, snapshots}`. |
| `dinoe fork NAME NEW_NAME [--snapshot SNAPSHOT] [--json]` | Create a new sandbox from the current filesystem image or a snapshot; snapshots are not copied. Destination must not exist. |
| `dinoe ls [--json]` | List sandbox names sorted (human) or `[{name, seed, snapshots}]` (`--json`, seed decimal string). |
| `dinoe rm NAME [--json]` | Remove a sandbox and all its snapshots. |
| `dinoe mcp` | Serve the dual-era MCP JSON-RPC protocol over stdio for the selected store (stdout carries only newline-delimited MCP messages; logs/errors go to stderr). |

Each `exec` persists filesystem state for every terminal guest outcome (`exited`,
`step_limit`, `deadlock`, `fault`); host/build errors (missing program, invalid ELF, invalid
arguments) leave the stored image unchanged. The guest machine itself (processes, fds, pipe
state, virtual clock, RNG position, cwd, PTY state) is fresh per `exec`; only filesystem
contents and the manifest seed persist. While a detached `session.dinoesnap` exists for a
sandbox, `exec`/`snap`/`fork` (current filesystem) reject with a typed `conflict` hint to
resume with `dinoe shell NAME` or remove with `dinoe rm NAME`; `snap`/`fork --snapshot` from
named filesystem snapshots and `ls`/`rm` remain available. `.dinoesnap` artifacts and
`session.dinoesnap` are **unauthenticated trusted-local blobs**: the format v1 envelope
(canonical manifest + SHA-256 trailer) plus full core snapshot validation detects
corruption/truncation/malformed/unsupported state (including rejecting live host-mediated
network state), but does **not** authenticate origin; never restore untrusted artifacts.
Legacy raw v17 `session.dinoesnap` files remain readable by resume/doctor/export/fork and are
rewritten as format v1 only on the next session save (`save_session`); `snapshot export`
returns a v1 wrapper for a legacy session without mutating the stored file, `snapshot fork`
creates a v1 destination without modifying the source file, and `snapshot import` accepts
only v1 artifacts. Corrupt session files block resume and are reported by `doctor`.
The store remains single-writer per sandbox (no cross-process lock; overlapping
`shell`/`exec`/`snap`/`fork`/snapshot writers must be serialized externally). `dinoe
snapshot` operates on live machine state, distinct from filesystem `dinoe snap`/`fork`
image snapshots.

## SDKs

### Rust (`dinoe-core`)

```rust
use dinoe_core::{RunStatus, Sandbox};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let elf = std::fs::read("guest/fixtures/echo.elf")?;
    let mut base = Sandbox::builder()
        .program(elf)
        .program_name("echo") // argv[0] (default "guest")
        .stdin(b"base\n".to_vec())
        .file("/etc/motd", b"hello\n".to_vec())
        .dir("/var/empty")
        .symlink("/etc/alias", "motd")
        .max_steps(1_000_000)
        .seed(7)
        .build()?;

    let partial = base.run_steps(5); // resumable budget
    assert_eq!(partial.status, RunStatus::StepLimit);

    let mut left = base.fork();
    let mut right = base.fork();
    left.replace_stdin(b"left\n".to_vec());
    right.replace_stdin(b"right\n".to_vec());

    let a = left.run();
    let b = right.run();
    assert_eq!(a.stdout, b"echo:left\n");
    assert_eq!(b.stdout, b"echo:right\n");

    // Snapshot mid-run and resume an independent copy.
    let blob = base.snapshot()?;
    let mut restored = Sandbox::restore(&blob)?;
    let original_out = base.run();
    let restored_out = restored.run();
    assert_eq!(original_out.stdout, restored_out.stdout);
    Ok(())
}
```

- `SandboxBuilder`: `program`, `program_name`, `arg`, `env`, `stdin`, `attach_tty(rows,
  cols)`, `file`, `file_with_mode`, `dir`, `dir_with_mode`, `char_device`,
  `char_device_with_mode`, `symlink`, `filesystem_image`, `credentials`, `network_policy`,
  `uid`, `gid`, `groups`, `seed`, `limits`, `max_steps`, `build`.
- `Sandbox`: `builder`, `run`, `run_steps`, `status`, `exit_code`, `stdout`, `stderr`,
  `unsupported_syscalls`, `replace_stdin`, `has_tty`, `write_tty`, `read_tty_output`,
  `drain_tty_output`, `tty_output_pending`, `close_tty_input`, `resize_tty`, `fork`
  (`Result<Sandbox, Error>`), `filesystem_image`, `pending_network_count`,
  `pending_network_requests`, `complete_network_request`, `pending_network_bytes`,
  `complete_network_bytes`, `next_wait_deadline_ns`, `virtual_time_ns`,
  `expire_next_deadline`, `step_limit`, `init_credentials`, `snapshot`, `restore`.
- `dinoe-net`: `NetworkTransport`, `TcpTransport::new(policy, timeout)`,
  `UdpTransport::new(policy)`, `HostTransport::new(policy, timeout)`, `NetworkPump`,
  `run_with_network`, `parse_allow_literal`, `policy_from_allow_literals`,
  `policy_from_allow_literals_with_udp`, `policy_from_allow_literals_with_inbound`,
  `policy_from_allow_literals_with_udp_inbound`; `TcpTransport` handles outbound streams
  and host listeners (`TcpListen`/`TcpAccept`), `UdpTransport` handles outbound datagrams,
  explicit server binds (`UdpBind`) and learned replies; policy/request/completion/UDP/
  listener codec types are re-exported from `dinoe-core`/`dinoe-kernel`.
- `FilesystemImage`: bounded files/dirs/symlinks/characters image with metadata/hardlinks;
  `new`, `new_empty`, `add_default_devices`, `add_file`/`add_file_with_mode`/`add_dir`/
  `add_dir_with_mode`/`add_symlink`/`add_char_device`/`add_char_device_with_mode`
  (+`_with_meta`), `add_hard_link`/`add_hard_link_with_meta`, `read_file`,
  `metadata`/`symlink_metadata`, `entry_kind`, `remove_path`/`clear_dir`/`set_metadata`,
  `validate`/`encode`/`decode`; used by `dinoe-control`, `dinoe-oci` and WASM ABI v11.
  `dinoe-oci::import_layout`/`import_layout_empty` and `apply_oci_layer` (`apply_layer`
  alias) implement bounded local OCI layout import and layer application.
  `dinoe-artifact` exports `encode`/`inspect`/`validate`/`restore`,
  `ArtifactManifest`/`ArtifactInfo`/`ArtifactError` and artifact/size constants.
  `dinoe-control` exports `SandboxIdentity`, `IdentityOverrides`,
  `SandboxStore::{export_live, import_live, fork_live}`,
  `create_with_identity`/`exec_with_identity` and mode/device-preserving `HostTree`/
  `build_image`/`build_image_with_modes`/`build_image_with_modes_and_devices` /
  `apply_image_extras_with_modes`/`apply_image_extras_with_devices`.
- `RunResult { status, steps, stdout, stderr, unsupported_syscalls }`;
  `RunStatus::{Exited(i32), StepLimit, Fault(Fault), Deadlock, NetworkWait, PtyWait}`;
  `Fault { kind, pc, address, signal }`; `Error::Terminal` for host-attached terminal
  misuse. `PtyWait` is resumable via `write_tty`/`read_tty_output`/`resize_tty`/
  `close_tty_input`.

Dynamic executables need their `PT_INTERP` interpreter (for example
`/lib/ld-musl-aarch64.so.1`) preloaded with `.file()` or `.symlink()` before `.build()`.

### TypeScript (`@mavec/dinoe`)

```ts
import { Sandbox } from "@mavec/dinoe";

const echo = new Uint8Array(await Bun.file("guest/fixtures/echo.elf").arrayBuffer());

const base = await Sandbox.builder()
  .program(echo)
  .arg("--any-guest-arg")
  .stdin("base\n")
  .file("/etc/motd", "hello\n")
  .dir("/var/empty")
  .symlink("/etc/alias", "motd")
  .maxSteps(1_000_000)
  .create();

const owned: Sandbox[] = [base];
try {
  const left = base.fork();
  owned.push(left);
  const right = base.fork();
  owned.push(right);
  left.replaceStdin("left\n");
  right.replaceStdin("right\n");
  const a = await left.run();   // { status: "exited", exitCode: 0, steps, stdout: Uint8Array, ... }
  const b = await right.run();
  new TextDecoder().decode(a.stdout);   // "echo:left\n"
  new TextDecoder().decode(b.stdout);   // "echo:right\n"

  // Live .dinoesnap artifacts (WASM ABI 11, artifact format 1, snapshot v17)
  const artifact = base.snapshot();            // Uint8Array starting with "DINOSNAP"
  const restored = await Sandbox.restore(artifact);
  owned.push(restored);
  const branch = restored.fork();              // independent live branch
  owned.push(branch);
  await restored.run();
} finally {
  for (const sandbox of owned.reverse()) sandbox.close();
}

// Or one-shot:
const result = await Sandbox.run({ program: echo, stdin: "hi\n" });
```

Read-only cached images and named sandboxes over the shared CLI cache
(`@mavec/dinoe/control`, Bun/Node only):

```ts
import {
  LocalImageCache,
  LocalSandboxStore,
  TEMPLATE_DEFAULT_MAX_STEPS,
} from "@mavec/dinoe/control";

const cache = new LocalImageCache("./.dinoe"); // same store as `dinoe --store ./.dinoe`
const images = await cache.list();             // CachedImageInfo[] sorted by reference
const info = await cache.info("py:3.11");      // canonicalized metadata, no host paths
const cached = await cache.get("py:3.11");     // { info, image: FilesystemImage }
try {
  const motd = cached.image.readFile("/etc/alpine-release");
} finally {
  cached.image.close();                        // caller owns and must close the handle
}

const store = new LocalSandboxStore("./.dinoe");
await store.create("pybox", {
  image: "py:3.11",                            // cache-only; conflicts with rootfs/OCI sources
  dirs: ["/opt/work"],
  files: { "/etc/msg": "hello\n" },
  symlinks: { "/opt/link": "/etc/msg" },
});
const run = await store.exec("pybox", "/usr/local/bin/python3", {
  args: ["-S", "-c", "import sys; print(\"py-ok\", sys.version_info[:2])"],
  // maxSteps omitted -> TEMPLATE_DEFAULT_MAX_STEPS = 500,000,000
});
TEMPLATE_DEFAULT_MAX_STEPS; // 500_000_000; core Sandbox DEFAULT_MAX_STEPS stays 10_000_000
```

- `Sandbox.builder()` → `SandboxBuilder` with `program(bytes)`, `programName(name)`,
  `arg(...args)`, `env(key, value)`/`envs(record)`, `stdin(bytes|string)`,
  `attachTty(rows=24, cols=80)`, `file(path, bytes|string, mode?)`, `dir(path, mode?)`,
  `charDevice(path, major, minor, mode?)`, `symlink(path, target)`,
  `filesystemImage(bytes)`, `allowTcp(host, port)`, `allowUdp(host, port)`,
  `allowTcpInbound(host, port)` (combined max 64 rules), `uid(n)`, `gid(n)`,
  `groups(...ids|array)` (at most 64), `seed(bigint|number|string)`, `maxSteps(n)`,
  `maxOutputBytes(n)`, `create()`.
- `Sandbox` with `run(options?)`, `runSteps(n)`, `pendingNetworkRequests()`,
  `completeNetworkRequest(completion)`, `fork()` (throws on live network state),
  `snapshot(): Uint8Array` (portable `.dinoesnap` artifact; throws `DinoeError` on live
  network state or FFI/engine failure), `replaceStdin(input)`, `ttyWrite(input)->number`,
  `ttyRead(maxBytes=65536)` (drains at most 64 KiB per call and clamps allocation
  accordingly; throws without `attachTty`), `ttyCloseInput()`, `ttyResize(rows, cols)`,
  `filesystemImage()`, `close()`; static `Sandbox.restore(snapshot: Uint8Array |
  ArrayBuffer): Promise<Sandbox>` validates an artifact (format/manifest/SHA-256/core
  validation) and returns an independent sandbox with restored tty/status/state and
  embedded `stepLimit`, throwing `DinoeError` on malformed/truncated/oversize/foreign
  input; static
  `Sandbox.run(opts)` accepts the same builder options **except `attachTty`** (use the
  builder for PTY sessions) plus `uid`/`gid`/`groups`, device preloads (`devices`) and
  network options (`networkAllows`, `networkUdpAllows`, `networkTcpInboundAllows`,
  `networkTransport`, `datagramTransport`, `networkSliceSteps`). Async network runs
  return `"pty_wait"` on terminal waits instead of spinning. `Sandbox.run({
  networkTransport?, datagramTransport? })` pumps matching host promises/completions and
  virtual deadlines; without a transport a blocked guest returns `status: "network_wait"`.
  Exported constants `SNAPSHOT_ARTIFACT_FORMAT = 1` and `SNAPSHOT_VERSION = 17` mirror the
  artifact/snapshot formats. `.dinoesnap` artifacts are trusted-local/unauthenticated
  (SHA-256 integrity only); restored sandboxes behave like any other sandbox except live
  network state cannot be snapshotted/restored.
- `@mavec/dinoe/network` (`TcpTransport`, `UdpTransport`, `DatagramTransport`/network
  types and codec helpers) is the Bun/Node TCP+UDP host adapter; the main entry stays
  browser-safe. `TcpTransport({ allowed, allowedInbound })` binds only allowlisted exact
  literal listener endpoints, owns a bounded per-listener queue (`backlog+1`, excess
  destroyed), exposes `listen()`/`accept()`, and inserts accepted sockets into its normal
  socket map. Guest policy remains default deny at kernel and transport.
- `FilesystemImage.create()`/`createEmpty()`/`fromBytes(bytes)` with `addFile(path, data,
  mode?)`/`addDir(path, mode?)`/`addSymlink`/`addCharDevice(path, major, minor, mode?)`/
  `addDefaultDevices()`/`applyOciLayer(mediaType, blob, diffId)`, `readFile(path)`,
  `validate()`, `toBytes()`, `close()`.
- `RunResult { status, exitCode, steps, stdout: Uint8Array, stderr: Uint8Array,
  unsupportedSyscalls, fault? }`; `RunStatus` includes `"pty_wait"`; `DinoeError` for
  configuration/FFI errors; `DEFAULT_LIMITS` (template profile incl. `maxPtys:16`)/
  `DEFAULT_SEED` exported for control-plane parity.
- Control-plane parity (`@mavec/dinoe/control`, Bun/Node host module):
  `new LocalSandboxStore(dir)` with `create(name, options)` (read-only cached `image`,
  host `rootfs` or local `ociLayout`/`ociRef`, or registry pull, plus inline extras
  including `devices`, optional persisted `uid`/`gid`/`groups`), `exec(name, program,
  options?)` (optional per-call identity overrides; default `maxSteps` is the
  500,000,000 `TEMPLATE_DEFAULT_MAX_STEPS` template budget), `snap(name, snapshot)`,
  `fork(source, into, options?)`, `snapshots(name)`, `ls()`, `rm(name)` over the same
  directory layout/manifest v2 as the Rust CLI/MCP store, preserving host rootfs modes
  with deterministic owner/timestamps, plus read-only `LocalImageCache(storeDir)`
  (`list()`/`info(reference)`/`get(reference)` returning `{info, image}` where caller
  closes `FilesystemImage`) and exported `CachedImageInfo`/`CachedImage`/
  `ImageProvenance`/`ImageSource` types; a detached
  `session.dinoesnap` blocks `exec`/`snap`/current-FS `fork` while snapshot forks remain
  allowed, and the 384 MiB encoded cap mirrors Rust. Detached `session.dinoesnap` files
  written by the CLI (artifact format v1) interoperate with `LocalSandboxStore`; legacy
  raw v17 sessions still load, and the existing session guard behavior is unchanged.
- Runtime deps: none for the engine entry. The wasm engine is embedded at build time
  (`sdk/typescript/scripts/build.ts`); generated `sdk/typescript/src/wasm.generated.ts` and
  `dinoe_wasm.wasm` are gitignored. The main `@mavec/dinoe` entry uses only `WebAssembly`,
  `atob`, `TextEncoder`/`TextDecoder`; `@mavec/dinoe/network` uses `node:net` and
  `node:dgram`; `@mavec/dinoe/control` uses `node:fs/promises`, `node:path`, `node:crypto` (SHA-256) and
  `node:zlib` only in tests.

See [`sdk/typescript/README.md`](sdk/typescript/README.md).

## Architecture

```
Host (trusted): CLI · Rust API · TS SDK · MCP stdio ── WASM C ABI v11 (dinoe-wasm)
        │ builder bytes, filesystem images, rootfs files/dirs/symlinks, limits, stdin
        │ host-side control plane: dinoe-control / dinoe-mcp / @mavec/dinoe/control
        │ (daemonless directory store; guest never sees host paths)
        ▼
dinoe-core: Sandbox loop · budgets · fork/snapshot/restore · task table · address spaces ·
            round-robin scheduler · signal delivery · deadlock · network pump APIs
dinoe-net: native host NetworkTransport / NetworkPump / TcpTransport / UdpTransport / HostTransport (host-side only)
        │ svc (X8, X0..X5)                     ▲ CpuState::step → Continue / Syscall / CpuError
        ▼                                        │
dinoe-kernel: user-space Linux ABI        dinoe-cpu: AArch64 interpreter
  MemFs · processes/signals · pipes         (integer + atomics + FP + NEON subset)
  PTYs/devpts/termios · fd tables · clock/RNG
        │ checked byte reads/writes only
        ▼
dinoe-mem: sparse 4 KiB page map (permissions, bounds, W^X, snapshot validation)
dinoe-elf: transactional ELF64 loader (ET_EXEC/ET_DYN/PT_INTERP, page-bounded) + stack/auxv
dinoe-abi: Linux asm-generic constants pinned by tests
```

| Crate | Role |
|---|---|
| `crates/dinoe-abi` | Linux ABI numbers/errno/flags/constants |
| `crates/dinoe-mem` | Checked sparse guest memory |
| `crates/dinoe-elf` | ELF64 loader (static, PIE, interpreter) + stack builder |
| `crates/dinoe-cpu` | AArch64 CPU state + interpreter (integer/atomics/FP/NEON subset) |
| `crates/dinoe-kernel` | User-space kernel, MemFs, syscalls, PTY/devpts/termios, limits |
| `crates/dinoe-core` | `Sandbox`, run loop, fork, snapshot/restore, `FilesystemImage`, network pump API |
| `crates/dinoe-artifact` | Pure `.dinoesnap` artifact codec (`DINOSNAP` envelope, canonical manifest, SHA-256 trailer, typed validation/restore) |
| `crates/dinoe-net` | Native host `NetworkTransport`, cooperative `NetworkPump`, nonblocking `TcpTransport`, `UdpTransport`, `HostTransport` composite |
| `crates/dinoe-oci` | Bounded local OCI layout reader, layer decompression/tar/whiteout engine |
| `crates/dinoe-control` | Daemonless named-sandbox store, bounded rootfs collection, control operations |
| `crates/dinoe-mcp` | Dual-era MCP stdio server over the control plane |
| `crates/dinoe-cli` | `dinoe` binary (`run`/`shell` + control verbs + `mcp`) |
| `crates/dinoe-wasm` | Versioned C ABI (v11) compiled to `wasm32-unknown-unknown` |
| `crates/dinoe-bench` | Phase 0 release benchmark runner (native in-process) |
| `crates/dinoe-audit` | Deterministic malformed-input/property audit harness (test-only); coverage-guided targets live in `fuzz/` |
| `fuzz/` | Standalone cargo-fuzz/libFuzzer workspace (8 bounded targets, committed seeds, `run.sh`) |
| `scripts/` | CI-checked invariants: unsafe-code boundary and exact WASM ABI surface |
| `docs/security/` | Trust model, continuous guardrails, new-feature security Definition of Done, triage workflow |
| `sdk/typescript` | `@mavec/dinoe` engine SDK + `/network` TCP+UDP adapter + `/control` store adapter |
| `bench/` | Phase 0 benchmark guest sources/fixtures, runners, comparator probes, raw + aggregated results |
| `guest/` | Our Apache-2.0 AArch64 C test programs + committed ELF fixtures + `build.sh` |

Every engine and tooling crate (`dinoe-*`, including `dinoe-artifact`/`dinoe-control`/`dinoe-mcp`) is
`#![forbid(unsafe_code)]`; `dinoe-wasm` is the only crate containing `unsafe`, restricted to
the JS-host FFI pointer contract. Host filesystem access exists only in the host-side CLI,
control store, and TS control module; host TCP sockets exist only in host-side
`dinoe-net`, CLI, and TS `@mavec/dinoe/network`. The engine itself never performs a host
syscall; MCP and named-store paths remain host-network-free/default-deny.

### Determinism, fork, snapshot

- No host clock, host RNG, threads, host filesystem, or implicit host network during a run.
  Host-attached PTY input/output/resize/window queries cross only as explicit bytes/API calls;
  snapshots serialize complete PTY and line-discipline state.
  `CLOCK_MONOTONIC` and `CLOCK_BOOTTIME` start at 0; `CLOCK_REALTIME` uses a fixed epoch;
  CPU clocks advance by 1 ns per retired guest instruction. `nanosleep`/`clock_nanosleep`
  block as scheduler tasks; when every task is blocked the virtual clock jumps to the
  earliest wake-capable deadline (sleep/poll/futex timeout, observed timerfd expiry, or a
  wall timer that can queue a non-ignored signal), expires all due wall timers and wakes
  timed-out waiters. Network blocking yields `RunStatus::NetworkWait` without advancing the
  clock while pending host requests exist; host drivers pump completions and wait real time
  toward `next_wait_deadline_ns()` before calling `expire_next_deadline()`. Network I/O is
  explicit external input: determinism holds for a given completion sequence.
  Wall timers only fire when time advances, so a busy-looping guest does not advance wall
  clocks; CPU timers fire during instruction execution. `getrandom` and `AT_RANDOM` derive
  from the builder seed; failed `execve` rolls back RNG consumption.
- `fork()` deep-clones CPU (including FP/SIMD registers, FPCR/FPSR, TLS), memory, filesystem,
  all tasks/address spaces, process table, signals, timerfd/POSIX/interval timers, CPU
  counters and blocked sleeps, pipe buffers/refcounts, outputs, clock, RNG and limits. A
  machine branch is fully independent.
- Snapshot format: `DINOESNP` magic · version **17** (`u16` LE) · FNV-1a 64 checksum LE ·
  postcard payload `{ step_limit, state }` where state includes tasks, shared address
  spaces with per-page shared backing/offset/dirty metadata, scheduler state, kernel
  processes/threads/signals/pending timer `siginfo`/per-thread
  credentials/CPU time, per-process exec/cmdline/environ/comm/start-time, `ctty` and VM
  regions (including shared flags and backing file inode), kernel `next_anon_shared_id`/
  `fs_generation`/`next_pty_id`, bounded PTY table (termios/winsize/sessions/foreground
  pgrps/input-edit-output buffers/canonical line lengths/EOF markers/refcounts),
  timerfd objects and POSIX/interval timers, pipes, eventfds, epoll instances/interests/
  cursors, AF_UNIX socket table/next ids/autobind counter/endpoints/queues/bindings,
  AF_INET TCP+UDP network socket kinds/options/queues/policy/counters/validated pending
  requests (four-kind outbound/inbound TCP/UDP policy), live UDP/TCP server state rejection,
  inode table/metadata/link counts/char and socket devices,
  proc/char-device/PTY/socket descriptors and stop status.
  Re-snapshotting an untouched restored machine is byte-identical. Restore validates
  magic/version/checksum, page-table invariants and total page limit, task/live-thread
  bijection (zombies own no thread/fds), address-space references/non-emptiness/next-asid,
  process/thread limits, per-thread credential supplementary-group bounds, timer limits/
  clock/target/pending-signal/refcount invariants and signal metadata, filesystem
  inode-graph/metadata/link-count invariants and entry/byte/file limits, pipe/eventfd/epoll
  limits and object refcounts (including epoll interest targets), socket table/refcounts/
  peer symmetry/abstract-per-type/queue/backlog/address/credential/binding/blocked-wait
  invariants, UDP/network socket/queue/endpoint/request invariants and live-state
  rejection, PTY buffer/refcount/blocked-wait/ctty/single-host-terminal/devpts-node
  invariants, descriptor/CLOEXEC bounds, futex/sleep/blocked-wait state, scheduler tid/
  quantum, and terminal stop/exit-code consistency before accepting the machine. v15 and
  earlier are rejected.
- The checksum detects corruption only; **snapshots are trusted host artifacts**, not
  authenticated messages. Do not feed untrusted snapshot blobs to `restore()`.
- Portable `.dinoesnap` artifacts (format **1**, `dinoe-artifact`) wrap the exact snapshot
  v17 payload in a deterministic envelope: 8-byte `DINOSNAP` magic, `u16` format 1, `u16`
  flags 0, `u32` manifest length (1..=64 KiB), `u64` snapshot length (1..=384 MiB), a
  canonical compact JSON manifest
  `{"format":1,"kind":"live-machine","snapshotVersion":17,"snapshotBytes":N}` (exact field
  order; unknown/missing/duplicate fields rejected), the raw snapshot payload, and a
  32-byte SHA-256 trailer over all preceding bytes. Maximum artifact size is
  `384 MiB + 24 + 64 KiB + 32`; lengths are checked before slicing/allocating and
  truncated/trailing/bad-magic/format/flags/version/manifest/digest inputs fail with typed
  `ArtifactError`s. No timestamps, host paths, hostnames, PIDs, OS or tool versions enter
  the envelope; identical machine states encode byte-identically across native and WASM.
  SHA-256 detects corruption only — artifacts remain **unauthenticated trusted-local
  blobs**, and live host-mediated network state is rejected on encode/restore.

## Security model (M4b1)

- **Threat model:** the host/embedder and snapshots are trusted; the guest program and its
  syscalls are not. Guests never name host paths, sockets, host processes, env vars, or host
  clocks. `--rootfs` is a host-side copy into the private in-memory tree; as with preloaded
  files, its contents and symlink targets are treated as trusted host input. All syscall
  pointers are checked against `GuestMemory`; writes are atomic across pages; C strings stop
  at page boundaries and enforce `PATH_MAX=4096`; guest path strings must be UTF-8; symlink
  expansion is bounded at 40 and stays inside the tree.
- ELF loading is transactional, page-budget bounded before mapping, and rejects W^X,
  overlap, overflow, malformed `PT_INTERP`, and entry-not-executable. `execve` maps a fresh
  bounded address space and commits only on success; `#!` parsing and argument arrays are
  bounded. Page zero is never mapped. `mmap`/`mprotect` reject writable+executable mappings
  (`EACCES`). `MAP_SHARED` mappings are allowed only for readable regular files (writable
  fds for writable shared prot), anonymous objects and `/dev/zero`; writes write back through
  stable inode ids without host access. Mapping pages past EOF remain zero-filled instead of
  raising Linux `SIGBUS` (write-back clamps to current EOF); `madvise` remains a no-op.
- Work is bounded: instruction budget per engine `run` default 10M steps; CLI,
  MCP and TypeScript store execution share the bounded 500,000,000-step template
  budget (`TEMPLATE_DEFAULT_STEP_LIMIT`/`MAX_TOOL_STEPS`/`TEMPLATE_DEFAULT_MAX_STEPS`;
  `StepLimit` is resumable, explicit smaller budgets still stop deterministically),
  32,768 guest pages (128 MiB across all address spaces
  including ELF, interpreters, stacks, heaps and mmaps), 64 processes (zombies count until
  reaped), 256 live threads, 64 live pipes (64 KiB buffer each), 16 PTY pairs (64 KiB
  input/edit/output buffers each, 1024 EOF markers), 64 eventfd objects, 64 epoll instances
  (1024 interests each), 64 timerfd objects, 64 POSIX timers per process, 4 MiB captured
  output, 32 MiB per guest file, 128 MiB and 16,384 entries total filesystem, 1024 fds per
  process, 1024 iovecs, 1 MiB per read/write/sendfile call, 64 KiB per `getrandom`, 1024
  `ppoll` descriptors, bounded argv/envp. Process/thread/task bijection, one address space per thread group, global page
  budgets, pipe/eventfd/epoll/timerfd object refcounts including blocked-wait pins and
  epoll interest targets, timer clock/target/pending-signal invariants, pending signal
  metadata, epoll interest masks/exclusive/armed state/cursor, futex keys, retry-flag
  consistency, blocked-syscall descriptors, process proc metadata and VM-region/address-space
  protection coverage and all object limits are validated on snapshot restore; per-thread
  credentials are validated against the 64-group bound on restore. `/proc` is synthetic and
  read-only (no hidden MemFs access/mutation), device nodes are virtual (never host devices),
  cross-uid proc inspection is denied for sensitive entries, and default/imported device ids
  are bounds-checked.
- **Read-only image-cache consumers (M4b1):** the content-addressed cache
  (`images/refs.json`, `images/manifests/sha256/<hex>.json`, `images/blobs/sha256/<hex>`,
  image manifest/index format 1, canonical `DINOEFS` v3 blobs, encoded cap 384 MiB)
  is trusted-local state with SHA-256 integrity only, not authentication. Only
  host-side CLI `dinoe pull` (plus `image rm`/best-effort prune) writes it; CLI
  `create --image`, MCP `image_ls`/`sandbox_create({image})` and TypeScript
  `LocalImageCache`/`LocalSandboxStore.create({image})` are read-only and make no
  network requests. MCP accepts no host paths from callers and MCP cache
  metadata/errors expose no store paths; TS cache metadata omits store paths
  and TS errors follow existing local-store conventions (can include resolved
  cache/store paths). TS `LocalImageCache`/`LocalSandboxStore` constructors
  still take a local host store path and existing `rootfs`/`ociLayout` options
  remain host-path inputs. Rust consumers reuse
  `ImageStore`; the TypeScript reader independently enforces the same bounds:
  canonical reference parsing, real cache directories, bounded regular files
  with no symlink following, strict `refs.json` (format 1, ≤1024 refs, ≤512 KiB,
  strictly sorted canonical refs, 64-hex digests, no duplicate/unknown keys or
  non-integer numbers), strict ≤16 KiB manifests (format 1, `linux/arm64`,
  `sha256:` rootfs, provenance source/reference/license rules, manifest SHA-256
  equals filename), blob metadata ≤384 MiB, SHA-256 blob verification, WASM
  `FilesystemImage` decode/validation, canonical v3 re-encode equality and handle
  cleanup on failure. MCP maps cache I/O/corruption/not-found to messages with
  no store paths (corrupt -> `image cache is corrupt`; missing hints at `image_ls`
  or host-side `dinoe pull`). Validation failures leave no sandbox/cache writes;
  the 500M template budget is a finite per-call step bound, not a new network or
  syscall surface, and WASM ABI **11** / snapshot **v17** / 131 syscalls are
  unchanged by M4b1.
- PTY/devpts are synthetic bounded kernel objects: `/dev/pts` entries are kernel-created
  char nodes (136:N) with opener ownership/mode 0620; guest create/unlink/link/rename/chmod/
  chown/utimens under `/dev/pts` is denied; node allocation/new descriptor/refcounts are
  bounded by `max_ptys`/`max_files` and validated on snapshot restore (including ctty and
  node correspondence). Terminal bytes flow only through explicit kernel buffers; host
  terminal I/O lives in the CLI/embedder driver (`rustix` safe termios/poll) and no host
  terminal descriptor enters the engine. Session snapshots (`session.dinoesnap`) are
  `.dinoesnap` format v1 artifacts wrapping the max 384 MiB raw core snapshot v17 (legacy
  raw v17 accepted for read compatibility and rewritten on next session save): canonical
  manifest + SHA-256 trailer + full core
  validation (with FNV-1a-64 inside the raw snapshot) detect corruption only, not
  authentication. Live `.dinoesnap` files are **unauthenticated trusted-local blobs** —
  no HMAC/signature/key management exists, and untrusted artifacts must not be restored.
  Detached sessions are single-writer per sandbox and block conflicting
  `exec`/`snap`/`fork` operations; concurrent writers across processes/instances are not
  serialized by a lock and must be serialized externally. Host-attached terminal input is external input
  like stdin/network completions; host-side resize queries expose only window dimensions.
- AF_UNIX local IPC is fully in-kernel and deterministic: guest AF_UNIX sockets never touch
  host sockets, paths or network interfaces. Pathname bind/connect enforce guest DAC
  create/traverse/write rules, symlinks follow on connect but never on bind, stale path
  nodes become `ECONNREFUSED`, and abstract names are scoped per socket type.
  Queue/backlog/socket-count/address/header bounds are enforced on every operation; blocked
  waits pin objects through snapshot validation and interrupt cleanly on signals; every
  snapshot restore revalidates refs, peer links, bindings, queues and blocked-wait targets.
- Host-mediated TCP and UDP are explicit and default-deny: the kernel's `NetworkPolicy`
  allows only exact canonical literal IP + port + TCP/UDP rules in outbound and exact
  concrete literal local IP + port TCP/UDP rules for inbound (combined max 64; no DNS,
  hostname, wildcard, CIDR, port 0, proxy, or environment input; IPv4-mapped IPv6 policy
  literals canonicalize to IPv4, while mapped guest bind/listen literals are rejected). For
  outbound, checks happen before enqueueing any request (`EACCES` on denial) and the
  kernel never performs host socket/path/process I/O. For inbound, `bind` requires an
  exact inbound rule (else `EACCES`), rejects wildcards/mapped/port-0/guest conflicts
  synchronously, reserves the endpoint in the kernel, and emits a validated host bind op
  (`TcpListen` for TCP; blocking `UdpBind` for UDP, whose host errors surface
  synchronously); IPv6 listeners/UDP binds force single-stack `IPV6_V6ONLY=1`.
  Backlog is clamped to 127 with effective capacity `backlog+1` (hard 128); one standing
  `TcpAccept` pre-allocates each child socket id, pending accepts reserve socket/request
  budget slots, and completions are strictly validated (listener-local/bind-endpoint
  equality, canonical same-family peer/source, queue bounds, refcounts). Guest addresses
  are bounded and canonicalized (IPv4-mapped IPv6, `IPV6_V6ONLY`, rejected unspecified/
  multicast/broadcast/link-local/port 0); UDP send/receive queues (32 datagrams/64 KiB),
  payload limits (65507/65527), source policy/peer filters, bounded learned-peer reply
  sets (kernel 64, host 128, FIFO-unique) and request-budget/Close reservations are
  kernel-enforced; malformed requests, completions, codecs, guest pointers and snapshot
  blobs are rejected without panics. Host TCP/UDP transports independently re-check the
  same allowlists before touching OS sockets (including concrete listener/bind endpoints
  and transport-side inbound allowlists), never enable UDP reuse sharing, enforce their
  own UDP source/learned-reply filters/bounded queues and TS per-listener bounded accept
  queues, and own all OS resources (connect timeout, bounded socket state, destructor/
  close/dispose cleanup). WASM ABI 11 remains **zero-import**: no socket/network or
  host-terminal imports exist; host JS explicitly supplies promises/transports and
  explicit `dinoe_sandbox_tty_*` and snapshot/restore (`dinoe_sandbox_snapshot_len`/
  `_copy`, `dinoe_sandbox_load_snapshot`, `dinoe_sandbox_step_limit`) byte buffers
  (0 imports, 82 exports = 79 functions + memory + 2 globals). `snapshot()`/`restore()`/host
  `Sandbox::fork()` reject live network state (v17 rejects all UDP server/TCP server/
  client/listener pending or accepted state; host-attached PTY state is snapshot-safe),
  and guest `fork(2)` shares descriptors/queues only within the deterministic kernel.
  Named-store `exec` and MCP remain network-free/default deny (no network policy/transport
  exposed).
- Host-side registry pulls are explicit, bounded host actions only: every registry, token
  realm and redirect target host/port must be allowlisted; HTTPS is required except opt-in
  loopback HTTP; env proxies and automatic redirects are disabled; TLS verification/custom
  CA bypass is absent; Authorization is stripped cross-origin; anonymous Bearer token
  exchange only; response headers/bodies/challenges/tokens/redirects/timeouts are bounded;
  tokens stay in memory for one pull and errors never echo tokens or unbounded bodies.
  Guest syscalls still have no network path; MCP tools never accept host paths or network
  image references.
- Historical audit scope M3g: deterministic cooperative execution on a single host thread
  (no host concurrency/threads); no networking/sockets or host filesystem access from
  guests; guest
  threads and processes can block only through modeled kernel objects (pipes, eventfd,
  `wait4`, `ppoll`, `epoll`, `futex`, `rt_sigsuspend`, blocking sleeps and timerfd reads),
  and all-blocked states without a wake-capable deadline terminate as `Deadlock`. The host-side control plane validates names, manifests (format 2 exact fields,
  types, id ranges, group bound; format 1 compat), images, sizes, UTF-8, and
  symlink/metadata types before trusting stored data; store blobs are bounded and decoded
  without panics. Filesystem mode/uid/gid metadata is enforced as a Linux DAC boundary for
  guest syscalls (owner/group/supplementary/other bits, path traversal search, sticky,
  setgid inheritance, protected hardlinks, chown/chmod/utimensat/access, setuid/setgid
  `execve`), with root modeled as effective uid 0 holding the listed capabilities; host
  initial program launch remains trusted preload and host preloads preserve mode bits but
  use deterministic ownership/timestamps. Open descriptors are path-based (permissions are
  checked at open/create). MCP tools never accept host paths and enforce a 32 MiB
  message-line limit. MCP snapshot transfer tools add strict argument schemas and bounded
  chunked base64 transfer without raising that line bound: at most 4 active transfers
  and 4 live in-memory sessions, raw chunks 1..=512 KiB (`MAX_TRANSFER_CHUNK_BYTES`),
  transfer totals 1..=`MAX_ARTIFACT_BYTES`, reserved transfer bytes capped at
  `MAX_ARTIFACT_BYTES`, exact offset/order checks, export blocked while queued input is
  pending, abort cleanup, and restored unbound sessions that reject `close {save:true}`;
  non-tty or malformed/invalid imports fail closed and consume the transfer, and
  restored MCP sessions require a tty-attached artifact. No host paths/timestamps appear
  in artifacts. The interpreter is not constant-time;
  deterministic RNG is not for secrets. Phase 0 (2026-12-25) added three independent read-only code audits plus
  two independent re-reviews, deterministic fuzz corpora, Miri over the WASM FFI
  boundary, `cargo-deny` dependency policy, and coverage-guided libFuzzer targets
  (see `docs/security/README.md` and `docs/research/2026-12-25-phase0-security-audit.md`);
  this is not a production deployment audit or third-party certification, and
  residual trust-model limits remain documented.

## Known gaps and deviations

Not yet implemented (see the design doc roadmap): authenticated `.dinoesnap` envelopes
(HMAC/signatures/key management) and snapshots of live host-mediated network state,
online guest package provisioning (no guest DNS/hostnames or ambient
proxy; the refreshed 0.18.0 gap battery shows offline `apk` gets past the database lock and
records unsupported `mount`/`umount2` 39/40 plus the non-repository package warning; M4a2
adds host-side offline pinned templates, not in-guest `apk`), full PTY parity (bounded
subset in §30: no job-control stop/continue, packet mode, non-N_TTY line disciplines,
baud/flow-control/`VMIN`/`VTIME` timing or SIGHUP hangup; MCP sessions are in-memory
pull-polled and CLI `--tty` has no JSON report), UDP `listen`/`accept`/`accept4` (remain `EOPNOTSUPP`), raw/ICMP sockets,
proxy/environment network configuration, capability sets/user namespaces,
`statx`, block/FIFO nodes and socket nodes in filesystem images, the full Linux `/proc`
schema (including `/proc/net/unix`), xattrs/ACLs, `O_PATH`/`O_TMPFILE`, private registry
credentials/auth, x86-64, KVM/HVF, wall-clock cancellation, a browser demo page,
daemon/remote backends, and hosted services. Host-mediated TCP and UDP clients and TCP
server/listeners plus UDP server `bind` sockets are implemented (M3h2c/M3h2d, 0.17.0),
default-deny with explicit per-endpoint allow rules; named-store/MCP exec remains
network-free.
M4a1 (0.18.0) adds a host-side content-addressed image cache (`dinoe pull`/`image ls|rm`/
`run <cached-image>`), read-only `doctor`, typed JSON errors/hints and agent docs.
Deviations/limits: the cache is read-only across CLI `create --image`, MCP
`image_ls`/cached create and TypeScript `LocalImageCache`/cached create (M4b1);
cache **writes/pull** remain CLI-only (`dinoe pull`) and MCP/TS have no cache
write/pull API (in M4a1/M4a2 no MCP/TS cache API existed at all). OCI runtime
config (`Entrypoint`/`Cmd`/`Env`/`WorkingDir`/`User`) is not applied (default `/bin/sh`);
digest-pinned cache refs are registry-only and immutable; `flock` is an advisory no-op
without cross-process exclusion; `statfs`/`fstatfs` report deterministic synthetic values
derived from sandbox limits/usage, not host capacity. The cache is trusted local state
with content-digest integrity (FNV/SHA-256 integrity only, not authentication); it rejects
symlinks/non-regular/oversized/unknown entries and never stores host paths.
M4a2 (0.19.0) adds the bounded template profile (128 MiB fs, 32 MiB file, 16,384 files,
16 PTYs), deterministic PTY/devpts/termios subset, host-attached sessions, WASM ABI 10
TS tty API and bounded MCP session tools; snapshot v17 adds PTY/ctty/max_ptys state.
M4a3 (0.20.0) adds live `.dinoesnap` artifacts end-to-end: pure `dinoe-artifact` format
v1 codec (canonical manifest + SHA-256 trailer around snapshot v17, raw payload max
384 MiB), CLI `snapshot export|inspect|import|fork|restore`, store `session.dinoesnap`
wrapper with legacy raw v17 read compatibility and transactional import/fork, WASM **ABI 11**
(0 imports, 82 exports/79 functions) + TypeScript `Sandbox#snapshot()`/
`Sandbox.restore()` and exported format constants, and six bounded chunked MCP snapshot
tools (16 tools total at 0.20.0, 512 KiB chunks, 4 active transfers, 4 live sessions, non-durable
ephemeral restored sessions from tty-attached artifacts; non-tty imports rejected and
consume the transfer). Artifacts are **unauthenticated trusted-local blobs**
(SHA-256 detects corruption, not origin; live network state rejected; no HMAC/signature/
key management), and no host paths/timestamps/OS enter artifacts. There is no
cross-process store lock, so overlapping `shell`/`exec`/`snap`/`fork` or control-plane
writers on one store can race and lose updates and must be serialized externally. Host-attached terminal input is
explicit external input, and old cached images without `/dev/ptmx` still support host
`--tty` but need repulling for nested guest PTY allocation. `doctor` reports PTY/session
capability true with the bounded-subset reason, validates detached sessions and counts
them. Session finalization prepares the synced image temp, removes the detached marker
before committing the image rename (best-effort snapshot restore on rename failure), so
no stale session snapshot can overwrite newer filesystem state.
M4b1 (0.21.0) adds read-only cached template access across surfaces: CLI
`create NAME --image REF` (mutually exclusive with rootfs/OCI/registry flags;
existing overlays preserved), MCP `image_ls` (17 tools total) and optional
`sandbox_create {image}` with inline overlays, TypeScript read-only
`LocalImageCache` (`list`/`info`/`get`) plus `LocalSandboxStore.create({image})`,
and a shared bounded **500,000,000**-step template budget for CLI/MCP/TS store
execution (`TEMPLATE_DEFAULT_STEP_LIMIT`/`MAX_TOOL_STEPS`/
`TEMPLATE_DEFAULT_MAX_STEPS`) while core/SDK defaults stay **10,000,000**.
Cache reads validate canonical references, strict refs/manifests, bounds,
digests and canonical `DINOEFS` v3 without mutating the cache or using the
network; only host-side provisioning via `dinoe pull` writes the cache (`image
rm`/best-effort prune removes entries); cache format/layout, snapshot **v17**, WASM ABI **11** (0 imports, 82
exports = 79 functions + memory + 2 globals), 131 syscalls, sandbox manifest 2
and image manifest/index 1 are unchanged. Clean-tree M4b1 measured evidence is
recorded at `bench/results/raw/m4b1_template_access.json` (raw `git_head
55f221c`, evidence commit `54e4a24`, `2026-12-26T12:42:26Z`, all 10 checks true,
full local gate matrix PASS); measured docs `8041c4a`, review docs
`2439b45`/`da6e23f`; reviews closed (fresh read-only reviews A/B, final
whole-branch review Ready to merge, scoped re-review PASS); branch
`m4b1-template-access` (tip `da6e23f`) merged to `main` as `f792445` with green
GitHub Actions delivery run `51954091632` on `f792445`; docs-only follow-up CI
verified green before final delivery. MCP/TS cache
writes/pulls, OCI runtime
config application, authenticated artifacts and online guest package/DNS/TLS
remain gaps; single-writer stores/caches still have no cross-process lock.
M3b OCI import is **local-layout filesystem import**; M3g adds **host-side, policy-gated
registry pulling** (pull-only OCI Distribution subset, explicit registry/token/redirect
host allowlist, no guest network) through `create --oci-image` and
`LocalSandboxStore.create({ ociImage, registryPolicy })`. Neither applies OCI runtime
config (layer modes/owners are enforced by guest syscalls; numeric identity flags configure
execution).
glibc dynamic binaries are untested and not claimed; dynamic userland support is verified for
AArch64 musl (`ld-musl`, PIE and non-PIE) only.

Intentional M2b2 deviations and limits:

- **Persistent state model:** a named sandbox persists a guest filesystem image plus its
  manifest seed. Each `exec` starts a fresh deterministic machine (`pid 1`, cwd `/`, default
  umask, clock starting at 0, RNG seeded from the manifest or `--seed` override); processes,
  fd tables, pipes, eventfds, epoll instances, zombie table and clock/RNG position are not
  persisted. Named `snap`/`fork` are immutable **filesystem** checkpoints, not live process
  checkpoints. Full live-machine snapshots remain available in the engine API and as
  `.dinoesnap` CLI/TS/WASM/MCP artifacts (M4a3; CLI `shell` persists detached sessions).
- **Control store:** no daemon, streaming exec, PTY, wall-clock timeout, or concurrent
  mutation arbitration. Writes use atomic temp+rename/hard-link and exclusive create, so
  concurrent operations cannot corrupt a store, but concurrent mutations of the same
  sandbox are last-writer-wins. The M4a1 image cache is single-writer host state: concurrent
  image mutations can lose ref updates or race pruning and require external serialization.
  Store names are lowercase `[a-z0-9][a-z0-9_-]{0,63}`.
  Manifests use canonical JSON format 2
  `{"format":2,"name":"...","seed":"<u64 decimal>","uid":<u32>,"gid":<u32>,"groups":[...]}`
  (format 1 remains readable with default identity 1000/1000/empty); filesystem images are
  `DINOEFS\0` v3 (v1/v2 blobs still decode with default metadata) with FNV-1a-64 checksum
  (corruption detection only, **not authentication**). The store is trusted local
  state; symlinked sandbox/manifest/image/snapshot entries and symlinked `sandboxes/` or
  `snapshots/` directories are rejected rather than followed. Temp files/dirs are
  dot-prefixed and ignored by `ls`. Store root defaults to `$DINOE_STORE`, then
  `$XDG_STATE_HOME/dinoe`, then `$HOME/.local/state/dinoe`; the TS `LocalSandboxStore`
  requires an explicit directory.
- **CLI/SDK semantics:** `exec` treats `PROGRAM` as a guest path resolved inside the stored
  image (symlinks expanded, regular file required; the lexical argument is argv[0]). Host
  rootfs/file preloading is bounded by default limits (regular files only, max file bytes,
  total bytes/entries, path/target length, depth 256). Guest nonzero exits/faults/step-limit/
  deadlock still persist guest filesystem writes; host/build errors leave state unchanged.
  `--seed` on `exec` is per-call only; `--uid`/`--gid`/`--group` on `exec` are per-call
  overrides (not persisted; any `--group` replaces the list); `fork` copies the manifest
  identity; `snap`/`fork` do not copy snapshots. `snap` requires
  either `SNAPSHOT` or `--list`. SDK `maxSteps`/`maxOutputBytes` are limited to `u32` by the
  WASM ABI; `LocalSandboxStore` has the same semantics/store format as the Rust control plane
  and is Bun/Node-only (the main SDK entry stays browser-safe). `run`/`create` now reject
  non-regular host rootfs entries and over-limit host files before reading them. Guest
  symlink expansion that would resolve past `PATH_MAX` returns `ENAMETOOLONG`; guest writes
  are therefore always encodable when an `exec` finishes.
- **MCP:** stdio transport only (no Streamable HTTP/SSE), implemented as a dual-era server:
  legacy `initialize`/`notifications/initialized` with protocol versions `2025-11-25` and
  `2025-06-18` (unsupported requested versions negotiate to `2025-11-25`) and modern
  `2026-07-28` stateless requests (`_meta` protocol version + client capabilities,
  `server/discover`, `resultType:"complete"`, `ttlMs`/`cacheScope`, `serverInfo` in result
  `_meta`, JSON-RPC `-32022` for unsupported versions, `-32602` for missing metadata/unknown
  tools). Legacy requests may carry non-reserved `_meta` such as `progressToken`; reserved
  `io.modelcontextprotocol/*` keys select the modern path. Tool input/business errors are
  `isError:true` results; unknown tools/methods are protocol errors. `sandbox_create`
  pre-validates entry/file/byte limits before image construction, and `sandbox_exec` enforces
  the 500,000,000 template-budget cap (`MAX_TOOL_STEPS`) on `maxSteps` and a
  16 MiB cap on `maxOutputBytes` (no wall-clock timeout or
  cancellation for `sandbox_exec`). Tool order is fixed/deterministic; messages are
  newline-delimited and capped at 32 MiB; EOF exits cleanly; unknown notifications are
  ignored. M4a2 added the four bounded in-memory pull-polled PTY session tools
  (`sandbox_session_start/send/resize/close`; 4 sessions, 1 MiB input, 16 MiB output/call,
  500M template steps/call, output status `pty_wait`/`step_limit`/`output_limit`; `close {save:true}`
  persists filesystem; guest exit/fault/deadlock persists and retires; non-durable across
  server restarts; live sessions block conflicting `exec`/`snap`/`fork`). M4a3 brought the
  surface to sixteen tools with six bounded chunked snapshot transfer tools
  (`sandbox_session_snapshot_start`, `sandbox_snapshot_export_read`,
  `sandbox_snapshot_import_start/write/finish`, `sandbox_snapshot_transfer_abort`):
  canonical standard-base64 raw chunks up to 512 KiB, at most 4 active transfers and 4
  live sessions, reserved transfer bytes capped at `MAX_ARTIFACT_BYTES`, the 32 MiB
  JSON-RPC line bound unchanged, export blocked while queued input is pending, restored
  sessions ephemeral/unbound (`sandbox:null`) and rejecting `close {save:true}`, invalid
  or non-tty imports rejected and consuming the transfer (restored sessions require a
  tty-attached artifact; use `dinoe snapshot restore` for non-tty snapshots), all
  sessions/transfers in-memory non-durable. M4b1 adds read-only `image_ls` (seventeen
  tools total) and optional `sandbox_create {image}` for cached references (cache-only,
  no pull, inline overlays; non-image behavior unchanged); cache I/O/corruption errors
  never expose store paths. Tools never accept host filesystem paths
  (`sandbox_create` accepts inline UTF-8/base64 files/dirs/symlinks and validated cached
  image references only); host-rootfs creation remains a CLI/SDK operation sharing the
  same store. MCP does not expose file read/write/list tools or arbitrary host access.

Intentional M3c deviations and limits (supersedes M3a metadata-only limits):

- **Simplified capabilities:** effective uid 0 is treated as holding the required effective
  capabilities (`CAP_CHOWN`, `CAP_DAC_OVERRIDE`, `CAP_FOWNER`, `CAP_FSETID`, `CAP_SETUID`,
  `CAP_SETGID`, `CAP_KILL`); non-root holds none. No `capget`/`capset`, file capabilities,
  ambient capabilities, securebits, user namespaces, LSM/SELinux, ACLs or xattrs; no
  `no_new_privs`/`MS_NOSUID`/ptrace suppression (all guest filesystems are suid-enabled; no
  ptrace). Root can read/write despite mode bits, but regular-file execute requires at
  least one `0111` bit (`access(2)` with real uid 0 follows the same rule). `setfsuid` can
  change ownership/access checks without granting root capabilities.
- **Credentials:** per-thread Linux credentials with raw syscall semantics (libc
  multi-thread setxid broadcast helpers that rely on signals/syscalls outside Dinoe's
  surface are not claimed); numeric IDs/groups only; at most 64 supplementary groups;
  `setgroups` is root-only, rejects reserved `(gid_t)-1` (`u32::MAX`) IDs and stores groups
  sorted; zero-group `getgroups` with a NULL buffer returns 0; `getresuid`/`getresgid` write
  outputs sequentially; `setresuid`/`setresgid` use Linux's exact no-op test and otherwise
  resynchronize fsuid/fsgid; `setreuid`/`setregid` retain saved IDs when the effective
  argument is `-1` and the real argument is absent; `access` uses real IDs/groups while
  `AT_EACCESS` uses effective/filesystem credentials.
- **Exec and host preloads:** guest `execve` checks execute permission on the program and
  shebang/`PT_INTERP` interpreters, honors backed setuid/executable-setgid bits (script bits
  ignored; interpreter bits honored), copies effective IDs to saved IDs, syncs
  fsuid/fsgid and reports `AT_SECURE`; failed exec is fully transactional (credentials and
  RNG unchanged). Host-side initial program launch (`run`, store `exec`, builder program
  bytes, initial dynamic-loader resolution) is trusted host preload and does not check
  guest file execute/setuid bits. Host rootfs (including its root directory mode)/`--file`
  preloads preserve permission bits (`mode & 07777`) but not host ownership or timestamps:
  owner/group stay deterministic 1000/1000 and timestamps deterministic, so a host file with
  setuid bits keeps the bit but its owner remains 1000 unless identity is configured. Inline
  preloads without explicit modes stay 0644/0755; explicit `--dir`/`dirs` extras leave
  existing directory metadata untouched; symlinks stay 0777.
- **Filesystem limits (M3c; device/proc/mknodat parts superseded by M3e):** no `statx`,
  xattrs/ACLs or file capabilities; M3e adds char devices, `mknodat` and synthetic `/proc`
  (block/FIFO/socket nodes remain absent). Protected hardlinks
  allow root/owner or read+write-accessible non-suidexec regular-file sources. Open
  descriptors remain path-based: access is checked at open/create, later chmod/chown does not
  revoke an existing descriptor, and fd I/O follows the path if replaced (unlinking/renaming
  the path makes later fd I/O fail even when another hard link remains). atime is stored and
  settable but reads do not auto-update it (noatime). `utimensat` with both `UTIME_OMIT` is a
  no-op; legacy `fchmodat` ignores the flags register while `fchmodat2` handles
  `AT_SYMLINK_NOFOLLOW`/`AT_EMPTY_PATH`.
- **OCI runtime config/identity:** OCI `User`/`Entrypoint`/`Cmd`/`Env`/`WorkingDir` remain
  unapplied; layer file modes/owners are enforced by guest syscalls and execution identity
  is configured with numeric `--uid`/`--gid`/`--group`, manifest identity, SDK/MCP options
  or builder credentials.
- **Storage/version (at M3c; superseded by M3e and M3f):** snapshot version was 7; M3e
  shipped snapshot v9, `DINOEFS` v3 (v1/v2 decode), manifest format 2 (format 1 readable),
  WASM ABI 5, 113 syscalls and workspace/SDK version `0.10.0`; M3f ships snapshot v10,
  `DINOEFS` v3, manifest format 2, WASM ABI 5, 114 syscalls and version `0.11.0`.

Intentional M3d timer/clock deviations and limits (supersedes earlier sleep/timer statements):

- **Virtual time model:** wall time (`CLOCK_MONOTONIC`/`CLOCK_BOOTTIME`/`CLOCK_REALTIME`)
  advances only when all tasks are blocked (scheduler jumps to the earliest wake-capable
  deadline) or when an already-due absolute timer/sleep is armed; it does not advance while a
  guest busy-loops, so wall POSIX/interval timers/timerfds cannot fire during CPU loops
  (Linux wall timers can). CPU clocks/timers do fire during loops: one retired guest
  instruction is exactly 1 ns of process and thread CPU time; there is no user/system CPU
  split, host sampling, clock-tick quantization or Linux's +1-tick CPU-timer arm offset.
  `ITIMER_VIRTUAL` and `ITIMER_PROF` both use deterministic process CPU time.
- **Clock IDs:** `clock_gettime`/`clock_getres`/`clock_nanosleep` support clocks 0/1/2/3/7
  (`REALTIME`, `MONOTONIC`, `PROCESS_CPUTIME_ID`, `THREAD_CPUTIME_ID`, `BOOTTIME`) with 1 ns
  resolution; TAI/raw/coarse/alarm clock IDs return `EINVAL` for those calls. `timer_create`
  accepts 0/1/2/3/7, returns `EOPNOTSUPP` for raw/coarse clocks 4/5/6, `EPERM` for alarm
  clocks 8/9 (Dinoe's simplified root capabilities omit `CAP_WAKE_ALARM`), and `EINVAL` for
  TAI 11 and other IDs. `timerfd_create` accepts 0/1/7, returns `EPERM` for alarm clocks 8/9
  and `EINVAL` for all others. Alarm clocks are not usable without `CAP_WAKE_ALARM`.
- **Timespec/timeval bounds:** durations must fit in `u64` nanoseconds; overflowing
  `timespec`/`timeval`/`itimerspec` conversions return `EINVAL` (Linux clamps to `KTIME_MAX`).
  Periodic deadlines/ticks saturate at `u64` limits. Disarmed `SIGEV_NONE` timers report
  strict zero remaining and zero interval (Linux exposes a stale internal hrtimer expiry
  quirk). `timer_settime` and `clock_nanosleep` ignore unknown flag bits except
  `TIMER_ABSTIME` (verified Linux kernel behavior; man pages are stricter); `timerfd`
  flags are strictly validated. `timerfd` `TFD_TIMER_CANCEL_ON_SET` is accepted but never
  cancels because there is no guest `clock_settime`/discontinuity; `TFD_IOC_SET_TICKS` is
  absent (`ioctl` returns `ENOTTY`).
- **Signals/siginfo:** standard signals still coalesce (no queued realtime payloads). POSIX
  timer signals carry `si_code=SI_TIMER (-2)`, `si_timerid`, `si_overrun` and `si_value`;
  interval-timer signals carry `si_code=SI_KERNEL (128)` with zero timer/sender fields; user
  `kill` signals keep `SI_USER (0)` and sender pid/uid and fault `si_addr` remain
  unpopulated. At most one signal is tracked pending per timer; while pending, a periodic
  timer is inactive and computes overrun/rearms on dequeue (`floor((now-expiry)/interval)`).
  Multiple timers sharing the same pending signal coalesce into one handler delivery (all
  matching timers finalize/rearm and record overrun; only the delivered timer's fields are
  in that frame). A pending timer signal whose disposition becomes `SIG_IGN` is flushed and
  periodic timers rearm past `now`; ignored timers at expiry never queue (one-shot stops,
  ignored interval timers stop retaining interval). `SIGEV_THREAD` is accepted by the raw
  kernel syscall as process-directed signal delivery; Dinoe does not create libc helper
  threads (libc normally emulates `SIGEV_THREAD` via `SIGEV_THREAD_ID`). `SIGEV_THREAD_ID`
  targets a live thread in the caller's process; if that thread exits, timers targeting it
  (including the creating thread of `CLOCK_THREAD_CPUTIME_ID` timers) stop without firing
  and pending private signals disappear. `timer_create` with alarm clocks writes the
  allocated timer ID before returning `EPERM` and consumes IDs on failed sigevent
  validation, matching probed Linux behavior; per-process timer limit is 64 (`EAGAIN`).
- **Blocking sleeps:** `nanosleep`/`clock_nanosleep` now block like other kernel waits, can
  be snapshotted mid-sleep, yield to sibling threads and wake at virtual deadlines; caught
  signals interrupt with `-EINTR`, write remaining time for relative sleeps (invalid
  remaining pointer then returns `-EFAULT`), and `TIMER_ABSTIME`/NULL remaining pointers are
  ignored. Successful and zero-duration sleeps leave the remaining pointer untouched
  (previous Dinoe always zeroed it; Linux leaves it untouched). `SA_RESTART` remains
  unhonored. Process-CPU-clock sleeps advance as sibling threads execute; a thread sleeping
  on its own `CLOCK_THREAD_CPUTIME_ID` cannot self-advance and only a signal/other event can
  wake it. Wall timers that cannot wake anyone (unobserved periodic timerfds, `SIGEV_NONE`,
  ignored signals) do not keep an all-blocked scheduler spinning; such states terminate as
  deterministic `Deadlock` once no wake-capable deadline remains.
- **Timer objects/fds:** at most 64 live timerfds system-wide and 64 POSIX timers per
  process. `timerfd` supports 8-byte tick reads/scattered `readv`, `POLLIN`/`EPOLLIN` only
  when ticks > 0, `F_SETFL` shared nonblocking state, noop `lseek` returning 0, synthetic
  `S_IFREG|0600` `fstat`, `write`/`writev` `EINVAL`, and dup/fork/epoll/blocked-read
  refcounts. Blocked `TimerFdRead` waits pin the timer object; like other blocked syscalls,
  retries look up the descriptor by number, so closing/reusing it from another thread
  returns `EBADF` or acts on the replacement descriptor rather than completing on the
  original open file description.
- **Persistence/version (at M3d; superseded by M3e and M3f):** M3d shipped snapshot v8, WASM
  ABI 4 and `DINOEFS` v2; M3e shipped snapshot v9, WASM ABI 5 and `DINOEFS` v3 (v1/v2
  decode), manifest format 2; M3f ships snapshot v10, WASM ABI 5, `DINOEFS` v3, 114 syscalls
  and version `0.11.0`. `alarm(2)` is a libc
  wrapper over `setitimer(ITIMER_REAL)` (no asm-generic syscall); `signalfd`, `pselect6` and
  `select` remain absent.

Intentional M3e procfs/device deviations and limits:

- **Procfs:** single read-only synthetic `/proc` mount (shadows preloaded content); no mount/
  namespace/sysfs/net/cgroup configurability, no `/proc/<tid>` root entries, no `smaps`/
  `numa_maps`/`pagemap`/`kcore`/`mem`, no writable proc files, no `PR_SET_NAME`/comm writes;
  unsupported names return `ENOENT`. Generated content uses Linux field names/order with
  deterministic synthetic values (simplified caps, CPU/memory accounting, `SigQ`, statm/data);
  `cmdline`/`environ` are truncated at 64 KiB and each generated file at 1 MiB; initial
  builder/host-launch executables without a guest path use `/memfd:dinoe`; initial ELF
  segments have no path label in maps (guest `mmap` paths, `[heap]`, `[stack]` are shown).
  Proc write opens return `EACCES` for every file; mutations return `EACCES`/`EXDEV` rather
  than exact per-file Linux errnos; cross-uid access to `fd`/`fdinfo` directories and their
  entries is denied (`EACCES`) and fdinfo reports full `F_GETFL` status flags (including
  `O_LARGEFILE`/`O_NONBLOCK`/`O_APPEND`). `/proc/self/fd/N` and `/dev/std{in,out,err}` stat
  reports `S_IFIFO|0600` for stdio/pipes matching `fstat`, with shared synthetic inodes.
  Open proc fds are path-based and can fail after target reaping; device/proc descriptors
  are path-based too, so unlinking or replacing the path behind an open device fd makes
  later I/O/fstat fail or observe the replacement. Cross-uid inspection uses a simplified
  uid+group FSCREDS match (no dumpable/LSM nuances). Preloaded content under `/proc` is
  shadowed and never executable via `execve` or `#!` interpreters.
- **Devices:** only `null/zero/full/random/urandom/tty` have behavior; other valid char ids
  open `ENXIO`; no block/FIFO/socket nodes; `mknodat` supports char and regular nodes only.
  `ioctl` is `ENOTTY` for all devices; random/urandom share deterministic SplitMix64 with
  `getrandom` and ignore writes; at M3e `/dev/zero` mmap was private-only (M3f adds shared
  `/dev/zero` and anonymous shared mappings); no splice/sendfile device
  fast paths. New images/builder sandboxes seed `/dev` defaults; `MemFs::new()` and old v2
  images keep their tree until explicit nodes are added; explicit preloads (including
  host/OCI rootfs symlinks such as `/dev/fd` and preloaded files) win over the built-in
  defaults, and `/dev` defaults are filled only for missing paths. Device/proc descriptors
  are path-based (see Procfs above); a preloaded regular `/dev/null` overrides the built-in
  device.
- **Images/import/version:** `DINOEFS` v3 adds canonical char-device groups (v1/v2 decode);
  snapshot v9 (at M3e; superseded by M3f snapshot v10) adds process
  exec/cmdline/environ/comm/VM-region and char/proc fd state and
  rejects v8 and earlier; snapshot validation requires canonical device/proc fd paths
  (device paths may not name `/proc`), bounded/sorted valid VM regions with canonical
  labels/offsets, and exact page-protection coverage. Host rootfs char-device decoding
  supports Linux/macOS only and
  still rejects block/FIFO/socket entries; OCI accepts char entries with zero size and
  12/20-bit ids; CLI `--device` mode is octal (default 0666); MCP has no new device-extra
  arguments (rootfs/OCI carry devices). AArch64 `fcntl` flags now match `arch/arm64`
  (`O_DIRECTORY`/`O_NOFOLLOW`/`O_DIRECT`/`O_LARGEFILE` corrected); `F_GETFL` reports
  `O_LARGEFILE` for files/directories/devices/proc files like Linux. VM tracking is capped
  at 16,384 regions per process: operations that would split beyond the cap fail with
  `ENOMEM` (`mprotect`/`mmap`/`munmap`; `brk` returns the previous break) without partial
  state. WASM ABI 5 adds char-device builder/image exports plus
  `dinoe_fsimage_new_empty`/`dinoe_fsimage_add_default_devices`; manifest format 2 and store
  layout unchanged; workspace/SDK `0.10.0`, 113 syscalls at M3e (superseded by M3f:
  snapshot v10, 0.11.0, 114 syscalls). See spec §17 and
  `docs/research/2026-12-24-m3e-proc-devices.md`.

Intentional M3f shared-mapping deviations and limits:

- **Coherence model:** no page-cache eviction/swap or fault-driven page-in; shared mappings
  keep plain serializable per-page metadata (`SharedBacking::File`/`Anonymous`, page offset,
  dirty) and core reconciles dirty pages after each CPU step/syscall/signal/fault boundary,
  refreshing clean file pages when the kernel filesystem generation changes. Single-threaded
  deterministic execution makes boundaries exact; lock-free user-space concurrency is an
  ordinary guest responsibility.
- **EOF/SIGBUS:** pages past EOF stay accessible zero-filled instead of raising `SIGBUS`
  (existing deviation). Shared write-back never extends a file and clamps to current EOF;
  bytes in a partial tail page beyond EOF are discarded on truncate/extension refresh.
  `msync` validates flags/alignment/VMA gaps like probed Linux; overflowing ranges return
  `ENOMEM` instead of Linux's wrap-edge result. `MS_ASYNC`/`msync(0)` are accepted but
  write-back is immediate; `madvise` remains a no-op. File mappings whose aligned
  offset+length overflows return `EOVERFLOW` like probed Linux, and `MAP_FIXED` validates
  file offset/data before replacing memory so error paths leave the old mapping intact.
- **Mapping types:** no `memfd_create`/`shm_open`/SysV SHM; anonymous shared objects come
  only from `MAP_SHARED|MAP_ANONYMOUS` or shared `/dev/zero` and are shared across `fork`.
  `MAP_SHARED` file mappings require a readable fd (writable for shared `PROT_WRITE`), while
  `MAP_PRIVATE` file writable on O_RDONLY remains supported. `MAP_SHARED_VALIDATE` is
  accepted as shared for regular files/`/dev/zero` with anonymous mappings rejected `EINVAL`;
  unknown flags remain `EINVAL`. Other char devices return `ENODEV`.
- **Backing lifetime:** file backing uses stable MemFs inode ids, so rename/hard links stay
  coherent. Unlinking the last link marks existing mappings detached: alias data remains
  coherent and snapshot-valid while no path exists to reopen; path-based descriptor
  deviations from M3c/M3e remain. VMAs record their backing file inode, so contiguous
  mappings of an unlinked path and its recreated replacement stay separate rather than
  merging across inodes. Shared write-back clears setuid/setgid using the writer task's
  credentials and updates mtime/ctime; private file mappings remain eager copies.
- **Snapshot v10:** serializes shared page metadata, `VmRegion.shared`,
  `VmRegion.file_inode`, `Kernel.next_anon_shared_id` and `Kernel.fs_generation`;
  validation enforces shared flags/coverage, region inode bounds, each shared page backing
  matching its region inode, attached regular-file kind, detached-inode absence with
  `0 < inode < MemFs::next_inode`, anonymous id bounds, and a constant `offset - page_addr`
  relation per anonymous id across splits and forks (plus contiguous offsets). Snapshot v10
  rejects v9 and earlier; at M3f `DINOEFS` stayed v3, manifest format 2, workspace/SDK was
  **0.11.0**, WASM ABI stayed **5** and the surface was **114 syscalls** (`msync=227`)
  (superseded by M3h1 snapshot v11, 128 syscalls, 0.13.0).

Intentional M3g registry-pull deviations and limits:

- **Host-side pull only:** M3g contacts a registry only during explicit host creation
  (`--oci-image` / `LocalSandboxStore.create({ ociImage, registryPolicy })`). Guests never
  perform network I/O, sockets remain unimplemented (M3h), and MCP tools remain
  host-path/network-free. No registry metadata/credentials are persisted in the store,
  manifest or `fs.dinoefs`; tag pulls are mutable, while digest references and
  `--registry-require-digest`/`requireDigest` pin content. Pulled images are deterministic
  for the same verified content and byte-identical to the equivalent local layout import.
- **Pull-only OCI subset:** GET manifests/blobs for `linux/arm64` with the M3b six OCI layer
  media types, OCI image index/manifest/config and `sha256` digests only. No push, HEAD,
  Range/resume, tags/referrers/deletion, mirrors, retries, persistent cache/lockfile,
  descriptor `urls` fallback, OCI runtime config or Docker schema 2 media types.
- **Explicit network policy:** every outbound registry, Bearer token realm and redirect
  `host[:port]` must be explicitly allowlisted (exact entries, no wildcards/defaults;
  Docker Hub requires `registry-1.docker.io`, `auth.docker.io` and the blob CDN host such as
  `production.cloudfront.docker.com`). HTTPS is required except opt-in plain HTTP for
  loopback literals; permitting loopback HTTP URLs (`--registry-allow-insecure-loopback-http`
  / `allowInsecureLoopbackHttp`) is separate from selecting HTTP for the initial loopback
  registry endpoint (`--registry-loopback-http-endpoint` / `loopbackHttpEndpoint: true`,
  which requires the permission; without it the endpoint uses HTTPS while HTTP loopback
  token realms/redirects remain permitted). Proxy environment variables are disabled,
  automatic redirects are not followed, redirects are capped at 5 and cross-origin
  Authorization is stripped permanently. No custom CA, OS trust-store toggle or TLS
  verification bypass; unrelated non-ASCII/obs-text response headers are preserved lossily
  while consumed headers are parsed strictly.
- **Anonymous authentication only:** unauthenticated registries and anonymous Bearer
  `WWW-Authenticate` challenge/token exchange (`token` or `access_token`; up to 2
  acquisitions per request, cached in memory per pull only, never logged). Basic-only,
  private registries, credential storage, token refresh hints, push scopes and proxy-auth
  are unsupported. HTTP/transport errors surface explicitly (404/429/5xx no hidden retry).
- **Bounds:** references 1024 bytes, repository 255, tag 128, host 253/label 63, allowed
  hosts 64, URL 2048 bytes, redirects 5, auth acquisitions 2, token response 64 KiB, token
  16 KiB, challenge 8 KiB, response headers 64 KiB, error text sanitized/truncated, one
  60 s request timeout, plus M3b metadata 4 MiB, layer blob 64 MiB, at most 256 layers and
  256 MiB cumulative declared layer blob size per manifest, depth 8, descriptors 4096,
  cumulative metadata 64 MiB and final `Limits` validation. At M3g snapshot version 10,
  `DINOEFS` v3, manifest format 2, WASM ABI 5 and 114 syscalls were unchanged and
  workspace/SDK version was **0.12.0** (superseded by M3h1 snapshot v11, 128 syscalls,
  0.13.0, then M3h2a snapshot v12/ABI 6, 0.14.0, then M3h2b snapshot v13/ABI 7, 0.15.0,
  then M3h2c snapshot v14/ABI 8, 0.16.0, then M3h2d snapshot v15/ABI 9, 0.17.0).

Intentional M3h1 socket deviations and limits:

- **Local AF_UNIX only, host-free:** no `AF_INET`/`AF_INET6`/`AF_NETLINK`/raw sockets, no
  host socket/path/network access, no host syscalls for guest IPC; `sendmsg`/`recvmsg`/
  `sendmmsg`/`recvmmsg`, ancillary data (`SCM_RIGHTS`/`SCM_CREDENTIALS`), `SO_PASSCRED`
  delivery, socket timeouts/linger, `AF_UNSPEC` disconnect, `/proc/net/unix` and
  socket-specific `/proc/pid/fd` info beyond `socket:[id]` are not implemented. MCP remains
  path/network-free; host-mediated TCP/UDP is M3h2.
- **Deterministic bounds:** `max_sockets=64`; stream receive buffer 64 KiB per endpoint;
  packet payload ≤32 KiB; packet queue ≤32 packets/64 KiB; listen backlog capped at 127
  (effective queue +1); sockaddr ≤110, pathname ≤107 UTF-8 bytes + NUL (108-byte
  unterminated Linux quirk rejected `ENAMETOOLONG`), abstract ≤107 raw bytes, non-UTF-8
  pathname rejected; autobind uses `\0` + five hex digits from a kernel counter; one table
  ref per fd/epoll replica/queued child/blocked pin. `SO_SNDBUF`/`SO_RCVBUF` report fixed
  65536 and sets are no-ops.
- **Behavior model:** blocking stream writes ≤64 KiB wait atomically for full space;
  larger/nonblocking writes may return partial bytes (`EAGAIN` only at zero space).
  Blocking socket syscalls retry by descriptor number like existing pipes/eventfds (closing
  a waited-on fd from another thread yields `EBADF` on retry; intermediate states remain
  snapshot-valid). Pathname connect mismatch is `EPROTOTYPE`, abstract lookup matches
  `(name,type)` and absent matching type is `ECONNREFUSED`; abstract names may be shared
  across different socket types (Linux 6.8 probe). `SO_PEERCRED` captures effective uid/gid
  + tgid at creation/listen/connect/accept (dgram connect leaves it unset); listener
  `listen()` captures its own credentials. `listen` requires a bound socket. Socket nodes
  are runtime-only and rejected by `DINOEFS` export (images remain v3); snapshots are v11
  and reject v10/earlier. Unknown send/recv flags are ignored like Linux AF_UNIX except
  `MSG_OOB` receive `EINVAL`; `MSG_WAITALL` is ignored.
  At M3h1: workspace/SDK **0.13.0**, ABI **128** syscalls, snapshot **v11**, WASM ABI **5**,
  `DINOEFS` **v3**, manifest format **2**; release CLI `dinoe 0.13.0`. M3h2d (current)
  supersedes these: snapshot **v15**, WASM ABI **9**, version **0.17.0**. M3h2a
  introduced TCP clients (snapshot v12, ABI 6, 0.14.0); M3h2b added UDP clients on the
  shared policy/transport seam (see "Intentional M3h2b UDP deviations and limits"); M3h2c
  added TCP server/listener sockets (see "Intentional M3h2c TCP server deviations and
  limits"); M3h2d adds UDP server `bind` sockets (see "Intentional M3h2d UDP server
  deviations and limits").

Intentional M3h2a network deviations and limits:

- **TCP client only, explicit host mediation:** `AF_INET`/`AF_INET6` `SOCK_STREAM` client
  only at M3h2a (M3h2b adds `SOCK_DGRAM` UDP clients on the same seam; M3h2c later adds
  TCP listeners); M3h2a-side TCP `bind`/`listen`/`accept`/`accept4` returned
  `EOPNOTSUPP`, `SOCK_RAW`/seqpacket and `socketpair(AF_INET*)`
  are `EOPNOTSUPP`/`ESOCKTNOSUPPORT`, no `sendmsg`/`recvmsg`/
  ancillary data, no DNS/hostname resolution, no proxy/env network configuration, no
  keepalive probing (`SO_KEEPALIVE` stored only), no `SO_LINGER`/`TCP_INFO`/`TCP_MAXSEG`/
  `TCP_KEEP*` tuning (`ENOPROTOOPT`), no `SO_REUSEPORT` semantics. The kernel never opens
  host sockets: guest networking requires an explicitly supplied host `NetworkTransport`
  (`dinoe-net`/`@mavec/dinoe/network`) and explicit `NetworkPolicy` rules; default policy is
  deny with `EACCES` and no request. Loopback, private, link-local and metadata addresses
  are allowed only when listed. Only exact canonical literal IP+port+TCP endpoints are
  accepted (max 64; duplicates deduplicated; IPv4-mapped IPv6 canonicalizes to IPv4).
- **Address/connect/readiness model:** IPv4-mapped IPv6 on an `AF_INET6` socket requires
  `IPV6_V6ONLY=0` (otherwise `ENETUNREACH`) and formats back as mapped in local/peer names;
  unspecified/multicast/broadcast/IPv6 link-local/port 0 destinations are rejected early
  (`EINVAL`/`ENETUNREACH`, deterministic rather than Linux route-dependent behavior);
  `sin6_flowinfo`/scope are ignored for non-link-local addresses and output zero; link-local
  IPv6 is unsupported. Nonblocking connect returns `EINPROGRESS`, repeat while connecting
  `EALREADY`, connected `EISCONN`, failed state poll `POLLERR|POLLHUP|POLLRDHUP` (+ requested
  IN/OUT) and `SO_ERROR` once-read-clear; blocking connect failure returns the mapped errno
  and resets to unconnected (Linux loopback's recompletion race is intentionally not
  reproduced). TCP `recvfrom` returns source-address length 0 without touching storage
  when addr+len are non-NULL, `EFAULT` for non-NULL addr with NULL len, and succeeds with
  NULL addr; `MSG_TRUNC` on TCP uses stream copy semantics; `MSG_WAITALL` waits up to the
  64 KiB receive buffer and may return partial data on timeout/EOF; `MSG_OOB` is `EINVAL`.
  Unconnected/failed connect `shutdown` is side-effect-free (Linux's failed-shutdown internal
  bit mutation is not modeled). Virtual `SO_RCVTIMEO`/`SO_SNDTIMEO` deadlines apply to
  blocking send/recv; host connect timeout is explicit (`--net-connect-timeout-ms` /
  `TcpTransport`, default 10000 ms, 1..=300000, mapped to `ETIMEDOUT`). `SO_SNDBUF`/
  `SO_RCVBUF` stay fixed 65536 (Linux dynamic doubling not modeled). Data is sent via
  bounded host requests (one in-flight operation per socket plus a standing Recv; 64 KiB
  kernel buffers; partial sends refill from the kernel buffer). Pending requests are capped
  at 4096 with per-host-attached-socket reservations for Send/Recv/eventual Close, so a
  guest `socket`/`connect`/`close` loop cannot exceed the codec bound; the next connect
  fails with `ENOBUFS` until the host drains Close requests. Completions are validated,
  stale completions for closed/cancelled requests are ignored, and write-side host errors
  are delivered through send/shutdown without discarding buffered receive data or poisoning
  the read side. Virtual `SO_RCVTIMEO`/`SO_SNDTIMEO` deadlines are tracked in real time
  across host completions (progress on one socket does not restart another blocked socket's
  timeout). `NetError` wire codes are 1..=11 (`BrokenPipe=11` maps `EPIPE`/`ENOTCONN`).
- **Snapshot/fork and control plane (M3h2a):** snapshot v12 serializes
  policy/options/unconnected sockets and rejects any live socket state, pending request or
  host attachment on
  `snapshot()`, restore validation and `Sandbox::fork()`; no live TCP migration. Guest
  `fork(2)` shares connection descriptors. Named-store manifests, CLI `create/exec`, MCP and
  TS `LocalSandboxStore` expose no network policy/transport in M3h2a and remain
  network-free/default deny. Host runtime caveat: Bun 1.3's `node:net` does not preserve TCP
  half-open reading after local `end()` the way a full Node runtime does; the SDK
  `TcpTransport` uses `socket.end()` for `shutdown_write`, and the fixture waits for the
  peer's `"bye"` response before invoking guest `shutdown(SHUT_WR)`; Bun 1.3.14 is the
  verified JS runtime (no Node binary was available) while guest kernel `shutdown` semantics
  remain tested natively/Linux.
- **Versions (at M3h2a):** workspace/SDK **0.14.0**, ABI **128** syscalls, snapshot
  **v12**, WASM ABI **6**, `DINOEFS` **v3**, manifest format **2**; release CLI
  `dinoe 0.14.0` (superseded by later milestones; M3h2d is snapshot v15, WASM ABI 9,
  0.17.0).

Intentional M3h2b UDP deviations and limits:

- **UDP client only at M3h2b (M3h2d adds `bind`; UDP `listen`/`accept` remain
  `EOPNOTSUPP`):** M3h2b had no guest UDP `bind`/`listen`/`accept`; no server/listener or
  explicit local address/port binding for client sockets (host transport auto-binds a
  wildcard ephemeral UDP socket; `getsockname` after connect/auto-bind reports wildcard
  `0.0.0.0`/`::` + assigned port instead of Linux's route-selected concrete connect
  address). Host OS UDP datagram limits may be stricter than the protocol maxima: the
  kernel/codec and host transports enforce 65507 IPv4 / 65527 IPv6, and native/TS
  transports map an OS `EMSGSIZE` (for example macOS default `net.inet.udp.maxdgram=9216`)
  to `NetError::MessageTooLarge` (code 12) asynchronously; max-size datagrams round-trip
  successfully on Linux, while on macOS default configurations host sends of that size
  surface `MessageTooLarge` instead. `connect(AF_UNSPEC)` clears peer but keeps the existing host/local binding and
  port (Linux unbinds/resets port 0). Failed write on unconnected UDP and failed shutdown
  are side-effect-free (Linux auto-binds on failed write and mutates poll bits on failed
  shutdown); fixture orders checks accordingly. No DNS/hostname/multicast/broadcast
  transmits (`SO_BROADCAST` stored only; unspecified/multicast/broadcast/link-local/port-0
  destinations fail deterministic `ENETUNREACH`/`EINVAL`), raw/ICMP sockets, ICMP
  port-unreachable error queue (`SO_ERROR`/POLLERR/next recv/send only surface actual
  transport errors one-shot as `udp_error`), `sendmsg`/`recvmsg`/ancillary/`IP_PKTINFO`,
  `UDP_CORK`/`SO_RCVLOWAT`/`SO_SNDLOWAT`/`SO_REUSEPORT` (`ENOPROTOOPT`), or `TCP_NODELAY`
  on UDP beyond normalized `ENOPROTOOPT`.
- **Async/bounds/options:** `connect`/`sendto` return without waiting for host open/send;
  payload limits are IPv4 65507/v6 65527 (`EMSGSIZE`), queues are 32 datagrams/64 KiB per
  direction, `SO_SNDBUF`/`SO_RCVBUF` stay fixed 65536, `IPV6_V6ONLY` is settable only
  before host open/peer (`EINVAL` after), timeouts are virtual-clock deadlines, and an
  unbound blocking recv with no timeout ends in deterministic `Deadlock`. Exact source
  policy requires a UDP allow rule even for replies (Linux unconnected UDP accepts any
  source; Dinoe drops disallowed sources in kernel and host transports and re-arms the
  standing receive).
- **Snapshot/fork/control plane/versions:** snapshot v13 rejects all live UDP state
  (open pending/attached, local/peer, queues, requests, pending errors, blocked network
  waiters); unconnected UDP sockets with options and shared TCP+UDP policy roundtrip
  byte-identically; guest `fork(2)` shares descriptors/queues; named-store `create`/`exec`,
  MCP and `LocalSandboxStore` remain network-free/default-deny with no UDP
  policy/transport exposed. At M3h2b: workspace/SDK **0.15.0**, snapshot **v13**, WASM ABI
  **7** (0 imports, 71 exports), 128 syscalls, `DINOEFS` v3, manifest format 2 (superseded
  by M3h2d: 0.17.0, snapshot v15, ABI 9, 73 exports).

Intentional M3h2c TCP server deviations and limits:

- **TCP server slice only, concrete literal binds:** at M3h2c UDP `bind`/`listen`/`accept`
  remained `EOPNOTSUPP`; M3h2d adds UDP `bind` and keeps UDP `listen`/`accept`
  `EOPNOTSUPP`; no DNS/hostnames, raw/ICMP, multicast/broadcast,
  ancillary `sendmsg`/`recvmsg`, `SO_REUSEPORT`, peer/subnet filtering, proxy/env input, or
  client local-source bind/connect-after-bind. Bind requires an explicit exact canonical
  literal local inbound rule (`allow_tcp_inbound`; combined max 64 with outbound rules)
  else `EACCES`; wildcard `0.0.0.0`/`::`, IPv4-mapped IPv6, scoped link-local and port-0
  binds are denied `EACCES` (Linux accepts wildcard/mapped/port-0 binds); no unbound
  `listen` auto-bind (`EINVAL`; Linux binds wildcard); IPv6 listeners force single-stack
  `IPV6_V6ONLY=1` at concrete bind, and `setsockopt(IPV6_V6ONLY)` after bind/listen is
  `EINVAL` (Linux allows dual-stack/mapped names).
- **Bind/listen timing and backlog:** guest-vs-guest `EADDRINUSE`, malformed sockaddr and
  policy `EACCES` are synchronous at `bind`; host OS bind/listen failures (external port
  conflict, nonlocal interface) surface synchronously from blocking `listen`
  (`ListenPending`; `EINTR` leaves state coherent). Backlog clamps to 127, effective
  capacity `backlog+1` (hard 128) instead of Linux `somaxconn=4096`; repeated `listen`
  updates kernel capacity only (host OS backlog fixed at first listen); excess host
  connections follow OS backlog (native) or bounded TS queue with excess destroyed.
  Accepted children inherit listener options at host accept completion (host captures
  nodelay/keepalive/reuseaddr at first listen); stream buffers stay fixed 65536.
- **Listener operations/teardown:** failed listener `shutdown` is side-effect-free (Linux
  mutates poll bits); listener `shutdown(SHUT_RD)` returns 0 without side effects; closing
  a listener drops queued unaccepted children via host Close (client may see FIN/EOF or
  reset depending host OS unread data; Linux probe showed reset), while active accepted
  children remain usable; `SO_REUSEADDR` never shares a live guest endpoint and
  `SO_REUSEPORT` is unsupported; Node/Bun `net.Server` always enables reuse-address and
  auto-accepts connections, so the TS transport owns its bounded queue; Bun's M3h2a
  half-open caveat applies to fixtures using Bun transports.
- **Snapshot/fork/control plane/versions:** snapshot/fork/restore reject all live listener/
  accepted/pending/blocked state; only unconnected sockets and full TCP+UDP policy
  roundtrip v14; guest `fork(2)` shares listener descriptors/queues; named-store/MCP
  remain network-free/default-deny. At M3h2c: workspace/SDK **0.16.0**, snapshot **v14**,
  WASM ABI **8** (0 imports, 72 exports), 128 syscalls, `DINOEFS` v3, manifest format 2
  (superseded by M3h2d: 0.17.0, snapshot v15, ABI 9, 73 exports).

Intentional M3h2d UDP server deviations and limits:

- **UDP server bind slice only, concrete literal binds:** UDP `listen`/`accept`/`accept4`
  remain `EOPNOTSUPP` (`accept4` invalid flags `EINVAL` first); no DNS/hostnames,
  raw/ICMP, multicast/broadcast sends or membership, `sendmsg`/`recvmsg`/ancillary data,
  `IP_PKTINFO`, `SO_REUSEPORT`, proxy/env input, or client local-source bind/
  connect-after-bind. Bind requires an explicit exact canonical literal local inbound
  rule (`allow_udp_inbound`; combined max 64 with outbound TCP/UDP and inbound TCP) else
  `EACCES`; wildcard `0.0.0.0`/`::`, IPv4-mapped IPv6, link-local, multicast/broadcast
  and port-0 UDP binds are denied `EACCES` (Linux accepts wildcard/broadcast/multicast/
  mapped and port 0). `SO_REUSEADDR` is stored only and host UDP bind never passes
  reuse-address (UDP reuse permits concurrent live binds and order-dependent delivery on
  Linux); two live guest UDP endpoints conflict `EADDRINUSE` regardless of
  `SO_REUSEADDR`, while TCP and UDP endpoints are independent.
- **Blocking host bind and IPv6:** `bind` blocks on the host `UdpBind` roundtrip so host
  `EADDRINUSE`/`EADDRNOTAVAIL` surface synchronously at bind; guest-vs-guest conflicts,
  malformed sockaddr and policy `EACCES` are synchronous before any host request. Other
  UDP I/O while bind is pending returns `EINVAL`; `EINTR` leaves pending state coherent;
  close cancels pending bind and requests host cleanup. Successful concrete IPv6 bind
  forces single-stack `IPV6_V6ONLY=1`; failed bind preserves the prior value and leaves
  it settable; `setsockopt(IPV6_V6ONLY)` after bind/connect returns `EINVAL`.
- **Source/reply policy:** non-inbound client sockets keep M3h2b exact outbound source
  policy; inbound-bound sockets accept any valid canonical remote source (peer-filtered
  when connected) and may reply only to outbound-policy destinations or bounded learned
  peers (kernel cap 64, native/TS host cap 128, FIFO-unique; overflow evicts the oldest
  source not referenced by a queued/in-flight send, duplicates do not reorder), whereas
  Linux accepts/replies to arbitrary sources freely on unconnected bound UDP. `connect`
  still requires outbound policy, prunes stale learned peers except pending queued send
  destinations (pruned as those sends complete), and denies new learned-only sendto while
  connected (connected replies follow outbound/peer rules; peer-received sources may be
  relearned and disconnect accepts arbitrary sources again); `connect(AF_UNSPEC)` on a
  bound socket preserves the Dinoe
  local endpoint/port/host binding (M3h2b deviation; Linux resets port to 0/rebinds
  ephemeral on next send).
  Unconnected failed UDP shutdown remains side-effect-free (Linux mutates poll bits).
- **Bounds/timing:** kernel UDP queues stay 32 datagrams/64 KiB per direction and payload
  limits 65507/65527; TS host persistent queue 64 datagrams/256 KiB; host OS/eBPF/etc may
  drop packets externally; host bind conflicts with external or Linux reuse-enabled
  processes surface host errors (Dinoe transports bind exclusively). Async host open/send
  semantics from M3h2b remain (asynchronous host open/send errors surface via one-shot
  `udp_error`; host queue/recv operations are bounded).
- **Snapshot/fork/control plane/versions:** live UDP bind-pending/bound/learned/
  bind-error/queued state cannot be snapshotted or host-forked; only unconnected sockets
  and full four-kind TCP/UDP direction policy roundtrip v15; v14 and earlier rejected;
  guest `fork(2)` shares descriptors/learned state within the deterministic kernel;
  named-store/MCP remain network-free/default-deny. Workspace/SDK **0.17.0**, snapshot
  **v15**, WASM ABI **9** (0 imports, 73 exports), 128 syscalls, `DINOEFS` v3, manifest
  format 2.

Intentional M2b1 / M2a deviations and limits:

- **Threads/clone:** thread creation requires `CLONE_THREAD|CLONE_SIGHAND|CLONE_VM|
  CLONE_FILES|CLONE_FS`; sharing flags without `CLONE_THREAD` (`CLONE_VM`/`CLONE_FILES`/
  `CLONE_SIGHAND`/etc. alone) return `-ENOSYS` and are recorded. `clone3`, `vfork`,
  `CLONE_VFORK`, `CLONE_PARENT`, `CLONE_PIDFD`, tracing and namespace flags return `-ENOSYS`.
  Threads share the process fd table and cwd/umask (per-thread separate tables are not
  modeled); `CLONE_SYSVSEM`/`CLONE_DETACHED` are accepted no-ops. `CLONE_CHILD_CLEARTID`
  accepts any address and silently ignores an invalid write at exit. `execve` from a
  non-leader rekeys it to the TGID; wait4 accepts `__WNOTHREAD` as a no-op and does not
  distinguish clone exit signals (use of `__WALL`/`__WCLONE` semantics is simplified).
  Positive PID arguments to `kill`, `setpgid`, `getpgid`, `getsid`, `prlimit64` and
  `sched_getaffinity` also accept a live non-leader TID and resolve it to its thread group (a
  simplification compared with Linux's process-ID lookup).
- **Synchronization/events:** `futex` supports WAIT/WAKE, WAIT_BITSET/WAKE_BITSET, REQUEUE
  and CMP_REQUEUE with per-address-space keys (private/shared flag accepted; futexes are
  still keyed per TGID even in `MAP_SHARED` memory); `FUTEX_CLOCK_REALTIME` is
  accepted only with WAIT_BITSET, and plain WAIT with it returns `-ENOSYS`/is recorded. PI
  futexes, WAKE_OP, FUTEX_FD and robust-list owner-death cleanup are absent (`ENOSYS` for
  futex ops; `set_robust_list` only checks `len == 24` and ignores the head pointer).
  `FUTEX_REQUEUE` follows the kernel's woken+requeued return value and validates that
  `uaddr2` is readable/writable. `eventfd2` has no KAIO overflow state (writes never
  overflow); nonblocking status is stored on the shared eventfd object (dup/fork share it);
  fstat is a synthetic anon inode; `readv`/`writev` do not combine multiple iovecs for the
  8-byte eventfd transfer. `ppoll` can watch pipes, stdio, files/dirs, eventfd and epoll
  descriptors; `epoll_ctl` accepts pipes, stdio and eventfd targets (regular files and
  directories return `EPERM`; nested epoll returns `ENOSYS`/is recorded), and ADD/MOD
  validate the event struct before target-type checks while DEL/MOD of unregistered targets
  return `ENOENT`. Interests are keyed by fd number per epoll instance and hold a reference
  until DEL/close (close/reopen-same-fd edge semantics are simplified). Only
  `EPOLLIN`/`EPOLLOUT`/`EPOLLERR`/`EPOLLHUP`/`EPOLLRDHUP` are produced (`EPOLLPRI`/`RDNORM`/
  `RDBAND`/`WRNORM`/`WRBAND`/`MSG` accepted); `EPOLLEXCLUSIVE` is validated but a no-op for
  single-wake semantics; `EPOLLWAKEUP` is ignored; edge/oneshot state is tracked locally and
  ready interests rotate deterministically. Edge-triggered readiness is sampled by scans
  (comparing current bits to `last_ready`), so a transition that both appears and clears
  between scans can be missed; `ppoll` on an epoll descriptor and scheduler wakeups use the
  same stale-edge refresh as `epoll_wait`. `pselect6`/`select` are not implemented.
  Blocked pipe/eventfd/epoll waits pin the referenced object (counted in its reader/writer
  or refcount) so closing the last descriptor keeps it alive until the waiter wakes.
  Blocked syscalls are retried by descriptor number: if another thread closes or reuses the
  descriptor while blocked, the retry returns `EBADF` or acts on the new descriptor rather
  than completing on the original open file description (Linux holds a file reference).
- **Clocks/blocking (superseded by M3d for sleeps/timers):** `ppoll`/`epoll`/`futex`
  deadlines, blocking sleeps, `timerfd`, POSIX/interval timers and deterministic CPU clocks
  share the virtual clock; when every task blocks, time jumps to the nearest wake-capable
  deadline. A woken `ppoll`/`epoll_pwait` is retried by re-reading its guest pollfd array/
  timespec and recomputing any relative deadline, so another task advancing the clock before
  that retry can shift the deadline and watch-array changes are observed on retry. Signal
  directedness: process-directed pending signals live on the process and are delivered to a
  deterministic unblocked thread; thread-directed pending live per thread. Default-ignored
  signals (including default `SIGCHLD`) are discarded on generation rather than left
  pending.
- **Inherited M2a limits:** stop signals are no-ops; `SA_RESTART` is not honored;
  `siginfo_t` carries `si_signo`/`si_errno`/`si_code` and, since M3d, timer `SI_TIMER`/
  `SI_KERNEL` fields (sender pid/uid/fault `si_addr` remain absent);
  `SA_NOCLDSTOP`/`SA_NOCLDWAIT` and `SS_AUTODISARM` are no-ops; handler return relies on
  `sa_restorer`; open-file offsets are copied rather than shared across fork/dup; shebang is
  single-level; shared/write-back mappings were absent before M3f (then added in §18), while
  networking and sockets remain absent; host-side registry OCI pull with explicit policy
  was added in M3g (§19) (local OCI layout import is M3b); M3e added synthetic `/proc`,
  char device nodes, `mknodat`, snapshot v9 and `DINOEFS` v3; M3f added shared mappings,
  `msync`, snapshot v10 and version 0.11.0; M3g added registry pull and version 0.12.0;
  M3h1 adds AF_UNIX local IPC, snapshot v11 and version 0.13.0. Old snapshot versions are
  intentionally incompatible.

- W^X is enforced (Linux permits `PROT_WRITE|PROT_EXEC`). `mmap` supports anonymous-private,
  private file, shared file, shared anonymous and shared `/dev/zero` mappings. Private and
  shared file mappings are eagerly populated; shared pages are kept coherent by deterministic
  reconciliation and written back to inodes, while mapping past EOF zero-fills instead of
  raising `SIGBUS`, and hints are ignored unless `MAP_FIXED` (deterministic arena).
- Root of the sandbox is pid 1 with ppid 0; default guest uid/gid is 1000 (configurable in
  M3c); TIDs/PIDs are allocated deterministically in ascending order (capped at `i32::MAX`
  for `pid_t` ABI writes).
  `setpgid`/`setsid`/`getpgid`/`getsid` provide basic process-group/session bookkeeping
  without tty/job-control permission models; stop signals are documented no-ops and `wait4`
  accepts `WUNTRACED`/`WCONTINUED`/`__WALL`/`__WNOTHREAD` without reporting stopped states.
  `wait4` also matches clone children with exit signal 0/non-SIGCHLD without requiring
  `__WALL`.
- Descriptors: `dup`/`dup3`/`fcntl(F_DUPFD)`/`fork` copy a regular file descriptor's current
  offset instead of sharing one open-file-description offset (M1 deviation extended to
  fork); pipes/eventfds/epolls/timerfds are shared correctly via kernel object ids/refcounts.
  New fds allocate from the lowest free number including 0/1/2. `F_SETPIPE_SZ`/`F_GETPIPE_SZ`
  and other fcntl commands outside the documented subset return `EINVAL`. `sendfile`
  involving pipes/eventfds/epolls/timerfds is rejected/clamped to file/stdio endpoints.
- Signals: standard signals coalesce (no queued realtime payloads); process-directed signals
  live in the process-wide shared pending set and thread-directed signals live per thread.
  Default user-generated signals carry `si_code = SI_USER (0)`; M3d adds timer metadata
  (`SI_TIMER` with `si_timerid`/`si_overrun`/`si_value`, `SI_KERNEL` for interval timers);
  sender pid/uid and fault `si_addr` are not populated. `SA_RESTART` is not honored; blocked
  syscalls return `-EINTR` after a caught signal. `SA_NOCLDSTOP`/`SA_NOCLDWAIT` and
  `SS_AUTODISARM` are no-ops; handler return relies on `sa_restorer`; synchronous fault
  signals are forced fatal if their handler is masked or ignored; `ProcessStatus` has no
  stopped state; temporary `sigsuspend`/`ppoll`/`epoll` masks are restored before handler
  frames/returns.
- `ppoll`, `epoll_pwait`/`epoll_pwait2`, `eventfd2`, `timerfd_*`, `getitimer`/`setitimer`
  and `timer_*` are implemented; `pselect6`/`select` and `signalfd` remain absent. `ppoll`
  continues to accept regular files and directories, while `epoll_ctl` rejects them with
  `EPERM`. Timeouts, sleeps and timers use the deterministic virtual clock, not host wall
  time.
- `execve` handles one `#!` level only and resolves interpreters from the guest root. ELF
  loading accepts `ET_EXEC`, PIE/`ET_DYN`, and `PT_INTERP` within the page budget (M3c
  enforces execute permissions and setuid/setgid/auxv credential transitions). `rt_sigtimedwait`,
  `pidfd_*`, `clone3`, `vfork` and `rt_sigqueueinfo` are not implemented.
- Credential syscalls implement per-thread state since M3c (see M3c deviations for the
  simplified capability model); `prlimit64`/`setrlimit` validate but limits stay at configured
  synthetic values. `umask` is applied to newly created file/dir modes under the M3c DAC
  rules. M3e models standard char devices and synthetic `/proc`; a preloaded regular
  `/dev/null` still overrides the built-in device and writes accumulate in MemFs.
- Opening a directory read-only returns a directory descriptor; `O_WRONLY`/`O_RDWR`/
  `O_TRUNC` on a directory returns `EISDIR`. `getdents64` reports real inode numbers
  (hard-linked names share `ino`; `.`/`..` report directory/parent inodes) and `d_type` from
  inode kind.
- `sendfile` is a bounded in-process copy (up to 1 MiB per call), not zero-copy.
- Scalar FP uses host IEEE-754 arithmetic in round-to-nearest-even; `FPCR` rounding modes and
  `FPSR` exception flags are stored but not modeled, and fused multiply-add is evaluated as a
  multiply followed by an add. NaN payload propagation follows the host.
- `getrandom` is a deterministic SplitMix64 stream capped at 64 KiB per call; `ioctl`
  returns `ENOTTY` except for the documented bounded PTY/termios/winsize/foreground-pgrp
  subset; snapshot checksum is FNV-1a (not cryptographic); exit status is truncated to 8
  bits as observed by a Linux parent. Terminal timing (`VMIN`/`VTIME`/baud/flow control),
  job-control stopped/continued state, packet mode, SIGHUP-on-hangup and non-N_TTY line
  disciplines are not modelled; host-attached indefinite waits are resumable `PtyWait`.
- The ELF loader loads the main image and its `PT_INTERP` interpreter only; the guest dynamic
  linker resolves and maps `DT_NEEDED` libraries itself (through the normal `openat`/`mmap`
  syscalls and the private rootfs). Snapshot version 13 is intentionally incompatible with
  v12 and earlier snapshots (restore rejects old versions).

Intentional M3b OCI-import deviations and limits:

- **Local layout only, filesystem only:** M3b reads a local OCI image layout directory
  (`oci-layout`, `index.json`, `blobs/sha256/...`); the M3b local importer never contacts a
  registry or fetches missing blobs (M3g adds an explicit host-side registry pull path
  documented above/§19). Only the filesystem layers are imported; OCI `Entrypoint`/`Cmd`/`Env`/
  `WorkingDir`/`User`/`Volumes`/labels/history are not persisted or applied, and `exec`
  still needs an explicit guest program/args/env. Layer modes/owners are enforced by guest
  DAC in M3c; numeric CLI/SDK/MCP identity configuration selects the execution identity.
- **Selection/verification:** only `sha256` digests are supported; `oci-layout` must be
  `1.0.0`, index/manifest `schemaVersion` 2, config `architecture` `arm64` and `os` `linux`,
  `rootfs.type` `layers`, and ordered `diff_ids` matching layer count and uncompressed tar
  SHA-256. Nested indexes are traversed in array order within depth/descriptor/JSON-byte
  bounds; unknown media-type descriptors are skipped while scanning; the first matching
  `linux`/`arm64` (variant absent or `v8`) manifest wins. `--oci-ref`/`ociRef` matches
  top-level descriptor `org.opencontainers.image.ref.name` annotations or descriptor digests.
  Descriptor sizes and blob SHA-256 are always verified; symlinked/non-regular layout files or
  blob directories are rejected. All six standard/nondistributable tar, `+gzip` and `+zstd`
  layer media types are supported; unknown layer/config media types reject clearly.
- **Layer semantics/limits:** tar archives must be 512-byte aligned with zero
  end-of-archive blocks; non-zero trailing bytes, truncated/malformed archives, duplicate
  normalized paths, absolute/`..`/NUL/non-UTF-8 paths, invalid whiteout markers and
  block/FIFO/socket/continuous/GNU-sparse/unknown entry types are rejected (character-device
  entries are accepted since M3e with zero size and 12/20-bit ids). PAX
  `path`/`linkpath`/`size`/`uid`/`gid` and GNU long names/links are handled; PAX `mtime` is
  floored to integer seconds; xattrs are ignored; global PAX headers and PAX `GNU.sparse.*`
  are rejected. Whiteouts are validated empty regular files, never materialized, applied
  before same-layer additions, and only affect lower layers; `.wh.`, `.`/`..` marker targets
  and invalid/nested markers are rejected; opaque whiteouts clear existing directory children
  (including root). Whiteouts on missing lower paths or lower regular-file ancestors are
  no-ops (so a layer may replace a lower file with a directory plus child whiteouts);
  symlinked parent traversal is rejected, never followed. Directories replace directory
  metadata while keeping children; all other existing paths are recursively replaced.
  Symlinks store verbatim UTF-8 targets; hardlinks share the target inode and apply entry
  metadata to it; missing parents get deterministic default directory metadata.
  Bounds: 4 MiB JSON documents, 64 MiB compressed layer blob, at most 256 layers and
  256 MiB cumulative declared layer blob size per manifest, 64 MiB decompressed tar,
  65,536 tar entries, 8 nested index levels, 4,096 index descriptors, 64 MiB cumulative JSON
  metadata and a 32 MiB zstd window (multi-frame standard zstd supported; skippable zstd
  frames rejected). Per-layer final images are validated against the standard sandbox limits.
- **Baseline/version:** import starts from Dinoe's standard empty image (root plus `/tmp`);
  a layer root/opaque or `.wh.tmp` whiteout can remove `/tmp`, otherwise `/tmp` remains by
  default, and root metadata uses Dinoe defaults unless a root directory entry sets it.
  At M3b/M3g workspace/SDK version was `0.12.0`; M3h1 moved to `0.13.0`; M3h2a to
  `0.14.0` (snapshot v12/ABI 6); M3h2b to `0.15.0` (snapshot v13/ABI 7); M3h2c to
  `0.16.0` (snapshot v14/ABI 8); M3h2d moved to `0.17.0` (snapshot v15, WASM ABI 9);
  M4a1 moved to workspace/SDK `0.18.0` (snapshot v15, WASM ABI 9); M4a2 to `0.19.0`
  (snapshot v17, WASM ABI 10); M4a3 to `0.20.0` (snapshot v17, WASM ABI 11, artifact
  format 1); current M4b1 is workspace/SDK `0.21.0`, snapshot v17,
  WASM ABI 11 (82 exports = 79 functions + memory + 2 globals), 131 syscalls, artifact
  format 1, `DINOEFS` v3 (v1/v2 decode, v3 write) and manifest format 2 (v1 still
  readable); sandbox store layout stays unchanged, adds `images/` for the cache and
  optional `session.dinoesnap` (artifact v1; legacy raw v17 readable) for detached live
  sessions.

## Milestone roadmap (M3h and beyond)

M4b1 (0.21.0) is delivered with clean-tree measured evidence recorded at
`bench/results/raw/m4b1_template_access.json` (raw `git_head 55f221c`, evidence
commit `54e4a24`, `git_dirty:false`, all 10 checks true) and full local gates
PASS: read-only cached template access in CLI
`create --image`, MCP `image_ls`/`sandbox_create({image})` (17 tools total) and
TypeScript `LocalImageCache`/`LocalSandboxStore.create({image})`, plus the shared
500,000,000-step template budget (core/SDK defaults stay 10,000,000); cache
writes/pulls remain host-side CLI-only (`dinoe pull` writes, `image rm`/prune
removes). Reviews are closed (fresh read-only reviews A/B, final whole-branch
review Ready to merge, scoped re-review PASS); branch `m4b1-template-access`
(tip `da6e23f`) merged to `main` as merge commit
`f7924451a6e39835e7e3b859aeee2d229b5c69db`; measured docs `8041c4a`, review
docs `2439b45`/`da6e23f`. GitHub Actions delivery run `51954091632`
(https://github.com/mavec-ai/dinoe/actions/runs/51954091632) succeeded on
`f792445` across `msrv`, `rust-and-sdk`, `dependency-policy`, `miri`
x86_64+aarch64 and `fuzz-smoke`; docs-only follow-up CI verified green before
final delivery. M4a3 (0.20.0) is delivered with clean-tree
measured evidence recorded at `bench/results/raw/m4a3_live_snapshot.json` (reviews
closed; merged to `main` as `dd26410` with green CI run `51933113775`): live
`.dinoesnap` artifacts end-to-end (format v1 codec around snapshot v17, CLI
`snapshot export|inspect|import|fork|restore`, store wrapper/legacy read compatibility,
WASM ABI 11 + TS `snapshot()`/`Sandbox.restore()`, chunked MCP snapshot tools/16 tools
at 0.20.0). M4a2 (0.19.0) template-capable bounded defaults/full offline Python templates,
deterministic PTY/devpts/termios, host-attached sessions, CLI `--tty`/durable `shell`,
WASM ABI 10/TS tty API and MCP session tools remain implemented. M4a1 (0.18.0)
content-addressed host image cache, `pull`/`image ls|rm`, cached-image `run`, `doctor`,
typed JSON errors/hints, agent docs and deterministic `flock`/`statfs`/`fstatfs` (131
syscalls) also remain implemented. M3h2d host-mediated UDP server `bind` sockets with
explicit default-deny inbound UDP policy are implemented (0.17.0), together with M3h2c
TCP servers/listeners, M3h2b/M3h2a host-mediated UDP/TCP clients and M3h1 deterministic
AF_UNIX local IPC. Remaining work: optional authenticated `.dinoesnap` envelopes
(HMAC/signatures/key management), snapshots of live network state, M4b x86-64/KVM/HVF
and broader compatibility; online package/network gateway (only if evidence requires
beyond offline templates); UDP `listen`/`accept`, raw/ICMP sockets; daemon/remote
backends, browser demo and differential/fuzz hardening.

## Development

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p dinoe-wasm --target wasm32-unknown-unknown -- -D warnings
cargo test --workspace
cargo build -p dinoe-wasm --target wasm32-unknown-unknown --release
(cd sdk/typescript && bun install --frozen-lockfile && bun run scripts/build.ts --skip-cargo && bun run typecheck && bun test)
cargo build --release -p dinoe-cli

# Security guardrails (full details + new-feature checklist: docs/security/README.md)
./scripts/check-unsafe-policy.sh
cargo-deny --locked check -D warnings
cargo-deny --locked --manifest-path fuzz/Cargo.toml --config fuzz/deny.toml check -D warnings
cargo +nightly-2026-07-02 miri setup
cargo +nightly-2026-07-02 miri test --locked -p dinoe-wasm --lib
FUZZ_RUNS=16 ./fuzz/run.sh smoke
python3 scripts/check-fuzz-sha2-soft.py
python3 scripts/check-wasm-abi.py target/wasm32-unknown-unknown/release/dinoe_wasm.wasm
```

On this macOS host, `/Applications/Xcode.app` has an unaccepted licence, so local cargo/git
commands were run with `DEVELOPER_DIR=/Library/Developer/CommandLineTools` (clang and git then
work without sudo). CI (`.github/workflows/ci.yml`) runs on Ubuntu with the pinned toolchain;
it needs no such prefix.

Rebuilding guest fixtures (requires zig 0.17; output is committed). `m1.c` is compiled with FP,
NEON, and `-mcpu=generic+lse` without `-mgeneral-regs-only`; the other fixtures (including
`m2a.c`, `m2b1.c`, `thread_exec.c`, `retry_signal.c`, `mmap_budget.c`, `close_blocked.c`,
`persist.c`, `meta.c`, `deadlock.c`, `futex_deadlock.c`, `epoll_deadlock.c`,
`eventfd_deadlock.c`, `pid1_exit.c`, `shebang.c`, `argv_dump.c`, `cred.c`, `flockfs.c`)
stay general-registers-only:

```sh
sh guest/build.sh
```

CI runs the same fmt/clippy/test/wasm/SDK gates.

## Research and design

- [`llms.txt`](llms.txt) and [`docs/agent-quickstart.md`](docs/agent-quickstart.md)
  — agent-oriented repository map, verified M4a3 workflow and guardrails; operational skill
  draft at [`skills/dinoe-sandbox/SKILL.md`](skills/dinoe-sandbox/SKILL.md).
- [`docs/research/2026-12-26-m4b1-cached-template-access.md`](docs/research/2026-12-26-m4b1-cached-template-access.md)
  — M4b1 cached-template access research record: before-probe, design comparison,
  delivered CLI/MCP/TS behavior, trust/limits and verification ledger (clean-tree
  measured evidence recorded at `bench/results/raw/m4b1_template_access.json`,
  raw `git_head 55f221c`, evidence commit `54e4a24`; full local gates PASS;
  reviews closed (fresh read-only reviews A/B, final whole-branch review Ready
  to merge, scoped re-review PASS); branch merged to `main` as `f792445` (tip
  `da6e23f`) with green GitHub Actions delivery run `51954091632`; docs-only
  follow-up CI verified green before final delivery).
- [`docs/superpowers/plans/2026-12-26-m4b1-cached-template-access.md`](docs/superpowers/plans/2026-12-26-m4b1-cached-template-access.md)
  — M4b1 implementation plan and task ledger/status.
- [`docs/research/2026-12-26-m4a2-templates-pty-sessions.md`](docs/research/2026-12-26-m4a2-templates-pty-sessions.md)
  — M4a2 template-capable limits, CPU SIMD compatibility fixes, deterministic PTY/devpts/
  termios subset, host-attached sessions/CLI `shell`, WASM ABI 10/TS/MCP transport, threat
  model, measured raw evidence and verification ledger.
- [`docs/superpowers/plans/2026-12-26-m4a2-templates-pty-sessions.md`](docs/superpowers/plans/2026-12-26-m4a2-templates-pty-sessions.md)
  — M4a2 task plan and final verification/delivery ledger.
- [`docs/research/2026-12-26-m4a3-live-snapshot-artifact.md`](docs/research/2026-12-26-m4a3-live-snapshot-artifact.md)
  — M4a3 live `.dinoesnap` artifact research record: format/trust/bounds, CLI/TS/MCP
  behavior, remaining gaps and verification/evidence ledger (clean-tree local evidence
  recorded; reviews closed, delivered on `main` with green CI).
- [`docs/superpowers/plans/2026-12-26-m4a3-live-snapshot-artifact.md`](docs/superpowers/plans/2026-12-26-m4a3-live-snapshot-artifact.md)
  — M4a3 implementation plan and status/commit/evidence ledger.
- [`docs/research/2026-12-25-m4a1-image-cache-compat.md`](docs/research/2026-12-25-m4a1-image-cache-compat.md)
  — M4a1 image cache/run/doctor/error/agent docs and `flock`/`statfs`/`fstatfs` design,
  threat-model delta, measured time-to-first-task and refreshed gap-battery evidence.
- [`docs/superpowers/plans/2026-12-25-m4a1-image-cache-run-doctor.md`](docs/superpowers/plans/2026-12-25-m4a1-image-cache-run-doctor.md)
  — M4a1 task plan and verification ledger.
- [`docs/research/2026-12-25-phase0.5-security-guardrails.md`](docs/research/2026-12-25-phase0.5-security-guardrails.md)
  — Phase 0.5 guardrail research/comparison (cargo-fuzz/libFuzzer, cargo-deny, Miri),
  new dependency/Miri findings and fixes, fuzz target design, and limits.
- [`docs/security/README.md`](docs/security/README.md)
  — trust model, guardrail commands, new-feature security Definition of Done, and triage workflow.
- [`docs/research/2026-12-25-phase0-security-audit.md`](docs/research/2026-12-25-phase0-security-audit.md)
  — Phase 0 threat model, three independent read-only audits (27 findings), all
  actionable fixes with regression/fuzz coverage, residual trust-model limits.
- [`docs/research/2026-12-25-phase0-performance-comparison.md`](docs/research/2026-12-25-phase0-performance-comparison.md)
  — Phase 0 reproducible benchmark baseline (native/CLI/WASM, Linux arm64,
  gVisor, nixvm, unkernel, microsandbox), pinned comparator versions/licenses,
  architecture/performance comparison and JIT/backend analysis.
- [`docs/research/2026-12-25-phase0-dx-study.md`](docs/research/2026-12-25-phase0-dx-study.md)
  — Daytona/E2B/Docker/microsandbox/gVisor versus Dinoe DX gap matrix and ranked
  recommendations.
- [`docs/research/2026-12-25-phase0-comparison-and-roadmap.md`](docs/research/2026-12-25-phase0-comparison-and-roadmap.md)
  — synthesis and proposed next milestone (recommendation pending approval).
- [`docs/superpowers/plans/2026-12-25-dinoe-phase0-audit-benchmark-dx.md`](docs/superpowers/plans/2026-12-25-dinoe-phase0-audit-benchmark-dx.md)
  — Phase 0 execution plan and evidence ledger.
- [`docs/research/2026-12-23-engine-landscape.md`](docs/research/2026-12-23-engine-landscape.md)
  — gVisor, nixvm, microsandbox, and unkernel comparison and decisions.
- [`docs/research/2026-12-23-dx-landscape.md`](docs/research/2026-12-23-dx-landscape.md)
  — Daytona vs microsandbox DX analysis and what Dinoe adopts now vs later.
- [`docs/superpowers/specs/2026-12-23-dinoe-design.md`](docs/superpowers/specs/2026-12-23-dinoe-design.md)
  — full design: intent, non-goals, approaches, architecture, ABI contract, security model,
  testing, roadmap, addenda for M1, §10 M2a, §11 M2b1, §12 M2b2, §13 M3a, §14 M3b,
  §15 M3c, §16 M3d (history), §17 M3e (history), §18 M3f (history), §19 M3g (history),
  §20–§24 M3h1–M3h2d (history), §25–§28 Phase 0/0.5/1 and gap study, §29 M4a1, §30 the
  M4a2 addendum (historical 0.19.0), §31 the M4a3 addendum (historical 0.20.0), and
  §32 the authoritative M4b1 addendum (current behavior, 0.21.0).
- [`docs/superpowers/plans/2026-12-23-dinoe-m0.md`](docs/superpowers/plans/2026-12-23-dinoe-m0.md)
  — the task-by-task M0 implementation plan and verification record.
- [`docs/superpowers/plans/2026-12-23-dinoe-m2a-processes.md`](docs/superpowers/plans/2026-12-23-dinoe-m2a-processes.md)
  — the M2a process/pipe/signal/`execve` implementation plan and verification record.
- [`docs/research/2026-12-23-m2b1-abi-facts.md`](docs/research/2026-12-23-m2b1-abi-facts.md)
  — AArch64 UAPI facts for clone threads, futex, eventfd and epoll verified from headers and man-pages.
- [`docs/superpowers/plans/2026-12-23-dinoe-m2b1-threads-events.md`](docs/superpowers/plans/2026-12-23-dinoe-m2b1-threads-events.md)
  — the M2b1 threads/futex/eventfd/epoll implementation plan and verification record.
- [`docs/research/2026-12-24-m2b2-control-plane.md`](docs/research/2026-12-24-m2b2-control-plane.md)
  — M2b2 store/control-plane/MCP research, approach comparison and verified protocol facts.
- [`docs/superpowers/plans/2026-12-24-dinoe-m2b2-control-plane.md`](docs/superpowers/plans/2026-12-24-dinoe-m2b2-control-plane.md)
  — the M2b2 named-sandbox/control-plane/SDK/MCP implementation plan and verification record.
- [`docs/research/2026-12-24-m3a-filesystem-metadata-hardlinks.md`](docs/research/2026-12-24-m3a-filesystem-metadata-hardlinks.md)
  — M3 slice comparison and verified OCI/Linux ABI facts for inode metadata and hard links.
- [`docs/superpowers/plans/2026-12-24-dinoe-m3a-filesystem-metadata-hardlinks.md`](docs/superpowers/plans/2026-12-24-dinoe-m3a-filesystem-metadata-hardlinks.md)
  — the M3a inode-metadata/hardlink implementation plan and verification record.
- [`docs/research/2026-12-24-m3b-oci-local-import.md`](docs/research/2026-12-24-m3b-oci-local-import.md)
  — M3 slice comparison and verified OCI image-layout/tar/layer facts for local import.
- [`docs/superpowers/plans/2026-12-24-dinoe-m3b-oci-local-import.md`](docs/superpowers/plans/2026-12-24-dinoe-m3b-oci-local-import.md)
  — the M3b OCI local import implementation plan and verification record.
- [`docs/research/2026-12-24-m3c-dac-credentials-setuid.md`](docs/research/2026-12-24-m3c-dac-credentials-setuid.md)
  — M3c slice comparison, verified Linux credential/DAC/exec/signal probe facts and design.
- [`docs/superpowers/plans/2026-12-24-dinoe-m3c-dac-credentials-setuid.md`](docs/superpowers/plans/2026-12-24-dinoe-m3c-dac-credentials-setuid.md)
  — the M3c DAC/credentials/setuid implementation plan and verification record.
- [`docs/research/2026-12-24-m3d-deterministic-timers.md`](docs/research/2026-12-24-m3d-deterministic-timers.md)
  — M3d timer/blocking-sleep research, approach comparison and verified Linux probe facts.
- [`docs/superpowers/plans/2026-12-24-dinoe-m3d-deterministic-timers.md`](docs/superpowers/plans/2026-12-24-dinoe-m3d-deterministic-timers.md)
  — the M3d deterministic-timer implementation plan and verification record.
- [`docs/research/2026-12-24-m3e-proc-devices.md`](docs/research/2026-12-24-m3e-proc-devices.md)
  — M3e synthetic procfs/device-node research, approach comparison and verified Linux probe facts.
- [`docs/superpowers/plans/2026-12-24-dinoe-m3e-proc-devices.md`](docs/superpowers/plans/2026-12-24-dinoe-m3e-proc-devices.md)
  — the M3e procfs/device implementation plan and verification record.
- [`docs/research/2026-12-24-m3f-shared-writeback-mappings.md`](docs/research/2026-12-24-m3f-shared-writeback-mappings.md)
  — M3f shared/write-back mapping research, approach comparison and verified Linux probe facts.
- [`docs/superpowers/plans/2026-12-24-dinoe-m3f-shared-writeback-mappings.md`](docs/superpowers/plans/2026-12-24-dinoe-m3f-shared-writeback-mappings.md)
  — the M3f shared/write-back mapping implementation plan and verification record.
- [`docs/research/2026-12-24-m3g-registry-oci-pull.md`](docs/research/2026-12-24-m3g-registry-oci-pull.md)
  — M3g registry OCI pull/policy research, probes, approach comparison and deviations.
- [`docs/superpowers/plans/2026-12-24-dinoe-m3g-registry-oci-pull.md`](docs/superpowers/plans/2026-12-24-dinoe-m3g-registry-oci-pull.md)
  — the M3g host registry pull implementation plan and verification record.

## License

Apache License 2.0 — see [`LICENSE`](LICENSE). Copyright 2026 Mavec.

Dinoe is a clean-room implementation. No source code from gVisor, nixvm, microsandbox,
unkernel, or Linux was copied. Linux syscall numbers, errno values, flag values and
`struct` sizes are ABI facts; AArch64 instruction encodings follow the public Arm architecture
specification. Guest fixtures under `guest/` are our own Apache-2.0 C programs, compiled with
zig cc. Dependencies are permissively licensed (serde, postcard, thiserror, clap, base64,
serde_json: MIT/Apache-2.0; dev-only TypeScript and @types/bun: Apache-2.0/MIT).
