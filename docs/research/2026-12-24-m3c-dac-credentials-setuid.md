# M3c research: DAC permissions, credentials and setuid/setgid enforcement

**Date:** 2026-12-24
**Scope:** after M3b local OCI import, the next roadmap slice from
`docs/superpowers/specs/2026-12-23-dinoe-design.md` §8/§14: make stored inode mode/uid/gid
metadata an enforced discretionary-access-control boundary, with Linux credential switching
and setuid/setgid execution.

No upstream source code was copied. Linux syscall numbers/structures/flags and permission
rules below are ABI facts verified from manual pages and observable behavior; implementation
remains clean-room Apache-2.0.

## 1. Inputs reviewed

- Design spec §8 (roadmap), §13 (M3a metadata/hard links), §14 (M3b OCI import) and current
  README/SDK limits and documented deviations.
- M3a/M3b research notes and implementation: inode metadata (`mode/uid/gid/atime/mtime/ctime`),
  hardlink groups, `DINOEFS` v2, snapshot v6, WASM ABI v3, store manifest format 1.
- Current kernel/process/syscall code (`dinoe-kernel`, `dinoe-core`, `dinoe-control`,
  `dinoe-cli`, `dinoe-wasm`, `sdk/typescript`).
- Linux man-pages (man7.org) verified 2026-12-24: `setuid(2)`, `setreuid(2)`,
  `setresuid(2)`, `setfsuid(2)`, `getgroups(2)`/`setgroups(2)`, `chmod(2)`, `chown(2)`,
  `access(2)`/`faccessat(2)`/`faccessat2(2)`, `utimensat(2)`, `execve(2)`, `kill(2)`.
- **Real Linux behavior probes** (research-only, not committed): small static AArch64 musl
  programs compiled locally with zig and run in an Alpine 3.22 `linux/arm64` Docker container
  with the default capability set (`CapEff=0xa80425fb`). Observed facts:
  - Permission bits: owner/group/other matching uses filesystem uid/gid + supplementary
    groups; new file owner is `fsuid`, group is `fsgid` unless a setgid parent supplies its
    gid; setgid parent directories give new files/subdirs/symlinks the parent gid and new
    subdirectories inherit `S_ISGID` (`02755`); regular files/symlinks do not inherit
    `S_ISGID`.
  - Directory access: opening a directory read-only requires read permission on that
    directory (mode `0444` opens; `0111` fails `EACCES`); traversing/looking up entries or
    `chdir` into a directory requires execute/search permission; creating/removing entries
    requires write+execute on the parent; `stat("noaccess/.")`, `stat("noaccess/..")` and
    paths through a non-searchable directory return `EACCES` even if the target is reachable
    lexically; symlink targets still require search on every directory traversed.
  - Root (effective uid 0 with DAC capabilities): can open/read/write mode `0000` files and
    directories, can stat/execute a mode `0001` executable, but cannot execute a regular file
    with no execute bits (`0444`/`0000` -> `EACCES`). `access(2)` with real uid 0 also treats
    `X_OK` on regular files as requiring at least one execute bit; `access(2)` uses real IDs
    while `faccessat(..., AT_EACCESS)` uses effective/filesystem credentials (probe with
    real uid 1000/effective uid 0: `access(R_OK)` denied, `AT_EACCESS` allowed; real uid 0 /
    effective uid 1000: `access(R_OK)` allowed, `AT_EACCESS` denied).
  - Chmod: non-owner gets `EPERM`; owner/root can set modes; if an unprivileged caller is not
    in the file's group, `S_ISGID` in the requested mode is silently cleared (`06755` ->
    `04755` on a group-mismatched file; retained when caller is a group member or root).
  - Chown: non-owner gets `EPERM`; owner can change group only to a group they belong to;
    non-privileged owner cannot change uid; privileged (effective uid 0) can change either;
    passing the same uid/gid still succeeds. Post-implementation probes against Linux 6.12
    (`fs/open.c:chown_common`, `fs/attr.c:setattr_should_drop_sgid`) corrected the initial
    note: on every successful chown of a **non-directory** (including `(-1,-1)` with no ID
    change), `S_ISUID` is cleared and `S_ISGID` is cleared when `S_IXGRP` is set or when the
    caller is not in the inode's group and lacks `CAP_FSETID` (so `06755`/`04644` -> `0755`/
    `0644`; non-member `02644` -> `0644`; group-member or root `02644` -> `02644`).
    Directories retain their `S_ISUID`/`S_ISGID` bits on chown (`02775` stays `02775`).
  - Write/truncate: non-privileged writes/truncates clear `S_ISUID` and `S_ISGID` when
    `S_IXGRP` is set, and also clear non-executable mandatory `S_ISGID` when the caller is not
    in the file's group; root with `CAP_FSETID` retains the bits.
    `open(O_CREAT)` preserves requested special bits while applying umask only to `0777` bits
    (`04777` with umask 022 -> `4755`), after Linux `mode_strip_sgid`: a regular file
    requesting `S_ISGID|S_IXGRP` in a setgid parent loses `S_ISGID` unless the caller is in
    the parent group or has `CAP_FSETID` (probe: non-member `02755` in `02777` gid-500 parent
    -> `0755` gid 500; member -> `2755`; `02644` without `S_IXGRP` is not stripped by
    `mode_strip_sgid`). `mkdir(07777)` with umask 022 strips setuid/setgid and preserves
    sticky (`1755`); symlink mode is `0777`. `open(O_RDONLY|O_TRUNC)` adds a write-permission
    check and truncates regular files when the caller has write access (Linux
    `build_open_flags`/`do_open`).
  - Sticky bit: in a `01777` directory, a non-owner cannot unlink another user's file
    (`EPERM`), can unlink their own file, and the directory owner/root can unlink.
  - `access`/`faccessat`: uses real uid/gid and real-root semantics by default; `AT_EACCESS`
    uses effective credentials; `X_OK` requires the matching execute bit for non-root and at
    least one execute bit for root; `F_OK` tests existence; `AT_SYMLINK_NOFOLLOW` checks the
    link itself.
  - `utimensat`: explicit timestamp changes require owner or privilege (`EPERM` for
    non-owner even with write access); setting both times to current (`times == NULL` or
    `UTIME_NOW`) also allows a caller with write access, otherwise `EACCES` for non-owner
    without write access; both `UTIME_OMIT` performs no ownership check (existing M3a early
    return preserved).
  - Credentials: `setresuid` allows privileged (effective uid 0) callers arbitrary IDs;
    unprivileged callers may set each of real/effective/saved to one of the current
    real/effective/saved values; `-1` leaves a field unchanged. `setuid` privileged sets
    real/effective/saved; unprivileged can set effective to real or saved. `setreuid`:
    unprivileged real can be real/effective, effective can be real/effective/saved; if real
    is set or effective changes from the old real uid, saved is set to the new effective uid.
    `setfsuid`/`setfsgid` are privileged for arbitrary values, otherwise only accept real,
    effective, saved or current filesystem ID; failure is silent and returns the previous
    fsuid/fsgid. Post-implementation probes and Linux 6.12 source (`kernel/sys.c`) gave the
    exact synchronization rules: `setresuid` returns early only for a true no-op (`ruid == -1
    or old uid`, `euid == -1 or (old euid and old fsuid)`, `suid == -1 or old suid`); every
    other successful call sets `fsuid = euid` (including partial saved/real updates with
    `euid == -1`). `setresgid` is symmetric with `fsgid`. `setreuid`/`setregid` set
    `suid = new euid` only when the real argument is supplied or a supplied effective
    argument differs from the old real ID, and always set `fsuid = euid`/`fsgid = egid`
    (including all-`-1`); `setuid`/`setgid` always synchronize. `getresuid`/`getresgid`
    report real/effective/saved and write outputs sequentially (partial writes before a
    faulting later pointer are preserved).
  - `getgroups`: `size == 0` returns count; `size < count` returns `EINVAL`; an empty list
    with any non-NULL/NULL buffer returns 0; writes sorted u32 gids (duplicates preserved).
    `setgroups`: requires effective privilege (CAP_SETGID / euid 0), bounded size, rejects
    `(gid_t)-1` with `EINVAL`, sorts the list and replaces the supplementary list.
  - `execve`: requires execute permission on the program (and on a shebang interpreter);
    setuid bit sets effective uid to file owner (unless same as current), setgid bit sets
    effective gid only when `S_IXGRP` is also set; effective IDs are copied to saved IDs
    after the change, `fsuid`/`fsgid` become the effective IDs; real IDs and supplementary
    groups are unchanged. A `#!` script's own setuid/setgid bits are ignored, but the
    interpreter file's setuid bit was observed to apply (`euid=2000`, `AT_SECURE=1`).
    `AT_SECURE` was 1 when euid != uid or egid != gid after the transition and 0 otherwise;
    normal exec after `setresuid(1000,2000,3000)` produced `suid=2000`, `fsuid=2000`,
    `AT_SECURE=1`; same-uid setuid file stayed `euid=1000`, `AT_SECURE=0`.
  - `kill(2)` permission: sender needs CAP_KILL (effective root in our model) or matching
    real/effective sender uid against target real/saved uid; SIGCONT has the same-session
    exception (documented man-page rule). Zombie processes retain the leader's credentials
    at exit, so `kill(zombie, sig)` succeeds for root or a matching sender (not `EPERM`).

## 2. Candidate slices compared

| Slice | Value | Dependencies/risk | Verdict |
|---|---|---|---|
| **A. Fixed-identity DAC only** (uid/gid remain 1000; only permission-bit checks) | Prevents non-owner writes to OCI files and exercises mode bits | No root/UID switching, no setuid/setgid, no credential syscalls, no configurable execution identity; leaves the core roadmap gaps and OCI images owned by root/other users hard to use | Rejected (not complete) |
| **B. Full M3c DAC + per-thread credentials + setuid/setgid + config/persistence** | Enforces stored metadata, supports root/non-root identities, credential syscalls, setuid/setgid exec, guest signal isolation, CLI/SDK/MCP/WASM config, host preload mode bits | Cross-cutting: credentials module, kernel checks, snapshot v7, manifest v2, WASM ABI v4, CLI/SDK/MCP options, many regression tests; simplified root-capabilities model | **Chosen** |
| C. Linux capability sets (`capget`/`capset`, file caps, ambient, user namespaces) | Fine-grained privilege | Very large ABI/security surface; no need yet; root-as-effective-capabilities is a deterministic subset | Deferred/documented |
| D. OCI runtime `User`/`Entrypoint`/`Cmd` config first | Better image UX | Still needs credentials/permission enforcement to make `User` meaningful; can layer on numeric identity NDJSON/JSON config later | Deferred to follow-up |

M3c follows M3a (metadata) and M3b (image metadata import): together they close the loop from
stored mode/uid/gid bits to enforced Linux DAC behavior, while keeping deterministic
state/snapshots and the zero-import WASM engine.

## 3. Chosen design decisions

### 3.1 Credentials and privilege model

- New `dinoe-kernel::credentials` module (re-exported by `dinoe-core`) with serializable
  `Credentials { uid, euid, suid, fsuid, gid, egid, sgid, fsgid, groups }`.
  `Credentials::new(uid, gid, groups)` sets all four uid fields to `uid`, all four gid fields
  to `gid`; `Default` remains uid/gid 1000 with empty groups (preserves existing default).
  `MAX_SUPPLEMENTARY_GROUPS = 64`.
- Credentials live on each `Thread` (Linux credentials are per-task), copied to clone
  children/threads and snapshotted. `Kernel::new` keeps default credentials;
  `Kernel::new_with_credentials` accepts explicit initial creds (validated by builder/control
  and snapshot restore). `active_credentials`/`thread_credentials` accessors expose read-only
  views for core exec transition and tests.
- **Simplified Linux capabilities:** effective uid 0 is treated as holding the effective
  capabilities needed for this slice (`CAP_CHOWN`, `CAP_DAC_OVERRIDE`, `CAP_FOWNER`,
  `CAP_FSETID`, `CAP_SETUID`, `CAP_SETGID`, `CAP_KILL`); all non-root credentials hold none.
  No `capget`/`capset`, file capabilities, ambient capabilities, securebits, user namespaces
  or LSM; root checks use the effective uid, while filesystem mode/owner checks use
  `fsuid`/`fsgid` + supplementary groups (matching observed Linux behavior). `setfsuid` can
  change ownership/access checks without granting root capabilities unless euid is 0.
- Access helper `may_access(info, creds, mask, real)` implements:
  - privileged (root effective uid for normal checks, real uid 0 for `access(2)`): allow
    read/write/search, but regular-file execute (`MAY_EXEC`) requires at least one `0111`
    execute bit; directories allow execute regardless of mode;
  - non-root: select owner (`fsuid == inode.uid`), group (`fsgid/in_group`), other bits;
    require all requested bits; missing permission -> `EACCES`.
  - Path traversal uses a VFS resolver callback that checks `MAY_EXEC` on every directory
    searched (including `.`/`..` current directory) so symlink targets and non-searchable
    ancestors are enforced consistently without following host paths.
- Credential mutators implement verified Linux semantics (setuid/setgid, setreuid/setregid,
  setresuid/setresgid, setfsuid/setfsgid, getgroups/setgroups, getresuid/getresgid) in the
  credentials module; errors use `EPERM`/`EINVAL`/`EFAULT` as applicable; `setfsuid`/`setfsgid`
  always return previous IDs.

### 3.2 Filesystem DAC enforcement

- All path-taking syscalls resolve through permission-checked traversal (parent directory
  search/execute). Operation checks:
  - `openat`: existing file requires read/write mode bits for requested access (O_TRUNC adds
    write permission even with O_RDONLY access, then truncates); existing directory read-only
    open requires read permission; missing `O_CREAT` requires write+execute on parent, creates
    with `fsuid`/`fsgid` (or setgid parent gid), applies `mode_strip_sgid` to the requested
    mode for non-member/non-CAP_FSETID callers in a setgid parent, then masks by `umask` only
    on `0777` bits; special bits preserved;
  - `mkdirat`: write+execute on parent; mode `raw & 01777 & ~umask`, plus inherited `S_ISGID`
    when parent is setgid; owner `fsuid`, gid inherited/`fsgid`;
  - `unlinkat`/`renameat`/`renameat2`: write+execute on affected parent(s); sticky directory
    deletion/rename check (owner of file or dir or root; `EPERM` otherwise); moving a
    directory to a different parent additionally requires write permission on the moved
    directory (`EACCES` otherwise; same-parent renames do not);
  - `linkat`: write+execute on new parent, root/permission source check (protected-hardlink
    behavior: privileged, owner, or read+write-accessible non-privileged regular file);
  - `symlinkat`: write+execute on parent; mode `0777`, owner `fsuid`, gid setgid parent or
    `fsgid`;
  - `chmod`/`fchmod`/`fchmodat`/`fchmodat2`: owner (`fsuid == inode.uid`) or root
    (`euid == 0`) else `EPERM`; unprivileged non-group caller has `S_ISGID` silently cleared;
    symlink nofollow behavior unchanged (`EOPNOTSUPP`);
  - `chown`/`fchown`/`fchownat`: privileged root may change any uid/gid; unprivileged owner
    may change gid only to a member group and uid only to the same value; non-owner `EPERM`;
    on every successful chown of a non-directory (including `(-1,-1)`) clear `S_ISUID` and
    clear `S_ISGID` when `S_IXGRP` is set or the caller is not in the inode group and lacks
    `CAP_FSETID`; directories retain mode bits; mode clearing updates ctime;
  - `utimensat`/`futimens`: explicit timestamp changes require owner/root (`EPERM`); setting
    both times to current (`NULL`/UTIME_NOW) requires owner, root or write access (`EACCES`
    otherwise); both `UTIME_OMIT` remains an early success; path/fd/flags ordering preserved;
  - `chdir`/`fchdir`: execute/search permission on target directory;
  - `faccessat`/`faccessat2`: real credentials by default, `AT_EACCESS` uses effective
    filesystem credentials, mode bits `F_OK/R_OK/W_OK/X_OK`, `AT_SYMLINK_NOFOLLOW`,
    `AT_EMPTY_PATH` handled; directory traversal uses the same selected credentials;
  - `execve`: execute permission on program; shebang interpreter execute permission; setuid
    and setgid(with group execute) transitions on the executed ELF (script's own bits ignored,
    interpreter's bits honored); effective copied to saved IDs after transition and
    `fsuid`/`fsgid` follow effective IDs; real IDs/groups unchanged; `AT_SECURE` computed;
    successful exec commits credentials in `on_exec_success`, failed exec rolls them back;
  - fd read/write/truncate/sendfile/creat/truncate: permission is checked at open/create;
    successful write/truncate by a non-root credential clears `S_ISUID` and `S_ISGID` (if
    `S_IXGRP`) on the regular file (root retains via `CAP_FSETID`); open fds keep their
    existing path-based deviation (no permission recheck after open);
  - `kill`/`tkill`/`tgkill`: root or sender real/effective uid matching target real/saved uid
    (SIGCONT allows same session), else `EPERM`; target existence/error ordering preserved;
  - `getdents`, stat, readlink, etc.: path traversal search permission enforced; final inode
    read permission is not required for stat/lstat/readlink.
- `MemFs` gains no new permission policy dependency in core data structures: kernel supplies
  the callback to `resolve_path_with`; `FsError::Access` maps to `EACCES`. Add
  `set_owner_clearing_privileges`/mode-clearing helpers in VFS/core as needed; write/truncate
  paths call the clearing helper in syscall layer after successful I/O. Existing builder
  structural metadata preservation remains.
- Host preloads (`--rootfs`/`collect_rootfs`, `--file` extras, Rust/TS control rootfs) preserve
  host permission/mode bits (`mode & 07777`), including the rootfs root directory mode,
  while keeping deterministic default owner/group (1000/1000) and timestamps; symlinks keep
  `0777`. Explicit CLI/MCP/SDK `--dir`/`dirs` extras create missing directories with default
  `0755` and leave existing directory metadata untouched. `SandboxBuilder`/WASM/TS
  support explicit preload file/dir modes (`.file_with_mode`/`.dir_with_mode`, TS optional
  mode argument) so guest-`execve` tests and rootfs trees have executable bits. Inline files
  without a mode stay default `0644`. Symlink modes remain `0777`.
- **Host-side initial program launch (`dinoe run`, store `exec`, SDK builder) is not a guest
  `execve`**: the trusted host supplies the program bytes, so it runs as the configured
  initial identity without checking the guest file's mode bits or applying file setuid bits
  (like `SandboxBuilder::program`). Guest `execve(2)` inside the sandbox enforces all DAC and
  setuid/setgid rules. This avoids breaking host-preload workflows and is not a guest-visible
  bypass.

### 3.3 Configuration, persistence and SDK parity

- Core: `SandboxBuilder` gains `.credentials(Credentials)`, `.uid(u32)`, `.gid(u32)`,
  `.groups(impl IntoIterator<Item=u32>)`, `.file_with_mode(path,data,mode)`,
  `.dir_with_mode(path,mode)`; initial auxv `AT_UID/EUID/GID/EGID` and `AT_SECURE` derive from
  initial credentials; builder validates group bound and mode (`<=07777`).
- Store manifest format **2** (backward-reads format 1 with defaults 1000/1000/empty):
  canonical JSON `{"format":2,"name":"...","seed":"<u64>","uid":u32,"gid":u32,"groups":[u32...]}`.
  Rust/TS parsers enforce exact keys/types/ranges and group bound; unknown/corrupt forms
  reject. New writes always format 2. `SandboxInfo` shape stays `{name,seed,snapshots}` to
  preserve existing API/JSON shape; identity is persisted in the manifest and used by every
  `exec`/`fork`.
- Control API: `SandboxIdentity { uid, gid, groups }` (Default 1000/1000/empty,
  `to_credentials`), `IdentityOverrides { uid?, gid?, groups? }` with `apply(base)`;
  `SandboxStore::create_with_identity`, `exec_with_identity`; existing `create`/`exec`
  delegate defaults/no overrides. `exec_with_identity` builds the sandbox with resolved
  initial credentials; `fork` copies identity; snapshots remain filesystem-only. Adds
  `ControlError::InvalidIdentity`.
- CLI:
  - `run`: `--uid U32` (default 1000), `--gid U32` (default 1000), `--group GID`
    (repeatable) configure initial identity; host files/rootfs preserve mode bits.
  - `create`: same `--uid/--gid/--group` flags persisted in manifest format 2; `--file`
    preserves host file mode; OCI import preserves layer modes.
  - `exec`: `--uid/--gid/--group` optional per-call identity overrides (not persisted);
    omitted fields use manifest identity; `--group` replaces supplementary groups when any
    supplied.
- MCP: `sandbox_create` accepts optional `uid`, `gid`, `groups` (bounded validated) and
  persists them; `sandbox_exec` accepts optional `uid`, `gid`, `groups` overrides; schemas
  updated and tool input preflight remains host-path free.
- WASM ABI bumps `3 -> 4` (additive): builder exports `dinoe_sandbox_set_uid`,
  `dinoe_sandbox_set_gid`, `dinoe_sandbox_add_group`,
  `dinoe_sandbox_add_file_with_mode`, `dinoe_sandbox_add_dir_with_mode`; image exports
  `dinoe_fsimage_add_file_with_mode`, `dinoe_fsimage_add_dir_with_mode`. TypeScript
  `SandboxBuilder` gains `.uid()`, `.gid()`, `.groups()`, optional mode arguments to
  `.file()`/`.dir()`; `SandboxRunOptions` gains uid/gid/groups; `FilesystemImage` gains
  optional mode arguments to `addFile`/`addDir`; `LocalSandboxStore.create` accepts
  `uid/gid/groups`, `exec` accepts optional overrides; Node rootfs collection preserves host
  mode bits and mirrors Rust; main SDK entry remains Node-free; WASM stays zero-import.
- Snapshot `DINOESNP` version bumps `6 -> 7` because `Thread` gains credentials (older
  snapshots rejected; restore validates group bound/invariants). `DINOEFS` v2 and OCI layer
  format stay unchanged. Version bumps to `0.8.0`.

## 4. Explicit deviations and limits

- Simplified capability model: effective uid 0 has the listed DAC/set/id/kill capabilities;
  non-root has none; no capability syscalls/file caps/ambient/securebits/user namespaces/LSM/
  SELinux/ACLs/xattrs; root can read/write despite mode bits and execute a regular file only
  if any execute bit is set; no `no_new_privs`/`MS_NOSUID`/ptrace suppression (all guest
  filesystems suid-enabled; no ptrace).
- Credentials are per-thread and use raw syscall semantics (single-task and raw thread
  behavior matches Linux); libc multi-thread setxid broadcast helpers may rely on signals/
  syscalls outside Dinoe's surface and are not claimed. `getresuid`/`getresgid` added.
- Supplementary group list is bounded to 64 IDs; groups are numeric only (no NSS/user/group
  names); `setgroups` root-only; `access(2)` uses real uid/gid + supplementary groups;
  `AT_EACCESS` uses filesystem/effective credentials.
- No `statx`, xattrs/ACLs, file capabilities, `mknodat`, device/FIFO/socket nodes or
  `/proc`; only regular files/dirs/symlinks in MemFs.
- Host-side initial program launch (`run`/store `exec`/builder program bytes) bypasses guest
  exec permission/setuid checks by design (trusted host issue); guest `execve(2)` enforces
  them. Host preloads preserve permission bits but not host uid/gid/timestamps: owner/group
  remain 1000/1000 and timestamps deterministic (host rootfs entries with modes like `0600`
  are still owned by uid 1000 unless configured otherwise). Inline preloads/TS files without
  explicit mode remain `0644`/dirs `0755`.
- OCI runtime config (`User`, `Entrypoint`, `Cmd`, `Env`, `WorkingDir`, ...) is still not
  applied; numeric `--uid/--gid/--group` or manifest identity configures execution. OCI layer
  file modes/owners are enforced by guest syscalls; `store.exec` host-side launch is as above.
- Open file descriptors are still path-based (M3a/M2 deviation): permissions are checked at
  open; later chmod/chown does not revoke an existing descriptor, and fd I/O follows the path
  if replaced. atime is not auto-updated (noatime).
- Snapshot v7 rejects v6 and earlier; manifest format 1 remains readable with default
  identity; DINOEFS v2 unchanged; WASM ABI 4; version 0.8.0.

## 5. Verification plan

- **Credentials/kernel unit tests:** all setuid/setreuid/setresuid/setgid/setregid/setresgid/
  setfsuid/setfsgid/getresuid/getresgid/getgroups/setgroups success/error transitions, saved/
  fsuid sync rules, root vs unprivileged, group bounds/EFAULT/EINVAL, per-thread cloning and
  snapshot roundtrip/validation v7.
- **DAC tests:** root/non-root/permission bits owner/group/other/supplementary groups; path
  traversal/search including symlinks and `.`/`..`; open/create/trunc/mkdir/unlink/rename/
  link/symlink/sticky/chmod/chown/utimensat/access/faccessat/AT_EACCESS/AT_EMPTY_PATH;
  setgid directory inheritance; privilege-bit clearing on write/truncate/chown; root execute
  any-bit rule; protected hardlink; cross-uid kill/tkill/tgkill; execve execute permission/
  setuid/setgid/shebang interpreter setuid/AT_SECURE/transactional failure; OCI-imported
  rootfs modes enforced by guest syscalls.
- **Config/store/CLI/SDK/MCP tests:** manifest v2 canonical bytes, v1 decode defaults,
  malformed v2 rejection, identity/override validation; CLI run/create/exec flags; MCP
  schemas/arguments; TS builder/image/control parity; host rootfs/`--file` mode preservation;
  existing tests updated for enforced DAC/root-required metadata tests and snapshot v7/ABI 4;
  CLI↔SDK byte-identical manifests/images with identities/extras.
- **Guest fixture:** new freestanding `cred.c` (raw AArch64 syscalls) exercising credentials,
  permission denial/mode bits, setgid inheritance, privilege clearing, sticky, and exec
  setuid/shebang behavior; rebuild with `guest/build.sh` (zig 0.17.1) alongside existing
  fixtures; commit ELF.
- **Real-world:** Alpine 3.22 OCI layout imported and BusyBox executes with DAC (root/1000
  identities; `/etc` writes denied for non-root, `/tmp` writable, root read/write).
- **Full gates:** fmt, native+wasm clippy `-D warnings`, workspace tests, WASM release size/
  zero imports/ABI 4, SDK build/typecheck/Bun tests, release CLI/MCP/OCI smokes, `git diff
  --check`, independent review, commit/push/CI green; docs counts/sizes verified after final
  rebuild.
