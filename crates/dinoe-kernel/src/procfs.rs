//! Synthetic read-only procfs for Dinoe.
//!
//! `/proc` is always mounted at the guest root and shadows any preloaded
//! content at that path. Every entry is generated deterministically from
//! kernel state (processes, threads, credentials, limits, virtual clock and
//! tracked VM regions); nothing is stored as mutable MemFs content.

use std::cmp::Ordering;
use std::fmt::Write as _;

use dinoe_abi::errno::Errno;
use dinoe_abi::fcntl::{
    O_APPEND, O_DIRECTORY, O_LARGEFILE, O_NONBLOCK, O_RDONLY, O_RDWR, O_WRONLY,
};
use dinoe_abi::time::REALTIME_EPOCH_NS;
use dinoe_mem::Prot;

use crate::credentials::Credentials;
use crate::process::{NSIG, Process, ProcessStatus, SIG_IGN, Thread, VmRegion};
use crate::vfs::{FileKind, NodeInfo, Timestamp};
use crate::{Access, FdEntry, Kernel, MAX_PROC_FILE_BYTES};

/// True when `path` is the synthetic proc mount root or an entry beneath it.
#[must_use]
pub fn is_proc_path(path: &str) -> bool {
    path == "/proc" || path.starts_with("/proc/")
}

/// True when `path` is a canonical path naming a synthetic regular proc file
/// (the only kind of proc entry stored in [`crate::OpenProcFile`]).
#[must_use]
pub fn is_proc_file_path(path: &str) -> bool {
    if path.len() > crate::PATH_MAX || path.contains('\0') {
        return false;
    }
    let Some(segs) = segments(path) else {
        return false;
    };
    let is_pid_file = |name: &str| {
        matches!(
            name,
            "cmdline"
                | "comm"
                | "status"
                | "stat"
                | "statm"
                | "maps"
                | "environ"
                | "mounts"
                | "mountinfo"
                | "limits"
                | "cgroup"
        )
    };
    match segs.as_slice() {
        [name] => matches!(
            *name,
            "uptime"
                | "version"
                | "stat"
                | "cpuinfo"
                | "meminfo"
                | "loadavg"
                | "filesystems"
                | "devices"
                | "misc"
                | "cmdline"
        ),
        ["sys", "kernel", name] => {
            matches!(
                *name,
                "ostype" | "osrelease" | "hostname" | "version" | "pid_max"
            )
        }
        [pid, name] => parse_id(pid).is_some() && is_pid_file(name),
        [pid, "task", tid, name] => {
            parse_id(pid).is_some() && parse_id(tid).is_some() && is_pid_file(name)
        }
        [pid, "fdinfo", fd] => parse_id(pid).is_some() && parse_fd(fd).is_some(),
        [pid, "task", tid, "fdinfo", fd] => {
            parse_id(pid).is_some() && parse_id(tid).is_some() && parse_fd(fd).is_some()
        }
        _ => false,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GlobalFile {
    Uptime,
    Version,
    Stat,
    Cpuinfo,
    Meminfo,
    Loadavg,
    Filesystems,
    Devices,
    Misc,
    Cmdline,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SysKernelFile {
    OsType,
    OsRelease,
    Hostname,
    Version,
    PidMax,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PidFileKind {
    Cmdline,
    Comm,
    Status,
    Stat,
    Statm,
    Maps,
    Environ,
    Mounts,
    Mountinfo,
    Limits,
    Cgroup,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PidSymlinkKind {
    Exe,
    Cwd,
    Root,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProcTarget {
    Root,
    SelfLink,
    ThreadSelfLink,
    MountsLink,
    GlobalFile(GlobalFile),
    SysDir,
    SysKernelDir,
    SysKernelFile(SysKernelFile),
    PidDir {
        pid: u64,
    },
    TaskDir {
        pid: u64,
    },
    ThreadDir {
        pid: u64,
        tid: u64,
    },
    PidFile {
        pid: u64,
        tid: Option<u64>,
        kind: PidFileKind,
    },
    PidSymlink {
        pid: u64,
        tid: Option<u64>,
        kind: PidSymlinkKind,
    },
    FdDir {
        pid: u64,
        tid: Option<u64>,
    },
    FdinfoDir {
        pid: u64,
        tid: Option<u64>,
    },
    FdLink {
        pid: u64,
        tid: Option<u64>,
        fd: u32,
    },
    FdinfoFile {
        pid: u64,
        tid: Option<u64>,
        fd: u32,
    },
}

impl ProcTarget {
    fn kind(self) -> ProcKind {
        match self {
            Self::Root
            | Self::SysDir
            | Self::SysKernelDir
            | Self::PidDir { .. }
            | Self::TaskDir { .. }
            | Self::ThreadDir { .. }
            | Self::FdDir { .. }
            | Self::FdinfoDir { .. } => ProcKind::Dir,
            Self::SelfLink
            | Self::ThreadSelfLink
            | Self::MountsLink
            | Self::PidSymlink { .. }
            | Self::FdLink { .. } => ProcKind::Symlink,
            Self::GlobalFile(_)
            | Self::SysKernelFile(_)
            | Self::PidFile { .. }
            | Self::FdinfoFile { .. } => ProcKind::File,
        }
    }

    fn perm(self) -> u32 {
        match self {
            Self::FdDir { .. } => 0o500,
            Self::Root
            | Self::SysDir
            | Self::SysKernelDir
            | Self::PidDir { .. }
            | Self::TaskDir { .. }
            | Self::ThreadDir { .. }
            | Self::FdinfoDir { .. } => 0o555,
            Self::SelfLink
            | Self::ThreadSelfLink
            | Self::MountsLink
            | Self::PidSymlink { .. }
            | Self::FdLink { .. } => 0o777,
            Self::PidFile {
                kind: PidFileKind::Environ,
                ..
            } => 0o400,
            Self::PidFile {
                kind: PidFileKind::Comm,
                ..
            } => 0o644,
            Self::GlobalFile(_)
            | Self::SysKernelFile(_)
            | Self::PidFile { .. }
            | Self::FdinfoFile { .. } => 0o444,
        }
    }

    fn pid_scope(self) -> Option<u64> {
        match self {
            Self::PidDir { pid }
            | Self::TaskDir { pid }
            | Self::ThreadDir { pid, .. }
            | Self::PidFile { pid, .. }
            | Self::PidSymlink { pid, .. }
            | Self::FdDir { pid, .. }
            | Self::FdinfoDir { pid, .. }
            | Self::FdLink { pid, .. }
            | Self::FdinfoFile { pid, .. } => Some(pid),
            _ => None,
        }
    }
}

pub(crate) type ProcDirEntries = Vec<(String, FileKind, u64)>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProcKind {
    Dir,
    File,
    Symlink,
}

impl ProcKind {
    pub(crate) fn file_kind(self) -> FileKind {
        match self {
            Self::Dir => FileKind::Dir,
            Self::File => FileKind::File,
            Self::Symlink => FileKind::Symlink,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ProcNode {
    pub(crate) target: ProcTarget,
    pub(crate) kind: ProcKind,
    pub(crate) perm: u32,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) ino: u64,
}

/// Result of following a proc symlink. Text targets expand as path components;
/// non-path descriptor links stay at their proc path for open/fstat handling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ProcFollow {
    Text(String),
    NonPathFd { pid: u64, fd: u32 },
}

fn fnv1a(path: &str) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in path.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash | (1u64 << 63) | 1
}

pub(crate) fn proc_ino(path: &str) -> u64 {
    fnv1a(path)
}

fn parse_id(text: &str) -> Option<u64> {
    if text.is_empty() || text.starts_with('0') || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let value = text.parse::<u64>().ok()?;
    if value == 0 || value > i32::MAX as u64 {
        return None;
    }
    Some(value)
}

fn parse_fd(text: &str) -> Option<u32> {
    if text.is_empty() || (text.len() > 1 && text.starts_with('0')) {
        return None;
    }
    if !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse::<u32>().ok()
}

fn segments(path: &str) -> Option<Vec<&str>> {
    if path == "/proc" {
        return Some(Vec::new());
    }
    let rest = path.strip_prefix("/proc/")?;
    if rest.is_empty() || rest.ends_with('/') || rest.contains("//") {
        return None;
    }
    let mut out = Vec::new();
    for part in rest.split('/') {
        if part.is_empty() || part == "." || part == ".." {
            return None;
        }
        out.push(part);
    }
    Some(out)
}

impl Kernel {
    fn target_owner(&self, target: ProcTarget) -> (u32, u32) {
        match target
            .pid_scope()
            .and_then(|pid| self.process_credentials(pid))
        {
            Some(creds) => (creds.euid, creds.egid),
            None => (0, 0),
        }
    }

    fn task_exists(&self, pid: u64, tid: u64) -> bool {
        self.threads
            .get(&tid)
            .is_some_and(|thread| thread.tgid == pid)
    }

    /// True when the active credentials may inspect sensitive proc entries of
    /// `target_tgid` (simplified Linux FSCREDS policy: effective uid 0 or a
    /// matching uid+group among the target's ids).
    pub(crate) fn proc_can_inspect(&self, target_tgid: u64) -> bool {
        let caller = self.active_credentials();
        if caller.is_privileged() {
            return true;
        }
        let Some(target) = self.process_credentials(target_tgid) else {
            return false;
        };
        if ![target.uid, target.euid, target.suid, target.fsuid].contains(&caller.fsuid) {
            return false;
        }
        [target.gid, target.egid, target.sgid, target.fsgid].contains(&caller.fsgid)
            || target.groups.iter().any(|gid| caller.groups.contains(gid))
    }

    fn parse_proc_path(&self, path: &str) -> Result<Option<ProcTarget>, Errno> {
        let Some(segs) = segments(path) else {
            return Ok(None);
        };
        if segs.is_empty() {
            return Ok(Some(ProcTarget::Root));
        }
        match segs[0] {
            "self" if segs.len() == 1 => return Ok(Some(ProcTarget::SelfLink)),
            "thread-self" if segs.len() == 1 => {
                return Ok(Some(ProcTarget::ThreadSelfLink));
            }
            "mounts" if segs.len() == 1 => return Ok(Some(ProcTarget::MountsLink)),
            "sys" => {
                if segs.len() == 1 {
                    return Ok(Some(ProcTarget::SysDir));
                }
                if segs[1] != "kernel" {
                    return Ok(None);
                }
                if segs.len() == 2 {
                    return Ok(Some(ProcTarget::SysKernelDir));
                }
                if segs.len() != 3 {
                    return Ok(None);
                }
                let file = match segs[2] {
                    "ostype" => SysKernelFile::OsType,
                    "osrelease" => SysKernelFile::OsRelease,
                    "hostname" => SysKernelFile::Hostname,
                    "version" => SysKernelFile::Version,
                    "pid_max" => SysKernelFile::PidMax,
                    _ => return Ok(None),
                };
                return Ok(Some(ProcTarget::SysKernelFile(file)));
            }
            name if segs.len() == 1 => {
                let file = match name {
                    "uptime" => Some(GlobalFile::Uptime),
                    "version" => Some(GlobalFile::Version),
                    "stat" => Some(GlobalFile::Stat),
                    "cpuinfo" => Some(GlobalFile::Cpuinfo),
                    "meminfo" => Some(GlobalFile::Meminfo),
                    "loadavg" => Some(GlobalFile::Loadavg),
                    "filesystems" => Some(GlobalFile::Filesystems),
                    "devices" => Some(GlobalFile::Devices),
                    "misc" => Some(GlobalFile::Misc),
                    "cmdline" => Some(GlobalFile::Cmdline),
                    _ => None,
                };
                if let Some(file) = file {
                    return Ok(Some(ProcTarget::GlobalFile(file)));
                }
            }
            _ => {}
        }
        let Some(pid) = parse_id(segs[0]) else {
            return Ok(None);
        };
        if !self.processes.contains_key(&pid) {
            return Ok(None);
        }
        if segs.len() == 1 {
            return Ok(Some(ProcTarget::PidDir { pid }));
        }
        if segs[1] == "task" {
            if segs.len() == 2 {
                return Ok(Some(ProcTarget::TaskDir { pid }));
            }
            let Some(tid) = parse_id(segs[2]) else {
                return Ok(None);
            };
            if !self.task_exists(pid, tid) {
                return Ok(None);
            }
            if segs.len() == 3 {
                return Ok(Some(ProcTarget::ThreadDir { pid, tid }));
            }
            return self.parse_pid_child(pid, Some(tid), &segs[3..]);
        }
        self.parse_pid_child(pid, None, &segs[1..])
    }

    fn parse_pid_child(
        &self,
        pid: u64,
        tid: Option<u64>,
        rest: &[&str],
    ) -> Result<Option<ProcTarget>, Errno> {
        if rest.is_empty() {
            return Ok(None);
        }
        let target = match rest {
            ["cmdline"] => ProcTarget::PidFile {
                pid,
                tid,
                kind: PidFileKind::Cmdline,
            },
            ["comm"] => ProcTarget::PidFile {
                pid,
                tid,
                kind: PidFileKind::Comm,
            },
            ["status"] => ProcTarget::PidFile {
                pid,
                tid,
                kind: PidFileKind::Status,
            },
            ["stat"] => ProcTarget::PidFile {
                pid,
                tid,
                kind: PidFileKind::Stat,
            },
            ["statm"] => ProcTarget::PidFile {
                pid,
                tid,
                kind: PidFileKind::Statm,
            },
            ["maps"] => ProcTarget::PidFile {
                pid,
                tid,
                kind: PidFileKind::Maps,
            },
            ["environ"] => ProcTarget::PidFile {
                pid,
                tid,
                kind: PidFileKind::Environ,
            },
            ["mounts"] => ProcTarget::PidFile {
                pid,
                tid,
                kind: PidFileKind::Mounts,
            },
            ["mountinfo"] => ProcTarget::PidFile {
                pid,
                tid,
                kind: PidFileKind::Mountinfo,
            },
            ["limits"] => ProcTarget::PidFile {
                pid,
                tid,
                kind: PidFileKind::Limits,
            },
            ["cgroup"] => ProcTarget::PidFile {
                pid,
                tid,
                kind: PidFileKind::Cgroup,
            },
            ["exe"] => ProcTarget::PidSymlink {
                pid,
                tid,
                kind: PidSymlinkKind::Exe,
            },
            ["cwd"] => ProcTarget::PidSymlink {
                pid,
                tid,
                kind: PidSymlinkKind::Cwd,
            },
            ["root"] => ProcTarget::PidSymlink {
                pid,
                tid,
                kind: PidSymlinkKind::Root,
            },
            ["fd"] => ProcTarget::FdDir { pid, tid },
            ["fdinfo"] => ProcTarget::FdinfoDir { pid, tid },
            ["fd", fd] => {
                if !self.proc_can_inspect(pid) {
                    return Err(Errno::Acces);
                }
                let Some(fd) = parse_fd(fd) else {
                    return Ok(None);
                };
                let Some(process) = self.processes.get(&pid) else {
                    return Ok(None);
                };
                if !process.fds.contains_key(&fd) {
                    return Ok(None);
                }
                ProcTarget::FdLink { pid, tid, fd }
            }
            ["fdinfo", fd] => {
                if !self.proc_can_inspect(pid) {
                    return Err(Errno::Acces);
                }
                let Some(fd) = parse_fd(fd) else {
                    return Ok(None);
                };
                let Some(process) = self.processes.get(&pid) else {
                    return Ok(None);
                };
                if !process.fds.contains_key(&fd) {
                    return Ok(None);
                }
                ProcTarget::FdinfoFile { pid, tid, fd }
            }
            _ => return Ok(None),
        };
        Ok(Some(target))
    }

    /// Look up a canonical proc path. Returns `Ok(None)` when the path does
    /// not exist and `Err(EACCES)` for ptrace-protected fd child links.
    pub(crate) fn proc_lookup(&self, path: &str) -> Result<Option<ProcNode>, Errno> {
        let Some(target) = self.parse_proc_path(path)? else {
            return Ok(None);
        };
        let kind = target.kind();
        let perm = target.perm();
        let (uid, gid) = self.target_owner(target);
        Ok(Some(ProcNode {
            target,
            kind,
            perm,
            uid,
            gid,
            ino: proc_ino(path),
        }))
    }

    pub(crate) fn proc_node_info(&self, path: &str) -> Result<Option<NodeInfo>, Errno> {
        let Some(node) = self.proc_lookup(path)? else {
            return Ok(None);
        };
        Ok(Some(NodeInfo {
            kind: node.kind.file_kind(),
            size: 0,
            ino: node.ino,
            mode: node.perm,
            uid: node.uid,
            gid: node.gid,
            nlink: if node.kind == ProcKind::Dir { 2 } else { 1 },
            atime: Timestamp::INITIAL,
            mtime: Timestamp::INITIAL,
            ctime: Timestamp::INITIAL,
            device: None,
        }))
    }

    fn pid_dir_entries(&self, tid: Option<u64>) -> Vec<(&'static str, FileKind)> {
        let mut out = vec![
            ("cmdline", FileKind::File),
            ("comm", FileKind::File),
            ("cgroup", FileKind::File),
            ("cwd", FileKind::Symlink),
            ("environ", FileKind::File),
            ("exe", FileKind::Symlink),
            ("fd", FileKind::Dir),
            ("fdinfo", FileKind::Dir),
            ("limits", FileKind::File),
            ("maps", FileKind::File),
            ("mountinfo", FileKind::File),
            ("mounts", FileKind::File),
            ("root", FileKind::Symlink),
            ("stat", FileKind::File),
            ("statm", FileKind::File),
            ("status", FileKind::File),
        ];
        if tid.is_none() {
            out.push(("task", FileKind::Dir));
        }
        out.sort_by_key(|(name, _)| *name);
        out
    }

    /// List directory children (without `.`/`..`) for a proc directory.
    pub(crate) fn proc_list_dir(&self, path: &str) -> Result<Option<ProcDirEntries>, Errno> {
        let Some(node) = self.proc_lookup(path)? else {
            return Ok(None);
        };
        if node.kind != ProcKind::Dir {
            return Ok(None);
        }
        if let ProcTarget::FdDir { pid, .. } | ProcTarget::FdinfoDir { pid, .. } = node.target {
            if !self.proc_can_inspect(pid) {
                return Err(Errno::Acces);
            }
        }
        let mut entries: Vec<(String, FileKind)> = Vec::new();
        match node.target {
            ProcTarget::Root => {
                for name in [
                    "cmdline",
                    "cpuinfo",
                    "devices",
                    "filesystems",
                    "loadavg",
                    "meminfo",
                    "misc",
                    "mounts",
                    "self",
                    "stat",
                    "sys",
                    "thread-self",
                    "uptime",
                    "version",
                ] {
                    let kind = match name {
                        "mounts" | "self" | "thread-self" => FileKind::Symlink,
                        "sys" => FileKind::Dir,
                        _ => FileKind::File,
                    };
                    entries.push((name.to_string(), kind));
                }
                for pid in self.processes.keys() {
                    entries.push((pid.to_string(), FileKind::Dir));
                }
            }
            ProcTarget::SysDir => entries.push(("kernel".to_string(), FileKind::Dir)),
            ProcTarget::SysKernelDir => {
                for name in ["hostname", "osrelease", "ostype", "pid_max", "version"] {
                    entries.push((name.to_string(), FileKind::File));
                }
            }
            ProcTarget::PidDir { pid: _ } => {
                entries.extend(
                    self.pid_dir_entries(None)
                        .into_iter()
                        .map(|(name, kind)| (name.to_string(), kind)),
                );
            }
            ProcTarget::TaskDir { pid } => {
                for (&tid, thread) in &self.threads {
                    if thread.tgid == pid {
                        entries.push((tid.to_string(), FileKind::Dir));
                    }
                }
            }
            ProcTarget::ThreadDir { pid: _, tid } => {
                entries.extend(
                    self.pid_dir_entries(Some(tid))
                        .into_iter()
                        .map(|(name, kind)| (name.to_string(), kind)),
                );
            }
            ProcTarget::FdDir { pid, .. } => {
                if let Some(process) = self.processes.get(&pid) {
                    for &fd in process.fds.keys() {
                        entries.push((fd.to_string(), FileKind::Symlink));
                    }
                }
            }
            ProcTarget::FdinfoDir { pid, .. } => {
                if let Some(process) = self.processes.get(&pid) {
                    for &fd in process.fds.keys() {
                        entries.push((fd.to_string(), FileKind::File));
                    }
                }
            }
            _ => {}
        }
        entries.sort_by(|a, b| match (a.0.parse::<u64>(), b.0.parse::<u64>()) {
            (Ok(left), Ok(right)) => left.cmp(&right),
            (Ok(_), Err(_)) => Ordering::Less,
            (Err(_), Ok(_)) => Ordering::Greater,
            (Err(_), Err(_)) => a.0.cmp(&b.0),
        });
        let out = entries
            .into_iter()
            .map(|(name, kind)| {
                let child = if path == "/proc" {
                    format!("/proc/{name}")
                } else {
                    format!("{path}/{name}")
                };
                (name, kind, proc_ino(&child))
            })
            .collect();
        Ok(Some(out))
    }

    /// Readlink for a proc symlink. Enforces the simplified ptrace policy for
    /// process-specific magic links.
    pub(crate) fn proc_read_link(&self, path: &str) -> Result<String, Errno> {
        let Some(node) = self.proc_lookup(path)? else {
            return Err(Errno::NoEnt);
        };
        match node.target {
            ProcTarget::SelfLink => Ok(self.active_tgid().to_string()),
            ProcTarget::ThreadSelfLink => {
                Ok(format!("{}/task/{}", self.active_tgid(), self.active_tid))
            }
            ProcTarget::MountsLink => Ok("self/mounts".to_string()),
            ProcTarget::PidSymlink { pid, kind, .. } => {
                if !self.proc_can_inspect(pid) {
                    return Err(Errno::Acces);
                }
                let process = self.processes.get(&pid).ok_or(Errno::NoEnt)?;
                match kind {
                    PidSymlinkKind::Exe => process.exe_path.clone().ok_or(Errno::NoEnt),
                    PidSymlinkKind::Cwd => Ok(process.cwd.clone()),
                    PidSymlinkKind::Root => Ok("/".to_string()),
                }
            }
            ProcTarget::FdLink { pid, fd, .. } => {
                if !self.proc_can_inspect(pid) {
                    return Err(Errno::Acces);
                }
                let process = self.processes.get(&pid).ok_or(Errno::NoEnt)?;
                let entry = process.fds.get(&fd).ok_or(Errno::NoEnt)?;
                Ok(self.fd_link_target(entry))
            }
            _ => Err(Errno::Inval),
        }
    }

    fn fd_link_target(&self, entry: &FdEntry) -> String {
        match entry {
            FdEntry::File(file) => file.path.clone(),
            FdEntry::Dir(dir) => dir.path.clone(),
            FdEntry::CharDevice(device) => device.path.clone(),
            FdEntry::ProcFile(proc) => proc.path.clone(),
            FdEntry::Pty { id, side, .. } => match side {
                crate::pty::PtySide::Master => "/dev/ptmx".to_string(),
                crate::pty::PtySide::Slave => crate::pty::pts_path(*id),
            },
            FdEntry::Stdin => "pipe:[65537]".to_string(),
            FdEntry::Stdout => "pipe:[65538]".to_string(),
            FdEntry::Stderr => "pipe:[65539]".to_string(),
            FdEntry::PipeRead { id, .. } | FdEntry::PipeWrite { id, .. } => {
                format!("pipe:[{}]", 131_072u64.saturating_add(*id))
            }
            FdEntry::EventFd { .. } => "anon_inode:[eventfd]".to_string(),
            FdEntry::Epoll { .. } => "anon_inode:[eventpoll]".to_string(),
            FdEntry::TimerFd { .. } => "anon_inode:[timerfd]".to_string(),
            FdEntry::Socket { id } => format!("socket:[{id}]"),
            FdEntry::NetSocket { id } => format!("socket:[{}]", 0x800u64 + *id),
        }
    }

    /// Follow a proc symlink during path resolution.
    pub(crate) fn proc_follow(&self, node: &ProcNode) -> Result<ProcFollow, Errno> {
        match node.target {
            ProcTarget::SelfLink => Ok(ProcFollow::Text(self.active_tgid().to_string())),
            ProcTarget::ThreadSelfLink => Ok(ProcFollow::Text(format!(
                "{}/task/{}",
                self.active_tgid(),
                self.active_tid
            ))),
            ProcTarget::MountsLink => Ok(ProcFollow::Text("self/mounts".to_string())),
            ProcTarget::PidSymlink { pid, kind, .. } => {
                if !self.proc_can_inspect(pid) {
                    return Err(Errno::Acces);
                }
                let process = self.processes.get(&pid).ok_or(Errno::NoEnt)?;
                let target = match kind {
                    PidSymlinkKind::Exe => process.exe_path.clone().ok_or(Errno::NoEnt)?,
                    PidSymlinkKind::Cwd => process.cwd.clone(),
                    PidSymlinkKind::Root => "/".to_string(),
                };
                Ok(ProcFollow::Text(target))
            }
            ProcTarget::FdLink { pid, fd, .. } => {
                if !self.proc_can_inspect(pid) {
                    return Err(Errno::Acces);
                }
                let process = self.processes.get(&pid).ok_or(Errno::NoEnt)?;
                let entry = process.fds.get(&fd).ok_or(Errno::NoEnt)?;
                match entry {
                    FdEntry::File(file) => Ok(ProcFollow::Text(file.path.clone())),
                    FdEntry::Dir(dir) => Ok(ProcFollow::Text(dir.path.clone())),
                    FdEntry::CharDevice(device) => Ok(ProcFollow::Text(device.path.clone())),
                    FdEntry::ProcFile(proc) => Ok(ProcFollow::Text(proc.path.clone())),
                    _ => Ok(ProcFollow::NonPathFd { pid, fd }),
                }
            }
            _ => Err(Errno::Inval),
        }
    }

    fn scope_thread(
        &self,
        pid: u64,
        tid: Option<u64>,
    ) -> Result<(&Process, Option<&Thread>), Errno> {
        let process = self.processes.get(&pid).ok_or(Errno::NoEnt)?;
        let thread = match tid {
            Some(tid) => Some(self.threads.get(&tid).ok_or(Errno::NoEnt)?),
            None => self
                .threads
                .get(&pid)
                .or_else(|| self.threads.values().find(|thread| thread.tgid == pid)),
        };
        Ok((process, thread))
    }

    fn task_credentials(&self, pid: u64, thread: Option<&Thread>) -> Credentials {
        thread
            .map(|thread| thread.credentials.clone())
            .or_else(|| self.process_credentials(pid))
            .unwrap_or_default()
    }

    fn task_state(
        process: &Process,
        thread: Option<&Thread>,
        tid: Option<u64>,
    ) -> (char, &'static str) {
        if process.is_zombie() {
            return ('Z', "zombie");
        }
        let blocked = if let Some(tid) = tid {
            self_thread_blocked(thread, tid)
        } else {
            self_process_all_blocked(process, thread)
        };
        if blocked {
            ('S', "sleeping")
        } else {
            ('R', "running")
        }
    }

    fn live_thread_count(&self, pid: u64) -> usize {
        self.threads
            .values()
            .filter(|thread| thread.tgid == pid)
            .count()
    }

    fn total_threads(&self) -> usize {
        self.threads.len()
    }

    fn vm_totals(regions: &[VmRegion]) -> (u64, u64, u64) {
        let mut total = 0u64;
        let mut stack = 0u64;
        let mut heap = 0u64;
        for region in regions {
            let len = region.len();
            total = total.saturating_add(len);
            if region.name == "[stack]" {
                stack = stack.saturating_add(len);
            }
            if region.name == "[heap]" {
                heap = heap.saturating_add(len);
            }
        }
        (total, stack, heap)
    }

    fn task_cpu_ns(process: &Process, thread: Option<&Thread>, tid: Option<u64>) -> u64 {
        if tid.is_some() {
            thread.map_or(0, |thread| thread.cpu_time_ns)
        } else {
            process.cpu_time_ns
        }
    }

    fn signal_masks(process: &Process, thread: Option<&Thread>) -> (u64, u64, u64, u64) {
        let (pending, blocked) = thread.map_or((0, 0), |thread| {
            (thread.signal.pending, thread.signal.blocked)
        });
        let mut ignored = 0u64;
        let mut caught = 0u64;
        for (&sig, action) in &process.actions {
            if sig == 0 || sig > NSIG {
                continue;
            }
            let bit = 1u64 << (sig - 1);
            if action.handler == SIG_IGN {
                ignored |= bit;
            } else if action.handler > SIG_IGN {
                caught |= bit;
            }
        }
        (pending, blocked, ignored, caught)
    }

    /// Generate the contents of a regular synthetic proc file.
    pub(crate) fn proc_read_file(&self, path: &str) -> Result<Vec<u8>, Errno> {
        let Some(node) = self.proc_lookup(path)? else {
            return Err(Errno::NoEnt);
        };
        let data = match node.target {
            ProcTarget::GlobalFile(file) => self.global_proc_file(file)?,
            ProcTarget::SysKernelFile(file) => self.sys_kernel_file(file),
            ProcTarget::PidFile { pid, tid, kind } => {
                if matches!(kind, PidFileKind::Maps | PidFileKind::Environ)
                    && !self.proc_can_inspect(pid)
                {
                    return Err(Errno::Acces);
                }
                self.pid_proc_file(pid, tid, kind)?
            }
            ProcTarget::FdinfoFile { pid, tid, fd } => {
                if !self.proc_can_inspect(pid) {
                    return Err(Errno::Acces);
                }
                self.fdinfo_proc_file(pid, tid, fd)?
            }
            _ => return Err(Errno::Inval),
        };
        Ok(if data.len() > MAX_PROC_FILE_BYTES {
            data[..MAX_PROC_FILE_BYTES].to_vec()
        } else {
            data
        })
    }

    fn global_proc_file(&self, file: GlobalFile) -> Result<Vec<u8>, Errno> {
        let text = match file {
            GlobalFile::Uptime => {
                let sec = self.clock_ns / 1_000_000_000;
                let centis = (self.clock_ns % 1_000_000_000) / 10_000_000;
                format!("{sec}.{centis:02} {sec}.{centis:02}\n")
            }
            GlobalFile::Version => {
                "Linux version 6.6.0-dinoe (dinoe@localhost) #1 SMP Dinoe\n".to_string()
            }
            GlobalFile::Stat => self.global_stat_content(),
            GlobalFile::Cpuinfo => concat!(
                "processor\t: 0\n",
                "BogoMIPS\t: 100.00\n",
                "Features\t: fp asimd aes pmull sha1 sha2 crc32\n",
                "CPU implementer\t: 0x41\n",
                "CPU architecture: 8\n",
                "CPU variant\t: 0x0\n",
                "CPU part\t: 0xd03\n",
                "CPU revision\t: 0\n",
                "\n",
            )
            .to_string(),
            GlobalFile::Meminfo => self.global_meminfo_content(),
            GlobalFile::Loadavg => {
                let threads = self.total_threads();
                let runnable = self
                    .threads
                    .values()
                    .filter(|thread| thread.blocked.is_none())
                    .count();
                let last = self.processes.keys().next_back().copied().unwrap_or(1);
                format!("0.00 0.00 0.00 {runnable}/{threads} {last}\n")
            }
            GlobalFile::Filesystems => {
                "nodev\tsysfs\nnodev\tproc\nnodev\ttmpfs\nnodev\tdevtmpfs\n\text4\n".to_string()
            }
            GlobalFile::Devices => concat!(
                "Character devices:\n",
                "  1 null\n",
                "  1 zero\n",
                "  1 full\n",
                "  1 random\n",
                "  1 urandom\n",
                "  5 tty\n",
            )
            .to_string(),
            GlobalFile::Misc => "  1 psaux\n".to_string(),
            GlobalFile::Cmdline => "dinoe\n".to_string(),
        };
        Ok(text.into_bytes())
    }

    fn global_stat_content(&self) -> String {
        const TICK_NS: u64 = 10_000_000; // USER_HZ = 100
        let busy_ticks: u64 = self
            .threads
            .values()
            .map(|thread| thread.cpu_time_ns / TICK_NS)
            .sum();
        let uptime_ticks = self.clock_ns / TICK_NS;
        let idle_ticks = uptime_ticks.saturating_sub(busy_ticks);
        let btime = REALTIME_EPOCH_NS / 1_000_000_000;
        let runnable = self
            .threads
            .values()
            .filter(|thread| thread.blocked.is_none())
            .count();
        let block = self
            .threads
            .values()
            .filter(|thread| thread.blocked.is_some())
            .count();
        let starters = self.next_tid.saturating_sub(1).max(1);
        format!(
            "cpu  {busy_ticks} 0 0 {idle_ticks} 0 0 0 0 0 0\n\
             cpu0 {busy_ticks} 0 0 {idle_ticks} 0 0 0 0 0 0\n\
             intr 0\nctxt 0\nbtime {btime}\nprocesses {starters}\n\
             procs_running {runnable}\nprocs_blocked {block}\n\
             softirq 0 0 0 0 0 0\n"
        )
    }

    fn global_meminfo_content(&self) -> String {
        let total_kb = (self.limits.max_guest_pages as u64).saturating_mul(4);
        let used_pages: u64 = self
            .processes
            .values()
            .flat_map(|process| process.vm_regions.iter())
            .map(|region| region.len() / 4096)
            .sum();
        let used_kb = used_pages.min(self.limits.max_guest_pages as u64) * 4;
        let free_kb = total_kb.saturating_sub(used_kb);
        format!(
            "MemTotal:       {total_kb} kB\n\
             MemFree:        {free_kb} kB\n\
             MemAvailable:   {free_kb} kB\n\
             Buffers:        0 kB\n\
             Cached:         0 kB\n\
             SwapCached:     0 kB\n\
             Active:         {used_kb} kB\n\
             Inactive:       0 kB\n\
             SwapTotal:      0 kB\n\
             SwapFree:       0 kB\n\
             Dirty:          0 kB\n\
             Writeback:      0 kB\n\
             AnonPages:      {used_kb} kB\n\
             Mapped:         0 kB\n\
             Shmem:          0 kB\n\
             Slab:           0 kB\n\
             SReclaimable:   0 kB\n\
             SUnreclaim:     0 kB\n\
             KernelStack:    0 kB\n\
             PageTables:     0 kB\n\
             CommitLimit:    {total_kb} kB\n\
             Committed_AS:   {used_kb} kB\n\
             VmallocTotal:   0 kB\n\
             VmallocUsed:    0 kB\n\
             HugePages_Total:       0\n\
             HugePages_Free:        0\n\
             Hugepagesize:          2048 kB\n"
        )
    }

    fn sys_kernel_file(&self, file: SysKernelFile) -> Vec<u8> {
        let text = match file {
            SysKernelFile::OsType => "Linux\n",
            SysKernelFile::OsRelease => "6.6.0-dinoe\n",
            SysKernelFile::Hostname => "dinoe\n",
            SysKernelFile::Version => "#1 SMP Dinoe\n",
            SysKernelFile::PidMax => "4194304\n",
        };
        text.as_bytes().to_vec()
    }

    fn pid_proc_file(
        &self,
        pid: u64,
        tid: Option<u64>,
        kind: PidFileKind,
    ) -> Result<Vec<u8>, Errno> {
        let (process, thread) = self.scope_thread(pid, tid)?;
        let data = match kind {
            PidFileKind::Cmdline => process.cmdline.clone(),
            PidFileKind::Environ => process.environ.clone(),
            PidFileKind::Comm => {
                let mut out = process.comm.as_bytes().to_vec();
                out.push(b'\n');
                out
            }
            PidFileKind::Status => self.status_content(process, thread, tid).into_bytes(),
            PidFileKind::Stat => self.stat_content(process, thread, tid).into_bytes(),
            PidFileKind::Statm => self.statm_content(process).into_bytes(),
            PidFileKind::Maps => self.maps_content(process).into_bytes(),
            PidFileKind::Mounts => {
                b"dinoefs / dinoefs rw,relatime 0 0\nproc /proc proc rw,nosuid,nodev,noexec,relatime 0 0\n"
                    .to_vec()
            }
            PidFileKind::Mountinfo => {
                b"1 0 0:1 / / rw,relatime - dinoefs dinoefs rw\n2 1 0:2 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw\n"
                    .to_vec()
            }
            PidFileKind::Limits => self.limits_content().into_bytes(),
            PidFileKind::Cgroup => b"0::/\n".to_vec(),
        };
        Ok(data)
    }

    fn status_content(
        &self,
        process: &Process,
        thread: Option<&Thread>,
        tid: Option<u64>,
    ) -> String {
        let creds = self.task_credentials(process.pid, thread);
        let (state, state_desc) = Self::task_state(process, thread, tid);
        let (sig_pnd, sig_blk, sig_ign, sig_cgt) = Self::signal_masks(process, thread);
        let (vm_total, vm_stack, vm_heap) = Self::vm_totals(&process.vm_regions);
        let vm_kb = vm_total / 1024;
        let stack_kb = vm_stack / 1024;
        let heap_kb = vm_heap / 1024;
        let threads = self.live_thread_count(process.pid);
        let pid = tid.unwrap_or(process.pid);
        let fd_size = if process.is_zombie() {
            0
        } else {
            let mut size = 64usize;
            while size < process.fds.len().max(1) {
                size = size.saturating_mul(2);
            }
            size
        };
        let groups = creds
            .groups
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(" ");
        let mut out = String::new();
        let _ = writeln!(out, "Name:\t{}", process.comm);
        let _ = writeln!(out, "Umask:\t{:04o}", process.umask);
        let _ = writeln!(out, "State:\t{state} ({state_desc})");
        let _ = writeln!(out, "Tgid:\t{}", process.pid);
        let _ = writeln!(out, "Ngid:\t0");
        let _ = writeln!(out, "Pid:\t{pid}");
        let _ = writeln!(out, "PPid:\t{}", process.ppid);
        let _ = writeln!(out, "TracerPid:\t0");
        let _ = writeln!(
            out,
            "Uid:\t{}\t{}\t{}\t{}",
            creds.uid, creds.euid, creds.suid, creds.fsuid
        );
        let _ = writeln!(
            out,
            "Gid:\t{}\t{}\t{}\t{}",
            creds.gid, creds.egid, creds.sgid, creds.fsgid
        );
        let _ = writeln!(out, "FDSize:\t{fd_size}");
        let _ = writeln!(out, "Groups:\t{groups}");
        let _ = writeln!(out, "NStgid:\t{}", process.pid);
        let _ = writeln!(out, "NSpid:\t{pid}");
        let _ = writeln!(out, "NSpgid:\t{}", process.pgid);
        let _ = writeln!(out, "NSsid:\t{}", process.sid);
        let _ = writeln!(out, "Kthread:\t0");
        let _ = writeln!(out, "VmPeak:\t{vm_kb:8} kB");
        let _ = writeln!(out, "VmSize:\t{vm_kb:8} kB");
        let _ = writeln!(out, "VmLck:\t       0 kB");
        let _ = writeln!(out, "VmPin:\t       0 kB");
        let _ = writeln!(out, "VmHWM:\t{vm_kb:8} kB");
        let _ = writeln!(out, "VmRSS:\t{vm_kb:8} kB");
        let _ = writeln!(out, "RssAnon:\t{vm_kb:8} kB");
        let _ = writeln!(out, "RssFile:\t       0 kB");
        let _ = writeln!(out, "RssShmem:\t       0 kB");
        let _ = writeln!(out, "VmData:\t{heap_kb:8} kB");
        let _ = writeln!(out, "VmStk:\t{stack_kb:8} kB");
        let _ = writeln!(out, "VmExe:\t       0 kB");
        let _ = writeln!(out, "VmLib:\t       0 kB");
        let _ = writeln!(out, "VmPTE:\t       0 kB");
        let _ = writeln!(out, "VmSwap:\t       0 kB");
        let _ = writeln!(out, "HugetlbPages:\t       0 kB");
        let _ = writeln!(out, "CoreDumping:\t0");
        let _ = writeln!(out, "Threads:\t{threads}");
        let _ = writeln!(out, "SigQ:\t0/15445");
        let _ = writeln!(out, "SigPnd:\t{sig_pnd:016x}");
        let _ = writeln!(out, "ShdPnd:\t{:016x}", process.shared_pending);
        let _ = writeln!(out, "SigBlk:\t{sig_blk:016x}");
        let _ = writeln!(out, "SigIgn:\t{sig_ign:016x}");
        let _ = writeln!(out, "SigCgt:\t{sig_cgt:016x}");
        let _ = writeln!(out, "CapInh:\t0000000000000000");
        let _ = writeln!(out, "CapPrm:\t0000000000000000");
        let _ = writeln!(out, "CapEff:\t0000000000000000");
        let _ = writeln!(out, "CapBnd:\t0000000000000000");
        let _ = writeln!(out, "CapAmb:\t0000000000000000");
        let _ = writeln!(out, "NoNewPrivs:\t0");
        let _ = writeln!(out, "Seccomp:\t0");
        let _ = writeln!(out, "Cpus_allowed:\tf");
        let _ = writeln!(out, "Cpus_allowed_list:\t0");
        let _ = writeln!(out, "Mems_allowed:\t00000000,00000001");
        let _ = writeln!(out, "Mems_allowed_list:\t0");
        let _ = writeln!(out, "voluntary_ctxt_switches:\t0");
        let _ = writeln!(out, "nonvoluntary_ctxt_switches:\t0");
        out
    }

    fn stat_content(&self, process: &Process, thread: Option<&Thread>, tid: Option<u64>) -> String {
        const TICK_NS: u64 = 10_000_000;
        let (state, _) = Self::task_state(process, thread, tid);
        let pid = tid.unwrap_or(process.pid);
        let threads = self.live_thread_count(process.pid);
        let (vm_total, _, _) = Self::vm_totals(&process.vm_regions);
        let rss_pages = vm_total / 4096;
        let rss_lim = (self.limits.max_guest_pages as u64).saturating_mul(4096);
        let ticks = Self::task_cpu_ns(process, thread, tid) / TICK_NS;
        let start_ticks = process.start_time_ns / TICK_NS;
        let (_, sig_blk, sig_ign, sig_cgt) = Self::signal_masks(process, thread);
        let exit_code = match &process.status {
            ProcessStatus::Zombie { status } => i64::from(status.wait_word()),
            ProcessStatus::Running => 0,
        };
        let fields: Vec<String> = vec![
            pid.to_string(),
            format!("({})", process.comm),
            state.to_string(),
            process.ppid.to_string(),
            process.pgid.to_string(),
            process.sid.to_string(),
            "0".to_string(),
            "-1".to_string(),
            "0".to_string(),
            "0".to_string(),
            "0".to_string(),
            "0".to_string(),
            "0".to_string(),
            ticks.to_string(),
            "0".to_string(),
            "0".to_string(),
            "0".to_string(),
            "20".to_string(),
            "0".to_string(),
            threads.to_string(),
            "0".to_string(),
            start_ticks.to_string(),
            vm_total.to_string(),
            rss_pages.to_string(),
            rss_lim.to_string(),
            "0".to_string(),
            "0".to_string(),
            "0".to_string(),
            "0".to_string(),
            "0".to_string(),
            "0".to_string(),
            sig_blk.to_string(),
            sig_ign.to_string(),
            sig_cgt.to_string(),
            "0".to_string(),
            "0".to_string(),
            "0".to_string(),
            process.exit_signal.to_string(),
            "0".to_string(),
            "0".to_string(),
            "0".to_string(),
            "0".to_string(),
            "0".to_string(),
            "0".to_string(),
            "0".to_string(),
            "0".to_string(),
            process.heap_start.to_string(),
            "0".to_string(),
            "0".to_string(),
            "0".to_string(),
            "0".to_string(),
            exit_code.to_string(),
        ];
        let mut out = fields.join(" ");
        out.push('\n');
        out
    }

    fn statm_content(&self, process: &Process) -> String {
        let (vm_total, _, _) = Self::vm_totals(&process.vm_regions);
        let pages = vm_total / 4096;
        format!("{pages} {pages} 0 0 0 0 0\n")
    }

    fn maps_content(&self, process: &Process) -> String {
        let mut out = String::new();
        for region in &process.vm_regions {
            let perms = format!(
                "{}{}{}{}",
                if region.prot.contains(Prot::READ) {
                    'r'
                } else {
                    '-'
                },
                if region.prot.contains(Prot::WRITE) {
                    'w'
                } else {
                    '-'
                },
                if region.prot.contains(Prot::EXEC) {
                    'x'
                } else {
                    '-'
                },
                if region.shared { 's' } else { 'p' }
            );
            let mut line = format!(
                "{:08x}-{:08x} {perms} {:08x} 00:00 0",
                region.start, region.end, region.offset
            );
            if !region.name.is_empty() {
                line.push_str("   ");
                line.push_str(&region.name);
            }
            line.push('\n');
            if out.len() + line.len() > MAX_PROC_FILE_BYTES {
                break;
            }
            out.push_str(&line);
        }
        out
    }

    fn limits_content(&self) -> String {
        let unlimited = "unlimited";
        let max_file = self.limits.max_file_bytes.to_string();
        let max_as = (self.limits.max_guest_pages as u64)
            .saturating_mul(4096)
            .to_string();
        let rows = [
            ("Max cpu time", unlimited, unlimited, "seconds"),
            (
                "Max file size",
                max_file.as_str(),
                max_file.as_str(),
                "bytes",
            ),
            ("Max data size", unlimited, unlimited, "bytes"),
            ("Max stack size", "8388608", "8388608", "bytes"),
            ("Max core file size", "0", "0", "bytes"),
            ("Max resident set", unlimited, unlimited, "bytes"),
            ("Max processes", "1", "1", "processes"),
            ("Max open files", "1024", "1024", "files"),
            ("Max locked memory", unlimited, unlimited, "bytes"),
            (
                "Max address space",
                max_as.as_str(),
                max_as.as_str(),
                "bytes",
            ),
            ("Max file locks", unlimited, unlimited, "locks"),
            ("Max pending signals", unlimited, unlimited, "signals"),
            ("Max msgqueue size", unlimited, unlimited, "bytes"),
            ("Max nice priority", "0", "0", ""),
            ("Max realtime priority", "0", "0", ""),
            ("Max realtime timeout", unlimited, unlimited, "us"),
        ];
        let mut out = format!(
            "{:<25} {:<20} {:<20} {}\n",
            "Limit", "Soft Limit", "Hard Limit", "Units"
        );
        for (name, soft, hard, units) in rows {
            let _ = writeln!(out, "{name:<25} {soft:<20} {hard:<20} {units}");
        }
        out
    }

    /// Linux `F_GETFL`/`/proc/<pid>/fdinfo` status flags for an open file
    /// description (does not include `O_CLOEXEC`, which is a descriptor flag).
    pub(crate) fn fd_status_flags(&self, entry: &FdEntry) -> u32 {
        const fn access_bits(access: Access) -> u32 {
            match access {
                Access::ReadOnly => O_RDONLY,
                Access::WriteOnly => O_WRONLY,
                Access::ReadWrite => O_RDWR,
            }
        }
        let nonblock = |flag: bool| if flag { O_NONBLOCK } else { 0 };
        match entry {
            FdEntry::File(file) => {
                access_bits(file.access) | if file.append { O_APPEND } else { 0 } | O_LARGEFILE
            }
            FdEntry::Dir(_) => O_RDONLY | O_DIRECTORY | O_LARGEFILE,
            FdEntry::PipeRead { nonblock: nb, .. } => O_RDONLY | nonblock(*nb),
            FdEntry::PipeWrite { nonblock: nb, .. } => O_WRONLY | nonblock(*nb),
            FdEntry::EventFd { id } => {
                O_RDWR
                    | nonblock(
                        self.eventfds
                            .get(id)
                            .is_some_and(|eventfd| eventfd.nonblock),
                    )
            }
            FdEntry::TimerFd { id } => {
                O_RDWR | nonblock(self.timerfds.get(id).is_some_and(|timer| timer.nonblock))
            }
            FdEntry::Epoll { .. } => O_RDWR,
            FdEntry::Socket { id } => {
                O_RDWR | nonblock(self.sockets.get(id).is_some_and(|socket| socket.nonblock))
            }
            FdEntry::NetSocket { id } => {
                O_RDWR
                    | nonblock(
                        self.net_sockets
                            .get(id)
                            .is_some_and(|socket| socket.nonblock),
                    )
            }
            FdEntry::CharDevice(device) => {
                access_bits(device.access) | nonblock(device.nonblock) | O_LARGEFILE
            }
            FdEntry::Pty {
                access,
                nonblock: nb,
                ..
            } => access_bits(*access) | nonblock(*nb) | O_LARGEFILE,
            FdEntry::ProcFile(_) => O_RDONLY | O_LARGEFILE,
            FdEntry::Stdin | FdEntry::Stdout | FdEntry::Stderr => O_RDWR,
        }
    }

    fn fdinfo_proc_file(&self, pid: u64, tid: Option<u64>, fd: u32) -> Result<Vec<u8>, Errno> {
        let (process, _) = self.scope_thread(pid, tid)?;
        let entry = process.fds.get(&fd).ok_or(Errno::NoEnt)?;
        let flags = self.fd_status_flags(entry);
        let pos = match entry {
            FdEntry::File(file) => file.offset,
            FdEntry::Dir(dir) => dir.pos,
            FdEntry::ProcFile(proc) => proc.offset,
            _ => 0,
        };
        Ok(format!("pos:\t{pos}\nflags:\t0{flags:o}\nmnt_id:\t0\nino:\t0\n").into_bytes())
    }
}

fn self_thread_blocked(thread: Option<&Thread>, tid: u64) -> bool {
    thread.is_some_and(|thread| thread.tid == tid && thread.blocked.is_some())
}

fn self_process_all_blocked(process: &Process, thread: Option<&Thread>) -> bool {
    if process.is_zombie() {
        return false;
    }
    thread.is_some_and(|thread| thread.blocked.is_some())
}

impl Kernel {
    /// Info for any canonical absolute path, hiding MemFs content under `/proc`.
    pub(crate) fn path_node_info(&self, path: &str) -> Result<Option<NodeInfo>, Errno> {
        if is_proc_path(path) {
            self.proc_node_info(path)
        } else {
            Ok(self.fs.node_info(path))
        }
    }

    /// Build a synthetic NodeInfo for a proc fd link's descriptor (used by
    /// follow-stat/access and fstat on non-path descriptor links).
    pub(crate) fn proc_fd_link_info(&self, path: &str) -> Result<Option<NodeInfo>, Errno> {
        let Some(node) = self.proc_lookup(path)? else {
            return Ok(None);
        };
        let ProcTarget::FdLink { pid, fd, .. } = node.target else {
            return Ok(None);
        };
        if !self.proc_can_inspect(pid) {
            return Err(Errno::Acces);
        }
        let Some(process) = self.processes.get(&pid) else {
            return Ok(None);
        };
        let Some(entry) = process.fds.get(&fd) else {
            return Ok(None);
        };
        let now = Timestamp::from_unix_ns(REALTIME_EPOCH_NS.saturating_add(self.clock_ns));
        let (kind, mode, ino, size, device) = match entry {
            FdEntry::Stdin | FdEntry::Stdout | FdEntry::Stderr => (
                FileKind::CharDevice,
                0o666,
                0x100u64 + u64::from(fd),
                0,
                None,
            ),
            FdEntry::PipeRead { id, .. } | FdEntry::PipeWrite { id, .. } => {
                (FileKind::File, 0o600, 0x500u64 + *id, 0, None)
            }
            FdEntry::EventFd { id } | FdEntry::Epoll { id } => {
                (FileKind::File, 0o600, 0x200u64 + *id, 0, None)
            }
            FdEntry::TimerFd { id } => (FileKind::File, 0o600, 0x300u64 + *id, 0, None),
            FdEntry::Socket { id } => (FileKind::Socket, 0o777, 0x700u64 + *id, 0, None),
            FdEntry::NetSocket { id } => (FileKind::Socket, 0o777, 0x800u64 + *id, 0, None),
            FdEntry::Pty { id, side, .. } => {
                let minor = u32::try_from(*id).unwrap_or(0);
                let (device, mode) = match side {
                    crate::pty::PtySide::Master => (
                        crate::vfs::DeviceId::new(
                            crate::pty::PTY_PTMX_MAJOR,
                            crate::pty::PTY_PTMX_MINOR,
                        ),
                        0o666,
                    ),
                    crate::pty::PtySide::Slave => (
                        crate::vfs::DeviceId::new(crate::pty::PTY_PTS_MAJOR, minor),
                        0o620,
                    ),
                };
                (
                    FileKind::CharDevice,
                    mode,
                    0x900u64 + *id * 2 + u64::from(*side == crate::pty::PtySide::Slave),
                    0,
                    device,
                )
            }
            FdEntry::File(_) | FdEntry::Dir(_) | FdEntry::CharDevice(_) | FdEntry::ProcFile(_) => {
                return Ok(None);
            }
        };
        Ok(Some(NodeInfo {
            kind,
            size,
            ino,
            mode,
            uid: node.uid,
            gid: node.gid,
            nlink: 1,
            atime: now,
            mtime: now,
            ctime: now,
            device,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::is_proc_file_path;

    #[test]
    fn proc_file_path_shape_validation_is_strict() {
        for path in [
            "/proc/version",
            "/proc/uptime",
            "/proc/stat",
            "/proc/sys/kernel/hostname",
            "/proc/123/status",
            "/proc/123/mounts",
            "/proc/1/task/2/stat",
            "/proc/2/fdinfo/3",
            "/proc/2/task/3/fdinfo/4",
        ] {
            assert!(is_proc_file_path(path), "{path}");
        }
        for path in [
            "/proc",
            "/proc/",
            "/proc/self/status",
            "/proc/thread-self/stat",
            "/proc/mounts",
            "/proc/0/status",
            "/proc/01/status",
            "/proc/1/fd/0",
            "/proc/1/maps/",
            "/proc//version",
            "/proc/1/../1/status",
            "/proc/1/task/0/stat",
            "/proc/1/task/01/stat",
            "/proc/1/fdinfo/abc",
            "/proc/2147483648/status",
            "/proc/1\\status",
        ] {
            assert!(!is_proc_file_path(path), "{path}");
        }
    }
}
