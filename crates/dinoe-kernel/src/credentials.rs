//! Per-thread Linux credentials, permission checks and setuid/setgid rules.
//!
//! Dinoe models a deterministic subset of Linux credentials: real, effective,
//! saved and filesystem user/group IDs plus a bounded supplementary group
//! list. Effective uid 0 is treated as holding the effective capabilities used
//! by M3c (`CAP_CHOWN`, `CAP_DAC_OVERRIDE`, `CAP_FOWNER`, `CAP_FSETID`,
//! `CAP_SETUID`, `CAP_SETGID`, `CAP_KILL`); non-root tasks hold none. File
//! access checks use `fsuid`/`fsgid` and the supplementary groups, while
//! privilege checks use effective uid 0.

use dinoe_abi::errno::Errno;
use serde::{Deserialize, Serialize};

use crate::vfs::{FileKind, NodeInfo};

/// Maximum supplementary groups accepted per task.
pub const MAX_SUPPLEMENTARY_GROUPS: usize = 64;
/// Permission-check bit for execute/search (`X_OK` / directory traversal).
pub const MAY_EXEC: u8 = 1;
/// Permission-check bit for write (`W_OK`).
pub const MAY_WRITE: u8 = 2;
/// Permission-check bit for read (`R_OK`).
pub const MAY_READ: u8 = 4;
/// Set-user-ID mode bit.
pub const S_ISUID: u32 = 0o4000;
/// Set-group-ID mode bit.
pub const S_ISGID: u32 = 0o2000;
/// Sticky mode bit.
pub const S_ISVTX: u32 = 0o1000;
/// Group execute mode bit (also selects executable `S_ISGID` semantics).
pub const S_IXGRP: u32 = 0o0010;
/// Full mode mask stored on inodes.
pub const MODE_MASK: u32 = 0o7777;

const UID_NONE: u32 = u32::MAX;

/// Credentials of one kernel task (Linux thread).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Credentials {
    /// Real user ID.
    pub uid: u32,
    /// Effective user ID (also selects effective root privileges).
    pub euid: u32,
    /// Saved set-user-ID.
    pub suid: u32,
    /// Filesystem user ID used for inode access/ownership checks.
    pub fsuid: u32,
    /// Real group ID.
    pub gid: u32,
    /// Effective group ID.
    pub egid: u32,
    /// Saved set-group-ID.
    pub sgid: u32,
    /// Filesystem group ID used for inode access/ownership checks.
    pub fsgid: u32,
    /// Supplementary group IDs (bounded by [`MAX_SUPPLEMENTARY_GROUPS`]).
    pub groups: Vec<u32>,
}

impl Default for Credentials {
    fn default() -> Self {
        Self::new(crate::GUEST_UID as u32, crate::GUEST_GID as u32, Vec::new())
    }
}

impl Credentials {
    /// Build credentials with all real/effective/saved/filesystem user IDs set
    /// to `uid`, all group IDs set to `gid`, and the given supplementary list.
    #[must_use]
    pub fn new(uid: u32, gid: u32, mut groups: Vec<u32>) -> Self {
        groups.sort_unstable();
        Self {
            uid,
            euid: uid,
            suid: uid,
            fsuid: uid,
            gid,
            egid: gid,
            sgid: gid,
            fsgid: gid,
            groups,
        }
    }

    /// True when the supplementary group list fits the configured bound and
    /// contains no reserved `(gid_t)-1` entry.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.groups.len() <= MAX_SUPPLEMENTARY_GROUPS && !self.groups.contains(&UID_NONE)
    }

    /// True when effective user/group IDs differ from the real IDs
    /// (`AT_SECURE` secure-execution mode).
    #[must_use]
    pub const fn is_secure(&self) -> bool {
        self.euid != self.uid || self.egid != self.gid
    }

    /// Filesystem access context using `fsuid`/`fsgid` and effective root
    /// capabilities.
    #[must_use]
    pub fn effective_access(&self) -> AccessContext<'_> {
        AccessContext {
            uid: self.fsuid,
            gid: self.fsgid,
            groups: &self.groups,
            privileged: self.euid == 0,
        }
    }

    /// Real access context used by `access(2)`/`faccessat` without
    /// `AT_EACCESS`.
    #[must_use]
    pub fn real_access(&self) -> AccessContext<'_> {
        AccessContext {
            uid: self.uid,
            gid: self.gid,
            groups: &self.groups,
            privileged: self.uid == 0,
        }
    }

    /// True when `gid` matches the filesystem gid or supplementary groups.
    #[must_use]
    pub fn in_group_fs(&self, gid: u32) -> bool {
        self.fsgid == gid || self.groups.contains(&gid)
    }

    /// True for effective-root or the inode owner via `fsuid`.
    #[must_use]
    pub fn owns_inode(&self, owner_uid: u32) -> bool {
        self.euid == 0 || self.fsuid == owner_uid
    }

    /// Effective-root privilege check (`CAP_*` subset).
    #[must_use]
    pub const fn is_privileged(&self) -> bool {
        self.euid == 0
    }

    /// `setuid(2)`: privileged callers set real/effective/saved; unprivileged
    /// callers may set effective to real or saved. Effective-root always
    /// synchronizes `fsuid`.
    pub fn set_uid(&mut self, uid: u32) -> Result<(), Errno> {
        if uid == UID_NONE {
            return Err(Errno::Inval);
        }
        if self.euid == 0 {
            self.uid = uid;
            self.euid = uid;
            self.suid = uid;
            self.fsuid = uid;
            Ok(())
        } else if uid == self.uid || uid == self.suid {
            self.euid = uid;
            self.fsuid = uid;
            Ok(())
        } else {
            Err(Errno::Perm)
        }
    }

    /// `setgid(2)`: analogous to [`Credentials::set_uid`] for group IDs.
    pub fn set_gid(&mut self, gid: u32) -> Result<(), Errno> {
        if gid == UID_NONE {
            return Err(Errno::Inval);
        }
        if self.euid == 0 {
            self.gid = gid;
            self.egid = gid;
            self.sgid = gid;
            self.fsgid = gid;
            Ok(())
        } else if gid == self.gid || gid == self.sgid {
            self.egid = gid;
            self.fsgid = gid;
            Ok(())
        } else {
            Err(Errno::Perm)
        }
    }

    /// `setreuid(2)`: `u32::MAX` leaves the corresponding argument unchanged.
    /// Unprivileged real IDs may be real/effective; effective IDs may be
    /// real/effective/saved. Saved ID updates to the new effective ID when the
    /// real argument is set or effective changes from the old real ID. Linux
    /// synchronizes `fsuid` to the effective ID for `setreuid`.
    pub fn setreuid(&mut self, ruid: u32, euid: u32) -> Result<(), Errno> {
        let privileged = self.euid == 0;
        let old_uid = self.uid;
        let old_euid = self.euid;
        let old_suid = self.suid;
        let new_ruid = (ruid != UID_NONE).then_some(ruid);
        let new_euid_arg = (euid != UID_NONE).then_some(euid);
        if !privileged {
            if let Some(value) = new_ruid {
                if value != old_uid && value != old_euid {
                    return Err(Errno::Perm);
                }
            }
            if let Some(value) = new_euid_arg {
                if value != old_uid && value != old_euid && value != old_suid {
                    return Err(Errno::Perm);
                }
            }
        }
        let next_uid = new_ruid.unwrap_or(old_uid);
        let next_euid = new_euid_arg.unwrap_or(old_euid);
        let next_suid = if new_ruid.is_some() || (new_euid_arg.is_some() && next_euid != old_uid) {
            next_euid
        } else {
            old_suid
        };
        self.uid = next_uid;
        self.euid = next_euid;
        self.suid = next_suid;
        self.fsuid = next_euid;
        Ok(())
    }

    /// `setregid(2)`: analogous to [`Credentials::setreuid`] for group IDs.
    pub fn setregid(&mut self, rgid: u32, egid: u32) -> Result<(), Errno> {
        let privileged = self.euid == 0;
        let old_gid = self.gid;
        let old_egid = self.egid;
        let old_sgid = self.sgid;
        let new_rgid = (rgid != UID_NONE).then_some(rgid);
        let new_egid_arg = (egid != UID_NONE).then_some(egid);
        if !privileged {
            if let Some(value) = new_rgid {
                if value != old_gid && value != old_egid {
                    return Err(Errno::Perm);
                }
            }
            if let Some(value) = new_egid_arg {
                if value != old_gid && value != old_egid && value != old_sgid {
                    return Err(Errno::Perm);
                }
            }
        }
        let next_gid = new_rgid.unwrap_or(old_gid);
        let next_egid = new_egid_arg.unwrap_or(old_egid);
        let next_sgid = if new_rgid.is_some() || (new_egid_arg.is_some() && next_egid != old_gid) {
            next_egid
        } else {
            old_sgid
        };
        self.gid = next_gid;
        self.egid = next_egid;
        self.sgid = next_sgid;
        self.fsgid = next_egid;
        Ok(())
    }

    /// `setresuid(2)`: `u32::MAX` leaves a field unchanged. Privileged callers
    /// may choose arbitrary IDs; unprivileged callers may only select current
    /// real/effective/saved IDs. A true no-op (including all `-1` arguments, or
    /// an effective argument equal to both the current effective and filesystem
    /// IDs) returns success without touching `fsuid`; otherwise supplied fields
    /// are updated and `fsuid` is resynchronized to `euid`.
    pub fn setresuid(&mut self, ruid: u32, euid: u32, suid: u32) -> Result<(), Errno> {
        let no_op = (ruid == UID_NONE || ruid == self.uid)
            && (euid == UID_NONE || (euid == self.euid && euid == self.fsuid))
            && (suid == UID_NONE || suid == self.suid);
        if no_op {
            return Ok(());
        }
        let privileged = self.euid == 0;
        let old = [self.uid, self.euid, self.suid];
        if !privileged {
            for value in [ruid, euid, suid] {
                if value != UID_NONE && !old.contains(&value) {
                    return Err(Errno::Perm);
                }
            }
        }
        if ruid != UID_NONE {
            self.uid = ruid;
        }
        if euid != UID_NONE {
            self.euid = euid;
        }
        if suid != UID_NONE {
            self.suid = suid;
        }
        self.fsuid = self.euid;
        Ok(())
    }

    /// `setresgid(2)`: analogous to [`Credentials::setresuid`] for group IDs;
    /// a true no-op leaves `fsgid` untouched and any effective change (or any
    /// effective argument not equal to the current `fsgid`) resynchronizes it.
    pub fn setresgid(&mut self, rgid: u32, egid: u32, sgid: u32) -> Result<(), Errno> {
        let no_op = (rgid == UID_NONE || rgid == self.gid)
            && (egid == UID_NONE || (egid == self.egid && egid == self.fsgid))
            && (sgid == UID_NONE || sgid == self.sgid);
        if no_op {
            return Ok(());
        }
        let privileged = self.euid == 0;
        let old = [self.gid, self.egid, self.sgid];
        if !privileged {
            for value in [rgid, egid, sgid] {
                if value != UID_NONE && !old.contains(&value) {
                    return Err(Errno::Perm);
                }
            }
        }
        if rgid != UID_NONE {
            self.gid = rgid;
        }
        if egid != UID_NONE {
            self.egid = egid;
        }
        if sgid != UID_NONE {
            self.sgid = sgid;
        }
        self.fsgid = self.egid;
        Ok(())
    }

    /// `setfsuid(2)`: silent failure semantics; returns the previous fsuid.
    /// `u32::MAX` (`-1`) is an invalid target used only to query.
    pub fn setfsuid(&mut self, fsuid: u32) -> u32 {
        let old = self.fsuid;
        if fsuid != UID_NONE
            && (self.euid == 0
                || fsuid == self.uid
                || fsuid == self.euid
                || fsuid == self.suid
                || fsuid == self.fsuid)
        {
            self.fsuid = fsuid;
        }
        old
    }

    /// `setfsgid(2)`: silent failure semantics; returns the previous fsgid.
    pub fn setfsgid(&mut self, fsgid: u32) -> u32 {
        let old = self.fsgid;
        if fsgid != UID_NONE
            && (self.euid == 0
                || fsgid == self.gid
                || fsgid == self.egid
                || fsgid == self.sgid
                || fsgid == self.fsgid)
        {
            self.fsgid = fsgid;
        }
        old
    }

    /// `setgroups(2)`: requires effective-root privilege, bounded group count,
    /// valid `(gid_t)-1` exclusion and stores the list in sorted order.
    pub fn set_groups(&mut self, mut groups: Vec<u32>) -> Result<(), Errno> {
        if self.euid != 0 {
            return Err(Errno::Perm);
        }
        if groups.len() > MAX_SUPPLEMENTARY_GROUPS || groups.contains(&UID_NONE) {
            return Err(Errno::Inval);
        }
        groups.sort_unstable();
        self.groups = groups;
        Ok(())
    }

    /// Compute post-`execve` credentials from the final executed ELF inode.
    ///
    /// Set-user-ID applies when `S_ISUID` is set; set-group-ID applies only
    /// when both `S_ISGID` and `S_IXGRP` are set. Effective IDs are copied to
    /// saved IDs after those transitions, and `fsuid`/`fsgid` follow effective
    /// IDs. Real IDs and supplementary groups are unchanged.
    #[must_use]
    pub fn exec_transition(&self, file: &NodeInfo) -> Self {
        let mut next = self.clone();
        if file.mode & S_ISUID != 0 {
            next.euid = file.uid;
        }
        if file.mode & S_ISGID != 0 && file.mode & S_IXGRP != 0 {
            next.egid = file.gid;
        }
        next.suid = next.euid;
        next.sgid = next.egid;
        next.fsuid = next.euid;
        next.fsgid = next.egid;
        next
    }

    /// Clear `S_ISUID` and (when group-execute is set) `S_ISGID`, matching
    /// Linux's `ATTR_KILL_SUID`/`ATTR_KILL_SGID` base rule.
    #[must_use]
    pub const fn strip_privilege_bits(mode: u32) -> u32 {
        let mut mode = mode & !S_ISUID;
        if mode & S_IXGRP != 0 {
            mode &= !S_ISGID;
        }
        mode
    }

    /// Privilege bits removed when a non-privileged caller writes or truncates
    /// a regular file (`setattr_should_drop_suidgid`): `S_ISUID` always and
    /// `S_ISGID` when group-execute is set or the caller is not in the file's
    /// group (root keeps all bits via `CAP_FSETID`).
    #[must_use]
    pub fn strip_write_privilege_bits(&self, mode: u32, inode_gid: u32) -> u32 {
        if self.is_privileged() {
            return mode;
        }
        let mut mode = Self::strip_privilege_bits(mode);
        if mode & S_ISGID != 0 && !self.in_group_fs(inode_gid) {
            mode &= !S_ISGID;
        }
        mode
    }

    /// Privilege bits removed by `chown` on a non-directory: `S_ISUID` always
    /// and `S_ISGID` when group-execute is set or the caller is neither in the
    /// file's group nor privileged (`setattr_should_drop_sgid`). Directories
    /// keep their mode bits.
    #[must_use]
    pub fn strip_chown_privilege_bits(&self, mode: u32, inode_gid: u32) -> u32 {
        let mut mode = Self::strip_privilege_bits(mode);
        if mode & S_ISGID != 0 && !self.is_privileged() && !self.in_group_fs(inode_gid) {
            mode &= !S_ISGID;
        }
        mode
    }

    /// Linux `mode_strip_sgid` for regular-file creation: strip `S_ISGID` from
    /// a requested mode containing `S_ISGID|S_IXGRP` when the parent directory
    /// is setgid and the caller is neither in the parent's group nor privileged
    /// (`CAP_FSETID`).
    #[must_use]
    pub fn strip_create_sgid(&self, mode: u32, parent_mode: u32, parent_gid: u32) -> u32 {
        if (mode & (S_ISGID | S_IXGRP)) != (S_ISGID | S_IXGRP) || parent_mode & S_ISGID == 0 {
            return mode;
        }
        if self.is_privileged() || self.in_group_fs(parent_gid) {
            mode
        } else {
            mode & !S_ISGID
        }
    }

    /// Filter a requested chmod mode: unprivileged callers not in the inode's
    /// group silently lose `S_ISGID`.
    #[must_use]
    pub fn chmod_mode(&self, requested: u32, inode_gid: u32) -> u32 {
        let mut mode = requested & MODE_MASK;
        if self.euid != 0 && !self.in_group_fs(inode_gid) {
            mode &= !S_ISGID;
        }
        mode
    }

    /// Signal permission check: effective-root (`CAP_KILL`), matching sender
    /// real/effective uid against target real/saved uid, or `SIGCONT` within
    /// one session.
    #[must_use]
    pub fn may_signal(&self, target: &Self, same_session: bool, is_cont: bool) -> bool {
        if self.euid == 0 {
            return true;
        }
        if is_cont && same_session {
            return true;
        }
        self.uid == target.uid
            || self.euid == target.uid
            || self.uid == target.suid
            || self.euid == target.suid
    }
}

/// Permission-check context for one filesystem access.
#[derive(Debug, Clone, Copy)]
pub struct AccessContext<'a> {
    /// User ID compared against inode owner.
    pub uid: u32,
    /// Group ID compared against inode group.
    pub gid: u32,
    /// Supplementary groups considered for group bits.
    pub groups: &'a [u32],
    /// True for effective/real root capability semantics.
    pub privileged: bool,
}

/// Check `mask` (`MAY_READ`/`MAY_WRITE`/`MAY_EXEC`) against inode metadata.
/// Root may read/write/search anything; executing a regular file requires at
/// least one execute bit to be set even for root.
#[must_use]
pub fn may_access(info: &NodeInfo, context: &AccessContext<'_>, mask: u8) -> bool {
    if mask == 0 {
        return true;
    }
    if context.privileged {
        if mask & MAY_EXEC != 0 && info.kind == FileKind::File && info.mode & 0o111 == 0 {
            return false;
        }
        return true;
    }
    let bits = if context.uid == info.uid {
        (info.mode >> 6) & 0o7
    } else if context.gid == info.gid || context.groups.contains(&info.gid) {
        (info.mode >> 3) & 0o7
    } else {
        info.mode & 0o7
    };
    (bits & u32::from(mask)) == u32::from(mask)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vfs::{NodeMeta, Timestamp};

    fn info(mode: u32, uid: u32, gid: u32) -> NodeInfo {
        NodeInfo {
            kind: FileKind::File,
            size: 0,
            ino: 2,
            mode,
            uid,
            gid,
            nlink: 1,
            atime: Timestamp::INITIAL,
            mtime: Timestamp::INITIAL,
            ctime: Timestamp::INITIAL,
            device: None,
        }
    }

    #[test]
    fn access_checks_owner_group_other_and_root_execute_rule() {
        let file = info(0o640, 100, 200);
        let owner = Credentials::new(100, 999, vec![]);
        assert!(may_access(
            &file,
            &owner.effective_access(),
            MAY_READ | MAY_WRITE
        ));
        assert!(!may_access(&file, &owner.effective_access(), MAY_EXEC));
        let group = Credentials::new(1000, 200, vec![]);
        assert!(may_access(&file, &group.effective_access(), MAY_READ));
        assert!(!may_access(&file, &group.effective_access(), MAY_WRITE));
        let supplementary = Credentials::new(1000, 999, vec![200]);
        assert!(may_access(
            &file,
            &supplementary.effective_access(),
            MAY_READ
        ));
        let other = Credentials::new(1000, 300, vec![]);
        assert!(!may_access(&file, &other.effective_access(), MAY_READ));

        let root = Credentials::new(0, 0, vec![]);
        let no_exec = info(0o644, 1, 1);
        assert!(may_access(
            &no_exec,
            &root.effective_access(),
            MAY_READ | MAY_WRITE
        ));
        assert!(!may_access(&no_exec, &root.effective_access(), MAY_EXEC));
        let other_exec = info(0o645, 1, 1);
        assert!(may_access(&other_exec, &root.effective_access(), MAY_EXEC));
        let secret = info(0o000, 1, 1);
        assert!(may_access(
            &secret,
            &root.effective_access(),
            MAY_READ | MAY_WRITE
        ));
        assert!(!may_access(&secret, &root.effective_access(), MAY_EXEC));
    }

    #[test]
    fn setuid_family_transitions_follow_linux_rules() {
        let mut c = Credentials::new(0, 0, vec![]);
        c.setresuid(1000, 2000, 3000).unwrap();
        assert_eq!((c.uid, c.euid, c.suid, c.fsuid), (1000, 2000, 3000, 2000));
        // Privileged drop then unprivileged rules.
        assert_eq!(c.setresuid(4000, UID_NONE, UID_NONE), Err(Errno::Perm));
        c.setfsuid(1000);
        assert_eq!(c.setfsuid(3000), 1000);
        assert_eq!(c.fsuid, 3000);
        c.setresuid(UID_NONE, UID_NONE, UID_NONE).unwrap();
        assert_eq!(c.fsuid, 3000, "all -1 leaves fsuid unchanged");
        c.setresuid(UID_NONE, 1000, UID_NONE).unwrap();
        assert_eq!((c.uid, c.euid, c.suid, c.fsuid), (1000, 1000, 3000, 1000));
        c.setfsuid(3000);
        assert_eq!(c.fsuid, 3000);
        c.setresuid(1000, 1000, 3000).unwrap();
        assert_eq!(c.fsuid, 1000, "explicit euid arg resynchronizes fsuid");
        // setuid unprivileged to real or saved.
        c.setresuid(UID_NONE, 3000, UID_NONE).unwrap();
        assert!(c.set_uid(4242).is_err());
        c.set_uid(1000).unwrap();
        assert_eq!((c.uid, c.euid, c.suid, c.fsuid), (1000, 1000, 3000, 1000));
        c.setreuid(1000, 3000).unwrap();
        assert_eq!((c.uid, c.euid, c.suid, c.fsuid), (1000, 3000, 3000, 3000));
        c.setreuid(1000, UID_NONE).unwrap();
        assert_eq!((c.uid, c.euid, c.suid, c.fsuid), (1000, 3000, 3000, 3000));
        c.set_uid(1000).unwrap();
        assert_eq!((c.uid, c.euid, c.suid, c.fsuid), (1000, 1000, 3000, 1000));
        // Privileged setuid sets all ids.
        let mut root = Credentials::new(0, 0, vec![]);
        root.set_uid(1234).unwrap();
        assert_eq!(
            (root.uid, root.euid, root.suid, root.fsuid),
            (1234, 1234, 1234, 1234)
        );

        // setreuid(-1, -1) resets fsuid but keeps saved uid.
        let mut c = Credentials::new(0, 0, vec![]);
        c.setresuid(1000, 2000, 3000).unwrap();
        c.setfsuid(1000);
        assert_eq!(c.fsuid, 1000);
        c.setreuid(UID_NONE, UID_NONE).unwrap();
        assert_eq!((c.uid, c.euid, c.suid, c.fsuid), (1000, 2000, 3000, 2000));
        // setresuid exact no-op check and partial-update fsuid resync.
        c.setresuid(1000, 2000, 3000).unwrap();
        c.setfsuid(1000);
        c.setresuid(UID_NONE, UID_NONE, UID_NONE).unwrap();
        assert_eq!(c.fsuid, 1000);
        c.setresuid(1000, UID_NONE, UID_NONE).unwrap();
        assert_eq!(c.fsuid, 1000);
        c.setresuid(UID_NONE, UID_NONE, 2000).unwrap();
        assert_eq!(
            (c.uid, c.euid, c.suid, c.fsuid),
            (1000, 2000, 2000, 2000),
            "partial saved-id change resynchronizes fsuid"
        );
        c.setfsuid(1000);
        c.setresuid(UID_NONE, 2000, UID_NONE).unwrap();
        assert_eq!(c.fsuid, 2000, "explicit euid resyncs fsuid");
    }

    #[test]
    fn setgid_groups_and_fsids_follow_rules() {
        let mut c = Credentials::new(1000, 1000, vec![5, 6]);
        assert_eq!(c.setfsgid(5), 1000);
        assert_eq!(c.fsgid, 1000);
        assert_eq!(c.setfsgid(4242), 1000);
        assert_eq!(c.fsgid, 1000);
        assert_eq!(c.set_groups(vec![7, 8]), Err(Errno::Perm));
        let mut root_fs = Credentials::new(0, 0, vec![]);
        assert_eq!(root_fs.setfsgid(5), 0);
        assert_eq!(root_fs.fsgid, 5);
        assert_eq!(root_fs.setfsgid(4242), 5);
        assert_eq!(root_fs.fsgid, 4242);
        let mut root = Credentials::new(0, 0, vec![]);
        root.set_groups(vec![7, 8]).unwrap();
        assert_eq!(root.groups, vec![7, 8]);
        assert_eq!(
            root.set_groups(vec![0; MAX_SUPPLEMENTARY_GROUPS + 1]),
            Err(Errno::Inval)
        );
        root.set_groups(vec![9, 7, 9]).unwrap();
        assert_eq!(root.groups, vec![7, 9, 9]);
        assert_eq!(root.set_groups(vec![UID_NONE]), Err(Errno::Inval));
        assert_eq!(root.setresgid(100, 200, 300).unwrap(), ());
        assert_eq!(
            (root.gid, root.egid, root.sgid, root.fsgid),
            (100, 200, 300, 200)
        );
        root.set_gid(400).unwrap();
        assert_eq!(
            (root.gid, root.egid, root.sgid, root.fsgid),
            (400, 400, 400, 400)
        );
        assert!(c.set_gid(400).is_err());
        c.set_gid(1000).unwrap();
        assert_eq!((c.gid, c.egid, c.sgid, c.fsgid), (1000, 1000, 1000, 1000));

        let mut g = Credentials::new(0, 0, vec![]);
        g.setresgid(1000, 2000, 3000).unwrap();
        g.setfsgid(1000);
        g.setregid(UID_NONE, UID_NONE).unwrap();
        assert_eq!((g.gid, g.egid, g.sgid, g.fsgid), (1000, 2000, 3000, 2000));
        g.setresgid(1000, 2000, 3000).unwrap();
        g.setfsgid(1000);
        g.setresgid(UID_NONE, UID_NONE, UID_NONE).unwrap();
        assert_eq!(g.fsgid, 1000);
        g.setresgid(1000, UID_NONE, UID_NONE).unwrap();
        assert_eq!(g.fsgid, 1000);
        g.setresgid(UID_NONE, UID_NONE, 2000).unwrap();
        assert_eq!((g.gid, g.egid, g.sgid, g.fsgid), (1000, 2000, 2000, 2000));
    }

    #[test]
    fn exec_modes_chmod_filter_and_privilege_clearing() {
        let base = Credentials::new(1000, 1000, vec![]);
        let suid = NodeInfo {
            kind: FileKind::File,
            uid: 2000,
            gid: 3000,
            mode: 0o6755,
            ..info(0o6755, 2000, 3000)
        };
        let next = base.exec_transition(&suid);
        assert_eq!(
            (next.uid, next.euid, next.suid, next.fsuid),
            (1000, 2000, 2000, 2000)
        );
        assert_eq!(
            (next.gid, next.egid, next.sgid, next.fsgid),
            (1000, 3000, 3000, 3000)
        );
        assert!(next.is_secure());
        // Setgid without group-execute is ignored.
        let sgid_nox = NodeInfo {
            kind: FileKind::File,
            uid: 2000,
            gid: 3000,
            mode: 0o2645,
            ..info(0o2645, 2000, 3000)
        };
        let next = base.exec_transition(&sgid_nox);
        assert_eq!(next.egid, 1000);
        assert_eq!(next.suid, 1000);
        // Same-uid setuid remains non-secure.
        let same = NodeInfo {
            kind: FileKind::File,
            uid: 1000,
            gid: 1000,
            mode: 0o4755,
            ..info(0o4755, 1000, 1000)
        };
        let next = base.exec_transition(&same);
        assert_eq!(next.euid, 1000);
        assert!(!next.is_secure());
        // chmod strips setgid for non-members only.
        assert_eq!(base.chmod_mode(0o6755, 2000), 0o4755);
        assert_eq!(base.chmod_mode(0o6755, 1000), 0o6755);
        let root = Credentials::new(0, 0, vec![]);
        assert_eq!(root.chmod_mode(0o6755, 2000), 0o6755);
        // Privilege bit stripping rules.
        assert_eq!(Credentials::strip_privilege_bits(0o6755), 0o755);
        assert_eq!(Credentials::strip_privilege_bits(0o4644), 0o644);
        assert_eq!(Credentials::strip_privilege_bits(0o2644), 0o2644);
        let member = Credentials::new(1000, 1000, vec![3000]);
        let nonmember = Credentials::new(1000, 1000, vec![]);
        let root = Credentials::new(0, 0, vec![]);
        assert_eq!(nonmember.strip_write_privilege_bits(0o2644, 3000), 0o644);
        assert_eq!(member.strip_write_privilege_bits(0o2644, 3000), 0o2644);
        assert_eq!(root.strip_write_privilege_bits(0o6755, 3000), 0o6755);
        assert_eq!(nonmember.strip_chown_privilege_bits(0o2644, 3000), 0o644);
        assert_eq!(member.strip_chown_privilege_bits(0o2644, 3000), 0o2644);
        assert_eq!(root.strip_chown_privilege_bits(0o6755, 3000), 0o755);
        assert_eq!(root.strip_chown_privilege_bits(0o2644, 3000), 0o2644);
        // mode_strip_sgid for file creation in a setgid parent.
        assert_eq!(nonmember.strip_create_sgid(0o2755, 0o2777, 3000), 0o755);
        assert_eq!(member.strip_create_sgid(0o2755, 0o2777, 3000), 0o2755);
        assert_eq!(root.strip_create_sgid(0o2755, 0o2777, 3000), 0o2755);
        assert_eq!(nonmember.strip_create_sgid(0o2755, 0o0777, 3000), 0o2755);
        assert_eq!(nonmember.strip_create_sgid(0o2644, 0o2777, 3000), 0o2644);
        let _ = NodeMeta::dir_default();
    }
}
