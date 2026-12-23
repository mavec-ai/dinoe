// M3c fixture: per-thread credentials, auxv identity, DAC enforcement and
// setuid/setgid exec behavior via raw AArch64 syscalls.
// SPDX-License-Identifier: Apache-2.0
#include "common.h"

#define SYS_fchmod 52
#define SYS_fchmodat 53
#define SYS_fchownat 54
#define SYS_openat 56
#define SYS_close 57
#define SYS_getcwd 17
#define SYS_mkdirat 34
#define SYS_unlinkat 35
#define SYS_symlinkat 36
#define SYS_faccessat 48
#define SYS_chdir 49
#define SYS_fchdir 50
#define SYS_umask 166
#define SYS_setuid 146
#define SYS_setgid 144
#define SYS_setresuid 147
#define SYS_getresuid 148
#define SYS_setresgid 149
#define SYS_getresgid 150
#define SYS_setfsuid 151
#define SYS_setfsgid 152
#define SYS_setgroups 159
#define SYS_getgroups 158
#define SYS_newfstatat 79
#define SYS_fstat 80
#define SYS_execve 221
#define SYS_kill 129
#define SYS_wait4 260
#define SYS_clone 220

#define AT_SYMLINK_NOFOLLOW 0x100
#define AT_EMPTY_PATH 0x1000

#define AT_NULL 0
#define AT_UID 11
#define AT_EUID 12
#define AT_GID 13
#define AT_EGID 14
#define AT_SECURE 23

#define EINVAL 22
#define EACCES 13
#define EPERM 1

static u32 rd_u32(const u8 *p) {
    u32 v = 0;
    for (int i = 3; i >= 0; i--) v = (v << 8) | p[i];
    return v;
}

static u64 rd_u64(const u8 *p) {
    u64 v = 0;
    for (int i = 7; i >= 0; i--) v = (v << 8) | p[i];
    return v;
}

static i64 rd_i64(const u8 *p) { return (i64)rd_u64(p); }

static void put_mode4(u32 mode) {
    static const char digits[] = "01234567";
    char buf[5];
    for (int i = 0; i < 4; i++) buf[3 - i] = digits[(mode >> (3 * i)) & 7];
    buf[4] = 0;
    puts(buf);
}

static i64 stat_path(const char *path, u64 flags, u8 *st) {
    memset_local(st, 0, 128);
    return sys4(SYS_newfstatat, AT_FDCWD, (i64)path, (i64)st, (i64)flags);
}

static u64 auxv_get(const u64 *auxv, u64 key) {
    for (const u64 *p = auxv; p[0] != AT_NULL; p += 2) {
        if (p[0] == key) return p[1];
    }
    return 0;
}

static void put_group_list(const u32 *groups, i64 count) {
    for (i64 i = 0; i < count; i++) {
        if (i > 0) puts(",");
        put_u64((u64)groups[i]);
    }
}

static void report(u64 *initial_sp) {
    u64 uid = (u64)sys1(SYS_getuid, 0);
    u64 euid = (u64)sys1(SYS_geteuid, 0);
    u64 gid = (u64)sys1(SYS_getgid, 0);
    u64 egid = (u64)sys1(SYS_getegid, 0);
    puts("uid=");
    put_u64(uid);
    puts(" euid=");
    put_u64(euid);
    puts(" gid=");
    put_u64(gid);
    puts(" egid=");
    put_u64(egid);
    puts("\n");

    u32 ruid = 0, reuid = 0, rsuid = 0;
    u32 rgid = 0, regid = 0, rsgid = 0;
    sys3(SYS_getresuid, (i64)&ruid, (i64)&reuid, (i64)&rsuid);
    sys3(SYS_getresgid, (i64)&rgid, (i64)&regid, (i64)&rsgid);
    puts("resuid=");
    put_u64(ruid);
    puts(".");
    put_u64(reuid);
    puts(".");
    put_u64(rsuid);
    puts(" resgid=");
    put_u64(rgid);
    puts(".");
    put_u64(regid);
    puts(".");
    put_u64(rsgid);
    puts("\n");

    u32 groups[64];
    memset_local(groups, 0, sizeof(groups));
    i64 count = sys2(SYS_getgroups, 0, 0);
    if (count < 0) count = 0;
    if (count > 64) count = 64;
    if (count > 0) {
        i64 got = sys2(SYS_getgroups, count, (i64)groups);
        if (got >= 0 && got < count) count = got;
    }
    puts("groups=");
    put_u64((u64)count);
    puts(" list=");
    put_group_list(groups, count);
    puts("\n");

    u64 argc = initial_sp[0];
    char **argv = (char **)(initial_sp + 1);
    char **envp = argv + argc + 1;
    while (*envp != 0) envp++;
    const u64 *auxv = (const u64 *)(envp + 1);
    puts("auxv=");
    put_u64(auxv_get(auxv, AT_UID));
    puts(".");
    put_u64(auxv_get(auxv, AT_EUID));
    puts(".");
    put_u64(auxv_get(auxv, AT_GID));
    puts(".");
    put_u64(auxv_get(auxv, AT_EGID));
    puts(".");
    put_u64(auxv_get(auxv, AT_SECURE));
    puts("\n");
}

static i64 do_exec(const char *path, char **extra_args, i64 extra_count) {
    char *argv[10];
    if (extra_count > 8) extra_count = 8;
    argv[0] = (char *)path;
    for (i64 i = 0; i < extra_count; i++) argv[1 + i] = extra_args[i];
    argv[1 + extra_count] = 0;
    char *envp[1] = {0};
    return sys3(SYS_execve, (i64)path, (i64)argv, (i64)envp);
}

static i64 dac_checks(void) {
    char buf[4];
    u8 st[128];

    sys1(SYS_umask, 022);

    // Permission denial and allowed reads.
    i64 deny_read = sys4(SYS_openat, AT_FDCWD, (i64)"/probe/secret", O_RDONLY, 0);
    if (deny_read >= 0) sys1(SYS_close, deny_read);
    i64 allow_read = sys4(SYS_openat, AT_FDCWD, (i64)"/probe/readable", O_RDONLY, 0);
    i64 allow_ok = allow_read >= 0 ? 1 : 0;
    if (allow_read >= 0) sys1(SYS_close, allow_read);
    i64 create_deny = sys4(SYS_openat, AT_FDCWD, (i64)"/probe/ro/new", O_CREAT | O_WRONLY, 0644);
    if (create_deny >= 0) sys1(SYS_close, create_deny);

    // Creation preserves special bits until write clears them; umask only
    // masks 0777 bits.
    i64 created_fd = sys4(SYS_openat, AT_FDCWD, (i64)"/probe/tmp/created", O_CREAT | O_WRONLY, 07777);
    i64 created_before = -1;
    i64 created_after = -1;
    if (created_fd >= 0) {
        stat_path("/probe/tmp/created", 0, st);
        created_before = (i64)rd_u32(st + 16) & 07777;
        sys3(SYS_write, created_fd, (i64)"x", 1);
        sys1(SYS_close, created_fd);
        stat_path("/probe/tmp/created", 0, st);
        created_after = (i64)rd_u32(st + 16) & 07777;
    }

    // Setgid parent inherits gid (and S_ISGID only for directories).
    i64 sg_file_fd = sys4(SYS_openat, AT_FDCWD, (i64)"/probe/sg/file", O_CREAT | O_WRONLY, 0666);
    if (sg_file_fd >= 0) sys1(SYS_close, sg_file_fd);
    stat_path("/probe/sg/file", 0, st);
    i64 sg_file = -1;
    i64 sg_file_gid = -1;
    if (st[0] != 0) {
        sg_file = (i64)rd_u32(st + 16) & 07777;
        sg_file_gid = (i64)rd_u32(st + 28);
    }
    i64 sg_mkdir = sys3(SYS_mkdirat, AT_FDCWD, (i64)"/probe/sg/sub", 0777);
    stat_path("/probe/sg/sub", 0, st);
    i64 sg_dir = -1;
    i64 sg_dir_gid = -1;
    if (sg_mkdir == 0) {
        sg_dir = (i64)rd_u32(st + 16) & 07777;
        sg_dir_gid = (i64)rd_u32(st + 28);
    }
    i64 sg_sym = sys3(SYS_symlinkat, (i64)"file", AT_FDCWD, (i64)"/probe/sg/link");
    stat_path("/probe/sg/link", AT_SYMLINK_NOFOLLOW, st);
    i64 sg_link = -1;
    i64 sg_link_gid = -1;
    if (sg_sym == 0) {
        sg_link = (i64)rd_u32(st + 16) & 07777;
        sg_link_gid = (i64)rd_u32(st + 28);
    }

    // Sticky directory: owner may remove own entry, not another user's.
    i64 sticky_own = sys3(SYS_unlinkat, AT_FDCWD, (i64)"/probe/sticky/mine", 0);
    i64 sticky_other = sys3(SYS_unlinkat, AT_FDCWD, (i64)"/probe/sticky/theirs", 0);

    // execve execute permission denial.
    char *noargs[1] = {0};
    i64 noexec = do_exec("/probe/noexec", noargs, 0);

    // Unprivileged credential syscall denials and silent setfsuid failure.
    i64 setuid_deny = sys1(SYS_setuid, 2000);
    u32 g = 7;
    i64 setgroups_deny = sys2(SYS_setgroups, 1, (i64)&g);
    i64 fsuid_old = sys1(SYS_setfsuid, 4242);
    i64 fsuid_now = sys1(SYS_setfsuid, (i64)(-1));

    puts("deny-read=");
    put_i64(deny_read);
    puts(" allow-read=");
    put_i64(allow_ok);
    puts(" create-deny=");
    put_i64(create_deny);
    puts("\ncreated=");
    put_mode4((u32)created_before);
    puts(" cleared=");
    put_mode4((u32)created_after);
    puts("\nsg-file=");
    put_mode4((u32)sg_file);
    puts(":");
    put_i64(sg_file_gid);
    puts(" sg-dir=");
    put_mode4((u32)sg_dir);
    puts(":");
    put_i64(sg_dir_gid);
    puts(" sg-link=");
    put_mode4((u32)sg_link);
    puts(":");
    put_i64(sg_link_gid);
    puts("\nsticky-own=");
    put_i64(sticky_own);
    puts(" sticky-other=");
    put_i64(sticky_other);
    puts(" exec-noexec=");
    put_i64(noexec);
    puts("\nsetuid-deny=");
    put_i64(setuid_deny);
    puts(" setgroups-deny=");
    put_i64(setgroups_deny);
    puts(" fsuid=");
    put_i64(fsuid_old);
    puts(".");
    put_i64(fsuid_now);
    puts("\n");
    buf[0] = 0;
    return 0;
}

DINOE_ENTRY {
    u64 argc = initial_sp[0];
    char **argv = (char **)(initial_sp + 1);
    if (argc > 1 && (streq(argv[1], "exec") || streq(argv[1], "try-exec"))) {
        if (argc < 3) {
            puts("missing-path\n");
            sys1(SYS_exit_group, 2);
            return 0;
        }
        i64 r = do_exec(argv[2], argv + 3, (i64)argc - 3);
        puts("exec-err=");
        put_i64(r);
        puts("\n");
        if (streq(argv[1], "try-exec")) {
            report(initial_sp);
        }
        sys1(SYS_exit_group, 0);
        return 0;
    }
    if (argc > 1 && streq(argv[1], "dac")) {
        sys1(SYS_exit_group, (i64)dac_checks());
        return 0;
    }
    report(initial_sp);
    sys1(SYS_exit_group, 0);
    return 0;
}
