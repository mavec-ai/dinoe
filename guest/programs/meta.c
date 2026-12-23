// M3a fixture: inode metadata, hard links, chmod/chown/utimensat and umask.
// SPDX-License-Identifier: Apache-2.0
#include "common.h"

#define SYS_mkdirat 34
#define SYS_unlinkat 35
#define SYS_symlinkat 36
#define SYS_linkat 37
#define SYS_renameat 38
#define SYS_utimensat 88
#define SYS_fchmod 52
#define SYS_fchmodat 53
#define SYS_fchown 55
#define SYS_fchownat 54
#define SYS_newfstatat 79
#define SYS_fstat 80
#define SYS_umask 166
#define SYS_fchmodat2 452
#define SYS_readlinkat 78

#define AT_SYMLINK_NOFOLLOW 0x100
#define AT_SYMLINK_FOLLOW 0x400
#define AT_EMPTY_PATH 0x1000
#define UTIME_NOW 0x3fffffff
#define UTIME_OMIT 0x3ffffffeLL

static u64 rd_u64(const u8 *p) {
    u64 v = 0;
    for (int i = 7; i >= 0; i--) v = (v << 8) | p[i];
    return v;
}

static u32 rd_u32(const u8 *p) {
    u32 v = 0;
    for (int i = 3; i >= 0; i--) v = (v << 8) | p[i];
    return v;
}

static i64 rd_i64(const u8 *p) { return (i64)rd_u64(p); }

static void put_mode(u32 mode) {
    static const char digits[] = "01234567";
    char buf[8];
    for (int i = 0; i < 6; i++) buf[5 - i] = digits[(mode >> (3 * i)) & 7];
    buf[6] = 0;
    puts(buf);
}

static void put_field(const char *key, u64 value) {
    puts(" ");
    puts(key);
    puts("=");
    put_u64(value);
}

static i64 stat_path(const char *path, u64 flags, u8 *st) {
    memset_local(st, 0, 128);
    return sys4(SYS_newfstatat, AT_FDCWD, (i64)path, (i64)st, (i64)flags);
}

static void put_stat(const u8 *st) {
    puts(" mode=");
    put_mode(rd_u32(st + 16));
    put_field("nlink", rd_u32(st + 20));
    put_field("uid", rd_u32(st + 24));
    put_field("gid", rd_u32(st + 28));
    put_field("size", rd_i64(st + 48));
}

DINOE_ENTRY {
    u8 st[128];
    u8 st2[128];
    struct timespec req;
    struct timespec times[2];
    u64 argc = initial_sp[0];
    char **argv = (char **)(initial_sp + 1);

    if (argc > 1 && streq(argv[1], "verify")) {
        i64 sa = stat_path("/tmp/a", 0, st);
        i64 stt = stat_path("/tmp/t", 0, st2);
        i64 ok = sa == 0 && stt == 0 && rd_u64(st + 8) == rd_u64(st2 + 8) &&
                 rd_u32(st + 20) == 2 && rd_u32(st2 + 20) == 2 &&
                 rd_u32(st + 16) == (0100000 | 0644);
        i64 s1 = stat_path("/tmp/s", AT_SYMLINK_NOFOLLOW, st);
        i64 s2 = stat_path("/tmp/s2", AT_SYMLINK_NOFOLLOW, st2);
        char lb[8];
        memset_local(lb, 0, sizeof(lb));
        i64 rl = sys4(SYS_readlinkat, AT_FDCWD, (i64)"/tmp/s2", (i64)lb, 7);
        ok = ok && s1 == 0 && s2 == 0 && rd_u64(st + 8) == rd_u64(st2 + 8) &&
             rd_u32(st + 20) == 2 && rd_u32(st2 + 20) == 2 &&
             rd_u32(st + 16) == (0120000 | 0777) && rl == 1 && lb[0] == 'a';
        i64 sd = stat_path("/tmp/d", 0, st);
        ok = ok && sd == 0 && rd_u32(st + 16) == (0040000 | 0755) &&
             rd_u32(st + 20) == 2;
        i64 gone = stat_path("/tmp/meta", 0, st);
        ok = ok && gone == -2;
        i64 sf = stat_path("/tmp/f", 0, st);
        i64 sf9 = stat_path("/tmp/f9", 0, st2);
        ok = ok && sf == 0 && sf9 == 0 && rd_u64(st + 8) == rd_u64(st2 + 8) &&
             rd_u32(st + 20) == 10 && rd_u32(st2 + 20) == 10 &&
             rd_u32(st + 16) == (0100000 | 0644);
        puts("verify-ok=");
        put_i64(ok ? 1 : 0);
        puts("\n");
        sys1(SYS_exit_group, ok ? 0 : 1);
        return 0;
    }

    i64 old_umask = sys1(SYS_umask, 022);
    puts("umask=");
    put_u64((u64)old_umask);
    puts("\n");

    i64 fd = sys4(SYS_openat, AT_FDCWD, (i64)"/tmp/meta", O_CREAT | O_RDWR, 0666);
    sys3(SYS_write, fd, (i64)"hello", 5);
    i64 sr = stat_path("/tmp/meta", 0, st);
    puts("open-ok=");
    put_i64(sr == 0 ? 1 : 0);
    puts(" open");
    put_stat(st);
    put_field("mtime", (u64)rd_i64(st + 88));
    puts("\n");

    // Hard link shares inode, data and metadata.
    i64 lr = sys6(SYS_linkat, AT_FDCWD, (i64)"/tmp/meta", AT_FDCWD, (i64)"/tmp/hard", 0, 0);
    sys2(SYS_fstat, fd, (i64)st);
    i64 sr2 = stat_path("/tmp/hard", 0, st2);
    i64 rfd = sys4(SYS_openat, AT_FDCWD, (i64)"/tmp/hard", O_RDONLY, 0);
    char buf[8];
    memset_local(buf, 0, sizeof(buf));
    i64 rn = sys3(SYS_read, rfd, (i64)buf, 7);
    puts("link-ok=");
    put_i64(lr == 0 && sr2 == 0 && rd_u64(st + 8) == rd_u64(st2 + 8) && rd_u32(st2 + 20) == 2 ? 1 : 0);
    puts(" data=");
    puts(buf);
    put_field("read", (u64)rn);
    puts("\n");

    // Same-inode rename is a no-op and keeps both names.
    sys3(SYS_write, fd, (i64)"!", 1);
    i64 rr = sys6(SYS_renameat, AT_FDCWD, (i64)"/tmp/meta", AT_FDCWD, (i64)"/tmp/hard", 0, 0);
    i64 sra = stat_path("/tmp/meta", 0, st);
    i64 srb = stat_path("/tmp/hard", 0, st2);
    puts("rename-same-ok=");
    put_i64(rr == 0 && sra == 0 && srb == 0 && rd_u32(st + 20) == 2 && rd_u32(st2 + 20) == 2 ? 1 : 0);
    puts("\n");

    // chmod/fchown metadata and fchmodat2 symlink behavior.
    sys2(SYS_fchmod, fd, 0600);
    sys6(SYS_fchownat, AT_FDCWD, (i64)"/tmp/meta", 1234, 42, 0, 0);
    sys3(SYS_symlinkat, (i64)"hard", AT_FDCWD, (i64)"/tmp/sym");
    i64 c2 = sys6(SYS_fchmodat2, AT_FDCWD, (i64)"/tmp/sym", 0600, AT_SYMLINK_NOFOLLOW, 0, 0);
    stat_path("/tmp/meta", 0, st);
    puts("chmod");
    put_stat(st);
    puts(" fchmodat2-nofollow=");
    put_i64(c2);
    puts("\n");

    // utimensat explicit timestamps, then UTIME_NOW/UTIME_OMIT.
    req.tv_sec = 5;
    req.tv_nsec = 0;
    sys2(SYS_nanosleep, (i64)&req, 0);
    times[0].tv_sec = 100;
    times[0].tv_nsec = 111;
    times[1].tv_sec = 200;
    times[1].tv_nsec = 222;
    sys4(SYS_utimensat, AT_FDCWD, (i64)"/tmp/meta", (i64)times, 0);
    stat_path("/tmp/meta", 0, st);
    puts("times=");
    put_i64(rd_i64(st + 72));
    puts(".");
    put_u64(rd_u64(st + 80));
    puts(":");
    put_i64(rd_i64(st + 88));
    puts(".");
    put_u64(rd_u64(st + 96));
    puts(":");
    put_i64(rd_i64(st + 104));
    puts(".");
    put_u64(rd_u64(st + 112));
    puts("\n");

    req.tv_sec = 1;
    req.tv_nsec = 0;
    sys2(SYS_nanosleep, (i64)&req, 0);
    times[0].tv_sec = 0;
    times[0].tv_nsec = UTIME_NOW;
    times[1].tv_sec = 0;
    times[1].tv_nsec = UTIME_OMIT;
    sys4(SYS_utimensat, AT_FDCWD, (i64)"/tmp/meta", (i64)times, 0);
    stat_path("/tmp/meta", 0, st);
    puts("utime-now=");
    put_i64(rd_i64(st + 72));
    puts(".");
    put_u64(rd_u64(st + 80));
    puts(":");
    put_i64(rd_i64(st + 88));
    puts(".");
    put_u64(rd_u64(st + 96));
    puts("\n");

    // Symlink hard links (default link vs AT_SYMLINK_FOLLOW).
    i64 afd = sys4(SYS_openat, AT_FDCWD, (i64)"/tmp/a", O_CREAT | O_WRONLY, 0644);
    sys1(SYS_close, afd);
    sys3(SYS_symlinkat, (i64)"a", AT_FDCWD, (i64)"/tmp/s");
    i64 s1 = sys6(SYS_linkat, AT_FDCWD, (i64)"/tmp/s", AT_FDCWD, (i64)"/tmp/s2", 0, 0);
    char linkbuf[8];
    memset_local(linkbuf, 0, sizeof(linkbuf));
    i64 rl = sys4(SYS_readlinkat, AT_FDCWD, (i64)"/tmp/s2", (i64)linkbuf, 7);
    i64 s2 = sys6(SYS_linkat, AT_FDCWD, (i64)"/tmp/s", AT_FDCWD, (i64)"/tmp/t", AT_SYMLINK_FOLLOW, 0);
    i64 lstat_s = stat_path("/tmp/s2", AT_SYMLINK_NOFOLLOW, st);
    u32 symlink_mode = rd_u32(st + 16);
    i64 stat_a = stat_path("/tmp/a", 0, st2);
    i64 stat_t = stat_path("/tmp/t", 0, st);
    puts("symlink-link-ok=");
    put_i64(s1 == 0 && s2 == 0 && rl == 1 && linkbuf[0] == 'a' &&
                    (symlink_mode & 0170000) == 0120000 &&
                    (rd_u32(st2 + 16) & 0170000) == 0100000 &&
                    rd_u64(st + 8) == rd_u64(st2 + 8) ? 1 : 0);
    puts(" lstat-mode=");
    put_mode(lstat_s == 0 ? symlink_mode : 0);
    puts("\n");

    // Unlink one name, then the last name; mkdir mode/umask.
    sys3(SYS_unlinkat, AT_FDCWD, (i64)"/tmp/meta", 0);
    stat_path("/tmp/hard", 0, st);
    i64 last = sys3(SYS_unlinkat, AT_FDCWD, (i64)"/tmp/hard", 0);
    i64 gone = stat_path("/tmp/hard", 0, st2);
    puts("unlink=");
    put_u64(rd_u32(st + 20));
    puts(" last=");
    put_i64(last);
    puts(" gone=");
    put_i64(gone);
    puts("\n");
    sys3(SYS_mkdirat, AT_FDCWD, (i64)"/tmp/d", 0777);
    stat_path("/tmp/d", 0, st);
    puts("mkdir");
    put_stat(st);
    puts("\n");

    // Many hard links on one inode (nlink can exceed the inode count).
    i64 mfd = sys4(SYS_openat, AT_FDCWD, (i64)"/tmp/f", O_CREAT | O_WRONLY, 0644);
    sys1(SYS_close, mfd);
    const char *link_paths[9] = {
        "/tmp/f1", "/tmp/f2", "/tmp/f3", "/tmp/f4", "/tmp/f5",
        "/tmp/f6", "/tmp/f7", "/tmp/f8", "/tmp/f9",
    };
    for (int i = 0; i < 9; i++) {
        sys6(SYS_linkat, AT_FDCWD, (i64)"/tmp/f", AT_FDCWD, (i64)link_paths[i], 0, 0);
    }

    return 0;
}
