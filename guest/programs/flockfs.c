// flock/statfs/fstatfs compatibility fixture.
// SPDX-License-Identifier: Apache-2.0
#include "common.h"

#define SYS_flock 32
#define SYS_statfs 43
#define SYS_fstatfs 44
#define SYS_openat 56

#define LOCK_SH 1
#define LOCK_EX 2
#define LOCK_NB 4
#define LOCK_UN 8

#define TMPFS_MAGIC 0x01021994ULL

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

static i64 valid_statfs(const u8 *buf) {
    i64 ok = rd_u64(buf + 0) == TMPFS_MAGIC;
    u64 blocks = rd_u64(buf + 16);
    u64 bfree = rd_u64(buf + 24);
    u64 bavail = rd_u64(buf + 32);
    u64 files = rd_u64(buf + 40);
    u64 ffree = rd_u64(buf + 48);
    ok = ok && rd_u64(buf + 8) == 4096 && blocks > 0 && bfree <= blocks &&
         bavail == bfree && files > 0 && ffree <= files;
    ok = ok && (rd_u32(buf + 56) != 0 || rd_u32(buf + 60) != 0);
    ok = ok && rd_u64(buf + 64) == 255 && rd_u64(buf + 72) == 4096 &&
         rd_u64(buf + 80) == 0;
    for (u64 off = 88; off < 120; off += 8) ok = ok && rd_u64(buf + off) == 0;
    return ok;
}

static void report(const char *key, i64 value) {
    puts(key);
    put_i64(value);
    puts("\n");
}

DINOE_ENTRY {
    (void)initial_sp;
    u8 fs1[120];
    u8 fs2[120];
    u8 fs3[120];
    memset_local(fs1, 0, sizeof(fs1));
    memset_local(fs2, 0, sizeof(fs2));
    memset_local(fs3, 0, sizeof(fs3));

    i64 fd = sys4(SYS_openat, AT_FDCWD, (i64)"/tmp/flock.lock",
                  O_CREAT | O_RDWR, 0644);
    i64 flock_ex = sys2(SYS_flock, fd, LOCK_EX | LOCK_NB);
    i64 flock_sh = sys2(SYS_flock, fd, LOCK_SH);
    i64 flock_un = sys2(SYS_flock, fd, LOCK_UN);
    i64 flock_nb = sys2(SYS_flock, fd, LOCK_SH | LOCK_NB);
    i64 flock_bad_op = sys2(SYS_flock, fd, LOCK_NB);
    i64 flock_bad_fd = sys2(SYS_flock, 999, LOCK_EX);

    i64 fstatfs = sys2(SYS_fstatfs, fd, (i64)fs1);
    i64 fstatfs_fields = fstatfs == 0 && valid_statfs(fs1);
    i64 statfs_root = sys2(SYS_statfs, (i64)"/", (i64)fs2);
    i64 statfs_fields = statfs_root == 0 && valid_statfs(fs2) &&
                        memcmp(fs1, fs2, 120) == 0;
    i64 statfs_file = sys2(SYS_statfs, (i64)"/tmp/flock.lock", (i64)fs3);
    if (statfs_file == 0 && memcmp(fs1, fs3, 120) != 0) statfs_file = -999;
    i64 statfs_missing = sys2(SYS_statfs, (i64)"/does-not-exist", (i64)fs1);
    i64 statfs_fault = sys2(SYS_statfs, 0, (i64)fs1);
    i64 fstatfs_bad_fd = sys2(SYS_fstatfs, 999, (i64)fs1);
    i64 fstatfs_fault = sys2(SYS_fstatfs, fd, 0);

    report("flock_ex=", flock_ex);
    report("flock_sh=", flock_sh);
    report("flock_un=", flock_un);
    report("flock_nb=", flock_nb);
    report("flock_bad_op=", flock_bad_op);
    report("flock_bad_fd=", flock_bad_fd);
    report("fstatfs=", fstatfs);
    report("fstatfs_fields=", fstatfs_fields);
    report("statfs_root=", statfs_root);
    report("statfs_fields=", statfs_fields);
    report("statfs_file=", statfs_file);
    report("statfs_missing=", statfs_missing);
    report("statfs_fault=", statfs_fault);
    report("fstatfs_bad_fd=", fstatfs_bad_fd);
    report("fstatfs_fault=", fstatfs_fault);

    i64 ok = fd >= 0 && flock_ex == 0 && flock_sh == 0 && flock_un == 0 &&
             flock_nb == 0 && flock_bad_op == -22 && flock_bad_fd == -9 &&
             fstatfs == 0 && fstatfs_fields == 1 && statfs_root == 0 &&
             statfs_fields == 1 && statfs_file == 0 && statfs_missing == -2 &&
             statfs_fault == -14 && fstatfs_bad_fd == -9 && fstatfs_fault == -14;
    sys1(SYS_exit_group, ok ? 0 : 1);
    return 0;
}
