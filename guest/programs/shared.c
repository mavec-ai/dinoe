// End-to-end M3f guest fixture: shared/write-back mappings and msync.
// Modes: default/check, staged (snapshot split across shared file/anon fork).
// SPDX-License-Identifier: Apache-2.0
#include "common.h"

#define SYS_unlinkat 35
#define SYS_renameat 38
#define SYS_ftruncate 46
#define SYS_pipe2 59
#define SYS_munmap 215
#define SYS_clone 220
#define SYS_msync 227
#define SYS_wait4 260
#define SYS_exit_group 94

#define MAP_SHARED 1
#define MAP_PRIVATE 2
#define MAP_SHARED_VALIDATE 3
#define MAP_ANONYMOUS 0x20
#define MAP_FIXED 0x10

#define MS_ASYNC 1
#define MS_INVALIDATE 2
#define MS_SYNC 4

#define ENOENT 2
#define EACCES 13
#define ENOMEM 12
#define ENODEV 19
#define EINVAL 22
#define SIGCHLD 17
#define SEEK_SET 0
#define SEEK_END 2

static int fail_count;

static void check_flag(const char *name, int ok) {
    puts(name);
    puts("=");
    puts(ok ? "1\n" : "0\n");
    if (!ok) fail_count++;
}

static int valid_ptr(i64 p) { return p > 0; }

static i64 raw_fork(void) { return sys6(SYS_clone, SIGCHLD, 0, 0, 0, 0, 0); }

static i64 raw_wait4(i64 pid, int *status) {
    return sys4(SYS_wait4, pid, (i64)status, 0, 0);
}

static i64 raw_exit_group(int code) { return sys1(SYS_exit_group, (i64)code); }

static i64 msync_call(volatile u8 *p, u64 len, u32 flags) {
    return sys3(SYS_msync, (i64)p, (i64)len, (i64)flags);
}

static int bytes_eq(volatile u8 *m, const char *s, u64 n) {
    for (u64 i = 0; i < n; i++) {
        if (m[i] != (u8)s[i]) return 0;
    }
    return 1;
}

static int bytes_contains(const u8 *hay, u64 hlen, const char *needle) {
    u64 nlen = slen(needle);
    if (nlen == 0) return 1;
    if (hlen < nlen) return 0;
    for (u64 i = 0; i + nlen <= hlen; i++) {
        u64 j = 0;
        while (j < nlen && hay[i + j] == (u8)needle[j]) j++;
        if (j == nlen) return 1;
    }
    return 0;
}

static i64 read_file_path(const char *path, u8 *buf, u64 cap) {
    i64 fd = sys4(SYS_openat, AT_FDCWD, (i64)path, O_RDONLY, 0);
    if (fd < 0) return fd;
    u64 total = 0;
    while (total < cap) {
        i64 n = sys3(SYS_read, fd, (i64)(buf + total), (i64)(cap - total));
        if (n < 0) {
            sys1(SYS_close, fd);
            return n;
        }
        if (n == 0) break;
        total += (u64)n;
    }
    sys1(SYS_close, fd);
    return (i64)total;
}

static i64 read_fd_at_start(i64 fd, u8 *buf, u64 cap) {
    if (sys3(SYS_lseek, fd, 0, SEEK_SET) < 0) return -1;
    u64 total = 0;
    while (total < cap) {
        i64 n = sys3(SYS_read, fd, (i64)(buf + total), (i64)(cap - total));
        if (n < 0) return n;
        if (n == 0) break;
        total += (u64)n;
    }
    return (i64)total;
}

static i64 write_at_start(i64 fd, const char *data, u64 len) {
    if (sys3(SYS_lseek, fd, 0, SEEK_SET) < 0) return -1;
    return sys3(SYS_write, fd, (i64)data, (i64)len);
}

static int test_default(void) {
    u8 buf[256];
    int status = 0;

    i64 fd = sys4(
        SYS_openat,
        AT_FDCWD,
        (i64)"/tmp/shared",
        O_CREAT | O_TRUNC | O_RDWR,
        0644
    );
    i64 init_w = fd >= 0 ? sys3(SYS_write, fd, (i64)"0123456789", 10) : -1;
    int setup_ok = fd >= 0 && init_w == 10;
    check_flag("setup", setup_ok);
    if (!setup_ok) return 1;

    // Permission checks for shared vs private mappings.
    i64 ro = sys4(SYS_openat, AT_FDCWD, (i64)"/tmp/shared", O_RDONLY, 0);
    i64 wo = sys4(SYS_openat, AT_FDCWD, (i64)"/tmp/shared", O_WRONLY, 0);
    i64 ro_shared_rw = sys6(
        SYS_mmap,
        0,
        4096,
        PROT_READ | PROT_WRITE,
        MAP_SHARED,
        ro,
        0
    );
    i64 private_rw = sys6(
        SYS_mmap,
        0,
        4096,
        PROT_READ | PROT_WRITE,
        MAP_PRIVATE,
        ro,
        0
    );
    i64 wo_shared_ro = sys6(SYS_mmap, 0, 4096, PROT_READ, MAP_SHARED, wo, 0);
    i64 anon_off1 = sys6(
        SYS_mmap,
        0,
        4096,
        PROT_READ | PROT_WRITE,
        MAP_SHARED | MAP_ANONYMOUS,
        -1,
        1
    );
    i64 validate_file = sys6(
        SYS_mmap,
        0,
        4096,
        PROT_READ,
        MAP_SHARED_VALIDATE,
        ro,
        0
    );
    i64 validate_anon = sys6(
        SYS_mmap,
        0,
        4096,
        PROT_READ,
        MAP_SHARED_VALIDATE | MAP_ANONYMOUS,
        -1,
        0
    );
    check_flag(
        "mmap_permissions",
        ro >= 0 && wo >= 0 && ro_shared_rw == -EACCES && private_rw > 0 &&
            wo_shared_ro == -EACCES && anon_off1 == -EINVAL &&
            validate_file > 0 && validate_anon == -EINVAL
    );
    if (private_rw > 0) sys2(SYS_munmap, private_rw, 4096);
    if (validate_file > 0) sys2(SYS_munmap, validate_file, 4096);

    // Shared file mapping: initial bytes + zero tail.
    i64 mp = sys6(
        SYS_mmap,
        0,
        8192,
        PROT_READ | PROT_WRITE,
        MAP_SHARED,
        fd,
        0
    );
    volatile u8 *m = (volatile u8 *)mp;
    int map_ok = valid_ptr(mp) && bytes_eq(m, "0123456789", 10) &&
                 m[10] == 0 && m[4095] == 0;
    check_flag("file_map_init", map_ok);
    if (!valid_ptr(mp)) return 1;

    // Mapping writes are visible to read() without msync.
    m[0] = 'A';
    m[1] = 'B';
    i64 rn = read_fd_at_start(fd, buf, 10);
    int write_visible_ok = rn == 10 && bytes_eq((volatile u8 *)m, "AB23456789", 10) &&
                           buf[0] == 'A' && buf[1] == 'B' && buf[2] == '2';
    check_flag("map_write_visible", write_visible_ok);

    // msync validation / flags.
    int msync_ok = msync_call(m, 4096, MS_SYNC) == 0 &&
                   msync_call(m, 4096, 0) == 0 &&
                   msync_call(m, 4096, MS_ASYNC) == 0 &&
                   msync_call(m, 4096, MS_INVALIDATE) == 0 &&
                   msync_call(m, 4096, MS_SYNC | MS_INVALIDATE) == 0 &&
                   msync_call(m, 4096, MS_ASYNC | MS_INVALIDATE) == 0 &&
                   msync_call(m, 4096, MS_SYNC | MS_ASYNC) == -EINVAL &&
                   msync_call(m, 4096, 8) == -EINVAL &&
                   msync_call(m + 1, 0, MS_SYNC) == -EINVAL &&
                   msync_call(m, 0, MS_SYNC) == 0 &&
                   msync_call((volatile u8 *)0, 0, MS_SYNC) == 0 &&
                   msync_call((volatile u8 *)0, 4096, MS_SYNC) == -ENOMEM &&
                   msync_call(m, 3 * 4096, MS_SYNC) == 0;
    check_flag("msync_rules", msync_ok);

    // Alias mapping sees writes through the first mapping and vice versa.
    i64 mp2 = sys6(
        SYS_mmap,
        0,
        4096,
        PROT_READ | PROT_WRITE,
        MAP_SHARED,
        fd,
        0
    );
    volatile u8 *m2 = (volatile u8 *)mp2;
    int alias_ok = valid_ptr(mp2);
    if (alias_ok) {
        m2[2] = 'C';
        alias_ok = m[2] == 'C';
        m[3] = 'D';
        alias_ok = alias_ok && m2[3] == 'D';
    }
    check_flag("map_alias", alias_ok);

    // File writes are visible through shared mappings.
    i64 wr = write_at_start(fd, "DEF", 3);
    check_flag("file_write_visible", wr == 3 && bytes_eq(m, "DEFD", 4) &&
                                         m2[0] == 'D' && m2[2] == 'F');

    // Read-only mapping still sees file writes.
    i64 protR = sys3(SYS_mprotect, mp, 4096, PROT_READ);
    i64 wr2 = write_at_start(fd, "X", 1);
    i64 rd = sys3(SYS_lseek, fd, 0, SEEK_SET);
    i64 rr = sys3(SYS_read, fd, (i64)buf, 10);
    int ro_visible = protR == 0 && wr2 == 1 && rd == 0 && rr == 10 &&
                     m[0] == 'X' && buf[0] == 'X';
    check_flag("ro_map_file_visible", ro_visible);
    sys3(SYS_mprotect, mp, 4096, PROT_READ | PROT_WRITE);

    // File-backed shared mapping inherited by fork.
    i64 pid = raw_fork();
    if (pid == 0) {
        m[1] = 'Z';
        raw_exit_group(0);
    }
    i64 waited = raw_wait4(pid, &status);
    i64 fr = read_fd_at_start(fd, buf, 10);
    check_flag("fork_shared_file", pid > 0 && waited == pid && status == 0 &&
                                       m[1] == 'Z' && fr == 10 && buf[1] == 'Z');

    // Private mapping is isolated across fork and does not touch the file.
    i64 mpp = sys6(
        SYS_mmap,
        0,
        4096,
        PROT_READ | PROT_WRITE,
        MAP_PRIVATE,
        fd,
        0
    );
    volatile u8 *mpv = (volatile u8 *)mpp;
    pid = raw_fork();
    if (pid == 0) {
        if (valid_ptr(mpp)) mpv[4] = 'K';
        raw_exit_group(0);
    }
    waited = raw_wait4(pid, &status);
    fr = read_fd_at_start(fd, buf, 10);
    check_flag("fork_private_isolated", mpp > 0 && pid > 0 && waited == pid &&
                                            mpv[4] == '4' && buf[4] == '4' &&
                                            m[4] == '4');
    if (mpp > 0) sys2(SYS_munmap, mpp, 4096);

    // Shared anonymous mapping inherited by fork.
    i64 map = sys6(
        SYS_mmap,
        0,
        4096,
        PROT_READ | PROT_WRITE,
        MAP_SHARED | MAP_ANONYMOUS,
        -1,
        0
    );
    volatile u8 *ma = (volatile u8 *)map;
    int anon_base_ok = map > 0 && ma[0] == 0 && msync_call(ma, 4096, MS_SYNC) == 0;
    if (map > 0) ma[0] = 'Q';
    pid = raw_fork();
    if (pid == 0) {
        if (map > 0) ma[1] = 'R';
        raw_exit_group(0);
    }
    waited = raw_wait4(pid, &status);
    check_flag("fork_shared_anon", anon_base_ok && map > 0 && pid > 0 &&
                                       waited == pid && ma[0] == 'Q' && ma[1] == 'R');
    if (map > 0) sys2(SYS_munmap, map, 4096);

    // clear_child_tid writes into shared anonymous memory on child exit.
    i64 map_tid = sys6(
        SYS_mmap,
        0,
        4096,
        PROT_READ | PROT_WRITE,
        MAP_SHARED | MAP_ANONYMOUS,
        -1,
        0
    );
    volatile u8 *mt = (volatile u8 *)map_tid;
    int tid_ok = map_tid > 0;
    if (map_tid > 0) {
        mt[0] = 7;
        pid = raw_fork();
        if (pid == 0) {
            sys1(SYS_set_tid_address, map_tid);
            raw_exit_group(0);
        }
        waited = raw_wait4(pid, &status);
        tid_ok = pid > 0 && waited == pid && status == 0 && mt[0] == 0;
        sys2(SYS_munmap, map_tid, 4096);
    }
    check_flag("clear_child_tid_shared", tid_ok);

    // Shared /dev/zero mapping inherited by fork.
    i64 zfd = sys4(SYS_openat, AT_FDCWD, (i64)"/dev/zero", O_RDWR, 0);
    i64 mz = sys6(SYS_mmap, 0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, zfd, 0);
    volatile u8 *mzv = (volatile u8 *)mz;
    int zero_ok = zfd >= 0 && mz > 0;
    if (zero_ok) mzv[0] = 'U';
    pid = raw_fork();
    if (pid == 0) {
        if (zero_ok) mzv[1] = 'V';
        raw_exit_group(0);
    }
    waited = raw_wait4(pid, &status);
    check_flag("fork_shared_zero", zero_ok && pid > 0 && waited == pid &&
                                       mzv[0] == 'U' && mzv[1] == 'V');
    if (mz > 0) sys2(SYS_munmap, mz, 4096);
    if (zfd >= 0) sys1(SYS_close, zfd);

    // Last-link unlink detaches mapping backing while aliases stay coherent.
    i64 ufd = sys4(
        SYS_openat,
        AT_FDCWD,
        (i64)"/tmp/unlinked",
        O_CREAT | O_TRUNC | O_RDWR,
        0644
    );
    i64 uw = ufd >= 0 ? sys3(SYS_write, ufd, (i64)"unlinkme", 8) : -1;
    i64 ul1 = sys6(SYS_mmap, 0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, ufd, 0);
    i64 ul2 = sys6(SYS_mmap, 0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, ufd, 0);
    volatile u8 *u1 = (volatile u8 *)ul1;
    volatile u8 *u2 = (volatile u8 *)ul2;
    int unlink_ok = ufd >= 0 && uw == 8 && ul1 > 0 && ul2 > 0;
    if (unlink_ok) {
        u1[0] = 'U';
        i64 ur = sys3(SYS_unlinkat, AT_FDCWD, (i64)"/tmp/unlinked", 0);
        u1[1] = 'V';
        i64 after_open = sys4(SYS_openat, AT_FDCWD, (i64)"/tmp/unlinked", O_RDONLY, 0);
        unlink_ok = ur == 0 && after_open == -ENOENT && u2[0] == 'U' &&
                    u2[1] == 'V' && u1[1] == 'V';
        sys2(SYS_munmap, ul1, 4096);
        sys2(SYS_munmap, ul2, 4096);
    }
    if (ufd >= 0) sys1(SYS_close, ufd);
    check_flag("unlink_mapping", unlink_ok);

    // Rename keeps the inode backing coherent; writes through the mapping
    // update the file at its new path.
    i64 rfd = sys4(
        SYS_openat,
        AT_FDCWD,
        (i64)"/tmp/renamed-src",
        O_CREAT | O_TRUNC | O_RDWR,
        0644
    );
    i64 rwinit = rfd >= 0 ? sys3(SYS_write, rfd, (i64)"renameme", 8) : -1;
    i64 rm = sys6(SYS_mmap, 0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, rfd, 0);
    volatile u8 *rv = (volatile u8 *)rm;
    int rename_ok = rfd >= 0 && rwinit == 8 && valid_ptr(rm);
    if (rename_ok) {
        rv[0] = 'R';
        rename_ok = sys4(SYS_renameat, AT_FDCWD, (i64)"/tmp/renamed-src", AT_FDCWD,
                         (i64)"/tmp/renamed-dst") == 0;
        rv[1] = 'S';
        i64 rn2 = read_file_path("/tmp/renamed-dst", buf, 8);
        rename_ok = rename_ok && rn2 == 8 && buf[0] == 'R' && buf[1] == 'S' &&
                    buf[2] == 'n';
        sys2(SYS_munmap, rm, 4096);
    }
    if (rfd >= 0) sys1(SYS_close, rfd);
    check_flag("rename_mapping", rename_ok);

    // O_TRUNC through another descriptor refreshes shared mappings to zero.
    i64 tfd = sys4(
        SYS_openat,
        AT_FDCWD,
        (i64)"/tmp/trunc-refresh",
        O_CREAT | O_TRUNC | O_RDWR,
        0644
    );
    i64 tw = tfd >= 0 ? sys3(SYS_write, tfd, (i64)"olddata", 7) : -1;
    i64 tm = sys6(SYS_mmap, 0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, tfd, 0);
    volatile u8 *tv = (volatile u8 *)tm;
    int trunc_open_ok = tfd >= 0 && tw == 7 && valid_ptr(tm) && tv[0] == 'o';
    if (trunc_open_ok) {
        i64 tfd2 = sys4(
            SYS_openat,
            AT_FDCWD,
            (i64)"/tmp/trunc-refresh",
            O_WRONLY | O_TRUNC,
            0
        );
        if (tfd2 >= 0) sys1(SYS_close, tfd2);
        trunc_open_ok = tfd2 >= 0 && tv[0] == 0 && tv[6] == 0 &&
                        sys3(SYS_lseek, tfd, 0, SEEK_END) == 0;
        sys2(SYS_munmap, tm, 4096);
    }
    if (tfd >= 0) sys1(SYS_close, tfd);
    check_flag("open_trunc_refresh", trunc_open_ok);

    // /proc maps shows shared vs private permissions.
    i64 pn = read_file_path("/proc/self/maps", buf, sizeof(buf) - 1);
    check_flag("proc_maps_shared", pn > 0 &&
                                       bytes_contains(buf, (u64)pn, "rw-s") &&
                                       bytes_contains(buf, (u64)pn, "rw-p"));

    // Truncate shrink/re-extend zeros mapping tail and exposes zeros.
    i64 tr = sys2(SYS_ftruncate, fd, 4);
    i64 tr_read = read_fd_at_start(fd, buf, 10);
    i64 tr1 = sys2(SYS_ftruncate, fd, 12);
    int trunc_ok = tr == 0 && tr_read == 4 && buf[0] == 'X' && buf[1] == 'Z' &&
                   buf[2] == 'F' && m[4] == 0 && m[9] == 0 && tr1 == 0 &&
                   m[4] == 0 && m[11] == 0;
    check_flag("truncate_refresh", trunc_ok);

    // Mapping writes beyond EOF are discarded and never extend the file.
    i64 tr2 = sys2(SYS_ftruncate, fd, 4);
    m[8] = 'W';
    m[2] = 'P';
    i64 end = sys3(SYS_lseek, fd, 0, SEEK_END);
    i64 tail_read = read_fd_at_start(fd, buf, 6);
    i64 tr3 = sys2(SYS_ftruncate, fd, 12);
    int eof_ok = tr2 == 0 && end == 4 && tail_read == 4 && buf[2] == 'P' &&
                 m[8] == 0 && tr3 == 0;
    check_flag("eof_writeback", eof_ok);

    // Compact/unmap: writes persisted before munmap and unmapped msync ENOMEM.
    m[0] = 'M';
    i64 um = sys2(SYS_munmap, mp, 8192);
    i64 um2 = valid_ptr(mp2) ? sys2(SYS_munmap, mp2, 4096) : -1;
    i64 after = read_fd_at_start(fd, buf, 4);
    i64 unmapped_sync = msync_call(m, 4096, MS_SYNC);
    check_flag("munmap_persist", um == 0 && um2 == 0 && after == 4 &&
                                     buf[0] == 'M' && unmapped_sync == -ENOMEM);

    if (ro >= 0) sys1(SYS_close, ro);
    if (wo >= 0) sys1(SYS_close, wo);
    sys1(SYS_close, fd);
    return fail_count == 0 ? 0 : 1;
}

static int test_staged(void) {
    i64 fd = sys4(
        SYS_openat,
        AT_FDCWD,
        (i64)"/tmp/staged-shared",
        O_CREAT | O_TRUNC | O_RDWR,
        0644
    );
    if (fd < 0) return 2;
    if (sys3(SYS_write, fd, (i64)"abcdefgh", 8) != 8) return 2;

    i64 file_map = sys6(
        SYS_mmap,
        0,
        8192,
        PROT_READ | PROT_WRITE,
        MAP_SHARED,
        fd,
        0
    );
    i64 anon_map = sys6(
        SYS_mmap,
        0,
        8192,
        PROT_READ | PROT_WRITE,
        MAP_SHARED | MAP_ANONYMOUS,
        -1,
        0
    );
    if (!valid_ptr(file_map) || !valid_ptr(anon_map)) return 2;
    volatile u8 *fm = (volatile u8 *)file_map;
    volatile u8 *am = (volatile u8 *)anon_map;
    i64 gfd = sys4(
        SYS_openat,
        AT_FDCWD,
        (i64)"/tmp/staged-gone",
        O_CREAT | O_TRUNC | O_RDWR,
        0644
    );
    if (gfd < 0 || sys3(SYS_write, gfd, (i64)"gone", 4) != 4) return 2;
    i64 gone_map = sys6(
        SYS_mmap,
        0,
        4096,
        PROT_READ | PROT_WRITE,
        MAP_SHARED,
        gfd,
        0
    );
    if (!valid_ptr(gone_map)) return 2;
    volatile u8 *gm = (volatile u8 *)gone_map;
    fm[0] = 'A';
    am[0] = 'Q';
    if (sys3(SYS_mprotect, anon_map, 4096, PROT_READ) != 0) return 2;
    gm[0] = 'G';
    if (sys3(SYS_unlinkat, AT_FDCWD, (i64)"/tmp/staged-gone", 0) != 0) return 2;
    gm[1] = 'H';
    sys1(SYS_close, gfd);

    // A recreated path uses a new inode; a MAP_FIXED adjacent shared mapping
    // at a contiguous offset must stay a separate VMA from the detached old one.
    i64 rfd = sys4(
        SYS_openat,
        AT_FDCWD,
        (i64)"/tmp/staged-recreate",
        O_CREAT | O_TRUNC | O_RDWR,
        0644
    );
    if (rfd < 0 || sys3(SYS_write, rfd, (i64)"old!", 4) != 4) return 2;
    i64 rmap_old = sys6(
        SYS_mmap,
        0,
        4096,
        PROT_READ | PROT_WRITE,
        MAP_SHARED,
        rfd,
        0
    );
    sys1(SYS_close, rfd);
    if (!valid_ptr(rmap_old)) return 2;
    if (sys3(SYS_unlinkat, AT_FDCWD, (i64)"/tmp/staged-recreate", 0) != 0) return 2;
    i64 rfd2 = sys4(
        SYS_openat,
        AT_FDCWD,
        (i64)"/tmp/staged-recreate",
        O_CREAT | O_TRUNC | O_RDWR,
        0644
    );
    if (rfd2 < 0 || sys3(SYS_write, rfd2, (i64)"new!", 4) != 4) return 2;
    i64 rmap_new = sys6(
        SYS_mmap,
        rmap_old + 4096,
        4096,
        PROT_READ | PROT_WRITE,
        MAP_SHARED | MAP_FIXED,
        rfd2,
        4096
    );
    sys1(SYS_close, rfd2);
    if (rmap_new != rmap_old + 4096) return 2;
    volatile u8 *ro = (volatile u8 *)rmap_old;
    volatile u8 *rnew = (volatile u8 *)rmap_new;
    int recreate_ok = ro[0] == 'o' && ro[3] == '!' && rnew[0] == 0;

    int c2p[2];
    int p2c[2];
    if (sys2(SYS_pipe2, (i64)c2p, 0) != 0) return 2;
    if (sys2(SYS_pipe2, (i64)p2c, 0) != 0) return 2;

    i64 pid = raw_fork();
    if (pid == 0) {
        char ready = 'r';
        sys3(SYS_write, c2p[1], (i64)&ready, 1);
        char go = 0;
        sys3(SYS_read, p2c[0], (i64)&go, 1);
        fm[1] = 'B';
        am[4096] = 'R';
        am[4097] = 'S';
        fm[2] = 'C';
        gm[2] = 'I';
        raw_exit_group(0);
    }
    if (pid < 0) return 2;
    char ready = 0;
    if (sys3(SYS_read, c2p[0], (i64)&ready, 1) != 1 || ready != 'r') return 2;

    puts("stage=start\n");
    volatile u64 acc = 1;
    for (volatile u64 i = 0; i < 50000; i++) {
        acc = acc * 33u + i + 7u;
    }
    char go = 'g';
    sys3(SYS_write, p2c[1], (i64)&go, 1);
    int status = 0;
    i64 waited = raw_wait4(pid, &status);

    u8 buf[16];
    i64 rn = read_fd_at_start(fd, buf, 8);
    int ok = waited == pid && status == 0 && recreate_ok && fm[0] == 'A' &&
             fm[1] == 'B' && fm[2] == 'C' && am[0] == 'Q' &&
             am[4096] == 'R' && am[4097] == 'S' && gm[0] == 'G' &&
             gm[1] == 'H' && gm[2] == 'I' && rn == 8 && buf[0] == 'A' &&
             buf[1] == 'B' && buf[2] == 'C';
    check_flag("staged_shared", ok);
    puts("stage=end\n");
    puts("acc=");
    put_u64((u64)acc);
    puts("\n");
    sys1(SYS_close, fd);
    return ok ? 0 : 1;
}

DINOE_ENTRY {
    u64 argc = initial_sp[0];
    const char *const *argv = (const char *const *)(initial_sp + 1);
    const char *mode = argc > 1 ? argv[1] : "check";
    if (streq(mode, "staged")) return test_staged();
    int rc = test_default();
    puts("done=");
    put_u64(rc == 0 ? 1 : 0);
    puts("\n");
    return rc;
}
