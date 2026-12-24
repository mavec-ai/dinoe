// End-to-end M3e guest fixture: synthetic /proc and character devices.
// Modes: default check, staged (snapshot split), exec-script, show-meta.
// SPDX-License-Identifier: Apache-2.0
#include "common.h"

#define SYS_getcwd 17
#define SYS_fcntl 25
#define SYS_mknodat 33
#define SYS_mkdirat 34
#define SYS_unlinkat 35
#define SYS_symlinkat 36
#define SYS_linkat 37
#define SYS_renameat 38
#define SYS_ftruncate 46
#define SYS_chdir 49
#define SYS_getdents64 61
#define SYS_newfstatat 79
#define SYS_fstat 80
#define SYS_readlinkat 78
#define SYS_execve 221

#define O_DIRECTORY 040000
#define O_NOFOLLOW 0100000
#define O_NONBLOCK 04000
#define MAP_FIXED 0x10

#define AT_SYMLINK_NOFOLLOW 0x100

#define S_IFMT 0170000
#define S_IFCHR 0020000
#define S_IFDIR 0040000
#define S_IFREG 0100000
#define S_IFIFO 0010000
#define S_IFLNK 0120000

#define EPERM 1
#define ENOENT 2
#define EBADF 9
#define EACCES 13
#define EFAULT 14
#define EEXIST 17
#define EXDEV 18
#define ENODEV 19
#define ENOTDIR 20
#define EISDIR 21
#define EINVAL 22
#define ENOSPC 28
#define ELOOP 40
#define ENOSYS 38
#define EOPNOTSUPP 95
#define ENXIO 6

struct statbuf {
    u8 raw[128];
};

static u32 rd_u32(const u8 *p) {
    return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
}

static u64 rd_u64(const u8 *p) {
    u64 v = 0;
    for (int i = 7; i >= 0; i--) v = (v << 8) | p[i];
    return v;
}

static int stat_path(const char *path, u32 flags, struct statbuf *st) {
    memset_local(st->raw, 0, sizeof(st->raw));
    return (int)sys4(SYS_newfstatat, AT_FDCWD, (i64)path, (i64)st->raw, (i64)flags);
}

static int fstat_fd(i64 fd, struct statbuf *st) {
    memset_local(st->raw, 0, sizeof(st->raw));
    return (int)sys2(SYS_fstat, fd, (i64)st->raw);
}

static u32 st_mode(const struct statbuf *st) { return rd_u32(st->raw + 16); }
static u64 st_rdev(const struct statbuf *st) { return rd_u64(st->raw + 32); }
static u64 st_size(const struct statbuf *st) { return rd_u64(st->raw + 48); }

static i64 open2(const char *path, u32 flags) {
    return sys4(SYS_openat, AT_FDCWD, (i64)path, (i64)flags, 0);
}

static i64 open_mode(const char *path, u32 flags, u32 mode) {
    return sys4(SYS_openat, AT_FDCWD, (i64)path, (i64)flags, (i64)mode);
}

static i64 read_path(const char *path, u8 *buf, u64 cap) {
    i64 fd = open2(path, O_RDONLY);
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

static i64 readlink_path(const char *path, char *buf, u64 cap) {
    i64 n = sys4(SYS_readlinkat, AT_FDCWD, (i64)path, (i64)buf, (i64)(cap - 1));
    if (n < 0) return n;
    buf[n] = 0;
    return n;
}

static u64 cstr_len(const char *s) {
    u64 n = 0;
    while (s[n] != 0) n++;
    return n;
}

static int bytes_contains(const u8 *hay, u64 hlen, const char *needle) {
    u64 nlen = cstr_len(needle);
    if (nlen == 0) return 1;
    if (hlen < nlen) return 0;
    for (u64 i = 0; i + nlen <= hlen; i++) {
        u64 j = 0;
        while (j < nlen && hay[i + j] == (u8)needle[j]) j++;
        if (j == nlen) return 1;
    }
    return 0;
}

static int str_equals(const char *a, const char *b) {
    while (*a && *b) {
        if (*a != *b) return 0;
        a++;
        b++;
    }
    return *a == *b;
}

static int str_ends_with(const char *s, const char *suffix) {
    u64 sl = cstr_len(s), su = cstr_len(suffix);
    if (sl < su) return 0;
    return str_equals(s + (sl - su), suffix);
}

static void append_u32(char *dst, u64 *len, u32 v) {
    char tmp[16];
    int n = 0;
    if (v == 0) tmp[n++] = '0';
    while (v > 0) {
        tmp[n++] = (char)('0' + (v % 10));
        v /= 10;
    }
    for (int i = n - 1; i >= 0; i--) dst[(*len)++] = tmp[i];
    dst[*len] = 0;
}

static void make_fd_path(char *out, const char *prefix, u64 fd) {
    u64 n = 0;
    while (prefix[n]) { out[n] = prefix[n]; n++; }
    out[n] = 0;
    append_u32(out, &n, (u32)fd);
}

static int fail_count;
static void check_flag(const char *name, int ok) {
    puts(name);
    puts("=");
    puts(ok ? "1\n" : "0\n");
    if (!ok) fail_count++;
}

static int count_space_tokens(const u8 *data, u64 len) {
    int count = 0;
    int in_token = 0;
    for (u64 i = 0; i < len; i++) {
        u8 c = data[i];
        int sep = (c == ' ' || c == '\t' || c == '\n' || c == '\r');
        if (!sep && !in_token) {
            count++;
            in_token = 1;
        } else if (sep) {
            in_token = 0;
        }
    }
    return count;
}

static void print_bytes_line(const char *key, const u8 *data, u64 len) {
    puts(key);
    puts("=");
    for (u64 i = 0; i < len; i++) {
        u8 c = data[i];
        if (c == 0) {
            puts("\\0");
        } else if (c >= 32 && c < 127) {
            write_fd(1, &c, 1);
        } else {
            puts("?");
        }
    }
    puts("\n");
}

static const char *const *g_argv;
static int g_argc;

static void test_devices(void) {
    struct statbuf st;
    int ok = stat_path("/dev/null", 0, &st) == 0;
    check_flag("dev_null_stat", ok && (st_mode(&st) & S_IFMT) == S_IFCHR &&
                                  (st_mode(&st) & 07777) == 0666 &&
                                  st_rdev(&st) == 0x103 && st_size(&st) == 0);
    ok = stat_path("/dev/zero", 0, &st) == 0;
    check_flag("dev_zero_stat", ok && (st_mode(&st) & S_IFMT) == S_IFCHR &&
                                    st_rdev(&st) == 0x105);
    ok = stat_path("/dev/full", 0, &st) == 0;
    check_flag("dev_full_stat", ok && st_rdev(&st) == 0x107);
    ok = stat_path("/dev/random", 0, &st) == 0;
    check_flag("dev_random_stat", ok && st_rdev(&st) == 0x108);
    ok = stat_path("/dev/urandom", 0, &st) == 0;
    check_flag("dev_urandom_stat", ok && st_rdev(&st) == 0x109);
    ok = stat_path("/dev/tty", 0, &st) == 0;
    check_flag("dev_tty_stat", ok && st_rdev(&st) == 0x500);

    // /dev/null semantics.
    i64 fd = open2("/dev/null", O_RDWR);
    u8 buf[16];
    memset_local(buf, 0xaa, sizeof(buf));
    i64 r0 = sys3(SYS_read, fd, (i64)buf, 4);
    i64 w0 = sys3(SYS_write, fd, (i64)"abc", 3);
    i64 wbad = sys3(SYS_write, fd, 8, 4);
    i64 rbad = sys3(SYS_read, fd, 8, 4);
    i64 l0 = sys3(SYS_lseek, fd, 5, 0);
    i64 ft0 = sys2(SYS_ftruncate, fd, 3);
    i64 mm0 = sys6(SYS_mmap, 0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
    ok = fd >= 0 && r0 == 0 && buf[0] == 0xaa && w0 == 3 && wbad == 4 && rbad == 0 &&
         l0 == 0 && ft0 == -EINVAL && mm0 == -ENODEV;
    check_flag("dev_null_io", ok);
    i64 dirf = open2("/dev/null", O_RDONLY | O_DIRECTORY);
    i64 exclf = open_mode("/dev/null", O_RDWR | O_CREAT | O_EXCL, 0600);
    i64 trf = open2("/dev/null", O_RDONLY | O_TRUNC);
    check_flag("dev_null_open_flags", dirf == -ENOTDIR && exclf == -EEXIST && trf >= 0);
    if (trf >= 0) sys1(SYS_close, trf);
    i64 wronly = open2("/dev/null", O_WRONLY);
    i64 ronl = sys3(SYS_read, wronly, (i64)buf, 1);
    i64 rdonly = open2("/dev/null", O_RDONLY);
    i64 wonl = sys3(SYS_write, rdonly, (i64)"x", 1);
    check_flag("dev_null_access", wronly >= 0 && ronl == -EBADF && rdonly >= 0 && wonl == -EBADF);
    if (wronly >= 0) sys1(SYS_close, wronly);
    if (rdonly >= 0) sys1(SYS_close, rdonly);
    if (fd >= 0) sys1(SYS_close, fd);

    // /dev/zero semantics and mmap.
    fd = open2("/dev/zero", O_RDWR);
    memset_local(buf, 0xaa, sizeof(buf));
    i64 zr = sys3(SYS_read, fd, (i64)buf, 4);
    i64 zbad = sys3(SYS_read, fd, 8, 4);
    i64 zwbad = sys3(SYS_write, fd, 8, 4);
    i64 zls = sys3(SYS_lseek, fd, 0, 2);
    i64 zmm = sys6(SYS_mmap, 0, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
    ok = zr == 4 && buf[0] == 0 && buf[1] == 0 && buf[2] == 0 && buf[3] == 0 &&
         zbad == -EFAULT && zwbad == 4 && zls == 0 && zmm > 0;
    if (zmm > 0) {
        u8 *z = (u8 *)zmm;
        ok = ok && z[0] == 0 && z[4095] == 0 && z[4096] == 0 && z[8191] == 0;
        z[0] = 0x5a;
        ok = ok && z[0] == 0x5a;
        sys2(SYS_munmap, zmm, 8192);
    }
    check_flag("dev_zero_io", ok);
    if (fd >= 0) sys1(SYS_close, fd);

    // /dev/full semantics.
    fd = open2("/dev/full", O_RDWR);
    memset_local(buf, 0xaa, sizeof(buf));
    i64 fr = sys3(SYS_read, fd, (i64)buf, 4);
    i64 fbad = sys3(SYS_read, fd, 8, 4);
    i64 fw = sys3(SYS_write, fd, (i64)"x", 1);
    i64 fw0 = sys3(SYS_write, fd, (i64)"", 0);
    i64 fwbad = sys3(SYS_write, fd, 8, 4);
    i64 fmm = sys6(SYS_mmap, 0, 4096, PROT_READ, MAP_PRIVATE, fd, 0);
    check_flag("dev_full_io", fr == 4 && buf[3] == 0 && fbad == -EFAULT && fw == -ENOSPC &&
                                fw0 == -ENOSPC && fwbad == -ENOSPC && fmm == -ENODEV);
    if (fd >= 0) sys1(SYS_close, fd);

    // /dev/random and /dev/urandom read/write validation.
    fd = open2("/dev/urandom", O_RDWR);
    u8 rb[8];
    memset_local(rb, 0, sizeof(rb));
    i64 ur = sys3(SYS_read, fd, (i64)rb, 8);
    i64 ubad = sys3(SYS_read, fd, 8, 4);
    i64 uwbad = sys3(SYS_write, fd, 8, 4);
    i64 uw0 = sys3(SYS_write, fd, 0, 0);
    check_flag("dev_urandom_io", ur == 8 && ubad == -EFAULT && uwbad == -EFAULT && uw0 == 0);
    if (fd >= 0) sys1(SYS_close, fd);
    fd = open2("/dev/random", O_RDONLY);
    i64 rr = sys3(SYS_read, fd, (i64)rb, 4);
    check_flag("dev_random_io", rr == 4);
    if (fd >= 0) sys1(SYS_close, fd);
    i64 ttyf = open2("/dev/tty", O_RDWR);
    check_flag("dev_tty_open", ttyf == -ENXIO);

    // Deterministic entropy stream shared with getrandom (printed for tests).
    u8 g1[4], g2[4];
    sys3(SYS_getrandom, (i64)g1, 4, 0);
    i64 uf = open2("/dev/urandom", O_RDONLY);
    sys3(SYS_read, uf, (i64)g2, 4);
    if (uf >= 0) sys1(SYS_close, uf);
    puts("rng=");
    put_hex(rd_u32(g1));
    puts(":");
    put_hex(rd_u32(g2));
    puts("\n");

    // /dev/fd symlink and proc fd links.
    char link[128];
    i64 ln = readlink_path("/dev/fd", link, sizeof(link));
    check_flag("dev_fd_link", ln > 0 && str_equals(link, "/proc/self/fd"));
    i64 nullfd = open2("/dev/null", O_RDONLY);
    char pfd[64];
    make_fd_path(pfd, "/proc/self/fd/", (u64)nullfd);
    ln = readlink_path(pfd, link, sizeof(link));
    check_flag("proc_fd_link_dev", ln > 0 && str_equals(link, "/dev/null"));
    i64 f0 = open2("/dev/fd/1", O_WRONLY);
    check_flag("dev_fd_open", f0 >= 0);
    if (f0 >= 0) sys1(SYS_close, f0);
    if (nullfd >= 0) sys1(SYS_close, nullfd);

    // Reopening a regular file through /proc/self/fd starts at offset zero.
    i64 rf = open_mode("/tmp/reg", O_RDWR | O_CREAT | O_TRUNC, 0644);
    sys3(SYS_write, rf, (i64)"abcdef", 6);
    sys3(SYS_lseek, rf, 2, 0);
    make_fd_path(pfd, "/proc/self/fd/", (u64)rf);
    i64 rg = open2(pfd, O_RDONLY);
    memset_local(buf, 0, sizeof(buf));
    i64 rn = sys3(SYS_read, rg, (i64)buf, 4);
    check_flag("proc_fd_regular_open", rn == 4 && buf[0] == 'a' && buf[1] == 'b' &&
                                        buf[2] == 'c' && buf[3] == 'd');
    if (rg >= 0) sys1(SYS_close, rg);
    if (rf >= 0) sys1(SYS_close, rf);
}

static void test_proc(void) {
    struct statbuf st;
    u8 buf[4096];
    char link[256];

    int ok = stat_path("/proc/version", 0, &st) == 0;
    check_flag("proc_version_stat", ok && st_mode(&st) == (S_IFREG | 0444) && st_size(&st) == 0);
    ok = stat_path("/proc/self/status", 0, &st) == 0;
    check_flag("proc_status_stat", ok && st_mode(&st) == (S_IFREG | 0444));
    ok = stat_path("/proc/self/comm", 0, &st) == 0;
    check_flag("proc_comm_stat", ok && st_mode(&st) == (S_IFREG | 0644));
    ok = stat_path("/proc/self/environ", 0, &st) == 0;
    check_flag("proc_environ_stat", ok && st_mode(&st) == (S_IFREG | 0400));
    ok = stat_path("/proc/self", AT_SYMLINK_NOFOLLOW, &st) == 0;
    check_flag("proc_self_lstat", ok && st_mode(&st) == (S_IFLNK | 0777));
    ok = stat_path("/proc/self", 0, &st) == 0;
    check_flag("proc_self_follow_stat", ok && st_mode(&st) == (S_IFDIR | 0555));
    ok = stat_path("/proc/self/fd", 0, &st) == 0;
    check_flag("proc_fd_stat", ok && st_mode(&st) == (S_IFDIR | 0500));

    i64 n = read_path("/proc/version", buf, sizeof(buf));
    check_flag("proc_version_read", n > 0 && bytes_contains(buf, (u64)n, "Linux version "));

    i64 fd = open2("/proc/version", O_RDONLY);
    i64 end = sys3(SYS_lseek, fd, 0, 2);
    i64 s5 = sys3(SYS_lseek, fd, 6, 0);
    u8 tmp[16];
    memset_local(tmp, 0, sizeof(tmp));
    i64 r7 = sys3(SYS_read, fd, (i64)tmp, 7);
    i64 ftr = sys2(SYS_ftruncate, fd, 1);
    i64 mm = sys6(SYS_mmap, 0, 4096, PROT_READ, MAP_PRIVATE, fd, 0);
    i64 wr = sys3(SYS_write, fd, (i64)"x", 1);
    check_flag("proc_file_io", fd >= 0 && end == -EINVAL && s5 == 6 && r7 == 7 &&
                                tmp[0] == 'v' && tmp[6] == 'n' && ftr == -EINVAL &&
                                mm == -ENODEV && wr == -EBADF);
    if (fd >= 0) sys1(SYS_close, fd);

    i64 wf = open2("/proc/version", O_WRONLY);
    i64 rwf = open2("/proc/version", O_RDWR);
    i64 tf = open2("/proc/version", O_RDONLY | O_TRUNC);
    i64 df = open2("/proc/version", O_RDONLY | O_DIRECTORY);
    check_flag("proc_open_errors", wf == -EACCES && rwf == -EACCES && tf == -EACCES &&
                                     df == -ENOTDIR);
    i64 cf = open_mode("/proc/new", O_RDONLY | O_CREAT, 0600);
    check_flag("proc_create_error", cf == -ENOENT);

    // Read-only proc mutations.
    i64 un = sys3(SYS_unlinkat, AT_FDCWD, (i64)"/proc/version", 0);
    i64 mk = sys3(SYS_mkdirat, AT_FDCWD, (i64)"/proc/newdir", 0755);
    i64 mn = sys4(SYS_mknodat, AT_FDCWD, (i64)"/proc/custom", S_IFCHR | 0666, 0x103);
    i64 lk = sys6(SYS_linkat, AT_FDCWD, (i64)"/proc/version", AT_FDCWD, (i64)"/tmp/pv", 0, 0);
    i64 rn = sys4(SYS_renameat, AT_FDCWD, (i64)"/proc/version", AT_FDCWD, (i64)"/tmp/pv");
    check_flag("proc_mutations_denied", un == -EACCES && mk == -EACCES && mn == -EACCES &&
                                            lk == -EXDEV && rn == -EXDEV);

    // Magic links.
    i64 ln = readlink_path("/proc/self", link, sizeof(link));
    char pidbuf[16];
    u64 pn = 0;
    append_u32(pidbuf, &pn, (u32)sys1(SYS_getpid, 0));
    check_flag("proc_self_link", ln > 0 && str_equals(link, pidbuf));
    ln = readlink_path("/proc/thread-self", link, sizeof(link));
    check_flag("proc_thread_self_link", ln > 0 && str_ends_with(link, "/task/1"));
    ln = readlink_path("/proc/self/cwd", link, sizeof(link));
    check_flag("proc_cwd_link", ln > 0 && str_equals(link, "/"));
    ln = readlink_path("/proc/self/root", link, sizeof(link));
    check_flag("proc_root_link", ln > 0 && str_equals(link, "/"));
    ln = readlink_path("/proc/mounts", link, sizeof(link));
    check_flag("proc_mounts_link", ln > 0 && str_equals(link, "self/mounts"));
    ln = readlink_path("/proc/self/exe", link, sizeof(link));
    check_flag("proc_exe_link", ln > 0 && link[0] == '/');
    puts("exe=");
    puts(link);
    puts("\n");
    ln = readlink_path("/proc/self/fd/1", link, sizeof(link));
    check_flag("proc_fd1_link", ln > 0 && starts_with(link, "pipe:["));
    puts("fd1=");
    puts(link);
    puts("\n");

    // cmdline/comm/status/stat/statm/maps/limits/mounts.
    n = read_path("/proc/self/cmdline", buf, sizeof(buf));
    check_flag("proc_cmdline", n > 0 && buf[n - 1] == 0);
    n = read_path("/proc/self/comm", buf, sizeof(buf));
    check_flag("proc_comm", n > 1 && buf[n - 1] == '\n');
    puts("comm=");
    write_fd(1, buf, (u64)(n > 0 ? n - 1 : 0));
    puts("\n");
    n = read_path("/proc/self/status", buf, sizeof(buf));
    check_flag("proc_status", n > 0 && bytes_contains(buf, (u64)n, "Name:\t") &&
                                  bytes_contains(buf, (u64)n, "Tgid:\t") &&
                                  bytes_contains(buf, (u64)n, "Umask:\t0022") &&
                                  bytes_contains(buf, (u64)n, "Threads:\t1") &&
                                  bytes_contains(buf, (u64)n, "VmSize:"));
    n = read_path("/proc/self/stat", buf, sizeof(buf));
    int fields = count_space_tokens(buf, (u64)(n > 0 ? n : 0));
    check_flag("proc_stat", n > 0 && fields == 52 &&
                                 bytes_contains(buf, (u64)n, " R "));
    if (n > 0) {
        puts("stat_fields=");
        put_u64((u64)fields);
        puts("\n");
    }
    n = read_path("/proc/self/statm", buf, sizeof(buf));
    check_flag("proc_statm", n > 0 && bytes_contains(buf, (u64)n, " "));

    // maps reflects mmap/mprotect/munmap and labels stack/heap.
    n = read_path("/proc/self/maps", buf, sizeof(buf));
    int has_stack = n > 0 && bytes_contains(buf, (u64)n, "[stack]");
    int before_lines = n > 0 ? count_space_tokens(buf, (u64)n) : 0;
    i64 ma = sys6(SYS_mmap, 0, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    n = read_path("/proc/self/maps", buf, sizeof(buf));
    int after_lines = n > 0 ? count_space_tokens(buf, (u64)n) : 0;
    int has_rw = n > 0 && bytes_contains(buf, (u64)n, "rw-p");
    i64 mp = sys3(SYS_mprotect, ma, 4096, PROT_READ);
    n = read_path("/proc/self/maps", buf, sizeof(buf));
    int has_ro = n > 0 && bytes_contains(buf, (u64)n, "r--p");
    sys2(SYS_munmap, ma, 8192);
    check_flag("proc_maps", has_stack && after_lines > before_lines && has_rw && has_ro && mp == 0);

    n = read_path("/proc/self/limits", buf, sizeof(buf));
    check_flag("proc_limits", n > 0 && bytes_contains(buf, (u64)n, "Limit") &&
                                 bytes_contains(buf, (u64)n, "Max open files"));
    n = read_path("/proc/self/mounts", buf, sizeof(buf));
    check_flag("proc_mounts", n > 0 && bytes_contains(buf, (u64)n, "dinoefs / dinoefs"));
    n = read_path("/proc/self/mountinfo", buf, sizeof(buf));
    check_flag("proc_mountinfo", n > 0 && bytes_contains(buf, (u64)n, "1 0 0:1 / /"));
    n = read_path("/proc/self/cgroup", buf, sizeof(buf));
    check_flag("proc_cgroup", n == 5 && buf[0] == '0' && buf[1] == ':' && buf[2] == ':' &&
                                  buf[3] == '/' && buf[4] == '\n');
    n = read_path("/proc/uptime", buf, sizeof(buf));
    check_flag("proc_uptime", n > 0 && bytes_contains(buf, (u64)n, ".") &&
                                 bytes_contains(buf, (u64)n, " "));
    n = read_path("/proc/loadavg", buf, sizeof(buf));
    check_flag("proc_loadavg", n > 0 && bytes_contains(buf, (u64)n, "/"));
    n = read_path("/proc/sys/kernel/osrelease", buf, sizeof(buf));
    check_flag("proc_sys_osrelease", n > 0 && bytes_contains(buf, (u64)n, "6.6.0-dinoe"));

    // Directory listings: /proc and /proc/self/fd.
    i64 pfd = open2("/proc", O_RDONLY | O_DIRECTORY);
    int proc_seen_self = 0, proc_seen_version = 0, proc_seen_stat = 0, proc_seen_pid = 0;
    if (pfd >= 0) {
        u8 dbuf[2048];
        for (;;) {
            i64 dn = sys3(SYS_getdents64, pfd, (i64)dbuf, sizeof(dbuf));
            if (dn <= 0) break;
            i64 pos = 0;
            while (pos < dn) {
                u64 ino = rd_u64(dbuf + pos);
                (void)ino;
                u16 reclen = (u16)(dbuf[pos + 16] | ((u16)dbuf[pos + 17] << 8));
                const char *name = (const char *)(dbuf + pos + 19);
                if (str_equals(name, "self")) proc_seen_self = 1;
                if (str_equals(name, "version")) proc_seen_version = 1;
                if (str_equals(name, "stat")) proc_seen_stat = 1;
                if (str_equals(name, pidbuf)) proc_seen_pid = 1;
                if (reclen == 0) break;
                pos += reclen;
            }
        }
        sys1(SYS_close, pfd);
    }
    check_flag("proc_getdents_root", proc_seen_self && proc_seen_version && proc_seen_stat &&
                                       proc_seen_pid);

    i64 ffd = open2("/proc/self/fd", O_RDONLY | O_DIRECTORY);
    int fd_seen_0 = 0, fd_seen_1 = 0, fd_seen_all_symlink = 1, fd_numeric_count = 0;
    if (ffd >= 0) {
        u8 dbuf[2048];
        for (;;) {
            i64 dn = sys3(SYS_getdents64, ffd, (i64)dbuf, sizeof(dbuf));
            if (dn <= 0) break;
            i64 pos = 0;
            while (pos < dn) {
                u8 type = dbuf[pos + 18];
                u16 reclen = (u16)(dbuf[pos + 16] | ((u16)dbuf[pos + 17] << 8));
                const char *name = (const char *)(dbuf + pos + 19);
                int is_dot = str_equals(name, ".") || str_equals(name, "..");
                if (!is_dot) {
                    if (str_equals(name, "0")) fd_seen_0 = 1;
                    if (str_equals(name, "1")) fd_seen_1 = 1;
                    if (name[0] >= '0' && name[0] <= '9') {
                        fd_numeric_count++;
                        if (type != 10) fd_seen_all_symlink = 0;
                    }
                }
                if (reclen == 0) break;
                pos += reclen;
            }
        }
        sys1(SYS_close, ffd);
    }
    check_flag("proc_getdents_fd", fd_seen_0 && fd_seen_1 && fd_seen_all_symlink &&
                                     fd_numeric_count >= 3);

    // chdir into /proc/self/fd and getcwd resolves self.
    i64 cd = sys1(SYS_chdir, (i64)"/proc/self/fd");
    char cwd[256];
    memset_local(cwd, 0, sizeof(cwd));
    i64 cw = sys2(SYS_getcwd, (i64)cwd, sizeof(cwd));
    int cwd_ok = cd == 0 && cw > 0 && starts_with(cwd, "/proc/") && str_ends_with(cwd, "/fd");
    sys1(SYS_chdir, (i64)"/");
    check_flag("proc_chdir_fd", cwd_ok);

    // mknodat behavior (root vs unprivileged).
    i64 regnode = sys4(SYS_mknodat, AT_FDCWD, (i64)"/tmp/regnode", S_IFREG | 0640, 0);
    ok = stat_path("/tmp/regnode", 0, &st) == 0;
    int reg_ok = regnode == 0 && ok && st_mode(&st) == (S_IFREG | 0640);
    i64 fifo = sys4(SYS_mknodat, AT_FDCWD, (i64)"/tmp/fifo", S_IFIFO | 0644, 0);
    check_flag("mknod_regular_and_unsupported", reg_ok && fifo == -EOPNOTSUPP);
    if (sys1(SYS_geteuid, 0) == 0) {
        i64 cd2 = sys4(SYS_mknodat, AT_FDCWD, (i64)"/dev/custom", S_IFCHR | 0666, 0x103);
        struct statbuf cst;
        int cs = stat_path("/dev/custom", 0, &cst) == 0;
        i64 ofd = open2("/dev/custom", O_RDWR);
        i64 cr = sys3(SYS_read, ofd, (i64)buf, 4);
        if (ofd >= 0) sys1(SYS_close, ofd);
        i64 unk = sys4(SYS_mknodat, AT_FDCWD, (i64)"/dev/unknown", S_IFCHR | 0666, 0x00ff);
        i64 ufd = open2("/dev/unknown", O_RDONLY);
        check_flag("mknod_root_char", cd2 == 0 && cs &&
                                        st_rdev(&cst) == 0x103 && ofd >= 0 && cr == 0 &&
                                        unk == 0 && ufd == -ENXIO);
    } else {
        i64 cden = sys4(SYS_mknodat, AT_FDCWD, (i64)"/tmp/custom", S_IFCHR | 0666, 0x103);
        check_flag("mknod_unprivileged", cden == -EPERM);
    }
    sys3(SYS_unlinkat, AT_FDCWD, (i64)"/tmp/regnode", 0);
}

static void show_meta(void) {
    char link[256];
    i64 n = readlink_path("/proc/self/exe", link, sizeof(link));
    puts("exe=");
    if (n >= 0) puts(link);
    puts("\n");
    u8 buf[512];
    n = read_path("/proc/self/cmdline", buf, sizeof(buf));
    print_bytes_line("cmdline", buf, (u64)(n > 0 ? n : 0));
    n = read_path("/proc/self/comm", buf, sizeof(buf));
    if (n > 0 && buf[n - 1] == '\n') n--;
    print_bytes_line("comm", buf, (u64)(n > 0 ? n : 0));
    n = read_path("/proc/self/status", buf, sizeof(buf));
    int has_name = n > 0 && bytes_contains(buf, (u64)n, "Name:\t");
    check_flag("show_status", has_name);
}

static void run_staged(void) {
    puts("stage=start\n");
    i64 fd = open2("/proc/self/cmdline", O_RDONLY);
    u8 first[2];
    i64 n1 = sys3(SYS_read, fd, (i64)first, 2);
    i64 ma = sys6(SYS_mmap, 0, 4096, PROT_READ | PROT_WRITE,
                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (ma > 0) {
        u8 *p = (u8 *)ma;
        p[0] = 0x5a;
        p[4095] = 0xa5;
    }
    volatile u64 acc = 1;
    for (volatile u64 i = 0; i < 100000; i++) {
        acc = acc * 33u + i + 7u;
    }
    u8 rest[128];
    i64 n2 = sys3(SYS_read, fd, (i64)rest, sizeof(rest));
    if (fd >= 0) sys1(SYS_close, fd);
    int mmap_ok = ma > 0 && ((u8 *)ma)[0] == 0x5a && ((u8 *)ma)[4095] == 0xa5;
    if (ma > 0) sys2(SYS_munmap, ma, 4096);
    i64 nf = open2("/dev/null", O_WRONLY);
    i64 nw = sys3(SYS_write, nf, (i64)"x", 1);
    if (nf >= 0) sys1(SYS_close, nf);
    u8 maps[4096];
    i64 mn = read_path("/proc/self/maps", maps, sizeof(maps));
    int stack_ok = mn > 0 && bytes_contains(maps, (u64)mn, "[stack]");
    check_flag("staged_state", n1 == 2 && n2 > 0 && mmap_ok && nw == 1 && stack_ok);
    puts("stage=end\n");
    puts("acc=");
    put_u64((u64)acc);
    puts("\n");
}

static void do_exec_script(void) {
    char *argv[3];
    argv[0] = (char *)"script-arg0";
    argv[1] = (char *)"arg-one";
    argv[2] = 0;
    char *envp[2];
    envp[0] = (char *)"K=V";
    envp[1] = 0;
    sys3(SYS_execve, (i64)"/bin/script", (i64)argv, (i64)envp);
    puts("exec_failed\n");
}

DINOE_ENTRY {
    u64 argc = initial_sp[0];
    g_argc = (int)argc;
    g_argv = (const char *const *)(initial_sp + 1);
    const char *mode = argc > 1 ? g_argv[1] : "check";
    if (str_equals(mode, "staged")) {
        run_staged();
        return 0;
    }
    if (str_equals(mode, "exec-script")) {
        do_exec_script();
        return 9;
    }
    if (starts_with(mode, "show-meta")) {
        show_meta();
        return 0;
    }
    if (str_equals(mode, "check-extra")) {
        const char *path = argc > 2 ? g_argv[2] : "/extra/null";
        i64 fd = open2(path, O_RDONLY);
        struct statbuf st;
        int ok = fd >= 0 && stat_path(path, 0, &st) == 0 &&
                 (st_mode(&st) & S_IFMT) == S_IFCHR;
        u8 tmp[4];
        i64 r = -1;
        if (fd >= 0) {
            r = sys3(SYS_read, fd, (i64)tmp, sizeof(tmp));
            sys1(SYS_close, fd);
        }
        check_flag("extra_device", ok && r == 0);
        return fail_count == 0 ? 0 : 1;
    }
    test_devices();
    test_proc();
    puts("done=");
    puts(fail_count == 0 ? "1\n" : "0\n");
    return fail_count == 0 ? 0 : 1;
}
