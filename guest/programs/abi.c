#include "common.h"

struct utsname_local {
    char sysname[65];
    char nodename[65];
    char release[65];
    char version[65];
    char machine[65];
    char domainname[65];
};

static void line_u64(const char *key, i64 value) {
    puts(key);
    put_i64(value);
    puts("\n");
}

static void put_hex_bytes(const u8 *p, u64 n) {
    static const char digits[] = "0123456789abcdef";
    for (u64 i = 0; i < n; i++) {
        char pair[2];
        pair[0] = digits[p[i] >> 4];
        pair[1] = digits[p[i] & 0xf];
        write_fd(1, pair, 2);
    }
}

static void put_ts(const char *key, const struct timespec *ts) {
    puts(key);
    put_i64(ts->tv_sec);
    puts(".");
    u64 frac = (u64)ts->tv_nsec;
    // zero-padded 9 digits
    char buf[9];
    for (int i = 8; i >= 0; i--) {
        buf[i] = (char)('0' + (frac % 10));
        frac /= 10;
    }
    write_fd(1, buf, 9);
    puts("\n");
}

DINOE_ENTRY {
    u64 argc = initial_sp[0];
    char **argv = (char **)(initial_sp + 1);
    char **envp = argv + argc + 1;

    puts("argc=");
    put_u64(argc);
    puts("\n");
    for (u64 i = 0; i < argc; i++) {
        puts("argv");
        put_u64(i);
        puts("=");
        puts(argv[i]);
        puts("\n");
    }
    for (char **e = envp; *e != 0; e++) {
        if (starts_with(*e, "DINOE_")) {
            puts("env=");
            puts(*e);
            puts("\n");
        }
    }

    line_u64("pid=", sys1(SYS_getpid, 0));
    line_u64("ppid=", sys1(SYS_getppid, 0));
    line_u64("tid=", sys1(SYS_gettid, 0));
    line_u64("uid=", sys1(SYS_getuid, 0));
    line_u64("euid=", sys1(SYS_geteuid, 0));
    line_u64("gid=", sys1(SYS_getgid, 0));
    line_u64("egid=", sys1(SYS_getegid, 0));
    line_u64("tidaddr=", sys1(SYS_set_tid_address, 0));
    line_u64("robust=", sys2(SYS_set_robust_list, 0, 24));

    struct utsname_local uts;
    memset_local(&uts, 0, sizeof(uts));
    i64 ur = sys1(SYS_uname, (i64)&uts);
    puts("uname=");
    put_i64(ur);
    puts(" ");
    puts(uts.sysname);
    puts(" ");
    puts(uts.nodename);
    puts(" ");
    puts(uts.machine);
    puts("\n");

    // Preloaded file read.
    i64 fd = sys4(SYS_openat, AT_FDCWD, (i64)"/etc/motd", O_RDONLY, 0);
    char buf[128];
    memset_local(buf, 0, sizeof(buf));
    i64 n = sys3(SYS_read, fd, (i64)buf, 100);
    puts("motd=");
    puts(buf);
    sys1(SYS_close, fd);

    // Create, write, seek, read, append, close.
    fd = sys4(SYS_openat, AT_FDCWD, (i64)"/tmp/out.txt", O_CREAT | O_RDWR, 0644);
    sys3(SYS_write, fd, (i64)"file-data", 9);
    sys3(SYS_lseek, fd, 0, 0);
    memset_local(buf, 0, sizeof(buf));
    n = sys3(SYS_read, fd, (i64)buf, 100);
    puts("file=");
    put_i64(n);
    puts(":");
    puts(buf);
    puts("\n");
    sys1(SYS_close, fd);

    fd = sys4(SYS_openat, AT_FDCWD, (i64)"/tmp/out.txt", O_WRONLY | O_APPEND, 0);
    sys3(SYS_write, fd, (i64)"-app", 4);
    sys1(SYS_close, fd);
    fd = sys4(SYS_openat, AT_FDCWD, (i64)"/tmp/out.txt", O_RDONLY, 0);
    memset_local(buf, 0, sizeof(buf));
    n = sys3(SYS_read, fd, (i64)buf, 100);
    puts("appended=");
    put_i64(n);
    puts(":");
    puts(buf);
    puts("\n");
    sys1(SYS_close, fd);

    i64 dir_fd = sys4(SYS_openat, AT_FDCWD, (i64)"/etc", O_RDONLY, 0);
    line_u64("dir-open=", dir_fd >= 3);
    if (dir_fd >= 0) {
        sys1(SYS_close, dir_fd);
    }
    line_u64("missing-open=", sys4(SYS_openat, AT_FDCWD, (i64)"/nope", O_RDONLY, 0));

    // writev / readv.
    struct iovec wv[2];
    wv[0].iov_base = (void *)"vec-";
    wv[0].iov_len = 4;
    wv[1].iov_base = (void *)"ok\n";
    wv[1].iov_len = 3;
    line_u64("writev=", sys3(SYS_writev, 1, (i64)wv, 2));

    char a[4] = {'?', '?', 0, 0};
    char b[8] = {0, 0, 0, 0, 0, 0, 0, 0};
    struct iovec rv[2];
    rv[0].iov_base = a;
    rv[0].iov_len = 2;
    rv[1].iov_base = b;
    rv[1].iov_len = 3;
    i64 rn = sys3(SYS_readv, 0, (i64)rv, 2);
    puts("readv=");
    put_i64(rn);
    puts(" a=");
    puts(a);
    puts(" b=");
    puts(b);
    puts("\n");

    // Anonymous mmap, mprotect, W^X denial, munmap.
    i64 p = sys6(SYS_mmap, 0, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    puts("mmap=");
    if (p > 0) {
        u8 *m = (u8 *)p;
        m[0] = 'M';
        m[4095] = '1';
        m[4096] = '2';
        m[8191] = 'E';
        puts("ok:");
        write_fd(1, m, 1);
        write_fd(1, m + 4095, 1);
        write_fd(1, m + 4096, 1);
        write_fd(1, m + 8191, 1);
        puts("\n");
        puts("mprotect=");
        put_i64(sys3(SYS_mprotect, p, 8192, PROT_READ));
        puts("\n");
        puts("mprotect-wx=");
        put_i64(sys3(SYS_mprotect, p, 4096, PROT_WRITE | PROT_EXEC));
        puts("\n");
        puts("munmap=");
        put_i64(sys2(SYS_munmap, p, 8192));
        puts("\n");
    } else {
        put_i64(p);
        puts("\n");
    }
    line_u64("mmap-wx=", sys6(SYS_mmap, 0, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));

    // brk heap grow and shrink.
    i64 heap0 = sys1(SYS_brk, 0);
    i64 heap1 = sys1(SYS_brk, heap0 + 4096);
    u8 *heap = (u8 *)heap0;
    heap[0] = 'H';
    heap[4095] = 'P';
    puts("brk=");
    put_i64(heap1 == heap0 + 4096);
    puts(":");
    write_fd(1, heap, 1);
    write_fd(1, heap + 4095, 1);
    puts("\n");
    line_u64("brk-shrink=", sys1(SYS_brk, heap0));

    // Virtual clock and nanosleep.
    struct timespec ts;
    memset_local(&ts, 0, sizeof(ts));
    sys2(SYS_clock_gettime, CLOCK_MONOTONIC, (i64)&ts);
    put_ts("t0=", &ts);
    struct timespec req;
    req.tv_sec = 1;
    req.tv_nsec = 250000000;
    line_u64("sleep=", sys2(SYS_nanosleep, (i64)&req, 0));
    sys2(SYS_clock_gettime, CLOCK_MONOTONIC, (i64)&ts);
    put_ts("t1=", &ts);
    struct timespec res;
    memset_local(&res, 0, sizeof(res));
    line_u64("getres=", sys2(SYS_clock_getres, CLOCK_MONOTONIC, (i64)&res));
    line_u64("res-nsec=", res.tv_nsec);

    // Deterministic entropy stream.
    u8 rnd[16];
    memset_local(rnd, 0, sizeof(rnd));
    line_u64("getrandom=", sys3(SYS_getrandom, (i64)rnd, 16, 0));
    puts("rnd=");
    put_hex_bytes(rnd, 16);
    puts("\n");

    // Unknown syscalls return -ENOSYS and do not kill the sandbox.
    line_u64("enosys=", sys6(999, 0, 0, 0, 0, 0, 0));

    sys1(SYS_exit_group, 0);
    return 0;
}
