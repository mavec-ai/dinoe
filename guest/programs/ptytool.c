// PTY/devpts/termios fixture: `host` drives a host-attached tty on fd 0/1;
// `ptmx` exercises /dev/ptmx + /dev/pts/N, termios/winsize/ctty ioctls,
// canonical/raw I/O, echo and OPOST.
// SPDX-License-Identifier: Apache-2.0
#include "common.h"

#define SYS_ioctl 29
#define SYS_openat 56
#define SYS_close 57
#define SYS_read 63
#define SYS_write 64
#define SYS_rt_sigaction 134

#define AT_FDCWD (-100)
#define O_RDONLY 0
#define O_RDWR 2
#define O_NOCTTY 0400

#define TCGETS 0x5401
#define TCSETS 0x5402
#define TIOCSCTTY 0x540e
#define TIOCGPGRP 0x540f
#define TIOCSPGRP 0x5410
#define TIOCGWINSZ 0x5413
#define TIOCSWINSZ 0x5414
#define FIONREAD 0x541b
#define TIOCGSID 0x5429
#define TIOCGPTN 0x80045430
#define TIOCSPTLCK 0x40045431

#define ISIG 0x0001
#define ICANON 0x0002
#define ECHO 0x0008
#define OPOST 0x0001
#define ONLCR 0x0004

#define SIGINT 2
#define SIGWINCH 28
#define SA_RESTORER 0x04000000
#define EINTR 4

struct termios_local {
    u32 iflag;
    u32 oflag;
    u32 cflag;
    u32 lflag;
    u8 line;
    u8 cc[19];
};

struct winsize_local {
    u16 rows;
    u16 cols;
    u16 xpixel;
    u16 ypixel;
};

struct k_sigaction {
    u64 handler;
    u64 flags;
    u64 restorer;
    u64 mask;
};

extern void pty_restorer(void);
__asm__(".text\n"
        ".global pty_restorer\n"
        "pty_restorer:\n"
        "mov x8, #139\n"
        "svc #0\n");

static volatile i64 got_sigint;
static volatile i64 got_winch;

static void on_sigint(int sig) {
    (void)sig;
    got_sigint = 1;
}

static void on_winch(int sig) {
    (void)sig;
    got_winch = 1;
}

static i64 install_handler(i64 sig, void (*handler)(int)) {
    struct k_sigaction sa;
    sa.handler = (u64)handler;
    sa.flags = SA_RESTORER;
    sa.restorer = (u64)pty_restorer;
    sa.mask = 0;
    return sys4(SYS_rt_sigaction, sig, (i64)&sa, 0, 8);
}

static i64 open_path(const char *path, i64 flags) {
    return sys4(SYS_openat, AT_FDCWD, (i64)path, flags, 0);
}

static void report(const char *key, i64 value) {
    puts(key);
    put_i64(value);
    puts("\n");
}

static int host_mode(void) {
    struct termios_local term;
    struct winsize_local ws;
    memset_local(&term, 0, sizeof(term));
    memset_local(&ws, 0, sizeof(ws));
    i64 tc = sys3(SYS_ioctl, 0, TCGETS, (i64)&term);
    i64 gw = sys3(SYS_ioctl, 1, TIOCGWINSZ, (i64)&ws);
    puts("ready");
    if (tc == 0) puts(" tty=1");
    if (gw == 0) {
        puts(" rows=");
        put_u64(ws.rows);
        puts(" cols=");
        put_u64(ws.cols);
    }
    puts("\n");

    if (install_handler(SIGINT, on_sigint) != 0) {
        puts("sigint_install=err\n");
        return 2;
    }
    install_handler(SIGWINCH, on_winch);

    char line[256];
    for (;;) {
        puts("> ");
        i64 n = sys3(SYS_read, 0, (i64)line, sizeof(line));
        if (n == -EINTR) {
            if (got_sigint) {
                got_sigint = 0;
                puts("\nsigint\n");
            }
            if (got_winch) {
                got_winch = 0;
                if (sys3(SYS_ioctl, 0, TIOCGWINSZ, (i64)&ws) == 0) {
                    puts("winch rows=");
                    put_u64(ws.rows);
                    puts(" cols=");
                    put_u64(ws.cols);
                    puts("\n");
                }
            }
            continue;
        }
        if (n <= 0) break;
        i64 len = n;
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) len--;
        if (len == 4 && memcmp(line, "exit", 4) == 0) break;
        if (len == 7 && memcmp(line, "winsize", 7) == 0) {
            if (sys3(SYS_ioctl, 0, TIOCGWINSZ, (i64)&ws) == 0) {
                puts("winsize ");
                put_u64(ws.rows);
                puts(" ");
                put_u64(ws.cols);
                puts("\n");
            }
        } else {
            puts("line:");
            write_fd(1, line, (u64)len);
            puts("\n");
        }
    }
    sys1(SYS_exit_group, 0);
    return 0;
}

static i64 drain_master(i64 master, char *buf, i64 cap) {
    for (;;) {
        struct winsize_local ws;
        (void)ws;
        u32 pending = 0;
        if (sys3(SYS_ioctl, master, FIONREAD, (i64)&pending) != 0) return -1;
        if (pending == 0) return 0;
        i64 got = sys3(SYS_read, master, (i64)buf, cap);
        if (got <= 0) return got;
    }
}

static int ptmx_mode(void) {
    char path[32] = "/dev/pts/";
    i64 master = open_path("/dev/ptmx", O_RDWR);
    if (master < 0) {
        report("master=", master);
        return 1;
    }
    u32 num = 0;
    i64 gp = sys3(SYS_ioctl, master, TIOCGPTN, (i64)&num);
    i64 locked = 0;
    if (gp == 0 && num < 100) {
        path[9] = (char)('0' + (num / 10));
        path[10] = (char)('0' + (num % 10));
        path[11] = 0;
        if (num < 10) {
            path[9] = (char)('0' + num);
            path[10] = 0;
        }
        locked = open_path(path, O_RDWR | O_NOCTTY);
    }
    i32 zero = 0;
    i64 unlock = sys3(SYS_ioctl, master, TIOCSPTLCK, (i64)&zero);
    i64 slave = (gp == 0 && num < 100) ? open_path(path, O_RDWR | O_NOCTTY) : -1;

    struct termios_local term;
    memset_local(&term, 0, sizeof(term));
    i64 tc = sys3(SYS_ioctl, slave, TCGETS, (i64)&term);
    struct winsize_local ws;
    memset_local(&ws, 0, sizeof(ws));
    i64 gw0 = sys3(SYS_ioctl, slave, TIOCGWINSZ, (i64)&ws);
    ws.rows = 33;
    ws.cols = 101;
    i64 sw = sys3(SYS_ioctl, slave, TIOCSWINSZ, (i64)&ws);
    struct winsize_local ws2;
    memset_local(&ws2, 0, sizeof(ws2));
    i64 gw1 = sys3(SYS_ioctl, master, TIOCGWINSZ, (i64)&ws2);

    i64 sctty = sys3(SYS_ioctl, slave, TIOCSCTTY, 0);
    i32 pgrp = -1;
    i64 gpr = sys3(SYS_ioctl, slave, TIOCGPGRP, (i64)&pgrp);
    i32 want_pgrp = 1;
    i64 spr = sys3(SYS_ioctl, slave, TIOCSPGRP, (i64)&want_pgrp);
    i32 sid = -1;
    i64 gsid = sys3(SYS_ioctl, slave, TIOCGSID, (i64)&sid);

    // Canonical line + echo + FIONREAD.
    char buf[256];
    memset_local(buf, 0, sizeof(buf));
    i64 w1 = sys3(SYS_write, master, (i64)"hi\n", 3);
    u32 pending = 0;
    i64 fion = sys3(SYS_ioctl, slave, FIONREAD, (i64)&pending);
    i64 r1 = sys3(SYS_read, slave, (i64)buf, sizeof(buf));
    char echo[64];
    memset_local(echo, 0, sizeof(echo));
    i64 echo_n = drain_master(master, echo, sizeof(echo));

    // Raw mode: VINTR byte is data, no echo.
    term.lflag &= ~(ICANON | ECHO | ISIG);
    i64 set_raw = sys3(SYS_ioctl, slave, TCSETS, (i64)&term);
    char rawbuf[32];
    memset_local(rawbuf, 0, sizeof(rawbuf));
    i64 wraw = sys3(SYS_write, master, (i64)"a\x03", 2);
    i64 rraw = sys3(SYS_read, slave, (i64)rawbuf, sizeof(rawbuf));
    char raw_echo[16];
    memset_local(raw_echo, 0, sizeof(raw_echo));
    i64 raw_echo_n = drain_master(master, raw_echo, sizeof(raw_echo));

    // Slave write applies OPOST|ONLCR.
    char outbuf[16];
    memset_local(outbuf, 0, sizeof(outbuf));
    i64 wout = sys3(SYS_write, slave, (i64)"z\n", 2);
    i64 rout = sys3(SYS_read, master, (i64)outbuf, sizeof(outbuf));

    // Unlock/close semantics: closing the slave makes master read EOF, then
    // closing the master removes /dev/pts/N.
    sys1(SYS_close, slave);
    i64 eof = sys3(SYS_read, master, (i64)outbuf, 1);
    sys1(SYS_close, master);
    i64 gone = (gp == 0 && num < 100) ? open_path(path, O_RDWR | O_NOCTTY) : -1;

    i64 ok = master >= 0 && gp == 0 && locked == -5 && unlock == 0 && slave >= 0 &&
             tc == 0 && gw0 == 0 && sw == 0 && gw1 == 0 && ws2.rows == 33 &&
             ws2.cols == 101 && sctty == 0 && gpr == 0 && pgrp == 1 && spr == 0 &&
             gsid == 0 && sid == 1 && w1 == 3 && fion == 0 && pending == 3 && r1 == 3 &&
             memcmp(buf, "hi\n", 3) == 0 && echo_n >= 0 &&
             echo[0] == 'h' && echo[1] == 'i' && echo[2] == '\r' && echo[3] == '\n' &&
             set_raw == 0 && wraw == 2 && rraw == 2 && rawbuf[0] == 'a' && rawbuf[1] == 3 &&
             raw_echo_n == 0 && wout == 2 && rout == 3 && outbuf[0] == 'z' &&
             outbuf[1] == '\r' && outbuf[2] == '\n' && eof == 0 && gone == -2;

    report("ptmx_master=", master);
    report("ptmx_num=", (i64)num);
    report("ptmx_locked=", locked);
    report("ptmx_slave=", slave);
    report("ptmx_tc=", tc);
    report("ptmx_ws=", (gw0 == 0 && sw == 0 && gw1 == 0 && ws2.rows == 33 && ws2.cols == 101) ? 1 : 0);
    report("ptmx_ctty=", (sctty == 0 && gpr == 0 && pgrp == 1 && spr == 0 && gsid == 0 && sid == 1) ? 1 : 0);
    report("ptmx_line=", (w1 == 3 && fion == 0 && pending == 3 && r1 == 3 && memcmp(buf, "hi\n", 3) == 0) ? 1 : 0);
    report("ptmx_echo=", (echo_n >= 0 && echo[0] == 'h' && echo[1] == 'i' && echo[2] == '\r' && echo[3] == '\n') ? 1 : 0);
    report("ptmx_raw=", (set_raw == 0 && wraw == 2 && rraw == 2 && rawbuf[0] == 'a' && rawbuf[1] == 3 && raw_echo_n == 0) ? 1 : 0);
    report("ptmx_out=", (wout == 2 && rout == 3 && outbuf[0] == 'z' && outbuf[1] == '\r' && outbuf[2] == '\n') ? 1 : 0);
    report("ptmx_eof=", eof);
    report("ptmx_gone=", gone);
    report("ok=", ok ? 1 : 0);
    sys1(SYS_exit_group, ok ? 0 : 1);
    return 0;
}

DINOE_ENTRY {
    i64 argc = (i64)initial_sp[0];
    const char *arg = argc > 1 ? (const char *)initial_sp[2] : "host";
    if (streq(arg, "ptmx")) return ptmx_mode();
    return host_mode();
}
