// M3h2a guest fork-sharing fixture: parent connects, forks, child writes on
// the inherited TCP fd and exits; parent reaps, writes, half-closes and waits
// for the server's "ack" on the same connection.
// Usage: netfork.elf <port>
// SPDX-License-Identifier: Apache-2.0
#include "common.h"

#define SYS_socket 198
#define SYS_connect 203
#define SYS_sendto 206
#define SYS_recvfrom 207
#define SYS_shutdown 210
#define SYS_close 57
#define SYS_clone 220
#define SYS_wait4 260
#define SYS_exit_group 94
#define SIGCHLD 17
#define SHUT_WR 1
#define MSG_NOSIGNAL 0x4000
#define AF_INET 2
#define SOCK_STREAM 1

struct sockaddr_in_l {
    u16 family;
    u16 port;
    u8 addr[4];
    u8 zero[8];
};

static u16 parse_u16(const char *s) {
    u32 v = 0;
    while (*s >= '0' && *s <= '9') {
        v = v * 10 + (u32)(*s - '0');
        s++;
    }
    return (u16)v;
}

static u16 htons_l(u16 v) { return (u16)((v >> 8) | (v << 8)); }

DINOE_ENTRY {
    u64 argc = initial_sp[0];
    if (argc < 2) {
        puts("args=0\n");
        return 1;
    }
    u16 port = parse_u16((const char *)initial_sp[2]);
    if (port == 0) {
        puts("args=0\n");
        return 1;
    }
    i64 fd = sys3(SYS_socket, AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        puts("socket_error\n");
        return 1;
    }
    struct sockaddr_in_l addr;
    memset_local(&addr, 0, sizeof(addr));
    addr.family = AF_INET;
    addr.port = htons_l(port);
    addr.addr[0] = 127;
    addr.addr[3] = 1;
    i64 r = sys3(SYS_connect, fd, (i64)&addr, (i64)sizeof(addr));
    if (r != 0) {
        puts("connect_errno=");
        put_u64((u64)(-r));
        puts("\n");
        sys1(SYS_close, fd);
        return 1;
    }
    i64 pid = sys6(SYS_clone, SIGCHLD, 0, 0, 0, 0, 0);
    if (pid == 0) {
        i64 sent = sys6(SYS_sendto, fd, (i64)"child\n", 6, MSG_NOSIGNAL, 0, 0);
        sys1(SYS_exit_group, sent == 6 ? 0 : 1);
        return 0;
    }
    int status = 0;
    i64 waited = sys4(SYS_wait4, pid, (i64)&status, 0, 0);
    int ok = pid > 0 && waited == pid && status == 0;
    i64 sent = sys6(SYS_sendto, fd, (i64)"parent\n", 7, MSG_NOSIGNAL, 0, 0);
    ok = ok && sent == 7;
    i64 sh = sys2(SYS_shutdown, fd, SHUT_WR);
    ok = ok && sh == 0;
    char buf[3];
    memset_local(buf, 0, sizeof(buf));
    i64 got = 0;
    while (got < 3) {
        i64 n = sys6(SYS_recvfrom, fd, (i64)(buf + got), (i64)(3 - got), 0, 0, 0);
        if (n <= 0) break;
        got += n;
    }
    ok = ok && got == 3 && buf[0] == 'a' && buf[1] == 'c' && buf[2] == 'k';
    sys1(SYS_close, fd);
    puts(ok ? "fork_share=1\n" : "fork_share=0\n");
    return ok ? 0 : 1;
}
