// M3h2c accept timeout and inherited timeout fixture. Usage:
//   netservertimeout.elf <port>
// SPDX-License-Identifier: Apache-2.0
#include "common.h"

#define SYS_socket 198
#define SYS_bind 200
#define SYS_listen 201
#define SYS_connect 203
#define SYS_getsockname 204
#define SYS_getsockopt 209
#define SYS_setsockopt 208
#define SYS_accept4 242
#define SYS_close 57
#define AF_INET 2
#define SOCK_STREAM 1
#define SOL_SOCKET 1
#define SO_RCVTIMEO 20
#define EAGAIN 11

struct sockaddr_in_l {
    u16 family;
    u16 port;
    u8 addr[4];
    u8 zero[8];
};

struct timeval_l {
    i64 sec;
    i64 usec;
};

static int all_ok = 1;

static void flag(const char *name, int ok) {
    if (!ok) all_ok = 0;
    puts(name);
    puts(ok ? "=1\n" : "=0\n");
}

static u16 parse_u16(const char *s) {
    u32 v = 0;
    while (*s >= '0' && *s <= '9') {
        v = v * 10 + (u32)(*s - '0');
        s++;
    }
    return (u16)v;
}

static u16 htons_l(u16 v) { return (u16)((v >> 8) | (v << 8)); }

static void set_addr(struct sockaddr_in_l *a, u16 port) {
    memset_local(a, 0, sizeof(*a));
    a->family = AF_INET;
    a->port = htons_l(port);
    a->addr[0] = 127;
    a->addr[3] = 1;
}

static i64 close_fd(i64 fd) { return sys1(SYS_close, fd); }

DINOE_ENTRY {
    u64 argc = initial_sp[0];
    if (argc < 2) {
        flag("args", 0);
        return 1;
    }
    u16 port = parse_u16((const char *)initial_sp[2]);
    if (port == 0) {
        flag("args", 0);
        return 1;
    }
    int ok = 1;
    i64 srv = sys3(SYS_socket, AF_INET, SOCK_STREAM, 0);
    ok = ok && srv >= 0;
    i32 reuse = 1;
    ok = ok && sys6(SYS_setsockopt, srv, SOL_SOCKET, 2, (i64)&reuse, 4, 0) == 0;
    struct sockaddr_in_l addr;
    set_addr(&addr, port);
    ok = ok && sys3(SYS_bind, srv, (i64)&addr, (i64)sizeof(addr)) == 0;
    struct timeval_l tv;
    tv.sec = 0;
    tv.usec = 60000;
    ok = ok && sys6(SYS_setsockopt, srv, SOL_SOCKET, SO_RCVTIMEO, (i64)&tv, 16, 0) == 0;
    ok = ok && sys2(SYS_listen, srv, 4) == 0;
    i64 r = sys4(SYS_accept4, srv, 0, 0, 0);
    ok = ok && r == -EAGAIN;
    flag("timeout", ok);

    int ok_inherit = 1;
    i64 cli = sys3(SYS_socket, AF_INET, SOCK_STREAM, 0);
    ok_inherit = ok_inherit & cli >= 0;
    ok_inherit =
        ok_inherit & sys3(SYS_connect, cli, (i64)&addr, (i64)sizeof(addr)) == 0;
    i64 child = sys4(SYS_accept4, srv, 0, 0, 0);
    ok_inherit = ok_inherit & child >= 0;
    struct timeval_l got;
    memset_local(&got, 0, sizeof(got));
    u32 glen = sizeof(got);
    r = sys6(SYS_getsockopt, child, SOL_SOCKET, SO_RCVTIMEO, (i64)&got, (i64)&glen, 0);
    ok_inherit = ok_inherit & r == 0 & glen == 16 & got.sec == 0 & got.usec == 60000;
    close_fd(child);
    close_fd(cli);
    close_fd(srv);
    flag("inherit", ok_inherit);
    puts("done=1\n");
    return all_ok ? 0 : 1;
}
