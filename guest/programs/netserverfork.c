// M3h2c guest fork-sharing fixture: two loopback clients queue before fork;
// parent and child accept one connection each from the shared listener, then
// parent reaps the child and verifies the shared queue is drained. Usage:
//   netserverfork.elf <port>
// SPDX-License-Identifier: Apache-2.0
#include "common.h"

#define SYS_socket 198
#define SYS_bind 200
#define SYS_listen 201
#define SYS_connect 203
#define SYS_getpeername 205
#define SYS_setsockopt 208
#define SYS_accept4 242
#define SYS_fcntl 25
#define SYS_clone 220
#define SYS_wait4 260
#define SYS_exit_group 94
#define SYS_close 57
#define AF_INET 2
#define SOCK_STREAM 1
#define O_NONBLOCK 04000
#define SOL_SOCKET 1
#define F_GETFL 3
#define F_SETFL 4
#define SIGCHLD 17
#define EAGAIN 11

struct sockaddr_in_l {
    u16 family;
    u16 port;
    u8 addr[4];
    u8 zero[8];
};

static i64 ret_errno(i64 r) { return r < 0 ? -r : 0; }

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
        puts("fork_accept=0\n");
        return 1;
    }
    u16 port = parse_u16((const char *)initial_sp[2]);
    if (port == 0) {
        puts("fork_accept=0\n");
        return 1;
    }
    struct sockaddr_in_l addr;
    set_addr(&addr, port);
    i64 srv = sys3(SYS_socket, AF_INET, SOCK_STREAM, 0);
    int ok = srv >= 0;
    int reuse = 1;
    ok = ok && sys6(SYS_setsockopt, srv, SOL_SOCKET, 2, (i64)&reuse, 4, 0) == 0;
    ok = ok && sys3(SYS_bind, srv, (i64)&addr, (i64)sizeof(addr)) == 0;
    ok = ok && sys2(SYS_listen, srv, 4) == 0;
    i64 c1 = sys3(SYS_socket, AF_INET, SOCK_STREAM, 0);
    i64 c2 = sys3(SYS_socket, AF_INET, SOCK_STREAM, 0);
    ok = ok && c1 >= 0 && c2 >= 0;
    ok = ok && sys3(SYS_connect, c1, (i64)&addr, (i64)sizeof(addr)) == 0;
    ok = ok && sys3(SYS_connect, c2, (i64)&addr, (i64)sizeof(addr)) == 0;
    if (!ok) {
        puts("fork_accept=0\n");
        return 1;
    }
    i64 pid = sys6(SYS_clone, SIGCHLD, 0, 0, 0, 0, 0);
    if (pid == 0) {
        i64 child = sys4(SYS_accept4, srv, 0, 0, 0);
        int child_ok = child >= 0;
        if (child_ok) {
            struct sockaddr_in_l peer;
            memset_local(&peer, 0, sizeof(peer));
            u32 plen = sizeof(peer);
            i64 r = sys6(SYS_getpeername, child, (i64)&peer, (i64)&plen, 0, 0, 0);
            child_ok = r == 0 && plen == 16 && peer.family == AF_INET && peer.port != 0;
            close_fd(child);
        }
        sys1(SYS_exit_group, child_ok ? 0 : 1);
        return 0;
    }
    int parent_ok = pid > 0;
    i64 parent_child = sys4(SYS_accept4, srv, 0, 0, 0);
    parent_ok = parent_ok && parent_child >= 0;
    if (parent_child >= 0) {
        struct sockaddr_in_l peer;
        memset_local(&peer, 0, sizeof(peer));
        u32 plen = sizeof(peer);
        i64 r = sys6(SYS_getpeername, parent_child, (i64)&peer, (i64)&plen, 0, 0, 0);
        parent_ok = parent_ok && r == 0 && plen == 16 && peer.port != 0;
        close_fd(parent_child);
    }
    int status = -1;
    i64 waited = sys4(SYS_wait4, pid, (i64)&status, 0, 0);
    parent_ok = parent_ok && waited == pid && status == 0;
    i64 fl = sys3(SYS_fcntl, srv, F_GETFL, 0);
    parent_ok = parent_ok && fl >= 0 &&
                sys3(SYS_fcntl, srv, F_SETFL, fl | O_NONBLOCK) == 0;
    i64 extra = sys4(SYS_accept4, srv, 0, 0, 0);
    parent_ok = parent_ok && ret_errno(extra) == EAGAIN;
    close_fd(srv);
    close_fd(c1);
    close_fd(c2);
    puts(parent_ok ? "fork_accept=1\n" : "fork_accept=0\n");
    return parent_ok ? 0 : 1;
}
