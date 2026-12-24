// End-to-end M3h2c IPv6 guest fixture: single-stack ::1 listener with forced
// IPV6_V6ONLY, accept names/data and v4 refusal. Usage:
//   netserver6.elf <port>
// SPDX-License-Identifier: Apache-2.0
#include "common.h"

#define SYS_socket 198
#define SYS_bind 200
#define SYS_listen 201
#define SYS_connect 203
#define SYS_getsockname 204
#define SYS_getpeername 205
#define SYS_sendto 206
#define SYS_recvfrom 207
#define SYS_setsockopt 208
#define SYS_getsockopt 209
#define SYS_accept4 242
#define SYS_ppoll 73
#define SYS_close 57

#define AF_INET 2
#define AF_INET6 10
#define SOCK_STREAM 1
#define IPPROTO_IPV6 41
#define IPV6_V6ONLY 26
#define SOL_SOCKET 1
#define SO_ACCEPTCONN 30
#define SO_DOMAIN 39
#define POLLIN 0x001
#define POLLOUT 0x004
#define POLLERR 0x008
#define POLLHUP 0x010
#define POLLRDHUP 0x2000
#define POLL_MASK (POLLIN | POLLOUT | POLLERR | POLLHUP | POLLRDHUP)
#define EINVAL 22
#define ECONNREFUSED 111

struct sockaddr_in_l {
    u16 family;
    u16 port;
    u8 addr[4];
    u8 zero[8];
};

struct sockaddr_in6_l {
    u16 family;
    u16 port;
    u32 flowinfo;
    u8 addr[16];
    u32 scope;
};

struct pollfd_l {
    i32 fd;
    short events;
    short revents;
};

struct timespec_l {
    i64 sec;
    i64 nsec;
};

static int all_ok = 1;

static void flag(const char *name, int ok) {
    if (!ok) all_ok = 0;
    puts(name);
    puts(ok ? "=1\n" : "=0\n");
}

// Record a probe with bitwise accumulation so every syscall still runs
// even after an earlier mismatch (deterministic Linux/Dinoe differential).
#define CHECK(acc, condition) ((acc) = (acc) && !!(condition))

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

static int memeq_l(const void *a, const void *b, u64 n) {
    const u8 *p = (const u8 *)a;
    const u8 *q = (const u8 *)b;
    for (u64 i = 0; i < n; i++) {
        if (p[i] != q[i]) return 0;
    }
    return 1;
}

static void set_v6(struct sockaddr_in6_l *a, u16 port) {
    memset_local(a, 0, sizeof(*a));
    a->family = AF_INET6;
    a->port = htons_l(port);
    a->addr[15] = 1;
}

static void set_v4(struct sockaddr_in_l *a, u16 port) {
    memset_local(a, 0, sizeof(*a));
    a->family = AF_INET;
    a->port = htons_l(port);
    a->addr[0] = 127;
    a->addr[3] = 1;
}

static i64 get_i32_opt(i64 fd, i32 level, i32 opt) {
    i32 value = -999;
    u32 len = sizeof(value);
    i64 r = sys6(SYS_getsockopt, fd, level, opt, (i64)&value, (i64)&len, 0);
    if (r != 0 || len != 4) return -999;
    return value;
}

static i64 set_i32_opt(i64 fd, i32 level, i32 opt, i32 value) {
    return sys6(SYS_setsockopt, fd, level, opt, (i64)&value, 4, 0);
}

static i64 close_fd(i64 fd) { return sys1(SYS_close, fd); }

static i32 poll_fd(i64 fd, short events, i32 timeout_ms) {
    struct pollfd_l pfd;
    pfd.fd = (i32)fd;
    pfd.events = events;
    pfd.revents = 0;
    struct timespec_l ts;
    ts.sec = timeout_ms / 1000;
    ts.nsec = (i64)(timeout_ms % 1000) * 1000000;
    i64 r = sys6(SYS_ppoll, (i64)&pfd, 1, (i64)&ts, 0, 0, 0);
    if (r < 0) return -1;
    return pfd.revents;
}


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

    int ok_socket = 1;
    i64 srv = sys3(SYS_socket, AF_INET6, SOCK_STREAM, 0);
    CHECK(ok_socket, srv >= 0);
    CHECK(ok_socket, get_i32_opt(srv, SOL_SOCKET, SO_DOMAIN) == AF_INET6);
    CHECK(ok_socket, get_i32_opt(srv, SOL_SOCKET, SO_ACCEPTCONN) == 0);
    i32 one = 1;
    i32 zero = 0;
    CHECK(ok_socket, sys6(SYS_setsockopt, srv, SOL_SOCKET, 2, (i64)&one, 4, 0) == 0);
    CHECK(ok_socket, set_i32_opt(srv, IPPROTO_IPV6, IPV6_V6ONLY, zero) == 0);
    CHECK(ok_socket, get_i32_opt(srv, IPPROTO_IPV6, IPV6_V6ONLY) == 0);
    struct sockaddr_in6_l addr6;
    set_v6(&addr6, port);
    i64 r = sys3(SYS_bind, srv, (i64)&addr6, (i64)sizeof(addr6));
    CHECK(ok_socket, r == 0);
    // Concrete IPv6 bind normalizes V6ONLY to 1; later changes fail EINVAL.
    CHECK(ok_socket, get_i32_opt(srv, IPPROTO_IPV6, IPV6_V6ONLY) == 1);
    r = set_i32_opt(srv, IPPROTO_IPV6, IPV6_V6ONLY, zero);
    CHECK(ok_socket, ret_errno(r) == EINVAL);
    CHECK(ok_socket, get_i32_opt(srv, IPPROTO_IPV6, IPV6_V6ONLY) == 1);
    flag("socket", ok_socket);

    int ok_listen = 1;
    CHECK(ok_listen, sys2(SYS_listen, srv, 4) == 0);
    CHECK(ok_listen, get_i32_opt(srv, SOL_SOCKET, SO_ACCEPTCONN) == 1);
    CHECK(ok_listen, poll_fd(srv, POLL_MASK, 0) == 0);
    // A v4 client is refused because the exact ::1 listener is single-stack.
    i64 c4 = sys3(SYS_socket, AF_INET, SOCK_STREAM, 0);
    CHECK(ok_listen, c4 >= 0);
    struct sockaddr_in_l addr4;
    set_v4(&addr4, port);
    r = sys3(SYS_connect, c4, (i64)&addr4, (i64)sizeof(addr4));
    CHECK(ok_listen, ret_errno(r) == ECONNREFUSED);
    close_fd(c4);
    flag("listen", ok_listen);

    int ok_accept = 1;
    i64 cli = sys3(SYS_socket, AF_INET6, SOCK_STREAM, 0);
    CHECK(ok_accept, cli >= 0);
    r = sys3(SYS_connect, cli, (i64)&addr6, (i64)sizeof(addr6));
    CHECK(ok_accept, r == 0);
    struct sockaddr_in6_l cli_local;
    u32 cllen = sizeof(cli_local);
    memset_local(&cli_local, 0, sizeof(cli_local));
    r = sys6(SYS_getsockname, cli, (i64)&cli_local, (i64)&cllen, 0, 0, 0);
    CHECK(ok_accept, r == 0 && cllen == 28 && cli_local.family == AF_INET6 &
                cli_local.port != 0);
    int pm = poll_fd(srv, POLLIN, 1000);
    CHECK(ok_accept, pm >= 0 && (pm & POLLIN) != 0);
    struct sockaddr_in6_l peer6;
    u32 plen = sizeof(peer6);
    memset_local(&peer6, 0, sizeof(peer6));
    i64 child = sys4(SYS_accept4, srv, (i64)&peer6, (i64)&plen, 0);
    CHECK(ok_accept, child >= 0 && plen == 28);
    CHECK(ok_accept, peer6.family == AF_INET6 && peer6.port == cli_local.port);
    u8 loop6[16];
    memset_local(loop6, 0, sizeof(loop6));
    loop6[15] = 1;
    CHECK(ok_accept, memeq_l(peer6.addr, loop6, 16));
    struct sockaddr_in6_l cname;
    u32 cnamelen = sizeof(cname);
    memset_local(&cname, 0, sizeof(cname));
    r = sys6(SYS_getsockname, child, (i64)&cname, (i64)&cnamelen, 0, 0, 0);
    CHECK(ok_accept, r == 0 && cnamelen == 28 && cname.family == AF_INET6 &
                cname.port == htons_l(port) && memeq_l(cname.addr, loop6, 16));
    CHECK(ok_accept, get_i32_opt(child, IPPROTO_IPV6, IPV6_V6ONLY) == 1);
    r = sys6(SYS_setsockopt, srv, IPPROTO_IPV6, IPV6_V6ONLY, (i64)&zero, 4, 0);
    CHECK(ok_accept, ret_errno(r) == EINVAL);
    char buf[16];
    CHECK(ok_accept, sys6(SYS_sendto, cli, (i64)"v6", 2, 0, 0, 0) == 2);
    CHECK(ok_accept, poll_fd(child, POLLIN, 1000) >= 0);
    memset_local(buf, 0, sizeof(buf));
    r = sys6(SYS_recvfrom, child, (i64)buf, 8, 0, 0, 0);
    CHECK(ok_accept, r == 2 && memeq_l(buf, "v6", 2));
    CHECK(ok_accept, sys6(SYS_sendto, child, (i64)"ok", 2, 0, 0, 0) == 2);
    CHECK(ok_accept, poll_fd(cli, POLLIN, 1000) >= 0);
    memset_local(buf, 0, sizeof(buf));
    r = sys6(SYS_recvfrom, cli, (i64)buf, 8, 0, 0, 0);
    CHECK(ok_accept, r == 2 && memeq_l(buf, "ok", 2));
    close_fd(child);
    close_fd(cli);
    close_fd(srv);
    flag("accept", ok_accept);
    puts("done=1\n");
    return all_ok ? 0 : 1;
}
