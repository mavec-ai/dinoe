// End-to-end M3h2d guest fixture: deterministic host-mediated IPv6 UDP server.
// Runs under Dinoe (native CLI/transport and WASM SDK transport) and on real
// Linux arm64 for differential verification. Usage:
//   udpserver6.elf <port>
// The guest binds [::1]:<port>, forces IPV6_V6ONLY=1 on concrete bind, rejects
// later V6ONLY changes, serves ::1 loopback sources and replies, rejects live
// conflicts, then rebinds after close with the minimum 24-byte sockaddr length.
// SPDX-License-Identifier: Apache-2.0
#include "common.h"

#define SYS_ppoll 73
#define SYS_close 57
#define SYS_socket 198
#define SYS_bind 200
#define SYS_listen 201
#define SYS_accept4 242
#define SYS_getsockname 204
#define SYS_getpeername 205
#define SYS_sendto 206
#define SYS_recvfrom 207
#define SYS_setsockopt 208
#define SYS_getsockopt 209

#define AF_INET 2
#define AF_INET6 10
#define SOCK_DGRAM 2
#define IPPROTO_UDP 17
#define IPPROTO_IPV6 41
#define IPV6_V6ONLY 26
#define SOL_SOCKET 1
#define SO_TYPE 3
#define SO_ACCEPTCONN 30
#define SO_PROTOCOL 38
#define SO_DOMAIN 39
#define POLLIN 0x001
#define POLLOUT 0x004
#define POLLERR 0x008
#define POLLHUP 0x010
#define POLLRDHUP 0x2000
#define POLL_MASK (POLLIN | POLLOUT | POLLERR | POLLHUP | POLLRDHUP)
#define EFAULT 14
#define EINVAL 22
#define EADDRINUSE 98
#define EOPNOTSUPP 95
#define EAFNOSUPPORT 97
#define ENOTCONN 107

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

#define CHECK(acc, condition) ((acc) = (acc) & !!(condition))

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

static int zero_bytes(const void *p, u64 n) {
    const u8 *b = (const u8 *)p;
    for (u64 i = 0; i < n; i++) {
        if (b[i] != 0) return 0;
    }
    return 1;
}

static void set_v6(struct sockaddr_in6_l *a, u16 port) {
    memset_local(a, 0, sizeof(*a));
    a->family = AF_INET6;
    a->port = htons_l(port);
    a->addr[15] = 1;
}

static i64 udp6_socket(void) { return sys3(SYS_socket, AF_INET6, SOCK_DGRAM, 0); }

static i64 getname(i64 fd, int peer, void *addr, u32 *len) {
    return sys6(
        peer ? SYS_getpeername : SYS_getsockname,
        fd,
        (i64)addr,
        (i64)len,
        0,
        0,
        0
    );
}

static i32 get_i32_opt(i64 fd, i32 level, i32 opt) {
    i32 value = -999;
    u32 len = sizeof(value);
    i64 r = sys6(SYS_getsockopt, fd, level, opt, (i64)&value, (i64)&len, 0);
    if (r != 0 || len != 4) return -999;
    return value;
}

static i64 set_i32_opt(i64 fd, i32 level, i32 opt, i32 value) {
    return sys6(SYS_setsockopt, fd, level, opt, (i64)&value, 4, 0);
}

static i32 poll_fd(i64 fd, short events, i32 timeout_ms) {
    struct pollfd_l pfd;
    pfd.fd = (i32)fd;
    pfd.events = events;
    pfd.revents = 0;
    struct timespec_l ts;
    ts.sec = timeout_ms / 1000;
    ts.nsec = (i64)(timeout_ms % 1000) * 1000000;
    i64 r = sys6(SYS_ppoll, (i64)&pfd, 1, (i64)&ts, 0, 0, 0);
    if (r <= 0) return -1;
    return pfd.revents;
}

static i64 close_fd(i64 fd) { return sys1(SYS_close, fd); }

static u8 loop6[16];

static int v6_loopback(const struct sockaddr_in6_l *a) {
    return memeq_l(a->addr, loop6, 16);
}

static int v6_name(const struct sockaddr_in6_l *a, u16 port) {
    return a->family == AF_INET6 && a->port == htons_l(port) && a->flowinfo == 0 &&
           v6_loopback(a) && a->scope == 0;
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
    memset_local(loop6, 0, sizeof(loop6));
    loop6[15] = 1;

    // ---- malformed IPv6 sockaddr length/family ordering ----
    int ok_malformed = 1;
    struct sockaddr_in6_l addr6;
    set_v6(&addr6, port);
    u8 wrong4[28];
    memset_local(wrong4, 0, sizeof(wrong4));
    wrong4[0] = AF_INET;
    wrong4[2] = (u8)((port >> 8) & 0xff);
    wrong4[3] = (u8)(port & 0xff);
    wrong4[4] = 127;
    wrong4[7] = 1;
    i64 fm6 = udp6_socket();
    CHECK(ok_malformed, fm6 >= 0);
    CHECK(ok_malformed, sys3(SYS_bind, fm6, (i64)&addr6, 23) == -EINVAL);
    CHECK(ok_malformed, sys3(SYS_bind, fm6, (i64)&addr6, 16) == -EINVAL);
    CHECK(ok_malformed, sys3(SYS_bind, fm6, (i64)&addr6, 129) == -EINVAL);
    CHECK(ok_malformed, sys3(SYS_bind, fm6, (i64)wrong4, 24) == -EAFNOSUPPORT);
    CHECK(ok_malformed, sys3(SYS_bind, fm6, 0, 28) == -EFAULT);
    close_fd(fm6);
    flag("malformed", ok_malformed);

    // ---- socket defaults and concrete bind forcing IPV6_V6ONLY=1 ----
    int ok_socket = 1;
    i64 s6 = udp6_socket();
    CHECK(ok_socket, s6 >= 0);
    CHECK(ok_socket, get_i32_opt(s6, SOL_SOCKET, SO_TYPE) == SOCK_DGRAM);
    CHECK(ok_socket, get_i32_opt(s6, SOL_SOCKET, SO_DOMAIN) == AF_INET6);
    CHECK(ok_socket, get_i32_opt(s6, SOL_SOCKET, SO_PROTOCOL) == IPPROTO_UDP);
    CHECK(ok_socket, get_i32_opt(s6, SOL_SOCKET, SO_ACCEPTCONN) == 0);
    CHECK(ok_socket, get_i32_opt(s6, IPPROTO_IPV6, IPV6_V6ONLY) == 0);
    CHECK(ok_socket, set_i32_opt(s6, IPPROTO_IPV6, IPV6_V6ONLY, 0) == 0);
    CHECK(ok_socket, get_i32_opt(s6, IPPROTO_IPV6, IPV6_V6ONLY) == 0);
    CHECK(ok_socket, poll_fd(s6, POLL_MASK, 0) == POLLOUT);
    flag("socket", ok_socket);

    int ok_bind = 1;
    CHECK(ok_bind, sys3(SYS_bind, s6, (i64)&addr6, 28) == 0);
    struct sockaddr_in6_l name6;
    u32 nlen = sizeof(name6);
    memset_local(&name6, 0, sizeof(name6));
    i64 r = getname(s6, 0, &name6, &nlen);
    CHECK(ok_bind, r == 0 && nlen == 28 && v6_name(&name6, port));
    nlen = sizeof(name6);
    memset_local(&name6, 0, sizeof(name6));
    r = getname(s6, 1, &name6, &nlen);
    CHECK(ok_bind, ret_errno(r) == ENOTCONN);
    CHECK(ok_bind, get_i32_opt(s6, IPPROTO_IPV6, IPV6_V6ONLY) == 1);
    CHECK(ok_bind, ret_errno(set_i32_opt(s6, IPPROTO_IPV6, IPV6_V6ONLY, 0)) == EINVAL);
    CHECK(ok_bind, ret_errno(set_i32_opt(s6, IPPROTO_IPV6, IPV6_V6ONLY, 1)) == EINVAL);
    CHECK(ok_bind, get_i32_opt(s6, IPPROTO_IPV6, IPV6_V6ONLY) == 1);
    CHECK(ok_bind, sys3(SYS_bind, s6, (i64)&addr6, 28) == -EINVAL);
    CHECK(ok_bind, sys2(SYS_listen, s6, 4) == -EOPNOTSUPP);
    CHECK(ok_bind, sys4(SYS_accept4, s6, 0, 0, 0) == -EOPNOTSUPP);
    CHECK(ok_bind, sys4(SYS_accept4, s6, 0, 0, 0x10) == -EINVAL);
    flag("bind", ok_bind);

    // ---- live conflict on the concrete IPv6 endpoint ----
    int ok_conflict = 1;
    i64 dup = udp6_socket();
    CHECK(ok_conflict, dup >= 0);
    r = sys3(SYS_bind, dup, (i64)&addr6, 28);
    CHECK(ok_conflict, ret_errno(r) == EADDRINUSE);
    close_fd(dup);
    flag("conflict", ok_conflict);

    // ---- IPv6 loopback source and learned reply ----
    int ok_source = 1;
    int ok_reply = 1;
    char buf[32];
    struct sockaddr_in6_l src6;
    u32 srclen;
    i64 c6 = udp6_socket();
    CHECK(ok_source, c6 >= 0);
    CHECK(ok_source, sys6(SYS_sendto, c6, (i64)"hi6", 3, 0, (i64)&addr6, 28) == 3);
    memset_local(buf, 0, sizeof(buf));
    memset_local(&src6, 0, sizeof(src6));
    srclen = sizeof(src6);
    r = sys6(SYS_recvfrom, s6, (i64)buf, 16, 0, (i64)&src6, (i64)&srclen);
    CHECK(ok_source, r == 3 && memeq_l(buf, "hi6", 3) && srclen == 28 &&
                   src6.family == AF_INET6 && src6.port != 0 && src6.flowinfo == 0 &&
                   v6_loopback(&src6) && src6.scope == 0);
    CHECK(ok_reply, sys6(SYS_sendto, s6, (i64)"ok6", 3, 0, (i64)&src6, 28) == 3);
    struct sockaddr_in6_l from6;
    u32 fromlen = sizeof(from6);
    memset_local(buf, 0, sizeof(buf));
    memset_local(&from6, 0, sizeof(from6));
    r = sys6(SYS_recvfrom, c6, (i64)buf, 16, 0, (i64)&from6, (i64)&fromlen);
    CHECK(ok_reply, r == 3 && memeq_l(buf, "ok6", 3) && fromlen == 28 &&
                   v6_name(&from6, port));
    close_fd(c6);
    flag("source", ok_source);
    flag("reply", ok_reply);

    // ---- close releases port: rebind with minimum 24-byte sockaddr ----
    int ok_rebind = 1;
    close_fd(s6);
    i64 srv2 = udp6_socket();
    CHECK(ok_rebind, srv2 >= 0);
    CHECK(ok_rebind, sys3(SYS_bind, srv2, (i64)&addr6, 24) == 0);
    nlen = sizeof(name6);
    memset_local(&name6, 0, sizeof(name6));
    r = getname(srv2, 0, &name6, &nlen);
    CHECK(ok_rebind, r == 0 && nlen == 28 && v6_name(&name6, port));
    close_fd(srv2);
    flag("rebind", ok_rebind);

    flag("done", all_ok);
    return all_ok ? 0 : 1;
}
