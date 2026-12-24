// End-to-end M3h2d guest fixture: deterministic host-mediated IPv4 UDP server.
// Runs under Dinoe (native CLI/transport and WASM SDK transport) and on real
// Linux arm64 for differential verification. Usage:
//   udpserver.elf <port>
// The guest binds 127.0.0.1:<port>, creates its own loopback client sockets,
// exercises source/reply, metadata, readiness, timeout and connect behavior,
// then closes and rebinds the same port. Output is port-independent.
// SPDX-License-Identifier: Apache-2.0
#include "common.h"

#define SYS_epoll_create1 20
#define SYS_epoll_ctl 21
#define SYS_epoll_pwait 22
#define SYS_ppoll 73
#define SYS_close 57
#define SYS_socket 198
#define SYS_bind 200
#define SYS_listen 201
#define SYS_accept4 242
#define SYS_connect 203
#define SYS_getsockname 204
#define SYS_getpeername 205
#define SYS_sendto 206
#define SYS_recvfrom 207
#define SYS_setsockopt 208
#define SYS_getsockopt 209

#define AF_INET 2
#define AF_INET6 10
#define SOCK_STREAM 1
#define SOCK_DGRAM 2
#define IPPROTO_UDP 17
#define SOL_SOCKET 1
#define SO_REUSEADDR 2
#define SO_TYPE 3
#define SO_ERROR 4
#define SO_BROADCAST 6
#define SO_KEEPALIVE 9
#define SO_ACCEPTCONN 30
#define SO_PROTOCOL 38
#define SO_DOMAIN 39
#define SO_RCVTIMEO 20
#define MSG_DONTWAIT 0x40
#define POLLIN 0x001
#define POLLOUT 0x004
#define POLLERR 0x008
#define POLLHUP 0x010
#define POLLRDHUP 0x2000
#define POLL_MASK (POLLIN | POLLOUT | POLLERR | POLLHUP | POLLRDHUP)
#define EPOLLIN 0x001

#define EAGAIN 11
#define EFAULT 14
#define EINVAL 22
#define EADDRINUSE 98
#define EOPNOTSUPP 95
#define EAFNOSUPPORT 97
#define ENOTCONN 107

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

struct sockopt_tv_l {
    i64 sec;
    i64 usec;
};

struct epoll_event_l {
    u32 events;
    u32 pad;
    u64 data;
};

static int all_ok = 1;

static void flag(const char *name, int ok) {
    if (!ok) all_ok = 0;
    puts(name);
    puts(ok ? "=1\n" : "=0\n");
}

// Record a probe with accumulation so every syscall still runs on success
// (deterministic Linux/Dinoe differential).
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

static void set_addr(struct sockaddr_in_l *a, u16 port) {
    memset_local(a, 0, sizeof(*a));
    a->family = AF_INET;
    a->port = htons_l(port);
    a->addr[0] = 127;
    a->addr[3] = 1;
}

static i64 udp_socket(void) { return sys3(SYS_socket, AF_INET, SOCK_DGRAM, 0); }

static i64 send_to(i64 fd, const void *buf, u64 len, const struct sockaddr_in_l *a) {
    return sys6(SYS_sendto, fd, (i64)buf, (i64)len, 0, (i64)a, 16);
}

static i64 recv_from(
    i64 fd,
    void *buf,
    u64 len,
    i32 flags,
    struct sockaddr_in_l *src,
    u32 *srclen
) {
    return sys6(SYS_recvfrom, fd, (i64)buf, (i64)len, flags, (i64)src, (i64)srclen);
}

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

static int v4_loopback_port(const struct sockaddr_in_l *a, u16 port) {
    return a->family == AF_INET && a->port == htons_l(port) && a->addr[0] == 127 &&
           a->addr[1] == 0 && a->addr[2] == 0 && a->addr[3] == 1;
}

static int v4_loopback_raw(const struct sockaddr_in_l *a, u32 len) {
    return len == 16 && a->family == AF_INET && a->port != 0 && a->addr[0] == 127 &&
           a->addr[1] == 0 && a->addr[2] == 0 && a->addr[3] == 1;
}

static int zero_bytes(const void *p, u64 n) {
    const u8 *b = (const u8 *)p;
    for (u64 i = 0; i < n; i++) {
        if (b[i] != 0) return 0;
    }
    return 1;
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

    // ---- creation, defaults, names, listen/accept rejection, poll ----
    int ok_socket = 1;
    i64 fresh = udp_socket();
    CHECK(ok_socket, fresh >= 0);
    struct sockaddr_in_l name;
    u32 nlen = sizeof(name);
    memset_local(&name, 0, sizeof(name));
    i64 r = getname(fresh, 0, &name, &nlen);
    CHECK(ok_socket, r == 0 && nlen == 16 && name.family == AF_INET && name.port == 0 &&
                 zero_bytes(name.addr, 4));
    nlen = sizeof(name);
    memset_local(&name, 0, sizeof(name));
    r = getname(fresh, 1, &name, &nlen);
    CHECK(ok_socket, ret_errno(r) == ENOTCONN);
    CHECK(ok_socket, get_i32_opt(fresh, SOL_SOCKET, SO_TYPE) == SOCK_DGRAM);
    CHECK(ok_socket, get_i32_opt(fresh, SOL_SOCKET, SO_DOMAIN) == AF_INET);
    CHECK(ok_socket, get_i32_opt(fresh, SOL_SOCKET, SO_PROTOCOL) == IPPROTO_UDP);
    CHECK(ok_socket, get_i32_opt(fresh, SOL_SOCKET, SO_ACCEPTCONN) == 0);
    CHECK(ok_socket, get_i32_opt(fresh, SOL_SOCKET, SO_ERROR) == 0);
    CHECK(ok_socket, sys2(SYS_listen, fresh, 4) == -EOPNOTSUPP);
    CHECK(ok_socket, sys4(SYS_accept4, fresh, 0, 0, 0) == -EOPNOTSUPP);
    CHECK(ok_socket, sys4(SYS_accept4, fresh, 0, 0, 0x10) == -EINVAL);
    CHECK(ok_socket, poll_fd(fresh, POLL_MASK, 0) == POLLOUT);
    close_fd(fresh);
    flag("socket", ok_socket);

    // ---- malformed sockaddr lengths and family ordering ----
    int ok_malformed = 1;
    struct sockaddr_in_l addr;
    set_addr(&addr, port);
    struct sockaddr_in6_l addr6;
    memset_local(&addr6, 0, sizeof(addr6));
    addr6.family = AF_INET6;
    addr6.port = htons_l(port);
    addr6.addr[15] = 1;
    u8 wrong4[28];
    memset_local(wrong4, 0, sizeof(wrong4));
    wrong4[0] = AF_INET;
    wrong4[2] = (u8)((port >> 8) & 0xff);
    wrong4[3] = (u8)(port & 0xff);
    wrong4[4] = 127;
    wrong4[7] = 1;

    i64 fm = udp_socket();
    CHECK(ok_malformed, fm >= 0);
    CHECK(ok_malformed, sys3(SYS_bind, fm, 0, 0) == -EINVAL);
    CHECK(ok_malformed, sys3(SYS_bind, fm, 0, 16) == -EFAULT);
    CHECK(ok_malformed, sys3(SYS_bind, fm, (i64)&addr, 15) == -EINVAL);
    CHECK(ok_malformed, sys3(SYS_bind, fm, (i64)&addr, 129) == -EINVAL);
    CHECK(ok_malformed, sys3(SYS_bind, fm, (i64)&addr6, 15) == -EINVAL);
    CHECK(ok_malformed, sys3(SYS_bind, fm, (i64)&addr6, 16) == -EAFNOSUPPORT);
    close_fd(fm);

    i64 fm6 = sys3(SYS_socket, AF_INET6, SOCK_DGRAM, 0);
    CHECK(ok_malformed, fm6 >= 0);
    CHECK(ok_malformed, sys3(SYS_bind, fm6, (i64)&addr6, 23) == -EINVAL);
    CHECK(ok_malformed, sys3(SYS_bind, fm6, (i64)&addr6, 16) == -EINVAL);
    CHECK(ok_malformed, sys3(SYS_bind, fm6, (i64)wrong4, 24) == -EAFNOSUPPORT);
    close_fd(fm6);
    flag("malformed", ok_malformed);

    // ---- concrete bind, names, options and listener rejection ----
    int ok_bind = 1;
    i64 srv = udp_socket();
    CHECK(ok_bind, srv >= 0);
    i32 one = 1;
    CHECK(ok_bind, sys6(SYS_setsockopt, srv, SOL_SOCKET, SO_REUSEADDR, (i64)&one, 4, 0) == 0);
    CHECK(ok_bind, get_i32_opt(srv, SOL_SOCKET, SO_REUSEADDR) == 1);
    CHECK(ok_bind, sys3(SYS_bind, srv, (i64)&addr, 16) == 0);
    nlen = sizeof(name);
    memset_local(&name, 0, sizeof(name));
    r = getname(srv, 0, &name, &nlen);
    CHECK(ok_bind, r == 0 && v4_loopback_port(&name, port) && nlen == 16);
    nlen = sizeof(name);
    r = getname(srv, 1, &name, &nlen);
    CHECK(ok_bind, ret_errno(r) == ENOTCONN);
    CHECK(ok_bind, get_i32_opt(srv, SOL_SOCKET, SO_TYPE) == SOCK_DGRAM);
    CHECK(ok_bind, get_i32_opt(srv, SOL_SOCKET, SO_ACCEPTCONN) == 0);
    CHECK(ok_bind, get_i32_opt(srv, SOL_SOCKET, SO_REUSEADDR) == 1);
    CHECK(ok_bind, sys6(SYS_setsockopt, srv, SOL_SOCKET, SO_BROADCAST, (i64)&one, 4, 0) == 0);
    CHECK(ok_bind, get_i32_opt(srv, SOL_SOCKET, SO_BROADCAST) == 1);
    CHECK(ok_bind, sys6(SYS_setsockopt, srv, SOL_SOCKET, SO_KEEPALIVE, (i64)&one, 4, 0) == 0);
    CHECK(ok_bind, get_i32_opt(srv, SOL_SOCKET, SO_KEEPALIVE) == 1);
    CHECK(ok_bind, sys3(SYS_bind, srv, (i64)&addr, 16) == -EINVAL);
    CHECK(ok_bind, sys2(SYS_listen, srv, 4) == -EOPNOTSUPP);
    CHECK(ok_bind, sys4(SYS_accept4, srv, 0, 0, 0) == -EOPNOTSUPP);
    CHECK(ok_bind, sys4(SYS_accept4, srv, 0, 0, 0x10) == -EINVAL);
    CHECK(ok_bind, get_i32_opt(srv, SOL_SOCKET, SO_ACCEPTCONN) == 0);
    flag("bind", ok_bind);

    // ---- live bind conflict despite SO_REUSEADDR on the first socket ----
    int ok_conflict = 1;
    i64 dup = udp_socket();
    CHECK(ok_conflict, dup >= 0);
    r = sys3(SYS_bind, dup, (i64)&addr, 16);
    CHECK(ok_conflict, ret_errno(r) == EADDRINUSE);
    nlen = sizeof(name);
    memset_local(&name, 0, sizeof(name));
    r = getname(dup, 0, &name, &nlen);
    CHECK(ok_conflict, r == 0 && nlen == 16 && name.family == AF_INET && name.port == 0 &&
                   zero_bytes(name.addr, 4));
    close_fd(dup);
    flag("conflict", ok_conflict);

    // ---- arbitrary sources, learned replies, zero-length datagrams ----
    int ok_source = 1;
    int ok_reply = 1;
    int ok_zero = 1;
    char buf[32];
    struct sockaddr_in_l src;
    u32 srclen;
    u16 first_src_port = 0;

    i64 c1 = udp_socket();
    CHECK(ok_source, c1 >= 0);
    CHECK(ok_source, send_to(c1, "one", 3, &addr) == 3);
    memset_local(buf, 0, sizeof(buf));
    memset_local(&src, 0, sizeof(src));
    srclen = sizeof(src);
    r = recv_from(srv, buf, 16, 0, &src, &srclen);
    CHECK(ok_source, r == 3 && memeq_l(buf, "one", 3) && v4_loopback_raw(&src, srclen));
    first_src_port = src.port;
    CHECK(ok_reply, send_to(srv, "r1", 2, &src) == 2);
    struct sockaddr_in_l from;
    u32 fromlen = sizeof(from);
    memset_local(buf, 0, sizeof(buf));
    memset_local(&from, 0, sizeof(from));
    r = recv_from(c1, buf, 16, 0, &from, &fromlen);
    CHECK(ok_reply, r == 2 && memeq_l(buf, "r1", 2) && v4_loopback_port(&from, port));
    close_fd(c1);

    i64 c2 = udp_socket();
    CHECK(ok_source, c2 >= 0);
    CHECK(ok_source, send_to(c2, "two", 3, &addr) == 3);
    memset_local(&src, 0, sizeof(src));
    srclen = sizeof(src);
    r = recv_from(srv, buf, 16, 0, &src, &srclen);
    CHECK(ok_source, r == 3 && memeq_l(buf, "two", 3) && v4_loopback_raw(&src, srclen));
    CHECK(ok_reply, src.port != first_src_port);
    CHECK(ok_reply, send_to(srv, "r2", 2, &src) == 2);
    fromlen = sizeof(from);
    memset_local(buf, 0, sizeof(buf));
    memset_local(&from, 0, sizeof(from));
    r = recv_from(c2, buf, 16, 0, &from, &fromlen);
    CHECK(ok_reply, r == 2 && memeq_l(buf, "r2", 2) && v4_loopback_port(&from, port));
    close_fd(c2);

    i64 c3 = udp_socket();
    CHECK(ok_zero, c3 >= 0);
    CHECK(ok_zero, send_to(c3, "", 0, &addr) == 0);
    memset_local(&src, 0, sizeof(src));
    srclen = sizeof(src);
    r = recv_from(srv, buf, 16, 0, &src, &srclen);
    CHECK(ok_zero, r == 0 && v4_loopback_raw(&src, srclen));
    CHECK(ok_zero, send_to(srv, "", 0, &src) == 0);
    fromlen = sizeof(from);
    memset_local(&from, 0, sizeof(from));
    r = recv_from(c3, buf, 16, 0, &from, &fromlen);
    CHECK(ok_zero, r == 0 && v4_loopback_port(&from, port));
    close_fd(c3);
    flag("source", ok_source);
    flag("reply", ok_reply);
    flag("zero", ok_zero);

    // ---- recvfrom metadata cap, EFAULT consumption, NULL addr ----
    int ok_meta = 1;
    i64 c4 = udp_socket();
    CHECK(ok_meta, c4 >= 0);
    CHECK(ok_meta, send_to(c4, "abcdefghij", 10, &addr) == 10);
    char meta_buf[32];
    memset_local(meta_buf, 0xaa, sizeof(meta_buf));
    u8 addr_buf[32];
    memset_local(addr_buf, 0xaa, sizeof(addr_buf));
    u32 cap = 7;
    r = sys6(SYS_recvfrom, srv, (i64)meta_buf, 16, 0, (i64)addr_buf, (i64)&cap);
    CHECK(ok_meta, r == 10 && memeq_l(meta_buf, "abcdefghij", 10) && cap == 16);
    CHECK(ok_meta, addr_buf[0] == AF_INET && addr_buf[1] == 0);
    CHECK(ok_meta, addr_buf[2] != 0 || addr_buf[3] != 0);
    CHECK(ok_meta, addr_buf[4] == 127 && addr_buf[5] == 0 && addr_buf[6] == 0);
    CHECK(ok_meta, addr_buf[7] == 0xaa);
    close_fd(c4);

    i64 c5 = udp_socket();
    CHECK(ok_meta, c5 >= 0);
    CHECK(ok_meta, send_to(c5, "z", 1, &addr) == 1);
    r = sys6(SYS_recvfrom, srv, 0, 4, 0, 0, 0);
    CHECK(ok_meta, ret_errno(r) == EFAULT);
    r = recv_from(srv, buf, 4, MSG_DONTWAIT, 0, 0);
    CHECK(ok_meta, ret_errno(r) == EAGAIN);
    CHECK(ok_meta, send_to(c5, "a1", 2, &addr) == 2);
    memset_local(buf, 0, sizeof(buf));
    r = sys6(SYS_recvfrom, srv, (i64)buf, 16, 0, 0, 1);
    CHECK(ok_meta, r == 2 && memeq_l(buf, "a1", 2));
    close_fd(c5);
    flag("meta", ok_meta);

    // ---- poll/epoll readiness and blocking receive timeout ----
    int ok_poll = 1;
    int ok_epoll = 1;
    int ok_timeout = 1;
    i64 c6 = udp_socket();
    CHECK(ok_poll, c6 >= 0);
    CHECK(ok_poll, send_to(c6, "poll", 4, &addr) == 4);
    // Wait for readability only; including POLLOUT would return immediately
    // because the socket is always writable before the datagram arrives.
    i32 pm = poll_fd(srv, POLLIN, 1000);
    CHECK(ok_poll, pm == POLLIN);
    CHECK(ok_poll, poll_fd(srv, POLL_MASK, 0) == (POLLIN | POLLOUT));
    memset_local(buf, 0, sizeof(buf));
    r = recv_from(srv, buf, 16, 0, 0, 0);
    CHECK(ok_poll, r == 4 && memeq_l(buf, "poll", 4));
    CHECK(ok_poll, poll_fd(srv, POLL_MASK, 0) == POLLOUT);
    close_fd(c6);
    flag("poll", ok_poll);

    i64 ep = sys1(SYS_epoll_create1, 0);
    CHECK(ok_epoll, ep >= 0);
    struct epoll_event_l ev;
    ev.events = EPOLLIN;
    ev.pad = 0;
    ev.data = 0x1234;
    CHECK(ok_epoll, sys4(SYS_epoll_ctl, ep, 1, srv, (i64)&ev) == 0);
    i64 c7 = udp_socket();
    CHECK(ok_epoll, c7 >= 0);
    CHECK(ok_epoll, send_to(c7, "epoll", 5, &addr) == 5);
    struct epoll_event_l out;
    memset_local(&out, 0, sizeof(out));
    i64 n = sys6(SYS_epoll_pwait, ep, (i64)&out, 1, 1000, 0, 0);
    CHECK(ok_epoll, n == 1 && (out.events & EPOLLIN) != 0 && out.data == 0x1234);
    memset_local(buf, 0, sizeof(buf));
    r = recv_from(srv, buf, 16, 0, 0, 0);
    CHECK(ok_epoll, r == 5 && memeq_l(buf, "epoll", 5));
    CHECK(ok_epoll, sys4(SYS_epoll_ctl, ep, 2, srv, 0) == 0);
    close_fd(ep);
    close_fd(c7);
    flag("epoll", ok_epoll);

    struct sockopt_tv_l tv100;
    tv100.sec = 0;
    tv100.usec = 100000;
    struct sockopt_tv_l tvzero;
    tvzero.sec = 0;
    tvzero.usec = 0;
    CHECK(ok_timeout,
          sys6(SYS_setsockopt, srv, SOL_SOCKET, SO_RCVTIMEO, (i64)&tv100,
               sizeof(tv100), 0) == 0);
    struct sockopt_tv_l tvget;
    memset_local(&tvget, 0, sizeof(tvget));
    u32 tvlen = sizeof(tvget);
    CHECK(ok_timeout,
          sys6(SYS_getsockopt, srv, SOL_SOCKET, SO_RCVTIMEO, (i64)&tvget,
               (i64)&tvlen, 0) == 0 && tvlen == sizeof(tvget) && tvget.sec == 0 &&
              tvget.usec == 100000);
    r = recv_from(srv, buf, 4, 0, 0, 0);
    CHECK(ok_timeout, ret_errno(r) == EAGAIN);
    CHECK(ok_timeout, poll_fd(srv, POLL_MASK, 0) == POLLOUT);
    CHECK(ok_timeout,
          sys6(SYS_setsockopt, srv, SOL_SOCKET, SO_RCVTIMEO, (i64)&tvzero,
               sizeof(tvzero), 0) == 0);
    flag("timeout", ok_timeout);

    // ---- connected client to bound server, peer names, reply ----
    int ok_connect = 1;
    i64 cc = udp_socket();
    CHECK(ok_connect, cc >= 0);
    CHECK(ok_connect, sys3(SYS_connect, cc, (i64)&addr, 16) == 0);
    CHECK(ok_connect, sys6(SYS_sendto, cc, (i64)"peer", 4, 0, 0, 0) == 4);
    memset_local(&src, 0, sizeof(src));
    srclen = sizeof(src);
    memset_local(buf, 0, sizeof(buf));
    r = recv_from(srv, buf, 16, 0, &src, &srclen);
    CHECK(ok_connect, r == 4 && memeq_l(buf, "peer", 4) && v4_loopback_raw(&src, srclen));
    CHECK(ok_connect, send_to(srv, "pong", 4, &src) == 4);
    fromlen = sizeof(from);
    memset_local(buf, 0, sizeof(buf));
    memset_local(&from, 0, sizeof(from));
    r = recv_from(cc, buf, 16, 0, &from, &fromlen);
    CHECK(ok_connect, r == 4 && memeq_l(buf, "pong", 4) && v4_loopback_port(&from, port));
    // Names are available once the host open completed.
    struct sockaddr_in_l peer;
    u32 plen = sizeof(peer);
    memset_local(&peer, 0, sizeof(peer));
    r = getname(cc, 1, &peer, &plen);
    CHECK(ok_connect, r == 0 && v4_loopback_port(&peer, port) && plen == 16);
    struct sockaddr_in_l clocal;
    u32 cllen = sizeof(clocal);
    memset_local(&clocal, 0, sizeof(clocal));
    r = getname(cc, 0, &clocal, &cllen);
    CHECK(ok_connect, r == 0 && cllen == 16 && clocal.family == AF_INET &&
                   clocal.port != 0);
    CHECK(ok_connect, src.port == clocal.port);
    CHECK(ok_connect, sys3(SYS_bind, cc, (i64)&addr, 16) == -EINVAL);
    // AF_UNSPEC clears the peer; do not assert the local port (Dinoe keeps
    // the bound port while Linux resets it to zero).
    struct sockaddr_in_l unspec;
    memset_local(&unspec, 0, sizeof(unspec));
    CHECK(ok_connect, sys3(SYS_connect, cc, (i64)&unspec, 16) == 0);
    plen = sizeof(peer);
    memset_local(&peer, 0, sizeof(peer));
    r = getname(cc, 1, &peer, &plen);
    CHECK(ok_connect, ret_errno(r) == ENOTCONN);
    close_fd(cc);
    flag("connect", ok_connect);

    // ---- close releases port: immediate bind on a fresh socket ----
    int ok_rebind = 1;
    close_fd(srv);
    i64 srv2 = udp_socket();
    CHECK(ok_rebind, srv2 >= 0);
    CHECK(ok_rebind, sys3(SYS_bind, srv2, (i64)&addr, 16) == 0);
    nlen = sizeof(name);
    memset_local(&name, 0, sizeof(name));
    r = getname(srv2, 0, &name, &nlen);
    CHECK(ok_rebind, r == 0 && nlen == 16 && v4_loopback_port(&name, port));
    close_fd(srv2);
    flag("rebind", ok_rebind);

    flag("done", all_ok);
    return all_ok ? 0 : 1;
}
