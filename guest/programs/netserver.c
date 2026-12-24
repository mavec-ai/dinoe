// End-to-end M3h2c guest fixture: deterministic host-mediated TCP server.
// Runs under Dinoe (native CLI/transport and WASM SDK transport) and on real
// Linux arm64 for differential verification. Usage:
//   netserver.elf <port>
// The guest binds 127.0.0.1:<port>, listens, and connects loopback clients to
// its own listener so no external peer process is required.
// SPDX-License-Identifier: Apache-2.0
#include "common.h"

#define SYS_fcntl 25
#define SYS_socket 198
#define SYS_socketpair 199
#define SYS_bind 200
#define SYS_listen 201
#define SYS_accept 202
#define SYS_connect 203
#define SYS_getsockname 204
#define SYS_getpeername 205
#define SYS_sendto 206
#define SYS_recvfrom 207
#define SYS_setsockopt 208
#define SYS_getsockopt 209
#define SYS_shutdown 210
#define SYS_accept4 242
#define SYS_ppoll 73
#define SYS_close 57

#define AF_INET 2
#define AF_INET6 10
#define SOCK_STREAM 1
#define SOCK_DGRAM 2
#define SOCK_NONBLOCK 04000
#define SOCK_CLOEXEC 02000000
#define O_NONBLOCK 04000
#define F_GETFD 1
#define F_GETFL 3
#define F_SETFL 4
#define IPPROTO_TCP 6
#define SOL_SOCKET 1
#define SO_REUSEADDR 2
#define SO_TYPE 3
#define SO_ERROR 4
#define SO_SNDBUF 7
#define SO_RCVBUF 8
#define SO_KEEPALIVE 9
#define SO_ACCEPTCONN 30
#define SO_PROTOCOL 38
#define SO_DOMAIN 39
#define TCP_NODELAY 1
#define MSG_NOSIGNAL 0x4000
#define SHUT_RD 0
#define SHUT_WR 1
#define POLLIN 0x001
#define POLLOUT 0x004
#define POLLERR 0x008
#define POLLHUP 0x010
#define POLLRDHUP 0x2000
#define POLL_MASK (POLLIN | POLLOUT | POLLERR | POLLHUP | POLLRDHUP)

#define EAGAIN 11
#define EFAULT 14
#define EINVAL 22
#define EPIPE 32
#define EADDRINUSE 98
#define EOPNOTSUPP 95
#define EAFNOSUPPORT 97
#define EISCONN 106
#define ENOTCONN 107
#define ECONNREFUSED 111

struct sockaddr_in_l {
    u16 family;
    u16 port;
    u8 addr[4];
    u8 zero[8];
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

// Checks accumulate with bitwise '&' so every syscall/probe still runs even
// after an earlier check fails; identical outputs are expected on Linux.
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

static void set_addr(struct sockaddr_in_l *a, u16 port) {
    memset_local(a, 0, sizeof(*a));
    a->family = AF_INET;
    a->port = htons_l(port);
    a->addr[0] = 127;
    a->addr[3] = 1;
}

static i64 tcp_socket(i32 flags) { return sys3(SYS_socket, AF_INET, SOCK_STREAM | flags, 0); }

static i64 tcp_bind(i64 fd, u16 port) {
    struct sockaddr_in_l addr;
    set_addr(&addr, port);
    return sys3(SYS_bind, fd, (i64)&addr, (i64)sizeof(addr));
}

static i64 tcp_connect(i64 fd, u16 port) {
    struct sockaddr_in_l addr;
    set_addr(&addr, port);
    return sys3(SYS_connect, fd, (i64)&addr, (i64)sizeof(addr));
}

static i64 tcp_send(i64 fd, const void *buf, u64 len, i32 flags) {
    return sys6(SYS_sendto, fd, (i64)buf, (i64)len, flags, 0, 0);
}

static i64 tcp_recv(i64 fd, void *buf, u64 len, i32 flags) {
    return sys6(SYS_recvfrom, fd, (i64)buf, (i64)len, flags, 0, 0);
}

static i64 tcp_setsockopt(i64 fd, i32 level, i32 opt, const void *val, u64 len) {
    return sys6(SYS_setsockopt, fd, level, opt, (i64)val, (i64)len, 0);
}

static i64 tcp_getsockopt(i64 fd, i32 level, i32 opt, void *val, u32 *len) {
    return sys6(SYS_getsockopt, fd, level, opt, (i64)val, (i64)len, 0);
}

static i32 get_i32_opt(i64 fd, i32 level, i32 opt) {
    i32 value = -999;
    u32 len = sizeof(value);
    i64 r = tcp_getsockopt(fd, level, opt, &value, &len);
    if (r != 0 || len != 4) return -999;
    return value;
}

static i64 getname_v4(i64 fd, int peer, struct sockaddr_in_l *addr, u32 *len) {
    return sys6(peer ? SYS_getpeername : SYS_getsockname, fd, (i64)addr, (i64)len, 0, 0, 0);
}

static i64 close_fd(i64 fd) { return sys1(SYS_close, fd); }

static i64 listen_fd(i64 fd, i32 backlog) { return sys2(SYS_listen, fd, backlog); }

static i64 accept4_fd(i64 fd, void *addr, u32 *len, i32 flags) {
    return sys4(SYS_accept4, fd, (i64)addr, (i64)len, flags);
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
    if (r < 0) return -1;
    return pfd.revents;
}

static i64 set_nonblock(i64 fd, int enable) {
    i64 fl = sys3(SYS_fcntl, fd, F_GETFL, 0);
    if (fl < 0) return fl;
    i64 next = enable ? (fl | O_NONBLOCK) : (fl & ~O_NONBLOCK);
    return sys3(SYS_fcntl, fd, F_SETFL, next);
}

static int addr_is_loopback(const struct sockaddr_in_l *addr, u16 port) {
    return addr->family == AF_INET && addr->port == htons_l(port) &&
           addr->addr[0] == 127 && addr->addr[1] == 0 && addr->addr[2] == 0 &&
           addr->addr[3] == 1;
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

    // ---- creation, defaults, fresh names and poll ----
    int ok_socket = 1;
    i64 srv = tcp_socket(0);
    CHECK(ok_socket, srv >= 0);
    struct sockaddr_in_l name;
    u32 nlen = sizeof(name);
    memset_local(&name, 0, sizeof(name));
    i64 r = getname_v4(srv, 0, &name, &nlen);
    CHECK(ok_socket, r == 0 && nlen == 16 && name.family == AF_INET && name.port == 0 &
                 name.addr[0] == 0 && name.addr[3] == 0);
    nlen = sizeof(name);
    memset_local(&name, 0, sizeof(name));
    r = getname_v4(srv, 1, &name, &nlen);
    CHECK(ok_socket, ret_errno(r) == ENOTCONN);
    CHECK(ok_socket, get_i32_opt(srv, SOL_SOCKET, SO_TYPE) == SOCK_STREAM);
    CHECK(ok_socket, get_i32_opt(srv, SOL_SOCKET, SO_DOMAIN) == AF_INET);
    CHECK(ok_socket, get_i32_opt(srv, SOL_SOCKET, SO_PROTOCOL) == IPPROTO_TCP);
    CHECK(ok_socket, get_i32_opt(srv, SOL_SOCKET, SO_ACCEPTCONN) == 0);
    CHECK(ok_socket, get_i32_opt(srv, SOL_SOCKET, SO_ERROR) == 0);
    CHECK(ok_socket, get_i32_opt(srv, SOL_SOCKET, SO_SNDBUF) > 0);
    CHECK(ok_socket, get_i32_opt(srv, SOL_SOCKET, SO_RCVBUF) > 0);
    int pm = poll_fd(srv, POLL_MASK, 0);
    CHECK(ok_socket, pm == (POLLOUT | POLLHUP));
    i32 one = 1;
    i32 zero = 0;
    CHECK(ok_socket, tcp_setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &one, 4) == 0);
    CHECK(ok_socket, tcp_setsockopt(srv, SOL_SOCKET, SO_KEEPALIVE, &one, 4) == 0);
    CHECK(ok_socket, tcp_setsockopt(srv, IPPROTO_TCP, TCP_NODELAY, &one, 4) == 0);
    // Unsupported/rejected protocol checks.
    i64 bad = sys3(SYS_socket, AF_INET, SOCK_STREAM, 17);
    CHECK(ok_socket, ret_errno(bad) == 93); // EPROTONOSUPPORT
    i32 sv[2];
    r = sys6(SYS_socketpair, AF_INET, SOCK_STREAM, 0, (i64)sv, 0, 0);
    CHECK(ok_socket, ret_errno(r) == EOPNOTSUPP);
    flag("socket", ok_socket);

    // ---- bind parsing/errors, listener options and bind conflicts ----
    int ok_bind = 1;
    struct sockaddr_in_l addr;
    set_addr(&addr, port);
    r = sys3(SYS_bind, srv, (i64)&addr, 15);
    CHECK(ok_bind, ret_errno(r) == EINVAL);
    u8 wrong6[28];
    memset_local(wrong6, 0, sizeof(wrong6));
    wrong6[0] = AF_INET6;
    r = sys3(SYS_bind, srv, (i64)wrong6, 28);
    CHECK(ok_bind, ret_errno(r) == EAFNOSUPPORT);
    r = sys3(SYS_bind, srv, (i64)&addr, 16);
    CHECK(ok_bind, r == 0);
    nlen = sizeof(name);
    memset_local(&name, 0, sizeof(name));
    r = getname_v4(srv, 0, &name, &nlen);
    CHECK(ok_bind, r == 0 && nlen == 16 && addr_is_loopback(&name, port));
    CHECK(ok_bind, tcp_setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &one, 4) == 0);
    CHECK(ok_bind, get_i32_opt(srv, SOL_SOCKET, SO_REUSEADDR) == 1);
    CHECK(ok_bind, get_i32_opt(srv, SOL_SOCKET, SO_KEEPALIVE) == 1);
    CHECK(ok_bind, get_i32_opt(srv, IPPROTO_TCP, TCP_NODELAY) == 1);
    // Second live bind of the same endpoint conflicts.
    i64 dup = tcp_socket(0);
    CHECK(ok_bind, dup >= 0);
    r = tcp_bind(dup, port);
    CHECK(ok_bind, ret_errno(r) == EADDRINUSE);
    // Second bind on an already-bound socket is EINVAL.
    r = tcp_bind(srv, port);
    CHECK(ok_bind, ret_errno(r) == EINVAL);
    close_fd(dup);
    // Bound-not-listening behavior.
    pm = poll_fd(srv, POLL_MASK, 0);
    CHECK(ok_bind, pm == (POLLOUT | POLLHUP));
    CHECK(ok_bind, get_i32_opt(srv, SOL_SOCKET, SO_ACCEPTCONN) == 0);
    r = accept4_fd(srv, 0, 0, 0);
    CHECK(ok_bind, ret_errno(r) == EINVAL);
    flag("bind", ok_bind);

    // ---- listen, backlog/repeat, errors and poll masks ----
    int ok_listen = 1;
    CHECK(ok_listen, listen_fd(srv, 4) == 0);
    CHECK(ok_listen, get_i32_opt(srv, SOL_SOCKET, SO_ACCEPTCONN) == 1);
    CHECK(ok_listen, poll_fd(srv, POLL_MASK, 0) == 0);
    CHECK(ok_listen, poll_fd(srv, POLLIN, 0) == 0);
    CHECK(ok_listen, poll_fd(srv, POLLOUT, 0) == 0);
    CHECK(ok_listen, listen_fd(srv, 4) == 0);
    r = tcp_bind(srv, port);
    CHECK(ok_listen, ret_errno(r) == EINVAL);
    // Listener operations and error codes.
    r = tcp_connect(srv, port);
    CHECK(ok_listen, ret_errno(r) == EISCONN);
    r = tcp_send(srv, "x", 1, MSG_NOSIGNAL);
    CHECK(ok_listen, ret_errno(r) == EPIPE);
    char probe_buf[4];
    r = tcp_recv(srv, probe_buf, 4, 0);
    CHECK(ok_listen, ret_errno(r) == ENOTCONN);
    nlen = sizeof(name);
    memset_local(&name, 0, sizeof(name));
    r = getname_v4(srv, 1, &name, &nlen);
    CHECK(ok_listen, ret_errno(r) == ENOTCONN);
    // Dgram listeners/accept remain unsupported.
    i64 dg = sys3(SYS_socket, AF_INET, SOCK_DGRAM, 0);
    CHECK(ok_listen, dg >= 0);
    r = listen_fd(dg, 1);
    CHECK(ok_listen, ret_errno(r) == EOPNOTSUPP);
    r = accept4_fd(dg, 0, 0, 0);
    CHECK(ok_listen, ret_errno(r) == EOPNOTSUPP);
    flag("listen", ok_listen);

    // ---- accept errors, nonblocking empty listener and flags validation ----
    int ok_accept_errors = 1;
    // Invalid accept4 flags return EINVAL even on a listening socket.
    r = accept4_fd(srv, 0, 0, 0x10);
    CHECK(ok_accept_errors, ret_errno(r) == EINVAL);
    r = accept4_fd(dg, 0, 0, 0x10);
    CHECK(ok_accept_errors, ret_errno(r) == EINVAL);
    close_fd(dg);
    i64 fresh = tcp_socket(0);
    CHECK(ok_accept_errors, fresh >= 0);
    r = accept4_fd(fresh, 0, 0, 0);
    CHECK(ok_accept_errors, ret_errno(r) == EINVAL);
    close_fd(fresh);
    CHECK(ok_accept_errors, set_nonblock(srv, 1) == 0);
    r = accept4_fd(srv, 0, 0, 0);
    CHECK(ok_accept_errors, ret_errno(r) == EAGAIN);
    CHECK(ok_accept_errors, set_nonblock(srv, 0) == 0);
    flag("accept_errors", ok_accept_errors);

    // ---- connect -> accept4 flags, names, inherited options, echo data ----
    int ok_accept = 1;
    i64 cli = tcp_socket(0);
    CHECK(ok_accept, cli >= 0);
    r = tcp_connect(cli, port);
    CHECK(ok_accept, r == 0);
    struct sockaddr_in_l cli_local;
    u32 cllen = sizeof(cli_local);
    memset_local(&cli_local, 0, sizeof(cli_local));
    r = getname_v4(cli, 0, &cli_local, &cllen);
    CHECK(ok_accept, r == 0 && cllen == 16 && cli_local.family == AF_INET &
                cli_local.addr[0] == 127 && cli_local.addr[3] == 1 && cli_local.port != 0);
    pm = poll_fd(srv, POLLIN, 1000);
    CHECK(ok_accept, pm >= 0 && (pm & POLLIN) != 0);
    CHECK(ok_accept, poll_fd(srv, POLLOUT, 0) == 0);
    struct sockaddr_in_l peer;
    u32 plen = sizeof(peer);
    memset_local(&peer, 0, sizeof(peer));
    i64 child = accept4_fd(srv, &peer, &plen, SOCK_NONBLOCK | SOCK_CLOEXEC);
    CHECK(ok_accept, child >= 0 && plen == 16);
    CHECK(ok_accept, peer.family == AF_INET && peer.port == cli_local.port &
                peer.addr[0] == 127 && peer.addr[3] == 1);
    CHECK(ok_accept, (sys3(SYS_fcntl, child, F_GETFL, 0) & O_NONBLOCK) != 0);
    CHECK(ok_accept, sys3(SYS_fcntl, child, F_GETFD, 0) == 1);
    CHECK(ok_accept, get_i32_opt(child, SOL_SOCKET, SO_ACCEPTCONN) == 0);
    CHECK(ok_accept, get_i32_opt(child, SOL_SOCKET, SO_TYPE) == SOCK_STREAM);
    CHECK(ok_accept, get_i32_opt(child, SOL_SOCKET, SO_DOMAIN) == AF_INET);
    CHECK(ok_accept, get_i32_opt(child, SOL_SOCKET, SO_PROTOCOL) == IPPROTO_TCP);
    CHECK(ok_accept, get_i32_opt(child, SOL_SOCKET, SO_ERROR) == 0);
    CHECK(ok_accept, get_i32_opt(child, SOL_SOCKET, SO_REUSEADDR) == 1);
    CHECK(ok_accept, get_i32_opt(child, SOL_SOCKET, SO_KEEPALIVE) == 1);
    CHECK(ok_accept, get_i32_opt(child, IPPROTO_TCP, TCP_NODELAY) == 1);
    struct sockaddr_in_l cname;
    u32 cnamelen = sizeof(cname);
    memset_local(&cname, 0, sizeof(cname));
    r = getname_v4(child, 0, &cname, &cnamelen);
    CHECK(ok_accept, r == 0 && cnamelen == 16 && addr_is_loopback(&cname, port));
    cnamelen = sizeof(cname);
    memset_local(&cname, 0, sizeof(cname));
    r = getname_v4(child, 1, &cname, &cnamelen);
    CHECK(ok_accept, r == 0 && cnamelen == 16 && cname.family == AF_INET &
                cname.addr[0] == 127 && cname.addr[1] == 0 && cname.addr[2] == 0 &
                cname.addr[3] == 1 && cname.port == cli_local.port);
    // Bidirectional data with poll-driven pump points.
    CHECK(ok_accept, tcp_send(cli, "ping", 4, 0) == 4);
    pm = poll_fd(child, POLLIN, 1000);
    CHECK(ok_accept, pm >= 0 && (pm & POLLIN) != 0);
    char buf[16];
    memset_local(buf, 0, sizeof(buf));
    r = tcp_recv(child, buf, 4, 0);
    CHECK(ok_accept, r == 4 && memeq_l(buf, "ping", 4));
    CHECK(ok_accept, tcp_send(child, "pong", 4, 0) == 4);
    pm = poll_fd(cli, POLLIN, 1000);
    CHECK(ok_accept, pm >= 0 && (pm & POLLIN) != 0);
    memset_local(buf, 0, sizeof(buf));
    r = tcp_recv(cli, buf, 4, 0);
    CHECK(ok_accept, r == 4 && memeq_l(buf, "pong", 4));
    // Child write shutdown yields client EOF.
    CHECK(ok_accept, sys2(SYS_shutdown, child, SHUT_WR) == 0);
    pm = poll_fd(cli, POLLIN | POLLRDHUP, 1000);
    CHECK(ok_accept, pm >= 0 && (pm & (POLLIN | POLLRDHUP)) != 0);
    r = tcp_recv(cli, buf, 4, 0);
    CHECK(ok_accept, r == 0);
    // Read shutdown side is local: child recv after shutdown(RD) is EOF.
    CHECK(ok_accept, sys2(SYS_shutdown, child, SHUT_RD) == 0);
    r = tcp_recv(child, buf, 4, 0);
    CHECK(ok_accept, r == 0);
    close_fd(child);
    close_fd(cli);
    flag("accept", ok_accept);

    // ---- default child flags (blocking/no cloexec regardless of listener) ----
    int ok_defaults = 1;
    cli = tcp_socket(0);
    CHECK(ok_defaults, cli >= 0 && tcp_connect(cli, port) == 0);
    CHECK(ok_defaults, poll_fd(srv, POLLIN, 1000) >= 0);
    child = accept4_fd(srv, 0, 0, 0);
    CHECK(ok_defaults, child >= 0);
    CHECK(ok_defaults, sys3(SYS_fcntl, child, F_GETFD, 0) == 0);
    CHECK(ok_defaults, (sys3(SYS_fcntl, child, F_GETFL, 0) & O_NONBLOCK) == 0);
    CHECK(ok_defaults, get_i32_opt(child, SOL_SOCKET, SO_REUSEADDR) == 1);
    CHECK(ok_defaults, get_i32_opt(child, SOL_SOCKET, SO_KEEPALIVE) == 1);
    CHECK(ok_defaults, get_i32_opt(child, IPPROTO_TCP, TCP_NODELAY) == 1);
    close_fd(child);
    close_fd(cli);
    flag("defaults", ok_defaults);

    // ---- accept address NULL/lenptr/cap rules and EFAULT consumption ----
    int ok_accept_addr = 1;
    cli = tcp_socket(0);
    CHECK(ok_accept_addr, cli >= 0 && tcp_connect(cli, port) == 0);
    CHECK(ok_accept_addr, poll_fd(srv, POLLIN, 1000) >= 0);
    // NULL address ignores a bad non-NULL length pointer.
    child = accept4_fd(srv, 0, (u32 *)1, 0);
    CHECK(ok_accept_addr, child >= 0);
    close_fd(child);
    close_fd(cli);
    // Non-NULL address with NULL lenptr faults and drops the queued child.
    cli = tcp_socket(0);
    CHECK(ok_accept_addr, cli >= 0 && tcp_connect(cli, port) == 0);
    CHECK(ok_accept_addr, poll_fd(srv, POLLIN, 1000) >= 0);
    struct sockaddr_in_l badaddr;
    r = accept4_fd(srv, &badaddr, 0, 0);
    CHECK(ok_accept_addr, ret_errno(r) == EFAULT);
    CHECK(ok_accept_addr, set_nonblock(srv, 1) == 0);
    r = accept4_fd(srv, 0, 0, 0);
    CHECK(ok_accept_addr, ret_errno(r) == EAGAIN);
    CHECK(ok_accept_addr, set_nonblock(srv, 0) == 0);
    r = tcp_recv(cli, buf, 4, 0);
    CHECK(ok_accept_addr, r == 0);
    close_fd(cli);
    // Cap 7 writes the sockaddr prefix and reports outlen 16, leaving the tail.
    cli = tcp_socket(0);
    CHECK(ok_accept_addr, cli >= 0 && tcp_connect(cli, port) == 0);
    struct sockaddr_in_l cli3_local;
    u32 cli3_len = sizeof(cli3_local);
    memset_local(&cli3_local, 0, sizeof(cli3_local));
    r = getname_v4(cli, 0, &cli3_local, &cli3_len);
    CHECK(ok_accept_addr, r == 0 && cli3_len == 16);
    CHECK(ok_accept_addr, poll_fd(srv, POLLIN, 1000) >= 0);
    u8 capbuf[32];
    memset_local(capbuf, 0xaa, sizeof(capbuf));
    u32 cap = 7;
    child = accept4_fd(srv, capbuf, &cap, 0);
    CHECK(ok_accept_addr, child >= 0 && cap == 16);
    CHECK(ok_accept_addr, capbuf[0] == AF_INET && capbuf[1] == 0);
    CHECK(ok_accept_addr, memeq_l(capbuf + 2, &cli3_local.port, 2));
    CHECK(ok_accept_addr, capbuf[4] == 127 && capbuf[5] == 0 &
                     capbuf[6] == 0);
    for (int i = 7; i < 16; i++) CHECK(ok_accept_addr, (capbuf[i] == 0xaa));
    close_fd(child);
    close_fd(cli);
    // NULL address leaves lenptr untouched.
    cli = tcp_socket(0);
    CHECK(ok_accept_addr, cli >= 0 && tcp_connect(cli, port) == 0);
    CHECK(ok_accept_addr, poll_fd(srv, POLLIN, 1000) >= 0);
    u32 untouched = 7;
    child = accept4_fd(srv, 0, &untouched, 0);
    CHECK(ok_accept_addr, child >= 0 && untouched == 7);
    close_fd(child);
    close_fd(cli);
    flag("accept_addr", ok_accept_addr);

    // ---- FIFO queued connections ----
    int ok_fifo = 1;
    i64 c1 = tcp_socket(0);
    i64 c2 = tcp_socket(0);
    CHECK(ok_fifo, c1 >= 0 && c2 >= 0);
    CHECK(ok_fifo, tcp_connect(c1, port) == 0);
    CHECK(ok_fifo, tcp_connect(c2, port) == 0);
    CHECK(ok_fifo, tcp_send(c1, "one", 3, 0) == 3);
    CHECK(ok_fifo, tcp_send(c2, "two", 3, 0) == 3);
    CHECK(ok_fifo, poll_fd(srv, POLLIN, 1000) >= 0);
    i64 a1 = accept4_fd(srv, 0, 0, 0);
    i64 a2 = accept4_fd(srv, 0, 0, 0);
    CHECK(ok_fifo, a1 >= 0 && a2 >= 0);
    memset_local(buf, 0, sizeof(buf));
    r = tcp_recv(a1, buf, 8, 0);
    CHECK(ok_fifo, r == 3 && memeq_l(buf, "one", 3));
    memset_local(buf, 0, sizeof(buf));
    r = tcp_recv(a2, buf, 8, 0);
    CHECK(ok_fifo, r == 3 && memeq_l(buf, "two", 3));
    close_fd(a1);
    close_fd(a2);
    close_fd(c1);
    close_fd(c2);
    flag("fifo", ok_fifo);

    // ---- listener close leaves an active accepted child usable ----
    int ok_close_listener = 1;
    cli = tcp_socket(0);
    CHECK(ok_close_listener, cli >= 0 && tcp_connect(cli, port) == 0);
    CHECK(ok_close_listener, poll_fd(srv, POLLIN, 1000) >= 0);
    child = accept4_fd(srv, 0, 0, 0);
    CHECK(ok_close_listener, child >= 0);
    close_fd(srv);
    CHECK(ok_close_listener, tcp_send(cli, "alive", 5, 0) == 5);
    memset_local(buf, 0, sizeof(buf));
    r = tcp_recv(child, buf, 8, 0);
    CHECK(ok_close_listener, r == 5 && memeq_l(buf, "alive", 5));
    CHECK(ok_close_listener, tcp_send(child, "ok", 2, 0) == 2);
    memset_local(buf, 0, sizeof(buf));
    r = tcp_recv(cli, buf, 4, 0);
    CHECK(ok_close_listener, r == 2 && memeq_l(buf, "ok", 2));
    close_fd(child);
    close_fd(cli);
    flag("close_listener", ok_close_listener);

    puts("done=1\n");
    return all_ok ? 0 : 1;
}
