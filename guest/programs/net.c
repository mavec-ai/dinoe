// End-to-end M3h2a guest fixture: deterministic host-mediated TCP client.
// Runs under Dinoe (native CLI/transport and WASM SDK transport) and on real
// Linux arm64 for differential verification. Usage:
//   net.elf <echo_port> <refused_port>
// SPDX-License-Identifier: Apache-2.0
#include "common.h"

#define SYS_socket 198
#define SYS_socketpair 199
#define SYS_connect 203
#define SYS_getsockname 204
#define SYS_getpeername 205
#define SYS_sendto 206
#define SYS_recvfrom 207
#define SYS_setsockopt 208
#define SYS_getsockopt 209
#define SYS_shutdown 210
#define SYS_ppoll 73
#define SYS_read 63
#define SYS_write 64

#define AF_INET 2
#define SOCK_STREAM 1
#define SOCK_NONBLOCK 04000
#define IPPROTO_TCP 6
#define SOL_SOCKET 1
#define SO_REUSEADDR 2
#define SO_TYPE 3
#define SO_ERROR 4
#define SO_SNDBUF 7
#define SO_RCVBUF 8
#define SO_KEEPALIVE 9
#define SO_RCVTIMEO 20
#define SO_SNDTIMEO 21
#define SO_ACCEPTCONN 30
#define SO_PROTOCOL 38
#define SO_DOMAIN 39
#define TCP_NODELAY 1
#define MSG_PEEK 2
#define MSG_DONTWAIT 0x40
#define MSG_NOSIGNAL 0x4000
#define SHUT_RD 0
#define SHUT_WR 1
#define POLLIN 0x001
#define POLLOUT 0x004
#define POLLERR 0x008
#define POLLHUP 0x010
#define POLLRDHUP 0x2000

#define EAGAIN 11
#define EFAULT 14
#define EINVAL 22
#define EDOM 33
#define EPIPE 32
#define EPROTONOSUPPORT 93
#define EOPNOTSUPP 95
#define EAFNOSUPPORT 97
#define ENOTCONN 107
#define ECONNREFUSED 111
#define EINPROGRESS 115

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

struct sockopt_tv_l {
    i64 sec;
    i64 usec;
};

static int all_ok = 1;

static void flag(const char *name, int ok) {
    if (!ok) all_ok = 0;
    puts(name);
    puts(ok ? "=1\n" : "=0\n");
}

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

static i64 tcp_recv_src(
    i64 fd,
    void *buf,
    u64 len,
    i32 flags,
    struct sockaddr_in_l *src,
    u32 *srclen
) {
    return sys6(SYS_recvfrom, fd, (i64)buf, (i64)len, flags, (i64)src, (i64)srclen);
}

static i64 tcp_setsockopt(i64 fd, i32 level, i32 opt, const void *val, u64 len) {
    return sys6(SYS_setsockopt, fd, level, opt, (i64)val, (i64)len, 0);
}

static i64 tcp_getsockopt(i64 fd, i32 level, i32 opt, void *val, u32 *len) {
    return sys6(SYS_getsockopt, fd, level, opt, (i64)val, (i64)len, 0);
}

static i64 tcp_getname(i64 fd, int peer, struct sockaddr_in_l *addr, u32 *len) {
    return sys6(peer ? SYS_getpeername : SYS_getsockname, fd, (i64)addr, (i64)len, 0, 0, 0);
}

static i64 close_fd(i64 fd) { return sys1(SYS_close, fd); }

static i32 get_i32_opt(i64 fd, i32 level, i32 opt) {
    i32 value = -999;
    u32 len = sizeof(value);
    i64 r = tcp_getsockopt(fd, level, opt, &value, &len);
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

static int verify_peer(i64 fd, u16 port) {
    struct sockaddr_in_l addr;
    u32 len = sizeof(addr);
    memset_local(&addr, 0, sizeof(addr));
    if (tcp_getname(fd, 1, &addr, &len) != 0 || len != 16) return 0;
    if (addr.family != AF_INET || addr.port != htons_l(port)) return 0;
    if (addr.addr[0] != 127 || addr.addr[1] != 0 || addr.addr[2] != 0 || addr.addr[3] != 1) {
        return 0;
    }
    return 1;
}

DINOE_ENTRY {
    u64 argc = initial_sp[0];
    if (argc < 3) {
        flag("args", 0);
        return 1;
    }
    u16 echo_port = parse_u16((const char *)initial_sp[2]);
    u16 refused_port = parse_u16((const char *)initial_sp[3]);
    if (echo_port == 0 || refused_port == 0) {
        flag("args", 0);
        return 1;
    }

    // ---- socket creation / protocol validation ----
    int ok_socket = 1;
    i64 fo = tcp_socket(0);
    ok_socket = ok_socket && fo >= 0;
    // Fresh unconnected poll is POLLOUT|POLLHUP (0x14) on Linux 6.8.
    int fresh_poll = poll_fd(fo, POLLIN | POLLOUT | POLLERR | POLLHUP | POLLRDHUP, 0);
    ok_socket = ok_socket && fresh_poll == (POLLOUT | POLLHUP);

    i64 r = sys3(SYS_socket, AF_INET, SOCK_STREAM, 17);
    ok_socket = ok_socket && ret_errno(r) == EPROTONOSUPPORT;
    i32 sv[2];
    r = sys6(SYS_socketpair, AF_INET, SOCK_STREAM, 0, (i64)sv, 0, 0);
    ok_socket = ok_socket && ret_errno(r) == EOPNOTSUPP;

    // ---- options matrix on the fresh socket ----
    int ok_options = 1;
    ok_options = ok_options && get_i32_opt(fo, SOL_SOCKET, SO_TYPE) == SOCK_STREAM;
    ok_options = ok_options && get_i32_opt(fo, SOL_SOCKET, SO_DOMAIN) == AF_INET;
    ok_options = ok_options && get_i32_opt(fo, SOL_SOCKET, SO_PROTOCOL) == IPPROTO_TCP;
    ok_options = ok_options && get_i32_opt(fo, SOL_SOCKET, SO_ERROR) == 0;
    ok_options = ok_options && get_i32_opt(fo, SOL_SOCKET, SO_ACCEPTCONN) == 0;
    ok_options = ok_options && get_i32_opt(fo, SOL_SOCKET, SO_SNDBUF) > 0;
    ok_options = ok_options && get_i32_opt(fo, SOL_SOCKET, SO_RCVBUF) > 0;
    i32 one = 1;
    i32 zero = 0;
    ok_options = ok_options && tcp_setsockopt(fo, SOL_SOCKET, SO_REUSEADDR, &one, 4) == 0;
    ok_options = ok_options && get_i32_opt(fo, SOL_SOCKET, SO_REUSEADDR) == 1;
    ok_options = ok_options && tcp_setsockopt(fo, SOL_SOCKET, SO_KEEPALIVE, &one, 4) == 0;
    ok_options = ok_options && get_i32_opt(fo, SOL_SOCKET, SO_KEEPALIVE) == 1;
    ok_options = ok_options && tcp_setsockopt(fo, IPPROTO_TCP, TCP_NODELAY, &one, 4) == 0;
    ok_options = ok_options && get_i32_opt(fo, IPPROTO_TCP, TCP_NODELAY) == 1;
    ok_options = ok_options && tcp_setsockopt(fo, IPPROTO_TCP, TCP_NODELAY, &zero, 4) == 0;
    ok_options = ok_options && get_i32_opt(fo, IPPROTO_TCP, TCP_NODELAY) == 0;

    struct sockopt_tv_l tv;
    tv.sec = 1;
    tv.usec = 500000;
    ok_options = ok_options && tcp_setsockopt(fo, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) == 0;
    memset_local(&tv, 0, sizeof(tv));
    u32 tvlen = sizeof(tv);
    ok_options = ok_options && tcp_getsockopt(fo, SOL_SOCKET, SO_RCVTIMEO, &tv, &tvlen) == 0;
    ok_options = ok_options && tvlen == sizeof(tv) && tv.sec == 1 && tv.usec == 500000;
    r = tcp_setsockopt(fo, SOL_SOCKET, SO_RCVTIMEO, &tv, 8);
    ok_options = ok_options && ret_errno(r) == EINVAL;
    struct sockopt_tv_l badtv;
    badtv.sec = 0;
    badtv.usec = 1000000;
    r = tcp_setsockopt(fo, SOL_SOCKET, SO_RCVTIMEO, &badtv, sizeof(badtv));
    ok_options = ok_options && ret_errno(r) == EDOM;
    badtv.sec = 0;
    badtv.usec = 0;
    ok_options = ok_options && tcp_setsockopt(fo, SOL_SOCKET, SO_SNDTIMEO, &badtv, sizeof(badtv)) == 0;
    ok_options = ok_options && tcp_setsockopt(fo, SOL_SOCKET, SO_RCVTIMEO, &badtv, sizeof(badtv)) == 0;

    // ---- unconnected names/errors/malformed sockaddr ----
    int ok_unconnected = 1;
    struct sockaddr_in_l addr;
    u32 len = sizeof(addr);
    memset_local(&addr, 0, sizeof(addr));
    r = tcp_getname(fo, 0, &addr, &len);
    ok_unconnected = ok_unconnected && r == 0 && len == 16 && addr.family == AF_INET;
    ok_unconnected = ok_unconnected && addr.port == 0 && addr.addr[0] == 0 && addr.addr[1] == 0;
    ok_unconnected = ok_unconnected && addr.addr[2] == 0 && addr.addr[3] == 0;
    len = sizeof(addr);
    r = tcp_getname(fo, 1, &addr, &len);
    ok_unconnected = ok_unconnected && ret_errno(r) == ENOTCONN;
    u8 one_byte = 0;
    r = tcp_send(fo, &one_byte, 1, MSG_DONTWAIT | MSG_NOSIGNAL);
    ok_unconnected = ok_unconnected && ret_errno(r) == EPIPE;
    r = tcp_recv(fo, &one_byte, 1, MSG_DONTWAIT);
    ok_unconnected = ok_unconnected && ret_errno(r) == ENOTCONN;
    r = sys2(SYS_shutdown, fo, SHUT_RD);
    ok_unconnected = ok_unconnected && ret_errno(r) == ENOTCONN;
    set_addr(&addr, echo_port);
    r = sys3(SYS_connect, fo, (i64)&addr, 15);
    ok_unconnected = ok_unconnected && ret_errno(r) == EINVAL;
    r = sys3(SYS_connect, fo, 0, 16);
    ok_unconnected = ok_unconnected && ret_errno(r) == EFAULT;
    u8 wrong_family[28];
    memset_local(wrong_family, 0, sizeof(wrong_family));
    wrong_family[0] = 10; // AF_INET6 on an AF_INET socket
    wrong_family[1] = 0;
    r = sys3(SYS_connect, fo, (i64)wrong_family, 28);
    ok_unconnected = ok_unconnected && ret_errno(r) == EAFNOSUPPORT;
    close_fd(fo);

    // ---- blocking echo connection, source name, PEEK, timeout, half-close ----
    int ok_blocking = 1;
    int ok_timeout = 1;
    int ok_shutdown = 1;
    i64 fd = tcp_socket(0);
    ok_blocking = ok_blocking && fd >= 0;
    ok_blocking = ok_blocking && tcp_setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, 4) == 0;
    r = tcp_connect(fd, echo_port);
    ok_blocking = ok_blocking && r == 0;
    ok_blocking = ok_blocking && verify_peer(fd, echo_port);
    struct sockaddr_in_l local;
    u32 llen = sizeof(local);
    memset_local(&local, 0, sizeof(local));
    r = tcp_getname(fd, 0, &local, &llen);
    ok_blocking = ok_blocking && r == 0 && llen == 16 && local.family == AF_INET;
    ok_blocking = ok_blocking && local.port != 0;
    ok_blocking = ok_blocking && local.addr[0] == 127 && local.addr[3] == 1;
    ok_blocking = ok_blocking && get_i32_opt(fd, IPPROTO_TCP, TCP_NODELAY) == 1;

    r = tcp_send(fd, "ping", 4, MSG_NOSIGNAL);
    ok_blocking = ok_blocking && r == 4;
    char buf[16];
    memset_local(buf, 0, sizeof(buf));
    struct sockaddr_in_l src;
    u32 srclen = sizeof(src);
    memset_local(&src, 0, sizeof(src));
    r = tcp_recv_src(fd, buf, 4, 0, &src, &srclen);
    ok_blocking = ok_blocking && r == 4 && memeq_l(buf, "pong", 4);
    // Linux TCP recvfrom does not populate a source address (reports length 0).
    ok_blocking = ok_blocking && srclen == 0;
    r = tcp_recv(fd, buf, 4, MSG_PEEK);
    ok_blocking = ok_blocking && r == 4 && memeq_l(buf, "peek", 4);
    r = tcp_recv(fd, buf, 4, 0);
    ok_blocking = ok_blocking && r == 4 && memeq_l(buf, "peek", 4);

    struct sockopt_tv_l tv100;
    tv100.sec = 0;
    tv100.usec = 100000;
    ok_timeout = ok_timeout &&
        tcp_setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv100, sizeof(tv100)) == 0;
    r = tcp_recv(fd, buf, 1, 0);
    ok_timeout = ok_timeout && ret_errno(r) == EAGAIN;
    struct sockopt_tv_l tvzero;
    tvzero.sec = 0;
    tvzero.usec = 0;
    ok_timeout = ok_timeout &&
        tcp_setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tvzero, sizeof(tvzero)) == 0;

    r = tcp_send(fd, "half", 4, MSG_NOSIGNAL);
    ok_shutdown = ok_shutdown && r == 4;
    memset_local(buf, 0, sizeof(buf));
    r = tcp_recv(fd, buf, 3, 0);
    ok_shutdown = ok_shutdown && r == 3 && memeq_l(buf, "bye", 3);
    r = sys2(SYS_shutdown, fd, SHUT_WR);
    ok_shutdown = ok_shutdown && r == 0;
    r = tcp_send(fd, "x", 1, MSG_NOSIGNAL);
    ok_shutdown = ok_shutdown && ret_errno(r) == EPIPE;
    r = tcp_recv(fd, buf, 3, 0);
    ok_shutdown = ok_shutdown && r == 0;
    int pm = poll_fd(fd, POLLIN | POLLOUT | POLLERR | POLLHUP | POLLRDHUP, 0);
    ok_shutdown = ok_shutdown && pm >= 0 && (pm & (POLLIN | POLLRDHUP)) == (POLLIN | POLLRDHUP);
    close_fd(fd);

    // ---- nonblocking connect + poll + write/read syscalls ----
    int ok_nonblock = 1;
    fd = tcp_socket(SOCK_NONBLOCK);
    ok_nonblock = ok_nonblock && fd >= 0;
    r = tcp_connect(fd, echo_port);
    ok_nonblock = ok_nonblock && (r == 0 || ret_errno(r) == EINPROGRESS);
    if (r < 0) {
        pm = poll_fd(fd, POLLIN | POLLOUT | POLLERR | POLLHUP, 1000);
        ok_nonblock = ok_nonblock && pm >= 0 && (pm & POLLOUT) != 0 && (pm & POLLERR) == 0;
    }
    ok_nonblock = ok_nonblock && get_i32_opt(fd, SOL_SOCKET, SO_ERROR) == 0;
    ok_nonblock = ok_nonblock && verify_peer(fd, echo_port);
    r = sys3(SYS_write, fd, (i64)"nb", 2);
    ok_nonblock = ok_nonblock && r == 2;
    pm = poll_fd(fd, POLLIN, 1000);
    ok_nonblock = ok_nonblock && pm >= 0 && (pm & POLLIN) != 0;
    memset_local(buf, 0, sizeof(buf));
    r = sys3(SYS_read, fd, (i64)buf, 2);
    ok_nonblock = ok_nonblock && r == 2 && memeq_l(buf, "nb", 2);
    r = sys2(SYS_shutdown, fd, SHUT_WR);
    ok_nonblock = ok_nonblock && r == 0;
    close_fd(fd);

    // ---- refused blocking and nonblocking connect ----
    int ok_refused = 1;
    fd = tcp_socket(0);
    ok_refused = ok_refused && fd >= 0;
    r = tcp_connect(fd, refused_port);
    ok_refused = ok_refused && ret_errno(r) == ECONNREFUSED;
    close_fd(fd);
    fd = tcp_socket(SOCK_NONBLOCK);
    ok_refused = ok_refused && fd >= 0;
    r = tcp_connect(fd, refused_port);
    ok_refused = ok_refused && ret_errno(r) == EINPROGRESS;
    if (r < 0) {
        pm = poll_fd(fd, POLLOUT | POLLIN | POLLERR | POLLHUP, 1000);
        ok_refused = ok_refused && pm >= 0 && (pm & POLLERR) != 0;
        i32 serr = get_i32_opt(fd, SOL_SOCKET, SO_ERROR);
        ok_refused = ok_refused && serr == ECONNREFUSED;
        i32 serr2 = get_i32_opt(fd, SOL_SOCKET, SO_ERROR);
        ok_refused = ok_refused && serr2 == 0;
    }
    close_fd(fd);

    flag("socket", ok_socket);
    flag("options", ok_options);
    flag("unconnected", ok_unconnected);
    flag("blocking", ok_blocking);
    flag("timeout", ok_timeout);
    flag("shutdown", ok_shutdown);
    flag("nonblocking", ok_nonblock);
    flag("refused", ok_refused);
    flag("done", all_ok);
    return all_ok ? 0 : 1;
}
