// End-to-end M3h2b guest fixture: deterministic host-mediated UDP client.
// Runs under Dinoe (native CLI/transport and WASM SDK transport) and on real
// Linux arm64 for differential verification. Usage:
//   netudp.elf <echo_port> <other_port>
// Both ports run echo servers on 127.0.0.1; 127.0.0.1:1 is an allowed closed
// port used for unconnected send/EMSGSIZE checks.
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
#define SYS_epoll_create1 20
#define SYS_epoll_ctl 21
#define SYS_epoll_pwait 22
#define SYS_ppoll 73
#define SYS_read 63
#define SYS_write 64
#define SYS_readv 65
#define SYS_writev 66
#define SYS_close 57

#define AF_INET 2
#define AF_INET6 10
#define SOCK_DGRAM 2
#define SOCK_STREAM 1
#define SOCK_NONBLOCK 04000
#define SOCK_SEQPACKET 5
#define IPPROTO_TCP 6
#define IPPROTO_UDP 17
#define IPPROTO_IPV6 41
#define IPV6_V6ONLY 26
#define SOL_SOCKET 1
#define SO_REUSEADDR 2
#define SO_TYPE 3
#define SO_ERROR 4
#define SO_BROADCAST 6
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
#define MSG_TRUNC 0x20
#define MSG_DONTWAIT 0x40
#define MSG_WAITALL 0x100
#define MSG_NOSIGNAL 0x4000
#define SHUT_RD 0
#define SHUT_WR 1
#define SHUT_RDWR 2
#define POLLIN 0x001
#define POLLOUT 0x004
#define POLLERR 0x008
#define POLLHUP 0x010
#define POLLRDHUP 0x2000
#define EPOLLIN 0x001
#define EPOLLOUT 0x004
#define EPOLL_CTL_ADD 1
#define EPOLL_CTL_DEL 2

#define EAGAIN 11
#define EFAULT 14
#define EINVAL 22
#define EDOM 33
#define EPIPE 32
#define EACCES 13
#define EMSGSIZE 90
#define EDESTADDRREQ 89
#define ENOPROTOOPT 92
#define EPROTONOSUPPORT 93
#define ESOCKTNOSUPPORT 94
#define EOPNOTSUPP 95
#define EAFNOSUPPORT 97
#define ENOTCONN 107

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

struct epoll_event_l {
    u32 events;
    u32 pad;
    u64 data;
};

static int all_ok = 1;
static u8 big[65508];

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

static i64 udp_socket(i32 flags) {
    return sys3(SYS_socket, AF_INET, SOCK_DGRAM | flags, 0);
}

static i64 udp_connect(i64 fd, u16 port) {
    struct sockaddr_in_l addr;
    set_addr(&addr, port);
    return sys3(SYS_connect, fd, (i64)&addr, (i64)sizeof(addr));
}

static i64 udp_send_peer(i64 fd, const void *buf, u64 len, i32 flags) {
    return sys6(SYS_sendto, fd, (i64)buf, (i64)len, flags, 0, 0);
}

static i64 udp_send_to(i64 fd, const void *buf, u64 len, i32 flags, u16 port) {
    struct sockaddr_in_l addr;
    set_addr(&addr, port);
    return sys6(SYS_sendto, fd, (i64)buf, (i64)len, flags, (i64)&addr, 16);
}

static i64 udp_recv(i64 fd, void *buf, u64 len, i32 flags) {
    return sys6(SYS_recvfrom, fd, (i64)buf, (i64)len, flags, 0, 0);
}

static i64 udp_recv_src(
    i64 fd,
    void *buf,
    u64 len,
    i32 flags,
    void *src,
    u32 *srclen
) {
    return sys6(SYS_recvfrom, fd, (i64)buf, (i64)len, flags, (i64)src, (i64)srclen);
}

static i64 udp_setsockopt(i64 fd, i32 level, i32 opt, const void *val, u64 len) {
    return sys6(SYS_setsockopt, fd, level, opt, (i64)val, (i64)len, 0);
}

static i64 udp_getsockopt(i64 fd, i32 level, i32 opt, void *val, u32 *len) {
    return sys6(SYS_getsockopt, fd, level, opt, (i64)val, (i64)len, 0);
}

static i64 udp_getname(i64 fd, int peer, void *addr, u32 *len) {
    return sys6(peer ? SYS_getpeername : SYS_getsockname, fd, (i64)addr, (i64)len, 0, 0, 0);
}

static i64 close_fd(i64 fd) { return sys1(SYS_close, fd); }

static i32 get_i32_opt(i64 fd, i32 level, i32 opt) {
    i32 value = -999;
    u32 len = sizeof(value);
    i64 r = udp_getsockopt(fd, level, opt, &value, &len);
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

static int verify_peer_port(i64 fd, u16 port) {
    struct sockaddr_in_l addr;
    u32 len = sizeof(addr);
    memset_local(&addr, 0, sizeof(addr));
    if (udp_getname(fd, 1, &addr, &len) != 0 || len != 16) return 0;
    if (addr.family != AF_INET || addr.port != htons_l(port)) return 0;
    return addr.addr[0] == 127 && addr.addr[1] == 0 && addr.addr[2] == 0 && addr.addr[3] == 1;
}

static int check_src_port(const struct sockaddr_in_l *src, u32 srclen, u16 port) {
    return srclen == 16 && src->family == AF_INET && src->port == htons_l(port) &&
           src->addr[0] == 127 && src->addr[1] == 0 && src->addr[2] == 0 && src->addr[3] == 1;
}

DINOE_ENTRY {
    u64 argc = initial_sp[0];
    if (argc < 3) {
        flag("args", 0);
        return 1;
    }
    u16 echo_port = parse_u16((const char *)initial_sp[2]);
    u16 other_port = parse_u16((const char *)initial_sp[3]);
    if (echo_port == 0 || other_port == 0) {
        flag("args", 0);
        return 1;
    }
    const u16 closed_port = 1;

    // ---- socket creation / protocol validation / options / fresh names ----
    int ok_socket = 1;
    i64 fo = udp_socket(0);
    ok_socket = ok_socket && fo >= 0;
    i64 r = sys3(SYS_socket, AF_INET, SOCK_DGRAM, IPPROTO_TCP);
    ok_socket = ok_socket && ret_errno(r) == EPROTONOSUPPORT;
    r = sys3(SYS_socket, AF_INET, SOCK_DGRAM, 99);
    ok_socket = ok_socket && ret_errno(r) == EPROTONOSUPPORT;
    r = sys3(SYS_socket, AF_INET, SOCK_STREAM, IPPROTO_UDP);
    ok_socket = ok_socket && ret_errno(r) == EPROTONOSUPPORT;
    r = sys3(SYS_socket, AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    ok_socket = ok_socket && r >= 0;
    if (r >= 0) close_fd(r);
    r = sys3(SYS_socket, AF_INET, SOCK_SEQPACKET, 0);
    ok_socket = ok_socket && ret_errno(r) == ESOCKTNOSUPPORT;
    i32 sv[2];
    r = sys6(SYS_socketpair, AF_INET, SOCK_DGRAM, 0, (i64)sv, 0, 0);
    ok_socket = ok_socket && ret_errno(r) == EOPNOTSUPP;
    i64 fo6 = sys3(SYS_socket, AF_INET6, SOCK_DGRAM, 0);
    ok_socket = ok_socket && fo6 >= 0;
    ok_socket = ok_socket && get_i32_opt(fo6, SOL_SOCKET, SO_DOMAIN) == AF_INET6;
    ok_socket = ok_socket && get_i32_opt(fo6, SOL_SOCKET, SO_TYPE) == SOCK_DGRAM;
    ok_socket = ok_socket && get_i32_opt(fo6, SOL_SOCKET, SO_PROTOCOL) == IPPROTO_UDP;
    ok_socket = ok_socket && get_i32_opt(fo6, IPPROTO_IPV6, IPV6_V6ONLY) == 0;
    i32 one = 1;
    i32 zero = 0;
    ok_socket = ok_socket &&
        udp_setsockopt(fo6, IPPROTO_IPV6, IPV6_V6ONLY, &one, 4) == 0 &&
        get_i32_opt(fo6, IPPROTO_IPV6, IPV6_V6ONLY) == 1 &&
        udp_setsockopt(fo6, IPPROTO_IPV6, IPV6_V6ONLY, &zero, 4) == 0 &&
        get_i32_opt(fo6, IPPROTO_IPV6, IPV6_V6ONLY) == 0;

    int ok_options = 1;
    ok_options = ok_options && get_i32_opt(fo, SOL_SOCKET, SO_TYPE) == SOCK_DGRAM;
    ok_options = ok_options && get_i32_opt(fo, SOL_SOCKET, SO_DOMAIN) == AF_INET;
    ok_options = ok_options && get_i32_opt(fo, SOL_SOCKET, SO_PROTOCOL) == IPPROTO_UDP;
    ok_options = ok_options && get_i32_opt(fo, SOL_SOCKET, SO_ERROR) == 0;
    ok_options = ok_options && get_i32_opt(fo, SOL_SOCKET, SO_ACCEPTCONN) == 0;
    ok_options = ok_options && get_i32_opt(fo, SOL_SOCKET, SO_SNDBUF) > 0;
    ok_options = ok_options && get_i32_opt(fo, SOL_SOCKET, SO_RCVBUF) > 0;
    ok_options = ok_options &&
        udp_setsockopt(fo, SOL_SOCKET, SO_REUSEADDR, &one, 4) == 0 &&
        get_i32_opt(fo, SOL_SOCKET, SO_REUSEADDR) == 1;
    ok_options = ok_options &&
        udp_setsockopt(fo, SOL_SOCKET, SO_BROADCAST, &one, 4) == 0 &&
        get_i32_opt(fo, SOL_SOCKET, SO_BROADCAST) == 1;
    ok_options = ok_options &&
        udp_setsockopt(fo, SOL_SOCKET, SO_KEEPALIVE, &one, 4) == 0 &&
        get_i32_opt(fo, SOL_SOCKET, SO_KEEPALIVE) == 1;
    r = udp_setsockopt(fo, IPPROTO_TCP, TCP_NODELAY, &one, 4);
    ok_options = ok_options && ret_errno(r) == ENOPROTOOPT;
    struct sockopt_tv_l tv;
    tv.sec = 1;
    tv.usec = 500000;
    ok_options = ok_options &&
        udp_setsockopt(fo, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) == 0;
    memset_local(&tv, 0, sizeof(tv));
    u32 tvlen = sizeof(tv);
    ok_options = ok_options &&
        udp_getsockopt(fo, SOL_SOCKET, SO_RCVTIMEO, &tv, &tvlen) == 0 &&
        tvlen == sizeof(tv) && tv.sec == 1 && tv.usec == 500000;
    r = udp_setsockopt(fo, SOL_SOCKET, SO_RCVTIMEO, &tv, 8);
    ok_options = ok_options && ret_errno(r) == EINVAL;
    struct sockopt_tv_l badtv;
    badtv.sec = 0;
    badtv.usec = 1000000;
    r = udp_setsockopt(fo, SOL_SOCKET, SO_RCVTIMEO, &badtv, sizeof(badtv));
    ok_options = ok_options && ret_errno(r) == EDOM;
    struct sockopt_tv_l tvzero;
    tvzero.sec = 0;
    tvzero.usec = 0;
    ok_options = ok_options &&
        udp_setsockopt(fo, SOL_SOCKET, SO_RCVTIMEO, &tvzero, sizeof(tvzero)) == 0 &&
        get_i32_opt(fo, SOL_SOCKET, SO_ERROR) == 0;

    int ok_names = 1;
    struct sockaddr_in_l addr;
    u32 len = sizeof(addr);
    memset_local(&addr, 0, sizeof(addr));
    r = udp_getname(fo, 0, &addr, &len);
    ok_names = ok_names && r == 0 && len == 16 && addr.family == AF_INET && addr.port == 0;
    ok_names = ok_names && addr.addr[0] == 0 && addr.addr[3] == 0;
    len = sizeof(addr);
    r = udp_getname(fo, 1, &addr, &len);
    ok_names = ok_names && ret_errno(r) == ENOTCONN;
    u8 addr6[28];
    memset_local(addr6, 0, sizeof(addr6));
    u32 len6 = sizeof(addr6);
    r = udp_getname(fo6, 0, addr6, &len6);
    ok_names = ok_names && r == 0 && len6 == 28 && addr6[0] == AF_INET6 && addr6[1] == 0;
    ok_names = ok_names && addr6[2] == 0 && addr6[3] == 0;
    len6 = sizeof(addr6);
    r = udp_getname(fo6, 1, addr6, &len6);
    ok_names = ok_names && ret_errno(r) == ENOTCONN;

    // ---- malformed sockaddr/length matrices on a fresh unconnected socket ----
    int ok_malformed = 1;
    i64 fm = udp_socket(0);
    ok_malformed = ok_malformed && fm >= 0;
    r = sys3(SYS_connect, fm, 0, 0);
    ok_malformed = ok_malformed && ret_errno(r) == EINVAL;
    r = sys3(SYS_connect, fm, 0, 16);
    ok_malformed = ok_malformed && ret_errno(r) == EFAULT;
    set_addr(&addr, echo_port);
    r = sys3(SYS_connect, fm, (i64)&addr, 15);
    ok_malformed = ok_malformed && ret_errno(r) == EINVAL;
    set_addr(&addr, 0);
    r = sys6(SYS_sendto, fm, (i64)"x", 1, 0, (i64)&addr, 16);
    ok_malformed = ok_malformed && ret_errno(r) == EINVAL;
    u8 wrong6[28];
    memset_local(wrong6, 0, sizeof(wrong6));
    wrong6[0] = AF_INET6;
    r = sys3(SYS_connect, fm, (i64)wrong6, 24);
    ok_malformed = ok_malformed && ret_errno(r) == EAFNOSUPPORT;
    r = sys3(SYS_connect, fm, (i64)wrong6, 16);
    ok_malformed = ok_malformed && ret_errno(r) == EINVAL;
    u8 unspec[16];
    memset_local(unspec, 0, sizeof(unspec));
    u8 onebyte = 1;
    r = sys6(SYS_sendto, fm, (i64)&onebyte, 1, 0, (i64)&addr, 0);
    ok_malformed = ok_malformed && ret_errno(r) == EINVAL;
    set_addr(&addr, echo_port);
    r = sys6(SYS_sendto, fm, (i64)&onebyte, 1, 0, (i64)&addr, 15);
    ok_malformed = ok_malformed && ret_errno(r) == EINVAL;
    r = sys6(SYS_sendto, fm, (i64)&onebyte, 1, 0, (i64)unspec, 16);
    ok_malformed = ok_malformed && ret_errno(r) == EAFNOSUPPORT;
    r = sys6(SYS_sendto, fm, (i64)&onebyte, 1, 0, 0, 0);
    ok_malformed = ok_malformed && ret_errno(r) == EDESTADDRREQ;
    r = sys6(SYS_sendto, fm, (i64)&onebyte, 1, 0, (i64)wrong6, 24);
    ok_malformed = ok_malformed && ret_errno(r) == EAFNOSUPPORT;
    // Linux move_addr_to_kernel rejects addrlen outside signed 0..=128.
    set_addr(&addr, echo_port);
    r = sys3(SYS_connect, fm, (i64)&addr, 129);
    ok_malformed = ok_malformed && ret_errno(r) == EINVAL;
    r = sys3(SYS_connect, fm, 0, 129);
    ok_malformed = ok_malformed && ret_errno(r) == EINVAL;
    r = sys6(SYS_sendto, fm, (i64)&onebyte, 1, 0, (i64)&addr, 129);
    ok_malformed = ok_malformed && ret_errno(r) == EINVAL;
    r = sys3(SYS_connect, fm, (i64)&addr, 0xffffffffULL);
    ok_malformed = ok_malformed && ret_errno(r) == EINVAL;
    close_fd(fm);
    close_fd(fo6);

    // ---- unconnected data plane: echo, source, truncation, flags, EFAULT ----
    int ok_unconn = 1;
    int ok_source = 1;
    int ok_zero = 1;
    int ok_peek = 1;
    int ok_trunc = 1;
    int ok_count0 = 1;
    int ok_waitall = 1;
    int ok_efault = 1;
    char buf[64];
    struct sockaddr_in_l src;
    u32 srclen;
    r = udp_send_to(fo, "hello", 5, 0, echo_port);
    ok_unconn = ok_unconn && r == 5;
    memset_local(buf, 0, sizeof(buf));
    memset_local(&src, 0, sizeof(src));
    srclen = sizeof(src);
    r = udp_recv_src(fo, buf, 16, 0, &src, &srclen);
    ok_unconn = ok_unconn && r == 5 && memeq_l(buf, "hello", 5);
    ok_unconn = ok_unconn && check_src_port(&src, srclen, echo_port);

    // Source address capacity truncation still reports full outlen 16.
    u8 addrbuf[32];
    memset_local(addrbuf, 0xaa, sizeof(addrbuf));
    u32 cap = 7;
    r = udp_send_to(fo, "abc", 3, 0, echo_port);
    ok_source = ok_source && r == 3;
    r = sys6(SYS_recvfrom, fo, (i64)buf, 8, 0, (i64)addrbuf, (i64)&cap);
    ok_source = ok_source && r == 3 && memeq_l(buf, "abc", 3) && cap == 16;
    ok_source = ok_source && addrbuf[0] == AF_INET && addrbuf[1] == 0;
    ok_source = ok_source && addrbuf[2] == (u8)(echo_port >> 8) &&
                 addrbuf[3] == (u8)(echo_port & 0xff);
    // NULL address ignores a non-NULL length pointer.
    u32 untouched = 16;
    r = udp_send_to(fo, "abc", 3, 0, echo_port);
    ok_source = ok_source && r == 3;
    r = sys6(SYS_recvfrom, fo, (i64)buf, 8, 0, 0, (i64)&untouched);
    ok_source = ok_source && r == 3 && untouched == 16;

    // Zero-length datagram is distinct from an empty queue.
    r = udp_send_to(fo, "", 0, 0, echo_port);
    ok_zero = ok_zero && r == 0;
    memset_local(&src, 0, sizeof(src));
    srclen = sizeof(src);
    r = udp_recv_src(fo, buf, sizeof(buf), 0, &src, &srclen);
    ok_zero = ok_zero && r == 0 && check_src_port(&src, srclen, echo_port);
    r = udp_recv(fo, buf, 4, MSG_DONTWAIT);
    ok_zero = ok_zero && ret_errno(r) == EAGAIN;

    // MSG_PEEK preserves; a following normal recv consumes the whole datagram.
    udp_send_to(fo, "abcdef", 6, 0, echo_port);
    memset_local(buf, 0, sizeof(buf));
    r = udp_recv(fo, buf, 3, MSG_PEEK);
    ok_peek = ok_peek && r == 3 && memeq_l(buf, "abc", 3);
    memset_local(buf, 0, sizeof(buf));
    r = udp_recv(fo, buf, 3, 0);
    ok_peek = ok_peek && r == 3 && memeq_l(buf, "abc", 3);
    r = udp_recv(fo, buf, 16, MSG_DONTWAIT);
    ok_peek = ok_peek && ret_errno(r) == EAGAIN;

    // MSG_TRUNC returns full length while copying the prefix; PEEK preserves.
    udp_send_to(fo, "abcdefgh", 8, 0, echo_port);
    memset_local(buf, 0, sizeof(buf));
    r = udp_recv(fo, buf, 3, MSG_TRUNC);
    ok_trunc = ok_trunc && r == 8 && memeq_l(buf, "abc", 3);
    r = udp_recv(fo, buf, 16, MSG_DONTWAIT);
    ok_trunc = ok_trunc && ret_errno(r) == EAGAIN;
    udp_send_to(fo, "abcdefgh", 8, 0, echo_port);
    memset_local(buf, 0, sizeof(buf));
    r = udp_recv(fo, buf, 3, MSG_TRUNC | MSG_PEEK);
    ok_trunc = ok_trunc && r == 8 && memeq_l(buf, "abc", 3);
    memset_local(buf, 0, sizeof(buf));
    r = udp_recv(fo, buf, 8, 0);
    ok_trunc = ok_trunc && r == 8 && memeq_l(buf, "abcdefgh", 8);

    // Zero receive count consumes the datagram and returns 0 (or full length
    // with MSG_TRUNC).
    udp_send_to(fo, "abcd", 4, 0, echo_port);
    r = udp_recv(fo, buf, 0, 0);
    ok_count0 = ok_count0 && r == 0;
    r = udp_recv(fo, buf, 4, MSG_DONTWAIT);
    ok_count0 = ok_count0 && ret_errno(r) == EAGAIN;
    udp_send_to(fo, "abcd", 4, 0, echo_port);
    r = udp_recv(fo, buf, 0, MSG_TRUNC);
    ok_count0 = ok_count0 && r == 4;
    r = udp_recv(fo, buf, 4, MSG_DONTWAIT);
    ok_count0 = ok_count0 && ret_errno(r) == EAGAIN;

    // MSG_WAITALL is ignored for datagrams.
    udp_send_to(fo, "abc", 3, 0, echo_port);
    memset_local(buf, 0, sizeof(buf));
    r = udp_recv(fo, buf, 16, MSG_WAITALL);
    ok_waitall = ok_waitall && r == 3 && memeq_l(buf, "abc", 3);

    // EFAULT on data or source pointer consumes a non-PEEK datagram.
    udp_send_to(fo, "z", 1, 0, echo_port);
    r = sys6(SYS_recvfrom, fo, 0, 4, 0, 0, 0);
    ok_efault = ok_efault && ret_errno(r) == EFAULT;
    r = udp_recv(fo, buf, 4, MSG_DONTWAIT);
    ok_efault = ok_efault && ret_errno(r) == EAGAIN;
    udp_send_to(fo, "z", 1, 0, echo_port);
    r = sys6(SYS_recvfrom, fo, (i64)buf, 4, 0, (i64)&src, 0);
    ok_efault = ok_efault && ret_errno(r) == EFAULT;
    r = udp_recv(fo, buf, 4, MSG_DONTWAIT);
    ok_efault = ok_efault && ret_errno(r) == EAGAIN;

    // ---- readiness: fresh poll, ppoll after send, epoll edge/level mask ----
    int ok_fresh_poll = 1;
    int ok_poll = 1;
    int ok_epoll = 1;
    i64 fp = udp_socket(SOCK_NONBLOCK);
    ok_fresh_poll = ok_fresh_poll && fp >= 0;
    int pm = poll_fd(fp, POLLIN | POLLOUT | POLLERR | POLLHUP | POLLRDHUP, 0);
    ok_fresh_poll = ok_fresh_poll && pm == POLLOUT;
    close_fd(fp);
    udp_send_to(fo, "poll", 4, 0, echo_port);
    pm = poll_fd(fo, POLLIN, 1000);
    ok_poll = ok_poll && pm >= 0 && (pm & POLLIN) != 0;
    memset_local(buf, 0, sizeof(buf));
    r = udp_recv(fo, buf, 8, 0);
    ok_poll = ok_poll && r == 4 && memeq_l(buf, "poll", 4);
    i64 ep = sys1(SYS_epoll_create1, 0);
    ok_epoll = ok_epoll && ep >= 0;
    struct epoll_event_l ev;
    ev.events = EPOLLIN;
    ev.pad = 0;
    ev.data = 0;
    ok_epoll = ok_epoll && sys4(SYS_epoll_ctl, ep, EPOLL_CTL_ADD, fo, (i64)&ev) == 0;
    udp_send_to(fo, "epoll", 5, 0, echo_port);
    struct epoll_event_l out;
    memset_local(&out, 0, sizeof(out));
    i64 n = sys6(SYS_epoll_pwait, ep, (i64)&out, 1, 1000, 0, 0);
    ok_epoll = ok_epoll && n == 1 && (out.events & EPOLLIN) != 0;
    memset_local(buf, 0, sizeof(buf));
    r = udp_recv(fo, buf, 8, 0);
    ok_epoll = ok_epoll && r == 5 && memeq_l(buf, "epoll", 5);
    ok_epoll = ok_epoll && sys4(SYS_epoll_ctl, ep, EPOLL_CTL_DEL, fo, 0) == 0;
    close_fd(ep);

    // ---- SO_RCVTIMEO virtual/real deadline returns EAGAIN ----
    int ok_timeout = 1;
    struct sockopt_tv_l tv100;
    tv100.sec = 0;
    tv100.usec = 100000;
    ok_timeout = ok_timeout &&
        udp_setsockopt(fo, SOL_SOCKET, SO_RCVTIMEO, &tv100, sizeof(tv100)) == 0;
    r = udp_recv(fo, buf, 4, 0);
    ok_timeout = ok_timeout && ret_errno(r) == EAGAIN;
    ok_timeout = ok_timeout &&
        udp_setsockopt(fo, SOL_SOCKET, SO_RCVTIMEO, &tvzero, sizeof(tvzero)) == 0;

    // ---- payload bounds (synchronous kernel boundary; host OS transports may
    // reject max-size sends asynchronously when their datagram limit is lower,
    // e.g. macOS maxdgram, surfaced as MessageTooLarge) ----
    int ok_max = 1;
    r = udp_send_to(fo, big, 65507, 0, closed_port);
    ok_max = ok_max && r == 65507;
    r = udp_send_to(fo, big, 65508, 0, closed_port);
    ok_max = ok_max && ret_errno(r) == EMSGSIZE;
    // Unconnected send to an allowed closed port succeeds like Linux UDP.
    int ok_closed = 1;
    r = udp_send_to(fo, "x", 1, 0, closed_port);
    ok_closed = ok_closed && r == 1;
    close_fd(fo);

    // ---- read/write/readv/writev on a connected echo socket ----
    int ok_rw = 1;
    int ok_rwv = 1;
    i64 fr = udp_socket(0);
    ok_rw = ok_rw && fr >= 0 && udp_connect(fr, echo_port) == 0;
    r = sys3(SYS_write, fr, (i64)"rw", 2);
    ok_rw = ok_rw && r == 2;
    memset_local(buf, 0, sizeof(buf));
    r = sys3(SYS_read, fr, (i64)buf, 8);
    ok_rw = ok_rw && r == 2 && memeq_l(buf, "rw", 2);
    r = sys3(SYS_write, fr, (i64)"x", 0);
    ok_rw = ok_rw && r == 0;
    memset_local(buf, 0, sizeof(buf));
    r = sys3(SYS_read, fr, (i64)buf, 4);
    ok_rw = ok_rw && r == 0;

    struct iovec wv[2];
    wv[0].iov_base = (void *)"abc";
    wv[0].iov_len = 3;
    wv[1].iov_base = (void *)"def";
    wv[1].iov_len = 3;
    r = sys3(SYS_writev, fr, (i64)wv, 2);
    ok_rwv = ok_rwv && r == 6;
    char rb1[2];
    char rb2[2];
    struct iovec rv[2];
    rv[0].iov_base = rb1;
    rv[0].iov_len = 2;
    rv[1].iov_base = rb2;
    rv[1].iov_len = 2;
    r = sys3(SYS_readv, fr, (i64)rv, 2);
    ok_rwv = ok_rwv && r == 4 && memeq_l(rb1, "ab", 2) && memeq_l(rb2, "cd", 2);
    // Remainder "ef" was discarded by readv truncation.
    r = udp_recv(fr, buf, 8, MSG_DONTWAIT);
    ok_rwv = ok_rwv && ret_errno(r) == EAGAIN;
    // Empty writev sends nothing and returns 0.
    struct iovec ev0;
    ev0.iov_base = (void *)"x";
    ev0.iov_len = 0;
    r = sys3(SYS_writev, fr, (i64)&ev0, 1);
    ok_rwv = ok_rwv && r == 0;
    r = udp_recv(fr, buf, 8, MSG_DONTWAIT);
    ok_rwv = ok_rwv && ret_errno(r) == EAGAIN;
    close_fd(fr);

    // ---- connect/names/reconnect/override/peer filter/disconnect ----
    int ok_connect = 1;
    int ok_override = 1;
    int ok_reconnect = 1;
    int ok_disconnect = 1;
    i64 fc = udp_socket(0);
    ok_connect = ok_connect && fc >= 0 && udp_connect(fc, echo_port) == 0;
    ok_connect = ok_connect && udp_send_peer(fc, "c1", 2, 0) == 2;
    memset_local(buf, 0, sizeof(buf));
    memset_local(&src, 0, sizeof(src));
    srclen = sizeof(src);
    r = udp_recv_src(fc, buf, 16, 0, &src, &srclen);
    ok_connect = ok_connect && r == 2 && memeq_l(buf, "c1", 2) &&
                 check_src_port(&src, srclen, echo_port);
    ok_connect = ok_connect && verify_peer_port(fc, echo_port);
    struct sockaddr_in_l local;
    u32 llen = sizeof(local);
    memset_local(&local, 0, sizeof(local));
    r = udp_getname(fc, 0, &local, &llen);
    ok_connect = ok_connect && r == 0 && llen == 16 && local.family == AF_INET &&
                 local.port != 0;
    close_fd(fc);

    // sendto override targets other_port while peer filter keeps echo_port.
    i64 fo2 = udp_socket(0);
    ok_override = ok_override && fo2 >= 0 && udp_connect(fo2, echo_port) == 0;
    ok_override = ok_override && udp_send_to(fo2, "other", 5, 0, other_port) == 5;
    ok_override = ok_override && udp_send_peer(fo2, "peer", 4, 0) == 4;
    memset_local(buf, 0, sizeof(buf));
    memset_local(&src, 0, sizeof(src));
    srclen = sizeof(src);
    r = udp_recv_src(fo2, buf, 16, 0, &src, &srclen);
    ok_override = ok_override && r == 4 && memeq_l(buf, "peer", 4) &&
                   check_src_port(&src, srclen, echo_port);
    ok_override = ok_override && verify_peer_port(fo2, echo_port);
    close_fd(fo2);

    // Reconnect to the second peer.
    i64 fc2 = udp_socket(0);
    ok_reconnect = ok_reconnect && fc2 >= 0 && udp_connect(fc2, echo_port) == 0;
    ok_reconnect = ok_reconnect && udp_send_peer(fc2, "a", 1, 0) == 1;
    memset_local(buf, 0, sizeof(buf));
    r = udp_recv(fc2, buf, 8, 0);
    ok_reconnect = ok_reconnect && r == 1 && buf[0] == 'a';
    ok_reconnect = ok_reconnect && udp_connect(fc2, other_port) == 0;
    ok_reconnect = ok_reconnect && verify_peer_port(fc2, other_port);
    ok_reconnect = ok_reconnect && udp_send_peer(fc2, "c2", 2, 0) == 2;
    memset_local(buf, 0, sizeof(buf));
    memset_local(&src, 0, sizeof(src));
    srclen = sizeof(src);
    r = udp_recv_src(fc2, buf, 16, 0, &src, &srclen);
    ok_reconnect = ok_reconnect && r == 2 && memeq_l(buf, "c2", 2) &&
                    check_src_port(&src, srclen, other_port);
    close_fd(fc2);

    // AF_UNSPEC disconnect clears peer but keeps local host binding usable.
    i64 fc3 = udp_socket(0);
    ok_disconnect = ok_disconnect && fc3 >= 0 && udp_connect(fc3, echo_port) == 0;
    ok_disconnect = ok_disconnect && udp_send_peer(fc3, "d0", 2, 0) == 2;
    memset_local(buf, 0, sizeof(buf));
    r = udp_recv(fc3, buf, 8, 0);
    ok_disconnect = ok_disconnect && r == 2 && memeq_l(buf, "d0", 2);
    r = sys3(SYS_connect, fc3, (i64)unspec, 16);
    ok_disconnect = ok_disconnect && r == 0;
    len = sizeof(local);
    memset_local(&local, 0, sizeof(local));
    r = udp_getname(fc3, 1, &local, &len);
    ok_disconnect = ok_disconnect && ret_errno(r) == ENOTCONN;
    r = udp_send_peer(fc3, "x", 1, 0);
    ok_disconnect = ok_disconnect && ret_errno(r) == EDESTADDRREQ;
    ok_disconnect = ok_disconnect && udp_send_to(fc3, "u1", 2, 0, echo_port) == 2;
    memset_local(buf, 0, sizeof(buf));
    memset_local(&src, 0, sizeof(src));
    srclen = sizeof(src);
    r = udp_recv_src(fc3, buf, 16, 0, &src, &srclen);
    ok_disconnect = ok_disconnect && r == 2 && memeq_l(buf, "u1", 2) &&
                     check_src_port(&src, srclen, echo_port);
    close_fd(fc3);

    // ---- connected shutdown RD/WR/RDWR poll and recv/send semantics ----
    int ok_shutdown_wr = 1;
    int ok_shutdown_rd = 1;
    int ok_shutdown_rdwr = 1;
    i64 fw = udp_socket(0);
    ok_shutdown_wr = ok_shutdown_wr && fw >= 0 && udp_connect(fw, echo_port) == 0;
    ok_shutdown_wr = ok_shutdown_wr && udp_send_peer(fw, "w", 1, 0) == 1;
    memset_local(buf, 0, sizeof(buf));
    r = udp_recv(fw, buf, 4, 0);
    ok_shutdown_wr = ok_shutdown_wr && r == 1 && buf[0] == 'w';
    ok_shutdown_wr = ok_shutdown_wr && sys2(SYS_shutdown, fw, SHUT_WR) == 0;
    r = udp_send_peer(fw, "x", 1, MSG_NOSIGNAL);
    ok_shutdown_wr = ok_shutdown_wr && ret_errno(r) == EPIPE;
    pm = poll_fd(fw, POLLIN | POLLOUT | POLLERR | POLLHUP | POLLRDHUP, 0);
    ok_shutdown_wr = ok_shutdown_wr && pm == POLLOUT;
    close_fd(fw);

    i64 frd = udp_socket(0);
    ok_shutdown_rd = ok_shutdown_rd && frd >= 0 && udp_connect(frd, echo_port) == 0;
    ok_shutdown_rd = ok_shutdown_rd && udp_send_peer(frd, "r", 1, 0) == 1;
    memset_local(buf, 0, sizeof(buf));
    r = udp_recv(frd, buf, 4, 0);
    ok_shutdown_rd = ok_shutdown_rd && r == 1 && buf[0] == 'r';
    ok_shutdown_rd = ok_shutdown_rd && sys2(SYS_shutdown, frd, SHUT_RD) == 0;
    pm = poll_fd(frd, POLLIN | POLLOUT | POLLRDHUP, 0);
    ok_shutdown_rd = ok_shutdown_rd &&
        pm == (POLLIN | POLLOUT | POLLRDHUP);
    srclen = sizeof(src);
    memset_local(&src, 0, sizeof(src));
    r = udp_recv_src(frd, buf, 4, 0, &src, &srclen);
    ok_shutdown_rd = ok_shutdown_rd && r == 0 && srclen == 0;
    close_fd(frd);

    i64 frw = udp_socket(0);
    ok_shutdown_rdwr = ok_shutdown_rdwr && frw >= 0 && udp_connect(frw, echo_port) == 0;
    ok_shutdown_rdwr = ok_shutdown_rdwr && udp_send_peer(frw, "d", 1, 0) == 1;
    memset_local(buf, 0, sizeof(buf));
    r = udp_recv(frw, buf, 4, 0);
    ok_shutdown_rdwr = ok_shutdown_rdwr && r == 1 && buf[0] == 'd';
    ok_shutdown_rdwr = ok_shutdown_rdwr && sys2(SYS_shutdown, frw, SHUT_RDWR) == 0;
    pm = poll_fd(frw, POLLIN | POLLOUT | POLLERR | POLLHUP | POLLRDHUP, 0);
    ok_shutdown_rdwr = ok_shutdown_rdwr &&
        pm == (POLLIN | POLLOUT | POLLHUP | POLLRDHUP);
    r = udp_send_peer(frw, "x", 1, MSG_NOSIGNAL);
    ok_shutdown_rdwr = ok_shutdown_rdwr && ret_errno(r) == EPIPE;
    srclen = sizeof(src);
    r = udp_recv_src(frw, buf, 4, 0, &src, &srclen);
    ok_shutdown_rdwr = ok_shutdown_rdwr && r == 0 && srclen == 0;
    close_fd(frw);

    flag("socket", ok_socket);
    flag("options", ok_options);
    flag("names", ok_names);
    flag("malformed", ok_malformed);
    flag("unconnected", ok_unconn);
    flag("source", ok_source);
    flag("zero", ok_zero);
    flag("peek", ok_peek);
    flag("trunc", ok_trunc);
    flag("count0", ok_count0);
    flag("waitall", ok_waitall);
    flag("efault", ok_efault);
    flag("fresh_poll", ok_fresh_poll);
    flag("poll", ok_poll);
    flag("epoll", ok_epoll);
    flag("timeout", ok_timeout);
    flag("max", ok_max);
    flag("closed", ok_closed);
    flag("rw", ok_rw);
    flag("rwv", ok_rwv);
    flag("connect", ok_connect);
    flag("override", ok_override);
    flag("reconnect", ok_reconnect);
    flag("disconnect", ok_disconnect);
    flag("shutdown_wr", ok_shutdown_wr);
    flag("shutdown_rd", ok_shutdown_rd);
    flag("shutdown_rdwr", ok_shutdown_rdwr);
    flag("done", all_ok);
    return all_ok ? 0 : 1;
}
