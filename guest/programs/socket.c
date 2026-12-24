// End-to-end M3h1 guest fixture: AF_UNIX sockets and local IPC.
// Runs under Dinoe's deterministic kernel and on real Linux arm64 for
// differential verification. SPDX-License-Identifier: Apache-2.0
#include "common.h"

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
#define SYS_epoll_create1 20
#define SYS_epoll_ctl 21
#define SYS_epoll_pwait 22
#define SYS_fcntl 25
#define SYS_dup 23
#define SYS_dup3 24
#define SYS_unlinkat 35
#define SYS_geteuid 175
#define SYS_getegid 177

#define AF_UNIX 1
#define AF_INET 2
#define SOCK_STREAM 1
#define SOCK_DGRAM 2
#define SOCK_SEQPACKET 5
#define SOCK_NONBLOCK 04000
#define SOCK_CLOEXEC 02000000
#define SOL_SOCKET 1
#define SO_REUSEADDR 2
#define SO_TYPE 3
#define SO_ERROR 4
#define SO_SNDBUF 7
#define SO_RCVBUF 8
#define SO_PASSCRED 16
#define SO_PEERCRED 17
#define SO_ACCEPTCONN 30
#define SO_PROTOCOL 38
#define SO_DOMAIN 39
#define SHUT_RD 0
#define SHUT_WR 1
#define SHUT_RDWR 2
#define MSG_PEEK 2
#define MSG_TRUNC 0x20
#define MSG_DONTWAIT 0x40
#define MSG_NOSIGNAL 0x4000
#define F_GETFD 1
#define F_SETFL 4
#define AT_FDCWD (-100)

#define ENOENT 2
#define EBADF 9
#define EAGAIN 11
#define EINVAL 22
#define EPIPE 32
#define EPROTOTYPE 91
#define ENOPROTOOPT 92
#define EPROTONOSUPPORT 93
#define ESOCKTNOSUPPORT 94
#define EOPNOTSUPP 95
#define EAFNOSUPPORT 97
#define EADDRINUSE 98
#define ENOTCONN 107
#define ECONNREFUSED 111

#define POLLIN 0x001
#define POLLOUT 0x004
#define POLLERR 0x008
#define POLLHUP 0x010
#define POLLRDHUP 0x2000

struct sockaddr_un_l {
    u16 family;
    u8 path[108];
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

struct ucred_l {
    i32 pid;
    u32 uid;
    u32 gid;
};

struct iovec_l {
    void *base;
    u64 len;
};

static int all_ok = 1;

static void flag(const char *name, int ok) {
    if (!ok) all_ok = 0;
    puts(name);
    puts(ok ? "=1\n" : "=0\n");
}

static i64 mk_socket(i32 type) { return sys3(SYS_socket, AF_UNIX, type, 0); }

static u32 path_addr(struct sockaddr_un_l *addr, const char *path) {
    memset_local(addr, 0, sizeof(*addr));
    addr->family = AF_UNIX;
    u64 len = slen(path);
    if (len > 107) len = 107;
    memcpy_local(addr->path, path, len + 1);
    return (u32)(2 + len + 1);
}

static u32 abstract_addr(struct sockaddr_un_l *addr, const char *name) {
    memset_local(addr, 0, sizeof(*addr));
    addr->family = AF_UNIX;
    u64 len = slen(name);
    if (len > 107) len = 107;
    addr->path[0] = 0;
    memcpy_local(addr->path + 1, name, len);
    return (u32)(2 + 1 + len);
}

static i64 sock_bind(i64 fd, const struct sockaddr_un_l *addr, u32 len) {
    return sys3(SYS_bind, fd, (i64)addr, len);
}

static i64 sock_connect(i64 fd, const struct sockaddr_un_l *addr, u32 len) {
    return sys3(SYS_connect, fd, (i64)addr, len);
}

static i64 sock_listen(i64 fd, i32 backlog) { return sys2(SYS_listen, fd, backlog); }

static i64 sock_accept4(i64 fd, i32 flags) {
    return sys4(SYS_accept4, fd, 0, 0, flags);
}

static i64 sock_send(i64 fd, const void *data, u64 len, i32 flags) {
    return sys6(SYS_sendto, fd, (i64)data, (i64)len, flags, 0, 0);
}

static i64 sock_send_to(
    i64 fd,
    const void *data,
    u64 len,
    i32 flags,
    const struct sockaddr_un_l *addr,
    u32 addrlen
) {
    return sys6(SYS_sendto, fd, (i64)data, (i64)len, flags, (i64)addr, addrlen);
}

static i64 sock_recv(i64 fd, void *buf, u64 len, i32 flags) {
    return sys6(SYS_recvfrom, fd, (i64)buf, (i64)len, flags, 0, 0);
}

static i64 sock_recv_from(
    i64 fd,
    void *buf,
    u64 len,
    i32 flags,
    struct sockaddr_un_l *addr,
    u32 *addrlen
) {
    return sys6(
        SYS_recvfrom,
        fd,
        (i64)buf,
        (i64)len,
        flags,
        (i64)addr,
        (i64)addrlen
    );
}

static i64 addr_name_len(const struct sockaddr_un_l *addr, const char *expected, u32 len) {
    if (addr->family != AF_UNIX) return 0;
    u64 n = slen(expected);
    if (len != 2 + n + 1) return 0;
    if (addr->path[n] != 0) return 0;
    for (u64 i = 0; i < n; i++) {
        if (addr->path[i] != (u8)expected[i]) return 0;
    }
    return 1;
}

static i32 poll_one(i64 fd, short events) {
    struct pollfd_l pfd;
    struct timespec_l ts;
    pfd.fd = (i32)fd;
    pfd.events = events;
    pfd.revents = 0;
    ts.sec = 0;
    ts.nsec = 0;
    i64 r = sys6(SYS_ppoll, (i64)&pfd, 1, (i64)&ts, 0, 8, 0);
    if (r < 0) return (i32)r;
    return pfd.revents;
}

static i64 getsockopt_i32(i64 fd, i32 level, i32 opt, i32 *out) {
    u32 len = 4;
    *out = 0;
    return sys6(SYS_getsockopt, fd, level, opt, (i64)out, (i64)&len, 0);
}

static int peer_matches_self(i64 fd) {
    struct ucred_l cred;
    u32 len = sizeof(cred);
    memset_local(&cred, 0, sizeof(cred));
    if (sys6(SYS_getsockopt, fd, SOL_SOCKET, SO_PEERCRED, (i64)&cred, (i64)&len, 0) != 0) {
        return 0;
    }
    return len == 12 && cred.pid > 0 && cred.uid == (u32)sys1(SYS_geteuid, 0) &&
           cred.gid == (u32)sys1(SYS_getegid, 0);
}

static void test_stream_socketpair(void) {
    i32 sv[2] = {-1, -1};
    i64 r = sys4(SYS_socketpair, AF_UNIX, SOCK_STREAM, 0, (i64)sv);
    int ok = r == 0 && sv[0] >= 0 && sv[1] >= 0;
    i64 a = sv[0], b = sv[1];

    char buf[32];
    r = sys6(SYS_sendto, a, (i64)"abcdef", 6, 0, 0, 0);
    ok = ok && r == 6;
    memset_local(buf, 0, sizeof(buf));
    r = sock_recv(b, buf, 2, MSG_PEEK);
    ok = ok && r == 2 && memcmp(buf, "ab", 2) == 0;
    r = sock_recv(b, buf, 2, MSG_PEEK);
    ok = ok && r == 2 && memcmp(buf, "ab", 2) == 0;
    r = sock_recv(b, buf, 2, 0);
    ok = ok && r == 2 && memcmp(buf, "ab", 2) == 0;
    r = sock_recv(b, buf, 2, MSG_TRUNC);
    ok = ok && r == 2 && memcmp(buf, "cd", 2) == 0;
    r = sock_recv(b, buf, 2, 0);
    ok = ok && r == 2 && memcmp(buf, "ef", 2) == 0;

    // Generic write/read and readv/writev.
    r = sys6(SYS_write, a, (i64)"xy", 2, 0, 0, 0);
    ok = ok && r == 2;
    memset_local(buf, 0, sizeof(buf));
    r = sys6(SYS_read, b, (i64)buf, 2, 0, 0, 0);
    ok = ok && r == 2 && memcmp(buf, "xy", 2) == 0;
    struct iovec_l iov[2];
    iov[0].base = (void *)"AB";
    iov[0].len = 2;
    iov[1].base = (void *)"CD";
    iov[1].len = 2;
    r = sys6(SYS_writev, a, (i64)iov, 2, 0, 0, 0);
    ok = ok && r == 4;
    char p1[1] = {0}, p2[3] = {0, 0, 0};
    iov[0].base = p1;
    iov[0].len = 1;
    iov[1].base = p2;
    iov[1].len = 3;
    r = sys6(SYS_readv, b, (i64)iov, 2, 0, 0, 0);
    ok = ok && r == 4 && p1[0] == 'A' && memcmp(p2, "BCD", 3) == 0;

    // Nonblocking mode: partial write only fills free space, then EAGAIN.
    ok = ok && sys3(SYS_fcntl, a, 4, SOCK_NONBLOCK) == 0;
    char chunk[4096];
    memset_local(chunk, 'z', sizeof(chunk));
    u64 total = 0;
    for (int i = 0; i < 400; i++) {
        r = sock_send(a, chunk, sizeof(chunk), MSG_DONTWAIT | MSG_NOSIGNAL);
        if (r < 0) break;
        total += (u64)r;
    }
    ok = ok && total > 0 && sock_send(a, "q", 1, MSG_DONTWAIT | MSG_NOSIGNAL) == -EAGAIN;
    // Drain one packet's worth and ensure writes become possible again.
    for (u64 left = total; left > 0;) {
        u64 want = left > sizeof(buf) ? sizeof(buf) : left;
        r = sock_recv(b, buf, want, MSG_DONTWAIT);
        if (r <= 0) break;
        left -= (u64)r;
    }
    r = sock_send(a, "q", 1, MSG_DONTWAIT | MSG_NOSIGNAL);
    ok = ok && r == 1 && sock_recv(b, buf, 1, 0) == 1 && buf[0] == 'q';

    flag("stream_pair", ok);
    sys1(SYS_close, a);
    sys1(SYS_close, b);
}

static void test_stream_shutdown_and_poll(void) {
    i32 sv[2] = {-1, -1};
    int ok = sys4(SYS_socketpair, AF_UNIX, SOCK_STREAM, 0, (i64)sv) == 0;
    i64 a = sv[0], b = sv[1];
    ok = ok && sock_send(a, "DATA", 4, 0) == 4;
    ok = ok && sys2(SYS_shutdown, a, SHUT_WR) == 0;
    ok = ok && sys2(SYS_shutdown, a, SHUT_WR) == 0;
    ok = ok && sock_send(a, "no", 2, MSG_NOSIGNAL) == -EPIPE;
    i32 rev = poll_one(b, POLLIN | POLLOUT | POLLHUP | POLLRDHUP);
    ok = ok && (rev & (POLLIN | POLLRDHUP)) == (POLLIN | POLLRDHUP);
    char buf[16];
    i64 r = sock_recv(b, buf, 16, 0);
    ok = ok && r == 4 && memcmp(buf, "DATA", 4) == 0;
    r = sock_recv(b, buf, 16, 0);
    ok = ok && r == 0;
    // The peer can still write back after our SHUT_WR.
    ok = ok && sock_send(b, "BACK", 4, 0) == 4;
    r = sock_recv(a, buf, 16, 0);
    ok = ok && r == 4 && memcmp(buf, "BACK", 4) == 0;

    // SHUT_RD keeps buffered data readable and rejects peer writes.
    ok = ok && sock_send(b, "HELD", 4, 0) == 4;
    ok = ok && sys2(SYS_shutdown, a, SHUT_RD) == 0;
    r = sock_recv(a, buf, 16, 0);
    ok = ok && r == 4 && memcmp(buf, "HELD", 4) == 0;
    r = sock_recv(a, buf, 16, 0);
    ok = ok && r == 0;
    ok = ok && sock_send(b, "x", 1, MSG_NOSIGNAL) == -EPIPE;
    flag("stream_shutdown", ok);
    sys1(SYS_close, a);
    sys1(SYS_close, b);
}

static void test_pathname_stream(void) {
    const char *srv_path = "/tmp/m3h1-fixture-stream.sock";
    struct sockaddr_un_l addr;
    u32 alen = path_addr(&addr, srv_path);
    sys3(SYS_unlinkat, AT_FDCWD, (i64)srv_path, 0);
    i64 srv = mk_socket(SOCK_STREAM);
    int ok = srv >= 0 && sock_bind(srv, &addr, alen) == 0;
    ok = ok && sock_listen(srv, 1) == 0;
    i32 one = 0;
    ok = ok && getsockopt_i32(srv, SOL_SOCKET, SO_ACCEPTCONN, &one) == 0 && one == 1;
    ok = ok && getsockopt_i32(srv, SOL_SOCKET, SO_TYPE, &one) == 0 && one == SOCK_STREAM;
    ok = ok && getsockopt_i32(srv, SOL_SOCKET, SO_DOMAIN, &one) == 0 && one == AF_UNIX;
    ok = ok && getsockopt_i32(srv, SOL_SOCKET, SO_PROTOCOL, &one) == 0 && one == 0;
    ok = ok && getsockopt_i32(srv, SOL_SOCKET, SO_ERROR, &one) == 0 && one == 0;

    // Duplicate bind is EADDRINUSE.
    i64 dup = mk_socket(SOCK_DGRAM);
    ok = ok && sock_bind(dup, &addr, alen) == -EADDRINUSE;
    sys1(SYS_close, dup);

    i64 cl = mk_socket(SOCK_STREAM | SOCK_CLOEXEC);
    i64 cr = sock_connect(cl, &addr, alen);
    if (cr != 0) ok = 0;
    ok = ok && sys2(SYS_fcntl, cl, F_GETFD) == 1;
    ok = ok && peer_matches_self(srv); // listener captured own creds on listen
    i64 acc = cr == 0 ? sock_accept4(srv, SOCK_CLOEXEC) : -1;
    ok = ok && acc >= 0;
    ok = ok && sys2(SYS_fcntl, acc, F_GETFD) == 1;
    ok = ok && peer_matches_self(cl);
    ok = ok && peer_matches_self(acc);

    struct sockaddr_un_l name;
    u32 nlen = sizeof(name);
    memset_local(&name, 0, sizeof(name));
    ok = ok && sys3(SYS_getsockname, srv, (i64)&name, (i64)&nlen) == 0 &&
         addr_name_len(&name, srv_path, nlen);
    nlen = sizeof(name);
    memset_local(&name, 0, sizeof(name));
    ok = ok && sys3(SYS_getpeername, cl, (i64)&name, (i64)&nlen) == 0 &&
         addr_name_len(&name, srv_path, nlen);
    nlen = sizeof(name);
    memset_local(&name, 0, sizeof(name));
    ok = ok && sys3(SYS_getsockname, cl, (i64)&name, (i64)&nlen) == 0 && nlen == 2 &&
         name.family == AF_UNIX;
    nlen = sizeof(name);
    memset_local(&name, 0, sizeof(name));
    ok = ok && sys3(SYS_getsockname, acc, (i64)&name, (i64)&nlen) == 0 &&
         addr_name_len(&name, srv_path, nlen);
    nlen = sizeof(name);
    memset_local(&name, 0, sizeof(name));
    ok = ok && sys3(SYS_getpeername, acc, (i64)&name, (i64)&nlen) == 0 && nlen == 2 &&
         name.family == AF_UNIX;

    // Data across the accepted connection.
    char buf[16];
    ok = ok && sock_send(cl, "hello", 5, 0) == 5;
    memset_local(buf, 0, sizeof(buf));
    ok = ok && sock_recv(acc, buf, 5, 0) == 5 && memcmp(buf, "hello", 5) == 0;
    ok = ok && sock_send(acc, "world", 5, 0) == 5;
    ok = ok && sock_recv(cl, buf, 5, 0) == 5 && memcmp(buf, "world", 5) == 0;

    // Unlink while listener stays open: existing connection works, new
    // connects get ENOENT.
    ok = ok && sys3(SYS_unlinkat, AT_FDCWD, (i64)srv_path, 0) == 0;
    i64 probe = mk_socket(SOCK_STREAM);
    ok = ok && sock_connect(probe, &addr, alen) == -ENOENT;
    sys1(SYS_close, probe);
    ok = ok && sock_send(cl, "still", 5, 0) == 5;
    ok = ok && sock_recv(acc, buf, 5, 0) == 5 && memcmp(buf, "still", 5) == 0;

    sys1(SYS_close, cl);
    sys1(SYS_close, acc);
    sys1(SYS_close, srv);

    // Closing a listener leaves a stale path node: connect -> ECONNREFUSED,
    // bind -> EADDRINUSE until unlinked.
    const char *stale_path = "/tmp/m3h1-fixture-stale.sock";
    u32 slen_addr = path_addr(&addr, stale_path);
    sys3(SYS_unlinkat, AT_FDCWD, (i64)stale_path, 0);
    i64 old = mk_socket(SOCK_STREAM);
    ok = ok && sock_bind(old, &addr, slen_addr) == 0 && sock_listen(old, 1) == 0;
    sys1(SYS_close, old);
    i64 c2 = mk_socket(SOCK_STREAM);
    ok = ok && sock_connect(c2, &addr, slen_addr) == -ECONNREFUSED;
    sys1(SYS_close, c2);
    i64 reb = mk_socket(SOCK_STREAM);
    ok = ok && sock_bind(reb, &addr, slen_addr) == -EADDRINUSE;
    sys1(SYS_close, reb);
    sys3(SYS_unlinkat, AT_FDCWD, (i64)stale_path, 0);
    flag("pathname_stream", ok);
}

static void test_abstract_and_autobind(void) {
    struct sockaddr_un_l addr;
    u32 alen = abstract_addr(&addr, "m3h1-abstract");
    i64 srv = mk_socket(SOCK_STREAM);
    int ok = srv >= 0 && sock_bind(srv, &addr, alen) == 0 && sock_listen(srv, 1) == 0;
    i64 dup = mk_socket(SOCK_STREAM);
    ok = ok && sock_bind(dup, &addr, alen) == -EADDRINUSE;
    sys1(SYS_close, dup);
    // Abstract names are per socket type: a datagram socket may share the name.
    i64 mix = mk_socket(SOCK_DGRAM);
    ok = ok && sock_bind(mix, &addr, alen) == 0;
    sys1(SYS_close, mix);
    i64 cl = mk_socket(SOCK_STREAM);
    i64 cr = sock_connect(cl, &addr, alen);
    if (cr != 0) ok = 0;
    i64 acc = cr == 0 ? sock_accept4(srv, 0) : -1;
    ok = ok && acc >= 0;
    struct sockaddr_un_l name;
    u32 nlen = sizeof(name);
    memset_local(&name, 0, sizeof(name));
    ok = ok && sys3(SYS_getsockname, srv, (i64)&name, (i64)&nlen) == 0 &&
         nlen == (u32)(2 + 1 + slen("m3h1-abstract")) && name.family == AF_UNIX &&
         name.path[0] == 0 && memcmp(name.path + 1, "m3h1-abstract", slen("m3h1-abstract")) == 0;
    char buf[8];
    ok = ok && sock_send(cl, "abs", 3, 0) == 3;
    ok = ok && sock_recv(acc, buf, 3, 0) == 3 && memcmp(buf, "abs", 3) == 0;
    sys1(SYS_close, cl);
    sys1(SYS_close, acc);
    sys1(SYS_close, srv);
    // Abstract name is released when the socket closes.
    i64 again = mk_socket(SOCK_DGRAM);
    ok = ok && sock_bind(again, &addr, alen) == 0;
    sys1(SYS_close, again);

    // bind with addrlen == 2 autobinds an abstract name of length 8.
    i64 auto_fd = mk_socket(SOCK_DGRAM);
    struct sockaddr_un_l empty;
    memset_local(&empty, 0, sizeof(empty));
    empty.family = AF_UNIX;
    ok = ok && sock_bind(auto_fd, &empty, 2) == 0;
    nlen = sizeof(name);
    memset_local(&name, 0, sizeof(name));
    ok = ok && sys3(SYS_getsockname, auto_fd, (i64)&name, (i64)&nlen) == 0 &&
         nlen == 8 && name.family == AF_UNIX && name.path[0] == 0;
    int hexish = nlen == 8;
    for (u32 i = 1; i < 6 && hexish; i++) {
        u8 c = name.path[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) hexish = 0;
    }
    ok = ok && hexish;
    sys1(SYS_close, auto_fd);
    flag("abstract_autobind", ok);
}

static void test_dgram(void) {
    const char *srv_path = "/tmp/m3h1-fixture-dg-s.sock";
    const char *cl_path = "/tmp/m3h1-fixture-dg-c.sock";
    struct sockaddr_un_l srv_addr, cl_addr;
    u32 srv_len = path_addr(&srv_addr, srv_path);
    u32 cl_len = path_addr(&cl_addr, cl_path);
    sys3(SYS_unlinkat, AT_FDCWD, (i64)srv_path, 0);
    sys3(SYS_unlinkat, AT_FDCWD, (i64)cl_path, 0);
    i64 srv = mk_socket(SOCK_DGRAM);
    i64 cl = mk_socket(SOCK_DGRAM);
    int ok = srv >= 0 && cl >= 0 && sock_bind(srv, &srv_addr, srv_len) == 0 &&
             sock_bind(cl, &cl_addr, cl_len) == 0;
    char buf[64];
    char reply[16];
    ok = ok && sock_send_to(cl, "ping", 4, 0, &srv_addr, srv_len) == 4;
    struct sockaddr_un_l src;
    u32 src_len = sizeof(src);
    memset_local(&src, 0, sizeof(src));
    memset_local(buf, 0, sizeof(buf));
    i64 r = sock_recv_from(srv, buf, sizeof(buf), 0, &src, &src_len);
    ok = ok && r == 4 && memcmp(buf, "ping", 4) == 0 &&
         addr_name_len(&src, cl_path, src_len);
    ok = ok && sock_send_to(srv, "pong", 4, 0, &src, src_len) == 4;
    src_len = sizeof(src);
    memset_local(&src, 0, sizeof(src));
    r = sock_recv_from(cl, reply, 4, 0, &src, &src_len);
    ok = ok && r == 4 && memcmp(reply, "pong", 4) == 0 &&
         addr_name_len(&src, srv_path, src_len);

    // Unbound sender has an empty source address (namelen 0) on both kernels.
    i64 unbound = mk_socket(SOCK_DGRAM | SOCK_NONBLOCK);
    ok = ok && sock_send_to(unbound, "u", 1, 0, &srv_addr, srv_len) == 1;
    src_len = sizeof(src);
    memset_local(&src, 0, sizeof(src));
    r = sock_recv_from(srv, buf, 8, MSG_DONTWAIT, &src, &src_len);
    ok = ok && r == 1 && src_len == 0;
    // Empty destination path name -> EINVAL; missing path -> ENOENT.
    struct sockaddr_un_l bad;
    memset_local(&bad, 0, sizeof(bad));
    bad.family = AF_UNIX;
    ok = ok && sock_send_to(cl, "x", 1, 0, &bad, 2) == -EINVAL;
    u32 missing_len = path_addr(&bad, "/tmp/m3h1-missing.sock");
    ok = ok && sock_send_to(cl, "x", 1, 0, &bad, missing_len) == -ENOENT;

    // Dgram connect/reconnect, self-send and peer-close errors.
    i64 other = mk_socket(SOCK_DGRAM);
    const char *other_path = "/tmp/m3h1-fixture-dg-o.sock";
    struct sockaddr_un_l other_addr;
    u32 other_len = path_addr(&other_addr, other_path);
    sys3(SYS_unlinkat, AT_FDCWD, (i64)other_path, 0);
    ok = ok && sock_bind(other, &other_addr, other_len) == 0;
    ok = ok && sock_connect(cl, &srv_addr, srv_len) == 0;
    ok = ok && sock_send(cl, "conn", 4, 0) == 4;
    ok = ok && sock_recv(srv, buf, 8, 0) == 4 && memcmp(buf, "conn", 4) == 0;
    ok = ok && sock_connect(cl, &other_addr, other_len) == 0;
    ok = ok && sock_send(cl, "two", 3, 0) == 3;
    ok = ok && sock_recv(other, buf, 8, 0) == 3 && memcmp(buf, "two", 3) == 0;
    sys1(SYS_close, other);
    ok = ok && sock_send(cl, "gone", 4, MSG_NOSIGNAL) == -ECONNREFUSED;
    ok = ok && sock_send(cl, "gone", 4, MSG_NOSIGNAL) == -ENOTCONN;
    sys1(SYS_close, unbound);
    sys1(SYS_close, cl);
    sys1(SYS_close, srv);
    sys3(SYS_unlinkat, AT_FDCWD, (i64)srv_path, 0);
    sys3(SYS_unlinkat, AT_FDCWD, (i64)cl_path, 0);
    sys3(SYS_unlinkat, AT_FDCWD, (i64)other_path, 0);

    // Socketpair datagram: zero-length packet, MSG_TRUNC/PEEK and boundaries.
    i32 sv[2] = {-1, -1};
    ok = ok && sys4(SYS_socketpair, AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0, (i64)sv) == 0;
    i64 a = sv[0], b = sv[1];
    ok = ok && sock_send(a, "", 0, 0) == 0;
    ok = ok && sock_send(a, "abc", 3, 0) == 3;
    ok = ok && sock_recv(b, buf, 8, 0) == 0;
    memset_local(buf, 0, sizeof(buf));
    r = sock_recv(b, buf, 2, MSG_PEEK | MSG_TRUNC);
    ok = ok && r == 3 && memcmp(buf, "ab", 2) == 0;
    r = sock_recv(b, buf, 2, MSG_TRUNC);
    ok = ok && r == 3 && memcmp(buf, "ab", 2) == 0;
    ok = ok && sock_recv(b, buf, 8, MSG_DONTWAIT) == -EAGAIN;
    ok = ok && sock_send(a, "XY", 2, 0) == 2;
    struct iovec_l out_iov[2] = {{buf, 1}, {buf + 1, 1}};
    r = sys6(SYS_readv, b, (i64)out_iov, 2, 0, 0, 0);
    ok = ok && r == 2 && buf[0] == 'X' && buf[1] == 'Y';
    // Connected datagram SHUT_WR blocks sends with EPIPE.
    ok = ok && sys2(SYS_shutdown, a, SHUT_WR) == 0;
    ok = ok && sock_send(a, "z", 1, MSG_DONTWAIT | MSG_NOSIGNAL) == -EPIPE;
    sys1(SYS_close, a);
    sys1(SYS_close, b);
    flag("dgram", ok);
}

static void test_seqpacket(void) {
    i32 sv[2] = {-1, -1};
    int ok = sys4(SYS_socketpair, AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK, 0, (i64)sv) == 0;
    i64 a = sv[0], b = sv[1];
    char buf[16];
    ok = ok && sock_send(a, "aa", 2, 0) == 2;
    ok = ok && sock_send(a, "bbb", 3, 0) == 3;
    ok = ok && sock_recv(b, buf, 2, 0) == 2 && memcmp(buf, "aa", 2) == 0;
    memset_local(buf, 0, sizeof(buf));
    i64 r = sock_recv(b, buf, 1, MSG_TRUNC);
    ok = ok && r == 3 && buf[0] == 'b';
    ok = ok && sock_recv(b, buf, 8, 0) == -EAGAIN;
    ok = ok && sock_send(a, "", 0, 0) == 0;
    ok = ok && sock_recv(b, buf, 8, 0) == 0;
    ok = ok && sock_recv(b, buf, 8, 0) == -EAGAIN;
    // Stream<->dgram type mismatch if a datagram path exists.
    const char *dg_path = "/tmp/m3h1-fixture-seq-dg.sock";
    struct sockaddr_un_l addr;
    u32 len = path_addr(&addr, dg_path);
    sys3(SYS_unlinkat, AT_FDCWD, (i64)dg_path, 0);
    i64 dg = mk_socket(SOCK_DGRAM);
    ok = ok && sock_bind(dg, &addr, len) == 0;
    i64 wrong = mk_socket(SOCK_SEQPACKET);
    ok = ok && sock_connect(wrong, &addr, len) == -EPROTOTYPE;
    sys1(SYS_close, wrong);
    sys1(SYS_close, dg);
    sys3(SYS_unlinkat, AT_FDCWD, (i64)dg_path, 0);
    sys1(SYS_close, a);
    ok = ok && sock_recv(b, buf, 8, 0) == 0; // EOF after peer close
    sys1(SYS_close, b);
    flag("seqpacket", ok);
}

static void test_epoll_and_options(void) {
    i32 sv[2] = {-1, -1};
    int ok = sys4(SYS_socketpair, AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, (i64)sv) == 0;
    i64 a = sv[0], b = sv[1];
    i64 ep = sys1(SYS_epoll_create1, 0);
    ok = ok && ep >= 0;
    u8 ev[16];
    memset_local(ev, 0, sizeof(ev));
    u32 events = 1 | 4; // EPOLLIN | EPOLLOUT
    memcpy_local(ev, &events, 4);
    u64 data = 0x1234;
    memcpy_local(ev + 8, &data, 8);
    ok = ok && sys4(SYS_epoll_ctl, ep, 1, b, (i64)ev) == 0;
    u8 out[16];
    memset_local(out, 0, sizeof(out));
    // Initially writable -> one event (EPOLLOUT).
    i64 r = sys6(SYS_epoll_pwait, ep, (i64)out, 1, 0, 0, 8);
    u32 rev = 0;
    u64 got_data = 0;
    memcpy_local(&rev, out, 4);
    memcpy_local(&got_data, out + 8, 8);
    ok = ok && r == 1 && (rev & 4) != 0 && got_data == data;
    // Data on b makes it readable.
    ok = ok && sock_send(a, "E", 1, 0) == 1;
    memset_local(out, 0, sizeof(out));
    r = sys6(SYS_epoll_pwait, ep, (i64)out, 1, 0, 0, 8);
    memcpy_local(&rev, out, 4);
    ok = ok && r == 1 && (rev & 1) != 0;
    ok = ok && sock_recv(b, out, 1, 0) == 1 && out[0] == 'E';

    // Options and error paths.
    i32 val = 1;
    ok = ok && sys6(SYS_setsockopt, a, SOL_SOCKET, SO_REUSEADDR, (i64)&val, 4, 0) == 0;
    ok = ok && sys6(SYS_setsockopt, a, SOL_SOCKET, SO_PASSCRED, (i64)&val, 4, 0) == 0;
    ok = ok && sys6(SYS_setsockopt, a, SOL_SOCKET, SO_TYPE, (i64)&val, 4, 0) == -ENOPROTOOPT;
    ok = ok && sys6(SYS_setsockopt, a, SOL_SOCKET, 9999, (i64)&val, 4, 0) == -ENOPROTOOPT;
    ok = ok && sys6(SYS_setsockopt, a, 2, SO_TYPE, (i64)&val, 4, 0) == -EOPNOTSUPP;
    i32 outv = 0;
    ok = ok && getsockopt_i32(b, SOL_SOCKET, 9999, &outv) == -ENOPROTOOPT;
    ok = ok && getsockopt_i32(b, 2, SO_TYPE, &outv) == -EOPNOTSUPP;
    u32 zero = 0;
    ok = ok && sys6(SYS_getsockopt, a, SOL_SOCKET, SO_TYPE, (i64)&outv, (i64)&zero, 0) == 0 &&
         zero == 0;
    // Nonblocking accept on an empty listener is EAGAIN; listen on dgram is
    // EOPNOTSUPP; unconnected stream getpeername is ENOTCONN/EINVAL recv.
    i64 listener = mk_socket(SOCK_STREAM | SOCK_NONBLOCK);
    struct sockaddr_un_l addr;
    u32 len = abstract_addr(&addr, "m3h1-opt-listener");
    ok = ok && sock_bind(listener, &addr, len) == 0 && sock_listen(listener, 1) == 0;
    i64 acc = sock_accept4(listener, 0);
    ok = ok && acc == -EAGAIN;
    u32 nlen = sizeof(addr);
    ok = ok && sys3(SYS_getpeername, listener, (i64)&addr, (i64)&nlen) == -107;
    // Unconnected fresh stream.
    i64 u = mk_socket(SOCK_STREAM | SOCK_NONBLOCK);
    char tmp[4];
    ok = ok && sock_recv(u, tmp, 1, 0) == -EINVAL;
    ok = ok && sock_send(u, "x", 1, MSG_NOSIGNAL) == -ENOTCONN;
    rev = poll_one(u, POLLIN | POLLOUT | POLLHUP);
    ok = ok && (rev & (POLLOUT | POLLHUP)) == (POLLOUT | POLLHUP);
    i64 dgs = mk_socket(SOCK_DGRAM);
    ok = ok && sock_listen(dgs, 1) == -EOPNOTSUPP;
    sys1(SYS_close, dgs);
    sys1(SYS_close, u);
    sys1(SYS_close, listener);
    sys1(SYS_close, ep);

    // Protocol validation shared by Linux and Dinoe. (AF_INET/raw socket
    // support differs on real Linux, so those Dinoe-only bounds are covered
    // by the kernel contract tests instead.)
    ok = ok && sys3(SYS_socket, AF_UNIX, SOCK_STREAM, 2) == -EPROTONOSUPPORT;
    i32 sv2[2] = {-1, -1};
    ok = ok && sys4(SYS_socketpair, AF_INET, SOCK_STREAM, 0, (i64)sv2) == -EOPNOTSUPP;
    // dup shares O_NONBLOCK status; dup3 sets CLOEXEC.
    i64 d = sys1(SYS_dup, a);
    ok = ok && d >= 0;
    ok = ok && sys3(SYS_fcntl, a, 4, 0) == 0;
    ok = ok && sys3(SYS_fcntl, d, 3, 0) == 2; // O_RDWR without O_NONBLOCK
    ok = ok && sys3(SYS_fcntl, a, 4, SOCK_NONBLOCK) == 0;
    ok = ok && sys3(SYS_fcntl, d, 3, 0) == (2 | SOCK_NONBLOCK);
    i64 d2 = sys4(SYS_dup3, a, 40, SOCK_CLOEXEC, 0);
    ok = ok && d2 == 40 && sys2(SYS_fcntl, d2, F_GETFD) == 1;
    sys1(SYS_close, d2);
    sys1(SYS_close, d);
    sys1(SYS_close, a);
    sys1(SYS_close, b);
    flag("epoll_options_fd", ok);
}

DINOE_ENTRY {
    (void)initial_sp;
    test_stream_socketpair();
    test_stream_shutdown_and_poll();
    test_pathname_stream();
    test_abstract_and_autobind();
    test_dgram();
    test_seqpacket();
    test_epoll_and_options();
    flag("done", all_ok);
    sys1(SYS_exit_group, all_ok ? 0 : 1);
    return 0;
}
