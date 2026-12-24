// M3h2d default-deny fixture: without an explicit UDP inbound rule, UDP bind
// is denied locally with EACCES and leaves the socket wildcard/unbound, while
// listen/accept remain EOPNOTSUPP and accept4 keeps invalid-flags EINVAL
// precedence. Outbound-only and TCP-only rules never cross-authorize bind.
// SPDX-License-Identifier: Apache-2.0
#include "common.h"

#define SYS_socket 198
#define SYS_bind 200
#define SYS_listen 201
#define SYS_accept4 242
#define SYS_getsockname 204
#define SYS_setsockopt 208
#define SYS_close 57

#define AF_INET 2
#define AF_INET6 10
#define SOCK_DGRAM 2
#define SOL_SOCKET 1
#define SO_REUSEADDR 2
#define EACCES 13
#define EINVAL 22
#define EOPNOTSUPP 95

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

static u16 htons_l(u16 v) { return (u16)((v >> 8) | (v << 8)); }

DINOE_ENTRY {
    (void)initial_sp;
    struct sockaddr_in_l addr;
    memset_local(&addr, 0, sizeof(addr));
    addr.family = AF_INET;
    addr.port = htons_l(8080);
    addr.addr[0] = 127;
    addr.addr[3] = 1;

    int ok = 1;
    i64 dg = sys3(SYS_socket, AF_INET, SOCK_DGRAM, 0);
    ok = ok && dg >= 0;
    i32 one = 1;
    ok = ok &&
         sys6(SYS_setsockopt, dg, SOL_SOCKET, SO_REUSEADDR, (i64)&one, 4, 0) == 0;
    i64 r = sys3(SYS_bind, dg, (i64)&addr, (i64)sizeof(addr));
    ok = ok && r == -EACCES;
    r = sys2(SYS_listen, dg, 4);
    ok = ok && r == -EOPNOTSUPP;
    r = sys4(SYS_accept4, dg, 0, 0, 0);
    ok = ok && r == -EOPNOTSUPP;
    r = sys4(SYS_accept4, dg, 0, 0, 0x10);
    ok = ok && r == -EINVAL;
    struct sockaddr_in_l local;
    memset_local(&local, 0, sizeof(local));
    u32 len = sizeof(local);
    r = sys6(SYS_getsockname, dg, (i64)&local, (i64)&len, 0, 0, 0);
    ok = ok && r == 0 && len == 16 && local.family == AF_INET && local.port == 0;
    ok = ok && local.addr[0] == 0 && local.addr[3] == 0;
    if (dg >= 0) sys1(SYS_close, dg);

    struct sockaddr_in6_l addr6;
    memset_local(&addr6, 0, sizeof(addr6));
    addr6.family = AF_INET6;
    addr6.port = htons_l(8080);
    addr6.addr[15] = 1;
    i64 dg6 = sys3(SYS_socket, AF_INET6, SOCK_DGRAM, 0);
    ok = ok && dg6 >= 0;
    r = sys3(SYS_bind, dg6, (i64)&addr6, (i64)sizeof(addr6));
    ok = ok && r == -EACCES;
    r = sys2(SYS_listen, dg6, 4);
    ok = ok && r == -EOPNOTSUPP;
    r = sys4(SYS_accept4, dg6, 0, 0, 0);
    ok = ok && r == -EOPNOTSUPP;
    if (dg6 >= 0) sys1(SYS_close, dg6);

    puts(ok ? "deny=1\ndone=1\n" : "deny=0\ndone=0\n");
    return ok ? 0 : 1;
}
