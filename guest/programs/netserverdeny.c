// M3h2c default-deny fixture: with no TCP inbound rule, bind is denied
// locally with EACCES and leaves the socket wildcard/unbound; unbound listen
// and fresh accept are EINVAL; UDP bind is denied EACCES by default policy
// and UDP listen/accept remain EOPNOTSUPP.
// SPDX-License-Identifier: Apache-2.0
#include "common.h"

#define SYS_socket 198
#define SYS_bind 200
#define SYS_listen 201
#define SYS_accept4 242
#define SYS_getsockname 204
#define SYS_close 57
#define AF_INET 2
#define SOCK_STREAM 1
#define SOCK_DGRAM 2
#define EACCES 13
#define EINVAL 22
#define EOPNOTSUPP 95

struct sockaddr_in_l {
    u16 family;
    u16 port;
    u8 addr[4];
    u8 zero[8];
};

DINOE_ENTRY {
    (void)initial_sp;
    struct sockaddr_in_l addr;
    memset_local(&addr, 0, sizeof(addr));
    addr.family = AF_INET;
    addr.port = 0x901f; // 8080
    addr.addr[0] = 127;
    addr.addr[3] = 1;

    int ok = 1;
    i64 fd = sys3(SYS_socket, AF_INET, SOCK_STREAM, 0);
    ok = ok && fd >= 0;
    i64 r = sys3(SYS_bind, fd, (i64)&addr, (i64)sizeof(addr));
    ok = ok && r == -EACCES;
    r = sys2(SYS_listen, fd, 4);
    ok = ok && r == -EINVAL;
    r = sys4(SYS_accept4, fd, 0, 0, 0);
    ok = ok && r == -EINVAL;
    struct sockaddr_in_l local;
    memset_local(&local, 0, sizeof(local));
    u32 len = sizeof(local);
    r = sys6(SYS_getsockname, fd, (i64)&local, (i64)&len, 0, 0, 0);
    ok = ok && r == 0 && len == 16 && local.port == 0;
    ok = ok && local.addr[0] == 0 && local.addr[3] == 0;
    if (fd >= 0) sys1(SYS_close, fd);

    i64 dg = sys3(SYS_socket, AF_INET, SOCK_DGRAM, 0);
    ok = ok && dg >= 0;
    r = sys3(SYS_bind, dg, (i64)&addr, (i64)sizeof(addr));
    ok = ok && r == -EACCES;
    r = sys2(SYS_listen, dg, 4);
    ok = ok && r == -EOPNOTSUPP;
    r = sys4(SYS_accept4, dg, 0, 0, 0);
    ok = ok && r == -EOPNOTSUPP;
    if (dg >= 0) sys1(SYS_close, dg);

    puts(ok ? "deny=1\ndone=1\n" : "deny=0\ndone=0\n");
    return ok ? 0 : 1;
}
