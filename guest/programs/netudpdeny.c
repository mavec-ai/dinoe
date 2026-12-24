// M3h2b default-deny fixture: with an empty network policy, AF_INET UDP
// socket creation succeeds but connect/sendto to a destination are denied
// locally with EACCES and leave no peer/local binding state behind.
// SPDX-License-Identifier: Apache-2.0
#include "common.h"

#define SYS_socket 198
#define SYS_connect 203
#define SYS_sendto 206
#define SYS_recvfrom 207
#define SYS_getpeername 205
#define SYS_getsockname 204
#define SYS_close 57
#define AF_INET 2
#define SOCK_DGRAM 2
#define MSG_DONTWAIT 0x40
#define EACCES 13
#define ENOTCONN 107
#define EAGAIN 11

struct sockaddr_in_l {
    u16 family;
    u16 port;
    u8 addr[4];
    u8 zero[8];
};

DINOE_ENTRY {
    (void)initial_sp;
    i64 fd = sys3(SYS_socket, AF_INET, SOCK_DGRAM, 0);
    int ok = fd >= 0;
    struct sockaddr_in_l addr;
    memset_local(&addr, 0, sizeof(addr));
    addr.family = AF_INET;
    addr.port = 0x901f; // 8080 network order
    addr.addr[0] = 127;
    addr.addr[3] = 1;
    i64 r = sys3(SYS_connect, fd, (i64)&addr, (i64)sizeof(addr));
    ok = ok && r == -EACCES;
    r = sys6(SYS_sendto, fd, (i64)"x", 1, 0, (i64)&addr, (i64)sizeof(addr));
    ok = ok && r == -EACCES;
    u32 len = 16;
    r = sys6(SYS_getpeername, fd, (i64)&addr, (i64)&len, 0, 0, 0);
    ok = ok && r == -ENOTCONN;
    char buf[4];
    r = sys6(SYS_recvfrom, fd, (i64)buf, 4, MSG_DONTWAIT, 0, 0);
    ok = ok && r == -EAGAIN;
    struct sockaddr_in_l local;
    memset_local(&local, 0, sizeof(local));
    u32 llen = sizeof(local);
    r = sys6(SYS_getsockname, fd, (i64)&local, (i64)&llen, 0, 0, 0);
    ok = ok && r == 0 && llen == 16 && local.port == 0;
    if (fd >= 0) sys1(SYS_close, fd);
    puts(ok ? "deny=1\ndone=1\n" : "deny=0\ndone=0\n");
    return ok ? 0 : 1;
}
