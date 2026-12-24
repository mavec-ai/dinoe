// M3h2c low-level pump fixture: bind, listen and blocking accept4 only.
// Used by SDK/kernel pump tests that complete TcpListen/TcpAccept manually.
// Usage: netserverwait.elf <port>
// SPDX-License-Identifier: Apache-2.0
#include "common.h"

#define SYS_socket 198
#define SYS_bind 200
#define SYS_listen 201
#define SYS_accept4 242
#define SYS_close 57
#define AF_INET 2
#define SOCK_STREAM 1

struct sockaddr_in_l {
    u16 family;
    u16 port;
    u8 addr[4];
    u8 zero[8];
};

static u16 parse_u16(const char *s) {
    u32 v = 0;
    while (*s >= '0' && *s <= '9') {
        v = v * 10 + (u32)(*s - '0');
        s++;
    }
    return (u16)v;
}

static u16 htons_l(u16 v) { return (u16)((v >> 8) | (v << 8)); }

DINOE_ENTRY {
    u64 argc = initial_sp[0];
    if (argc < 2) {
        puts("serverwait=0\n");
        return 1;
    }
    u16 port = parse_u16((const char *)initial_sp[2]);
    if (port == 0) {
        puts("serverwait=0\n");
        return 1;
    }
    struct sockaddr_in_l addr;
    memset_local(&addr, 0, sizeof(addr));
    addr.family = AF_INET;
    addr.port = htons_l(port);
    addr.addr[0] = 127;
    addr.addr[3] = 1;
    i64 fd = sys3(SYS_socket, AF_INET, SOCK_STREAM, 0);
    int ok = fd >= 0;
    ok = ok && sys3(SYS_bind, fd, (i64)&addr, (i64)sizeof(addr)) == 0;
    ok = ok && sys2(SYS_listen, fd, 4) == 0;
    struct sockaddr_in_l peer;
    memset_local(&peer, 0, sizeof(peer));
    u32 plen = sizeof(peer);
    i64 child = sys4(SYS_accept4, fd, (i64)&peer, (i64)&plen, 0);
    ok = ok && child >= 0 && plen == 16 && peer.family == AF_INET && peer.port != 0;
    if (child >= 0) sys1(SYS_close, child);
    if (fd >= 0) sys1(SYS_close, fd);
    puts(ok ? "serverwait=1\n" : "serverwait=0\n");
    return ok ? 0 : 1;
}
