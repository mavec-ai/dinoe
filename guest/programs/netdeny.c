// M3h2a default-deny fixture: with an empty network policy, AF_INET TCP socket
// creation succeeds but connect is denied locally with EACCES and no host I/O.
// SPDX-License-Identifier: Apache-2.0
#include "common.h"

#define SYS_socket 198
#define SYS_connect 203
#define SYS_close 57
#define SYS_exit_group 94
#define AF_INET 2
#define SOCK_STREAM 1
#define EACCES 13

struct sockaddr_in_l {
    u16 family;
    u16 port;
    u8 addr[4];
    u8 zero[8];
};

DINOE_ENTRY {
    (void)initial_sp;
    i64 fd = sys3(SYS_socket, AF_INET, SOCK_STREAM, 0);
    int ok = fd >= 0;
    struct sockaddr_in_l addr;
    memset_local(&addr, 0, sizeof(addr));
    addr.family = AF_INET;
    addr.port = 0x5000; // port 80 network order
    addr.addr[0] = 127;
    addr.addr[3] = 1;
    i64 r = sys3(SYS_connect, fd, (i64)&addr, (i64)sizeof(addr));
    ok = ok && r == -EACCES;
    if (fd >= 0) sys1(SYS_close, fd);
    puts(ok ? "deny=1\ndone=1\n" : "deny=0\ndone=0\n");
    return ok ? 0 : 1;
}
