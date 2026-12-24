// M3h2a deadlock-close fixture: connect to fixed 127.0.0.1:8080, close the
// inherited host connection, then futex-wait forever (deterministic Deadlock).
// Host drivers must still drain the Close request before returning.
// SPDX-License-Identifier: Apache-2.0
#include "common.h"

#define SYS_socket 198
#define SYS_connect 203
#define SYS_close 57
#define SYS_futex 98
#define AF_INET 2
#define SOCK_STREAM 1

struct sockaddr_in_l {
    u16 family;
    u16 port;
    u8 addr[4];
    u8 zero[8];
};

static volatile u32 word;

DINOE_ENTRY {
    (void)initial_sp;
    i64 fd = sys3(SYS_socket, AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return 1;
    struct sockaddr_in_l addr;
    memset_local(&addr, 0, sizeof(addr));
    addr.family = AF_INET;
    addr.port = 0x901f; // 8080 in network byte order
    addr.addr[0] = 127;
    addr.addr[3] = 1;
    if (sys3(SYS_connect, fd, (i64)&addr, (i64)sizeof(addr)) != 0) return 1;
    sys1(SYS_close, fd);
    word = 0;
    sys6(SYS_futex, (i64)&word, 0, 0, 0, 0, 0);
    return 0;
}
