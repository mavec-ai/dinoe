// M3h2b UDP send-queue backpressure fixture: connect to 127.0.0.1:8080 and
// issue 33 zero-length blocking sendto calls (the 33rd exceeds the 32-packet
// queue bound and blocks until host UdpSend completions free room).
// SPDX-License-Identifier: Apache-2.0
#include "common.h"

#define SYS_socket 198
#define SYS_connect 203
#define SYS_sendto 206
#define SYS_close 57
#define AF_INET 2
#define SOCK_DGRAM 2
#define MSG_NOSIGNAL 0x4000

struct sockaddr_in_l {
    u16 family;
    u16 port;
    u8 addr[4];
    u8 zero[8];
};

DINOE_ENTRY {
    (void)initial_sp;
    i64 fd = sys3(SYS_socket, AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return 1;
    struct sockaddr_in_l addr;
    memset_local(&addr, 0, sizeof(addr));
    addr.family = AF_INET;
    addr.port = 0x901f; // 8080
    addr.addr[0] = 127;
    addr.addr[3] = 1;
    if (sys3(SYS_connect, fd, (i64)&addr, (i64)sizeof(addr)) != 0) {
        sys1(SYS_close, fd);
        return 1;
    }
    int ok = 1;
    for (int i = 0; i < 33; i++) {
        i64 r = sys6(SYS_sendto, fd, (i64)"", 0, MSG_NOSIGNAL, 0, 0);
        if (r != 0) ok = 0;
    }
    puts(ok ? "sent=33\n" : "sent_error\n");
    sys1(SYS_close, fd);
    return ok ? 0 : 1;
}
