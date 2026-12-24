// M3h2b UDP virtual deadline fixture: connect to 127.0.0.1:8080, set
// SO_RCVTIMEO to one second, and block in recvfrom expecting EAGAIN.
// SPDX-License-Identifier: Apache-2.0
#include "common.h"

#define SYS_socket 198
#define SYS_connect 203
#define SYS_recvfrom 207
#define SYS_setsockopt 208
#define SYS_close 57
#define AF_INET 2
#define SOCK_DGRAM 2
#define SOL_SOCKET 1
#define SO_RCVTIMEO 20
#define EAGAIN 11

struct sockaddr_in_l {
    u16 family;
    u16 port;
    u8 addr[4];
    u8 zero[8];
};

struct timeval_l {
    i64 tv_sec;
    i64 tv_usec;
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
    struct timeval_l tv;
    tv.tv_sec = 1;
    tv.tv_usec = 0;
    if (sys6(SYS_setsockopt, fd, SOL_SOCKET, SO_RCVTIMEO, (i64)&tv, 16, 0) != 0) {
        puts("setsockopt_error\n");
        sys1(SYS_close, fd);
        return 1;
    }
    char buf[4];
    memset_local(buf, 0, sizeof(buf));
    i64 r = sys6(SYS_recvfrom, fd, (i64)buf, 4, 0, 0, 0);
    int ok = r == -EAGAIN;
    puts("deadline=");
    if (r < 0) {
        puts("errno=");
        put_u64((u64)(-r));
    } else {
        puts("recv=");
        put_u64((u64)r);
    }
    puts("\n");
    sys1(SYS_close, fd);
    return ok ? 0 : 1;
}
