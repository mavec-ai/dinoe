// M3h2a timeout-progress fixture: connect to fixed 127.0.0.1:8080, set a
// 100 ms SO_RCVTIMEO, then blocking MSG_WAITALL(6). Host tests deliver partial
// chunks slower than the timeout to ensure completions do not restart it.
// SPDX-License-Identifier: Apache-2.0
#include "common.h"

#define SYS_socket 198
#define SYS_connect 203
#define SYS_setsockopt 208
#define SYS_recvfrom 207
#define SYS_close 57
#define AF_INET 2
#define SOCK_STREAM 1
#define SOL_SOCKET 1
#define SO_RCVTIMEO 20
#define MSG_WAITALL 0x100

struct sockaddr_in_l {
    u16 family;
    u16 port;
    u8 addr[4];
    u8 zero[8];
};

struct timeval_l {
    i64 sec;
    i64 usec;
};

DINOE_ENTRY {
    (void)initial_sp;
    i64 fd = sys3(SYS_socket, AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        puts("socket_error\n");
        return 1;
    }
    struct sockaddr_in_l addr;
    memset_local(&addr, 0, sizeof(addr));
    addr.family = AF_INET;
    addr.port = 0x901f; // 8080 in network byte order
    addr.addr[0] = 127;
    addr.addr[3] = 1;
    i64 r = sys3(SYS_connect, fd, (i64)&addr, (i64)sizeof(addr));
    if (r != 0) {
        puts("connect_errno=");
        put_u64((u64)(-r));
        puts("\n");
        sys1(SYS_close, fd);
        return 1;
    }
    struct timeval_l tv;
    tv.sec = 0;
    tv.usec = 100000; // 100 ms
    r = sys6(SYS_setsockopt, fd, SOL_SOCKET, SO_RCVTIMEO, (i64)&tv, (i64)sizeof(tv), 0);
    if (r != 0) {
        puts("setsockopt_errno=");
        put_u64((u64)(-r));
        puts("\n");
        sys1(SYS_close, fd);
        return 1;
    }
    char buf[8];
    memset_local(buf, 0, sizeof(buf));
    r = sys6(SYS_recvfrom, fd, (i64)buf, 6, MSG_WAITALL, 0, 0);
    if (r < 0) {
        puts("r=-");
        put_u64((u64)(-r));
    } else {
        puts("r=");
        put_u64((u64)r);
    }
    puts("\n");
    sys1(SYS_close, fd);
    return 0;
}
