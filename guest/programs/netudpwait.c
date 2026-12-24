// M3h2b UDP pump fixture: connect to fixed 127.0.0.1:8080 and perform one
// blocking recvfrom, printing the byte count (or errno). Used with manual/core
// host completions to verify NetworkWait and zero-length/data datagrams.
// SPDX-License-Identifier: Apache-2.0
#include "common.h"

#define SYS_socket 198
#define SYS_connect 203
#define SYS_recvfrom 207
#define SYS_close 57
#define AF_INET 2
#define SOCK_DGRAM 2

struct sockaddr_in_l {
    u16 family;
    u16 port;
    u8 addr[4];
    u8 zero[8];
};

DINOE_ENTRY {
    (void)initial_sp;
    i64 fd = sys3(SYS_socket, AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        puts("socket_error\n");
        return 1;
    }
    struct sockaddr_in_l addr;
    memset_local(&addr, 0, sizeof(addr));
    addr.family = AF_INET;
    addr.port = 0x901f; // 8080 in network byte order (bytes 1f 90)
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
    char buf[8];
    memset_local(buf, 0, sizeof(buf));
    struct sockaddr_in_l src;
    memset_local(&src, 0, sizeof(src));
    u32 srclen = (u32)sizeof(src);
    r = sys6(SYS_recvfrom, fd, (i64)buf, 8, 0, (i64)&src, (i64)&srclen);
    if (r < 0) {
        puts("recv_errno=");
        put_u64((u64)(-r));
        puts("\n");
        sys1(SYS_close, fd);
        return 0;
    }
    puts("recv=");
    put_u64((u64)r);
    puts(" data=");
    write_fd(1, buf, (u64)r);
    puts("\n");
    sys1(SYS_close, fd);
    return 0;
}
