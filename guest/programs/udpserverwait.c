// M3h2d low-level UDP pump fixture: bind one IPv4 endpoint, then receive and
// echo two datagrams back to their source (the second blocking receive lets the
// first queued reply reach the host pump before close). Used by SDK and native
// mock-transport tests to verify UdpBind/UdpRecv/UdpSend completions without
// host sockets. Usage: udpserverwait.elf <port>
// SPDX-License-Identifier: Apache-2.0
#include "common.h"

#define SYS_socket 198
#define SYS_bind 200
#define SYS_recvfrom 207
#define SYS_sendto 206
#define SYS_close 57

#define AF_INET 2
#define SOCK_DGRAM 2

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

static void print_errno(const char *label, i64 r) {
    puts(label);
    put_u64((u64)(-r));
    puts("\n");
}

DINOE_ENTRY {
    u64 argc = initial_sp[0];
    if (argc < 2) {
        puts("args=0\n");
        return 1;
    }
    u16 port = parse_u16((const char *)initial_sp[2]);
    if (port == 0) {
        puts("args=0\n");
        return 1;
    }
    i64 fd = sys3(SYS_socket, AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        print_errno("socket_errno=", fd);
        return 1;
    }
    struct sockaddr_in_l addr;
    memset_local(&addr, 0, sizeof(addr));
    addr.family = AF_INET;
    addr.port = htons_l(port);
    addr.addr[0] = 127;
    addr.addr[3] = 1;
    i64 r = sys3(SYS_bind, fd, (i64)&addr, (i64)sizeof(addr));
    if (r != 0) {
        print_errno("bind_errno=", r);
        sys1(SYS_close, fd);
        return 1;
    }
    // Two rounds: the second blocking recvfrom yields to the host pump after
    // the first queued reply so its UdpSend completion can be observed before
    // close cancels outstanding work.
    for (int round = 0; round < 2; round++) {
        char buf[8];
        memset_local(buf, 0, sizeof(buf));
        struct sockaddr_in_l src;
        memset_local(&src, 0, sizeof(src));
        u32 srclen = sizeof(src);
        r = sys6(SYS_recvfrom, fd, (i64)buf, 8, 0, (i64)&src, (i64)&srclen);
        if (r < 0) {
            print_errno("recv_errno=", r);
            sys1(SYS_close, fd);
            return 0;
        }
        puts("recv=");
        put_u64((u64)r);
        puts(" data=");
        write_fd(1, buf, (u64)r);
        i64 sent = sys6(SYS_sendto, fd, (i64)buf, r, 0, (i64)&src, (i64)srclen);
        if (sent < 0) {
            puts(" send_errno=");
            put_u64((u64)(-sent));
            puts("\n");
            sys1(SYS_close, fd);
            return 1;
        }
        puts(" send=");
        put_u64((u64)sent);
        puts("\n");
    }
    sys1(SYS_close, fd);
    return 0;
}
