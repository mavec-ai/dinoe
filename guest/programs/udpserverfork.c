// M3h2d guest-fork fixture: bind 127.0.0.1:8080, receive one datagram from a
// learned source, fork, then child and parent both reply to that learned source
// through the shared bound descriptor/learned-peer set. Used by the core test
// that verifies guest fork(2) shares bound UDP descriptors and learned peers.
// SPDX-License-Identifier: Apache-2.0
#include "common.h"

#define SYS_close 57
#define SYS_socket 198
#define SYS_bind 200
#define SYS_sendto 206
#define SYS_recvfrom 207
#define SYS_clone 220
#define SYS_wait4 260
#define SYS_exit_group 94
#define SIGCHLD 17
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
    if (sys3(SYS_bind, fd, (i64)&addr, (i64)sizeof(addr)) != 0) {
        sys1(SYS_close, fd);
        return 1;
    }
    char buf[8];
    memset_local(buf, 0, sizeof(buf));
    struct sockaddr_in_l src;
    memset_local(&src, 0, sizeof(src));
    u32 srclen = sizeof(src);
    i64 got = sys6(SYS_recvfrom, fd, (i64)buf, 8, 0, (i64)&src, (i64)&srclen);
    if (got != 2 || buf[0] != 'h' || buf[1] != 'i' || srclen != 16) {
        sys1(SYS_close, fd);
        return 1;
    }
    i64 pid = sys6(SYS_clone, SIGCHLD, 0, 0, 0, 0, 0);
    if (pid == 0) {
        i64 sent = sys6(SYS_sendto, fd, (i64)"child\n", 6, MSG_NOSIGNAL,
                        (i64)&src, (i64)srclen);
        sys1(SYS_exit_group, sent == 6 ? 0 : 1);
        return 0;
    }
    int status = 0;
    i64 waited = sys4(SYS_wait4, pid, (i64)&status, 0, 0);
    int ok = pid > 0 && waited == pid && status == 0;
    i64 sent = sys6(SYS_sendto, fd, (i64)"parent\n", 7, MSG_NOSIGNAL,
                    (i64)&src, (i64)srclen);
    ok = ok && sent == 7;
    puts(ok ? "fork_bound=1\n" : "fork_bound=0\n");
    sys1(SYS_close, fd);
    return ok ? 0 : 1;
}
