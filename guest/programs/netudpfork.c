// M3h2b UDP guest-fork fixture: connect to 127.0.0.1:8080, fork; child and
// parent both send on the inherited UDP fd, then the parent receives "ack\n"
// from the shared descriptor queue.
// SPDX-License-Identifier: Apache-2.0
#include "common.h"

#define SYS_socket 198
#define SYS_connect 203
#define SYS_sendto 206
#define SYS_recvfrom 207
#define SYS_close 57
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
    if (sys3(SYS_connect, fd, (i64)&addr, (i64)sizeof(addr)) != 0) {
        sys1(SYS_close, fd);
        return 1;
    }
    i64 pid = sys6(SYS_clone, SIGCHLD, 0, 0, 0, 0, 0);
    if (pid == 0) {
        i64 sent = sys6(SYS_sendto, fd, (i64)"child\n", 6, MSG_NOSIGNAL, 0, 0);
        sys1(SYS_exit_group, sent == 6 ? 0 : 1);
        return 0;
    }
    int status = 0;
    i64 waited = sys4(SYS_wait4, pid, (i64)&status, 0, 0);
    int ok = pid > 0 && waited == pid && status == 0;
    i64 sent = sys6(SYS_sendto, fd, (i64)"parent\n", 7, MSG_NOSIGNAL, 0, 0);
    ok = ok && sent == 7;
    char buf[4];
    memset_local(buf, 0, sizeof(buf));
    i64 got = sys6(SYS_recvfrom, fd, (i64)buf, 4, 0, 0, 0);
    ok = ok && got == 4 && buf[0] == 'a' && buf[1] == 'c' && buf[2] == 'k' && buf[3] == '\n';
    puts(ok ? "fork_share=1\n" : "fork_share=0\n");
    sys1(SYS_close, fd);
    return ok ? 0 : 1;
}
