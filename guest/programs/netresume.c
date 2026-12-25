// Phase 0 regression fixture for resumable network runs: parent connects,
// forks a child that blocks in recv, then spins long enough to hit a step
// limit while the host recv request is still pending. On completion the child
// validates the 5-byte payload and the parent reaps it.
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
#define SOCK_STREAM 1

struct sockaddr_in_l {
    u16 family;
    u16 port;
    u8 addr[4];
    u8 zero[8];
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
    addr.port = 0x901f; // 8080 in network byte order (bytes 1f 90)
    addr.addr[0] = 127;
    addr.addr[3] = 1;
    if (sys3(SYS_connect, fd, (i64)&addr, (i64)sizeof(addr)) != 0) {
        puts("connect_error\n");
        sys1(SYS_close, fd);
        return 1;
    }
    i64 pid = sys6(SYS_clone, SIGCHLD, 0, 0, 0, 0, 0);
    if (pid == 0) {
        char buf[5];
        memset_local(buf, 0, sizeof(buf));
        i64 got = sys6(SYS_recvfrom, fd, (i64)buf, 5, 0, 0, 0);
        int ok = got == 5 && buf[0] == 'h' && buf[1] == 'e' && buf[2] == 'l'
                 && buf[3] == 'l' && buf[4] == 'o';
        sys1(SYS_exit_group, ok ? 0 : 1);
        return 0;
    }
    if (pid < 0) {
        puts("clone_error\n");
        sys1(SYS_close, fd);
        return 1;
    }
    volatile u64 spin = 0;
    for (u64 i = 0; i < 20000; i++) {
        spin = spin + i;
    }
    int status = 0;
    i64 waited = sys4(SYS_wait4, pid, (i64)&status, 0, 0);
    int ok = waited == pid && status == 0;
    sys1(SYS_close, fd);
    puts(ok ? "resume_ok=1\n" : "resume_ok=0\n");
    return ok ? 0 : 1;
}
