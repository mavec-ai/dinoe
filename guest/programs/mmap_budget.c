// Regression fixture: after fork, both address spaces share one global guest
// page budget. The child maps 64 pages; the parent's 64-page mapping must then
// fail with ENOMEM even though the parent's own address space has room.
// SPDX-License-Identifier: Apache-2.0
#include "common.h"

#define SYS_pipe2 59
#define SYS_exit_group 94
#define SYS_wait4 260
#define SYS_clone 220
#define SYS_mmap 222
#define SIGCHLD 17
#define MAP_BYTES (64 * 4096)
#define EPERM_ENOMEM (-12)

static i64 raw_fork(void) {
    return sys6(SYS_clone, SIGCHLD, 0, 0, 0, 0, 0);
}

static void print_flag(const char *name, int value) {
    puts(name);
    puts("=");
    put_u64((u64)(value != 0));
    puts("\n");
}

DINOE_ENTRY {
    (void)initial_sp;
    int c2p[2];
    int p2c[2];
    i64 pr1 = sys2(SYS_pipe2, (i64)c2p, 0);
    i64 pr2 = sys2(SYS_pipe2, (i64)p2c, 0);
    i64 pid = raw_fork();
    if (pid == 0) {
        i64 mapped = sys6(SYS_mmap, 0, MAP_BYTES, PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (mapped > 0) {
            volatile char *p = (volatile char *)mapped;
            p[0] = 42;
            p[MAP_BYTES - 1] = 7;
        }
        char marker = mapped > 0 ? 'm' : 'f';
        sys3(SYS_write, c2p[1], (i64)&marker, 1);
        char go = 0;
        sys3(SYS_read, p2c[0], (i64)&go, 1);
        sys1(SYS_exit_group, mapped > 0 ? 0 : 2);
        return 0;
    }
    char marker = 0;
    i64 rd = sys3(SYS_read, c2p[0], (i64)&marker, 1);
    i64 parent_map = sys6(SYS_mmap, 0, MAP_BYTES, PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    char go = 'x';
    i64 wr = sys3(SYS_write, p2c[1], (i64)&go, 1);
    int status = 0;
    i64 waited = sys4(SYS_wait4, pid, (i64)&status, 0, 0);
    int ok = pr1 == 0 && pr2 == 0 && pid > 0 && rd == 1 && marker == 'm' &&
             parent_map == EPERM_ENOMEM && wr == 1 && waited == pid && status == 0;
    print_flag("budget", ok);
    sys1(SYS_exit_group, ok ? 0 : 1);
    return 0;
}
