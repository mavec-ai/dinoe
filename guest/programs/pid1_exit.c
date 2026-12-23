// Pid 1 exits while a child is still runnable; the sandbox must stop with
// pid 1's exit status instead of scheduling the child forever.
// SPDX-License-Identifier: Apache-2.0
#include "common.h"

#define SYS_clone 220
#define SIGCHLD 17

DINOE_ENTRY {
    (void)initial_sp;
    i64 pid = sys6(SYS_clone, SIGCHLD, 0, 0, 0, 0, 0);
    if (pid == 0) {
        for (;;) {
            __asm__ volatile("nop");
        }
    }
    puts("parent\n");
    sys1(SYS_exit_group, 9);
    return 0;
}
