// Phase 0 process lifecycle benchmark guest. Usage: bench_fork.elf [children]
// clon(CLONE_CHILD, SIGCHLD) -> child exits -> parent wait4, sequential loop.
// SPDX-License-Identifier: Apache-2.0
#include "bench_common.h"

#define SYS_clone_l 220
#define SYS_wait4_l 260
#define SYS_exit_group_l 94
#define SIGCHLD_l 17
#define DEFAULT_CHILDREN 200ULL

DINOE_ENTRY {
    u64 argc = initial_sp[0];
    u64 children = bench_arg_u64(argc, initial_sp, DEFAULT_CHILDREN);
    u64 completed = 0;
    for (u64 i = 0; i < children; i++) {
        i64 pid = sys6(SYS_clone_l, SIGCHLD_l, 0, 0, 0, 0, 0);
        if (pid == 0) {
            sys1(SYS_exit_group_l, 0);
            return 0;
        }
        if (pid < 0) break;
        int status = 0;
        i64 waited = sys4(SYS_wait4_l, pid, (i64)&status, 0, 0);
        if (waited == pid && status == 0) {
            completed++;
        }
    }
    bench_print_u64_line("fork=", completed);
    return completed == children ? 0 : 1;
}
