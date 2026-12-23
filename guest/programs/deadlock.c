// Deterministic deadlock fixture: a single task creates a pipe (keeping its
// write end open) and blocks reading from the empty read end. No other task
// can ever write or close the pipe, so the scheduler must report Deadlock.
// SPDX-License-Identifier: Apache-2.0
#include "common.h"

#define SYS_pipe2 59

DINOE_ENTRY {
    (void)initial_sp;
    int fds[2];
    sys2(SYS_pipe2, (i64)fds, 0);
    char c;
    sys3(SYS_read, fds[0], (i64)&c, 1);
    sys1(SYS_exit_group, 0);
    return 0;
}
