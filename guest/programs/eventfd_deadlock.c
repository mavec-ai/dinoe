// Deterministic eventfd read deadlock: a blocking read on an empty eventfd
// with no writers/wakers must report Deadlock.
// SPDX-License-Identifier: Apache-2.0
#include "common.h"

#define SYS_eventfd2 19

DINOE_ENTRY {
    (void)initial_sp;
    i64 fd = sys2(SYS_eventfd2, 0, 0);
    u64 value = 0;
    sys3(SYS_read, fd, (i64)&value, 8);
    sys1(SYS_exit_group, 0);
    return 0;
}
