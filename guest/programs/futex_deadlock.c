// Deterministic futex deadlock: a single thread waits forever on a futex
// word that has no waker and no timeout; the scheduler must report Deadlock.
// SPDX-License-Identifier: Apache-2.0
#include "common.h"

#define SYS_futex 98

static volatile u32 word;

DINOE_ENTRY {
    (void)initial_sp;
    word = 0;
    sys6(SYS_futex, (i64)&word, 0, 0, 0, 0, 0);
    sys1(SYS_exit_group, 0);
    return 0;
}
