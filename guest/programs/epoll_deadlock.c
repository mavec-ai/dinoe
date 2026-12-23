// Deterministic epoll deadlock: an epoll instance with no interests and an
// infinite epoll_pwait blocks forever; the scheduler reports Deadlock and the
// state must survive snapshot validation.
// SPDX-License-Identifier: Apache-2.0
#include "common.h"

#define SYS_epoll_create1 20
#define SYS_epoll_pwait 22

DINOE_ENTRY {
    (void)initial_sp;
    i64 ep = sys1(SYS_epoll_create1, 0);
    struct {
        u64 events;
        u64 data;
    } events[1];
    sys6(SYS_epoll_pwait, ep, (i64)events, 1, -1, 0, 0);
    sys1(SYS_exit_group, 0);
    return 0;
}
