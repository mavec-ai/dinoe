// M3h2b unbound UDP blocking recv fixture: no host open is triggered by a
// fresh recvfrom, so the wait has no host request or deadline and the run
// ends in deterministic Deadlock.
// SPDX-License-Identifier: Apache-2.0
#include "common.h"

#define SYS_socket 198
#define SYS_recvfrom 207
#define AF_INET 2
#define SOCK_DGRAM 2

DINOE_ENTRY {
    (void)initial_sp;
    i64 fd = sys3(SYS_socket, AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return 1;
    char buf[4];
    memset_local(buf, 0, sizeof(buf));
    i64 r = sys6(SYS_recvfrom, fd, (i64)buf, 4, 0, 0, 0);
    if (r < 0) {
        puts("recv_errno=");
        put_u64((u64)(-r));
    } else {
        puts("recv=");
        put_u64((u64)r);
    }
    puts("\n");
    return 0;
}
