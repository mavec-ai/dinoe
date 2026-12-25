// Host-PTY waiter + virtual timer regression fixture: arm a 1s ITIMER_REAL
// then block reading the host-attached terminal; the timer must still fire
// and interrupt the read (advancing virtual time before returning PtyWait).
// SPDX-License-Identifier: Apache-2.0
#include "common.h"

#define SYS_setitimer 103
#define SYS_rt_sigaction 134
#define SYS_rt_sigreturn 139

#define SIGALRM 14
#define SA_RESTORER 0x04000000
#define EINTR 4

struct ksigaction_local {
    u64 handler;
    u64 flags;
    u64 restorer;
    u64 mask;
};

struct timeval_local {
    i64 tv_sec;
    i64 tv_usec;
};

struct itimerval_local {
    struct timeval_local it_interval;
    struct timeval_local it_value;
};

extern void ttytimer_restorer(void);
__asm__(".text\n"
        ".global ttytimer_restorer\n"
        "ttytimer_restorer:\n"
        "mov x8, #139\n"
        "svc #0\n");

static volatile i64 alarm_seen;

static void on_alarm(int sig) {
    (void)sig;
    alarm_seen = 1;
    puts("alarm\n");
}

DINOE_ENTRY {
    struct ksigaction_local sa;
    sa.handler = (u64)on_alarm;
    sa.flags = SA_RESTORER;
    sa.restorer = (u64)ttytimer_restorer;
    sa.mask = 0;
    if (sys4(SYS_rt_sigaction, SIGALRM, (i64)&sa, 0, 8) != 0) {
        puts("sigaction=fail\n");
        sys1(SYS_exit_group, 2);
        return 0;
    }
    struct itimerval_local iv;
    iv.it_interval.tv_sec = 0;
    iv.it_interval.tv_usec = 0;
    iv.it_value.tv_sec = 1;
    iv.it_value.tv_usec = 0;
    if (sys3(SYS_setitimer, 0, (i64)&iv, 0) != 0) {
        puts("setitimer=fail\n");
        sys1(SYS_exit_group, 3);
        return 0;
    }
    char line[64];
    for (;;) {
        puts("> ");
        i64 n = sys3(SYS_read, 0, (i64)line, sizeof(line));
        if (n == -EINTR) {
            if (alarm_seen) {
                alarm_seen = 0;
                puts("interrupted\n");
            }
            continue;
        }
        if (n <= 0) break;
        puts("line\n");
    }
    sys1(SYS_exit_group, 0);
    return 0;
}
