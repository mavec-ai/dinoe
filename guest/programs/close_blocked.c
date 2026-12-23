// Regression fixture: another thread closes the last fd of an eventfd, epoll
// instance, or pipe while a waiter thread is blocked. The blocked wait pins the
// kernel object, wakes, retries its closed descriptor and gets EBADF; the
// intermediate states must validate, snapshot and restore.
// SPDX-License-Identifier: Apache-2.0
#include "common.h"

#define SYS_eventfd2 19
#define SYS_epoll_create1 20
#define SYS_epoll_ctl 21
#define SYS_epoll_pwait 22
#define SYS_dup 23
#define SYS_close 57
#define SYS_pipe2 59
#define SYS_futex 98
#define SYS_tgkill 131
#define SYS_rt_sigaction 134
#define SYS_rt_sigreturn 139
#define SYS_clone 220
#define SYS_wait4 260

#define FUTEX_WAIT 0
#define FUTEX_WAKE 1
#define EPOLL_CTL_ADD 1
#define EPOLLIN 0x001

#define CLONE_VM 0x00000100
#define CLONE_FS 0x00000200
#define CLONE_FILES 0x00000400
#define CLONE_SIGHAND 0x00000800
#define CLONE_THREAD 0x00010000
#define CLONE_SYSVSEM 0x00040000
#define CLONE_SETTLS 0x00080000
#define CLONE_PARENT_SETTID 0x00100000
#define CLONE_CHILD_CLEARTID 0x00200000
#define CLONE_DETACHED 0x00400000
#define CLONE_CHILD_SETTID 0x01000000
#define THREAD_FLAGS                                                                    \
    (CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | CLONE_SYSVSEM | \
     CLONE_SETTLS | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID | CLONE_CHILD_SETTID |  \
     CLONE_DETACHED)

struct epoll_event_local {
    u32 events;
    u32 pad;
    u64 data;
};

static u8 thread_stack[16384] __attribute__((aligned(16)));
static volatile int parent_tid;
static volatile int child_tid_word;
static volatile u32 ready_word;
static volatile int scenario;
static volatile i64 child_ret;
static volatile int efd_a;
static volatile int ep_a;
static volatile int rfd_a;

static void __attribute__((noinline)) child_main(void) {
    int s = scenario;
    ready_word = 1;
    sys6(SYS_futex, (i64)&ready_word, FUTEX_WAKE, 1, 0, 0, 0);
    if (s == 0) {
        u64 value = 0;
        child_ret = sys3(SYS_read, efd_a, (i64)&value, 8);
    } else if (s == 1) {
        struct epoll_event_local ev;
        child_ret = sys6(SYS_epoll_pwait, ep_a, (i64)&ev, 1, 1000, 0, 0);
    } else {
        char byte = 0;
        child_ret = sys3(SYS_read, rfd_a, (i64)&byte, 1);
    }
}

static i64 start_thread(void (*fn)(void), void *stack_top) {
    register i64 x0 __asm__("x0") = THREAD_FLAGS;
    register i64 x1 __asm__("x1") = (i64)stack_top;
    register i64 x2 __asm__("x2") = (i64)&parent_tid;
    register i64 x3 __asm__("x3") = 0;
    register i64 x4 __asm__("x4") = (i64)&child_tid_word;
    register i64 x5 __asm__("x5") = (i64)fn;
    register i64 x8 __asm__("x8") = SYS_clone;
    __asm__ volatile("svc #0\n\t"
                     "cbnz x0, 1f\n\t"
                     "mov x29, #0\n\t"
                     "blr x5\n\t"
                     "mov x8, #93\n\t"
                     "mov x0, #0\n\t"
                     "svc #0\n\t"
                     "1:\n\t"
                     : "+r"(x0)
                     : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x8)
                     : "memory");
    return x0;
}

static void print_flag(const char *name, int value) {
    puts(name);
    puts("=");
    put_u64((u64)(value != 0));
    puts("\n");
}

static int spawn_worker(int s) {
    scenario = s;
    ready_word = 0;
    child_tid_word = 0;
    parent_tid = 0;
    child_ret = 0;
    i64 ctid = start_thread(child_main, thread_stack + sizeof(thread_stack));
    while (ready_word == 0) {
        sys6(SYS_futex, (i64)&ready_word, FUTEX_WAIT, 0, 0, 0, 0);
    }
    return ctid > 1 && parent_tid == ctid;
}

static void join_worker(void) {
    for (;;) {
        int word = child_tid_word;
        if (word == 0) break;
        sys6(SYS_futex, (i64)&child_tid_word, FUTEX_WAIT, word, 0, 0, 0);
    }
}

DINOE_ENTRY {
    (void)initial_sp;
    int ok = 1;

    // 0: eventfd read waiter; close the original fd, wake via the duplicate.
    i64 efd = sys2(SYS_eventfd2, 0, 0);
    i64 efd2 = sys1(SYS_dup, efd);
    efd_a = (int)efd;
    int setup = efd >= 0 && efd2 >= 0 && spawn_worker(0);
    sys1(SYS_close, efd);
    u64 value = 1;
    i64 wr = sys3(SYS_write, efd2, (i64)&value, 8);
    join_worker();
    int efd_ok = setup && wr == 8 && child_ret == -9;
    sys1(SYS_close, efd2);
    print_flag("close_eventfd", efd_ok);
    ok = ok && efd_ok;

    // 1: epoll_pwait waiter; close the sole epoll fd, then make the watched
    // eventfd ready so the pinned epoll instance wakes the waiter.
    i64 ep = sys1(SYS_epoll_create1, 0);
    i64 pefd = sys2(SYS_eventfd2, 0, 0);
    struct epoll_event_local ev;
    ev.events = EPOLLIN;
    ev.pad = 0;
    ev.data = 0x77;
    ep_a = (int)ep;
    int ep_setup = ep >= 0 && pefd >= 0 &&
                   sys4(SYS_epoll_ctl, ep, EPOLL_CTL_ADD, pefd, (i64)&ev) == 0 &&
                   spawn_worker(1);
    sys1(SYS_close, ep);
    value = 1;
    wr = sys3(SYS_write, pefd, (i64)&value, 8);
    join_worker();
    int ep_ok = ep_setup && wr == 8 && child_ret == -9;
    sys1(SYS_close, pefd);
    print_flag("close_epoll", ep_ok);
    ok = ok && ep_ok;

    // 2: pipe read waiter; close both ends while it is blocked.
    int fds[2];
    i64 pr = sys2(SYS_pipe2, (i64)fds, 0);
    rfd_a = fds[0];
    int pipe_setup = pr == 0 && spawn_worker(2);
    sys1(SYS_close, fds[0]);
    sys1(SYS_close, fds[1]);
    join_worker();
    int pipe_ok = pipe_setup && child_ret == -9;
    print_flag("close_pipe", pipe_ok);
    ok = ok && pipe_ok;

    sys1(SYS_exit_group, ok ? 0 : 1);
    return 0;
}
