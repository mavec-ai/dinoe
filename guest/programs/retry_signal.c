// Regression fixture: a thread blocked in ppoll with a temporary signal mask
// times out while a thread-directed signal is pending; the woken syscall must
// complete (return 0) before the handler is delivered, and the handler's
// rt_sigreturn must resume after the syscall with the timeout result.
// SPDX-License-Identifier: Apache-2.0
#include "common.h"

#define SYS_futex 98
#define SYS_ppoll 73
#define SYS_nanosleep 101
#define SYS_tgkill 131
#define SYS_rt_sigaction 134
#define SYS_rt_sigreturn 139
#define SYS_clone 220

#define FUTEX_WAIT 0
#define FUTEX_WAKE 1
#define SIGUSR1 10
#define SA_RESTORER 0x04000000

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

struct k_sigaction {
    u64 handler;
    u64 flags;
    u64 restorer;
    u64 mask;
};

extern void retry_signal_restorer(void);
__asm__(".text\n"
        ".global retry_signal_restorer\n"
        "retry_signal_restorer:\n"
        "mov x8, #139\n"
        "svc #0\n");

static u8 thread_stack[16384] __attribute__((aligned(16)));
static volatile int parent_tid;
static volatile int child_tid_word;
static volatile u32 ready_word;
static volatile int sig_hits;
static volatile i64 ppoll_ret;

static void on_usr1(int sig) {
    (void)sig;
    sig_hits++;
}

static void __attribute__((noinline)) child_main(void) {
    u64 block_usr1 = 1ULL << (SIGUSR1 - 1);
    struct timespec ts;
    ts.tv_sec = 0;
    ts.tv_nsec = 5 * 1000 * 1000; // 5 ms
    ready_word = 1;
    sys6(SYS_futex, (i64)&ready_word, FUTEX_WAKE, 1, 0, 0, 0);
    // Temporary mask blocks SIGUSR1 while blocked; the old mask (empty) is
    // restored when the timeout wakes the syscall.
    i64 ret = sys6(SYS_ppoll, 0, 0, (i64)&ts, (i64)&block_usr1, 8, 0);
    ppoll_ret = ret;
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

DINOE_ENTRY {
    (void)initial_sp;
    struct k_sigaction sa;
    memset_local(&sa, 0, sizeof(sa));
    sa.handler = (u64)on_usr1;
    sa.flags = SA_RESTORER;
    sa.restorer = (u64)retry_signal_restorer;
    i64 ar = sys4(SYS_rt_sigaction, SIGUSR1, (i64)&sa, 0, 8);
    ready_word = 0;
    child_tid_word = 0;
    parent_tid = 0;
    i64 ctid = start_thread(child_main, thread_stack + sizeof(thread_stack));
    int setup_ok = ar == 0 && ctid > 1 && parent_tid == ctid;

    // Wait until the child is ready, then queue a thread-directed signal
    // while the child is inside ppoll with SIGUSR1 temporarily blocked.
    while (ready_word == 0) {
        sys6(SYS_futex, (i64)&ready_word, FUTEX_WAIT, 0, 0, 0, 0);
    }
    i64 tk = sys3(SYS_tgkill, 1, ctid, SIGUSR1);
    struct timespec sleep;
    sleep.tv_sec = 0;
    sleep.tv_nsec = 10 * 1000 * 1000; // advance beyond the child's 5 ms deadline
    i64 ns = sys2(SYS_nanosleep, (i64)&sleep, 0);

    // Join the child through CLONE_CHILD_CLEARTID's futex wake.
    for (;;) {
        int word = child_tid_word;
        if (word == 0) break;
        sys6(SYS_futex, (i64)&child_tid_word, FUTEX_WAIT, word, 0, 0, 0);
    }
    int ok = setup_ok && tk == 0 && ns == 0 && sig_hits == 1 && ppoll_ret == 0;
    puts(ok ? "retry=1\n" : "retry=0\n");
    sys1(SYS_exit_group, ok ? 0 : 1);
    return 0;
}
