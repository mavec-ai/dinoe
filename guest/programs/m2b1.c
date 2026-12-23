// End-to-end M2b1 guest fixture: raw thread clone (shared VM/TLS/clear_tid),
// futex wait/wake across threads, thread-directed signal + EINTR + handler,
// eventfd2 (semaphore/nonblock) and epoll (AArch64 epoll_event layout).
// SPDX-License-Identifier: Apache-2.0
#include "common.h"

#define SYS_epoll_create1 20
#define SYS_epoll_ctl 21
#define SYS_epoll_pwait 22
#define SYS_epoll_pwait2 441
#define SYS_eventfd2 19
#define SYS_futex 98
#define SYS_gettid 178
#define SYS_tgkill 131
#define SYS_rt_sigaction 134
#define SYS_rt_sigreturn 139
#define SYS_clone 220
#define SYS_exit_group 94

#define O_NONBLOCK 04000
#define EFD_SEMAPHORE 1
#define EPOLL_CTL_ADD 1
#define EPOLL_CTL_DEL 2
#define EPOLLIN 0x001
#define EPOLLET 0x80000000u

#define FUTEX_WAIT 0
#define FUTEX_WAKE 1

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
     CLONE_SETTLS | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID | CLONE_CHILD_SETTID |   \
     CLONE_DETACHED)

#define SIGUSR1 10
#define SA_RESTORER 0x04000000
#define CHILD_TLS 0x12345678ULL

struct k_sigaction {
    u64 handler;
    u64 flags;
    u64 restorer;
    u64 mask;
};

struct epoll_event_local {
    u32 events;
    u32 pad;
    u64 data;
};

extern void m2b1_restorer(void);
__asm__(".text\n"
        ".global m2b1_restorer\n"
        "m2b1_restorer:\n"
        "mov x8, #139\n"
        "svc #0\n");

static u8 thread_stack[16384] __attribute__((aligned(16)));

static volatile int parent_seen_tid;
static volatile int child_tid_word;
static volatile u32 stage_word;
static volatile u32 sig_wait_word;
static volatile int child_pid_val;
static volatile int child_tid_val;
static volatile int child_tls_ok;
static volatile int child_ran;
static volatile int shared_counter;
static volatile i64 child_futex_ret;
static volatile int child_finished;
static volatile int sig_hits;
static volatile int sig_thread_tid;

static void on_usr1(int sig) {
    (void)sig;
    sig_hits++;
    sig_thread_tid = (int)sys1(SYS_gettid, 0);
}

static void __attribute__((noinline)) child_main(void) {
    child_pid_val = (int)sys1(SYS_getpid, 0);
    child_tid_val = (int)sys1(SYS_gettid, 0);
    u64 tls = 0;
    __asm__ volatile("mrs %0, tpidr_el0" : "=r"(tls));
    child_tls_ok = (tls == CHILD_TLS);
    shared_counter++;
    child_ran = 1;
    stage_word = 1;
    sys6(SYS_futex, (i64)&stage_word, FUTEX_WAKE, 1, 0, 0, 0);
    sig_wait_word = 0;
    i64 r = sys6(SYS_futex, (i64)&sig_wait_word, FUTEX_WAIT, 0, 0, 0, 0);
    child_futex_ret = r;
    child_finished = 1;
}

// Raw clone wrapper: parent returns the child TID; child clears fp and calls fn
// on the new stack, then exits with SYS_exit (thread-only exit).
static i64 start_thread(void (*fn)(void), void *stack_top, u64 tls) {
    register i64 x0 __asm__("x0") = THREAD_FLAGS;
    register i64 x1 __asm__("x1") = (i64)stack_top;
    register i64 x2 __asm__("x2") = (i64)&parent_seen_tid;
    register i64 x3 __asm__("x3") = (i64)tls;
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

static void futex_wait_until_u32(volatile u32 *word, u32 expected) {
    while (*word == expected) {
        sys6(SYS_futex, (i64)word, FUTEX_WAIT, expected, 0, 0, 0);
    }
}

DINOE_ENTRY {
    (void)initial_sp;
    int ok = 1;

    // Install a caught SIGUSR1 handler before the thread is created; signal
    // dispositions are process-wide and shared with the thread.
    struct k_sigaction sa;
    memset_local(&sa, 0, sizeof(sa));
    sa.handler = (u64)on_usr1;
    sa.flags = SA_RESTORER;
    sa.restorer = (u64)m2b1_restorer;
    i64 ar = sys4(SYS_rt_sigaction, SIGUSR1, (i64)&sa, 0, 8);
    ok = ok && (ar == 0);

    parent_seen_tid = 0;
    child_tid_word = 0;
    stage_word = 0;
    i64 ctid = start_thread(child_main, thread_stack + sizeof(thread_stack), CHILD_TLS);
    int clone_ok = ctid > 1 && parent_seen_tid == ctid;
    print_flag("clone", clone_ok && ok);

    // Wait until the child has run and blocked on sig_wait_word, then send a
    // thread-directed signal; handler runs on the child and futex returns EINTR.
    futex_wait_until_u32(&stage_word, 0);
    i64 tk = sys3(SYS_tgkill, 1, ctid, SIGUSR1);
    // Wait for kernel CLONE_CHILD_CLEARTID to clear the tid word and wake us.
    for (;;) {
        int word = child_tid_word;
        if (word == 0) break;
        sys6(SYS_futex, (i64)&child_tid_word, FUTEX_WAIT, word, 0, 0, 0);
    }
    int clear_ok = child_tid_word == 0;
    int tls_ok = child_tls_ok == 1 && child_pid_val == 1 && child_tid_val == (int)ctid;
    int shared_ok = child_ran == 1 && shared_counter == 1;
    int futex_ok = child_futex_ret == -4 && child_finished == 1;
    int signal_ok = tk == 0 && sig_hits == 1 && sig_thread_tid == (int)ctid;
    print_flag("tls", tls_ok);
    print_flag("shared", shared_ok);
    print_flag("clear_tid", clear_ok);
    print_flag("futex", futex_ok);
    print_flag("signal", signal_ok);

    // eventfd2 semantics.
    int efd = (int)sys2(SYS_eventfd2, 0, O_NONBLOCK | O_CLOEXEC);
    u64 val = 0;
    i64 r = sys3(SYS_read, efd, (i64)&val, 8);
    int eagain_ok = r == -11;
    val = 5;
    i64 w = sys3(SYS_write, efd, (i64)&val, 8);
    val = 0;
    r = sys3(SYS_read, efd, (i64)&val, 8);
    int copy_ok = w == 8 && r == 8 && val == 5;
    int sfd = (int)sys2(SYS_eventfd2, 2, EFD_SEMAPHORE | O_NONBLOCK);
    val = 0;
    r = sys3(SYS_read, sfd, (i64)&val, 8);
    int sem_ok = sfd >= 0 && r == 8 && val == 1;
    print_flag("eventfd", eagain_ok && copy_ok && sem_ok);

    // epoll: 16-byte AArch64 epoll_event layout, ADD/readiness/wait/DEL.
    int ep = (int)sys1(SYS_epoll_create1, O_CLOEXEC);
    struct epoll_event_local ev;
    ev.events = EPOLLIN;
    ev.pad = 0;
    ev.data = 0x1122334455667788ULL;
    i64 cr = sys4(SYS_epoll_ctl, ep, EPOLL_CTL_ADD, efd, (i64)&ev);
    val = 3;
    w = sys3(SYS_write, efd, (i64)&val, 8);
    struct epoll_event_local out;
    memset_local(&out, 0, sizeof(out));
    i64 n = sys6(SYS_epoll_pwait, ep, (i64)&out, 1, 0, 0, 0);
    int epoll_ok = ep >= 0 && cr == 0 && w == 8 && n == 1 && (out.events & EPOLLIN) != 0 &&
                   out.pad == 0 && out.data == 0x1122334455667788ULL;
    val = 0;
    r = sys3(SYS_read, efd, (i64)&val, 8);
    struct timespec ts;
    ts.tv_sec = 0;
    ts.tv_nsec = 0;
    i64 n2 = sys6(SYS_epoll_pwait2, ep, (i64)&out, 1, (i64)&ts, 0, 0);
    i64 dr = sys4(SYS_epoll_ctl, ep, EPOLL_CTL_DEL, efd, 0);
    int epoll2_ok = r == 8 && val == 3 && n2 == 0 && dr == 0;
    print_flag("epoll", epoll_ok && epoll2_ok);

    sys1(SYS_close, ep);
    sys1(SYS_close, efd);
    sys1(SYS_close, sfd);
    sys1(SYS_exit_group, ok && clone_ok && epoll_ok && epoll2_ok ? 0 : 1);
    return 0;
}
