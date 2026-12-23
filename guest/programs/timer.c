// End-to-end M3d guest fixture: timerfd reads/poll/epoll, POSIX timers with
// SA_SIGINFO siginfo and overrun, setitimer/alarm signals and EINTR remaining
// time, fork non-inheritance, exec preservation (optional modes), CPU clocks.
// SPDX-License-Identifier: Apache-2.0
#include "common.h"

typedef short i16;

#define SYS_fcntl 25
#define SYS_epoll_create1 20
#define SYS_epoll_ctl 21
#define SYS_epoll_pwait 22
#define SYS_ppoll 73
#define SYS_timerfd_create 85
#define SYS_timerfd_settime 86
#define SYS_timerfd_gettime 87
#define SYS_getitimer 102
#define SYS_setitimer 103
#define SYS_timer_create 107
#define SYS_timer_gettime 108
#define SYS_timer_getoverrun 109
#define SYS_timer_settime 110
#define SYS_timer_delete 111
#define SYS_clock_gettime 113
#define SYS_clock_getres 114
#define SYS_clock_nanosleep 115
#define SYS_futex 98
#define SYS_rt_sigaction 134
#define SYS_rt_sigprocmask 135
#define SYS_rt_sigreturn 139
#define SYS_clone 220
#define SYS_execve 221
#define SYS_wait4 260

#define CLOCK_REALTIME 0
#define CLOCK_MONOTONIC 1
#define CLOCK_PROCESS_CPUTIME_ID 2
#define CLOCK_THREAD_CPUTIME_ID 3
#define SIGALRM 14
#define SIGUSR1 10
#define SIGVTALRM 26
#define SIGCHLD 17
#define EINTR 4
#define EAGAIN 11
#define EINVAL 22
#define SA_SIGINFO 4
#define SA_RESTORER 0x04000000
#define SA_NODEFER 0x40000000
#define O_NONBLOCK 04000
#define F_GETFL 3
#define F_SETFL 4
#define TFD_TIMER_ABSTIME 1
#define TIMER_ABSTIME 1
#define EPOLL_CTL_ADD 1
#define EPOLLIN 0x001
#define POLLIN 0x001
#define FUTEX_WAIT 0
#define FUTEX_WAKE 1
#define CLONE_VM 0x00000100
#define CLONE_FS 0x00000200
#define CLONE_FILES 0x00000400
#define CLONE_SIGHAND 0x00000800
#define CLONE_THREAD 0x00010000
#define CLONE_SYSVSEM 0x00040000
#define CLONE_PARENT_SETTID 0x00100000
#define CLONE_CHILD_CLEARTID 0x00200000
#define CLONE_DETACHED 0x00400000
#define THREAD_FLAGS                                                                    \
    (CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | CLONE_SYSVSEM | \
     CLONE_DETACHED | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID)

struct timeval_local {
    i64 tv_sec;
    i64 tv_usec;
};

struct itimerval_local {
    struct timeval_local it_interval;
    struct timeval_local it_value;
};

struct itimerspec_local {
    struct timespec it_interval;
    struct timespec it_value;
};

struct sigevent_local {
    u64 sigev_value;
    i32 sigev_signo;
    i32 sigev_notify;
    u8 pad[48];
};

struct ksigaction_local {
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

struct pollfd_local {
    i32 fd;
    i16 events;
    i16 revents;
};

struct iovec_local {
    void *base;
    u64 len;
};

static struct timespec ts_make(i64 sec, i64 nsec) {
    struct timespec t;
    t.tv_sec = sec;
    t.tv_nsec = nsec;
    return t;
}

static struct itimerspec_local its_make(u64 value_ns, u64 interval_ns) {
    struct itimerspec_local t;
    t.it_interval.tv_sec = (i64)(interval_ns / 1000000000ULL);
    t.it_interval.tv_nsec = (i64)(interval_ns % 1000000000ULL);
    t.it_value.tv_sec = (i64)(value_ns / 1000000000ULL);
    t.it_value.tv_nsec = (i64)(value_ns % 1000000000ULL);
    return t;
}

static i64 sleep_ns_raw(u64 ns, struct timespec *rem) {
    struct timespec req = ts_make((i64)(ns / 1000000000ULL), (i64)(ns % 1000000000ULL));
    return sys2(SYS_nanosleep, (i64)&req, (i64)rem);
}

static void sleep_ns(u64 ns) {
    struct timespec req = ts_make((i64)(ns / 1000000000ULL), (i64)(ns % 1000000000ULL));
    sys2(SYS_nanosleep, (i64)&req, 0);
}

static u64 now_ns(i64 clock_id) {
    struct timespec t;
    memset_local(&t, 0, sizeof(t));
    sys2(SYS_clock_gettime, clock_id, (i64)&t);
    return (u64)t.tv_sec * 1000000000ULL + (u64)t.tv_nsec;
}

static void print_flag(const char *name, int value) {
    puts(name);
    puts("=");
    put_u64((u64)(value != 0));
    puts("\n");
}

static i32 rd_i32(const u8 *p) {
    return (i32)((u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24));
}

static u64 rd_u64(const u8 *p) {
    u64 v = 0;
    for (int i = 7; i >= 0; i--) v = (v << 8) | p[i];
    return v;
}

static volatile int signal_count;
static volatile int signal_last;
static volatile int signal_code;
static volatile int signal_timer_id;
static volatile int signal_overrun;
static volatile u64 signal_value;

static void reset_signal(void) {
    signal_count = 0;
    signal_last = 0;
    signal_code = 0;
    signal_timer_id = -1;
    signal_overrun = -1;
    signal_value = 0;
}

static void on_signal(int sig, void *si_ptr, void *uc) {
    (void)uc;
    const u8 *p = (const u8 *)si_ptr;
    signal_count++;
    signal_last = sig;
    if (p != 0) {
        signal_code = rd_i32(p + 8);
        signal_timer_id = rd_i32(p + 16);
        signal_overrun = rd_i32(p + 20);
        signal_value = rd_u64(p + 24);
    }
}

extern void timer_restorer(void);
__asm__(".text\n"
        ".global timer_restorer\n"
        "timer_restorer:\n"
        "mov x8, #139\n"
        "svc #0\n");

static i64 install_signal(i32 sig) {
    struct ksigaction_local sa;
    sa.handler = (u64)on_signal;
    sa.flags = SA_SIGINFO | SA_RESTORER | SA_NODEFER;
    sa.restorer = (u64)timer_restorer;
    sa.mask = 0;
    return sys4(SYS_rt_sigaction, sig, (i64)&sa, 0, 8);
}

static i64 set_sigmask(int how, u64 mask) {
    u64 m = mask;
    return sys4(SYS_rt_sigprocmask, how, (i64)&m, 0, 8);
}

static i64 timer_set(i32 id, u32 flags, u64 value_ns, u64 interval_ns,
                     struct itimerspec_local *old) {
    struct itimerspec_local spec = its_make(value_ns, interval_ns);
    return sys4(SYS_timer_settime, id, flags, (i64)&spec, (i64)old);
}

static i64 tfd_set(i32 fd, u32 flags, u64 value_ns, u64 interval_ns,
                   struct itimerspec_local *old) {
    struct itimerspec_local spec = its_make(value_ns, interval_ns);
    return sys4(SYS_timerfd_settime, fd, flags, (i64)&spec, (i64)old);
}

static i64 read_u64_fd(i32 fd, u64 *out) {
    return sys3(SYS_read, fd, (i64)out, 8);
}

static void test_timerfd(void) {
    i32 fd = (i32)sys2(SYS_timerfd_create, CLOCK_MONOTONIC, 0);
    int ok = fd >= 0;
    ok = ok && tfd_set(fd, 0, 100000000ULL, 50000000ULL, 0) == 0;
    u64 start = now_ns(CLOCK_MONOTONIC);
    sleep_ns(260000000ULL);
    u64 ticks = 0;
    ok = ok && read_u64_fd(fd, &ticks) == 8 && ticks == 4;
    ok = ok && now_ns(CLOCK_MONOTONIC) - start == 260000000ULL;
    print_flag("timerfd_periodic", ok);

    // readv scatters the single 8-byte tick count across two 4-byte iovecs.
    u64 low = 0, high = 0;
    struct iovec_local iov[2];
    iov[0].base = &low;
    iov[0].len = 4;
    iov[1].base = &high;
    iov[1].len = 4;
    ok = tfd_set(fd, 0, 20000000ULL, 0, 0) == 0;
    sleep_ns(30000000ULL);
    i64 rv = sys3(SYS_readv, fd, (i64)iov, 2);
    ok = ok && rv == 8 && high == 0 && low == 1;
    // Nonblocking empty reads return EAGAIN and short buffers EINVAL.
    ok = ok && sys3(SYS_fcntl, fd, F_SETFL, O_NONBLOCK) == 0;
    u64 dummy = 0;
    ok = ok && read_u64_fd(fd, &dummy) == -EAGAIN;
    i64 fl = sys2(SYS_fcntl, fd, F_GETFL);
    ok = ok && ((u64)fl & O_NONBLOCK) != 0;
    ok = ok && sys3(SYS_fcntl, fd, F_SETFL, 0) == 0;
    print_flag("timerfd_readv", ok);

    // Blocking read wakes exactly at the one-shot deadline (scheduler jump).
    i32 fd2 = (i32)sys2(SYS_timerfd_create, CLOCK_MONOTONIC, 0);
    u64 before = now_ns(CLOCK_MONOTONIC);
    ok = fd2 >= 0 && tfd_set(fd2, 0, 50000000ULL, 0, 0) == 0;
    ticks = 0;
    ok = ok && read_u64_fd(fd2, &ticks) == 8 && ticks == 1;
    ok = ok && now_ns(CLOCK_MONOTONIC) - before == 50000000ULL;
    print_flag("timerfd_blocking", ok);

    // ppoll watches timerfd and wakes on expiry.
    struct pollfd_local pfd;
    pfd.fd = fd2;
    pfd.events = POLLIN;
    pfd.revents = 0;
    ok = tfd_set(fd2, 0, 30000000ULL, 0, 0) == 0;
    before = now_ns(CLOCK_MONOTONIC);
    i64 pr = sys6(SYS_ppoll, (i64)&pfd, 1, 0, 0, 0, 0);
    ok = ok && pr == 1 && pfd.revents == POLLIN;
    ok = ok && now_ns(CLOCK_MONOTONIC) - before == 30000000ULL;
    ticks = 0;
    ok = ok && read_u64_fd(fd2, &ticks) == 8 && ticks == 1;

    // epoll_pwait blocks until timerfd expires and returns registered data.
    i32 ep = (i32)sys1(SYS_epoll_create1, 0);
    struct epoll_event_local ev;
    ev.events = EPOLLIN;
    ev.pad = 0;
    ev.data = 0x1234ULL;
    struct epoll_event_local out_ev;
    memset_local(&out_ev, 0, sizeof(out_ev));
    ok = ok && ep >= 0 && sys4(SYS_epoll_ctl, ep, EPOLL_CTL_ADD, fd2, (i64)&ev) == 0;
    ok = ok && tfd_set(fd2, 0, 40000000ULL, 0, 0) == 0;
    before = now_ns(CLOCK_MONOTONIC);
    i64 er = sys6(SYS_epoll_pwait, ep, (i64)&out_ev, 1, -1, 0, 8);
    ok = ok && er == 1 && (out_ev.events & EPOLLIN) != 0 && out_ev.data == 0x1234ULL;
    ok = ok && now_ns(CLOCK_MONOTONIC) - before == 40000000ULL;
    ticks = 0;
    ok = ok && read_u64_fd(fd2, &ticks) == 8 && ticks == 1;
    print_flag("timerfd_poll", ok);
    sys1(SYS_close, ep);
    sys1(SYS_close, fd2);
    sys1(SYS_close, fd);
}

static void test_posix(void) {
    int ok = install_signal(SIGUSR1) == 0;
    ok = ok && set_sigmask(0, 1ULL << (SIGUSR1 - 1)) == 0;
    struct sigevent_local sev;
    memset_local(&sev, 0, sizeof(sev));
    sev.sigev_value = 0x1122334455667788ULL;
    sev.sigev_signo = SIGUSR1;
    sev.sigev_notify = 0;
    i32 id = -1;
    ok = ok && sys3(SYS_timer_create, CLOCK_MONOTONIC, (i64)&sev, (i64)&id) == 0 && id == 0;
    ok = ok && timer_set(id, 0, 100000000ULL, 100000000ULL, 0) == 0;
    sleep_ns(350000000ULL);
    struct itimerspec_local cur;
    memset_local(&cur, 0, sizeof(cur));
    ok = ok && sys2(SYS_timer_gettime, id, (i64)&cur) == 0;
    ok = ok && cur.it_interval.tv_sec == 0 && cur.it_interval.tv_nsec == 100000000;
    ok = ok && cur.it_value.tv_sec == 0 && cur.it_value.tv_nsec == 50000000;
    ok = ok && sys1(SYS_timer_getoverrun, id) == 0;
    reset_signal();
    ok = ok && set_sigmask(1, 1ULL << (SIGUSR1 - 1)) == 0;
    ok = ok && signal_count == 1 && signal_last == SIGUSR1;
    ok = ok && signal_code == -2 && signal_timer_id == id && signal_overrun == 2;
    ok = ok && signal_value == 0x1122334455667788ULL;
    ok = ok && sys1(SYS_timer_getoverrun, id) == 2;
    memset_local(&cur, 0, sizeof(cur));
    ok = ok && sys2(SYS_timer_gettime, id, (i64)&cur) == 0;
    ok = ok && cur.it_value.tv_sec == 0 && cur.it_value.tv_nsec == 50000000;
    ok = ok && sys1(SYS_timer_delete, id) == 0;
    ok = ok && sys2(SYS_timer_gettime, id, (i64)&cur) == -EINVAL;
    print_flag("posix_signal", ok);

    // SIGEV_NONE periodic timer advances without queueing signal.
    memset_local(&sev, 0, sizeof(sev));
    sev.sigev_notify = 1;
    id = -1;
    ok = sys3(SYS_timer_create, CLOCK_MONOTONIC, (i64)&sev, (i64)&id) == 0 && id == 1;
    ok = ok && timer_set(id, 0, 100000000ULL, 100000000ULL, 0) == 0;
    sleep_ns(350000000ULL);
    memset_local(&cur, 0, sizeof(cur));
    ok = ok && sys2(SYS_timer_gettime, id, (i64)&cur) == 0;
    ok = ok && cur.it_interval.tv_nsec == 100000000 && cur.it_value.tv_nsec == 50000000;
    ok = ok && sys1(SYS_timer_getoverrun, id) == 0;
    ok = ok && sys1(SYS_timer_delete, id) == 0;
    print_flag("posix_none", ok);
}

static void test_itimer(void) {
    int ok = install_signal(SIGALRM) == 0;
    // One-shot ITIMER_REAL interrupts nanosleep; rem gets 80ms remaining.
    struct itimerval_local iv;
    iv.it_interval.tv_sec = 0;
    iv.it_interval.tv_usec = 0;
    iv.it_value.tv_sec = 0;
    iv.it_value.tv_usec = 20000; // 20ms
    reset_signal();
    ok = ok && sys3(SYS_setitimer, 0, (i64)&iv, 0) == 0;
    struct timespec rem = ts_make(777, 0);
    i64 nr = sleep_ns_raw(100000000ULL, &rem);
    ok = ok && nr == -EINTR;
    ok = ok && signal_count == 1 && signal_last == SIGALRM && signal_code == 128;
    ok = ok && rem.tv_sec == 0 && rem.tv_nsec == 80000000;
    // Successful sleeps leave rem untouched; absolute clock_nanosleep ignores it.
    rem = ts_make(777, 888);
    ok = ok && sleep_ns_raw(10000000ULL, &rem) == 0;
    ok = ok && rem.tv_sec == 777 && rem.tv_nsec == 888;
    u64 target = now_ns(CLOCK_MONOTONIC) + 10000000ULL;
    struct timespec abs = ts_make((i64)(target / 1000000000ULL),
                                  (i64)(target % 1000000000ULL));
    ok = ok && sys4(SYS_clock_nanosleep, CLOCK_MONOTONIC, TIMER_ABSTIME, (i64)&abs, 0xdead) == 0;
    ok = ok && now_ns(CLOCK_MONOTONIC) == target;
    print_flag("itimer_eintr", ok);

    // Blocked periodic real timer coalesces; unblocking rearms to next future.
    reset_signal();
    ok = set_sigmask(0, 1ULL << (SIGALRM - 1)) == 0;
    iv.it_interval.tv_sec = 0;
    iv.it_interval.tv_usec = 100000;
    iv.it_value.tv_sec = 0;
    iv.it_value.tv_usec = 100000;
    ok = ok && sys3(SYS_setitimer, 0, (i64)&iv, 0) == 0;
    sleep_ns(350000000ULL);
    struct itimerval_local got;
    memset_local(&got, 0, sizeof(got));
    ok = ok && sys2(SYS_getitimer, 0, (i64)&got) == 0;
    ok = ok && got.it_value.tv_sec == 0 && got.it_value.tv_usec == 0;
    ok = ok && got.it_interval.tv_usec == 100000;
    ok = ok && set_sigmask(1, 1ULL << (SIGALRM - 1)) == 0;
    ok = ok && signal_count == 1 && signal_code == 128;
    memset_local(&got, 0, sizeof(got));
    ok = ok && sys2(SYS_getitimer, 0, (i64)&got) == 0;
    ok = ok && got.it_value.tv_sec == 0 && got.it_value.tv_usec == 50000;
    ok = ok && got.it_interval.tv_usec == 100000;
    // Disarm.
    memset_local(&iv, 0, sizeof(iv));
    ok = ok && sys3(SYS_setitimer, 0, (i64)&iv, 0) == 0;
    print_flag("itimer_periodic", ok);
}

static void test_fork_inheritance(void) {
    struct sigevent_local sev;
    memset_local(&sev, 0, sizeof(sev));
    sev.sigev_notify = 1;
    i32 id = -1;
    i32 fd = (i32)sys2(SYS_timerfd_create, CLOCK_MONOTONIC, 0);
    int ok = fd >= 0;
    ok = ok && sys3(SYS_timer_create, CLOCK_MONOTONIC, (i64)&sev, (i64)&id) == 0;
    struct itimerval_local iv;
    iv.it_interval.tv_sec = 1;
    iv.it_interval.tv_usec = 0;
    iv.it_value.tv_sec = 5;
    iv.it_value.tv_usec = 0;
    ok = ok && sys3(SYS_setitimer, 0, (i64)&iv, 0) == 0;
    i64 pid = sys6(SYS_clone, SIGCHLD, 0, 0, 0, 0, 0);
    if (pid == 0) {
        struct itimerspec_local cur;
        i64 tr = sys2(SYS_timer_gettime, id, (i64)&cur);
        struct itimerval_local child_iv;
        i64 ir = sys2(SYS_getitimer, 0, (i64)&child_iv);
        int child_ok = tr == -EINVAL && ir == 0 && child_iv.it_value.tv_sec == 0 &&
                       child_iv.it_value.tv_usec == 0 &&
                       child_iv.it_interval.tv_sec == 0 &&
                       child_iv.it_interval.tv_usec == 0;
        sys1(SYS_exit_group, child_ok ? 0 : 7);
    }
    i32 status = -1;
    i64 wr = sys4(SYS_wait4, pid, (i64)&status, 0, 0);
    ok = ok && pid > 0 && wr == pid && (status & 0xff) == 0;
    struct itimerspec_local cur;
    memset_local(&cur, 0, sizeof(cur));
    ok = ok && sys2(SYS_timer_gettime, id, (i64)&cur) == 0;
    struct itimerval_local got;
    memset_local(&got, 0, sizeof(got));
    ok = ok && sys2(SYS_getitimer, 0, (i64)&got) == 0 && got.it_value.tv_sec == 5;
    ok = ok && sys1(SYS_timer_delete, id) == 0;
    memset_local(&iv, 0, sizeof(iv));
    sys3(SYS_setitimer, 0, (i64)&iv, 0);
    sys1(SYS_close, fd);
    print_flag("fork_timers", ok);
}

static void test_cpu(void) {
    int ok = install_signal(SIGVTALRM) == 0;
    struct itimerval_local iv;
    iv.it_interval.tv_sec = 0;
    iv.it_interval.tv_usec = 0;
    iv.it_value.tv_sec = 0;
    iv.it_value.tv_usec = 20; // 20us CPU time
    reset_signal();
    ok = ok && sys3(SYS_setitimer, 1, (i64)&iv, 0) == 0;
    volatile u64 sink = 0;
    for (u64 i = 0; i < 40000ULL; i++) {
        sink += i;
    }
    u64 proc_cpu = now_ns(CLOCK_PROCESS_CPUTIME_ID);
    u64 thread_cpu = now_ns(CLOCK_THREAD_CPUTIME_ID);
    ok = ok && signal_count >= 1 && signal_last == SIGVTALRM && signal_code == 128;
    ok = ok && proc_cpu >= 20000ULL && thread_cpu >= 20000ULL;
    struct timespec res;
    memset_local(&res, 0, sizeof(res));
    ok = ok && sys2(SYS_clock_getres, CLOCK_PROCESS_CPUTIME_ID, (i64)&res) == 0;
    ok = ok && res.tv_sec == 0 && res.tv_nsec == 1;
    memset_local(&iv, 0, sizeof(iv));
    sys3(SYS_setitimer, 1, (i64)&iv, 0);
    print_flag("cpu", ok);
}

static void run_exec_check(void) {
    struct itimerval_local got;
    memset_local(&got, 0, sizeof(got));
    i64 ir = sys2(SYS_getitimer, 0, (i64)&got);
    struct itimerspec_local cur;
    i64 tr = sys2(SYS_timer_gettime, 0, (i64)&cur);
    struct sigevent_local sev;
    memset_local(&sev, 0, sizeof(sev));
    sev.sigev_notify = 1;
    i32 new_id = -1;
    i64 cr = sys3(SYS_timer_create, CLOCK_MONOTONIC, (i64)&sev, (i64)&new_id);
    int ok = ir == 0 && got.it_value.tv_sec == 5 && got.it_value.tv_usec == 0 &&
             got.it_interval.tv_sec == 1 && got.it_interval.tv_usec == 0 && tr == -EINVAL;
    // POSIX timers are deleted by exec, but the per-process ID counter continues.
    ok = ok && cr == 0 && new_id == 1;
    if (cr == 0) {
        ok = ok && sys1(SYS_timer_delete, new_id) == 0;
    }
    print_flag("exec_check", ok);
}

static u8 thread_stack[16384] __attribute__((aligned(16)));
static volatile int started_tid;
static volatile int child_tid_word;
static volatile int stage_word;

static void thread_wait_fn(void) {
    while (stage_word == 0) {
        sys6(SYS_futex, (i64)&stage_word, FUTEX_WAIT, 0, 0, 0, 0);
    }
}

static i64 start_timer_thread(void) {
    register i64 x0 __asm__("x0") = THREAD_FLAGS;
    register i64 x1 __asm__("x1") = (i64)(thread_stack + sizeof(thread_stack));
    register i64 x2 __asm__("x2") = (i64)&started_tid;
    register i64 x3 __asm__("x3") = 0;
    register i64 x4 __asm__("x4") = (i64)&child_tid_word;
    register i64 x5 __asm__("x5") = (i64)thread_wait_fn;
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

static void run_target_rearm_mode(void) {
    int ok = 1;
    started_tid = 0;
    child_tid_word = 1;
    stage_word = 0;
    i64 child = start_timer_thread();
    ok = ok && child > 1 && started_tid == (int)child;
    struct sigevent_local sev;
    memset_local(&sev, 0, sizeof(sev));
    sev.sigev_value = 0x4444;
    sev.sigev_signo = SIGUSR1;
    sev.sigev_notify = 4;
    sev.pad[0] = (u8)(child & 0xff);
    sev.pad[1] = (u8)((child >> 8) & 0xff);
    sev.pad[2] = (u8)((child >> 16) & 0xff);
    sev.pad[3] = (u8)((child >> 24) & 0xff);
    i32 id = -1;
    ok = ok && sys3(SYS_timer_create, CLOCK_MONOTONIC, (i64)&sev, (i64)&id) == 0;
    stage_word = 1;
    sys6(SYS_futex, (i64)&stage_word, FUTEX_WAKE, 1, 0, 0, 0);
    while (child_tid_word != 0) {
        int expected = child_tid_word;
        sys6(SYS_futex, (i64)&child_tid_word, FUTEX_WAIT, expected, 0, 0, 0);
    }
    // The target thread has exited; re-arming the wall timer must succeed and
    // remain snapshotable.
    ok = ok && timer_set(id, 0, 1000000000ULL, 0, 0) == 0;
    print_flag("target_rearmed", ok);
    sleep_ns(500000000ULL);
    sleep_ns(750000000ULL);
    struct itimerspec_local cur;
    memset_local(&cur, 0, sizeof(cur));
    ok = ok && sys2(SYS_timer_gettime, id, (i64)&cur) == 0;
    ok = ok && cur.it_value.tv_sec == 0 && cur.it_value.tv_nsec == 0;
    ok = ok && cur.it_interval.tv_sec == 0 && cur.it_interval.tv_nsec == 0;
    ok = ok && sys1(SYS_timer_getoverrun, id) == 0;
    ok = ok && sys1(SYS_timer_delete, id) == 0;
    print_flag("target_stopped", ok);
}

static void run_exec_mode(void) {
    i64 pid = sys6(SYS_clone, SIGCHLD, 0, 0, 0, 0, 0);
    if (pid == 0) {
        struct sigevent_local sev;
        memset_local(&sev, 0, sizeof(sev));
        sev.sigev_notify = 1;
        i32 id = -1;
        struct itimerval_local iv;
        iv.it_interval.tv_sec = 1;
        iv.it_interval.tv_usec = 0;
        iv.it_value.tv_sec = 5;
        iv.it_value.tv_usec = 0;
        if (sys3(SYS_timer_create, CLOCK_MONOTONIC, (i64)&sev, (i64)&id) != 0 ||
            sys3(SYS_setitimer, 0, (i64)&iv, 0) != 0) {
            sys1(SYS_exit_group, 9);
        }
        char *argv[3];
        argv[0] = "/bin/timer";
        argv[1] = "exec-check";
        argv[2] = 0;
        char *envp[1];
        envp[0] = 0;
        sys3(SYS_execve, (i64)"/bin/timer", (i64)argv, (i64)envp);
        sys1(SYS_exit_group, 8);
    }
    i32 status = -1;
    i64 wr = sys4(SYS_wait4, pid, (i64)&status, 0, 0);
    print_flag("exec_parent", pid > 0 && wr == pid && (status & 0xff) == 0);
}

DINOE_ENTRY {
    u64 argc = initial_sp[0];
    char **argv = (char **)(initial_sp + 1);
    (void)argc;
    if (argv[1] != 0 && streq(argv[1], "exec-check")) {
        run_exec_check();
        return 0;
    }
    if (argv[1] != 0 && streq(argv[1], "exec")) {
        run_exec_mode();
        return 0;
    }
    if (argv[1] != 0 && streq(argv[1], "cpu")) {
        test_cpu();
        return 0;
    }
    if (argv[1] != 0 && streq(argv[1], "target-rearm")) {
        run_target_rearm_mode();
        return 0;
    }
    test_timerfd();
    test_posix();
    test_itimer();
    test_fork_inheritance();
    return 0;
}
