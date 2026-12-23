// End-to-end M2a guest fixture: clone/fork, wait4 blocking/WNOHANG/ECHILD,
// pipes (including dup3 stdout redirection), execve success/failure, signal
// handler + mask/unblock delivery + rt_sigreturn, fatal signal termination,
// and child fault isolation.
// SPDX-License-Identifier: Apache-2.0
#include "common.h"

#define SYS_dup3 24
#define SYS_pipe2 59
#define SYS_ppoll 73
#define SYS_rt_sigsuspend 133
#define SYS_kill 129
#define SYS_tkill 130
#define SYS_tgkill 131
#define SYS_rt_sigaction 134
#define SYS_rt_sigprocmask 135
#define SYS_rt_sigreturn 139
#define SYS_clone 220
#define SYS_execve 221
#define SYS_wait4 260

#define SIGUSR1 10
#define SIGTRAP 5
#define SIGPIPE 13
#define SIGTERM 15
#define SIGCHLD 17
#define WNOHANG 1
#define SA_RESTORER 0x04000000
#define POLLIN 0x001

struct pollfd {
    int fd;
    short events;
    short revents;
};

struct timespec_local {
    i64 tv_sec;
    i64 tv_nsec;
};

struct k_sigaction {
    u64 handler;
    u64 flags;
    u64 restorer;
    u64 mask;
};

extern void m2a_restorer(void);
__asm__(".text\n"
        ".global m2a_restorer\n"
        "m2a_restorer:\n"
        "mov x8, #139\n"
        "svc #0\n");

static volatile int got_usr1;

static void on_usr1(int sig) {
    (void)sig;
    got_usr1 = 1;
}

static void on_trap(int sig, void *info, void *uc) {
    // Fault signals use the same register convention as SA_SIGINFO handlers.
    sys1(SYS_exit_group, sig == SIGTRAP && info != 0 && uc != 0 ? 23 : 1);
}

static i64 raw_clone_sigchld(void) {
    return sys6(SYS_clone, SIGCHLD, 0, 0, 0, 0, 0);
}

static i64 raw_wait4(i64 pid, int *status, i64 options) {
    return sys4(SYS_wait4, pid, (i64)status, options, 0);
}

static void print_flag(const char *name, int value) {
    puts(name);
    puts("=");
    put_u64((u64)(value != 0));
    puts("\n");
}

DINOE_ENTRY {
    (void)initial_sp;
    int status = 0;

    // --- fork + wait4 exit status + ECHILD ---
    i64 pid = raw_clone_sigchld();
    if (pid == 0) {
        sys1(SYS_exit_group, 42);
        return 0;
    }
    i64 waited = raw_wait4(pid, &status, 0);
    int fork_ok = pid > 0 && waited == pid && status == (42 << 8);
    print_flag("fork", fork_ok);

    i64 echild = raw_wait4(-1, &status, WNOHANG);
    print_flag("echild", echild == -10);

    // --- WNOHANG before child exits, then blocking reap ---
    pid = raw_clone_sigchld();
    if (pid == 0) {
        sys1(SYS_exit_group, 7);
        return 0;
    }
    int early = 0;
    i64 early_ret = raw_wait4(pid, &early, WNOHANG);
    i64 late_ret = raw_wait4(pid, &status, 0);
    print_flag("wnohang", early_ret == 0 && late_ret == pid && status == (7 << 8));

    // --- orphan reparenting: grandchild is reaped by init after middle exits ---
    int gstatus = 0;
    pid = raw_clone_sigchld();
    if (pid == 0) {
        i64 gc = raw_clone_sigchld();
        if (gc == 0) {
            sys1(SYS_exit_group, 77);
            return 0;
        }
        sys1(SYS_exit_group, 0);
        return 0;
    }
    i64 mid = raw_wait4(pid, &status, 0);
    memset_local(&gstatus, 0, sizeof(gstatus));
    i64 orphan = raw_wait4(-1, &gstatus, 0);
    print_flag("reparent",
               mid == pid && status == 0 && orphan > pid && gstatus == (77 << 8));

    // --- pipe: child writes, parent reads to EOF ---
    int pfd[2];
    i64 pr = sys2(SYS_pipe2, (i64)pfd, 0);
    pid = raw_clone_sigchld();
    if (pid == 0) {
        sys1(SYS_close, pfd[0]);
        sys3(SYS_write, pfd[1], (i64)"hello\n", 6);
        sys1(SYS_close, pfd[1]);
        sys1(SYS_exit_group, 0);
        return 0;
    }
    sys1(SYS_close, pfd[1]);
    char pbuf[32];
    memset_local(pbuf, 0, sizeof(pbuf));
    i64 n = sys3(SYS_read, pfd[0], (i64)pbuf, (i64)sizeof(pbuf));
    i64 eof = sys3(SYS_read, pfd[0], (i64)pbuf + 16, 8);
    sys1(SYS_close, pfd[0]);
    i64 pw = raw_wait4(pid, &status, 0);
    print_flag("pipe",
               pr == 0 && n == 6 && pbuf[0] == 'h' && pbuf[5] == '\n' && eof == 0 &&
                   pw == pid && status == 0);

    // --- dup3 stdout redirection into a pipe ---
    pr = sys2(SYS_pipe2, (i64)pfd, 0);
    pid = raw_clone_sigchld();
    if (pid == 0) {
        sys1(SYS_close, pfd[0]);
        sys3(SYS_dup3, pfd[1], 1, 0);
        sys1(SYS_close, pfd[1]);
        puts("dup\n");
        sys1(SYS_exit_group, 0);
        return 0;
    }
    sys1(SYS_close, pfd[1]);
    char dbuf[32];
    memset_local(dbuf, 0, sizeof(dbuf));
    i64 total = 0;
    for (;;) {
        i64 r = sys3(SYS_read, pfd[0], (i64)(dbuf + total), (i64)(sizeof(dbuf) - (u64)total));
        if (r <= 0) break;
        total += r;
        if (total >= (i64)sizeof(dbuf)) break;
    }
    sys1(SYS_close, pfd[0]);
    pw = raw_wait4(pid, &status, 0);
    print_flag("dup",
               pr == 0 && total == 4 && dbuf[0] == 'd' && dbuf[1] == 'u' && dbuf[2] == 'p' &&
                   dbuf[3] == '\n' && pw == pid && status == 0);

    // --- ppoll: zero-timeout readiness and blocking wakeup across fork ---
    pr = sys2(SYS_pipe2, (i64)pfd, 0);
    struct pollfd q;
    q.fd = pfd[0];
    q.events = POLLIN;
    q.revents = 0;
    struct timespec_local zero_ts;
    zero_ts.tv_sec = 0;
    zero_ts.tv_nsec = 0;
    i64 p0 = sys6(SYS_ppoll, (i64)&q, 1, (i64)&zero_ts, 0, 8, 0);
    int poll_zero = p0 == 0 && q.revents == 0;
    sys3(SYS_write, pfd[1], (i64)"x", 1);
    q.revents = 0;
    i64 p1 = sys6(SYS_ppoll, (i64)&q, 1, (i64)&zero_ts, 0, 8, 0);
    char pc;
    sys3(SYS_read, pfd[0], (i64)&pc, 1);
    sys1(SYS_close, pfd[0]);
    sys1(SYS_close, pfd[1]);
    int poll_ready = p1 == 1 && (q.revents & POLLIN) != 0 && pc == 'x';

    pr = sys2(SYS_pipe2, (i64)pfd, 0);
    pid = raw_clone_sigchld();
    if (pid == 0) {
        sys1(SYS_close, pfd[0]);
        sys3(SYS_write, pfd[1], (i64)"P", 1);
        sys1(SYS_close, pfd[1]);
        sys1(SYS_exit_group, 0);
        return 0;
    }
    sys1(SYS_close, pfd[1]);
    q.fd = pfd[0];
    q.events = POLLIN;
    q.revents = 0;
    i64 pb = sys6(SYS_ppoll, (i64)&q, 1, 0, 0, 8, 0);
    char bc;
    i64 bn = sys3(SYS_read, pfd[0], (i64)&bc, 1);
    sys1(SYS_close, pfd[0]);
    pw = raw_wait4(pid, &status, 0);
    int poll_block = pb == 1 && (q.revents & POLLIN) != 0 && bn == 1 && bc == 'P' &&
                     pw == pid && status == 0;
    print_flag("ppoll", pr == 0 && poll_zero && poll_ready && poll_block);

    // --- execve success via preloaded /bin/exec_child (exit_code.elf 300 -> 44) ---
    char *exec_argv[] = {"exec_child", "300", 0};
    char *exec_envp[] = {0};
    pid = raw_clone_sigchld();
    if (pid == 0) {
        sys3(SYS_execve, (i64)"/bin/exec_child", (i64)exec_argv, (i64)exec_envp);
        sys1(SYS_exit_group, 99);
        return 0;
    }
    waited = raw_wait4(pid, &status, 0);
    print_flag("exec", waited == pid && status == (44 << 8));

    // --- execve failure preserves the current process ---
    i64 fail = sys3(SYS_execve, (i64)"/missing/exec", (i64)exec_argv, (i64)exec_envp);
    print_flag("exec_fail", fail == -2);

    // --- signal handler via rt_sigaction + kill + rt_sigreturn ---
    struct k_sigaction sa;
    memset_local(&sa, 0, sizeof(sa));
    sa.handler = (u64)on_usr1;
    sa.flags = SA_RESTORER;
    sa.restorer = (u64)m2a_restorer;
    i64 ar = sys4(SYS_rt_sigaction, SIGUSR1, (i64)&sa, 0, 8);
    i64 self = sys1(SYS_getpid, 0);
    got_usr1 = 0;
    i64 kr = sys2(SYS_kill, self, SIGUSR1);
    print_flag("signal", ar == 0 && kr == 0 && got_usr1 == 1);

    // --- blocked signal stays pending; unblocking delivers before next instruction ---
    got_usr1 = 0;
    u64 mask = (u64)1 << (SIGUSR1 - 1);
    i64 bm = sys4(SYS_rt_sigprocmask, 0, (i64)&mask, 0, 8);
    kr = sys2(SYS_kill, self, SIGUSR1);
    int still_blocked = bm == 0 && kr == 0 && got_usr1 == 0;
    i64 um = sys4(SYS_rt_sigprocmask, 1, (i64)&mask, 0, 8);
    print_flag("sigmask", still_blocked && um == 0 && got_usr1 == 1);

    // --- blocked read interrupted by handled SIGUSR1 returns -EINTR ---
    pr = sys2(SYS_pipe2, (i64)pfd, 0);
    pid = raw_clone_sigchld();
    if (pid == 0) {
        sys1(SYS_close, pfd[0]);
        i64 pp = sys1(SYS_getppid, 0);
        sys2(SYS_kill, pp, SIGUSR1);
        sys1(SYS_exit_group, 0);
        return 0;
    }
    sys1(SYS_close, pfd[1]);
    got_usr1 = 0;
    char ec;
    i64 er = sys3(SYS_read, pfd[0], (i64)&ec, 1);
    sys1(SYS_close, pfd[0]);
    pw = raw_wait4(pid, &status, 0);
    print_flag("eintr", pr == 0 && er == -4 && got_usr1 == 1 && pw == pid && status == 0);

    // --- default-ignored SIGCHLD does not interrupt a blocked read ---
    pr = sys2(SYS_pipe2, (i64)pfd, 0);
    pid = raw_clone_sigchld();
    if (pid == 0) {
        sys1(SYS_close, pfd[0]);
        sys1(SYS_exit_group, 0);
        return 0;
    }
    sys1(SYS_close, pfd[1]);
    char ic = 1;
    i64 ir = sys3(SYS_read, pfd[0], (i64)&ic, 1);
    sys1(SYS_close, pfd[0]);
    pw = raw_wait4(pid, &status, 0);
    print_flag("sigchld", pr == 0 && ir == 0 && pw == pid && status == 0);

    // --- rt_sigsuspend: wait for SIGUSR1 from a child, then -EINTR ---
    pid = raw_clone_sigchld();
    if (pid == 0) {
        i64 pp = sys1(SYS_getppid, 0);
        sys2(SYS_kill, pp, SIGUSR1);
        sys1(SYS_exit_group, 0);
        return 0;
    }
    got_usr1 = 0;
    u64 zero_mask = 0;
    i64 sret = sys2(SYS_rt_sigsuspend, (i64)&zero_mask, 8);
    i64 oldmask_after = 1;
    sys4(SYS_rt_sigprocmask, 2, 0, (i64)&oldmask_after, 8);
    i64 sw = raw_wait4(pid, &status, 0);
    int sigsuspend_ok =
        sret == -4 && got_usr1 == 1 && oldmask_after == 0 && sw == pid && status == 0;
    print_flag("sigsuspend", sigsuspend_ok);

    // --- write to a pipe with no readers: SIGPIPE default-terminates child ---
    pr = sys2(SYS_pipe2, (i64)pfd, 0);
    pid = raw_clone_sigchld();
    if (pid == 0) {
        sys1(SYS_close, pfd[0]);
        sys3(SYS_write, pfd[1], (i64)"x", 1);
        sys1(SYS_exit_group, 0);
        return 0;
    }
    sys1(SYS_close, pfd[0]);
    sys1(SYS_close, pfd[1]);
    memset_local(&status, 0, sizeof(status));
    waited = raw_wait4(pid, &status, 0);
    print_flag("sigpipe", pr == 0 && waited == pid && status == SIGPIPE);

    // --- SIGTERM terminates a child blocked on a pipe; wait4 reports signal ---
    pr = sys2(SYS_pipe2, (i64)pfd, 0);
    pid = raw_clone_sigchld();
    if (pid == 0) {
        sys1(SYS_close, pfd[1]);
        char c;
        sys3(SYS_read, pfd[0], (i64)&c, 1);
        sys1(SYS_exit_group, 1);
        return 0;
    }
    sys1(SYS_close, pfd[0]);
    sys2(SYS_kill, pid, SIGTERM);
    memset_local(&status, 0, sizeof(status));
    waited = raw_wait4(pid, &status, 0);
    sys1(SYS_close, pfd[1]);
    print_flag("sigterm", pr == 0 && waited == pid && status == SIGTERM);

    // --- child fault becomes a signaled zombie, not a sandbox fault ---
    pid = raw_clone_sigchld();
    if (pid == 0) {
        __asm__ volatile("brk #0");
        sys1(SYS_exit_group, 1);
        return 0;
    }
    memset_local(&status, 0, sizeof(status));
    waited = raw_wait4(pid, &status, 0);
    print_flag("child_fault", waited == pid && status == 5);

    // --- a child SIGTRAP handler runs on a CPU fault and exits from handler ---
    struct k_sigaction trap_sa;
    memset_local(&trap_sa, 0, sizeof(trap_sa));
    trap_sa.handler = (u64)on_trap;
    trap_sa.flags = SA_RESTORER;
    trap_sa.restorer = (u64)m2a_restorer;
    pid = raw_clone_sigchld();
    if (pid == 0) {
        sys4(SYS_rt_sigaction, SIGTRAP, (i64)&trap_sa, 0, 8);
        __asm__ volatile("brk #0");
        sys1(SYS_exit_group, 1);
        return 0;
    }
    memset_local(&status, 0, sizeof(status));
    waited = raw_wait4(pid, &status, 0);
    print_flag("fault_handler", waited == pid && status == (23 << 8));

    sys1(SYS_exit_group, 0);
    return 0;
}
