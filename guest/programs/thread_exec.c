// Successful execve from a non-leader thread: all sibling threads (including
// the leader) are terminated and the caller becomes TID == TGID running the
// new image.
// SPDX-License-Identifier: Apache-2.0
#include "common.h"

#define SYS_futex 98
#define SYS_clone 220
#define SYS_execve 221

#define CLONE_VM 0x00000100
#define CLONE_FS 0x00000200
#define CLONE_FILES 0x00000400
#define CLONE_SIGHAND 0x00000800
#define CLONE_THREAD 0x00010000
#define CLONE_SYSVSEM 0x00040000
#define CLONE_PARENT_SETTID 0x00100000
#define CLONE_CHILD_CLEARTID 0x00200000
#define CLONE_DETACHED 0x00400000
#define CLONE_CHILD_SETTID 0x01000000
#define THREAD_FLAGS                                                                    \
    (CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | CLONE_SYSVSEM | \
     CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID | CLONE_CHILD_SETTID | CLONE_DETACHED)

static u8 thread_stack[4096] __attribute__((aligned(16)));
static volatile int parent_tid;
static volatile int child_tid;
static volatile u32 block_word;

static void __attribute__((noinline)) child_main(void) {
    char *argv[] = {"exec_child", "66", 0};
    char *envp[] = {0};
    sys3(SYS_execve, (i64)"/bin/exec_child", (i64)argv, (i64)envp);
    sys1(SYS_exit_group, 99);
}

static i64 start_thread(void (*fn)(void), void *stack_top) {
    register i64 x0 __asm__("x0") = THREAD_FLAGS;
    register i64 x1 __asm__("x1") = (i64)stack_top;
    register i64 x2 __asm__("x2") = (i64)&parent_tid;
    register i64 x3 __asm__("x3") = 0;
    register i64 x4 __asm__("x4") = (i64)&child_tid;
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
    block_word = 0;
    i64 tid = start_thread(child_main, thread_stack + sizeof(thread_stack));
    if (tid <= 1) {
        sys1(SYS_exit_group, 98);
        return 0;
    }
    // Sleep forever; the child's successful execve terminates this leader.
    sys6(SYS_futex, (i64)&block_word, 0, 0, 0, 0, 0);
    sys1(SYS_exit_group, 97);
    return 0;
}
