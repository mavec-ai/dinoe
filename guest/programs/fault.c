#include "common.h"

DINOE_ENTRY {
    u64 argc = initial_sp[0];
    char **argv = (char **)(initial_sp + 1);
    const char *mode = argc >= 2 ? argv[1] : "ill";
    if (streq(mode, "ill")) {
        __asm__ volatile(".inst 0x00000000");
    } else if (streq(mode, "bp")) {
        __asm__ volatile("brk #7");
    } else if (streq(mode, "segv")) {
        volatile u64 *bad = (volatile u64 *)0xdead0000UL;
        u64 value = *bad;
        put_u64(value);
    } else if (streq(mode, "spin")) {
        for (;;) {
            __asm__ volatile("nop");
        }
    } else if (streq(mode, "denied")) {
        // Store to an address that is not mapped (the zero page).
        volatile u64 *bad = (volatile u64 *)0x40UL;
        *bad = 1;
    }
    puts("unreachable\n");
    sys1(SYS_exit_group, 0);
    return 0;
}
