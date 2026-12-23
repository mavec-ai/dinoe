#include "common.h"

DINOE_ENTRY {
    (void)initial_sp;
    puts("hello from dinoe\n");
    sys1(SYS_exit_group, 0);
    return 0;
}
