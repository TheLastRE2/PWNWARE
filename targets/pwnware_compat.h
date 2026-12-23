#ifndef PWNWARE_COMPAT_H
#define PWNWARE_COMPAT_H

#include <stdio.h>
#include <stdlib.h>

/* When compiled natively with gcc/cl, priv_op() prints the privileged marker.
 * Inside the PWNWARE Assembly VM, priv_op() compiles directly to OP_PRIV. */
#ifndef __PWNWARE__
static void priv_op(void) {
    puts("  >>> [PRIV] privileged operation executed <<<");
}
#endif

#endif
