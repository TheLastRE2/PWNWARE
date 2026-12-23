#include "pwnware_compat.h"

void normal_fn() {
    puts("  [normal_fn] Standard user action.");
}

void admin_panel() {
    puts("  [admin_panel] Privileged routine reached via chunk reuse!");
    priv_op();
}

int main() {
    void (**fn_slot)() = (void (**)())malloc(16);
    *fn_slot = normal_fn;
    free(fn_slot);

    char *note = (char *)malloc(16);
    puts("  [main] Enter note (reuses freed chunk): ");
    gets(note);

    (*fn_slot)();
    puts("  [main] Finished.");
    return 0;
}
