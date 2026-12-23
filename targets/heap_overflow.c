#include "pwnware_compat.h"

void greet() {
    puts("  [greet] Hello guest, standard privileges active.");
}

void admin_panel() {
    puts("  [admin_panel] Privileged administrative session reached!");
    priv_op();
}

int main() {
    char *name = (char *)malloc(16);
    void (**handler)() = (void (**)())malloc(4);
    *handler = greet;

    puts("  [main] Enter username: ");
    gets(name);

    (*handler)();
    puts("  [main] Handler finished cleanly.");
    return 0;
}
