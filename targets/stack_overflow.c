#include "pwnware_compat.h"

void admin_shell() {
    puts("  [admin_shell] Privileged administrative routine reached!");
    priv_op();
}

void vuln() {
    char buf[16];
    puts("  [vuln] Enter your name: ");
    gets(buf);
    printf("  [vuln] Hello, %s\n", buf);
}

int main() {
    vuln();
    puts("  [main] vuln() returned cleanly. Goodbye.");
    return 0;
}
