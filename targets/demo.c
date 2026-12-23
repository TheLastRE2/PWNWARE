#include "pwnware_compat.h"

int square(int x) {
    return x * x;
}

int main() {
    int a = 10;
    int b = 20;
    int sum = a + b;
    printf("  10 + 20            = %d\n", sum);

    int i = 5;
    printf("  countdown loop     : ");
    while (i > 0) {
        printf("%d ", i);
        i = i - 1;
    }
    printf("\n");

    int sq = square(7);
    printf("  square(7) via CALL = %d\n", sq);

    int *p = (int *)malloc(8);
    *p = 1234;
    printf("  heap *p after store= %d\n", *p);

    if (3 < 4) {
        puts("  (3 < 4) ?          : yes");
    } else {
        puts("  (3 < 4) ?          : no");
    }
    return 0;
}
