#include "selftest.h"
#include <stdio.h>
int main(void)
{
    int a = bhlz4_selftest(0), b = bhlz4_selftest(1);
    printf("crc32=%d aead=%d\n", a, b);
    return a || b;
}
