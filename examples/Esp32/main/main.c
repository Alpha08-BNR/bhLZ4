#include "esp_timer.h"
#include "selftest.h"
#include <stdio.h>

void app_main(void)
{
    for (int aead = 0; aead < 2; aead++) {
        int64_t t = esp_timer_get_time();
        int r = bhlz4_selftest(aead);
        t = esp_timer_get_time() - t;
        printf("%s: result=%d time_us=%lld\n", aead ? "aead" : "crc32", r, (long long)t);
    }
}
