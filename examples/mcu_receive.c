#include "bhlz4.h"
int flash_write(void *user, const uint8_t *data, size_t len);
static bhx_reader_t rd; static bhlz_dec_t dec; static uint8_t win[BHLZ_DEC_WORK_SIZE];
void rx_init(void) {
    bhx_cfg_t cfg = { .check = BHX_CHECK_CRC32, .stream_flags = BHX_F_LZ4 };
    bhx_reader_init(&rd, &cfg); bhlz_dec_init(&dec, win, sizeof win, flash_write, 0);
}
int rx_feed(const char *p, size_t n) {
    for (size_t used; n; p += used, n -= used) {
        bhx_block_t b; int e = bhx_reader_feed(&rd, p, n, &used, &b);
        if (e < 0 || e == BHLZ_END) return e;
        if (e != BHLZ_FRAME) continue;
        if ((e = bhlz_decompress(&dec, b.data, b.len)) < 0) return e;
        if (b.flags & BHX_F_LAST) return bhlz_dec_finish(&dec) ? BHLZ_ERR_SIZE : BHLZ_END;
    }
    return BHLZ_OK;
}
