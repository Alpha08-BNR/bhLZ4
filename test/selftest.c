#include "bhx_chapoly.h"
#include "selftest.h"
#include <string.h>

#define DATA_LEN 8192

static bhx_writer_t writer;
static bhx_reader_t reader;
static bhlz_enc_t enc;
static bhlz_dec_t dec;
static bhx_chapoly_t chapoly;
static _Alignas(4) uint8_t work[BHLZ_ENC_WORK_SIZE];
static uint8_t window[BHLZ_DEC_WORK_SIZE];
static char image[24576];
static size_t image_len, output_len;
static int mismatch;

static uint8_t pattern(size_t i) { return (uint8_t)("value=;\n"[i % 8] + (int)(i / 64 % 10)); }

static int to_image(void *user, const char *p, size_t n)
{
    (void)user;
    if (n > sizeof image - image_len) return 1;
    memcpy(image + image_len, p, n);
    image_len += n;
    return 0;
}

static int verify(void *user, const uint8_t *p, size_t n)
{
    (void)user;
    for (size_t i = 0; i < n; i++) mismatch |= p[i] != pattern(output_len++);
    return 0;
}

int bhlz4_selftest(int use_aead)
{
    static const uint8_t key[32] = { 1, 2, 3 };
    bhx_cfg_t cfg = { .check = BHX_CHECK_CRC32, .stream_flags = BHX_F_LZ4 };
    if (use_aead) {
        bhx_chapoly_init(&chapoly, key);
        cfg.check = BHX_CHECK_AEAD;
        cfg.aead = &chapoly.aead;
    }
    image_len = output_len = 0;
    mismatch = 0;
    if (bhx_writer_init(&writer, &cfg, to_image, 0)) return 1;
    if (bhlz_enc_init(&enc, &writer, work, sizeof work)) return 2;
    for (size_t i = 0; i < DATA_LEN; i++) {
        uint8_t b = pattern(i);
        if (bhlz_compress(&enc, &b, 1)) return 3;
    }
    if (bhlz_enc_finish(&enc)) return 4;
    if (bhx_reader_init(&reader, &cfg)) return 5;
    if (bhlz_dec_init(&dec, window, sizeof window, verify, 0)) return 6;
    const char *p = image;
    for (size_t n = image_len, used; n; p += used, n -= used) {
        bhx_block_t b;
        bhlz_err_t e = bhx_reader_feed(&reader, p, n, &used, &b);
        if (e < 0) return 7;
        if (e == BHLZ_END) break;
        if (e == BHLZ_FRAME && bhlz_decompress(&dec, b.data, b.len)) return 8;
    }
    if (bhlz_dec_finish(&dec) || output_len != DATA_LEN || mismatch) return 9;
    return 0;
}
