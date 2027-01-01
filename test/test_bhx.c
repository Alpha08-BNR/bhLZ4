#undef NDEBUG
#include "bhlz4.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char img[200000]; static size_t img_len;
static int sink(void *u, const char *f, size_t n) { (void)u; memcpy(img + img_len, f, n); img_len += n; return 0; }

static uint32_t mix(const uint8_t *p, size_t n, uint32_t h) { while (n--) h = (h ^ *p++) * 16777619u; return h; }
static void mtag(const uint8_t *no, const uint8_t *a, size_t al, const uint8_t *d, size_t n, uint8_t t[16]) {
    uint32_t h = mix(d, n, mix(a, al, mix(no, 12, 2166136261u)));
    for (int i = 0; i < 16; i++) t[i] = (uint8_t)(h >> (8 * (i & 3)));
}
static int mseal(void *c, const uint8_t *no, const uint8_t *a, size_t al, uint8_t *d, size_t n, uint8_t *t) {
    (void)c; for (size_t i = 0; i < n; i++) { d[i] ^= (uint8_t)(0x5A + no[8] + i); }
    mtag(no, a, al, d, n, t); return 0; }
static int mopen(void *c, const uint8_t *no, const uint8_t *a, size_t al, uint8_t *d, size_t n, const uint8_t *t) {
    (void)c; uint8_t x[16]; mtag(no, a, al, d, n, x); if (memcmp(x, t, 16)) return 1;
    for (size_t i = 0; i < n; i++) { d[i] ^= (uint8_t)(0x5A + no[8] + i); }
    return 0; }

static bhx_writer_t w; static bhx_reader_t r; static bhx_ra_t ra;
static uint8_t src[5000], dst[6000];

static size_t stream_decode(const bhx_cfg_t *cfg, const char *p, size_t n, int *errors, int *done) {
    size_t out = 0; *errors = 0; *done = 0;
    assert(!bhx_reader_init(&r, cfg));
    while (n) {
        size_t chunk = 1 + (size_t)rand() % 97, used; bhx_block_t b;
        if (chunk > n) chunk = n;
        bhlz_err_t e = bhx_reader_feed(&r, p, chunk, &used, &b);
        if (e == BHLZ_END) break;
        if (e < 0) (*errors)++;
        if (e == BHLZ_FRAME) { memcpy(dst + out, b.data, b.len); out += b.len; if (b.flags & BHX_F_LAST) *done = 1; }
        p += used; n -= used;
    }
    return out;
}

static uint8_t big[100000], back[100000];
static _Alignas(4) uint8_t work[BHLZ_ENC_WORK_SIZE];
static uint8_t window[BHLZ_WINDOW_SIZE];
static size_t back_len;
static int collect(void *u, const uint8_t *p, size_t n) {
    (void)u; assert(back_len + n <= sizeof back); memcpy(back + back_len, p, n); back_len += n; return 0; }

static void test_bhlz(void) {
    bhx_cfg_t cfg = { .check = BHX_CHECK_CRC32, .stream_flags = BHX_F_LZ4 };
    bhlz_enc_t enc; bhlz_dec_t d;
    size_t sizes[] = { 0, 1, 12, 13, 300, BHLZ_WINDOW_SIZE - 1, BHLZ_WINDOW_SIZE, BHLZ_WINDOW_SIZE + 1, 90000 };
    for (int kind = 0; kind < 4; kind++) for (size_t s = 0; s < sizeof sizes / sizeof *sizes; s++) {
        size_t n = sizes[s];
        for (size_t i = 0; i < n; i++)
            big[i] = (uint8_t)(kind == 0 ? 0 : kind == 1 ? (uint8_t)rand() : kind == 2 ? (uint8_t)"sensor=42;"[i % 10]
                   : (uint8_t)(rand() % 3 ? 'a' : rand() % 4));
        img_len = 0;
        assert(!bhx_writer_init(&w, &cfg, sink, 0) && !bhlz_enc_init(&enc, &w, work, sizeof work));
        for (size_t off = 0; off < n;) { size_t k = 1 + (size_t)rand() % 3000; if (k > n - off) k = n - off;
            assert(!bhlz_compress(&enc, big + off, k)); off += k; }
        assert(!bhlz_enc_finish(&enc));
        back_len = 0;
        assert(!bhx_reader_init(&r, &cfg) && !bhlz_dec_init(&d, window, sizeof window, collect, 0));
        for (const char *p = img; p < img + img_len;) {
            size_t used; bhx_block_t b;
            bhlz_err_t e = bhx_reader_feed(&r, p, (size_t)(img + img_len - p), &used, &b);
            if (e == BHLZ_END) break;
            assert(e >= 0);
            if (e == BHLZ_FRAME) assert(!bhlz_decompress(&d, b.data, b.len));
            p += used;
        }
        assert(!bhlz_dec_finish(&d) && back_len == n && !memcmp(back, big, n));
        assert(!bhx_ra_init(&ra, &cfg, img, img_len, BHX_FRAME_CHARS));
        for (int t = 0; t < 40; t++) {
            size_t off = (size_t)rand() % (n + 20), len = (size_t)rand() % 6000, got;
            size_t exp = off >= n ? 0 : (n - off < len ? n - off : len);
            assert(!bhlz_read_at(&ra, window, sizeof window, off, back, len, &got));
            assert(got == exp && !memcmp(back, big + off, got));
        }
    }
    for (int t = 0; t < 200000; t++) {
        uint8_t junk[80] = { 64, 0, 40, 0 };
        for (size_t i = 4; i < sizeof junk; i++) junk[i] = (uint8_t)rand();
        back_len = 0;
        bhlz_dec_init(&d, window, sizeof window, collect, 0);
        bhlz_decompress(&d, junk, sizeof junk);
    }
}

int main(void) {
    static const bhx_aead_t mock = { 0, mseal, mopen };
    for (size_t i = 0; i < sizeof src; i++) src[i] = (uint8_t)rand();
    for (int chk = 0; chk < 3; chk++) for (int pad = 0; pad < 2; pad++) {
        bhx_cfg_t cfg = { .check = (bhx_check_t)chk, .aead = &mock, .pad_to_stride = (uint8_t)pad };
        size_t cap = bhx_payload_cap(&cfg);
        size_t sizes[] = { 0, 1, cap - 1, cap, cap + 1, 3 * cap, 4999 };
        for (size_t s = 0; s < sizeof sizes / sizeof *sizes; s++) {
            size_t n = sizes[s], got; int err, done;
            img_len = 0;
            assert(!bhx_writer_init(&w, &cfg, sink, 0));
            for (size_t off = 0; off < n;) { size_t k = 1 + (size_t)rand() % 300; if (k > n - off) k = n - off;
                assert(!bhx_write(&w, src + off, k)); off += k; }
            assert(!bhx_finish(&w));
            assert(stream_decode(&cfg, img, img_len, &err, &done) == n && !err && done && !memcmp(src, dst, n));
            size_t stride = pad ? BHX_STRIDE : BHX_FRAME_CHARS;
            assert(!bhx_ra_init(&ra, &cfg, img, img_len, stride));
            for (int t = 0; t < 200; t++) {
                size_t off = (size_t)rand() % (n + 50), len = (size_t)rand() % 600;
                size_t exp = off >= n ? 0 : (n - off < len ? n - off : len);
                assert(!bhx_ra_read(&ra, off, dst, len, &got) && got == exp && !memcmp(dst, src + off, got));
            }
        }

        img_len = 0; bhx_writer_init(&w, &cfg, sink, 0); bhx_write(&w, src, 20); bhx_finish(&w);
        for (size_t i = 0; i < BHX_FRAME_CHARS; i++) for (int c = 0; c < 256; c++) {
            if ((char)c == img[i]) continue;
            char old = img[i]; img[i] = (char)c; int err, done;
            assert(stream_decode(&cfg, img, BHX_FRAME_CHARS, &err, &done) == 0 && !done);
            img[i] = old;
        }

        img_len = 0; bhx_writer_init(&w, &cfg, sink, 0); bhx_write(&w, src, 3 * cap); bhx_finish(&w);
        size_t stride = pad ? BHX_STRIDE : BHX_FRAME_CHARS, got; int err, done;
        assert(!bhx_ra_init(&ra, &cfg, img, 2 * stride, stride));
        assert(bhx_ra_read(&ra, 0, dst, 3 * cap, &got) == BHLZ_ERR_SIZE);
        memmove(img + stride, img + 2 * stride, img_len - 2 * stride);
        assert(stream_decode(&cfg, img, img_len - stride, &err, &done) == cap && err && !done);
    }
    test_bhlz();
    puts("ALL TESTS PASSED");
    return 0;
}
