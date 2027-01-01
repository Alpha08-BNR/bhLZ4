#ifndef BHLZ4_H
#define BHLZ4_H

#include <stddef.h>
#include <stdint.h>

#ifndef BHX_FRAME_BIN
#define BHX_FRAME_BIN 192
#endif
#ifndef BHLZ_WINDOW_SIZE
#define BHLZ_WINDOW_SIZE 4096
#endif
#ifndef BHX_SIMD
#define BHX_SIMD 0
#endif
#ifndef BHLZ_HASH_LOG
#define BHLZ_HASH_LOG 11
#endif

#ifdef __cplusplus
#define BHLZ_ALIGNAS(n)          alignas(n)
#define BHLZ_STATIC_ASSERT(c, m) static_assert(c, m)
extern "C" {
#else
#define BHLZ_ALIGNAS(n)          _Alignas(n)
#define BHLZ_STATIC_ASSERT(c, m) _Static_assert(c, m)
#endif

BHLZ_STATIC_ASSERT(BHX_FRAME_BIN == 48 || BHX_FRAME_BIN == 96 ||
                   BHX_FRAME_BIN == 192 || BHX_FRAME_BIN == 384, "bad BHX_FRAME_BIN");
BHLZ_STATIC_ASSERT(BHLZ_WINDOW_SIZE >= 4096 && BHLZ_WINDOW_SIZE <= 32768 &&
                   (BHLZ_WINDOW_SIZE & (BHLZ_WINDOW_SIZE - 1)) == 0, "bad BHLZ_WINDOW_SIZE");

#define BHX_HDR_SIZE     8
#define BHX_SOF_CHARS    4
#define BHX_BODY_CHARS   (BHX_FRAME_BIN / 3 * 4)
#define BHX_FRAME_CHARS  (BHX_SOF_CHARS + BHX_BODY_CHARS)
#define BHX_STRIDE       ((BHX_FRAME_CHARS + 31) & ~31)
#define BHX_CAP_CRC      (BHX_FRAME_BIN - BHX_HDR_SIZE - 4)
#define BHX_CAP_AEAD     (BHX_FRAME_BIN - BHX_HDR_SIZE - 16)

#define BHX_F_CHECK_MASK 0x03u
#define BHX_F_LAST       0x04u
#define BHX_F_LZ4        0x08u

typedef enum {
    BHLZ_OK = 0,
    BHLZ_FRAME = 1,
    BHLZ_END = 2,
    BHLZ_ERR_ARG = -1,
    BHLZ_ERR_ALIGN = -2,
    BHLZ_ERR_CHAR = -3,
    BHLZ_ERR_CHECK = -4,
    BHLZ_ERR_AUTH = -5,
    BHLZ_ERR_FORMAT = -6,
    BHLZ_ERR_SEQ = -7,
    BHLZ_ERR_SIZE = -8,
    BHLZ_ERR_STATE = -9,
    BHLZ_ERR_IO = -10
} bhlz_err_t;

typedef enum { BHX_CHECK_CRC32 = 0, BHX_CHECK_CRC16 = 1, BHX_CHECK_AEAD = 2 } bhx_check_t;

typedef struct {
    void *ctx;
    int (*seal)(void *ctx, const uint8_t nonce[12], const uint8_t *aad, size_t aad_len,
                uint8_t *data, size_t len, uint8_t tag[16]);
    int (*open)(void *ctx, const uint8_t nonce[12], const uint8_t *aad, size_t aad_len,
                uint8_t *data, size_t len, const uint8_t tag[16]);
} bhx_aead_t;

typedef struct {
    bhx_check_t check;
    const bhx_aead_t *aead;
    uint8_t salt[8];
    uint8_t stream_flags;
    uint8_t pad_to_stride;
} bhx_cfg_t;

typedef struct {
    const uint8_t *data;
    uint32_t seq;
    uint16_t len;
    uint8_t flags;
} bhx_block_t;

typedef int (*bhx_sink_t)(void *user, const char *frame, size_t len);

typedef struct {
    BHLZ_ALIGNAS(32) char tx[BHX_STRIDE];
    BHLZ_ALIGNAS(32) uint8_t bin[BHX_FRAME_BIN];
    bhx_cfg_t cfg;
    bhx_sink_t sink;
    void *user;
    uint32_t seq;
    uint16_t fill;
    uint8_t state;
} bhx_writer_t;

typedef struct {
    BHLZ_ALIGNAS(32) char buf[BHX_BODY_CHARS];
    bhx_cfg_t cfg;
    uint32_t next_seq;
    uint16_t pos;
    uint8_t state;
} bhx_reader_t;

typedef struct {
    BHLZ_ALIGNAS(32) char buf[BHX_BODY_CHARS];
    bhx_cfg_t cfg;
    const char *img;
    size_t stride, frames;
    size_t cached;
    bhx_block_t blk;
} bhx_ra_t;

size_t bhx_payload_cap(const bhx_cfg_t *cfg);

bhlz_err_t bhx_encode_frame(const bhx_cfg_t *cfg, uint32_t seq, uint8_t flags,
                            const void *data, size_t len,
                            uint8_t bin[BHX_FRAME_BIN], char out[BHX_FRAME_CHARS]);

bhlz_err_t bhx_decode_frame(const bhx_cfg_t *cfg, char *body, bhx_block_t *blk);

bhlz_err_t bhx_writer_init(bhx_writer_t *w, const bhx_cfg_t *cfg, bhx_sink_t sink, void *user);
bhlz_err_t bhx_write(bhx_writer_t *w, const void *data, size_t len);
bhlz_err_t bhx_finish(bhx_writer_t *w);

bhlz_err_t bhx_reader_init(bhx_reader_t *r, const bhx_cfg_t *cfg);

bhlz_err_t bhx_reader_feed(bhx_reader_t *r, const char *in, size_t n,
                           size_t *used, bhx_block_t *blk);

bhlz_err_t bhx_ra_init(bhx_ra_t *ra, const bhx_cfg_t *cfg,
                       const char *img, size_t img_len, size_t stride);

bhlz_err_t bhx_ra_read(bhx_ra_t *ra, size_t offset, void *dst, size_t n, size_t *got);

#define BHLZ_BOUND(n)       ((n) + (n) / 255 + 16)
#define BHLZ_ENC_WORK_SIZE  (BHLZ_WINDOW_SIZE + BHLZ_BOUND(BHLZ_WINDOW_SIZE) + \
                             ((size_t)2 << BHLZ_HASH_LOG))
#define BHLZ_DEC_WORK_SIZE  BHLZ_WINDOW_SIZE

typedef int (*bhlz_out_t)(void *user, const uint8_t *data, size_t len);

typedef struct {
    bhx_writer_t *writer;
    uint8_t *work;
    size_t fill;
} bhlz_enc_t;

typedef struct {
    uint8_t *window;
    bhlz_out_t out;
    void *user;
    size_t window_len;
    uint32_t lit_len, match_len;
    uint16_t raw_len, comp_len, raw_pos, comp_pos, offset;
    uint8_t state, hdr_fill, hdr[4];
} bhlz_dec_t;

bhlz_err_t bhlz_enc_init(bhlz_enc_t *e, bhx_writer_t *w, void *work, size_t work_len);
bhlz_err_t bhlz_compress(bhlz_enc_t *e, const void *data, size_t len);
bhlz_err_t bhlz_enc_finish(bhlz_enc_t *e);
bhlz_err_t bhlz_dec_init(bhlz_dec_t *d, void *window, size_t window_len,
                         bhlz_out_t out, void *user);
bhlz_err_t bhlz_decompress(bhlz_dec_t *d, const void *data, size_t len);
bhlz_err_t bhlz_dec_finish(const bhlz_dec_t *d);
bhlz_err_t bhlz_read_at(bhx_ra_t *ra, void *window, size_t window_len,
                        size_t offset, void *dst, size_t n, size_t *got);

#ifdef __cplusplus
}
#endif
#endif
