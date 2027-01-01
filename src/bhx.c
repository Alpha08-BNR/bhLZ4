#include "bhlz4.h"
#include <string.h>

#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "bhx.c currently supports little-endian targets only"
#endif

enum { W_OPEN = 1, W_DONE, W_FAILED };
enum { R_HUNT = 0, R_SOF, R_BODY, R_DONE };

#define SOF_SIZE_CHAR (BHX_FRAME_BIN == 48 ? 'A' : BHX_FRAME_BIN == 96 ? 'B' : \
                       BHX_FRAME_BIN == 192 ? 'C' : 'D')
static const char sof[BHX_SOF_CHARS] = { '~', 'b', '1', SOF_SIZE_CHAR };

static inline uint32_t load32(const void *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static inline void store32(void *p, uint32_t v) { memcpy(p, &v, 4); }
static inline void store16(void *p, uint16_t v) { memcpy(p, &v, 2); }

#if defined(BHX_CRC32_HOOK)
uint32_t BHX_CRC32_HOOK(const uint8_t *p, size_t n);
#define crc32_ieee BHX_CRC32_HOOK
#else
#include "bhx_crc32_tab.inc"

static uint32_t crc32_ieee(const uint8_t *p, size_t n)
{
    uint32_t c = 0xFFFFFFFFu;
    for (; n >= 4; p += 4, n -= 4) {
        c ^= load32(p);
        c = crc_tab[3][c & 255u] ^ crc_tab[2][(c >> 8) & 255u] ^
            crc_tab[1][(c >> 16) & 255u] ^ crc_tab[0][c >> 24];
    }
    while (n--)
        c = (c >> 8) ^ crc_tab[0][(c ^ *p++) & 255u];
    return ~c;
}
#endif

static void wipe(void *p, size_t n)
{
    volatile uint8_t *v = p;
    while (n--) *v++ = 0;
}

static uint16_t crc16_ccitt(const uint8_t *p, size_t n)
{
    static const uint16_t t[16] = {
        0x0000, 0x1021, 0x2042, 0x3063, 0x4084, 0x50A5, 0x60C6, 0x70E7,
        0x8108, 0x9129, 0xA14A, 0xB16B, 0xC18C, 0xD1AD, 0xE1CE, 0xF1EF };
    uint16_t c = 0xFFFF;
    while (n--) {
        uint8_t b = *p++;
        c = (uint16_t)((c << 4) ^ t[(c >> 12) ^ (b >> 4)]);
        c = (uint16_t)((c << 4) ^ t[(c >> 12) ^ (b & 15u)]);
    }
    return c;
}

#define LANES 0x01010101u
#define HIGHS 0x80808080u

#define GE(x, c)  (((x) + (0x80u - (uint32_t)(c)) * LANES) & HIGHS)
#define IN(x, lo, hi) (GE(x, lo) & ~GE(x, (hi) + 1))
#define SEL(m, k) (((m) >> 7) * (uint32_t)(k))

#define U24(p) ((uint32_t)(p)[0] << 16 | (uint32_t)(p)[1] << 8 | (p)[2])
#define SPLIT(g) (((g) >> 18) | (((g) >> 12) & 63u) << 8 | \
                  (((g) >> 6) & 63u) << 16 | ((g) & 63u) << 24)
#define TO_TEXT(v) ((v) + 65u * LANES + SEL(GE(v, 26), 6) - SEL(GE(v, 52), 75) \
                    - SEL(GE(v, 62), 13) + SEL(GE(v, 63), 49))
#define FROM_TEXT(T, x, g, bad)                                            \
    do {                                                                   \
        bad |= (x) & HIGHS;                                                \
        T y = (x) & ~HIGHS;                                                \
        T up = IN(y, 'A', 'Z'), lo = IN(y, 'a', 'z'), dg = IN(y, '0', '9'); \
        T da = IN(y, '-', '-'), us = IN(y, '_', '_');                      \
        bad |= (up | lo | dg | da | us) ^ HIGHS;                           \
        T v = y + SEL(dg, 4) + SEL(da, 17)                                 \
                - SEL(up, 65) - SEL(lo, 71) - SEL(us, 32);                 \
        g = (v & 63u) << 18 | ((v >> 8) & 63u) << 12 |                     \
            ((v >> 16) & 63u) << 6 | ((v >> 24) & 63u);                    \
    } while (0)

static inline void put24(uint8_t *out, uint32_t g)
{
    out[0] = (uint8_t)(g >> 16);
    out[1] = (uint8_t)(g >> 8);
    out[2] = (uint8_t)g;
}

#if BHX_SIMD
typedef uint32_t v4u __attribute__((vector_size(16)));
#endif

static void b64_encode(char *out, const uint8_t *in, size_t n)
{
#if BHX_SIMD
    for (; n >= 12; n -= 12, in += 12, out += 16) {
        v4u g = { U24(in), U24(in + 3), U24(in + 6), U24(in + 9) };
        v4u v = SPLIT(g);
        v4u c = TO_TEXT(v);
        memcpy(out, &c, 16);
    }
#endif
    for (; n; n -= 3, in += 3, out += 4) {
        uint32_t g = U24(in);
        uint32_t v = SPLIT(g);
        store32(out, TO_TEXT(v));
    }
}

static bhlz_err_t b64_decode_inplace(char *buf, size_t n_chars)
{
    uint8_t *out = (uint8_t *)buf;
    uint32_t bad = 0;
    size_t i = 0;
#if BHX_SIMD
    v4u vbad = { 0, 0, 0, 0 };
    for (; i + 16 <= n_chars; i += 16, out += 12) {
        v4u x, g;
        memcpy(&x, buf + i, 16);
        FROM_TEXT(v4u, x, g, vbad);
        for (int k = 0; k < 4; k++) put24(out + 3 * k, g[k]);
    }
    bad = vbad[0] | vbad[1] | vbad[2] | vbad[3];
#endif
    for (; i < n_chars; i += 4, out += 3) {
        uint32_t x = load32(buf + i), g;
        FROM_TEXT(uint32_t, x, g, bad);
        put24(out, g);
    }
    return bad ? BHLZ_ERR_CHAR : BHLZ_OK;
}

static int is_alphabet(char c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
           (c >= '0' && c <= '9') || c == '-' || c == '_';
}

static int cfg_ok(const bhx_cfg_t *c)
{
    if (!c || (c->stream_flags & ~BHX_F_LZ4)) return 0;
    if (c->check == BHX_CHECK_AEAD)
        return c->aead && c->aead->seal && c->aead->open;
    return c->check == BHX_CHECK_CRC32 || c->check == BHX_CHECK_CRC16;
}

size_t bhx_payload_cap(const bhx_cfg_t *cfg)
{
    return (cfg && cfg->check == BHX_CHECK_AEAD) ? BHX_CAP_AEAD : BHX_CAP_CRC;
}

static void make_nonce(uint8_t nonce[12], const bhx_cfg_t *cfg, uint32_t seq)
{
    memcpy(nonce, cfg->salt, 8);
    store32(nonce + 8, seq);
}

bhlz_err_t bhx_encode_frame(const bhx_cfg_t *cfg, uint32_t seq, uint8_t flags,
                            const void *data, size_t len,
                            uint8_t bin[BHX_FRAME_BIN], char out[BHX_FRAME_CHARS])
{
    if (!cfg_ok(cfg) || !bin || !out || (!data && len) ||
        (flags & ~(BHX_F_LAST | BHX_F_LZ4))) return BHLZ_ERR_ARG;
    if ((uintptr_t)bin & 3u) return BHLZ_ERR_ALIGN;
    size_t cap = bhx_payload_cap(cfg);
    if (len > cap || (!(flags & BHX_F_LAST) && len != cap)) return BHLZ_ERR_ARG;

    if (len) memmove(bin + BHX_HDR_SIZE, data, len);
    memset(bin + BHX_HDR_SIZE + len, 0, cap - len);
    bin[0] = 1;
    bin[1] = (uint8_t)(flags | (uint8_t)cfg->check);
    store16(bin + 2, (uint16_t)len);
    store32(bin + 4, seq);

    if (cfg->check == BHX_CHECK_AEAD) {
        uint8_t nonce[12];
        make_nonce(nonce, cfg, seq);
        if (cfg->aead->seal(cfg->aead->ctx, nonce, bin, BHX_HDR_SIZE,
                            bin + BHX_HDR_SIZE, cap, bin + BHX_FRAME_BIN - 16)) {
            wipe(bin, BHX_FRAME_BIN);
            return BHLZ_ERR_AUTH;
        }
    } else if (cfg->check == BHX_CHECK_CRC32) {
        store32(bin + BHX_FRAME_BIN - 4, crc32_ieee(bin, BHX_FRAME_BIN - 4));
    } else {
        store32(bin + BHX_FRAME_BIN - 4, crc16_ccitt(bin, BHX_FRAME_BIN - 4));
    }
    memcpy(out, sof, BHX_SOF_CHARS);
    b64_encode(out + BHX_SOF_CHARS, bin, BHX_FRAME_BIN);
    return BHLZ_OK;
}

bhlz_err_t bhx_decode_frame(const bhx_cfg_t *cfg, char *body, bhx_block_t *blk)
{
    if (!cfg_ok(cfg) || !body || !blk) return BHLZ_ERR_ARG;
    if ((uintptr_t)body & 3u) return BHLZ_ERR_ALIGN;
    bhlz_err_t e = b64_decode_inplace(body, BHX_BODY_CHARS);
    if (e) { wipe(body, BHX_BODY_CHARS); return e; }

    uint8_t *bin = (uint8_t *)body;
    uint8_t flags = bin[1];
    uint16_t len = (uint16_t)(bin[2] | bin[3] << 8);
    uint32_t seq = load32(bin + 4);
    size_t cap = bhx_payload_cap(cfg);

    if (cfg->check == BHX_CHECK_AEAD) {
        uint8_t nonce[12];
        if ((flags & BHX_F_CHECK_MASK) != BHX_CHECK_AEAD) {
            wipe(body, BHX_BODY_CHARS);
            return BHLZ_ERR_AUTH;
        }
        make_nonce(nonce, cfg, seq);
        if (cfg->aead->open(cfg->aead->ctx, nonce, bin, BHX_HDR_SIZE,
                            bin + BHX_HDR_SIZE, cap, bin + BHX_FRAME_BIN - 16)) {
            wipe(body, BHX_BODY_CHARS);
            return BHLZ_ERR_AUTH;
        }
    } else {
        uint32_t want = cfg->check == BHX_CHECK_CRC32
                            ? crc32_ieee(bin, BHX_FRAME_BIN - 4)
                            : crc16_ccitt(bin, BHX_FRAME_BIN - 4);
        if (load32(bin + BHX_FRAME_BIN - 4) != want) {
            wipe(body, BHX_BODY_CHARS);
            return BHLZ_ERR_CHECK;
        }
    }
    if (bin[0] != 1 || (flags & 0xF0u) ||
        (flags & BHX_F_CHECK_MASK) != (uint8_t)cfg->check ||
        (flags & BHX_F_LZ4) != cfg->stream_flags ||
        len > cap || (!(flags & BHX_F_LAST) && len != cap)) {
        wipe(body, BHX_BODY_CHARS);
        return BHLZ_ERR_FORMAT;
    }

    blk->data = bin + BHX_HDR_SIZE;
    blk->seq = seq;
    blk->len = len;
    blk->flags = flags;
    return BHLZ_OK;
}

bhlz_err_t bhx_writer_init(bhx_writer_t *w, const bhx_cfg_t *cfg, bhx_sink_t sink, void *user)
{
    if (!w || !sink || !cfg_ok(cfg)) return BHLZ_ERR_ARG;
    w->cfg = *cfg;
    w->sink = sink;
    w->user = user;
    w->seq = 0;
    w->fill = 0;
    w->state = W_OPEN;
    return BHLZ_OK;
}

static bhlz_err_t emit(bhx_writer_t *w, uint8_t last)
{
    bhlz_err_t e = BHLZ_ERR_SIZE;

    if (w->seq != UINT32_MAX)
        e = bhx_encode_frame(&w->cfg, w->seq, (uint8_t)(last | w->cfg.stream_flags),
                             w->bin + BHX_HDR_SIZE, w->fill, w->bin, w->tx);
    if (!e) {
        size_t n = BHX_FRAME_CHARS;
        if (w->cfg.pad_to_stride) {
            memset(w->tx + n, '\n', BHX_STRIDE - n);
            n = BHX_STRIDE;
        }
        if (w->sink(w->user, w->tx, n)) e = BHLZ_ERR_IO;
    }
    if (e) { w->state = W_FAILED; return e; }
    w->seq++;
    w->fill = 0;
    return BHLZ_OK;
}

bhlz_err_t bhx_write(bhx_writer_t *w, const void *data, size_t len)
{
    if (!w || (!data && len)) return BHLZ_ERR_ARG;
    if (w->state != W_OPEN) return BHLZ_ERR_STATE;
    const uint8_t *p = data;
    size_t cap = bhx_payload_cap(&w->cfg);
    while (len) {

        if (w->fill == cap) {
            bhlz_err_t e = emit(w, 0);
            if (e) return e;
        }
        size_t n = cap - w->fill;
        if (n > len) n = len;
        memcpy(w->bin + BHX_HDR_SIZE + w->fill, p, n);
        w->fill = (uint16_t)(w->fill + n);
        p += n;
        len -= n;
    }
    return BHLZ_OK;
}

bhlz_err_t bhx_finish(bhx_writer_t *w)
{
    if (!w) return BHLZ_ERR_ARG;
    if (w->state != W_OPEN) return BHLZ_ERR_STATE;
    bhlz_err_t e = emit(w, BHX_F_LAST);
    if (!e) w->state = W_DONE;
    return e;
}

bhlz_err_t bhx_reader_init(bhx_reader_t *r, const bhx_cfg_t *cfg)
{
    if (!r || !cfg_ok(cfg)) return BHLZ_ERR_ARG;
    r->cfg = *cfg;
    r->next_seq = 0;
    r->pos = 0;
    r->state = R_HUNT;
    return BHLZ_OK;
}

bhlz_err_t bhx_reader_feed(bhx_reader_t *r, const char *in, size_t n,
                           size_t *used, bhx_block_t *blk)
{
    if (!r || !used || !blk || (!in && n)) return BHLZ_ERR_ARG;
    *used = 0;
    if (r->state == R_DONE) return BHLZ_END;

    for (size_t i = 0; i < n; i++) {
        char c = in[i];
        if (c == '~') {
            int cut = r->state != R_HUNT;
            r->state = R_SOF;
            r->pos = 1;
            if (cut) { *used = i + 1; return BHLZ_ERR_FORMAT; }
            continue;
        }
        if (r->state == R_HUNT) continue;
        if (r->state == R_SOF) {
            if (c != sof[r->pos]) {
                r->state = R_HUNT;
                *used = i + 1;
                return BHLZ_ERR_FORMAT;
            }
            if (++r->pos == BHX_SOF_CHARS) { r->state = R_BODY; r->pos = 0; }
            continue;
        }
        if (!is_alphabet(c)) {
            r->state = R_HUNT;
            *used = i + 1;
            return BHLZ_ERR_CHAR;
        }
        r->buf[r->pos++] = c;
        if (r->pos < BHX_BODY_CHARS) continue;

        r->state = R_HUNT;
        *used = i + 1;
        bhx_block_t b;
        bhlz_err_t e = bhx_decode_frame(&r->cfg, r->buf, &b);
        if (e) return e;
        if (b.seq != r->next_seq) {
            wipe(r->buf, sizeof r->buf);
            return BHLZ_ERR_SEQ;
        }
        r->next_seq++;
        if (b.flags & BHX_F_LAST) r->state = R_DONE;
        *blk = b;
        return BHLZ_FRAME;
    }
    *used = n;
    return BHLZ_OK;
}

bhlz_err_t bhx_ra_init(bhx_ra_t *ra, const bhx_cfg_t *cfg,
                       const char *img, size_t img_len, size_t stride)
{
    if (!ra || !img || !cfg_ok(cfg) || stride < BHX_FRAME_CHARS) return BHLZ_ERR_ARG;
    if (img_len < BHX_FRAME_CHARS) return BHLZ_ERR_SIZE;
    ra->cfg = *cfg;
    ra->img = img;
    ra->stride = stride;
    ra->frames = (img_len - BHX_FRAME_CHARS) / stride + 1;
    ra->cached = SIZE_MAX;
    return BHLZ_OK;
}

static bhlz_err_t ra_load(bhx_ra_t *ra, size_t idx)
{
    if (ra->cached == idx) return BHLZ_OK;
    ra->cached = SIZE_MAX;
    const char *f = ra->img + idx * ra->stride;
    if (memcmp(f, sof, BHX_SOF_CHARS)) return BHLZ_ERR_FORMAT;
    memcpy(ra->buf, f + BHX_SOF_CHARS, BHX_BODY_CHARS);
    bhlz_err_t e = bhx_decode_frame(&ra->cfg, ra->buf, &ra->blk);
    if (e) return e;
    if (ra->blk.seq != idx) {
        wipe(ra->buf, sizeof ra->buf);
        return BHLZ_ERR_SEQ;
    }
    ra->cached = idx;
    return BHLZ_OK;
}

bhlz_err_t bhx_ra_read(bhx_ra_t *ra, size_t offset, void *dst, size_t n, size_t *got)
{
    if (!ra || !got || (!dst && n)) return BHLZ_ERR_ARG;
    *got = 0;
    uint8_t *out = dst;
    size_t cap = bhx_payload_cap(&ra->cfg);
    while (n) {
        size_t idx = offset / cap, off = offset % cap;
        if (idx >= ra->frames) {

            bhlz_err_t e = ra_load(ra, ra->frames - 1);
            if (e) return e;
            return (ra->blk.flags & BHX_F_LAST) ? BHLZ_OK : BHLZ_ERR_SIZE;
        }
        bhlz_err_t e = ra_load(ra, idx);
        if (e) return e;
        if (off >= ra->blk.len) break;
        size_t k = ra->blk.len - off;
        if (k > n) k = n;
        memcpy(out, ra->blk.data + off, k);
        out += k;
        offset += k;
        n -= k;
        *got += k;
        if (ra->blk.flags & BHX_F_LAST) break;
    }
    return BHLZ_OK;
}
