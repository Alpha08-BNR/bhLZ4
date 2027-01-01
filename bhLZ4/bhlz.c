#include "bhlz4.h"
#include <string.h>

enum { D_HDR, D_STORED, D_TOKEN, D_LITEXT, D_LIT, D_OFF_LO, D_OFF_HI, D_MATCHEXT, D_PAD, D_ERR };

static inline uint32_t load32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }

static uint8_t *put_len(uint8_t *op, size_t n)
{
    for (; n >= 255; n -= 255) *op++ = 255;
    *op++ = (uint8_t)n;
    return op;
}

static uint8_t *put_seq(uint8_t *op, const uint8_t *lit, size_t nlit, size_t off, size_t mlen)
{
    size_t m = mlen ? mlen - 4 : 0;
    *op++ = (uint8_t)((nlit < 15 ? nlit : 15) << 4 | (m < 15 ? m : 15));
    if (nlit >= 15) op = put_len(op, nlit - 15);
    memcpy(op, lit, nlit);
    op += nlit;
    if (mlen) {
        *op++ = (uint8_t)off;
        *op++ = (uint8_t)(off >> 8);
        if (m >= 15) op = put_len(op, m - 15);
    }
    return op;
}

static size_t lz4_compress(const uint8_t *src, size_t n, uint8_t *dst, uint16_t *tab)
{
    uint8_t *op = dst;
    size_t anchor = 0, ip = 0;
    memset(tab, 0, sizeof *tab << BHLZ_HASH_LOG);
    while (n >= 13 && ip <= n - 12) {
        uint32_t seq = load32(src + ip);
        uint32_t h = (seq * 2654435761u) >> (32 - BHLZ_HASH_LOG);
        size_t ref = tab[h];
        tab[h] = (uint16_t)ip;
        if (ref >= ip || load32(src + ref) != seq) { ip++; continue; }
        size_t len = 4, max = n - 5 - ip;
        while (len + 4 <= max && load32(src + ref + len) == load32(src + ip + len)) len += 4;
        while (len < max && src[ref + len] == src[ip + len]) len++;
        op = put_seq(op, src + anchor, ip - anchor, ip - ref, len);
        ip += len;
        anchor = ip;
    }
    op = put_seq(op, src + anchor, n - anchor, 0, 0);
    return (size_t)(op - dst);
}

static bhlz_err_t flush_segment(bhlz_enc_t *e)
{
    if (!e->fill) return BHLZ_OK;
    uint8_t *raw = e->work;
    uint8_t *comp = raw + BHLZ_WINDOW_SIZE;
    uint16_t *tab = (uint16_t *)(void *)(comp + BHLZ_BOUND(BHLZ_WINDOW_SIZE));
    size_t raw_len = e->fill, comp_len = lz4_compress(raw, raw_len, comp, tab);
    const uint8_t *data = comp;
    if (comp_len >= raw_len) { comp_len = raw_len; data = raw; }

    const uint8_t hdr[4] = { (uint8_t)raw_len, (uint8_t)(raw_len >> 8),
                             (uint8_t)comp_len, (uint8_t)(comp_len >> 8) };
    static const uint8_t zero[3];
    bhlz_err_t r = bhx_write(e->writer, hdr, sizeof hdr);
    if (!r) r = bhx_write(e->writer, data, comp_len);
    if (!r) r = bhx_write(e->writer, zero, (0u - comp_len) & 3u);
    e->fill = 0;
    return r;
}

bhlz_err_t bhlz_enc_init(bhlz_enc_t *e, bhx_writer_t *w, void *work, size_t work_len)
{
    if (!e || !w || !work || w->cfg.stream_flags != BHX_F_LZ4) return BHLZ_ERR_ARG;
    if ((uintptr_t)work & 3u) return BHLZ_ERR_ALIGN;
    if (work_len < BHLZ_ENC_WORK_SIZE) return BHLZ_ERR_SIZE;
    e->writer = w;
    e->work = work;
    e->fill = 0;
    return BHLZ_OK;
}

bhlz_err_t bhlz_compress(bhlz_enc_t *e, const void *data, size_t len)
{
    if (!e || (!data && len)) return BHLZ_ERR_ARG;
    const uint8_t *p = data;
    while (len) {
        size_t n = BHLZ_WINDOW_SIZE - e->fill;
        if (n > len) n = len;
        memcpy(e->work + e->fill, p, n);
        e->fill += n;
        p += n;
        len -= n;
        if (e->fill == BHLZ_WINDOW_SIZE) {
            bhlz_err_t r = flush_segment(e);
            if (r) return r;
        }
    }
    return BHLZ_OK;
}

bhlz_err_t bhlz_enc_finish(bhlz_enc_t *e)
{
    if (!e) return BHLZ_ERR_ARG;
    bhlz_err_t r = flush_segment(e);
    return r ? r : bhx_finish(e->writer);
}

bhlz_err_t bhlz_dec_init(bhlz_dec_t *d, void *window, size_t window_len,
                         bhlz_out_t out, void *user)
{
    if (!d || !window || !window_len || !out) return BHLZ_ERR_ARG;
    memset(d, 0, sizeof *d);
    d->window = window;
    d->window_len = window_len;
    d->out = out;
    d->user = user;
    return BHLZ_OK;
}

static bhlz_err_t fail(bhlz_dec_t *d, bhlz_err_t e)
{
    d->state = D_ERR;
    return e;
}

static bhlz_err_t end_segment(bhlz_dec_t *d)
{
    if (d->raw_pos != d->raw_len) return fail(d, BHLZ_ERR_FORMAT);
    if (d->out(d->user, d->window, d->raw_len)) return fail(d, BHLZ_ERR_IO);
    d->lit_len = (0u - d->comp_len) & 3u;
    d->state = d->lit_len ? D_PAD : D_HDR;
    return BHLZ_OK;
}

static bhlz_err_t after_literals(bhlz_dec_t *d)
{
    if (d->comp_pos == d->comp_len) return end_segment(d);
    d->state = D_OFF_LO;
    return BHLZ_OK;
}

static bhlz_err_t copy_match(bhlz_dec_t *d)
{
    size_t len = (size_t)d->match_len + 4;
    if (!d->offset || d->offset > d->raw_pos || len > (size_t)(d->raw_len - d->raw_pos) ||
        d->comp_pos == d->comp_len)
        return fail(d, BHLZ_ERR_FORMAT);
    uint8_t *to = d->window + d->raw_pos;
    const uint8_t *from = to - d->offset;
    for (size_t i = 0; i < len; i++) to[i] = from[i];
    d->raw_pos = (uint16_t)(d->raw_pos + len);
    d->state = D_TOKEN;
    return BHLZ_OK;
}

static bhlz_err_t start_segment(bhlz_dec_t *d)
{
    d->raw_len = (uint16_t)(d->hdr[0] | d->hdr[1] << 8);
    d->comp_len = (uint16_t)(d->hdr[2] | d->hdr[3] << 8);
    d->raw_pos = d->comp_pos = 0;
    d->hdr_fill = 0;
    if (!d->raw_len || !d->comp_len || d->comp_len > d->raw_len) return fail(d, BHLZ_ERR_FORMAT);
    if (d->raw_len > d->window_len) return fail(d, BHLZ_ERR_SIZE);
    d->state = d->comp_len == d->raw_len ? D_STORED : D_TOKEN;
    return BHLZ_OK;
}

bhlz_err_t bhlz_decompress(bhlz_dec_t *d, const void *data, size_t len)
{
    if (!d || (!data && len)) return BHLZ_ERR_ARG;
    const uint8_t *p = data, *end = p + len;
    bhlz_err_t r = BHLZ_OK;
    if (d->state == D_ERR) return BHLZ_ERR_STATE;

    while (p < end && !r) {
        if (d->state == D_STORED || d->state == D_LIT) {
            size_t want = d->state == D_STORED ? (size_t)(d->raw_len - d->raw_pos) : d->lit_len;
            size_t n = (size_t)(end - p);
            if (n > want) n = want;
            memcpy(d->window + d->raw_pos, p, n);
            p += n;
            d->raw_pos = (uint16_t)(d->raw_pos + n);
            d->comp_pos = (uint16_t)(d->comp_pos + n);
            if (d->state == D_STORED) {
                if (d->raw_pos == d->raw_len) r = end_segment(d);
            } else {
                d->lit_len -= (uint32_t)n;
                if (!d->lit_len) r = after_literals(d);
            }
            continue;
        }

        uint8_t b = *p++;
        if (d->state == D_HDR) {
            d->hdr[d->hdr_fill++] = b;
            if (d->hdr_fill == 4) r = start_segment(d);
            continue;
        }
        if (d->state == D_PAD) {
            if (b) return fail(d, BHLZ_ERR_FORMAT);
            if (!--d->lit_len) d->state = D_HDR;
            continue;
        }

        if (d->comp_pos == d->comp_len) return fail(d, BHLZ_ERR_FORMAT);
        d->comp_pos++;
        switch (d->state) {
        case D_TOKEN:
            d->lit_len = b >> 4;
            d->match_len = b & 15u;
            if (d->lit_len == 15) { d->state = D_LITEXT; continue; }
            break;
        case D_LITEXT:
            d->lit_len += b;
            if (d->lit_len > d->raw_len) return fail(d, BHLZ_ERR_FORMAT);
            if (b == 255) continue;
            break;
        case D_OFF_LO:
            d->offset = b;
            d->state = D_OFF_HI;
            continue;
        case D_OFF_HI:
            d->offset = (uint16_t)(d->offset | b << 8);
            if (d->match_len == 15) d->state = D_MATCHEXT;
            else r = copy_match(d);
            continue;
        default:
            d->match_len += b;
            if (d->match_len > d->raw_len) return fail(d, BHLZ_ERR_FORMAT);
            if (b != 255) r = copy_match(d);
            continue;
        }

        if (d->lit_len > (uint32_t)(d->raw_len - d->raw_pos) ||
            d->lit_len > (uint32_t)(d->comp_len - d->comp_pos))
            return fail(d, BHLZ_ERR_FORMAT);
        if (d->lit_len) d->state = D_LIT;
        else r = after_literals(d);
    }
    return r;
}

bhlz_err_t bhlz_dec_finish(const bhlz_dec_t *d)
{
    if (!d) return BHLZ_ERR_ARG;
    return d->state == D_HDR && !d->hdr_fill ? BHLZ_OK : BHLZ_ERR_SIZE;
}

typedef struct {
    uint8_t *dst;
    size_t skip, n, got;
} range_t;

static int copy_range(void *user, const uint8_t *data, size_t len)
{
    range_t *g = user;
    size_t n = len - g->skip;
    if (n > g->n) n = g->n;
    memcpy(g->dst + g->got, data + g->skip, n);
    g->got += n;
    g->n -= n;
    g->skip = 0;
    return 0;
}

bhlz_err_t bhlz_read_at(bhx_ra_t *ra, void *window, size_t window_len,
                        size_t offset, void *dst, size_t n, size_t *got)
{
    if (!ra || !got || (!dst && n) || ra->cfg.stream_flags != BHX_F_LZ4) return BHLZ_ERR_ARG;
    *got = 0;
    range_t g = { dst, offset, n, 0 };
    bhlz_dec_t d;
    bhlz_err_t r = bhlz_dec_init(&d, window, window_len, copy_range, &g);
    size_t pos = 0;

    while (!r && g.n) {
        uint8_t buf[64];
        size_t k;
        r = bhx_ra_read(ra, pos, buf, 4, &k);
        if (r || !k) break;
        if (k != 4) return BHLZ_ERR_FORMAT;
        size_t raw_len = (size_t)(buf[0] | buf[1] << 8);
        size_t comp_len = (size_t)(buf[2] | buf[3] << 8);
        if (!raw_len || !comp_len || comp_len > raw_len) return BHLZ_ERR_FORMAT;
        size_t total = 4 + ((comp_len + 3) & ~(size_t)3);

        if (g.skip >= raw_len) {
            g.skip -= raw_len;
        } else {
            for (size_t done = 0; !r && done < total; done += k) {
                size_t want = total - done < sizeof buf ? total - done : sizeof buf;
                r = bhx_ra_read(ra, pos + done, buf, want, &k);
                if (!r && k != want) r = BHLZ_ERR_SIZE;
                if (!r) r = bhlz_decompress(&d, buf, k);
            }
        }
        pos += total;
    }
    *got = g.got;
    return r;
}
