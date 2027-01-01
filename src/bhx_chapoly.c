#include "bhx_chapoly.h"
#include <string.h>

static uint32_t le32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static void put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static void wipe(void *p, size_t n)
{
    volatile uint8_t *v = p;
    while (n--) *v++ = 0;
}

#define ROTL(x, n) (((x) << (n)) | ((x) >> (32 - (n))))
#define QR(a, b, c, d)                      \
    do {                                    \
        x[a] += x[b]; x[d] = ROTL(x[d] ^ x[a], 16); \
        x[c] += x[d]; x[b] = ROTL(x[b] ^ x[c], 12); \
        x[a] += x[b]; x[d] = ROTL(x[d] ^ x[a], 8);  \
        x[c] += x[d]; x[b] = ROTL(x[b] ^ x[c], 7);  \
    } while (0)

static void chacha_block(const uint8_t key[32], uint32_t counter,
                         const uint8_t nonce[12], uint8_t out[64])
{
    uint32_t s[16] = { 0x61707865u, 0x3320646eu, 0x79622d32u, 0x6b206574u };
    uint32_t x[16];
    for (int i = 0; i < 8; i++) s[4 + i] = le32(key + 4 * i);
    s[12] = counter;
    for (int i = 0; i < 3; i++) s[13 + i] = le32(nonce + 4 * i);
    memcpy(x, s, sizeof x);
    for (int i = 0; i < 10; i++) {
        QR(0, 4, 8, 12); QR(1, 5, 9, 13); QR(2, 6, 10, 14); QR(3, 7, 11, 15);
        QR(0, 5, 10, 15); QR(1, 6, 11, 12); QR(2, 7, 8, 13); QR(3, 4, 9, 14);
    }
    for (int i = 0; i < 16; i++) put32(out + 4 * i, x[i] + s[i]);
    wipe(s, sizeof s);
    wipe(x, sizeof x);
}

static void chacha_xor(const uint8_t key[32], const uint8_t nonce[12], uint8_t *data, size_t len)
{
    uint8_t ks[64];
    for (uint32_t counter = 1; len; counter++) {
        size_t n = len < 64 ? len : 64;
        chacha_block(key, counter, nonce, ks);
        for (size_t i = 0; i < n; i++) data[i] ^= ks[i];
        data += n;
        len -= n;
    }
    wipe(ks, sizeof ks);
}

typedef struct {
    uint32_t r[5], h[5], pad[4];
} poly_t;

static void poly_block(poly_t *p, const uint8_t m[16])
{
    const uint32_t *r = p->r;
    uint32_t *h = p->h;
    uint64_t d[5];
    h[0] += le32(m) & 0x3ffffffu;
    h[1] += (le32(m + 3) >> 2) & 0x3ffffffu;
    h[2] += (le32(m + 6) >> 4) & 0x3ffffffu;
    h[3] += (le32(m + 9) >> 6) & 0x3ffffffu;
    h[4] += (le32(m + 12) >> 8) | (1u << 24);

    for (int i = 0; i < 5; i++) {
        d[i] = 0;
        for (int j = 0; j < 5; j++) {
            uint32_t k = j <= i ? r[i - j] : r[5 + i - j] * 5u;
            d[i] += (uint64_t)h[j] * k;
        }
    }
    uint64_t carry = 0;
    for (int i = 0; i < 5; i++) {
        d[i] += carry;
        carry = d[i] >> 26;
        h[i] = (uint32_t)d[i] & 0x3ffffffu;
    }
    h[0] += (uint32_t)carry * 5u;
    h[1] += h[0] >> 26;
    h[0] &= 0x3ffffffu;
}

static void poly_padded(poly_t *p, const uint8_t *m, size_t len)
{
    for (; len >= 16; m += 16, len -= 16) poly_block(p, m);
    if (len) {
        uint8_t last[16] = { 0 };
        memcpy(last, m, len);
        poly_block(p, last);
    }
}

static void poly_finish(poly_t *p, uint8_t tag[16])
{
    uint32_t *h = p->h, g[5], c = 0;
    for (int i = 1; i < 5; i++) {
        h[i] += c;
        c = h[i] >> 26;
        h[i] &= 0x3ffffffu;
    }
    h[0] += c * 5u;
    h[1] += h[0] >> 26;
    h[0] &= 0x3ffffffu;

    c = 5;
    for (int i = 0; i < 5; i++) {
        g[i] = h[i] + c;
        c = g[i] >> 26;
        g[i] &= 0x3ffffffu;
    }
    uint32_t mask = 0u - c;
    for (int i = 0; i < 5; i++) h[i] = (h[i] & ~mask) | (g[i] & mask);

    uint32_t w[4] = { h[0] | h[1] << 26, h[1] >> 6 | h[2] << 20,
                      h[2] >> 12 | h[3] << 14, h[3] >> 18 | h[4] << 8 };
    uint64_t f = 0;
    for (int i = 0; i < 4; i++) {
        f = (f >> 32) + w[i] + p->pad[i];
        put32(tag + 4 * i, (uint32_t)f);
    }
}

static void compute_tag(const uint8_t key[32], const uint8_t nonce[12],
                        const uint8_t *aad, size_t aad_len,
                        const uint8_t *data, size_t len, uint8_t tag[16])
{
    uint8_t otk[64], lens[16] = { 0 };
    poly_t p = { { 0 }, { 0 }, { 0 } };
    chacha_block(key, 0, nonce, otk);
    p.r[0] = le32(otk) & 0x3ffffffu;
    p.r[1] = (le32(otk + 3) >> 2) & 0x3ffff03u;
    p.r[2] = (le32(otk + 6) >> 4) & 0x3ffc0ffu;
    p.r[3] = (le32(otk + 9) >> 6) & 0x3f03fffu;
    p.r[4] = (le32(otk + 12) >> 8) & 0x00fffffu;
    for (int i = 0; i < 4; i++) p.pad[i] = le32(otk + 16 + 4 * i);

    poly_padded(&p, aad, aad_len);
    poly_padded(&p, data, len);
    put32(lens, (uint32_t)aad_len);
    put32(lens + 8, (uint32_t)len);
    poly_block(&p, lens);
    poly_finish(&p, tag);
    wipe(otk, sizeof otk);
    wipe(&p, sizeof p);
}

static int seal(void *ctx, const uint8_t nonce[12], const uint8_t *aad, size_t aad_len,
                uint8_t *data, size_t len, uint8_t tag[16])
{
    const bhx_chapoly_t *c = ctx;
    chacha_xor(c->key, nonce, data, len);
    compute_tag(c->key, nonce, aad, aad_len, data, len, tag);
    return 0;
}

static int open_box(void *ctx, const uint8_t nonce[12], const uint8_t *aad, size_t aad_len,
                    uint8_t *data, size_t len, const uint8_t tag[16])
{
    const bhx_chapoly_t *c = ctx;
    uint8_t want[16], diff = 0;
    compute_tag(c->key, nonce, aad, aad_len, data, len, want);
    for (int i = 0; i < 16; i++) diff |= (uint8_t)(want[i] ^ tag[i]);
    wipe(want, sizeof want);
    if (diff) return -1;
    chacha_xor(c->key, nonce, data, len);
    return 0;
}

void bhx_chapoly_init(bhx_chapoly_t *c, const uint8_t key[32])
{
    memcpy(c->key, key, 32);
    c->aead.ctx = c;
    c->aead.seal = seal;
    c->aead.open = open_box;
}
