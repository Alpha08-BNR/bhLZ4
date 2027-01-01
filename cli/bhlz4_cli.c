#ifdef _WIN32
#define _CRT_RAND_S
#include <stdlib.h>
#endif
#include "bhx_chapoly.h"
#include <stdio.h>
#include <string.h>

static bhx_writer_t writer;
static bhx_reader_t reader;
static bhlz_enc_t enc;
static bhlz_dec_t dec;
static _Alignas(4) uint8_t work[BHLZ_ENC_WORK_SIZE];
static uint8_t window[BHLZ_DEC_WORK_SIZE];
static char io[4096];

static int to_file(void *user, const char *p, size_t n) { return fwrite(p, 1, n, user) != n; }
static int data_out(void *user, const uint8_t *p, size_t n) { return fwrite(p, 1, n, user) != n; }

static int pack(FILE *in, FILE *out, const bhx_cfg_t *cfg)
{
    int raw = !cfg->stream_flags;
    int e = bhx_writer_init(&writer, cfg, to_file, out);
    if (!e && !raw) e = bhlz_enc_init(&enc, &writer, work, sizeof work);
    for (size_t n; !e && (n = fread(io, 1, sizeof io, in)) > 0;)
        e = raw ? bhx_write(&writer, io, n) : bhlz_compress(&enc, io, n);
    if (!e && ferror(in)) e = BHLZ_ERR_IO;
    if (!e) e = raw ? bhx_finish(&writer) : bhlz_enc_finish(&enc);
    return e;
}

static int unpack(FILE *in, FILE *out, const bhx_cfg_t *cfg)
{
    int raw = !cfg->stream_flags;
    int e = bhx_reader_init(&reader, cfg);
    if (!e) e = bhlz_dec_init(&dec, window, sizeof window, data_out, out);
    if (e) return e;
    for (size_t n; (n = fread(io, 1, sizeof io, in)) > 0;) {
        const char *p = io;
        for (size_t used; n; p += used, n -= used) {
            bhx_block_t b;
            e = bhx_reader_feed(&reader, p, n, &used, &b);
            if (e < 0) return e;
            if (e != BHLZ_FRAME) continue;
            e = raw ? (data_out(out, b.data, b.len) ? BHLZ_ERR_IO : BHLZ_OK)
                    : bhlz_decompress(&dec, b.data, b.len);
            if (e) return e;
            if (b.flags & BHX_F_LAST) return raw ? BHLZ_OK : bhlz_dec_finish(&dec);
        }
    }
    return BHLZ_ERR_SIZE;
}

static bhx_chapoly_t chapoly;

static int random_bytes(uint8_t *p, size_t n)
{
#ifdef _WIN32
    for (size_t i = 0; i < n; i++) {
        unsigned int v;
        if (rand_s(&v)) return 1;
        p[i] = (uint8_t)v;
    }
    return 0;
#else
    FILE *f = fopen("/dev/urandom", "rb");
    if (!f) return 1;
    int bad = fread(p, 1, n, f) != n;
    fclose(f);
    return bad;
#endif
}

static int load_key(const char *path, bhx_cfg_t *cfg)
{
    uint8_t key[33];
    FILE *f = fopen(path, "rb");
    if (!f) return 1;
    size_t n = fread(key, 1, sizeof key, f);
    fclose(f);
    if (n != 32) return 1;
    bhx_chapoly_init(&chapoly, key);
    cfg->check = BHX_CHECK_AEAD;
    cfg->aead = &chapoly.aead;
    return 0;
}

static int parse_salt(const char *s, uint8_t salt[8])
{
    if (strlen(s) != 16 || strspn(s, "0123456789abcdefABCDEF") != 16) return 1;
    for (int i = 0; i < 8; i++) {
        unsigned int v;
        if (sscanf(s + 2 * i, "%2x", &v) != 1) return 1;
        salt[i] = (uint8_t)v;
    }
    return 0;
}

static int usage(void)
{
    fprintf(stderr,
            "usage: bhlz4-cli c|d [--raw] [--crc16] [--pad] [--key FILE [--salt HEX]] <input> <output>\n"
            "  --key 32-byte key file for ChaCha20-Poly1305\n"
            "  --salt 16 hex digits, decompress only (c prints a new random salt)\n"
            "  c  compress file to bhx text    d  decompress bhx text to file\n"
            "  --raw no compression   --crc16 CRC-16 instead of CRC-32   --pad fixed stride\n"
            "built with BHX_FRAME_BIN=%d BHLZ_WINDOW_SIZE=%d (must match the device)\n",
            BHX_FRAME_BIN, BHLZ_WINDOW_SIZE);
    return 2;
}

int main(int argc, char **argv)
{
    bhx_cfg_t cfg = { .check = BHX_CHECK_CRC32, .stream_flags = BHX_F_LZ4 };
    if (argc < 4 || (strcmp(argv[1], "c") && strcmp(argv[1], "d"))) return usage();
    const char *key = 0, *salt = 0;
    for (int i = 2; i < argc - 2; i++) {
        if (!strcmp(argv[i], "--raw")) cfg.stream_flags = 0;
        else if (!strcmp(argv[i], "--crc16")) cfg.check = BHX_CHECK_CRC16;
        else if (!strcmp(argv[i], "--pad")) cfg.pad_to_stride = 1;
        else if (!strcmp(argv[i], "--key") && i + 1 < argc - 2) key = argv[++i];
        else if (!strcmp(argv[i], "--salt") && i + 1 < argc - 2) salt = argv[++i];
        else return usage();
    }
    int packing = argv[1][0] == 'c';
    if (key) {
        if (load_key(key, &cfg)) {
            fprintf(stderr, "bhlz4-cli: key file must be exactly 32 bytes\n");
            return 1;
        }
        if (packing) {
            if (salt || random_bytes(cfg.salt, 8)) return usage();
            fprintf(stderr, "salt=");
            for (int i = 0; i < 8; i++) fprintf(stderr, "%02x", (unsigned)cfg.salt[i]);
            fprintf(stderr, "\n");
        } else if (!salt || parse_salt(salt, cfg.salt)) {
            return usage();
        }
    } else if (salt) {
        return usage();
    }
    const char *src = argv[argc - 2], *dst = argv[argc - 1];
    if (!strcmp(src, dst)) return usage();
    FILE *in = fopen(src, "rb");
    if (!in) { perror(src); return 1; }
    FILE *out = fopen(dst, "wb");
    if (!out) { perror(dst); fclose(in); return 1; }
    int e = packing ? pack(in, out, &cfg) : unpack(in, out, &cfg);
    fclose(in);
    if (fclose(out) && !e) e = BHLZ_ERR_IO;
    if (e) {
        remove(dst);
        fprintf(stderr, "bhlz4-cli: error %d\n", e);
        return 1;
    }
    return 0;
}
