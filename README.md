# bhLZ4

Send compressed binary data over text-only links (UART, AT commands, JSON/MQTT) to microcontrollers. Pure C11, no heap, no stdio, no dependencies.

## How it compares with common approaches

| Feature | Intel HEX | Base64 | Base64+LZ4 | bhLZ4 |
|---|---|---|---|---|
| Compression | no | no | yes | yes |
| Integrity check | 8-bit sum per record | none | none | CRC-32, CRC-16 or AEAD hook |
| Resync after lost characters | next record | no | no | next frame |
| Detects missing blocks | no | no | no | yes, 32-bit sequence |
| Random access | by address | by offset | no | yes |
| Decoder work memory | one record | a few bytes | output buffer or up to 64 KB window | 4 to 32 KB window |

The Base64 columns describe plain encodings. Framing and checksums added by an application are not counted.

### Characters sent

| Input | Intel HEX | Base64 | Base64+LZ4 | bhLZ4 |
|---|---|---|---|---|
| JSON sensor log (32,768 B) | 92,173 | 43,692 | 11,528 | 15,860 |
| C source (12,538 B) | 35,281 | 16,720 | 7,872 | 9,880 |
| x86-64 machine code (32,768 B) | 92,173 | 43,692 | 33,252 | 38,740 |
| Random bytes (32,768 B) | 92,173 | 43,692 | 43,864 | 47,580 |

Measured or computed on an x86-64 host. Intel HEX assumes 16 data bytes per record with CRLF. bhLZ4 uses its defaults: 4 KB window, 192-byte frames.

**Trade-off:** bhLZ4 sends more characters than Base64+LZ4. The extra cost pays for framing, checksums, resync and random access.

### Default footprint

| Item | Size |
|---|---|
| Stream reader state | 320 B |
| Decompressor state | 56 B |
| Decompression window | 4,096 B |

State sizes are from a 64-bit host build. Speed and on-target figures have not been measured.

## Wire format

```
 "~b1C" | base64url(192 bytes) = 260 chars
 '~' resync mark, 'C' frame size (A=48 B=96 C=192 D=384)

 0     1       2       4       8                   188    192
 +-----+-------+-------+-------+-------------------+------+
 | ver | flags | len   | seq   | payload 180 bytes | CRC  |
 | u8  | u8    | u16LE | u32LE | zero padded       | 4 B  |
 +-----+-------+-------+-------+-------------------+------+
 AEAD: payload 168 bytes, then a 16-byte tag
 flags: bits 0-1 check type, bit 2 LAST, bit 3 LZ4
```

## MCU receiver

```c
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
```

`rx_feed` returns 0 for more data, `BHLZ_END` when complete, negative on error.

## CLI

```
bhlz4-cli c firmware.bin firmware.bhx
bhlz4-cli d firmware.bhx firmware.bin
```

A prebuilt Linux x86-64 binary is in `dist/`. Build from source for other systems. The CLI and the device must use the same frame size, and the device window must be at least the CLI window.

## Encryption

```c
bhx_chapoly_t box;
bhx_chapoly_init(&box, key);
bhx_cfg_t cfg = { .check = BHX_CHECK_AEAD, .aead = &box.aead, .stream_flags = BHX_F_LZ4 };
memcpy(cfg.salt, salt, 8);
```

Include `bhx_chapoly.h`. Never reuse a key and salt pair for different data.

```
bhlz4-cli c --key key.bin firmware.bin firmware.bhx
bhlz4-cli d --key key.bin --salt <printed salt> firmware.bhx firmware.bin
```

The salt is not stored in the frames; send it to the receiver separately. The ChaCha20-Poly1305 code has not had a security audit.

## SIMD

`-DBHX_SIMD=1` processes base64 in 128-bit vectors using GCC/Clang vector extensions, intended for NEON and Helium targets. Verified on x86-64 only. Cortex-M4/M7/M33 and ESP32-S3 should keep the default SWAR path.

## ESP32-S3 self-test

```
cd examples/esp32_selftest
idf.py set-target esp32s3 flash monitor
```

## Build

- **CMake / STM32Cube:** `add_subdirectory(bhlz4)` then link `bhlz4::bhlz4`.
- **ESP-IDF:** copy to `components/bhlz4`.
- **PlatformIO:** copy to `lib/bhlz4`; set sizes with `build_flags`.
- **Zephyr:** add to `ZEPHYR_EXTRA_MODULES` and set `CONFIG_BHLZ4=y`.
- **Desktop:** `cmake -S . -B build && cmake --build build`

## Limits

Little-endian only. No ESP32-S3 PIE or AES-GCM backend. Not yet tested on MCU hardware.

## License

MIT, see `LICENSE`.
