/* Checksums and digests, no library: CRC-32C (BPv7 CRC type 2), CRC-16/X.25 (BPv7
 * CRC type 1), CRC-32 with the zlib polynomial (SNT2 product body), SHA-256
 * (constraint package hashes). */
#ifndef HASH_H
#define HASH_H
#include <stddef.h>
#include <stdint.h>

uint32_t crc32c(const void *p, size_t n);
uint16_t crc16_x25(const void *p, size_t n);
uint32_t crc32_zlib(const void *p, size_t n);

/* Incremental CRC-32 (zlib): start with crc = 0, feed chunks, the result is final. */
uint32_t crc32_zlib_update(uint32_t crc, const void *p, size_t n);

typedef struct { uint32_t h[8]; uint64_t len; uint8_t buf[64]; size_t fill; } sha256_ctx;
void sha256_init(sha256_ctx *);
void sha256_update(sha256_ctx *, const void *, size_t);
void sha256_final(sha256_ctx *, uint8_t out[32]);
void sha256_hex(const void *p, size_t n, char out[65]);

/* MD5 (RFC 1321): the checksum the Copernicus Data Space Ecosystem publishes per product */
typedef struct { uint32_t s[4]; uint64_t len; uint8_t buf[64]; size_t fill; } md5_ctx;
void md5_init(md5_ctx *);
void md5_update(md5_ctx *, const void *, size_t);
void md5_final(md5_ctx *, uint8_t out[16]);
void md5_hex(const void *p, size_t n, char out[33]);
#endif
