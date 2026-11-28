/* SNT2 product profile (tests/tools/sender.py): a 16-byte header, then the body.
 *   magic 'SNT2' | set id u16 | product type u16 | declared body length u32 | CRC-32 of body u32
 * Fields that cannot be read yet (fewer than 16 bytes) are -1. */
#ifndef PRODUCT_SNT2_H
#define PRODUCT_SNT2_H
#include <stddef.h>
#include <stdint.h>

#define SNT2_HDR_LEN 16
typedef struct { int64_t magic_ok, type, declared, set, body_crc_ok; } snt2_hdr;

int snt2_header(const uint8_t *, size_t avail, snt2_hdr *);
int snt2_unit(const uint8_t *, size_t n, snt2_hdr *, int64_t *actual);   /* actual = body bytes */
#endif
