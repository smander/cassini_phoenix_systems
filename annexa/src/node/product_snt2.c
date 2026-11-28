#include "node/product_snt2.h"
#include <string.h>
#include "util/hash.h"

static uint32_t be32(const uint8_t *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }

int snt2_header(const uint8_t *p, size_t avail, snt2_hdr *h) {
    h->magic_ok = h->type = h->declared = h->set = h->body_crc_ok = -1;
    if (avail < SNT2_HDR_LEN) return 0;
    if (!memcmp(p, "CPR1", 4)) return 0;   /* a Copernicus product envelope, not an SNT2 header */
    h->magic_ok = !memcmp(p, "SNT2", 4);
    h->set = p[4] << 8 | p[5];
    h->type = p[6] << 8 | p[7];
    h->declared = be32(p + 8);
    return 0;
}

int snt2_unit(const uint8_t *p, size_t n, snt2_hdr *h, int64_t *actual) {
    snt2_header(p, n, h);
    *actual = n >= SNT2_HDR_LEN ? (int64_t)(n - SNT2_HDR_LEN) : -1;
    if (n < SNT2_HDR_LEN) return 0;
    size_t body = n - SNT2_HDR_LEN, d = (size_t)h->declared < body ? (size_t)h->declared : body;
    h->body_crc_ok = crc32_zlib(p + SNT2_HDR_LEN, d) == be32(p + 12);
    return 0;
}
