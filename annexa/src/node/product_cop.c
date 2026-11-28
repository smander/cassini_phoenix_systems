#include "node/product_cop.h"
#include <string.h>
#include "plat/plat.h"
#include "util/hash.h"

#define CHUNK (1 << 16)
static uint8_t chunk[CHUNK];

/* parse the header; returns the header length, or 0 if the bytes hold no complete header */
static size_t header(const uint8_t *u, size_t n, prod_fields *f) {
    if (n < 5) return 0;
    size_t nl = u[4], hl = 5 + nl + 8;
    if (n < hl) return 0;
    memcpy(f->name, u + 5, nl);
    f->name[nl] = 0;
    uint64_t cl = 0;
    for (int i = 0; i < 8; i++) cl = cl << 8 | u[5 + nl + i];
    f->content_len = cl > (uint64_t)INT64_MAX ? -1 : (int64_t)cl;
    return nl ? hl : 0;
}

static void init(prod_fields *f, int strict, int is_product) {
    memset(f, 0, sizeof *f);
    f->product = is_product ? 1 : (strict ? 0 : -1);
    f->envelope_ok = is_product ? 0 : (strict ? 0 : -1);
    f->known = f->size_ok = f->md5_ok = -1;
    f->content_len = -1;
}

static void decide(prod_fields *f, const catalogue *c, const char *md5) {
    f->envelope_ok = f->content_len == f->present;
    const cat_entry *e = catalogue_find(c, f->name);
    f->known = e != NULL;
    if (!e) return;
    f->size_ok = f->envelope_ok && f->present == e->size;
    f->md5_ok = md5 && !strcmp(md5, e->md5);
}

int product_check_buf(const uint8_t *u, size_t n, const catalogue *c, int strict, prod_fields *f) {
    init(f, strict, n >= 4 && !memcmp(u, "CPR1", 4));
    if (f->product != 1) return 0;
    size_t hl = header(u, n, f);
    if (!hl) return 0;                       /* envelope_ok stays 0 */
    f->present = (int64_t)(n - hl);
    char md5[33];
    md5_hex(u + hl, n - hl, md5);
    decide(f, c, md5);
    return 0;
}

int product_check_file(const char *path, const catalogue *c, int strict, prod_fields *f) {
    size_t n = 0;
    int64_t size = plat_file_size(path);
    if (size < 0 || plat_read_chunk(path, 0, chunk, 4 + 1 + 255 + 8, &n)) return -1;
    init(f, strict, n >= 4 && !memcmp(chunk, "CPR1", 4));
    if (f->product != 1) return 0;
    size_t hl = header(chunk, n, f);
    if (!hl) return 0;
    f->present = size - (int64_t)hl;
    md5_ctx m;
    md5_init(&m);
    for (uint64_t off = hl;; off += n) {
        if (plat_read_chunk(path, off, chunk, CHUNK, &n)) return -1;
        if (!n) break;
        md5_update(&m, chunk, n);
    }
    uint8_t d[16];
    char md5[33];
    md5_final(&m, d);
    for (int i = 0; i < 16; i++) {
        static const char hx[] = "0123456789abcdef";
        md5[2 * i] = hx[d[i] >> 4];
        md5[2 * i + 1] = hx[d[i] & 15];
    }
    md5[32] = 0;
    decide(f, c, md5);
    return 0;
}

void product_name(const uint8_t *u, size_t n, char name[256]) {
    prod_fields f;
    name[0] = 0;
    if (n < 4 || memcmp(u, "CPR1", 4) || !header(u, n, &f)) return;
    memcpy(name, f.name, sizeof f.name);
}

int file_equals(const char *path, const uint8_t *b, size_t len) {
    int64_t size = plat_file_size(path);
    if (size < 0) return -1;
    if ((uint64_t)size != len) return 0;
    size_t n = 0;
    for (uint64_t off = 0; off < len; off += n) {
        if (plat_read_chunk(path, off, chunk, CHUNK, &n) || !n) return -1;
        if (memcmp(chunk, b + off, n)) return 0;
    }
    return 1;
}
