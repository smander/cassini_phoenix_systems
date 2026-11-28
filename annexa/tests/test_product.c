/* The Copernicus product profile: envelope "CPR1" | name_len | name | content_len | content,
 * checked against the uplinked catalogue (size and MD5 of the content, as CDSE publishes). */
#include "t.h"
#include <stdint.h>
#include <stdlib.h>
#include "node/product_cop.h"
#include "util/hash.h"
#include "plat/plat.h"
#include "node/trace.h"
#include "node/store.h"
#include "node/product_snt2.h"

static arena A;
static char why[256];

/* envelope + content into out; returns the length */
static size_t wrap(uint8_t *out, const char *name, int64_t declared, const uint8_t *content, size_t n) {
    size_t k = 0, nl = strlen(name);
    memcpy(out, "CPR1", 4);
    k = 4;
    out[k++] = (uint8_t)nl;
    memcpy(out + k, name, nl);
    k += nl;
    for (int i = 7; i >= 0; i--) out[k++] = (uint8_t)((uint64_t)declared >> (8 * i));
    if (n) memcpy(out + k, content, n);   /* an empty product passes NULL */
    return k + n;
}

static uint8_t content[1 << 17], unit[(1 << 17) + 512];

static catalogue *cat_for(const char *name, int64_t size, const char *md5) {
    char text[1024];
    snprintf(text, sizeof text, "{\"products\": [{\"name\": \"%s\", \"id\": \"x\", \"size\": %lld, \"md5\": \"%s\"}]}", name,
             (long long)size, md5);
    catalogue *c = catalogue_load(&A, text, strlen(text), why, sizeof why);
    if (!c) fprintf(stderr, "%s\n", why);
    return c;
}

static const char *NAME = "S2B_MSIL2A_20261101T091019_N0511_R050_T35UQR_20261101T120000.SAFE.zip";

TEST(test_good_product) {
    for (size_t i = 0; i < sizeof content; i++) content[i] = (uint8_t)(i * 31 + 7);
    char md5[33];
    md5_hex(content, sizeof content, md5);
    catalogue *c = cat_for(NAME, sizeof content, md5);
    size_t n = wrap(unit, NAME, sizeof content, content, sizeof content);
    prod_fields f;
    CHECK_EQ_INT(product_check_buf(unit, n, c, 1, &f), 0);
    CHECK_EQ_INT(f.product, 1);
    CHECK_EQ_INT(f.envelope_ok, 1);
    CHECK_EQ_INT(f.known, 1);
    CHECK_EQ_INT(f.size_ok, 1);
    CHECK_EQ_INT(f.md5_ok, 1);
    CHECK_EQ_STR(f.name, NAME);
    /* one byte changed in transit */
    unit[n - 100] ^= 1;
    product_check_buf(unit, n, c, 1, &f);
    CHECK_EQ_INT(f.md5_ok, 0);
    CHECK_EQ_INT(f.size_ok, 1);
    /* a product the catalogue does not list */
    catalogue *other = cat_for("other.zip", 10, md5);
    product_check_buf(unit, n, other, 1, &f);
    CHECK_EQ_INT(f.known, 0);
    CHECK_EQ_INT(f.size_ok, -1);
    CHECK_EQ_INT(f.md5_ok, -1);
}

TEST(test_size_and_md5_independent) {
    char md5[33];
    md5_hex(content, sizeof content, md5);
    size_t n = wrap(unit, NAME, sizeof content, content, sizeof content);
    prod_fields f;
    product_check_buf(unit, n, cat_for(NAME, sizeof content + 1, md5), 1, &f);   /* right MD5, wrong size */
    CHECK_EQ_INT(f.size_ok, 0);
    CHECK_EQ_INT(f.md5_ok, 1);
    product_check_buf(unit, n, cat_for(NAME, sizeof content, "0123456789abcdef0123456789abcdef"), 1, &f);
    CHECK_EQ_INT(f.size_ok, 1);
    CHECK_EQ_INT(f.md5_ok, 0);
}

TEST(test_envelope_lies) {
    char md5[33];
    md5_hex(content, 1000, md5);
    catalogue *c = cat_for(NAME, 1000, md5);
    prod_fields f;
    size_t n = wrap(unit, NAME, 1001, content, 1000);      /* declares one byte more */
    product_check_buf(unit, n, c, 1, &f);
    CHECK_EQ_INT(f.envelope_ok, 0);
    CHECK_EQ_INT(f.size_ok, 0);
    n = wrap(unit, NAME, 999, content, 1000);              /* declares one byte less */
    product_check_buf(unit, n, c, 1, &f);
    CHECK_EQ_INT(f.envelope_ok, 0);
    n = wrap(unit, "", 1000, content, 1000);               /* no name */
    product_check_buf(unit, n, c, 1, &f);
    CHECK_EQ_INT(f.envelope_ok, 0);
    product_check_buf(unit, 7, c, 1, &f);                  /* cut inside the header */
    CHECK_EQ_INT(f.envelope_ok, 0);
    CHECK(!(f.envelope_ok == 1 && f.known == 1 && f.size_ok == 1 && f.md5_ok == 1));
    memcpy(unit, "SNT2", 4);                               /* not a product */
    product_check_buf(unit, n, c, 1, &f);
    CHECK_EQ_INT(f.product, 0);                            /* strict: the dish expects products */
    product_check_buf(unit, n, c, 0, &f);
    CHECK_EQ_INT(f.product, -1);                           /* auto: some other profile's unit */
    CHECK_EQ_INT(f.md5_ok, -1);
}

TEST(test_streaming_large_product) {
    const char *p = "build/tmp/product_8mib.bin";
    size_t big = 8u << 20;
    uint8_t *b = malloc(big + 512);
    for (size_t i = 0; i < big; i++) b[512 + i] = (uint8_t)(i * 2654435761u >> 24);
    char md5[33];
    md5_hex(b + 512, big, md5);
    catalogue *c = cat_for(NAME, (int64_t)big, md5);
    size_t hl = 4 + 1 + strlen(NAME) + 8;
    uint8_t hdr[512];
    wrap(hdr, NAME, (int64_t)big, NULL, 0);
    memcpy(b + 512 - hl, hdr, hl);
    CHECK_EQ_INT(plat_write(p, b + 512 - hl, hl + big), 0);
    prod_fields f;
    CHECK_EQ_INT(product_check_file(p, c, 1, &f), 0);
    CHECK_EQ_INT(f.envelope_ok, 1);
    CHECK_EQ_INT(f.size_ok, 1);
    CHECK_EQ_INT(f.md5_ok, 1);
    b[512 + big / 2] ^= 0x80;                              /* a flip in the middle */
    plat_write(p, b + 512 - hl, hl + big);
    product_check_file(p, c, 1, &f);
    CHECK_EQ_INT(f.md5_ok, 0);
    CHECK_EQ_INT(file_equals(p, b + 512 - hl, hl + big), 1);
    b[512] ^= 1;
    CHECK_EQ_INT(file_equals(p, b + 512 - hl, hl + big), 0);
    CHECK_EQ_INT(product_check_file("build/tmp/no_such_product", c, 1, &f), -1);
    free(b);
}

TEST(test_unit_trace_fields) {
    static uint8_t sb[1 << 16];
    size_t sn = 0;
    CHECK_EQ_INT(plat_read_file("constraints/bp/bp.sem", sb, sizeof sb, &sn), 0);
    ba_sem *s = ba_sem_load(&A, (const char *)sb, sn, why, sizeof why);
    CHECK(s != NULL);
    if (!s) return;
    ba_trace t = {arena_alloc(&A, sizeof(ba_event) * 2), 0, 2};
    prod_fields f = {1, 1, 1, 0, 1, 5, 5, "x"};
    CHECK_EQ_INT(trace_for_unit(s, NULL, 4000000, 2, -1, -1, &f, &t), 0);   /* streamed: no bytes in memory */
    int u = ba_act(s, "unit");
    CHECK_EQ_INT(t.e[0].f[ba_field(s, u, "PRODUCT")], 1);
    CHECK_EQ_INT(t.e[0].f[ba_field(s, u, "SIZE_OK")], 0);
    CHECK_EQ_INT(t.e[0].f[ba_field(s, u, "MD5_OK")], 1);
    CHECK_EQ_INT(t.e[0].f[ba_field(s, u, "SIZE")], 4000000);
    CHECK_EQ_INT(t.e[0].f[ba_field(s, u, "MAGIC_OK")], -1);                 /* no SNT2 header read */
    CHECK_EQ_INT(trace_for_unit(s, (const uint8_t *)"SNT2", 4, 2, -1, -1, NULL, &t), 0);
    CHECK_EQ_INT(t.e[0].f[ba_field(s, u, "PRODUCT")], -1);                  /* no product fields: absent */
}

/* the dish's own copy: any complete copy with the same product name that equals the
 * delivered unit is a match, even when several sets carry that name */
static void put_set(store *st, int64_t seq, const uint8_t *u, size_t n) {
    part_rec r;
    memset(&r, 0, sizeof r);
    snprintf(r.source, sizeof r.source, "ipn:1.1");
    r.f[F_SEQ] = seq;
    r.f[F_OFF] = 0;
    r.f[F_LEN] = (int64_t)n;
    r.f[F_TOTAL] = (int64_t)n;
    r.f[F_F_FRAG] = 1;
    int set = -1;
    CHECK_EQ_INT(store_add(st, &r, &set), 0);
    CHECK_EQ_INT(store_put_payload(st, set, 0, u, n), 0);
}

TEST(test_shadow_match_any_same_name) {
    limits l = {8, 4, 32, 8, 1 << 16, 4096, 1000, 2.0, 0, 0};
    store *st = store_new(&A, &l);
    static uint8_t good[4096], forged[4096], other[4096];
    for (int i = 0; i < 2000; i++) content[i] = (uint8_t)(i * 13);
    size_t n = wrap(good, NAME, 2000, content, 2000);
    memcpy(forged, good, n);
    forged[n - 10] ^= 0xFF;
    memcpy(other, good, n);
    other[n - 20] ^= 0xFF;
    put_set(st, 104, forged, n);        /* a tampered copy of the same product */
    put_set(st, 101, good, n);          /* the genuine one */
    CHECK_EQ_INT(store_shadow_match(st, NAME, -1, good, n, NULL), 1);
    CHECK_EQ_INT(store_shadow_match(st, NAME, -1, forged, n, NULL), 1);
    CHECK_EQ_INT(store_shadow_match(st, NAME, -1, other, n, NULL), 0);    /* matches no copy of that name */
    CHECK_EQ_INT(store_shadow_match(st, "nope.zip", -1, good, n, NULL), -1);
    const char *p = "build/tmp/match_unit.cpr";
    plat_write(p, good, n);
    CHECK_EQ_INT(store_shadow_match(st, NAME, -1, NULL, n, p), 1);       /* by streaming the file */
}

/* a product envelope is not an SNT2 header: the SNT2 fields stay absent */
TEST(test_envelope_is_not_snt2) {
    size_t n = wrap(unit, NAME, 1000, content, 1000);
    snt2_hdr h;
    snt2_header(unit, n, &h);
    CHECK_EQ_INT(h.magic_ok, -1);
    CHECK_EQ_INT(h.declared, -1);
    CHECK_EQ_INT(h.set, -1);
}

int main(void) {
    arena_init(&A, 16 << 20);
    RUN(test_good_product);
    RUN(test_size_and_md5_independent);
    RUN(test_envelope_lies);
    RUN(test_streaming_large_product);
    RUN(test_unit_trace_fields);
    RUN(test_shadow_match_any_same_name);
    RUN(test_envelope_is_not_snt2);
    arena_free(&A);
    return T_DONE("test_product");
}
