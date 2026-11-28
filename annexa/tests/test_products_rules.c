/* Copernicus product rules (gate-v4): each fires on its case and holds back on its control;
 * products delivered to the dish are accepted only when envelope, size and MD5 match the
 * uplinked catalogue; SNT2 and product units never trigger each other's rules. */
#include "t.h"
#include <stdint.h>
#include <stdlib.h>
#include "gate/gate.h"
#include "util/hash.h"
#include "plat/plat.h"

static arena A;
static char why[256];
static gate_config C3;
static package P;
static uint8_t buf[1 << 21];

static int fires(const char *rule, const char *text) {
    ba_eqs *q = ba_eqs_load(&A, text, strlen(text), P.sem, why, sizeof why);
    if (!q) { fprintf(stderr, "trace: %s\n", why); return -1; }
    checker ck;
    checker_init(&ck, &A, &P, &C3.lim);
    tier_verdict v;
    memset(&v, 0, sizeof v);
    check_tier(&ck, 2, ba_eq_trace(q, 0), 0, &v);
    for (int i = 0; i < v.nreasons; i++)
        if (!strcmp(v.r[i].rule, rule)) return 1;
    return 0;
}

#define U(x) "B(t) = unit(SIZE=1000089,SRC=2,PRODUCT=1,ENVELOPE_OK=1,PRODUCT_KNOWN=1,SIZE_OK=1,MD5_OK=1" x ").0,"
#define SNT2 "B(t) = unit(SIZE=4016,SRC=2,MAGIC_OK=1,TYPE=1,DECLARED=4000,ACTUAL=4000,BODY_CRC_OK=1).0,"

TEST(test_product_rules_fire_and_hold_back) {
    struct { const char *rule, *yes, *no; } k[] = {
        {"product_envelope_bad", U(",ENVELOPE_OK=0"), U("")},
        {"product_envelope_bad", "B(t) = unit(SIZE=10,SRC=2,PRODUCT=0).0,", U("")},
        {"product_unknown", U(",PRODUCT_KNOWN=0,SIZE_OK=-1,MD5_OK=-1"), U("")},
        {"product_size_bad", U(",SIZE_OK=0"), U("")},
        {"product_checksum_bad", U(",MD5_OK=0"), U("")},
        {"legal_unit", U(",MD5_OK=0"), U("")},
        {"shadow_mismatch", U(",SHADOW_MATCH=0"), U(",SHADOW_MATCH=1")},
        {NULL, NULL, NULL}};
    for (int i = 0; k[i].rule; i++) {
        int y = fires(k[i].rule, k[i].yes), n = fires(k[i].rule, k[i].no);
        if (y != 1 || n != 0) fprintf(stderr, "  %s: %d on its case, %d on its control\n", k[i].rule, y, n);
        CHECK_EQ_INT(y, 1);
        CHECK_EQ_INT(n, 0);
    }
    /* an SNT2 unit fires no product rule, and a product fires no SNT2 rule */
    const char *prod_rules[] = {"product_envelope_bad", "product_unknown", "product_size_bad", "product_checksum_bad"};
    for (int i = 0; i < 4; i++) CHECK_EQ_INT(fires(prod_rules[i], SNT2), 0);
    const char *snt2_rules[] = {"structure", "magic", "product_type", "declared_equals_actual", "body_crc", "legal_unit"};
    for (int i = 0; i < 6; i++) CHECK_EQ_INT(fires(snt2_rules[i], U("")), 0);
}

/* ---- products delivered to the dish ---- */
static void nofwd(void *u, const part_rec *r, const uint8_t *raw, size_t n) { (void)u; (void)r; (void)raw; (void)n; }
static int delivered_count;
static void dlv(void *u, const char *p) { (void)u; (void)p; delivered_count++; }

static const char *S2 = "S2B_MSIL2A_20261101T091019_N0511_R050_T35UQR_20261101T120000.SAFE.zip";
static const char *S1 = "S1A_IW_GRDH_1SDV_20261102T043512_20261102T043537_061234_07A1B2_C3D4.SAFE.zip";

static size_t load(const char *name, uint8_t *out, size_t cap) {
    char p[512];
    size_t n = 0;
    snprintf(p, sizeof p, "tests/fixtures/products/%s.cpr", name);
    return plat_read_file(p, out, cap, &n) ? 0 : n;
}

static size_t hdr_len(const char *name) { return 4 + 1 + strlen(name) + 8; }

TEST(test_products_through_the_dish) {
    /* the package: gate-v4 with the fixture catalogue plus one 2 MiB product checked by streaming */
    const char *d = "build/tmp/prodpkg";
    char p[512];
    plat_mkdir_p(d);
    const char *files[] = {"bp.sem", "t0-v3.pat", "t1-v3.pat", "t2-v4.pat", "t0-spec-v3.pat", "t1-spec-v3.pat",
                           "t2-spec-v4.pat", "gate.sem", "gate.ba", "gate-audit.pat", "gate-v4.json", NULL};
    for (int i = 0; files[i]; i++) {
        size_t n = 0;
        char from[256];
        snprintf(from, sizeof from, "constraints/bp/%s", files[i]);
        snprintf(p, sizeof p, "%s/%s", d, files[i]);
        plat_read_file(from, buf, sizeof buf, &n);
        plat_write(p, buf, n);
    }
    static uint8_t big[(2 << 20) + 512];
    const char *BIG = "S2A_MSIL1C_20261104T101031_N0511_R022_T33TUM_20261104T104000.SAFE.zip";
    size_t bh = hdr_len(BIG), bn = 2u << 20;
    for (size_t i = 0; i < bn; i++) big[bh + i] = (uint8_t)(i * 7 + 3);
    char bigmd5[33];
    md5_hex(big + bh, bn, bigmd5);
    memcpy(big, "CPR1", 4);
    big[4] = (uint8_t)strlen(BIG);
    memcpy(big + 5, BIG, strlen(BIG));
    for (int i = 0; i < 8; i++) big[5 + strlen(BIG) + i] = (uint8_t)((uint64_t)bn >> (8 * (7 - i)));
    size_t cn = 0;
    static uint8_t cat[8192];
    plat_read_file("tests/fixtures/products/catalogue.json", cat, sizeof cat - 1, &cn);
    cat[cn] = 0;
    char *end = strrchr((char *)cat, ']');
    static char cat2[16384];
    snprintf(cat2, sizeof cat2, "%.*s, {\"name\": \"%s\", \"id\": \"big\", \"size\": %zu, \"md5\": \"%s\"}\n ]}\n",
             (int)(end - (char *)cat), (char *)cat, BIG, bn, bigmd5);
    snprintf(p, sizeof p, "%s/copernicus-catalogue-v1.json", d);
    plat_write(p, cat2, strlen(cat2));
    snprintf(p, sizeof p, "%s/gate-v4.json", d);
    CHECK_EQ_INT(package_rehash(p, why, sizeof why), 0);
    package pk;
    int rc = package_load(&A, p, 1794863402.0, &C3, &pk, why, sizeof why);
    if (rc) { fprintf(stderr, "package: %s\n", why); CHECK(0); return; }
    for (int t = 0; t < 3; t++) pk.t[t].mode = MODE_ENFORCE;
    contact_plan plan;
    memset(&plan, 0, sizeof plan);
    const char *out = "build/tmp/prod_dish";
    snprintf(p, sizeof p, "%s/tier2/verdicts.jsonl", out);
    remove(p);
    gate_io io = {nofwd, dlv, NULL, 1};
    gate *g = gate_open(&A, &C3, &pk, &plan, "build/tmp", out, &io, why, sizeof why);
    CHECK(g != NULL);
    if (!g) { fprintf(stderr, "%s\n", why); return; }
    static uint8_t a[1 << 18], b2[1 << 18], x[1 << 19];
    size_t an = load(S2, a, sizeof a), b2n = load(S1, b2, sizeof b2);
    CHECK(an > 0 && b2n > 0);
    struct { const char *name; size_t n; } cases[8];
    int nc = 0;
    /* good: as published */
    CHECK_EQ_INT(gate_delivered(g, "u", "good_s2", a, an, 0, 1), 0);
    /* tampered: one byte of the content changed */
    memcpy(x, a, an);
    x[an / 2] ^= 0x40;
    CHECK_EQ_INT(gate_delivered(g, "u", "tampered", x, an, 0, 1), 0);
    /* truncated: the last 1000 bytes missing (envelope still declares the full length) */
    CHECK_EQ_INT(gate_delivered(g, "u", "truncated", a, an - 1000, 0, 1), 0);
    /* substituted: S1's bytes under S2's catalogued name */
    size_t h2 = hdr_len(S2), h1 = hdr_len(S1);
    memcpy(x, a, h2);
    memcpy(x + h2, b2 + h1, b2n - h1);
    for (int i = 0; i < 8; i++) x[5 + strlen(S2) + i] = (uint8_t)((uint64_t)(b2n - h1) >> (8 * (7 - i)));
    CHECK_EQ_INT(gate_delivered(g, "u", "substituted", x, h2 + b2n - h1, 0, 1), 0);
    /* unknown: a name the catalogue does not list */
    memcpy(x, a, an);
    x[5] = 'X';
    CHECK_EQ_INT(gate_delivered(g, "u", "unknown", x, an, 0, 1), 0);
    /* lying envelope: declares one byte more than it carries */
    memcpy(x, a, an);
    x[h2 - 1] += 1;
    CHECK_EQ_INT(gate_delivered(g, "u", "lying", x, an, 0, 1), 0);
    /* a 2 MiB product, checked by streaming the file (no bytes passed) */
    const char *bp = "build/tmp/prod_dish_big.cpr";
    plat_write(bp, big, bh + bn);
    CHECK_EQ_INT(gate_delivered(g, bp, "big_streamed", NULL, bh + bn, 0, 1), 0);
    big[bh + 12345] ^= 1;
    plat_write(bp, big, bh + bn);
    CHECK_EQ_INT(gate_delivered(g, bp, "big_tampered", NULL, bh + bn, 0, 1), 0);
    gate_close(g);
    (void)cases;
    (void)nc;
    /* read the dish's verdicts */
    size_t vn = 0;
    CHECK_EQ_INT(plat_read_file(p, buf, sizeof buf - 1, &vn), 0);
    buf[vn] = 0;
    struct { const char *file, *verdict, *rule; } want[] = {
        {"good_s2", "accept", NULL},
        {"tampered", "reject", "product_checksum_bad"},
        {"truncated", "reject", "product_size_bad"},
        {"substituted", "reject", "product_checksum_bad"},
        {"unknown", "reject", "product_unknown"},
        {"lying", "reject", "product_envelope_bad"},
        {"big_streamed", "accept", NULL},
        {"big_tampered", "reject", "product_checksum_bad"},
        {NULL, NULL, NULL}};
    for (int i = 0; want[i].file; i++) {
        char key[64];
        snprintf(key, sizeof key, "\"file\":\"%s\"", want[i].file);
        char *l = strstr((char *)buf, key);
        CHECK(l != NULL);
        if (!l) continue;
        char *e = strchr(l, '\n');
        char line[4096];
        snprintf(line, sizeof line, "%.*s", (int)(e ? e - l : (long)strlen(l)), l);
        char vk[64];
        snprintf(vk, sizeof vk, "\"verdict\":\"%s\"", want[i].verdict);
        if (!strstr(line, vk) || (want[i].rule && !strstr(line, want[i].rule)))
            fprintf(stderr, "  %s: %s\n", want[i].file, line);
        CHECK(strstr(line, vk) != NULL);
        if (want[i].rule) CHECK(strstr(line, want[i].rule) != NULL);
    }
    CHECK_EQ_INT(delivered_count, 2);   /* enforce: only the two good products reach the application */
}

int main(void) {
    arena_init(&A, 512u << 20);
    if (config_load(&A, "config/gate-n3.json", &C3, why, sizeof why) ||
        package_load(&A, "constraints/bp/gate-v4.json", 1794863402.0, &C3, &P, why, sizeof why)) {
        fprintf(stderr, "setup: %s\n", why);
        return 1;
    }
    RUN(test_product_rules_fire_and_hold_back);
    RUN(test_products_through_the_dish);
    arena_free(&A);
    return T_DONE("test_products_rules");
}
