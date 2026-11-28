#include "t.h"
#include <stdint.h>
#include <stdlib.h>
#include "bp/bp7.h"
#include "util/json.h"
#include "util/pool.h"
#include "plat/plat.h"

static uint8_t raw[1 << 16];
static size_t rawn;
static char err[128];

static int load(const char *path) { return plat_read_file(path, raw, sizeof raw, &rawn); }

static int vec(const char *name, bp7_bundle *b) {
    char p[256];
    snprintf(p, sizeof p, "tests/fixtures/vectors/%s.bin", name);
    if (load(p)) return -2;
    return bp7_decode(raw, rawn, b, err, sizeof err);
}

TEST(test_recorded_bundles_match_manifest) {
    static uint8_t mbuf[1 << 18];
    size_t mn = 0;
    arena a;
    arena_init(&a, 1 << 20);
    CHECK_EQ_INT(plat_read_file("tests/fixtures/ion-run-v1/sender/manifest.json", mbuf, sizeof mbuf, &mn), 0);
    const jval *m = json_parse(&a, (const char *)mbuf, mn, err, sizeof err);
    CHECK(m != NULL);
    const jval *sets = json_get(m, "sets");
    int count = 0;
    for (size_t i = 0; i < json_len(sets); i++) {
        const jval *s = json_at(sets, i), *fr = json_get(s, "fragments");
        for (size_t k = 0; k < json_len(fr); k++) {
            const jval *f = json_at(fr, k);
            char p[256];
            snprintf(p, sizeof p, "tests/fixtures/ion-run-v1/sender/bundles/%s", json_str(json_get(f, "file"), ""));
            CHECK_EQ_INT(load(p), 0);
            bp7_bundle b;
            CHECK_EQ_INT(bp7_decode(raw, rawn, &b, err, sizeof err), 0);
            CHECK_EQ_INT(b.version, 7);
            CHECK_EQ_INT(b.crc_type, 2);
            CHECK_EQ_INT(b.crc_ok, 1);
            CHECK_EQ_INT(b.f_frag, 1);
            CHECK_EQ_INT(b.frag_offset, json_int(json_get(f, "offset"), -1));
            CHECK_EQ_INT(b.payload_len, json_int(json_get(f, "len"), -1));
            CHECK_EQ_INT(b.total_adu_len, json_int(json_get(f, "total"), -1));
            CHECK_EQ_INT(b.seq, json_int(json_get(s, "seq"), -1));
            CHECK_EQ_INT(b.created_ms, json_int(json_get(s, "ts_ms"), -1));
            CHECK_EQ_INT(b.dest.scheme, 2);
            CHECK_EQ_INT(b.dest.node, 3);
            CHECK_EQ_INT(b.dest.svc, 1);
            CHECK_EQ_INT(b.src.node, 1);
            CHECK_EQ_INT(b.report_to.node, 1);
            CHECK_EQ_INT(b.lifetime_ms, 3600000);
            CHECK_EQ_INT(b.n_blocks, 1);
            CHECK_EQ_INT(b.previous_node, -1);
            CHECK_EQ_INT(b.trailing, 0);
            CHECK(b.payload >= raw && b.payload + b.payload_len <= raw + rawn);
            count++;
        }
    }
    CHECK_EQ_INT(count, 81);
    arena_free(&a);
}

TEST(test_vectors) {
    bp7_bundle b;
    CHECK_EQ_INT(vec("prev1_age1234_hop5of7", &b), 0);
    CHECK_EQ_INT(b.previous_node, 1);
    CHECK_EQ_INT(b.age_ms, 1234);
    CHECK_EQ_INT(b.hop_limit, 5);
    CHECK_EQ_INT(b.hop_count, 7);
    CHECK_EQ_INT(b.n_blocks, 4);
    CHECK_EQ_INT(b.n_ext, 3);
    CHECK_EQ_INT(b.ext_types[0], 6);
    CHECK_EQ_INT(b.bib, 0);
    CHECK_EQ_INT(b.payload_len, 512);
    CHECK_EQ_INT(vec("bib_on_frag", &b), 0);
    CHECK_EQ_INT(b.bib, 1);
    CHECK_EQ_INT(b.f_frag, 1);
    CHECK_EQ_INT(vec("bcb", &b), 0);
    CHECK_EQ_INT(b.bcb, 1);
    CHECK_EQ_INT(vec("badcrc", &b), 0);
    CHECK_EQ_INT(b.crc_ok, 0);
    CHECK_EQ_INT(vec("nocrc", &b), 0);
    CHECK_EQ_INT(b.crc_type, 0);
    CHECK_EQ_INT(b.crc_ok, -1);
    CHECK_EQ_INT(vec("crc16", &b), 0);
    CHECK_EQ_INT(b.crc_type, 1);
    CHECK_EQ_INT(b.crc_ok, 1);
    CHECK_EQ_INT(vec("nofrag", &b), 0);
    CHECK_EQ_INT(b.f_frag, 0);
    CHECK_EQ_INT(b.frag_offset, -1);
    CHECK_EQ_INT(b.total_adu_len, -1);
    CHECK_EQ_INT(vec("admin_frag", &b), 0);
    CHECK_EQ_INT(b.f_admin, 1);
    CHECK_EQ_INT(b.f_frag, 1);
    CHECK_EQ_INT(vec("resv_flag", &b), 0);
    CHECK_EQ_INT(b.f_resv, 0x800000);
    CHECK_EQ_INT(vec("report_flags", &b), 0);
    CHECK_EQ_INT(b.f_rpt, 2);
    CHECK_EQ_INT(b.report_to.node, 3);
    CHECK_EQ_INT(b.report_to.svc, 0);
    CHECK_EQ_INT(vec("created0_noage", &b), 0);
    CHECK_EQ_INT(b.created_ms, 0);
    CHECK_EQ_INT(b.age_ms, -1);
}

TEST(test_bp7_truncated_all_prefixes) {
    bp7_bundle b;
    CHECK_EQ_INT(vec("prev1_age1234_hop5of7", &b), 0);
    size_t n = rawn;
    int bad = 0;
    for (size_t k = 0; k < n; k++) {
        uint8_t *copy = malloc(k ? k : 1);   /* exact-size copy, so ASan sees any over-read */
        memcpy(copy, raw, k);
        if (bp7_decode(copy, k, &b, err, sizeof err) != -1) bad++;
        free(copy);
    }
    CHECK_EQ_INT(bad, 0);
}

TEST(test_hostile_lengths) {
    bp7_bundle b;
    /* indefinite array whose primary claims a 2^63-byte byte string */
    static const uint8_t huge[] = {0x9f, 0x8b, 0x07, 0x01, 0x02, 0x5b, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    CHECK_EQ_INT(bp7_decode(huge, sizeof huge, &b, err, sizeof err), -1);
    static const uint8_t notarray[] = {0x01};
    CHECK_EQ_INT(bp7_decode(notarray, 1, &b, err, sizeof err), -1);
    /* 40 nested arrays inside the primary: refused, not recursed */
    uint8_t deep[64] = {0x9f, 0x8a, 0x07, 0x00, 0x00};
    for (int i = 5; i < 45; i++) deep[i] = 0x81;
    CHECK_EQ_INT(bp7_decode(deep, 64, &b, err, sizeof err), -1);
    /* trailing bytes after the closing break are counted, not an error */
    CHECK_EQ_INT(vec("nofrag", &b), 0);
    uint8_t *t = malloc(rawn + 3);
    memcpy(t, raw, rawn);
    memset(t + rawn, 0xAA, 3);
    CHECK_EQ_INT(bp7_decode(t, rawn + 3, &b, err, sizeof err), 0);
    CHECK_EQ_INT(b.trailing, 3);
    free(t);
}

int main(void) {
    RUN(test_recorded_bundles_match_manifest);
    RUN(test_vectors);
    RUN(test_bp7_truncated_all_prefixes);
    RUN(test_hostile_lengths);
    return T_DONE("test_bp7");
}
