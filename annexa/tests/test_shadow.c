#include "t.h"
#include <stdint.h>
#include <stdlib.h>
#include "node/shadow.h"
#include "node/product_snt2.h"
#include "util/json.h"
#include "plat/plat.h"

static char err[160];
static uint8_t lines[1 << 20], unit[1 << 16], pay[1 << 16];
static uint8_t mem[1 << 16], own[1 << 16];

/* Feed the n2 payloads of set `seq`, in arrival order, into a shadow. Returns fragments fed. */
static int feed(const char *run, int seq, shadow *sh) {
    char path[512];
    size_t n = 0;
    snprintf(path, sizeof path, "%s/n2/features.jsonl", run);
    if (plat_read_file(path, lines, sizeof lines, &n)) return -1;
    static uint8_t am[1 << 16];
    int fed = 0;
    for (size_t i = 0; i < n;) {
        size_t j = i;
        while (j < n && lines[j] != '\n') j++;
        arena a = {am, sizeof am, 0};
        const jval *v = json_parse(&a, (const char *)lines + i, j - i, err, sizeof err);
        i = j + 1;
        if (!v || json_int(json_get(v, "seq"), -1) != seq) continue;
        snprintf(path, sizeof path, "%s/%s", run, json_str(json_get(v, "payload_file"), ""));
        size_t pn = 0;
        if (plat_read_file(path, pay, sizeof pay, &pn)) return -1;
        if (!fed) shadow_init(sh, mem, own, sizeof mem, (uint64_t)json_int(json_get(v, "total_adu_len"), 0));
        uint64_t ovl, diff;
        if (shadow_put(sh, (uint64_t)json_int(json_get(v, "frag_offset"), 0), pay, pn, &ovl, &diff) != 0) return -1;
        fed++;
    }
    return fed;
}

static int unit_set(const uint8_t *u, size_t n) { return n >= 6 ? (u[4] << 8 | u[5]) : -1; }

TEST(test_shadow_equals_delivered_units) {
    const char *runs[] = {"tests/fixtures/ion-run-v1", "tests/fixtures/ion-run-v2"};
    int compared = 0;
    for (int r = 0; r < 2; r++)
        for (int k = 1; k <= 9; k++) {
            char path[256];
            size_t un = 0;
            snprintf(path, sizeof path, "%s/n3/delivered/testfile%d", runs[r], k);
            CHECK_EQ_INT(plat_read_file(path, unit, sizeof unit, &un), 0);
            shadow sh;
            int seq = unit_set(unit, un);
            CHECK(feed(runs[r], seq, &sh) > 0);
            CHECK(shadow_complete(&sh));
            CHECK_EQ_INT(sh.total, un);
            if (memcmp(shadow_bytes(&sh), unit, un)) fprintf(stderr, "%s set %d differs\n", runs[r], seq);
            else compared++;
        }
    CHECK_EQ_INT(compared, 18);
}

TEST(test_overlap_content) {
    shadow sh;
    uint8_t a[512], b[612];
    for (int i = 0; i < 512; i++) a[i] = (uint8_t)i;
    for (int i = 0; i < 612; i++) b[i] = (uint8_t)(i + 412);
    uint64_t ovl, diff;
    shadow_init(&sh, mem, own, sizeof mem, 4016);
    CHECK_EQ_INT(shadow_put(&sh, 0, a, 512, &ovl, &diff), 0);
    CHECK_EQ_INT(ovl, 0);
    CHECK_EQ_INT(shadow_put(&sh, 412, b, 612, &ovl, &diff), 0);
    CHECK_EQ_INT(ovl, 100);
    CHECK_EQ_INT(diff, 0);
    CHECK_EQ_INT(shadow_covered(&sh), 1024);
    CHECK_EQ_INT(shadow_prefix(&sh), 1024);
    /* same overlap with bytes 412-511 inverted: 100 differ, the lower offset (0) keeps its bytes */
    shadow_init(&sh, mem, own, sizeof mem, 4016);
    for (int i = 0; i < 100; i++) b[i] = (uint8_t)~b[i];
    shadow_put(&sh, 412, b, 612, &ovl, &diff);
    CHECK_EQ_INT(shadow_put(&sh, 0, a, 512, &ovl, &diff), 0);
    CHECK_EQ_INT(ovl, 100);
    CHECK_EQ_INT(diff, 100);
    CHECK_EQ_INT(shadow_bytes(&sh)[450], 450 & 0xFF);       /* lower offset won though it came later */
    CHECK(!shadow_complete(&sh));
    /* bytes past the declared total and past capacity are ignored, not written */
    shadow_init(&sh, mem, own, 600, 600);
    CHECK_EQ_INT(shadow_put(&sh, 412, b, 612, &ovl, &diff), 0);
    CHECK_EQ_INT(shadow_covered(&sh), 188);
    CHECK_EQ_INT(shadow_prefix(&sh), 0);
}

TEST(test_snt2) {
    size_t un = 0;
    snt2_hdr h;
    int64_t actual;
    CHECK_EQ_INT(plat_read_file("tests/fixtures/ion-run-v1/n3/delivered/testfile5", unit, sizeof unit, &un), 0);
    CHECK_EQ_INT(snt2_header(unit, un, &h), 0);
    CHECK_EQ_INT(h.magic_ok, 1);
    CHECK_EQ_INT(h.set, 6);
    CHECK_EQ_INT(h.type, 1);
    CHECK_EQ_INT(h.declared, 3000);
    CHECK_EQ_INT(snt2_unit(unit, un, &h, &actual), 0);
    CHECK_EQ_INT(actual, 4000);
    CHECK_EQ_INT(h.body_crc_ok, 1);      /* the CRC covers the declared 3000 bytes, which are intact */
    CHECK_EQ_INT(plat_read_file("tests/fixtures/ion-run-v1/n3/delivered/testfile8", unit, sizeof unit, &un), 0);
    CHECK_EQ_INT(snt2_unit(unit, un, &h, &actual), 0);
    CHECK_EQ_INT(h.set, 9);
    CHECK_EQ_INT(h.body_crc_ok, 0);
    CHECK_EQ_INT(plat_read_file("tests/fixtures/ion-run-v1/n3/delivered/testfile1", unit, sizeof unit, &un), 0);
    snt2_unit(unit, un, &h, &actual);
    CHECK_EQ_INT(h.body_crc_ok, 1);
    CHECK_EQ_INT(snt2_header(unit, 15, &h), 0);
    CHECK_EQ_INT(h.magic_ok, -1);
    CHECK_EQ_INT(h.declared, -1);
    unit[0] = 'X';
    snt2_header(unit, un, &h);
    CHECK_EQ_INT(h.magic_ok, 0);
}

int main(void) {
    RUN(test_shadow_equals_delivered_units);
    RUN(test_overlap_content);
    RUN(test_snt2);
    return T_DONE("test_shadow");
}
