/* Wave 2 decoder fields: block layout and numbers, unknown blocks, block CRCs, the
 * replicate flag, BPSec structure, trailing bytes and canonical encoding. */
#include "t.h"
#include <stdint.h>
#include <stdlib.h>
#include "bp/bp7.h"
#include "plat/plat.h"

static uint8_t raw[1 << 16];
static size_t rawn;
static char err[128];

static bp7_bundle vec(const char *name) {
    char p[256];
    bp7_bundle b;
    memset(&b, 0, sizeof b);
    snprintf(p, sizeof p, "tests/fixtures/vectors/%s.bin", name);
    if (plat_read_file(p, raw, sizeof raw, &rawn)) { fprintf(stderr, "missing %s\n", p); return b; }
    if (bp7_decode(raw, rawn, &b, err, sizeof err)) fprintf(stderr, "%s: %s\n", name, err);
    return b;
}

TEST(test_block_layout) {
    bp7_bundle b = vec("prev1_age1234_hop5of7");
    CHECK_EQ_INT(b.n_payload, 1);
    CHECK_EQ_INT(b.payload_last, 1);
    CHECK_EQ_INT(b.payload_blknum_ok, 1);
    CHECK_EQ_INT(b.dup_blknum, 0);
    CHECK_EQ_INT(b.unk_blocks, 0);
    CHECK_EQ_INT(b.cbor_canon, 1);
    b = vec("dup_blknum");
    CHECK_EQ_INT(b.dup_blknum, 1);
    b = vec("two_payloads");
    CHECK_EQ_INT(b.n_payload, 2);
    b = vec("payload_not_last");
    CHECK_EQ_INT(b.payload_last, 0);
    b = vec("payload_blknum_3");
    CHECK_EQ_INT(b.payload_blknum_ok, 0);
}

TEST(test_unknown_blocks_and_crcs) {
    bp7_bundle b = vec("unknown_delete");
    CHECK_EQ_INT(b.unk_blocks, 1);
    CHECK_EQ_INT(b.unk_delete, 1);
    b = vec("unknown_keep");
    CHECK_EQ_INT(b.unk_blocks, 1);
    CHECK_EQ_INT(b.unk_delete, 0);
    b = vec("blk_crc_bad");
    CHECK_EQ_INT(b.blk_crc_bad, 1);
    b = vec("blk_crc_ok");            /* one CRC-32C and one CRC-16 block, both correct */
    CHECK_EQ_INT(b.blk_crc_bad, 0);
    CHECK_EQ_INT(b.n_ext, 2);
}

TEST(test_replicate_flag) {
    bp7_bundle b = vec("nonrepl_late");   /* offset 512: block 193 without the flag; per-hop block 6 exempt */
    CHECK_EQ_INT(b.nonrepl_ext, 1);
    b = vec("repl_late");
    CHECK_EQ_INT(b.nonrepl_ext, 0);
    b = vec("prev1_age1234_hop5of7");      /* per-hop blocks added after fragmentation: not counted */
    CHECK_EQ_INT(b.nonrepl_ext, 0);
}

TEST(test_security_structure) {
    bp7_bundle b = vec("bib_bad_target");
    CHECK_EQ_INT(b.sec_tgt_bad, 1);
    CHECK_EQ_INT(b.sec_ctx, 1);
    CHECK_EQ_INT(b.bib_on_payload, 0);
    b = vec("bcb_on_primary");
    CHECK_EQ_INT(b.bcb_on_primary, 1);
    CHECK_EQ_INT(b.sec_ctx, 2);
    b = vec("bib_on_bcb");
    CHECK_EQ_INT(b.bib_on_bcb, 1);
    CHECK_EQ_INT(b.sec_tgt_bad, 0);
    b = vec("bib_on_payload");
    CHECK_EQ_INT(b.bib_on_payload, 1);
    CHECK_EQ_INT(b.sec_tgt_bad, 0);
    b = vec("nofrag");
    CHECK_EQ_INT(b.sec_ctx, -1);
}

TEST(test_encoding) {
    bp7_bundle b = vec("trailing3");
    CHECK_EQ_INT(b.trailing, 3);
    b = vec("noncanon");
    CHECK_EQ_INT(b.cbor_canon, 0);
    CHECK_EQ_INT(b.payload_len, 512);
    b = vec("version6");
    CHECK_EQ_INT(b.version, 6);
    /* the recorded bundles are canonical */
    CHECK_EQ_INT(plat_read_file("tests/fixtures/ion-run-v1/sender/bundles/s1_f0_A.bin", raw, sizeof raw, &rawn), 0);
    CHECK_EQ_INT(bp7_decode(raw, rawn, &b, err, sizeof err), 0);
    CHECK_EQ_INT(b.cbor_canon, 1);
}

TEST(test_new_vectors_truncated) {
    const char *v[] = {"dup_blknum", "two_payloads", "payload_not_last", "unknown_delete", "blk_crc_bad", "blk_crc_ok",
                       "nonrepl_late", "bib_bad_target", "bcb_on_primary", "bib_on_bcb", "noncanon", NULL};
    int bad = 0;
    for (int i = 0; v[i]; i++) {
        vec(v[i]);
        size_t n = rawn;
        for (size_t k = 0; k < n; k++) {
            uint8_t *c = malloc(k ? k : 1);
            memcpy(c, raw, k);
            bp7_bundle b;
            if (bp7_decode(c, k, &b, err, sizeof err) != -1) bad++;
            free(c);
        }
    }
    CHECK_EQ_INT(bad, 0);
}

int main(void) {
    RUN(test_block_layout);
    RUN(test_unknown_blocks_and_crcs);
    RUN(test_replicate_flag);
    RUN(test_security_structure);
    RUN(test_encoding);
    RUN(test_new_vectors_truncated);
    return T_DONE("test_bp7_ext");
}
