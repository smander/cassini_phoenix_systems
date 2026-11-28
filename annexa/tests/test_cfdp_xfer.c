/* One CFDP transfer as the gate holds it: a shadow file assembled as the standard says
 * (4.6.1.2.7: repeated data is discarded, so the first arrival wins), what each segment
 * did to it, the first Metadata and EOF and whether later ones agree, completeness. */
#include "t.h"
#include <stdint.h>
#include "cfdp/xfer.h"

static arena A;
static cxfer *X;
static uint8_t FILEB[4000];

static cf_pdu seg(uint64_t off, size_t len, const uint8_t *src) {
    cf_pdu p;
    memset(&p, 0, sizeof p);
    p.type = 1; p.directive = -1; p.body_ok = 1;
    p.offset = off; p.len = len; p.data = off < sizeof FILEB ? src + off : src;   /* huge offsets: the caller sets data */
    return p;
}
static cf_pdu meta(uint64_t size, int type, const char *dst) {
    cf_pdu p;
    memset(&p, 0, sizeof p);
    p.directive = CF_META; p.body_ok = 1; p.file_size = size; p.cksum_type = type;
    snprintf(p.src_name, sizeof p.src_name, "onboard.dat");
    snprintf(p.dst_name, sizeof p.dst_name, "%s", dst);
    return p;
}
static cf_pdu eof(uint64_t size, uint32_t sum, int cond) {
    cf_pdu p;
    memset(&p, 0, sizeof p);
    p.directive = CF_EOF; p.body_ok = 1; p.file_size = size; p.checksum = sum; p.cond = cond;
    return p;
}

static void fresh(void) {
    for (int i = 0; i < 4000; i++) FILEB[i] = (uint8_t)(i * 7 + 3);
    cxfer_reset(X, 1, 77, 2, 5);
}

TEST(test_in_order_transfer_completes) {
    cx_step st;
    cf_pdu p;
    fresh();
    p = meta(4000, 0, "out.dat");
    cxfer_meta(X, &p, &st);
    CHECK_EQ_INT(st.kind, CX_META); CHECK_EQ_INT(st.first, 1); CHECK_EQ_INT(st.same, 1); CHECK_EQ_INT(st.eof_size, -1);
    for (int o = 0; o < 4000; o += 1000) {
        p = seg((uint64_t)o, 1000, FILEB);
        cxfer_seg(X, &p, &st);
        CHECK_EQ_INT(st.new_bytes, 1000); CHECK_EQ_INT(st.ovl, 0); CHECK_EQ_INT(st.ovl_diff, 0); CHECK_EQ_INT(st.beyond, 0);
    }
    CHECK_EQ_INT(st.covered, 4000); CHECK_EQ_INT(st.n_segs, 4);
    CHECK_EQ_INT(cxfer_complete(X), 0);                 /* no EOF yet */
    p = eof(4000, cf_modular(FILEB, 4000), 0);
    cxfer_eof(X, &p, &st);
    CHECK_EQ_INT(st.kind, CX_EOF); CHECK_EQ_INT(st.first, 1); CHECK_EQ_INT(st.meta_size, 4000); CHECK_EQ_INT(st.max_end, 4000);
    CHECK_EQ_INT(cxfer_complete(X), 1);
    CHECK_EQ_INT(cxfer_size(X), 4000);
    CHECK(cf_modular(cxfer_file(X), 4000) == cf_modular(FILEB, 4000));
    CHECK(!memcmp(cxfer_file(X), FILEB, 4000));
}

TEST(test_first_arrival_wins_and_the_difference_is_counted) {
    static uint8_t forged[4000];
    cx_step st;
    cf_pdu p;
    fresh();
    memcpy(forged, FILEB, 4000);
    for (int i = 1000; i < 2000; i++) forged[i] ^= 0x5A;
    p = seg(1000, 1000, forged);                        /* the forged segment arrives first */
    cxfer_seg(X, &p, &st);
    CHECK_EQ_INT(st.new_bytes, 1000); CHECK_EQ_INT(st.ovl_diff, 0);
    p = seg(1000, 1000, FILEB);                         /* then the real one: "repeated data", discarded */
    cxfer_seg(X, &p, &st);
    CHECK_EQ_INT(st.new_bytes, 0); CHECK_EQ_INT(st.ovl, 1000); CHECK_EQ_INT(st.ovl_diff, 1000);
    CHECK(!memcmp(cxfer_file(X) + 1000, forged + 1000, 1000));      /* the forged bytes stay */
    p = seg(500, 1000, FILEB);                          /* half new, half over held data that differs */
    cxfer_seg(X, &p, &st);
    CHECK_EQ_INT(st.new_bytes, 500); CHECK_EQ_INT(st.ovl, 500); CHECK_EQ_INT(st.ovl_diff, 500);
    p = seg(0, 500, FILEB);
    cxfer_seg(X, &p, &st);
    p = seg(0, 500, FILEB);                             /* an identical repeat is not a difference */
    cxfer_seg(X, &p, &st);
    CHECK_EQ_INT(st.ovl, 500); CHECK_EQ_INT(st.ovl_diff, 0);
    CHECK_EQ_INT(cxfer_diff_bytes(X), 1500);
}

TEST(test_metadata_and_eof_repeats) {
    cx_step st;
    cf_pdu p;
    fresh();
    p = meta(4000, 0, "out.dat");
    cxfer_meta(X, &p, &st);
    cxfer_meta(X, &p, &st);
    CHECK_EQ_INT(st.first, 0); CHECK_EQ_INT(st.same, 1);
    p = meta(4000, 15, "out.dat");                      /* the checksum switched off */
    cxfer_meta(X, &p, &st);
    CHECK_EQ_INT(st.same, 0); CHECK_EQ_INT(st.cksum_type, 15);
    CHECK_EQ_INT(cxfer_cksum_type(X), 0);               /* the first Metadata stays (4.6.1.2.4) */
    p = meta(4000, 0, "other.dat");
    cxfer_meta(X, &p, &st);
    CHECK_EQ_INT(st.same, 0);
    p = eof(3000, 1, 0);
    cxfer_eof(X, &p, &st);
    CHECK_EQ_INT(st.meta_size, 4000); CHECK_EQ_INT(st.size, 3000);
    p = eof(3000, 2, 0);
    cxfer_eof(X, &p, &st);
    CHECK_EQ_INT(st.first, 0); CHECK_EQ_INT(st.same, 0);
    p = meta(4000, 0, "out.dat");
    cxfer_meta(X, &p, &st);
    CHECK_EQ_INT(st.eof_size, 3000);                    /* a Metadata after the EOF sees its size */
}

TEST(test_beyond_the_declared_size_and_the_capacity) {
    cx_step st;
    cf_pdu p;
    fresh();
    p = meta(2000, 0, "out.dat");
    cxfer_meta(X, &p, &st);
    p = seg(1500, 1000, FILEB);                         /* ends at 2500, the file is 2000 */
    cxfer_seg(X, &p, &st);
    CHECK_EQ_INT(st.beyond, 1); CHECK_EQ_INT(st.max_end, 2500);
    fresh();
    static uint8_t big[9000];
    p = seg(0, 9000, big);                              /* the shadow holds 8192 */
    CHECK_EQ_INT(cxfer_seg(X, &p, &st), -1);
    CHECK_EQ_INT(st.new_bytes, 8192); CHECK_EQ_INT(st.max_end, 9000);
    p = eof(9000, 0, 0);
    cxfer_eof(X, &p, &st);
    CHECK_EQ_INT(cxfer_complete(X), 0);                 /* a file the gate cannot hold is never complete */
}

TEST(test_out_of_order_gap_and_window) {
    cx_step st, w[CX_WIN];
    cf_pdu p;
    fresh();
    p = eof(4000, cf_modular(FILEB, 4000), 0);          /* the EOF first: legal */
    cxfer_eof(X, &p, &st);
    p = seg(3000, 1000, FILEB); cxfer_seg(X, &p, &st);
    CHECK_EQ_INT(st.have_eof, 1); CHECK_EQ_INT(st.beyond, 0);
    p = seg(0, 1000, FILEB); cxfer_seg(X, &p, &st);
    p = meta(4000, 0, "out.dat"); cxfer_meta(X, &p, &st);
    CHECK_EQ_INT(cxfer_complete(X), 0);
    CHECK_EQ_INT(cxfer_missing(X), 2000);
    p = seg(1000, 2000, FILEB); cxfer_seg(X, &p, &st);
    CHECK_EQ_INT(cxfer_complete(X), 1); CHECK_EQ_INT(cxfer_missing(X), 0);
    int n = cxfer_window(X, w, CX_WIN);
    CHECK_EQ_INT(n, 5);
    CHECK_EQ_INT(w[0].kind, CX_EOF); CHECK_EQ_INT(w[4].kind, CX_SEG);
    CHECK_EQ_INT(w[3].last, 0); CHECK_EQ_INT(w[4].last, 1);
    p = eof(4000, 0, 4);                                /* an EOF that reports an error ends nothing */
    fresh();
    cxfer_eof(X, &p, &st);
    CHECK_EQ_INT(st.cond, 4); CHECK_EQ_INT(cxfer_complete(X), 0);
}

/* review: 64-bit offsets and sizes stay large; nothing wraps or turns negative */
TEST(test_huge_offsets_and_sizes) {
    cx_step st;
    cf_pdu p;
    static uint8_t ten[10];
    fresh();
    p = seg(UINT64_MAX - 1, 10, ten);                   /* offset + length wraps past 2^64 */
    p.data = ten;
    cxfer_seg(X, &p, &st);
    CHECK(st.max_end == INT64_MAX); CHECK(st.off == INT64_MAX);
    p = meta(4000, 0, "out.dat"); cxfer_meta(X, &p, &st);
    p = seg(UINT64_MAX - 100, 10, ten); p.data = ten;
    cxfer_seg(X, &p, &st);
    CHECK_EQ_INT(st.beyond, 1);
    fresh();
    p = eof((uint64_t)1 << 63, 0, 0);                   /* 2^63: no signed overflow, missing stays positive */
    cxfer_eof(X, &p, &st);
    CHECK(st.size == INT64_MAX); CHECK(cxfer_missing(X) > 0); CHECK(cxfer_size(X) == INT64_MAX);
    fresh();
    p = meta(UINT64_MAX, 0, "out.dat");                 /* 2^64 - 1 is not the "absent" -1 */
    cxfer_meta(X, &p, &st);
    CHECK(st.size == INT64_MAX);
    p = eof(UINT64_MAX, 0, 0);
    cxfer_eof(X, &p, &st);
    CHECK(cxfer_missing(X) > 0);
}

/* review: an EOF that cancels ends the transfer (4.6.6.1.1); a later EOF (No error) does not
   complete it */
TEST(test_cancel_ends_the_transfer) {
    cx_step st;
    cf_pdu p;
    fresh();
    p = meta(4000, 0, "out.dat"); cxfer_meta(X, &p, &st);
    p = seg(0, 2000, FILEB); cxfer_seg(X, &p, &st);
    p = eof(4000, 0, 15); cxfer_eof(X, &p, &st);         /* Cancel.request received */
    p = seg(2000, 2000, FILEB); cxfer_seg(X, &p, &st);
    p = eof(4000, cf_modular(FILEB, 4000), 0); cxfer_eof(X, &p, &st);
    CHECK_EQ_INT(cxfer_complete(X), 0);
    CHECK_EQ_INT(cxfer_cancelled(X), 1);
}

/* review: a Metadata file size of 0 means "unbounded" when data comes (table 5-9) */
TEST(test_unbounded_size) {
    cx_step st;
    cf_pdu p;
    fresh();
    p = meta(0, 0, "out.dat"); cxfer_meta(X, &p, &st);
    p = seg(0, 2000, FILEB); cxfer_seg(X, &p, &st);
    CHECK_EQ_INT(st.beyond, 0);
    p = eof(2000, cf_modular(FILEB, 2000), 0); cxfer_eof(X, &p, &st);
    CHECK_EQ_INT(st.meta_size, -1);                     /* nothing to compare the EOF's size with */
    CHECK_EQ_INT(cxfer_complete(X), 1);
}

/* review: a new transfer in a used slot starts from an empty file */
TEST(test_reset_clears_the_file) {
    cx_step st;
    cf_pdu p;
    fresh();
    p = seg(0, 4000, FILEB); cxfer_seg(X, &p, &st);
    fresh();
    for (int i = 0; i < 4000; i++)
        if (cxfer_file(X)[i]) { CHECK(0); break; }
}

int main(void) {
    arena_init(&A, 1 << 20);
    X = cxfer_new(&A, 8192);
    RUN(test_in_order_transfer_completes);
    RUN(test_first_arrival_wins_and_the_difference_is_counted);
    RUN(test_metadata_and_eof_repeats);
    RUN(test_beyond_the_declared_size_and_the_capacity);
    RUN(test_out_of_order_gap_and_window);
    RUN(test_huge_offsets_and_sizes);
    RUN(test_cancel_ends_the_transfer);
    RUN(test_unbounded_size);
    RUN(test_reset_clears_the_file);
    arena_free(&A);
    return T_DONE("test_cfdp_xfer");
}
