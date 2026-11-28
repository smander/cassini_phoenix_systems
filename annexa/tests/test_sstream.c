/* Stream state for T1: each stored packet relative to the one before, the window of
 * recent packets, duplicates and older packets, and the 64-word ancillary block. */
#include "t.h"
#include <stdint.h>
#include "stream/sstream.h"

static sstream S;

static s1pkt pk(uint32_t spct, int widx, uint16_t word) {
    s1pkt p;
    memset(&p, 0, sizeof p);
    p.seq = (int)(spct & 0x3FFF);
    p.spct = spct;
    p.prict = spct + 2;
    p.time_us = 1000000LL * 1000 + (int64_t)spct * 600;
    p.dtid = 0xA90E00; p.ecc = 7; p.icid = 5; p.rx_ch = 0;
    p.widx = widx; p.word = word;
    return p;
}

static int add(uint32_t spct, ss_step *st) {
    s1pkt p = pk(spct, 0, 0);
    ss_block b;
    return sstream_add(&S, &p, st, &b);
}

TEST(test_steps_and_gap) {
    ss_step st;
    sstream_init(&S);
    add(16382, &st);
    CHECK_EQ_INT(st.first, 1);
    add(16383, &st);
    CHECK_EQ_INT(st.first, 0); CHECK_EQ_INT(st.d_seq, 1); CHECK_EQ_INT(st.d_spct, 1); CHECK_EQ_INT(st.d_prict, 1);
    CHECK_EQ_INT(st.d_time_us, 600); CHECK_EQ_INT(st.same_dtid, 1); CHECK_EQ_INT(st.lost, 0);
    add(16384, &st);                                   /* the 14-bit sequence count wraps to 0 */
    CHECK_EQ_INT(st.d_seq, 1); CHECK_EQ_INT(st.d_spct, 1);
    add(16387, &st);                                   /* two packets missing */
    CHECK_EQ_INT(st.d_spct, 3); CHECK_EQ_INT(st.d_seq, 3); CHECK_EQ_INT(st.lost, 2);
    s1pkt p = pk(16388, 0, 0);
    p.dtid = 0xBAD;
    ss_block b;
    sstream_add(&S, &p, &st, &b);
    CHECK_EQ_INT(st.same_dtid, 0); CHECK_EQ_INT(st.same_ecc, 1);
    CHECK_EQ_INT(S.gaps, 1); CHECK_EQ_INT(S.lost, 2); CHECK_EQ_INT(S.n, 5);
}

TEST(test_duplicate_and_older_do_not_move_the_reference) {
    ss_step st;
    sstream_init(&S);
    add(10, &st); add(11, &st); add(12, &st);
    add(11, &st);                                      /* the same packet again */
    CHECK_EQ_INT(st.dup, 1); CHECK_EQ_INT(st.older, 1);
    add(13, &st);                                      /* the stream goes on from 12 */
    CHECK_EQ_INT(st.dup, 0); CHECK_EQ_INT(st.older, 0); CHECK_EQ_INT(st.d_spct, 1);
    add(15, &st);
    add(14, &st);                                      /* arrives late: older, not a duplicate */
    CHECK_EQ_INT(st.dup, 0); CHECK_EQ_INT(st.older, 1);
    CHECK_EQ_INT(S.dups, 1); CHECK_EQ_INT(S.olders, 2);
}

TEST(test_window_keeps_the_last_steps_in_order) {
    ss_step st, w[SS_WIN];
    sstream_init(&S);
    for (uint32_t i = 0; i < 40; i++) add(100 + i, &st);
    int n = sstream_window(&S, w, 8);
    CHECK_EQ_INT(n, 8);
    CHECK_EQ_INT(w[0].spct, 132); CHECK_EQ_INT(w[7].spct, 139);
    CHECK_EQ_INT(w[6].last, 0); CHECK_EQ_INT(w[7].last, 1);
    sstream_init(&S);
    add(1, &st); add(2, &st);
    CHECK_EQ_INT(sstream_window(&S, w, 8), 2);
}

static void dbl(uint16_t *w, double d) {
    uint64_t u;
    memcpy(&u, &d, 8);
    for (int i = 0; i < 4; i++) w[i] = (uint16_t)(u >> (48 - 16 * i));
}
static void flt(uint16_t *w, float f) {
    uint32_t u;
    memcpy(&u, &f, 4);
    w[0] = (uint16_t)(u >> 16); w[1] = (uint16_t)u;
}

/* one ancillary data set: position (m), velocity (m/s), time stamp, then filler */
static void dataset(uint16_t w[65], uint32_t stamp) {
    for (int i = 0; i <= 64; i++) w[i] = (uint16_t)(0x100 + i);
    dbl(w + 1, 7071000.0); dbl(w + 5, 0.0); dbl(w + 9, 0.0);
    flt(w + 13, 0.0f); flt(w + 15, 7600.0f); flt(w + 17, 0.0f);
    w[19] = 0; w[20] = (uint16_t)(stamp >> 16); w[21] = (uint16_t)stamp; w[22] = 0;
}

static uint32_t spc;
/* feed word indices a..b of w; returns 1 if a block closed, and leaves it in *blk */
static int feed(const uint16_t w[65], int a, int b, ss_block *blk) {
    int closed = 0;
    for (int i = a; i <= b; i++) {
        s1pkt p = pk(spc++, i, w[i]);
        ss_step st;
        ss_block x;
        if (sstream_add(&S, &p, &st, &x)) { closed++; *blk = x; }
    }
    return closed;
}

TEST(test_block_completes_at_word_64) {
    uint16_t w[65];
    ss_block b;
    sstream_init(&S);
    spc = 0;
    dataset(w, 5000);
    CHECK_EQ_INT(feed(w, 1, 63, &b), 0);
    CHECK_EQ_INT(feed(w, 64, 64, &b), 1);
    CHECK_EQ_INT(b.n_words, 64); CHECK_EQ_INT(b.complete, 1); CHECK_EQ_INT(b.pvt_ok, 1);
    CHECK_EQ_INT(b.r_km, 7071); CHECK_EQ_INT(b.v_ms, 7600); CHECK_EQ_INT(b.first, 1);
    CHECK_EQ_INT(feed(w, 1, 64, &b), 1);               /* the same data set again */
    CHECK_EQ_INT(b.first, 0); CHECK_EQ_INT(b.same_stamp, 1); CHECK_EQ_INT(b.pvt_diff, 0);
    w[3] ^= 0x0040;                                    /* one word of the position rewritten */
    CHECK_EQ_INT(feed(w, 1, 64, &b), 1);
    CHECK_EQ_INT(b.same_stamp, 1); CHECK_EQ_INT(b.pvt_diff, 1);
    dataset(w, 5001);                                  /* a new data set, one second later */
    CHECK_EQ_INT(feed(w, 1, 64, &b), 1);
    CHECK_EQ_INT(b.same_stamp, 0); CHECK_EQ_INT(b.stamp_back, 0);
    dataset(w, 4000);
    CHECK_EQ_INT(feed(w, 1, 64, &b), 1);
    CHECK_EQ_INT(b.stamp_back, 1);
    CHECK_EQ_INT(S.blocks, 5);
}

TEST(test_block_cut_short_by_a_refresh) {
    uint16_t w[65], zero[65] = {0};
    ss_block b;
    sstream_init(&S);
    spc = 0;
    dataset(w, 5000);
    CHECK_EQ_INT(feed(w, 17, 40, &b), 0);              /* the file starts inside a cycle: no block yet */
    CHECK_EQ_INT(feed(w, 41, 64, &b), 0);
    CHECK_EQ_INT(feed(w, 1, 30, &b), 0);
    CHECK_EQ_INT(feed(zero, 0, 0, &b), 1);             /* index 0: the run 1..30 closes */
    CHECK_EQ_INT(b.n_words, 30); CHECK_EQ_INT(b.complete, 0); CHECK_EQ_INT(b.pvt_ok, 1); CHECK_EQ_INT(b.r_km, 7071);
    CHECK_EQ_INT(feed(w, 1, 10, &b), 0);
    CHECK_EQ_INT(feed(w, 1, 1, &b), 1);                /* restart before the position is complete */
    CHECK_EQ_INT(b.n_words, 10); CHECK_EQ_INT(b.pvt_ok, 0); CHECK_EQ_INT(b.r_km, -1);
}

TEST(test_replayed_packet_leaves_the_block_and_index_alone) {
    uint16_t w[65];
    ss_block b;
    ss_step st;
    sstream_init(&S);
    spc = 0;
    dataset(w, 5000);
    CHECK_EQ_INT(feed(w, 1, 30, &b), 0);
    s1pkt old = pk(4, 5, 0x9999);                      /* packet 4 again, with its word index 5 */
    CHECK_EQ_INT(sstream_add(&S, &old, &st, &b), 0);
    CHECK_EQ_INT(st.dup, 1);
    s1pkt next = pk(spc++, 31, w[31]);
    CHECK_EQ_INT(sstream_add(&S, &next, &st, &b), 0);
    CHECK_EQ_INT(st.prev_widx, 30);                    /* not the replayed packet's 5 */
    CHECK_EQ_INT(feed(w, 32, 64, &b), 1);
    CHECK_EQ_INT(b.n_words, 64); CHECK_EQ_INT(b.r_km, 7071);
}

TEST(test_finish_closes_the_open_run) {
    uint16_t w[65];
    ss_block b;
    sstream_init(&S);
    spc = 0;
    dataset(w, 5000);
    CHECK_EQ_INT(sstream_finish(&S, &b), 0);           /* nothing open */
    CHECK_EQ_INT(feed(w, 1, 30, &b), 0);
    CHECK_EQ_INT(sstream_finish(&S, &b), 1);           /* the end of the file closes it */
    CHECK_EQ_INT(b.n_words, 30); CHECK_EQ_INT(b.r_km, 7071);
    CHECK_EQ_INT(sstream_finish(&S, &b), 0);           /* only once */
}

TEST(test_lost_is_counted_from_the_pri_count) {
    ss_step st;
    ss_block b;
    sstream_init(&S);
    s1pkt p = pk(10, 0, 0);
    sstream_add(&S, &p, &st, &b);
    p = pk(13, 0, 0);
    p.prict = 12 + 6;                                  /* six PRIs later, the space packet count only three */
    sstream_add(&S, &p, &st, &b);
    CHECK_EQ_INT(st.d_spct, 3); CHECK_EQ_INT(st.d_prict, 6); CHECK_EQ_INT(st.lost, 5);
}

int main(void) {
    RUN(test_steps_and_gap);
    RUN(test_duplicate_and_older_do_not_move_the_reference);
    RUN(test_window_keeps_the_last_steps_in_order);
    RUN(test_block_completes_at_word_64);
    RUN(test_block_cut_short_by_a_refresh);
    RUN(test_replayed_packet_leaves_the_block_and_index_alone);
    RUN(test_finish_closes_the_open_run);
    RUN(test_lost_is_counted_from_the_pri_count);
    return T_DONE("test_sstream");
}
