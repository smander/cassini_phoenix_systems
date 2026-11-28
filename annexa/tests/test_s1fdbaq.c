/* FDBAQ decompression of Sentinel-1 echo samples (S1-IF-ASD-PL-0007 issue 13, section 4.4 and
 * annex 5.2). The test writes the bit streams itself, with its own copy of the tables and
 * codes, and decodes real packets of tests/fixtures/s1real. */
#include "t.h"
#include <math.h>
#include <stdint.h>
#include "ccsds/s1fdbaq.h"
#include "ccsds/s1pkt.h"
#include "plat/plat.h"

typedef struct { uint8_t b[4096]; size_t bit; } bw;
static void put(bw *w, const char *bits) {
    for (; *bits; bits++) {
        if (*bits == ' ') continue;
        if (*bits == '1') w->b[w->bit >> 3] |= (uint8_t)(0x80 >> (w->bit & 7));
        w->bit++;
    }
}
static void pad16(bw *w) { w->bit = (w->bit + 15) & ~(size_t)15; }
#define NEAR(a, b) CHECK(fabs((double)(a) - (double)(b)) < 0.005)

static s1fdbaq W;

/* examples 1 to 3 of section 4.4, with the values of the tables of issue 13 (the examples
 * print NRL 2.5084 and B3 9.4800, which an earlier issue of the tables had) */
TEST(test_value_follows_the_reconstruction_law) {
    NEAR(s1fdbaq_value(2, 239, 5, 0), 2.5369 * 237.19);        /* normal: NRL x sigma factor */
    NEAR(s1fdbaq_value(3, 3, 9, 1), -9.0);                     /* simple, top code: B3[3] */
    NEAR(s1fdbaq_value(3, 5, 9, 1), -9.5);                     /* simple, top code: B3[5] */
    NEAR(s1fdbaq_value(0, 3, 2, 0), 2.0);                      /* simple, lower code: the code itself */
    NEAR(s1fdbaq_value(0, 4, 2, 0), 1.8208 * 2.51);            /* THIDX above the limit of BRC 0: normal */
    NEAR(s1fdbaq_value(4, 8, 15, 0), 16.05);                   /* the last simple THIDX of BRC 4 */
    NEAR(s1fdbaq_value(4, 9, 15, 1), -3.6623 * 5.64);
}

/* one block of three quads, BRC 2, THIDX 239: IE, IO, QE, QO, each padded to 16 bits */
TEST(test_decodes_a_hand_built_block) {
    bw w = {{0}, 0};
    put(&w, "010"); put(&w, "0 111110"); put(&w, "1 0"); put(&w, "0 10"); pad16(&w);          /* IE: BRC, 3 samples */
    put(&w, "1 111111"); put(&w, "0 0"); put(&w, "0 110"); pad16(&w);                         /* IO */
    put(&w, "11101111"); put(&w, "0 1110"); put(&w, "1 10"); put(&w, "0 0"); pad16(&w);       /* QE: THIDX 239 */
    put(&w, "0 11110"); put(&w, "1 110"); put(&w, "1 0"); pad16(&w);                          /* QO */
    size_t used = 0;
    float v[12];
    CHECK_EQ_INT(s1fdbaq_decode(&W, w.b, w.bit / 8, 3, &used), S1F_OK);
    CHECK_EQ_INT(used, w.bit / 8);
    CHECK_EQ_INT(W.brc[0], 2); CHECK_EQ_INT(W.thidx[0], 239);
    s1fdbaq_values(&W, v);                       /* per quad: IE, QE, IO, QO */
    const double sf = 237.19, n[7] = {0.2305, 0.6916, 1.1528, 1.6140, 2.0754, 2.5369, 3.1191};
    NEAR(v[0], n[5] * sf); NEAR(v[1], n[3] * sf); NEAR(v[2], -n[6] * sf); NEAR(v[3], n[4] * sf);
    NEAR(v[4], -n[0] * sf); NEAR(v[5], -n[1] * sf); NEAR(v[6], n[0] * sf); NEAR(v[7], -n[2] * sf);
    NEAR(v[8], n[1] * sf); NEAR(v[9], n[0] * sf); NEAR(v[10], n[2] * sf); NEAR(v[11], -n[0] * sf);
}

/* 130 quads: block 0 has 128 samples with BRC 0, block 1 has 2 samples with BRC 4 */
TEST(test_each_block_has_its_own_brc_and_thidx) {
    bw w = {{0}, 0};
    for (int ch = 0; ch < 4; ch++) {
        if (ch == 0) put(&w, "000");
        if (ch == 2) put(&w, "00000010");                        /* THIDX 2: simple reconstruction */
        for (int i = 0; i < 128; i++) put(&w, i == 5 ? "1 111" : "0 0");
        if (ch == 0) put(&w, "100");
        if (ch == 2) put(&w, "01100100");                        /* THIDX 100 */
        put(&w, "0 111111111"); put(&w, "1 00");
        pad16(&w);
    }
    size_t used = 0;
    static float v[4 * 130];
    CHECK_EQ_INT(s1fdbaq_decode(&W, w.b, w.bit / 8, 130, &used), S1F_OK);
    CHECK_EQ_INT(used, w.bit / 8);
    CHECK_EQ_INT(W.brc[0], 0); CHECK_EQ_INT(W.brc[1], 4); CHECK_EQ_INT(W.thidx[0], 2); CHECK_EQ_INT(W.thidx[1], 100);
    s1fdbaq_values(&W, v);
    NEAR(v[0], 0.0);                              /* BRC 0, THIDX 2, code 0: simple -> 0 */
    NEAR(v[4 * 5], -3.16);                        /* BRC 0, THIDX 2, code 3: B0[2] */
    NEAR(v[4 * 128], 3.6623 * 62.98);             /* BRC 4, THIDX 100, code 15 */
    NEAR(v[4 * 129], -0.1130 * 62.98);            /* BRC 4, code 0, negative */
}

TEST(test_refuses_what_it_cannot_decode) {
    bw w = {{0}, 0};
    size_t used;
    put(&w, "101"); put(&w, "0 0"); pad16(&w);                   /* BRC 5 does not exist */
    CHECK_EQ_INT(s1fdbaq_decode(&W, w.b, 8, 1, &used), S1F_BAD_BRC);
    CHECK_EQ_INT(s1fdbaq_decode(&W, w.b, 8, 0, &used), S1F_BAD_NQ);
    CHECK_EQ_INT(s1fdbaq_decode(&W, w.b, 8, S1FDBAQ_MAX_NQ + 1, &used), S1F_BAD_NQ);
    bw g = {{0}, 0};
    put(&g, "010"); put(&g, "0 111110"); put(&g, "1 0"); put(&g, "0 10"); pad16(&g);
    put(&g, "1 111111"); put(&g, "0 0"); put(&g, "0 110"); pad16(&g);
    CHECK_EQ_INT(s1fdbaq_decode(&W, g.b, g.bit / 8, 3, &used), S1F_SHORT);     /* the Q sections are missing */
    CHECK_EQ_INT(s1fdbaq_decode(&W, g.b, 1, 3, &used), S1F_SHORT);
    CHECK_EQ_INT(s1fdbaq_decode(&W, g.b, 0, 3, &used), S1F_SHORT);
}

/* the longest codes right up to the end of a buffer of exactly that size: no read beyond it */
TEST(test_never_reads_beyond_the_user_data) {
    static uint8_t exact[40];
    size_t used;
    memset(exact, 0xFF, sizeof exact);
    exact[0] = 0x9F;                                             /* BRC 4, then ones */
    CHECK_EQ_INT(s1fdbaq_decode(&W, exact, sizeof exact, 4000, &used), S1F_SHORT);
    CHECK(s1fdbaq_decode(&W, exact + 39, 1, 1, &used) != S1F_OK);
}

/* real echo packets: the four sections end at the end of the user data, or 2 octets before it
 * (the user data is filled to a multiple of 4 octets) */
TEST(test_real_packets_decode_to_the_end) {
    static uint8_t b[800000];
    size_t n = 0, pos = 0;
    int packets = 0, exact = 0;
    double power = 0;
    static float v[4 * S1FDBAQ_MAX_NQ];
    CHECK_EQ_INT(plat_read_file("tests/fixtures/s1real/excerpt-vv.dat", b, sizeof b, &n), 0);
    while (pos + S1_HDR <= n) {
        s1pkt p;
        size_t used = 0;
        if (s1pkt_decode(b + pos, n - pos, &p) != S1_OK) break;
        CHECK_EQ_INT(p.baq_mode, 12);
        size_t ud = p.total - S1_HDR;
        CHECK_EQ_INT(s1fdbaq_decode(&W, b + pos + S1_HDR, ud, p.nq, &used), S1F_OK);
        CHECK(used == ud || used + 2 == ud);
        exact += used == ud || used + 2 == ud;
        if (packets == 0) {
            s1fdbaq_values(&W, v);
            for (int i = 0; i < 4 * p.nq; i++) power += (double)v[i] * v[i];
            CHECK(power / (4 * p.nq) > 1.0 && power / (4 * p.nq) < 10000.0);
        }
        packets++;
        pos += p.total;
    }
    CHECK_EQ_INT(packets, 48);
    CHECK_EQ_INT(exact, 48);
}

/* a real packet with one bit of its user data turned: the decoder answers with one of its
 * codes and stays inside the user data. It is not an integrity check: Huffman codes fall back
 * into step and each section is filled to 16 bits, so most changed bits still decode to the
 * end (179 of the 200 tried here do). */
TEST(test_a_changed_bit_never_breaks_the_decoder) {
    static uint8_t b[800000];
    size_t n = 0, used = 0;
    s1pkt p;
    int unseen = 0;
    CHECK_EQ_INT(plat_read_file("tests/fixtures/s1real/excerpt-vv.dat", b, sizeof b, &n), 0);
    CHECK_EQ_INT(s1pkt_decode(b, n, &p), S1_OK);
    size_t ud = p.total - S1_HDR;
    for (int k = 0; k < 200; k++) {
        size_t at = S1_HDR + 3 + (size_t)k * 79;
        b[at] ^= (uint8_t)(1u << (k % 8));
        int rc = s1fdbaq_decode(&W, b + S1_HDR, ud, p.nq, &used);
        CHECK(rc == S1F_OK || rc == S1F_SHORT || rc == S1F_BAD_BRC);
        CHECK(used <= ud);
        unseen += rc == S1F_OK && (used == ud || used + 2 == ud);
        b[at] ^= (uint8_t)(1u << (k % 8));
    }
    CHECK(unseen > 0);
    CHECK_EQ_INT(s1fdbaq_decode(&W, b + S1_HDR, ud, p.nq, &used), S1F_OK);     /* restored: decodes again */
}

/* ---- added after the independent review of 2026-11-19: every table row and every code ---- */

/* annex 5.2, typed here from the specification's tables, not taken from the decoder */
static const double T_NRL[5][16] = {
    {0.3637, 1.0915, 1.8208, 2.6406},
    {0.3042, 0.9127, 1.5216, 2.1313, 2.8426},
    {0.2305, 0.6916, 1.1528, 1.6140, 2.0754, 2.5369, 3.1191},
    {0.1702, 0.5107, 0.8511, 1.1916, 1.5321, 1.8726, 2.2131, 2.5536, 2.8942, 3.3744},
    {0.1130, 0.3389, 0.5649, 0.7908, 1.0167, 1.2428, 1.4687, 1.6947, 1.9206, 2.1466, 2.3725, 2.5985, 2.8244, 3.0504,
     3.2764, 3.6623}};
static const int T_K[5] = {4, 5, 7, 10, 16}, T_SIMPLE[5] = {3, 3, 5, 6, 8};
static const double T_B[5][9] = {
    {3.00, 3.00, 3.16, 3.53}, {4.00, 4.00, 4.08, 4.37}, {6.00, 6.00, 6.00, 6.15, 6.50, 6.88},
    {9.00, 9.00, 9.00, 9.00, 9.36, 9.50, 10.10}, {15.00, 15.00, 15.00, 15.00, 15.00, 15.00, 15.22, 15.50, 16.05}};
/* table 5.2-3, the rows the specification prints at the head of its six columns, and some more */
static const struct { int thidx; double sf; } T_SF[] = {
    {0, 0.00}, {1, 0.63}, {2, 1.25}, {4, 2.51}, {47, 29.45}, {48, 30.08}, {49, 30.71}, {50, 31.33}, {94, 58.91},
    {95, 59.53}, {96, 60.16}, {100, 62.98}, {130, 100.58}, {141, 114.37}, {142, 115.62}, {143, 116.87}, {188, 173.27},
    {189, 174.53}, {190, 175.78}, {200, 188.31}, {235, 232.18}, {236, 233.43}, {237, 234.69}, {239, 237.19},
    {254, 255.99}, {255, 255.99}};
/* figures 4-7 to 4-11 as this project reads them; a second copy, so a slip in one is seen */
static const char *T_HUFF[5][16] = {
    {"0", "10", "110", "111"},
    {"0", "10", "110", "1110", "1111"},
    {"0", "10", "110", "1110", "11110", "111110", "111111"},
    {"00", "01", "10", "110", "1110", "11110", "111110", "1111110", "11111110", "11111111"},
    {"00", "010", "011", "100", "101", "1100", "1101", "1110", "11110", "111110", "11111100", "11111101", "111111100",
     "111111101", "111111110", "111111111"}};

TEST(test_every_table_row) {
    for (int b = 0; b < 5; b++) {
        for (int m = 0; m < T_K[b]; m++) {
            NEAR(s1fdbaq_value(b, 100, m, 0), T_NRL[b][m] * 62.98);              /* normal reconstruction */
            NEAR(s1fdbaq_value(b, 100, m, 1), -T_NRL[b][m] * 62.98);
            for (int t = 0; t <= T_SIMPLE[b]; t++)                               /* simple reconstruction */
                NEAR(s1fdbaq_value(b, t, m, 0), m < T_K[b] - 1 ? (double)m : T_B[b][t]);
            double sf_above = T_SIMPLE[b] == 3 ? 2.51 : 0;                       /* the first THIDX above the limit */
            if (sf_above > 0) NEAR(s1fdbaq_value(b, T_SIMPLE[b] + 1, m, 0), T_NRL[b][m] * sf_above);
        }
        CHECK(s1fdbaq_value(b, 100, T_K[b], 0) == 0.0f);                         /* no such magnitude code */
    }
    for (size_t i = 0; i < sizeof T_SF / sizeof T_SF[0]; i++)
        if (T_SF[i].thidx > 3) NEAR(s1fdbaq_value(0, T_SF[i].thidx, 0, 0) / 0.3637, T_SF[i].sf);
    for (int t = 4; t < 255; t++)                                                /* the sigma factors rise */
        CHECK(s1fdbaq_value(0, t + 1, 0, 0) >= s1fdbaq_value(0, t, 0, 0));
}

/* one block per bit rate code holding every magnitude code, both signs, in all four sections */
TEST(test_every_code_of_every_bit_rate) {
    for (int b = 0; b < 5; b++) {
        bw w = {{0}, 0};
        int k = T_K[b], nq = 2 * k;
        char brc[4] = {(char)('0' + ((b >> 2) & 1)), (char)('0' + ((b >> 1) & 1)), (char)('0' + (b & 1)), 0};
        for (int ch = 0; ch < 4; ch++) {
            if (ch == 0) put(&w, brc);
            if (ch == 2) put(&w, "01100100");                                    /* THIDX 100 */
            for (int i = 0; i < nq; i++) {
                int m = ch % 2 ? k - 1 - i % k : i % k;                          /* odd sections run the codes backwards */
                put(&w, (i + ch) % 2 ? "1" : "0");
                put(&w, T_HUFF[b][m]);
            }
            pad16(&w);
        }
        size_t used = 0;
        static float v[4 * 32];
        CHECK_EQ_INT(s1fdbaq_decode(&W, w.b, w.bit / 8, nq, &used), S1F_OK);
        CHECK_EQ_INT(used, w.bit / 8);
        s1fdbaq_values(&W, v);
        for (int i = 0; i < nq; i++) {
            const int order[4] = {0, 2, 1, 3};                                   /* values per quad: IE, QE, IO, QO */
            for (int j = 0; j < 4; j++) {
                int ch = order[j], m = ch % 2 ? k - 1 - i % k : i % k;
                double want = T_NRL[b][m] * 62.98 * ((i + ch) % 2 ? -1 : 1);
                NEAR(v[4 * i + j], want);
            }
        }
    }
}

/* the two codes the worked examples of section 4.4 spell out: BRC 2, "0 111110" is +code 5;
 * BRC 3, "1 11111111" is -code 9 */
TEST(test_codes_of_the_worked_examples) {
    bw w = {{0}, 0};
    size_t used;
    float v[4];
    put(&w, "010"); put(&w, "0 111110"); pad16(&w); put(&w, "0 0"); pad16(&w);
    put(&w, "11101111"); put(&w, "0 0"); pad16(&w); put(&w, "0 0"); pad16(&w);      /* THIDX 239 */
    CHECK_EQ_INT(s1fdbaq_decode(&W, w.b, w.bit / 8, 1, &used), S1F_OK);
    CHECK_EQ_INT(W.ie[0], 5 + 1);
    s1fdbaq_values(&W, v);
    NEAR(v[0], 2.5369 * 237.19);
    bw x = {{0}, 0};
    put(&x, "011"); put(&x, "1 11111111"); pad16(&x); put(&x, "0 00"); pad16(&x);
    put(&x, "00000011"); put(&x, "0 00"); pad16(&x); put(&x, "0 00"); pad16(&x);    /* THIDX 3 */
    CHECK_EQ_INT(s1fdbaq_decode(&W, x.b, x.bit / 8, 1, &used), S1F_OK);
    CHECK_EQ_INT(W.ie[0], -(9 + 1));
    s1fdbaq_values(&W, v);
    NEAR(v[0], -9.0);
}

TEST(test_the_largest_packet_and_the_state_after_a_refusal) {
    static uint8_t big[40000];
    bw w = {{0}, 0};
    size_t used = 7, at = 0;
    memset(big, 0, sizeof big);                          /* all zeros: BRC 0, every sample "+code 0", THIDX 0 */
    for (int ch = 0; ch < 4; ch++) {
        size_t bits = 256 * (128 * 2 + (ch == 0 ? 3 : ch == 2 ? 8 : 0));
        at += (bits + 15) / 16 * 2;
    }
    CHECK_EQ_INT(s1fdbaq_decode(&W, big, at, S1FDBAQ_MAX_NQ, &used), S1F_OK);
    CHECK_EQ_INT(used, at); CHECK_EQ_INT(W.nq, S1FDBAQ_MAX_NQ);
    put(&w, "101"); pad16(&w);
    float v[4] = {7, 7, 7, 7};
    CHECK_EQ_INT(s1fdbaq_decode(&W, w.b, 2, 1, &used), S1F_BAD_BRC);
    CHECK_EQ_INT(used, 0); CHECK_EQ_INT(W.nq, 0);
    s1fdbaq_values(&W, v);                               /* nothing decoded: nothing written */
    CHECK(v[0] == 7 && v[3] == 7);
}

/* two real packets over land that use all five bit rate codes. Beyond decoding to the end,
 * which a swap of two codes of equal length would not disturb: smaller magnitudes are more
 * frequent, so within a bit rate code the counts fall from code to code (the last code
 * collects everything above and may be larger than the one before it). */
TEST(test_real_packets_of_every_bit_rate) {
    static uint8_t b[40000];
    size_t n = 0, pos = 0;
    long count[5][16] = {{0}}, blocks[5] = {0};
    CHECK_EQ_INT(plat_read_file("tests/fixtures/s1real/land-vv.dat", b, sizeof b, &n), 0);
    while (pos + S1_HDR <= n) {
        s1pkt p;
        size_t used = 0;
        if (s1pkt_decode(b + pos, n - pos, &p) != S1_OK) break;
        size_t ud = p.total - S1_HDR;
        CHECK_EQ_INT(s1fdbaq_decode(&W, b + pos + S1_HDR, ud, p.nq, &used), S1F_OK);
        CHECK(used == ud || used + 2 == ud);
        for (int i = 0; i < W.nq; i++) {
            int r = W.brc[i / S1FDBAQ_BLOCK];
            const int8_t c[4] = {W.ie[i], W.io[i], W.qe[i], W.qo[i]};
            for (int j = 0; j < 4; j++) count[r][(c[j] < 0 ? -c[j] : c[j]) - 1]++;
            if (i % S1FDBAQ_BLOCK == 0) blocks[r]++;
        }
        pos += p.total;
    }
    for (int r = 0; r < 5; r++) {
        CHECK(blocks[r] >= 3);
        for (int m = 0; m + 2 < T_K[r]; m++)
            if (count[r][m] < count[r][m + 1]) {
                fprintf(stderr, "bit rate code %d: code %d seen %ld times, code %d %ld times\n", r, m, count[r][m], m + 1, count[r][m + 1]);
                CHECK(0);
            }
    }
}

int main(void) {
    RUN(test_value_follows_the_reconstruction_law);
    RUN(test_decodes_a_hand_built_block);
    RUN(test_each_block_has_its_own_brc_and_thidx);
    RUN(test_refuses_what_it_cannot_decode);
    RUN(test_never_reads_beyond_the_user_data);
    RUN(test_real_packets_decode_to_the_end);
    RUN(test_a_changed_bit_never_breaks_the_decoder);
    RUN(test_every_table_row);
    RUN(test_every_code_of_every_bit_rate);
    RUN(test_codes_of_the_worked_examples);
    RUN(test_the_largest_packet_and_the_state_after_a_refusal);
    RUN(test_real_packets_of_every_bit_rate);
    return T_DONE("test_s1fdbaq");
}
