#include "ccsds/s1fdbaq.h"
#include <string.h>

/* annex 5.2.2.2, table 5.2-3: sigma factors by THIDX */
static const float SF[256] = {
    0.00f, 0.63f, 1.25f, 1.88f, 2.51f, 3.13f, 3.76f, 4.39f, 5.01f, 5.64f, 6.27f, 6.89f,
    7.52f, 8.15f, 8.77f, 9.40f, 10.03f, 10.65f, 11.28f, 11.91f, 12.53f, 13.16f, 13.79f, 14.41f,
    15.04f, 15.67f, 16.29f, 16.92f, 17.55f, 18.17f, 18.80f, 19.43f, 20.05f, 20.68f, 21.31f, 21.93f,
    22.56f, 23.19f, 23.81f, 24.44f, 25.07f, 25.69f, 26.32f, 26.95f, 27.57f, 28.20f, 28.83f, 29.45f,
    30.08f, 30.71f, 31.33f, 31.96f, 32.59f, 33.21f, 33.84f, 34.47f, 35.09f, 35.72f, 36.35f, 36.97f,
    37.60f, 38.23f, 38.85f, 39.48f, 40.11f, 40.73f, 41.36f, 41.99f, 42.61f, 43.24f, 43.87f, 44.49f,
    45.12f, 45.75f, 46.37f, 47.00f, 47.63f, 48.25f, 48.88f, 49.51f, 50.13f, 50.76f, 51.39f, 52.01f,
    52.64f, 53.27f, 53.89f, 54.52f, 55.15f, 55.77f, 56.40f, 57.03f, 57.65f, 58.28f, 58.91f, 59.53f,
    60.16f, 60.79f, 61.41f, 62.04f, 62.98f, 64.24f, 65.49f, 66.74f, 68.00f, 69.25f, 70.50f, 71.76f,
    73.01f, 74.26f, 75.52f, 76.77f, 78.02f, 79.28f, 80.53f, 81.78f, 83.04f, 84.29f, 85.54f, 86.80f,
    88.05f, 89.30f, 90.56f, 91.81f, 93.06f, 94.32f, 95.57f, 96.82f, 98.08f, 99.33f, 100.58f, 101.84f,
    103.09f, 104.34f, 105.60f, 106.85f, 108.10f, 109.35f, 110.61f, 111.86f, 113.11f, 114.37f, 115.62f, 116.87f,
    118.13f, 119.38f, 120.63f, 121.89f, 123.14f, 124.39f, 125.65f, 126.90f, 128.15f, 129.41f, 130.66f, 131.91f,
    133.17f, 134.42f, 135.67f, 136.93f, 138.18f, 139.43f, 140.69f, 141.94f, 143.19f, 144.45f, 145.70f, 146.95f,
    148.21f, 149.46f, 150.71f, 151.97f, 153.22f, 154.47f, 155.73f, 156.98f, 158.23f, 159.49f, 160.74f, 161.99f,
    163.25f, 164.50f, 165.75f, 167.01f, 168.26f, 169.51f, 170.77f, 172.02f, 173.27f, 174.53f, 175.78f, 177.03f,
    178.29f, 179.54f, 180.79f, 182.05f, 183.30f, 184.55f, 185.81f, 187.06f, 188.31f, 189.57f, 190.82f, 192.07f,
    193.33f, 194.58f, 195.83f, 197.09f, 198.34f, 199.59f, 200.85f, 202.10f, 203.35f, 204.61f, 205.86f, 207.11f,
    208.37f, 209.62f, 210.87f, 212.13f, 213.38f, 214.63f, 215.89f, 217.14f, 218.39f, 219.65f, 220.90f, 222.15f,
    223.41f, 224.66f, 225.91f, 227.17f, 228.42f, 229.67f, 230.93f, 232.18f, 233.43f, 234.69f, 235.94f, 237.19f,
    238.45f, 239.70f, 240.95f, 242.21f, 243.46f, 244.71f, 245.97f, 247.22f, 248.47f, 249.73f, 250.98f, 252.23f,
    253.49f, 254.74f, 255.99f, 255.99f};
/* annex 5.2.2.1, table 5.2-2: normalised reconstruction levels by BRC and magnitude code */
static const float NRL[5][16] = {
    {0.3637f, 1.0915f, 1.8208f, 2.6406f},
    {0.3042f, 0.9127f, 1.5216f, 2.1313f, 2.8426f},
    {0.2305f, 0.6916f, 1.1528f, 1.6140f, 2.0754f, 2.5369f, 3.1191f},
    {0.1702f, 0.5107f, 0.8511f, 1.1916f, 1.5321f, 1.8726f, 2.2131f, 2.5536f, 2.8942f, 3.3744f},
    {0.1130f, 0.3389f, 0.5649f, 0.7908f, 1.0167f, 1.2428f, 1.4687f, 1.6947f, 1.9206f, 2.1466f, 2.3725f, 2.5985f,
     2.8244f, 3.0504f, 3.2764f, 3.6623f}};
static const int LEVELS[5] = {4, 5, 7, 10, 16};          /* magnitude codes per BRC (k) */
static const int SIMPLE_MAX[5] = {3, 3, 5, 6, 8};        /* simple reconstruction for THIDX up to this (section 4.4) */
/* annex 5.2.1, table 5.2-1: value of the top magnitude code in simple reconstruction, by THIDX */
static const float BTOP[5][9] = {
    {3.0000f, 3.0000f, 3.1600f, 3.5300f},
    {4.0000f, 4.0000f, 4.0800f, 4.3700f},
    {6.0000f, 6.0000f, 6.0000f, 6.1500f, 6.5000f, 6.8800f},
    {9.0000f, 9.0000f, 9.0000f, 9.0000f, 9.3600f, 9.5000f, 10.1000f},
    {15.0000f, 15.0000f, 15.0000f, 15.0000f, 15.0000f, 15.0000f, 15.2200f, 15.5000f, 16.0500f}};
/* figures 4-7 to 4-11: Huffman code of each magnitude code, first bit first. The figures are
 * drawings; these codes agree with the examples of section 4.4 and decode every echo packet of
 * a real product to the end of its user data (tests/test_s1fdbaq.c, results/picture/picture.md). */
static const char *const HUFF[5][16] = {
    {"0", "10", "110", "111"},
    {"0", "10", "110", "1110", "1111"},
    {"0", "10", "110", "1110", "11110", "111110", "111111"},
    {"00", "01", "10", "110", "1110", "11110", "111110", "1111110", "11111110", "11111111"},
    {"00", "010", "011", "100", "101", "1100", "1101", "1110", "11110", "111110", "11111100", "11111101",
     "111111100", "111111101", "111111110", "111111111"}};
#define PEEK 9                                           /* the longest code */
static uint8_t h_code[5][1 << PEEK], h_len[5][1 << PEEK];  /* by the next 9 bits */
static int built;

static void build(void) {
    for (int b = 0; b < 5; b++)
        for (int m = 0; m < LEVELS[b]; m++) {
            int len = (int)strlen(HUFF[b][m]), v = 0;
            for (int i = 0; i < len; i++) v = (v << 1) | (HUFF[b][m][i] - '0');
            for (int r = 0; r < (1 << (PEEK - len)); r++) {
                h_code[b][(v << (PEEK - len)) | r] = (uint8_t)m;
                h_len[b][(v << (PEEK - len)) | r] = (uint8_t)len;
            }
        }
    built = 1;
}

typedef struct { const uint8_t *p; size_t n, nbits, bit; } bits;

/* the next k bits (k <= 16); beyond the end the bits read as 0 and are never taken from memory */
static uint32_t peek(const bits *b, int k) {
    size_t by = b->bit >> 3;
    uint32_t w = 0;
    for (size_t i = 0; i < 4; i++) w = (w << 8) | (by + i < b->n ? b->p[by + i] : 0u);
    return (w >> (32 - k - (int)(b->bit & 7))) & ((1u << k) - 1);
}

enum { IE, IO, QE, QO };

static int section(s1fdbaq *w, bits *b, int kind, int8_t *out) {
    for (int s = 0, blk = 0; s < w->nq; s += S1FDBAQ_BLOCK, blk++) {
        if (kind == IE) {
            if (b->bit + 3 > b->nbits) return S1F_SHORT;
            w->brc[blk] = (uint8_t)peek(b, 3);
            b->bit += 3;
            if (w->brc[blk] > 4) return S1F_BAD_BRC;
        }
        if (kind == QE) {
            if (b->bit + 8 > b->nbits) return S1F_SHORT;
            w->thidx[blk] = (uint8_t)peek(b, 8);
            b->bit += 8;
        }
        int r = w->brc[blk], end = s + S1FDBAQ_BLOCK < w->nq ? s + S1FDBAQ_BLOCK : w->nq;
        for (int i = s; i < end; i++) {
            uint32_t v = peek(b, PEEK + 1);
            int k = (int)(v & ((1u << PEEK) - 1));
            b->bit += 1u + h_len[r][k];
            out[i] = (int8_t)((v >> PEEK) ? -(h_code[r][k] + 1) : h_code[r][k] + 1);
        }
        if (b->bit > b->nbits) return S1F_SHORT;         /* checked per block: at most 1280 bits past the end, all read as 0 */
    }
    b->bit = (b->bit + 15) & ~(size_t)15;
    return b->bit > b->nbits ? S1F_SHORT : S1F_OK;
}

int s1fdbaq_decode(s1fdbaq *w, const uint8_t *ud, size_t n, int nq, size_t *used) {
    if (!built) build();
    *used = 0;
    w->nq = 0;
    if (nq < 1 || nq > S1FDBAQ_MAX_NQ) return S1F_BAD_NQ;
    bits b = {ud, n, n * 8, 0};
    int rc;
    w->nq = nq;
    if ((rc = section(w, &b, IE, w->ie)) || (rc = section(w, &b, IO, w->io)) ||
        (rc = section(w, &b, QE, w->qe)) || (rc = section(w, &b, QO, w->qo))) {
        w->nq = 0;
        return rc;
    }
    *used = b.bit / 8;
    return S1F_OK;
}

float s1fdbaq_value(int brc, int thidx, int mcode, int negative) {
    if (brc < 0 || brc > 4 || thidx < 0 || thidx > 255 || mcode < 0 || mcode >= LEVELS[brc]) return 0.0f;
    float v = thidx <= SIMPLE_MAX[brc] ? (mcode < LEVELS[brc] - 1 ? (float)mcode : BTOP[brc][thidx])
                                       : NRL[brc][mcode] * SF[thidx];
    return negative ? -v : v;
}

static float val(const s1fdbaq *w, int8_t sc, int blk) {
    return s1fdbaq_value(w->brc[blk], w->thidx[blk], (sc < 0 ? -sc : sc) - 1, sc < 0);
}

void s1fdbaq_values(const s1fdbaq *w, float *iq) {
    for (int i = 0; i < w->nq; i++) {
        int blk = i / S1FDBAQ_BLOCK;
        iq[4 * i] = val(w, w->ie[i], blk);
        iq[4 * i + 1] = val(w, w->qe[i], blk);
        iq[4 * i + 2] = val(w, w->io[i], blk);
        iq[4 * i + 3] = val(w, w->qo[i], blk);
    }
}
