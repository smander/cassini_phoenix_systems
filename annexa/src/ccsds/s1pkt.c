#include "ccsds/s1pkt.h"
#include <string.h>

static uint32_t be(const uint8_t *b, int n) {
    uint32_t v = 0;
    for (int i = 0; i < n; i++) v = (v << 8) | b[i];
    return v;
}

int s1pkt_decode(const uint8_t *b, size_t avail, s1pkt *p) {
    memset(p, 0, sizeof *p);
    if (avail < S1_HDR) return S1_SHORT;
    uint32_t w = be(b, 2);
    p->version = (int)(w >> 13);
    p->type = (int)(w >> 12) & 1;
    p->shf = (int)(w >> 11) & 1;
    p->pid = (int)(w >> 4) & 0x7F;
    p->pcat = (int)w & 0xF;
    w = be(b + 2, 2);
    p->seq_flags = (int)(w >> 14);
    p->seq = (int)w & 0x3FFF;
    p->pdl = (int)be(b + 4, 2);
    p->total = (size_t)p->pdl + 7;
    p->coarse = be(b + 6, 4);
    p->fine = (uint16_t)be(b + 10, 2);
    p->time_us = (int64_t)p->coarse * 1000000 + ((int64_t)p->fine * 1000000) / 65536;
    p->sync = be(b + 12, 4);
    p->dtid = be(b + 16, 4);
    p->ecc = b[20];
    p->test_mode = (b[21] >> 4) & 7;
    p->rx_ch = b[21] & 0xF;
    p->icid = be(b + 22, 4);
    p->widx = b[26];
    p->word = (uint16_t)be(b + 27, 2);
    p->spct = be(b + 29, 4);
    p->prict = be(b + 33, 4);
    p->err_flag = b[37] >> 7;
    p->baq_mode = b[37] & 0x1F;
    p->baq_block = b[38];
    p->range_dec = b[40];
    p->rx_gain = b[41];
    p->txprr_code = (int)be(b + 42, 2);
    p->txpsf_code = (int)be(b + 44, 2);
    p->txpl = be(b + 46, 3);
    p->rank = b[49] & 0x1F;
    p->pri = be(b + 50, 3);
    p->swst = be(b + 53, 3);
    p->swl = be(b + 56, 3);
    p->pol = (b[59] >> 4) & 7;
    p->el_beam = b[60] >> 4;
    p->az_beam = (int)be(b + 60, 2) & 0x3FF;
    p->cal_mode = b[62] >> 6;
    p->tx_pulse = b[62] & 0x1F;
    p->sig_type = b[63] >> 4;
    p->swap = b[63] & 1;
    p->swath = b[64];
    p->nq = (int)be(b + 65, 2);
    if (p->pdl < 61) return S1_BADLEN;
    if (p->total > avail) return S1_TRUNC;
    return S1_OK;
}

long s1pkt_resync(const uint8_t *b, size_t n, size_t from) {
    for (size_t i = from; i + 16 <= n; i++)
        if (b[i + 12] == 0x35 && b[i + 13] == 0x2E && b[i + 14] == 0xF8 && b[i + 15] == 0x53) return (long)i;
    return -1;
}

static int64_t mjd_us(const uint8_t *b) {
    return ((int64_t)be(b, 2) * 86400000 + (int64_t)be(b + 2, 4)) * 1000 + (int64_t)be(b + 6, 2);
}

void s1annot_decode(const uint8_t b[S1_ANNOT], s1annot *r) {
    r->sensing_us = mjd_us(b);
    r->downlink_us = mjd_us(b + 8);
    r->length = (int)be(b + 16, 2);
    r->frames = (int)be(b + 18, 2);
    r->missing = (int)be(b + 20, 2);
    r->crc_flag = b[22];
    r->vcid_present = b[23] >> 7;
    r->vcid = b[23] & 0x3F;
    r->channel = b[24] >> 6;
}
