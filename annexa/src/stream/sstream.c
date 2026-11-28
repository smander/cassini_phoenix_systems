#include "stream/sstream.h"
#include <math.h>
#include <string.h>

void sstream_init(sstream *s) { memset(s, 0, sizeof *s); }

static double dbl(const uint16_t *w) {
    uint64_t u = 0;
    double d;
    for (int i = 0; i < 4; i++) u = (u << 16) | w[i];
    memcpy(&d, &u, 8);
    return d;
}

static double flt(const uint16_t *w) {
    uint32_t u = ((uint32_t)w[0] << 16) | w[1];
    float f;
    memcpy(&f, &u, 4);
    return (double)f;
}

static int64_t rounded(double v) { return v >= 0 && v < 1e12 ? (int64_t)(v + 0.5) : -2; }   /* -2: not a number or absurd */

static void close_run(sstream *s, ss_block *b) {
    memset(b, 0, sizeof *b);
    b->n_words = s->run_n;
    b->complete = s->run_n == 64;
    b->pvt_ok = s->run_n >= 22;
    b->r_km = b->v_ms = b->same_stamp = b->pvt_diff = b->stamp_back = -1;
    s->blocks++;
    if (!b->pvt_ok) return;
    const uint16_t *w = s->run;
    double x = dbl(w + 1), y = dbl(w + 5), z = dbl(w + 9), vx = flt(w + 13), vy = flt(w + 15), vz = flt(w + 17);
    b->r_km = rounded(sqrt(x * x + y * y + z * z) / 1000.0);
    b->v_ms = rounded(sqrt(vx * vx + vy * vy + vz * vz));
    uint64_t stamp = 0;
    for (int i = 19; i <= 22; i++) stamp = (stamp << 16) | w[i];
    b->first = !s->have_pvt;
    if (s->have_pvt) {
        b->same_stamp = stamp == s->stamp;
        b->stamp_back = stamp < s->stamp;
        b->pvt_diff = 0;
        for (int i = 1; i <= 22; i++) b->pvt_diff += w[i] != s->pvt[i];
    }
    memcpy(s->pvt, w, sizeof s->pvt);
    s->stamp = stamp;
    s->have_pvt = 1;
}

int sstream_add(sstream *s, const s1pkt *p, ss_step *st, ss_block *blk) {
    memset(st, 0, sizeof *st);
    st->seq = p->seq;
    st->spct = p->spct;
    st->prict = p->prict;
    st->widx = p->widx;
    st->prev_widx = s->have_ref ? s->prev_widx : -1;
    st->sig_type = p->sig_type;
    st->swath = p->swath;
    st->first = !s->have_ref;
    st->same_dtid = st->same_ecc = st->same_icid = st->same_rxch = 1;
    if (s->have_ref) {
        const s1pkt *r = &s->ref;
        st->d_seq = (p->seq - r->seq) & 0x3FFF;
        st->d_spct = (int64_t)p->spct - (int64_t)r->spct;
        st->d_prict = (int64_t)p->prict - (int64_t)r->prict;
        st->d_time_us = p->time_us - r->time_us;
        st->same_dtid = p->dtid == r->dtid;
        st->same_ecc = p->ecc == r->ecc;
        st->same_icid = p->icid == r->icid;
        st->same_rxch = p->rx_ch == r->rx_ch;
        st->older = p->spct < r->spct;
        for (int i = 0; i < s->rn; i++) st->dup |= s->recent[i] == p->spct;
        if (!st->dup && !st->older && st->d_spct > 1) {
            st->lost = st->d_prict > 1 ? st->d_prict - 1 : st->d_spct - 1;   /* the PRI count is the exact one (3.2.4.1) */
            s->gaps++;
            s->lost += st->lost;
        }
    }
    s->dups += st->dup;
    s->olders += st->older;
    if (!st->dup && !st->older) { s->ref = *p; s->have_ref = 1; }
    s->recent[s->rnext] = p->spct;
    s->rnext = (s->rnext + 1) % SS_RECENT;
    if (s->rn < SS_RECENT) s->rn++;
    s->win[s->wnext] = *st;
    s->wnext = (s->wnext + 1) % SS_WIN;
    if (s->wn < SS_WIN) s->wn++;
    s->n++;
    if (st->dup || st->older) return 0;      /* a replayed or late packet is not part of the run */
    s->prev_widx = p->widx;
    /* the ancillary block: a run of word indices 1, 2, ... closes at 64 or when it breaks */
    int closed = 0, w = p->widx;
    if (w >= 1 && w <= 64 && w == s->run_n + 1) {
        s->run[w] = p->word;
        s->run_n = w;
        if (w == 64) { close_run(s, blk); closed = 1; s->run_n = 0; }
    } else {
        if (s->run_n > 0) { close_run(s, blk); closed = 1; }
        s->run_n = 0;
        if (w == 1) { s->run[1] = p->word; s->run_n = 1; }
    }
    return closed;
}

int sstream_window(const sstream *s, ss_step *out, int cap) {
    int n = s->wn < cap ? s->wn : cap;
    if (n <= 0) return 0;
    for (int i = 0; i < n; i++) out[i] = s->win[(s->wnext - n + i + 2 * SS_WIN) % SS_WIN];
    if (n) out[n - 1].last = 1;
    return n;
}

int sstream_finish(sstream *s, ss_block *blk) {
    if (s->run_n <= 0) return 0;
    close_run(s, blk);
    s->run_n = 0;
    return 1;
}
