#include "cfdp/xfer.h"
#include <string.h>

/* a 64-bit file quantity as a BA field: never negative, never wrapped */
static int64_t s64(uint64_t v) { return v > (uint64_t)INT64_MAX ? INT64_MAX : (int64_t)v; }

cxfer *cxfer_new(arena *a, size_t cap) {
    cxfer *x = arena_alloc(a, sizeof *x);
    if (!x) return NULL;
    x->shadow = arena_alloc(a, cap ? cap : 1);
    x->map = arena_alloc(a, cap ? cap : 1);
    x->cap = cap;
    return x->shadow && x->map ? x : NULL;
}

void cxfer_reset(cxfer *x, uint64_t src, uint64_t seq, uint64_t dst, int64_t id) {
    uint8_t *s = x->shadow, *m = x->map;
    size_t cap = x->cap;
    memset(m, 0, cap);
    memset(s, 0, cap);           /* a kept file must not carry octets of an earlier transfer */
    memset(x, 0, sizeof *x);
    x->shadow = s;
    x->map = m;
    x->cap = cap;
    x->used = 1;
    x->src = src;
    x->seq = seq;
    x->dst = dst;
    x->id = id;
}

/* version, mode, CRC flag, large-file flag and the lengths of entity IDs and sequence number */
static int hdr_of(const cf_pdu *p) {
    return (p->version << 12) | (p->mode << 11) | (p->crc_flag << 10) | (p->large << 9) | (p->id_len << 4) | p->seq_len;
}

static void header(cxfer *x, const cf_pdu *p, cx_step *st) {
    if (!x->have_hdr) { x->have_hdr = 1; x->hdr = hdr_of(p); }
    st->hdr_same = x->hdr == hdr_of(p);
}

static void push(cxfer *x, cx_step *st) {
    st->faults_ignored = x->faults_ignored;
    st->have_meta = x->have_meta;
    st->have_eof = x->have_eof;
    st->covered = (int64_t)x->covered;
    st->n_segs = x->n_segs;
    st->max_end = s64(x->max_end);
    x->win[x->wnext] = *st;
    x->wnext = (x->wnext + 1) % CX_WIN;
    if (x->wn < CX_WIN) x->wn++;
    x->n_pdus++;
}

void cxfer_meta(cxfer *x, const cf_pdu *p, cx_step *st) {
    memset(st, 0, sizeof *st);
    st->kind = CX_META;
    header(x, p, st);
    st->first = !x->have_meta;
    st->size = s64(p->file_size);
    st->cksum_type = p->cksum_type;
    /* size 0 declares a file of unbounded size (table 5-9): nothing to compare */
    st->eof_size = x->have_eof && p->file_size ? s64(x->eof_size) : -1;
    st->meta_size = -1;
    if (!x->have_meta) {
        x->have_meta = 1;
        x->meta_size = p->file_size;
        x->meta_cksum = p->cksum_type;
        x->faults_ignored = p->n_fault_ignore;
        memcpy(x->src_name, p->src_name, sizeof x->src_name);
        memcpy(x->dst_name, p->dst_name, sizeof x->dst_name);
        st->same = 1;
    } else {
        st->same = p->file_size == x->meta_size && p->cksum_type == x->meta_cksum && !strcmp(p->src_name, x->src_name) &&
                   !strcmp(p->dst_name, x->dst_name);
    }
    push(x, st);
}

int cxfer_seg(cxfer *x, const cf_pdu *p, cx_step *st) {
    memset(st, 0, sizeof *st);
    st->kind = CX_SEG;
    header(x, p, st);
    st->off = s64(p->offset);
    st->len = s64(p->len);
    st->eof_size = st->meta_size = -1;
    uint64_t end = p->offset + p->len;
    if (end < p->offset) end = UINT64_MAX;        /* wrapped past 2^64 */
    st->beyond = (x->have_meta && x->meta_size && end > x->meta_size) || (x->have_eof && end > x->eof_size);
    for (size_t i = 0; i < p->len; i++) {
        uint64_t at = p->offset + i;
        if (at >= x->cap) break;
        if (x->map[at]) {
            st->ovl++;
            st->ovl_diff += x->shadow[at] != p->data[i];
        } else {
            x->shadow[at] = p->data[i];
            x->map[at] = 1;
            st->new_bytes++;
        }
    }
    x->covered += (uint64_t)st->new_bytes;
    x->diff_bytes += (uint64_t)st->ovl_diff;
    if (end > x->max_end) x->max_end = end;
    x->n_segs++;
    push(x, st);
    return end > x->cap ? -1 : 0;
}

void cxfer_eof(cxfer *x, const cf_pdu *p, cx_step *st) {
    memset(st, 0, sizeof *st);
    st->kind = CX_EOF;
    header(x, p, st);
    st->cond = p->cond;
    st->size = s64(p->file_size);
    st->meta_size = x->have_meta && x->meta_size ? s64(x->meta_size) : -1;
    st->eof_size = -1;
    st->first = !x->have_eof;
    st->same = 1;
    if (p->cond) x->cancelled = 1;             /* an EOF that reports an error ends the transfer (4.6.6.1.1) */
    else if (!x->have_eof) {
        x->have_eof = 1;
        x->eof_size = p->file_size;
        x->eof_cksum = p->checksum;
    } else {
        st->same = p->file_size == x->eof_size && p->checksum == x->eof_cksum;
    }
    push(x, st);
}

static uint64_t size_of(const cxfer *x) {
    return x->have_eof ? x->eof_size : x->have_meta && x->meta_size ? x->meta_size : x->max_end;
}

int64_t cxfer_size(const cxfer *x) { return s64(size_of(x)); }

int64_t cxfer_missing(const cxfer *x) {
    uint64_t size = size_of(x), held = 0;
    if (size > x->cap) {
        uint64_t in = x->covered < x->cap ? x->covered : x->cap, a = size - x->cap, b = x->cap - in;
        return a > UINT64_MAX - b ? INT64_MAX : s64(a + b);
    }
    if (x->max_end <= size) return s64(size - x->covered);
    for (uint64_t i = 0; i < size; i++) held += x->map[i];   /* data beyond the size was stored too */
    return s64(size - held);
}

int cxfer_complete(const cxfer *x) {
    return x->have_meta && x->have_eof && !x->cancelled && x->eof_size <= x->cap && cxfer_missing(x) == 0;
}

const uint8_t *cxfer_file(const cxfer *x) { return x->shadow; }
uint64_t cxfer_diff_bytes(const cxfer *x) { return x->diff_bytes; }
int cxfer_cksum_type(const cxfer *x) { return x->have_meta ? x->meta_cksum : -1; }

int cxfer_window(const cxfer *x, cx_step *out, int cap) {
    int n = x->wn < cap ? x->wn : cap;
    if (n <= 0) return 0;
    for (int i = 0; i < n; i++) out[i] = x->win[(x->wnext - n + i + 2 * CX_WIN) % CX_WIN];
    out[n - 1].last = 1;
    return n;
}
int cxfer_cancelled(const cxfer *x) { return x->cancelled; }
