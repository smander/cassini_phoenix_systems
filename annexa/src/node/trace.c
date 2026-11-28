#include "node/trace.h"
#include <math.h>
#include <string.h>
#include "node/product_snt2.h"
#include "util/sat.h"

static ba_event *ev(const ba_sem *s, ba_trace *t, int act) {
    if (act < 0 || t->n >= t->cap) return NULL;
    ba_event *e = &t->e[t->n++];
    e->act = (uint8_t)act;
    for (int i = 0; i < BA_MAXF; i++) e->f[i] = i < s->act[act].nf ? s->act[act].fdef[i] : 0;
    return e;
}

static int set_f(const ba_sem *s, ba_event *e, const char *name, int64_t v) {
    int k = ba_field(s, e->act, name);
    if (k < 0) return -1;
    e->f[k] = v;
    return 0;
}

/* receiveFrag field index for each part field, cached per loaded semantics (its serial: an
 * arena reset can put a different semantics at the same address) */
static uint64_t map_serial;
static int map_idx[F_COUNT];

static int part_map(const ba_sem *s) {
    if (s->serial && map_serial == s->serial) return 0;
    map_serial = 0;
    int rf = ba_act(s, "receiveFrag");
    for (int i = 0; i < F_COUNT; i++)
        if ((map_idx[i] = ba_field(s, rf, PART_FIELD_NAMES[i])) < 0) return -1;
    map_serial = s->serial;
    return 0;
}

static int part_event(const ba_sem *s, const part_rec *r, ba_trace *t) {
    if (part_map(s)) return -1;
    ba_event *e = ev(s, t, ba_act(s, "receiveFrag"));
    if (!e) return -1;
    for (int i = 0; i < F_COUNT; i++) e->f[map_idx[i]] = r->f[i];
    return 0;
}

int trace_for_part(const ba_sem *s, const part_rec *r, ba_trace *t) {
    t->n = 0;
    return part_event(s, r, t);
}

int trace_for_set(const ba_sem *s, const store *st, int set, int more, double now, ba_trace *t) {
    const frag_set *fs = store_set(st, set);
    t->n = 0;
    if (!fs) return -1;
    for (int k = 0; k < fs->n; k++)
        if (part_event(s, &fs->recs[k], t)) return -1;
    int sf = ba_act(s, "storeFrag");
    int64_t T = set_max_total(st, set);
    snt2_hdr h;
    snt2_header(fs->sh.data, fs->sh.prefix, &h);   /* -1 fields until 16 bytes from offset 0 are held */
    int64_t age = (int64_t)llround((now - fs->first_arrival) * 1000);
    int order[256], n = fs->n < 256 ? fs->n : 256;
    for (int k = 0; k < n; k++) {
        int j = k;
        while (j > 0) {
            const part_rec *a = &fs->recs[order[j - 1]], *b = &fs->recs[k];
            if (a->f[F_OFF] < b->f[F_OFF] || (a->f[F_OFF] == b->f[F_OFF] && a->arrival <= b->arrival)) break;
            order[j] = order[j - 1];
            j--;
        }
        order[j] = k;
    }
    for (int k = -1; k <= n; k++) {
        ba_event *e = ev(s, t, sf);
        if (!e) return -1;
        int64_t off, len, total = T, ovl = 0, diff = 0, cov = 0, pre = 0;
        if (k < 0) { off = 0; len = 0; }
        else if (k == n) { off = T; len = 0; }
        else {
            const part_rec *r = &fs->recs[order[k]];
            off = r->f[F_OFF];
            len = r->f[F_LEN];
            total = r->f[F_TOTAL];
            ovl = r->ovl;
            diff = r->ovl_diff;
            cov = r->covered;
            pre = r->prefix;
        }
        if (set_f(s, e, "OFF", off) || set_f(s, e, "LEN", len) || set_f(s, e, "TOTAL", total) ||
            set_f(s, e, "MORE", more) || set_f(s, e, "OVL", ovl) || set_f(s, e, "OVL_DIFF", diff) ||
            set_f(s, e, "COVERED", cov) || set_f(s, e, "PREFIX", pre) || set_f(s, e, "N_FRAGS", fs->n) ||
            set_f(s, e, "SET_AGE", age) || set_f(s, e, "HDR", h.declared) || set_f(s, e, "HDR_MAGIC_OK", h.magic_ok) ||
            set_f(s, e, "HDR_TYPE", h.type) || set_f(s, e, "HDR_SET", h.set) || set_f(s, e, "SEQ", fs->seq))
            return -1;
    }
    return 0;
}

int trace_for_node(const ba_sem *s, const store *st, ba_trace *t) {
    /* one holdFrag per incomplete set (its held bytes), the last one absorbing whatever does
       not fit, then the node's state: the behaviour stays within max_events in any flood */
    int hf = ba_act(s, "holdFrag"), ns = ba_act(s, "nodeState");
    int64_t open = 0, held = 0;
    t->n = 0;
    int room = t->cap - (ns >= 0 ? 1 : 0);
    if (room < 1) return -1;
    for (int i = 0; i < store_nsets(st); i++) {
        if (set_coverage(st, i) >= set_max_total(st, i)) continue;
        const frag_set *fs = store_set(st, i);
        int64_t bytes = 0;
        for (int k = 0; k < fs->n; k++) bytes = sat_add(bytes, fs->recs[k].f[F_LEN]);
        open++;
        held = sat_add(held, bytes);
        if (t->n < room) {
            ba_event *e = ev(s, t, hf);
            if (!e || set_f(s, e, "LEN", bytes)) return -1;
        } else {
            int64_t *l = &t->e[t->n - 1].f[ba_field(s, hf, "LEN")];
            *l = sat_add(*l, bytes);
        }
    }
    if (t->n == 0) {
        ba_event *e = ev(s, t, hf);
        if (!e || set_f(s, e, "LEN", 0)) return -1;
    }
    if (ns >= 0) {   /* the node's state after the held parts (semantics files before v3 lack it) */
        ba_event *e = ev(s, t, ns);
        if (!e || set_f(s, e, "OPEN_SETS", open) || set_f(s, e, "HELD_BYTES", held) ||
            set_f(s, e, "SETS", store_nsets(st)))
            return -1;
    }
    return 0;
}

int trace_for_unit(const ba_sem *s, const uint8_t *u, size_t n, int src, int shadow_match, int64_t seq,
                   const prod_fields *pf, ba_trace *t) {
    t->n = 0;
    ba_event *e = ev(s, t, ba_act(s, "unit"));
    if (!e) return -1;
    snt2_hdr h = {-1, -1, -1, -1, -1};
    int64_t actual = -1;
    if (u && !(pf && pf->product == 1)) snt2_unit(u, n, &h, &actual);   /* a product has no SNT2 header */
    if (pf && ba_field(s, e->act, "PRODUCT") >= 0 &&
        (set_f(s, e, "PRODUCT", pf->product) || set_f(s, e, "ENVELOPE_OK", pf->envelope_ok) ||
         set_f(s, e, "PRODUCT_KNOWN", pf->known) || set_f(s, e, "SIZE_OK", pf->size_ok) || set_f(s, e, "MD5_OK", pf->md5_ok)))
        return -1;
    return set_f(s, e, "SIZE", (int64_t)n) || set_f(s, e, "SRC", src) || set_f(s, e, "MAGIC_OK", h.magic_ok) ||
           set_f(s, e, "TYPE", h.type) || set_f(s, e, "DECLARED", h.declared) || set_f(s, e, "ACTUAL", actual) ||
           set_f(s, e, "BODY_CRC_OK", h.body_crc_ok) || set_f(s, e, "SHADOW_MATCH", shadow_match) ||
           set_f(s, e, "SET", h.set) || set_f(s, e, "SEQ", seq) ? -1 : 0;
}
