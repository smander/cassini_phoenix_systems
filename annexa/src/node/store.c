#include "node/store.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "node/product_cop.h"
#include "util/sat.h"

struct store {
    frag_set *sets;
    int n, max_sets, max_frags;
    size_t max_unit;
    uint8_t **mem, **own;   /* shadow buffers per slot */
};

store *store_new(arena *a, const limits *l) {
    store *s = arena_alloc(a, sizeof *s);
    if (!s) return NULL;
    s->max_sets = l->max_sets;
    s->max_frags = l->max_frags;
    s->max_unit = l->max_unit;
    s->sets = arena_alloc(a, sizeof(frag_set) * (size_t)l->max_sets);
    s->mem = arena_alloc(a, sizeof(uint8_t *) * (size_t)l->max_sets);
    s->own = arena_alloc(a, sizeof(uint8_t *) * (size_t)l->max_sets);
    if (!s->sets || !s->mem || !s->own) return NULL;
    for (int i = 0; i < l->max_sets; i++) {
        if (!(s->sets[i].recs = arena_alloc(a, sizeof(part_rec) * (size_t)l->max_frags))) return NULL;
        if (!(s->mem[i] = arena_alloc(a, l->max_unit)) || !(s->own[i] = arena_alloc(a, l->max_unit))) return NULL;
        s->sets[i].sh.data = s->mem[i];
        s->sets[i].sh.owner = s->own[i];
    }
    return s;
}

int store_find(const store *s, const char *source, int64_t created, int64_t seq) {
    for (int i = 0; i < s->n; i++)
        if (s->sets[i].created == created && s->sets[i].seq == seq && !strcmp(s->sets[i].source, source)) return i;
    return -1;
}

int store_add(store *s, const part_rec *r, int *set_idx) {
    int i = store_find(s, r->source, r->f[F_CREATED], r->f[F_SEQ]);
    if (i < 0) {
        if (s->n >= s->max_sets) { *set_idx = -1; return -1; }
        i = s->n++;
        frag_set *fs = &s->sets[i];
        part_rec *keep = fs->recs;
        uint8_t *m = fs->sh.data, *o = fs->sh.owner;
        memset(fs, 0, sizeof *fs);
        fs->recs = keep;
        shadow_init(&fs->sh, m, o, s->max_unit, r->f[F_TOTAL] > 0 ? (uint64_t)r->f[F_TOTAL] : 0);
        snprintf(fs->source, sizeof fs->source, "%s", r->source);
        fs->created = r->f[F_CREATED];
        fs->seq = r->f[F_SEQ];
        fs->first_arrival = r->arrival;
    }
    *set_idx = i;
    frag_set *fs = &s->sets[i];
    if (fs->n >= s->max_frags) {
        fs->overflow = 1;
        return -1;
    }
    fs->recs[fs->n++] = *r;
    return 0;
}

int store_nsets(const store *s) { return s->n; }
const frag_set *store_set(const store *s, int i) { return i >= 0 && i < s->n ? &s->sets[i] : NULL; }
const part_rec *store_rec(const store *s, int set, int k) {
    const frag_set *fs = store_set(s, set);
    return fs && k >= 0 && k < fs->n ? &fs->recs[k] : NULL;
}

int64_t set_coverage(const store *s, int set) {
    const frag_set *fs = store_set(s, set);
    if (!fs) return 0;
    int64_t lo[256], hi[256];
    int n = 0;
    for (int k = 0; k < fs->n && n < 256; k++) {
        int64_t a = fs->recs[k].f[F_OFF], b = sat_add(a, fs->recs[k].f[F_LEN]);
        if (a < 0 || b <= a) continue;
        int j = n++;
        while (j > 0 && lo[j - 1] > a) { lo[j] = lo[j - 1]; hi[j] = hi[j - 1]; j--; }
        lo[j] = a;
        hi[j] = b;
    }
    int64_t cov = 0, cur_lo = 0, cur_hi = -1;
    for (int k = 0; k < n; k++) {
        if (lo[k] > cur_hi) {
            if (cur_hi > cur_lo) cov = sat_add(cov, cur_hi - cur_lo);
            cur_lo = lo[k];
            cur_hi = hi[k];
        } else if (hi[k] > cur_hi) {
            cur_hi = hi[k];
        }
    }
    if (cur_hi > cur_lo) cov = sat_add(cov, cur_hi - cur_lo);
    return cov;
}

int64_t set_max_total(const store *s, int set) {
    const frag_set *fs = store_set(s, set);
    int64_t t = 0;
    for (int k = 0; fs && k < fs->n; k++)
        if (fs->recs[k].f[F_TOTAL] > t) t = fs->recs[k].f[F_TOTAL];
    return t;
}

int64_t store_open_sets(const store *s) {
    int64_t n = 0;
    for (int i = 0; i < s->n; i++)
        if (set_coverage(s, i) < set_max_total(s, i)) n++;
    return n;
}

void store_remove(store *s, int set) {
    if (set < 0 || set >= s->n) return;
    part_rec *freed = s->sets[set].recs;
    uint8_t *m = s->sets[set].sh.data, *o = s->sets[set].sh.owner;
    memmove(&s->sets[set], &s->sets[set + 1], sizeof(frag_set) * (size_t)(s->n - set - 1));
    s->n--;
    s->sets[s->n].recs = freed;
    s->sets[s->n].sh.data = m;
    s->sets[s->n].sh.owner = o;
}

frag_set *store_set_rw(store *s, int i) { return i >= 0 && i < s->n ? &s->sets[i] : NULL; }

int store_put_payload(store *s, int set, int k, const uint8_t *p, size_t len) {
    frag_set *fs = store_set_rw(s, set);
    if (!fs || k < 0 || k >= fs->n) return -1;
    part_rec *r = &fs->recs[k];
    uint64_t ovl = 0, diff = 0;
    int rc = shadow_put(&fs->sh, r->f[F_OFF] > 0 ? (uint64_t)r->f[F_OFF] : 0, p, len, &ovl, &diff);
    if (rc) fs->shadow_err = 1;
    r->ovl = (int64_t)ovl;
    r->ovl_diff = (int64_t)diff;
    r->covered = (int64_t)shadow_covered(&fs->sh);
    r->prefix = (int64_t)shadow_prefix(&fs->sh);
    return rc;
}

void node_prepare(node_state *ns, const store *s, const char *source, int64_t created, int64_t seq, int64_t off,
                  int64_t len) {
    ns->dup = 0;
    ns->open_sets = s ? store_open_sets(s) : 0;
    int i = s ? store_find(s, source, created, seq) : -1;
    if (i < 0) return;
    const frag_set *fs = &s->sets[i];
    for (int k = 0; k < fs->n; k++)
        if (fs->recs[k].f[F_OFF] == off && fs->recs[k].f[F_LEN] == len) ns->dup++;
}

static void parse_eid(const char *s, bp_eid *e) {
    long long n = 0, v = 0;
    memset(e, 0, sizeof *e);
    if (s && sscanf(s, "ipn:%lld.%lld", &n, &v) == 2) {
        e->scheme = 2;
        e->node = n;
        e->svc = v;
    } else {
        e->scheme = 1;
    }
}

static int64_t opt(const jval *v, int64_t dflt) { return v && v->type == J_NUM ? v->i : dflt; }

int part_from_json(const jval *v, const gate_config *c, const contact_plan *p, const store *s, node_state *ns,
                   part_rec *r) {
    double arrival = json_num(json_get(v, "arrival"), 0);
    int prev_cl = (int)opt(json_get(v, "prev_node_cl"), 0);
    size_t wire = (size_t)opt(json_get(v, "wire_len"), 0);
    const char *derr = json_str(json_get(v, "decode_error"), NULL);
    if (derr) {
        memset(r, 0, sizeof *r);
        r->arrival = arrival;
        r->node = c->node;
        r->f[F_PREV_CL] = prev_cl;
        r->f[F_WIRE] = (int64_t)wire;
        snprintf(r->decode_error, sizeof r->decode_error, "%s", derr);
        snprintf(r->cl_src, sizeof r->cl_src, "%s", json_str(json_get(v, "cl_src"), ""));
        return 1;
    }
    bp7_bundle b;
    memset(&b, 0, sizeof b);
    b.version = opt(json_get(v, "version"), 7);
    b.flags = opt(json_get(v, "flags"), 0);
    bp7_derive_flags(&b);
    b.crc_type = opt(json_get(v, "crc_type"), 0);
    parse_eid(json_str(json_get(v, "dest"), NULL), &b.dest);
    parse_eid(json_str(json_get(v, "source"), NULL), &b.src);
    parse_eid(json_str(json_get(v, "report_to"), NULL), &b.report_to);
    b.created_ms = opt(json_get(v, "ts_ms"), 0);
    b.seq = opt(json_get(v, "seq"), 0);
    b.lifetime_ms = opt(json_get(v, "lifetime_ms"), 0);
    b.frag_offset = opt(json_get(v, "frag_offset"), -1);
    b.total_adu_len = opt(json_get(v, "total_adu_len"), -1);
    const jval *ext = json_get(v, "ext_blocks");
    b.n_ext = (int)json_len(ext);
    for (int i = 0; i < b.n_ext && i < 16; i++) {
        int64_t t = json_int(json_at(ext, (size_t)i), 0);
        b.ext_types[i] = (uint8_t)t;
        if (t == 11) b.bib++;
        if (t == 12) b.bcb++;
    }
    b.payload_len = (size_t)opt(json_get(v, "payload_len"), 0);
    b.n_blocks = b.n_ext + 1;
    b.n_payload = 1;      /* records written before wave 2 lack these: assume what the recorded runs sent */
    b.payload_last = b.payload_blknum_ok = b.cbor_canon = 1;
    b.sec_ctx = -1;
    b.hop_count = opt(json_get(v, "hop_count"), -1);
    b.hop_limit = opt(json_get(v, "hop_limit"), -1);
    b.age_ms = opt(json_get(v, "bundle_age_ms"), -1);
    bp_eid pn;
    const char *pv = json_str(json_get(v, "previous_node"), NULL);
    b.previous_node = -1;
    if (pv) {
        parse_eid(pv, &pn);
        b.previous_node = pn.scheme == 2 ? pn.node : 0;
    }
    const jval *ok = json_get(v, "primary_crc_ok");
    b.crc_ok = ok && ok->type == J_BOOL ? (int)ok->i : -1;
    char src[32];
    snprintf(src, sizeof src, "ipn:%lld.%lld", (long long)b.src.node, (long long)b.src.svc);
    node_prepare(ns, s, src, b.created_ms, b.seq, b.f_frag ? b.frag_offset : -1, (int64_t)b.payload_len);
    part_fill(r, &b, c, p, ns, prev_cl, arrival, wire);
    const jval *f = json_get(v, "f");      /* records written by the gate itself: take what it saw */
    for (size_t i = 0; i < json_len(f); i++) {
        int k = part_field_index(json_key_at(f, i));
        if (k >= 0) r->f[k] = json_int(json_at(f, i), r->f[k]);
    }
    snprintf(r->cl_src, sizeof r->cl_src, "%s", json_str(json_get(v, "cl_src"), ""));
    snprintf(r->payload_file, sizeof r->payload_file, "%s", json_str(json_get(v, "payload_file"), ""));
    return 0;
}

int store_shadow_match(const store *s, const char *pname, int64_t snt2_set, const uint8_t *u, size_t n,
                       const char *path) {
    int seen = 0;
    for (int i = 0; i < s->n; i++) {
        const frag_set *x = &s->sets[i];
        if (!shadow_complete(&x->sh)) continue;
        char xn[256];
        product_name(x->sh.data, (size_t)x->sh.prefix, xn);
        int same = pname && pname[0] ? !strcmp(xn, pname) : (!xn[0] && snt2_set >= 0 && x->seq == snt2_set);
        if (!same) continue;
        seen = 1;
        int eq = u ? (x->sh.total == n && !memcmp(x->sh.data, u, n))
                   : (path && file_equals(path, x->sh.data, (size_t)x->sh.total) == 1);
        if (eq) return 1;
    }
    return seen ? 0 : -1;
}
