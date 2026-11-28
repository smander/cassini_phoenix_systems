#include "gate/gate.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ba/interp.h"
#include "gate/verdicts.h"
#include "node/product_cop.h"
#include "node/product_snt2.h"
#include "plat/plat.h"

enum { PR_NONE, PR_RECV, PR_CONTACT_END, PR_HOLD_EXPIRED, PR_DELIVERED, PR_NEXT_SET, PR_NO_MORE, PR_MALFORMED,
       PR_FEATURES, PR_STORE, PR_P0, PR_S0, PR_P1, PR_S1, PR_P2, PR_S2, PR_MARK, PR_FORWARD, PR_HOLD, PR_RELEASE,
       PR_QUARANTINE, PR_DELIVER, PR_RECORD };
static const struct { const char *name; int prim; int output; } PRIMS[] = {
    {"recv", PR_RECV, 0}, {"contactEnd", PR_CONTACT_END, 0}, {"holdExpired", PR_HOLD_EXPIRED, 0},
    {"delivered", PR_DELIVERED, 0}, {"nextSet", PR_NEXT_SET, 0}, {"noMoreSets", PR_NO_MORE, 0},
    {"malformed", PR_MALFORMED, 0}, {"features", PR_FEATURES, 0}, {"store", PR_STORE, 0},
    {"checkP0", PR_P0, 0}, {"checkS0", PR_S0, 0}, {"checkP1", PR_P1, 0}, {"checkS1", PR_S1, 0},
    {"checkP2", PR_P2, 0}, {"checkS2", PR_S2, 0}, {"flag0", PR_MARK, 0}, {"flag1", PR_MARK, 0}, {"flag2", PR_MARK, 0},
    {"forward", PR_FORWARD, 1}, {"pass", PR_FORWARD, 1}, {"hold", PR_HOLD, 0}, {"release", PR_RELEASE, 1},
    {"timeoutRelease", PR_RELEASE, 1}, {"quarantine", PR_QUARANTINE, 1}, {"timeoutQuarantine", PR_QUARANTINE, 1},
    {"deliver", PR_DELIVER, 1}, {"record", PR_RECORD, 0}, {NULL, 0, 0}};

const char *const *gate_prim_names(void) {
    static const char *names[64];
    if (!names[0])
        for (int i = 0; PRIMS[i].name; i++) names[i] = PRIMS[i].name;
    return names;
}

enum { S_MODE0, S_MODE1, S_MODE2, S_SPECMODE0, S_SPECMODE1, S_SPECMODE2, S_ONTIMEOUT, S_DECODED, S_FRAG, S_COMPLETE,
       S_MORE, S_TAINT, S_FLAGGED, S_P0, S_S0, S_P1, S_S1, S_P2, S_S2, S_ERR, S_SETS_LEFT, S_N };
static const char *SNAMES[S_N] = {"MODE0", "MODE1", "MODE2", "SPECMODE0", "SPECMODE1", "SPECMODE2", "ONTIMEOUT",
                                  "DECODED", "FRAG", "COMPLETE", "MORE", "TAINT", "FLAGGED", "P0", "S0", "P1",
                                  "S1", "P2", "S2", "ERR", "SETS_LEFT"};

typedef struct { uint8_t act; int64_t set, unit, taint; } dent;
/* a set's decision log: room for a whole set (log_cap entries, from max_frags); a log that
   still fills up is marked, and the set's next check fails, so it is never released unaudited */
typedef struct { int64_t gid; int n, used, overflow; dent *e; } dlog;
/* one quarantine entry per set key (source, creation time, sequence): the set's parts, and
   any of its parts that had no store slot, in parts.jsonl and NNN.bin in the same order */
typedef struct { int64_t gid, created, seq; char source[32]; int active, parts; } qent;

struct gate {
    arena *a;
    const gate_config *cfg;
    package *pkg;
    const contact_plan *plan;
    char run_dir[512], out_dir[512], err[256];
    gate_io io;
    interp *in;
    const ba_sem *gs;
    int sv[S_N];
    int prim_of[64], output[64];
    int64_t st[BA_MAXSTATE];
    store *store;
    node_state ns;
    checker ck;
    ba_trace tr, audit_tr;
    /* the current event */
    const uint8_t *dg;
    size_t dgn;
    char peer[46];
    double now;
    const jval *rec;
    const uint8_t *pay;
    size_t payn;
    bp7_bundle b;
    part_rec part;
    int have_part, cur_set, single_held;
    int64_t cur_gid, cur_unit, next_gid, next_unit, nparts;
    const char *unit_path, *unit_name;
    const uint8_t *unit;     /* the delivered unit's bytes, or NULL when it is checked by streaming */
    size_t unitn;
    double unit_at;
    int delivery;            /* the current event is a unit ION delivered (T2 at the destination) */
    prod_fields pf;          /* the last product check (T2), for the records */
    int in_cp, cursor, order[256], expired_set, pending_ce;
    char cp[16];
    tier_verdict v[3];
    int pend[3];
    /* bookkeeping */
    int64_t pool_full, audit_violation, suppressed, evicted;
    int64_t log_overflows, q_bytes, q_dropped, rec_bytes, rec_dropped, audit_errors;
    dlog *logs;
    int nlogs, log_cap;
    int noted_qfull, noted_qbytes, noted_rec;
    qent q[256];
    int nq;
};

static void *w_alloc(gate *g, size_t n) { return arena_alloc(g->a, n); }
#define LINE (1 << 16)
static char line[LINE];
#define JW(w) jw w = {line, LINE, 0, 0, 0}

static void out_line(gate *g, const char *rel, jw *w) {
    char p[1200];
    if (w->overflow || snprintf(p, sizeof p, "%s/%s", g->out_dir, rel) >= (int)sizeof p) return;
    plat_append(p, w->buf);
}

static int any_enforce(const gate *g) {
    return g->pkg->t[0].mode || g->pkg->t[1].mode || g->pkg->t[2].mode;
}

/* ---------------- decision logs (BA) ---------------- */
/* a set still in the store has this gid: its log stays open until the set leaves */
static int gid_live(const gate *g, int64_t gid) {
    for (int i = 0; i < store_nsets(g->store); i++)
        if (store_set(g->store, i)->gid == gid) return 1;
    return 0;
}

static dlog *log_find(gate *g, int64_t gid, int create) {
    for (int i = 0; i < g->nlogs; i++)
        if (g->logs[i].used && g->logs[i].gid == gid) return &g->logs[i];
    if (!create) return NULL;
    int lo = -1;
    for (int i = 0; i < g->nlogs; i++)
        if (!g->logs[i].used) { lo = i; break; }
    if (lo < 0) return NULL;
    dlog *d = &g->logs[lo];
    d->used = 1;
    d->gid = gid;
    d->n = d->overflow = 0;
    return d;
}

static void log_to_trace(gate *g, const dlog *d, ba_trace *t) {
    t->n = 0;
    for (int i = 0; i < d->n && t->n < t->cap; i++) {
        ba_event *e = &t->e[t->n++];
        memset(e, 0, sizeof *e);
        e->act = d->e[i].act;
        int fs = ba_field(g->gs, e->act, "SET"), fu = ba_field(g->gs, e->act, "UNIT"), ft = ba_field(g->gs, e->act, "TAINTED");
        if (fs >= 0) e->f[fs] = d->e[i].set;
        if (fu >= 0) e->f[fu] = d->e[i].unit;
        if (ft >= 0) e->f[ft] = d->e[i].taint;
    }
}

static void log_flush(gate *g, dlog *d) {
    if (!d || !d->used) return;
    static char eq[1 << 20];
    char name[48];
    snprintf(name, sizeof name, "set_%lld", (long long)d->gid);
    log_to_trace(g, d, &g->audit_tr);
    if (d->n && ba_write_eq(eq, sizeof eq, name, &g->audit_tr, g->gs) > 0) {
        char p[1200];
        snprintf(p, sizeof p, "%s/gate/decisions.ba", g->out_dir);
        if (d->overflow) {
            char c[128];
            snprintf(c, sizeof c, "# %s: log full after %d entries; later actions were not kept", name, d->n);
            plat_append(p, c);
        }
        size_t k = strlen(eq);
        if (k && eq[k - 1] == '\n') eq[k - 1] = 0;
        plat_append(p, eq);
    }
    d->used = 0;
}

static void log_add(gate *g, int64_t gid, int act) {
    dlog *d = log_find(g, gid, 1);
    if (!d) {   /* all slots busy (not expected: 2 per store slot): write out the oldest, a dead set's first */
        int o = 0;
        for (int i = 1; i < g->nlogs; i++) {
            int lo = gid_live(g, g->logs[o].gid), li = gid_live(g, g->logs[i].gid);
            if (li < lo || (li == lo && g->logs[i].gid < g->logs[o].gid)) o = i;
        }
        log_flush(g, &g->logs[o]);
        d = log_find(g, gid, 1);
    }
    if (d->n >= g->log_cap) {
        if (!d->overflow) g->log_overflows++;
        d->overflow = 1;
        return;
    }
    d->e[d->n++] = (dent){(uint8_t)act, gid, g->cur_unit, g->st[g->sv[S_TAINT]]};
}

static void audit(gate *g, int64_t gid) {
    dlog *d = log_find(g, gid, 0);
    if (!d || !g->pkg->audit) return;
    log_to_trace(g, d, &g->audit_tr);
    for (int k = 0; k < ba_nrules(g->pkg->audit); k++) {
        ba_result r;
        if (ba_match(g->pkg->audit, k, &g->audit_tr, g->ck.work, g->ck.work_bytes, g->ck.budget, &r)) {
            g->audit_errors++;   /* the rule could not be decided: say so, do not skip it silently */
            JW(w);
            jw_obj(&w);
            jw_key(&w, "t"); jw_num(&w, g->now, 6);
            jw_key(&w, "audit_error"); jw_str(&w, ba_rule_name(g->pkg->audit, k));
            jw_key(&w, "set"); jw_int(&w, gid);
            jw_end_obj(&w);
            out_line(g, "gate/audit.jsonl", &w);
            continue;
        }
        if (!r.fired) continue;
        g->audit_violation = 1;
        JW(w);
        jw_obj(&w);
        jw_key(&w, "t"); jw_num(&w, g->now, 6);
        jw_key(&w, "audit_violation"); jw_str(&w, ba_rule_name(g->pkg->audit, k));
        jw_key(&w, "set"); jw_int(&w, gid);
        jw_key(&w, "first"); jw_int(&w, r.first);
        jw_key(&w, "last"); jw_int(&w, r.last);
        jw_end_obj(&w);
        out_line(g, "gate/audit.jsonl", &w);
    }
}

/* ---------------- helpers ---------------- */
static frag_set *cur(gate *g) { return g->cur_set >= 0 ? store_set_rw(g->store, g->cur_set) : NULL; }

static void spool_path(gate *g, char *p, size_t cap, const char *kind, int64_t gid, int k) {
    snprintf(p, cap, "%s/gate/%s/%lld/%03d.bin", g->out_dir, kind, (long long)gid, k);
}

static int read_spool(const char *p, uint8_t *buf, size_t cap, size_t *n) { return plat_read_file(p, buf, cap, n); }

static void emit_part(gate *g, const part_rec *r, const uint8_t *raw, size_t n) {
    if (g->audit_violation) { g->suppressed++; return; }
    if (g->io.forward) g->io.forward(g->io.user, r, raw, n);
}

static void budget_note(gate *g, int *noted, const char *what) {
    if (*noted) return;
    *noted = 1;
    JW(w);
    jw_obj(&w);
    jw_key(&w, "t"); jw_num(&w, g->now, 6);
    jw_key(&w, "budget"); jw_str(&w, what);
    jw_key(&w, "event"); jw_str(&w, "full: later writes are counted, not kept");
    jw_end_obj(&w);
    out_line(g, "gate/budget.jsonl", &w);
}

/* bytes the gate may still write: quarantine (which = 0) or measurement records (1) */
static int room(gate *g, int which, size_t n) {
    uint64_t cap = which ? g->cfg->lim.record_bytes : g->cfg->lim.quarantine_bytes;
    int64_t used = which ? g->rec_bytes : g->q_bytes;
    if (!cap || (uint64_t)used + n <= cap) return 1;
    if (which) budget_note(g, &g->noted_rec, "record_bytes");
    else budget_note(g, &g->noted_qbytes, "quarantine_bytes");
    return 0;
}

static qent *q_key(gate *g, const char *source, int64_t created, int64_t seq) {
    for (int i = 0; i < g->nq; i++)
        if (g->q[i].active && g->q[i].created == created && g->q[i].seq == seq && !strcmp(g->q[i].source, source))
            return &g->q[i];
    return NULL;
}

/* a new entry (a released or dropped entry's slot is reused); NULL when the table is full */
static qent *q_open(gate *g, int64_t gid, const char *source, int64_t created, int64_t seq, int parts, const char *why) {
    qent *q = NULL;
    if (g->nq < 256) q = &g->q[g->nq++];
    else
        for (int i = 0; i < g->nq && !q; i++)
            if (!g->q[i].active) q = &g->q[i];
    if (!q) { budget_note(g, &g->noted_qfull, "quarantine table (256 entries)"); return NULL; }
    q->gid = gid;
    q->created = created;
    q->seq = seq;
    snprintf(q->source, sizeof q->source, "%s", source);
    q->active = 1;
    q->parts = 0;
    char p[1200];
    snprintf(p, sizeof p, "%s/gate/quarantine/%lld", g->out_dir, (long long)gid);
    plat_mkdir_p(p);
    JW(w);
    jw_obj(&w);
    jw_key(&w, "t"); jw_num(&w, g->now, 6);
    jw_key(&w, "set"); jw_int(&w, gid);
    jw_key(&w, "source"); jw_str(&w, source);
    jw_key(&w, "ts_ms"); jw_int(&w, created);
    jw_key(&w, "seq"); jw_int(&w, seq);
    jw_key(&w, "parts"); jw_int(&w, parts);
    if (why) { jw_key(&w, "why"); jw_str(&w, why); }
    jw_end_obj(&w);
    out_line(g, "gate/quarantine/index.jsonl", &w);
    return q;
}

/* one part into an entry: its record line and, when there are bytes, NNN.bin with the same
   number. A part that does not fit the table or the byte budget is counted, not kept. */
static void q_add_part(gate *g, qent *q, const part_rec *r, const uint8_t *raw, size_t n) {
    JW(w);
    part_json(r, &w);
    size_t need = (w.overflow ? 0 : strlen(w.buf) + 1) + (raw ? n : 0);
    if (!q || w.overflow || !room(g, 0, need)) { g->q_dropped++; return; }
    char p[1200];
    snprintf(p, sizeof p, "%s/gate/quarantine/%lld/parts.jsonl", g->out_dir, (long long)q->gid);
    plat_append(p, w.buf);
    if (raw) {
        spool_path(g, p, sizeof p, "quarantine", q->gid, q->parts);
        plat_write(p, raw, n);
    }
    q->parts++;
    g->q_bytes += (int64_t)need;
}

/* ---------------- the primitives ---------------- */
static int64_t *S(gate *g, int i) { return &g->st[g->sv[i]]; }

static void check(gate *g, int tier, int kind) {
    tier_verdict *v = &g->v[tier];
    v->tier = tier;
    g->pend[tier] = 1;
    const dlog *lg = g->cur_gid >= 0 ? log_find(g, g->cur_gid, 0) : NULL;
    if (lg && lg->overflow) { v->error = 1; goto done; }   /* cannot be audited: never clean */
    const pkg_tier *pt = &g->pkg->t[tier];
    int rc = 0;
    if (tier == 0) {
        if (g->have_part && trace_for_part(g->pkg->sem, &g->part, &g->tr) == 0)
            rc = check_rules_kind(&g->ck, pt, &g->tr, kind, v);
    } else if (tier == 1) {
        if (g->cur_set < 0) goto done;
        int more = contacts_more(g->plan, g->cfg->node, 0, g->now);
        if (trace_for_set(g->pkg->sem, g->store, g->cur_set, more, g->now, &g->tr)) { v->error = 1; goto done; }
        rc = check_rules_kind(&g->ck, pt, &g->tr, kind, v);
        if (g->in_cp && kind == BA_SPEC) {   /* the checkpoint behaviour goes down as BA */
            static char eq[1 << 18];
            char nm[64], p[1200];
            snprintf(nm, sizeof nm, "t1_%s_set_%lld", g->cp, (long long)cur(g)->seq);
            if (ba_write_eq(eq, sizeof eq, nm, &g->tr, g->pkg->sem) > 0 &&
                snprintf(p, sizeof p, "%s/gate/traces/%s.ba", g->out_dir, nm) < (int)sizeof p)
                plat_write(p, eq, strlen(eq));
        }
        if (kind == BA_PATTERN && set_coverage(g->store, g->cur_set) < set_max_total(g->store, g->cur_set) &&
            trace_for_node(g->pkg->sem, g->store, &g->tr) == 0)
            rc |= check_node(&g->ck, pt, &g->tr, v);   /* node-wide rules: reported on incomplete sets, never a taint */
    } else {
        const uint8_t *u = NULL;
        size_t n = 0;
        int src = 1, match = -1, have = 0;
        int64_t seq = -1;
        frag_set *fs = cur(g);
        int strict = !strcmp(g->cfg->product, "copernicus");
        const catalogue *cat = g->pkg->catalogue;
        if (g->delivery) {
            u = g->unit; n = g->unitn; src = 2; have = 1;
            /* which product is it? from the bytes, or the first chunk of the file */
            static uint8_t head[512];
            size_t hn = 0;
            const uint8_t *hp = u;
            if (!u && g->unit_path && plat_read_chunk(g->unit_path, 0, head, sizeof head, &hn) == 0) hp = head;
            else hn = n;
            char pname[256] = "";
            if (hp) product_name(hp, hn, pname);
            if (u) product_check_buf(u, n, cat, strict, &g->pf);
            else if (product_check_file(g->unit_path, cat, strict, &g->pf)) { v->error = 1; goto done; }
            snt2_hdr h;
            if (hp) snt2_header(hp, hn, &h);
            /* this node's own copy of the same unit: any same-name (or same SNT2 set) copy that equals it */
            match = store_shadow_match(g->store, pname, hp ? h.set : -1, u, n, g->unit_path);
        } else if (fs) {
            if (!shadow_complete(&fs->sh)) goto done;
            u = fs->sh.data; n = (size_t)fs->sh.total; seq = fs->seq; have = 1;
            product_check_buf(u, n, cat, strict, &g->pf);
        } else if (g->have_part && !g->part.f[F_F_FRAG]) {
            u = g->pay; n = g->payn; seq = g->part.f[F_SEQ]; have = 1;
            product_check_buf(u, n, cat, strict, &g->pf);
        }
        if (!have) goto done;
        if (trace_for_unit(g->pkg->sem, u, n, src, match, seq, &g->pf, &g->tr)) { v->error = 1; goto done; }
        rc = check_rules_kind(&g->ck, pt, &g->tr, kind, v);
    }
    (void)rc;
done:
    *S(g, kind == BA_SPEC ? (tier == 0 ? S_S0 : tier == 1 ? S_S1 : S_S2) : (tier == 0 ? S_P0 : tier == 1 ? S_P1 : S_P2)) =
        kind == BA_SPEC ? v->nspec : v->npat;
    if (v->error) *S(g, S_ERR) = 1;
}

/* a measurement record line, within the record budget */
static void rec_line(gate *g, const char *path, const jw *w) {
    if (w->overflow) return;
    size_t n = strlen(w->buf) + 1;
    if (!room(g, 1, n)) { g->rec_dropped++; return; }
    plat_append(path, w->buf);
    g->rec_bytes += (int64_t)n;
}

static void write_features(gate *g) {
    char p[1200];
    snprintf(p, sizeof p, "%s/n%d/payloads", g->run_dir, g->cfg->node);
    plat_mkdir_p(p);
    /* the payload is kept while the record budget lasts; past it the record names no file */
    g->part.payload_file[0] = 0;
    if (g->pay && room(g, 1, g->payn)) {
        snprintf(g->part.payload_file, sizeof g->part.payload_file, "n%d/payloads/%06lld.bin", g->cfg->node,
                 (long long)++g->nparts);
        snprintf(p, sizeof p, "%s/%s", g->run_dir, g->part.payload_file);
        plat_write(p, g->pay, g->payn);
        g->rec_bytes += (int64_t)g->payn;
    } else if (g->pay) {
        g->rec_dropped++;
    }
    JW(w);
    part_json(&g->part, &w);
    snprintf(p, sizeof p, "%s/n%d/features.jsonl", g->run_dir, g->cfg->node);
    rec_line(g, p, &w);
    JW(t);
    jw_obj(&t);
    jw_key(&t, "t"); jw_num(&t, g->now, 6);
    jw_key(&t, "node"); jw_int(&t, g->cfg->node);
    jw_key(&t, "event"); jw_str(&t, "receive");
    jw_key(&t, "prev"); jw_int(&t, g->part.f[F_PREV_CL]);
    jw_key(&t, "source"); jw_str(&t, g->part.source);
    jw_key(&t, "ts_ms"); jw_int(&t, g->part.f[F_CREATED]);
    jw_key(&t, "seq"); jw_int(&t, g->part.f[F_SEQ]);
    jw_key(&t, "frag_offset"); jw_int(&t, g->part.f[F_OFF]);
    jw_key(&t, "len"); jw_int(&t, g->part.f[F_LEN]);
    jw_key(&t, "total"); jw_int(&t, g->part.f[F_TOTAL]);
    jw_end_obj(&t);
    snprintf(p, sizeof p, "%s/n%d/trace.jsonl", g->run_dir, g->cfg->node);
    rec_line(g, p, &t);
}

static void write_malformed(gate *g) {
    JW(w);
    jw_obj(&w);
    jw_key(&w, "arrival"); jw_num(&w, g->now, 6);
    jw_key(&w, "node"); jw_int(&w, g->cfg->node);
    jw_key(&w, "prev_node_cl"); jw_int(&w, config_peer_node(g->cfg, g->peer));
    jw_key(&w, "cl_src"); jw_str(&w, g->peer);
    jw_key(&w, "wire_len"); jw_int(&w, (int64_t)g->dgn);
    jw_key(&w, "decode_error"); jw_str(&w, g->part.decode_error);
    jw_end_obj(&w);
    char p[1200];
    snprintf(p, sizeof p, "%s/n%d/features.jsonl", g->run_dir, g->cfg->node);
    rec_line(g, p, &w);
}

static void record(gate *g) {
    const frag_set *fs = cur(g);
    const char *src = fs ? fs->source : g->have_part ? g->part.source : g->unit_name ? g->unit_name : "";
    int64_t ts = fs ? fs->created : g->have_part ? g->part.f[F_CREATED] : 0;
    int64_t seq = fs ? fs->seq : g->have_part ? g->part.f[F_SEQ] : -1;
    for (int t = 0; t < 3; t++) {
        if (!g->pend[t]) continue;
        tier_verdict *v = &g->v[t];
        if (v->verdict != V_MALFORMED) {
            int complete = 1;
            if (t == 1 && fs) complete = set_coverage(g->store, g->cur_set) >= set_max_total(g->store, g->cur_set);
            verdict_settle(g->pkg, v, complete);
        }
        JW(w);
        gv_write(&w, g->now, t, g->in_cp ? g->cp : "", src, ts, seq, v, "checked", g->pkg->version);
        out_line(g, "gate/verdicts.jsonl", &w);
        if (t == 1 && g->in_cp && fs) {
            char trel[128];
            snprintf(trel, sizeof trel, "gate/traces/t1_%s_set_%lld.ba", g->cp, (long long)fs->seq);
            JW(o);
            t1_old_write(&o, g->now, g->cp, g->pkg->version, fs, v, (int)*S(g, S_MORE),
                         set_coverage(g->store, g->cur_set), set_max_total(g->store, g->cur_set), trel);
            out_line(g, "tier1/verdicts.jsonl", &o);
        }
        if (t == 2 && g->delivery) {
            JW(o);
            t2_old_write(&o, g->unit_name, g->unit_at, g->now, g->pkg->version, g->unit, g->unitn, &g->pf, v);
            out_line(g, "tier2/verdicts.jsonl", &o);
        }
        memset(v, 0, sizeof *v);
        g->pend[t] = 0;
    }
}

/* Quarantine a whole set: every part so far (with its bytes when held) into the entry
 * for its key, which parts with no store slot may have opened already. with_current: the
 * datagram being handled is the set's last part (its bytes are not spooled yet). A set
 * quarantined before only adds the current part. */
static void quarantine_fs(gate *g, frag_set *fs, int with_current, const char *why) {
    qent *q = q_key(g, fs->source, fs->created, fs->seq);
    static uint8_t raw[1 << 16];
    if (!fs->quarantined) {
        if (!q) q = q_open(g, fs->gid, fs->source, fs->created, fs->seq, fs->n, why);
        for (int k = 0; k < fs->n; k++) {
            char p[1200];
            size_t n = 0;
            spool_path(g, p, sizeof p, "held", fs->gid, k);
            int have = !g->io.replay && fs->recs[k].held && read_spool(p, raw, sizeof raw, &n) == 0;
            if (with_current && k == fs->n - 1 && g->dg && !have) { memcpy(raw, g->dg, g->dgn); n = g->dgn; have = 1; }
            q_add_part(g, q, &fs->recs[k], have ? raw : NULL, n);
            if (fs->recs[k].held) remove(p);
            fs->recs[k].held = 0;
        }
    } else if (with_current && g->have_part) {
        if (!q) q = q_open(g, fs->gid, fs->source, fs->created, fs->seq, 1, why);   /* the entry was released or dropped */
        q_add_part(g, q, &g->part, g->dg, g->dgn);
    }
    fs->decided = fs->quarantined = 1;
}

/* the arrival of a set's oldest held part, or -1 if it holds none */
static double oldest_held(const frag_set *x) {
    double t = -1;
    for (int k = 0; k < x->n; k++)
        if (x->recs[k].held && (t < 0 || x->recs[k].arrival < t)) t = x->recs[k].arrival;
    return t;
}

/* The store is full and a new set needs a slot. Free one, in this order: a decided set
 * (its verdicts are written), else the undecided incomplete set with the fewest bytes,
 * oldest first (a flood of one-fragment sets goes before a unit that is nearly whole).
 * In enforce mode an evicted undecided set is quarantined, so nothing it held leaks;
 * in measure mode its parts were already passed. Returns 0 if a slot was freed. */
static int evict_one(gate *g) {
    int best = -1, best_class = 9;
    int64_t best_cov = 0;
    double best_t = 0;
    for (int i = 0; i < store_nsets(g->store); i++) {
        const frag_set *x = store_set(g->store, i);
        int64_t cov = set_coverage(g->store, i);
        int cls = x->decided ? (oldest_held(x) >= 0 ? 1 : 0) : (cov < set_max_total(g->store, i) ? 1 : 9);
        if (cls == 9) continue;
        if (best < 0 || cls < best_class || (cls == best_class && (cls == 0 ? x->first_arrival < best_t
                                              : (cov < best_cov || (cov == best_cov && x->first_arrival < best_t))))) {
            best = i;
            best_class = cls;
            best_cov = cov;
            best_t = x->first_arrival;
        }
    }
    if (best < 0) return -1;
    frag_set *v = store_set_rw(g->store, best);
    if ((!v->decided || oldest_held(v) >= 0) && any_enforce(g)) quarantine_fs(g, v, 0, "evicted: store full");
    g->evicted++;
    log_flush(g, log_find(g, v->gid, 0));
    store_remove(g->store, best);
    return 0;
}

static int run_prim(void *ctx, int act) {
    gate *g = ctx;
    int pr = g->prim_of[act];
    int log_first = g->output[act];
    if (pr == PR_CONTACT_END) { g->pending_ce = act; }
    if (log_first && g->cur_gid >= 0) {
        log_add(g, g->cur_gid, act);
        if (any_enforce(g)) audit(g, g->cur_gid);
    }
    frag_set *fs = cur(g);
    switch (pr) {
    case PR_RECV: {
        g->cur_set = -1;
        g->unit = NULL;
        g->cur_unit = -1;
        g->in_cp = 0;
        g->single_held = 0;
        memset(g->v, 0, sizeof g->v);
        memset(g->pend, 0, sizeof g->pend);
        int decoded;
        if (g->rec) {
            decoded = part_from_json(g->rec, g->cfg, g->plan, g->store, &g->ns, &g->part) == 0;
            g->now = g->part.arrival;
        } else {
            char err[96];
            decoded = bp7_decode(g->dg, g->dgn, &g->b, err, sizeof err) == 0;
            memset(&g->part, 0, sizeof g->part);
            if (!decoded) snprintf(g->part.decode_error, sizeof g->part.decode_error, "%s", err);
            else {
                g->pay = g->b.payload;
                g->payn = g->b.payload_len;
                char src[32];
                snprintf(src, sizeof src, "ipn:%lld.%lld", (long long)g->b.src.node, (long long)g->b.src.svc);
                node_prepare(&g->ns, g->store, src, g->b.created_ms, g->b.seq, g->b.f_frag ? g->b.frag_offset : -1,
                             (int64_t)g->b.payload_len);
                part_fill(&g->part, &g->b, g->cfg, g->plan, &g->ns, config_peer_node(g->cfg, g->peer), g->now, g->dgn);
                snprintf(g->part.cl_src, sizeof g->part.cl_src, "%s", g->peer);
            }
        }
        g->have_part = decoded;
        *S(g, S_DECODED) = decoded;
        *S(g, S_FRAG) = decoded && g->part.f[F_F_FRAG];
        int s = decoded && g->part.f[F_F_FRAG] ? store_find(g->store, g->part.source, g->part.f[F_CREATED], g->part.f[F_SEQ]) : -1;
        g->cur_set = s;
        g->cur_gid = s >= 0 ? store_set(g->store, s)->gid : ++g->next_gid;
        *S(g, S_TAINT) = s >= 0 ? store_set(g->store, s)->taint : 0;
        break;
    }
    case PR_MALFORMED:
        g->v[0].tier = 0;
        g->v[0].verdict = V_MALFORMED;
        g->pend[0] = 1;
        if (!g->io.replay) write_malformed(g);
        break;
    case PR_FEATURES:
        if (g->pay) part_set_header(&g->part, g->pay, g->payn);
        if (!g->io.replay) write_features(g);
        node_account(&g->ns, &g->part);
        break;
    case PR_STORE:
        if (!g->part.f[F_F_FRAG]) { *S(g, S_COMPLETE) = 1; break; }
        {
            int set = -1, created = g->cur_set < 0;
            int rc = store_add(g->store, &g->part, &set);
            if (rc != 0 && created && set < 0 && evict_one(g) == 0) rc = store_add(g->store, &g->part, &set);
            if (rc != 0) {
                g->pool_full++;
                *S(g, S_ERR) = 1;
                *S(g, S_COMPLETE) = 0;
                g->cur_set = -1;
                break;
            }
            g->cur_set = set;
            frag_set *x = store_set_rw(g->store, set);
            if (created) x->gid = g->cur_gid;
            if (g->pay) store_put_payload(g->store, set, x->n - 1, g->pay, g->payn);
            *S(g, S_COMPLETE) = shadow_complete(&x->sh);
        }
        break;
    case PR_P0: check(g, 0, BA_PATTERN); break;
    case PR_S0: check(g, 0, BA_SPEC); break;
    case PR_P1: check(g, 1, BA_PATTERN); break;
    case PR_S1: check(g, 1, BA_SPEC); break;
    case PR_P2: check(g, 2, BA_PATTERN); break;
    case PR_S2: check(g, 2, BA_SPEC); break;
    case PR_MARK:
        if (fs) { fs->taint = *S(g, S_TAINT); fs->flagged |= *S(g, S_FLAGGED); }
        break;
    case PR_FORWARD:
        if (g->have_part || g->dg) emit_part(g, &g->part, g->dg, g->dgn);
        break;
    case PR_HOLD:
        if (fs) {
            part_rec *r = &fs->recs[fs->n - 1];
            r->held = 1;
            if (g->dg) {
                char p[1200];
                spool_path(g, p, sizeof p, "held", fs->gid, fs->n - 1);
                char d[1200];
                snprintf(d, sizeof d, "%s/gate/held/%lld", g->out_dir, (long long)fs->gid);
                plat_mkdir_p(d);
                plat_write(p, g->dg, g->dgn);
            }
        } else {
            g->single_held = 1;
        }
        break;
    case PR_RELEASE:
        if (fs) {
            static uint8_t raw[1 << 16];
            for (int k = 0; k < fs->n; k++) {
                part_rec *r = &fs->recs[k];
                if (!r->held) continue;
                char p[1200];
                size_t n = 0;
                spool_path(g, p, sizeof p, "held", fs->gid, k);
                int have = !g->io.replay && read_spool(p, raw, sizeof raw, &n) == 0;
                emit_part(g, r, have ? raw : NULL, have ? n : 0);
                if (have) remove(p);
                r->held = 0;
            }
            fs->decided = 1;
        } else if (g->single_held) {
            emit_part(g, &g->part, g->dg, g->dgn);
            g->single_held = 0;
        }
        break;
    case PR_QUARANTINE:
        if (g->delivery) {
            char p[1200];
            snprintf(p, sizeof p, "%s/gate/quarantine/units", g->out_dir);
            plat_mkdir_p(p);
            snprintf(p, sizeof p, "%s/gate/quarantine/units/%s", g->out_dir, g->unit_name ? g->unit_name : "unit");
            if (!g->io.replay && g->unit_path) plat_rename(g->unit_path, p);
        } else if (fs) {
            quarantine_fs(g, fs, 1, NULL);
        } else if (g->have_part || g->dg) {   /* a part with no set (no slot, malformed, whole bundle) */
            qent *q = q_key(g, g->part.source, g->part.f[F_CREATED], g->part.f[F_SEQ]);
            if (!q) {   /* the set may be live (a part past max_frags): its own number stays the set's */
                int64_t qid = gid_live(g, g->cur_gid) ? ++g->next_gid : g->cur_gid;
                q = q_open(g, qid, g->part.source, g->part.f[F_CREATED], g->part.f[F_SEQ], 1,
                           g->have_part ? (g->part.f[F_F_FRAG] ? "no store slot" : "whole bundle") : "malformed");
            }
            q_add_part(g, q, &g->part, g->dg, g->dgn);
        }
        break;
    case PR_DELIVER:
        if (g->audit_violation) { g->suppressed++; break; }
        if (g->io.deliver && g->unit_path) g->io.deliver(g->io.user, g->unit_path);
        break;
    case PR_RECORD: record(g); break;
    case PR_CONTACT_END: {
        g->in_cp = 1;
        g->cursor = 0;
        g->unit = NULL;
        g->have_part = 0;
        int n = store_nsets(g->store);
        for (int k = 0; k < n && k < 256; k++) {
            int j = k;
            while (j > 0 && store_set(g->store, g->order[j - 1])->seq > store_set(g->store, k)->seq) {
                g->order[j] = g->order[j - 1];
                j--;
            }
            g->order[j] = k;
        }
        *S(g, S_SETS_LEFT) = n < 256 ? n : 256;
        *S(g, S_MORE) = contacts_more(g->plan, g->cfg->node, 0, g->now);
        break;
    }
    case PR_NEXT_SET: {
        g->cur_set = g->order[g->cursor++];
        frag_set *x = store_set_rw(g->store, g->cur_set);
        g->cur_gid = x->gid;
        memset(g->v, 0, sizeof g->v);
        memset(g->pend, 0, sizeof g->pend);
        *S(g, S_TAINT) = x->taint;
        *S(g, S_COMPLETE) = set_coverage(g->store, g->cur_set) >= set_max_total(g->store, g->cur_set);
        log_add(g, g->cur_gid, g->pending_ce);   /* this set's segment starts with the event */
        log_add(g, g->cur_gid, act);
        break;
    }
    case PR_NO_MORE:
        if (*S(g, S_MORE) == 0)
            for (int i = store_nsets(g->store) - 1; i >= 0; i--) {
                const frag_set *x = store_set(g->store, i);
                if (!x->decided || oldest_held(x) >= 0) continue;   /* held parts wait for their own timeout */
                log_flush(g, log_find(g, x->gid, 0));
                store_remove(g->store, i);
            }
        g->cur_set = -1;
        g->cur_gid = -1;
        g->in_cp = 0;
        break;
    case PR_HOLD_EXPIRED: {
        g->cur_set = g->expired_set;
        frag_set *x = store_set_rw(g->store, g->cur_set);
        g->cur_gid = x->gid;
        g->have_part = 0;
        g->unit = NULL;
        memset(g->v, 0, sizeof g->v);
        memset(g->pend, 0, sizeof g->pend);
        *S(g, S_TAINT) = x->taint;
        break;
    }
    case PR_DELIVERED:
        g->cur_set = -1;
        g->have_part = 0;
        g->cur_gid = ++g->next_gid;
        g->cur_unit = ++g->next_unit;
        memset(g->v, 0, sizeof g->v);
        memset(g->pend, 0, sizeof g->pend);
        *S(g, S_TAINT) = 0;
        break;
    default: break;
    }
    if (!log_first && pr != PR_CONTACT_END && pr != PR_NO_MORE && pr != PR_NEXT_SET && g->cur_gid >= 0)
        log_add(g, g->cur_gid, act);
    return 0;
}

/* ---------------- events ---------------- */
static int fire(gate *g, const char *event) {
    int ev = ba_act(g->gs, event);
    if (ev < 0) { snprintf(g->err, sizeof g->err, "gate.sem has no event %s", event); return -1; }
    if (interp_event(g->in, g->st, ev, run_prim, g, g->err, sizeof g->err)) {
        interp_reset(g->in);      /* a failed event must not wedge the gate */
        return -1;
    }
    /* a log that belongs to no held set is complete once its event is over */
    if (g->cur_gid >= 0 && g->cur_set < 0 && !gid_live(g, g->cur_gid)) log_flush(g, log_find(g, g->cur_gid, 0));
    return 0;
}

int gate_recv_raw(gate *g, const uint8_t *d, size_t n, const char *peer, double now) {
    g->rec = NULL;
    g->dg = d;
    g->dgn = n;
    g->pay = NULL;
    g->payn = 0;
    snprintf(g->peer, sizeof g->peer, "%s", peer ? peer : "");
    g->now = now;
    return fire(g, "recv");
}

int gate_recv_record(gate *g, const jval *rec, const uint8_t *payload, size_t n) {
    g->rec = rec;
    g->dg = NULL;
    g->dgn = 0;
    g->pay = payload;
    g->payn = n;
    int rc = fire(g, "recv");
    g->rec = NULL;
    return rc;
}

int gate_contact_end(gate *g, const char *cp, double now) {
    g->now = now;
    g->rec = NULL;
    g->dg = NULL;
    snprintf(g->cp, sizeof g->cp, "%s", cp);
    return fire(g, "contactEnd");
}

int gate_hold_expired(gate *g, double now) {
    g->now = now;
    g->dg = NULL;
    double max = g->cfg->pol.max_hold_ms / 1000.0;
    for (int i = 0; i < store_nsets(g->store); i++) {
        const frag_set *x = store_set(g->store, i);
        double oh = oldest_held(x);
        /* an undecided set waits from its first part; a decided one (a late part of a set
           released on timeout) from that part's own arrival */
        if (oh < 0 || now - (x->decided ? oh : x->first_arrival) < max) continue;
        g->expired_set = i;
        if (fire(g, "holdExpired")) return -1;
    }
    return 0;
}

int gate_delivered(gate *g, const char *path, const char *name, const uint8_t *u, size_t n, double at, double now) {
    g->unit_path = path;
    g->unit_name = name;
    g->unit = u;
    g->unitn = n;
    g->unit_at = at;
    g->now = now;
    g->dg = NULL;
    g->rec = NULL;
    g->delivery = 1;
    int rc = fire(g, "delivered");
    g->delivery = 0;
    g->unit = NULL;
    g->unit_path = g->unit_name = NULL;
    return rc;
}

int gate_command(gate *g, const jval *c) {
    const char *cmd = json_str(json_get(c, "cmd"), "");
    const jval *k = json_get(c, "set");
    const char *src = json_str(json_at(k, 0), "");
    int64_t ts = json_int(json_at(k, 1), -1), seq = json_int(json_at(k, 2), -1);
    if (strcmp(cmd, "drop") && strcmp(cmd, "release")) {
        snprintf(g->err, sizeof g->err, "unknown command %s", cmd);
        return -1;
    }
    int found = 0;
    for (int i = 0; i < g->nq; i++) {   /* every active entry with the key: a set may have several */
        qent *q = &g->q[i];
        if (!q->active || q->created != ts || q->seq != seq || strcmp(q->source, src)) continue;
        found = 1;
        char p[1200];
        static uint8_t buf[1 << 20], raw[1 << 16], jm[1 << 18];
        size_t n = 0;
        snprintf(p, sizeof p, "%s/gate/quarantine/%lld/parts.jsonl", g->out_dir, (long long)q->gid);
        if (!strcmp(cmd, "release") && plat_read_file(p, buf, sizeof buf, &n) == 0) {
            int part = 0;
            for (size_t a = 0; a < n;) {
                size_t b = a;
                while (b < n && buf[b] != '\n') b++;
                arena ja = {jm, sizeof jm, 0};
                char err[128];
                const jval *v = json_parse(&ja, (const char *)buf + a, b - a, err, sizeof err);
                a = b + 1;
                part_rec r;
                if (!v || part_from_json(v, g->cfg, g->plan, NULL, &g->ns, &r) != 0) { part++; continue; }
                size_t rn = 0;
                char rp[1200];
                spool_path(g, rp, sizeof rp, "quarantine", q->gid, part++);
                int have = read_spool(rp, raw, sizeof raw, &rn) == 0;
                emit_part(g, &r, have ? raw : NULL, have ? rn : 0);
            }
        }
        q->active = 0;
        JW(w);
        jw_obj(&w);
        jw_key(&w, "t"); jw_num(&w, g->now, 6);
        jw_key(&w, "command"); jw_str(&w, cmd);
        jw_key(&w, "set"); jw_int(&w, q->gid);
        jw_key(&w, "seq"); jw_int(&w, q->seq);
        jw_end_obj(&w);
        out_line(g, "gate/quarantine/index.jsonl", &w);
    }
    if (found) return 0;
    snprintf(g->err, sizeof g->err, "no quarantined set %s/%lld/%lld", src, (long long)ts, (long long)seq);
    return -1;
}

static int bind_package(gate *g, package *p, interp **out, char *why, size_t wl) {
    interp *in = interp_load(g->a, p->proc, p->gsem, gate_prim_names(), why, wl);
    if (!in) return -1;
    *out = in;
    return 0;
}

static void init_state(gate *g) {
    const ba_sem *gs = g->gs;
    ba_sem_init_state(gs, g->st);
    for (int i = 0; i < S_N; i++) g->sv[i] = ba_state(gs, SNAMES[i]);
    for (int t = 0; t < 3; t++) {
        g->st[g->sv[S_MODE0 + t]] = g->pkg->t[t].mode;
        g->st[g->sv[S_SPECMODE0 + t]] = g->pkg->t[t].spec_mode;
    }
    g->st[g->sv[S_ONTIMEOUT]] = g->cfg->pol.on_timeout;
    for (int a = 0; a < gs->nact && a < 64; a++) {
        g->prim_of[a] = PR_NONE;
        g->output[a] = 0;
        for (int k = 0; PRIMS[k].name; k++)
            if (!strcmp(PRIMS[k].name, gs->act[a].name)) { g->prim_of[a] = PRIMS[k].prim; g->output[a] = PRIMS[k].output; }
    }
}

gate *gate_open(arena *a, const gate_config *cfg, package *pkg, const contact_plan *plan, const char *run_dir,
                const char *out_dir, const gate_io *io, char *why, size_t wl) {
    if (config_check_limits(&cfg->lim, why, wl)) return NULL;
    gate *g = arena_alloc(a, sizeof *g);
    if (!g) { snprintf(why, wl, "out of memory"); return NULL; }
    g->a = a;
    g->cfg = cfg;
    g->pkg = pkg;
    g->plan = plan;
    g->io = *io;
    snprintf(g->run_dir, sizeof g->run_dir, "%s", run_dir);
    snprintf(g->out_dir, sizeof g->out_dir, "%s", out_dir);
    g->gs = pkg->gsem;
    for (int i = 0; i < S_N; i++)
        if (ba_state(g->gs, SNAMES[i]) < 0) { snprintf(why, wl, "gate.sem lacks state %s", SNAMES[i]); return NULL; }
    if (bind_package(g, pkg, &g->in, why, wl)) return NULL;
    init_state(g);
    g->store = store_new(a, &cfg->lim);
    g->tr = (ba_trace){w_alloc(g, sizeof(ba_event) * (size_t)cfg->lim.max_events), 0, cfg->lim.max_events};
    /* a part takes about 12 log entries in enforce; a contact checkpoint 7: room for a full
       set and a few dozen checkpoints */
    g->log_cap = cfg->lim.max_frags * 16 + 256;
    g->audit_tr = (ba_trace){w_alloc(g, sizeof(ba_event) * (size_t)g->log_cap), 0, g->log_cap};
    g->nlogs = cfg->lim.max_sets * 2;
    g->logs = w_alloc(g, sizeof(dlog) * (size_t)g->nlogs);
    dent *ents = w_alloc(g, sizeof(dent) * (size_t)g->nlogs * (size_t)g->log_cap);
    for (int i = 0; g->logs && ents && i < g->nlogs; i++) {
        memset(&g->logs[i], 0, sizeof g->logs[i]);
        g->logs[i].e = ents + (size_t)i * (size_t)g->log_cap;
    }
    if (!g->store || !g->tr.e || !g->audit_tr.e || !g->logs || !ents || checker_init(&g->ck, a, pkg, &cfg->lim)) {
        snprintf(why, wl, "out of memory (store, traces or logs)");
        return NULL;
    }
    g->cur_set = -1;
    g->cur_gid = -1;
    /* live: set numbers from the start time, so decision logs of restarts never share names */
    if (!io->replay) g->next_gid = (int64_t)plat_wall() * 1000;
    char p[1200];
    snprintf(p, sizeof p, "%s/gate/traces", out_dir);
    plat_mkdir_p(p);
    snprintf(p, sizeof p, "%s/gate/quarantine", out_dir);
    plat_mkdir_p(p);
    snprintf(p, sizeof p, "%s/tier1", out_dir);
    plat_mkdir_p(p);
    snprintf(p, sizeof p, "%s/tier2", out_dir);
    plat_mkdir_p(p);
    if (!io->replay) {
        snprintf(p, sizeof p, "%s/n%d", run_dir, cfg->node);
        plat_mkdir_p(p);
    }
    return g;
}

int gate_swap_package(gate *g, package *p, arena *pa, char *why, size_t wl) {
    interp *in = p->gsem ? interp_load(pa, p->proc, p->gsem, gate_prim_names(), why, wl) : NULL;
    if (!in) return -1;
    for (int i = 0; i < S_N; i++)
        if (ba_state(p->gsem, SNAMES[i]) < 0) { snprintf(why, wl, "gate.sem lacks state %s", SNAMES[i]); return -1; }
    int mode_change = 0;
    for (int t = 0; t < 3; t++) mode_change |= g->pkg->t[t].mode != p->t[t].mode;
    /* a decision log records what the gate did under one set of modes: a measure-mode
       pass is not a leak under enforce, so a mode change closes every open log */
    if (mode_change)
        for (int i = 0; i < g->nlogs; i++) log_flush(g, &g->logs[i]);
    g->pkg = p;
    g->gs = p->gsem;
    g->in = in;
    init_state(g);
    g->ck.pkg = p;     /* same work area; only the rules change */
    return 0;
}

const char *gate_error(const gate *g) { return g->err; }
int gate_audit_violation(const gate *g) { return (int)g->audit_violation; }
int64_t gate_pool_full(const gate *g) { return g->pool_full; }
int gate_version(const gate *g) { return g->pkg->version; }
int64_t gate_log_overflows(const gate *g) { return g->log_overflows; }
int64_t gate_quarantine_bytes(const gate *g) { return g->q_bytes; }
int64_t gate_quarantine_dropped(const gate *g) { return g->q_dropped; }
int64_t gate_records_dropped(const gate *g) { return g->rec_dropped; }

int gate_record_line(gate *g, const char *rel, const char *line) {
    char p[1200];
    size_t n = strlen(line) + 1;
    if (snprintf(p, sizeof p, "%s/%s", g->out_dir, rel) >= (int)sizeof p) return -1;
    if (!room(g, 1, n)) { g->rec_dropped++; return -1; }
    plat_append(p, line);
    g->rec_bytes += (int64_t)n;
    return 0;
}

int gate_quarantined(const gate *g) {
    int n = 0;
    for (int i = 0; i < g->nq; i++) n += g->q[i].active;
    return n;
}

int64_t gate_set_ts(const gate *g, int64_t seq) {
    for (int i = 0; i < g->nq; i++)
        if (g->q[i].seq == seq) return g->q[i].created;
    for (int i = 0; i < store_nsets(g->store); i++)
        if (store_set(g->store, i)->seq == seq) return store_set(g->store, i)->created;
    return -1;
}

void gate_close(gate *g) {
    for (int i = 0; i < g->nlogs; i++) log_flush(g, &g->logs[i]);
}
