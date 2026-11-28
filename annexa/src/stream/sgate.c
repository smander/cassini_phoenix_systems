#include "stream/sgate.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ba/interp.h"
#include "gate/tiers.h"
#include "node/package.h"
#include "plat/plat.h"
#include "stream/sstream.h"
#include "util/hash.h"
#include "util/json.h"

enum { PR_NONE, PR_RECV, PR_END, PR_UNIT, PR_MALFORMED, PR_FEATURES, PR_STORE, PR_BLOCK, PR_P0, PR_S0, PR_P1, PR_S1, PR_P2, PR_S2,
       PR_MARK, PR_DELIVER, PR_QUARANTINE, PR_RECORD };
static const struct { const char *name; int prim; } PRIMS[] = {
    {"recv", PR_RECV}, {"endOfStream", PR_END}, {"fileUnit", PR_UNIT}, {"malformed", PR_MALFORMED}, {"features", PR_FEATURES},
    {"store", PR_STORE}, {"blockDone", PR_BLOCK}, {"checkP0", PR_P0}, {"checkS0", PR_S0}, {"checkP1", PR_P1},
    {"checkS1", PR_S1}, {"checkP2", PR_P2}, {"checkS2", PR_S2}, {"flag0", PR_MARK}, {"flag1", PR_MARK},
    {"flag2", PR_MARK}, {"deliver", PR_DELIVER}, {"quarantine", PR_QUARANTINE}, {"record", PR_RECORD}, {NULL, 0}};

const char *const *sgate_prim_names(void) {
    static const char *names[32];
    if (!names[0])
        for (int i = 0; PRIMS[i].name; i++) names[i] = PRIMS[i].name;
    return names;
}

enum { S_MODE0, S_MODE1, S_MODE2, S_SPECMODE0, S_SPECMODE1, S_SPECMODE2, S_DECODED, S_BLOCK, S_TAINT, S_FLAGGED,
       S_P0, S_S0, S_P1, S_S1, S_P2, S_S2, S_ERR, S_N };
static const char *SNAMES[S_N] = {"MODE0", "MODE1", "MODE2", "SPECMODE0", "SPECMODE1", "SPECMODE2", "DECODED", "BLOCK",
                                  "TAINT", "FLAGGED", "P0", "S0", "P1", "S1", "P2", "S2", "ERR"};

#define LOGCAP 4096          /* actions kept for the decision log and the self-audit */
#define EVCAP 64             /* actions of one event */
#define BUFCAP (1u << 18)    /* read buffer: several packets */
#define MAXPKT 65542         /* 6 + 65,535 + 1 octets */
#define NEED (MAXPKT + S1_HDR)   /* a largest packet and the header after it: refill below this */
#define ACACHE 4096          /* annotation records read at once */

typedef struct {
    arena *a;
    const sgate_config *cfg;
    package *pkg;
    const ba_sem *gs, *sem;
    interp *in;
    int sv[S_N], prim_of[64];
    int64_t st[BA_MAXSTATE];
    checker ck;
    ba_trace tr, audit_tr;
    tier_verdict v[3];           /* this event's verdict per tier */
    int pending;                 /* tiers checked since the last record */
    int act_recv, act_store, act_block, act_unit;
    sstream ss;
    sgate_result *res;
    char out_dir[512], err[256];
    /* the current event */
    const uint8_t *pkt;          /* NULL: bytes that are not a packet */
    s1pkt p;
    int sync_ok, have_annot;
    s1annot an;
    int64_t offset, skipped_here;
    const char *malformed_why;
    ss_step step;
    ss_block blk;
    int at_end, t2_block;
    int64_t unit_f[16];
    /* decision log */
    uint8_t ev_act[EVCAP];
    int64_t ev_taint[EVCAP];
    int ev_n, ev_flagged, records;
    uint8_t log_act[LOGCAP];
    int64_t log_taint[LOGCAP], log_unit[LOGCAP];
    int log_n;
    int64_t event_no;
} sgate;

#define LINE (1 << 16)
static char line[LINE];
#define JW(w) jw w = {line, LINE, 0, 0, 0}

static void out_line(sgate *g, const char *rel, jw *w) {
    char p[800];
    if (w->overflow || snprintf(p, sizeof p, "%s/%s", g->out_dir, rel) >= (int)sizeof p) return;
    plat_append(p, w->buf);
}

static int any_enforce(const sgate *g) { return g->pkg->t[0].mode || g->pkg->t[1].mode || g->pkg->t[2].mode; }

/* ---------------- observed behaviours ---------------- */
static ba_event *ev_new(sgate *g, int act) {
    if (g->tr.n >= g->tr.cap) return NULL;
    ba_event *e = &g->tr.e[g->tr.n++];
    e->act = (uint8_t)act;
    for (int i = 0; i < ba_nfields(g->sem, act); i++) e->f[i] = ba_field_default(g->sem, act, i);
    return e;
}

static void setf(sgate *g, ba_event *e, const char *name, int64_t v) {
    int i = ba_field(g->sem, e->act, name);
    if (i >= 0) e->f[i] = v;
}

static void trace_packet(sgate *g) {
    const s1pkt *p = &g->p;
    g->tr.n = 0;
    ba_event *e = ev_new(g, g->act_recv);
    if (!e) return;
    setf(g, e, "VERSION", p->version); setf(g, e, "TYPE", p->type); setf(g, e, "SHF", p->shf);
    setf(g, e, "PID", p->pid); setf(g, e, "PCAT", p->pcat); setf(g, e, "SEQ_FLAGS", p->seq_flags);
    setf(g, e, "SEQ", p->seq); setf(g, e, "PDL", p->pdl); setf(g, e, "LEN", (int64_t)p->total);
    setf(g, e, "LEN_MOD4", (int64_t)(p->total % 4)); setf(g, e, "SYNC_OK", g->sync_ok);
    setf(g, e, "DTID", p->dtid); setf(g, e, "ECC", p->ecc); setf(g, e, "TEST_MODE", p->test_mode);
    setf(g, e, "RX_CH", p->rx_ch); setf(g, e, "WIDX", p->widx); setf(g, e, "SPCT", p->spct);
    setf(g, e, "PRICT", p->prict); setf(g, e, "ERR_FLAG", p->err_flag); setf(g, e, "BAQ_MODE", p->baq_mode);
    setf(g, e, "SIG_TYPE", p->sig_type); setf(g, e, "SWATH", p->swath); setf(g, e, "NQ", p->nq);
    setf(g, e, "A_PRESENT", g->have_annot);
    if (g->have_annot == 1) {
        setf(g, e, "A_LEN", g->an.length); setf(g, e, "A_FRAMES", g->an.frames);
        setf(g, e, "A_MISSING", g->an.missing); setf(g, e, "A_CHANNEL", g->an.channel);
    }
}

static void trace_window(sgate *g) {
    ss_step w[SS_WIN];
    int n = sstream_window(&g->ss, w, g->cfg->window);
    g->tr.n = 0;
    for (int i = 0; i < n; i++) {
        ba_event *e = ev_new(g, g->act_store);
        if (!e) return;
        const ss_step *s = &w[i];
        setf(g, e, "FIRST", s->first); setf(g, e, "LAST", s->last); setf(g, e, "SEQ", s->seq);
        setf(g, e, "SPCT", s->spct); setf(g, e, "PRICT", s->prict); setf(g, e, "D_SEQ", s->d_seq);
        setf(g, e, "D_SPCT", s->d_spct); setf(g, e, "D_PRICT", s->d_prict); setf(g, e, "D_TIME_US", s->d_time_us);
        setf(g, e, "SAME_DTID", s->same_dtid); setf(g, e, "SAME_ECC", s->same_ecc);
        setf(g, e, "SAME_ICID", s->same_icid); setf(g, e, "SAME_RXCH", s->same_rxch); setf(g, e, "DUP", s->dup);
        setf(g, e, "OLDER", s->older); setf(g, e, "LOST", s->lost); setf(g, e, "WIDX", s->widx);
        setf(g, e, "PREV_WIDX", s->prev_widx); setf(g, e, "SIG_TYPE", s->sig_type); setf(g, e, "SWATH", s->swath);
    }
}

static void trace_block(sgate *g) {
    const ss_block *b = &g->blk;
    g->tr.n = 0;
    ba_event *e = ev_new(g, g->act_block);
    if (!e) return;
    setf(g, e, "N_WORDS", b->n_words); setf(g, e, "COMPLETE", b->complete); setf(g, e, "PVT_OK", b->pvt_ok);
    setf(g, e, "R_KM", b->r_km); setf(g, e, "V_MS", b->v_ms); setf(g, e, "FIRST", b->first);
    setf(g, e, "SAME_STAMP", b->same_stamp); setf(g, e, "PVT_DIFF", b->pvt_diff); setf(g, e, "STAMP_BACK", b->stamp_back);
}

static void trace_unit(sgate *g) {
    const sgate_result *r = g->res;
    g->tr.n = 0;
    ba_event *e = ev_new(g, g->act_unit);
    if (!e) return;
    setf(g, e, "PACKETS", r->packets); setf(g, e, "BYTES", r->bytes); setf(g, e, "MALFORMED", r->malformed);
    setf(g, e, "SKIPPED", r->skipped); setf(g, e, "TRAILING", r->trailing); setf(g, e, "A_RECORDS", r->a_records);
    setf(g, e, "A_STRAY", r->a_stray);
    setf(g, e, "GAPS", r->gaps); setf(g, e, "LOST", r->lost); setf(g, e, "DUPS", r->dups);
    setf(g, e, "OLDERS", r->olders); setf(g, e, "BLOCKS", r->blocks); setf(g, e, "KNOWN", r->known);
    setf(g, e, "SIZE_OK", r->size_ok); setf(g, e, "MD5_OK", r->md5_ok);
}

/* ---------------- verdicts and logs ---------------- */
static void count_reasons(sgate *g, const tier_verdict *v) {
    sgate_result *r = g->res;
    for (int i = 0; i < v->nreasons; i++) {
        int k = 0;
        while (k < r->nrules && strcmp(r->rules[k], v->r[i].rule)) k++;
        if (k == r->nrules) {
            if (r->nrules >= SG_RULES) continue;
            snprintf(r->rules[r->nrules++], sizeof r->rules[0], "%s", v->r[i].rule);
        }
        r->hits[k]++;
    }
}

/* one verdict line; flagged packets beyond max_records are counted, not written */
static void write_verdict(sgate *g, int tier, const char *what) {
    const tier_verdict *v = &g->v[tier];
    int file = tier == 2 && !g->t2_block;       /* the file's verdict is always written */
    if (!file) {
        if (v->verdict != V_FLAG && v->verdict != V_ERROR && v->verdict != V_MALFORMED) return;
        if (g->records >= g->cfg->max_records) return;
        g->records++;
    }
    JW(w);
    jw_obj(&w);
    jw_key(&w, "tier"); jw_int(&w, tier);
    jw_key(&w, "what"); jw_str(&w, what);
    jw_key(&w, "offset"); jw_int(&w, g->offset);
    if (g->pkt) {
        jw_key(&w, "spct"); jw_int(&w, g->p.spct);
        jw_key(&w, "seq"); jw_int(&w, g->p.seq);
    }
    if (g->malformed_why) {
        jw_key(&w, "malformed"); jw_str(&w, g->malformed_why);
        jw_key(&w, "skipped"); jw_int(&w, g->skipped_here);
    }
    if (tier == 2 && g->t2_block) {
        jw_key(&w, "block"); jw_obj(&w);
        jw_key(&w, "words"); jw_int(&w, g->blk.n_words);
        jw_key(&w, "r_km"); jw_int(&w, g->blk.r_km);
        jw_key(&w, "v_ms"); jw_int(&w, g->blk.v_ms);
        jw_key(&w, "pvt_diff"); jw_int(&w, g->blk.pvt_diff);
        jw_end_obj(&w);
    }
    if (file) {      /* the file's own rules may be clean while an earlier tier tainted the stream */
        jw_key(&w, "stream_tainted"); jw_bool(&w, g->st[g->sv[S_TAINT]] > 0);
    }
    jw_key(&w, "verdict"); jw_str(&w, verdict_name(v->verdict));
    jw_key(&w, "reasons"); jw_arr(&w);
    for (int i = 0; i < v->nreasons; i++) {
        jw_obj(&w);
        jw_key(&w, "kind"); jw_str(&w, v->r[i].kind == BA_SPEC ? "S" : "P");
        jw_key(&w, "rule"); jw_str(&w, v->r[i].rule);
        jw_end_obj(&w);
    }
    jw_end_arr(&w);
    jw_key(&w, "v"); jw_int(&w, g->pkg->version);
    jw_end_obj(&w);
    out_line(g, "gate/verdicts.jsonl", &w);
}

static void log_to_trace(sgate *g, const uint8_t *act, const int64_t *taint, const int64_t *unit, int n, ba_trace *t) {
    t->n = 0;
    for (int i = 0; i < n && t->n < t->cap; i++) {
        ba_event *e = &t->e[t->n++];
        memset(e, 0, sizeof *e);
        e->act = act[i];
        int fs = ba_field(g->gs, e->act, "STREAM"), fu = ba_field(g->gs, e->act, "UNIT"), ft = ba_field(g->gs, e->act, "TAINTED");
        if (fs >= 0) e->f[fs] = 1;
        if (fu >= 0) e->f[fu] = unit ? unit[i] : g->event_no;
        if (ft >= 0) e->f[ft] = taint[i];
    }
}

static void audit_line(sgate *g, const char *key, const char *what) {
    JW(w);
    jw_obj(&w);
    jw_key(&w, key); jw_str(&w, what);
    jw_key(&w, "event"); jw_int(&w, g->event_no);
    jw_end_obj(&w);
    out_line(g, "gate/audit.jsonl", &w);
}

/* the actions of one event: checked against the process, and kept if the event was
 * flagged or is the end of the stream (clean packets are too many to keep). Room for
 * the end of the stream is reserved, so a full log never hides the decision. */
static void event_done(sgate *g) {
    log_to_trace(g, g->ev_act, g->ev_taint, NULL, g->ev_n, &g->audit_tr);
    int f = interp_follows(g->in, &g->audit_tr, g->cfg->budget);
    if (f == 0) {
        g->res->audit_violation = 1;
        audit_line(g, "audit_violation", "process_not_followed");
    } else if (f < 0 && !g->res->audit_error) {
        g->res->audit_error = 1;
        audit_line(g, "audit_error", "the process check ran out of budget");
    }
    if (!g->ev_flagged && !g->at_end) return;
    int room = (g->at_end ? LOGCAP : LOGCAP - EVCAP) - g->log_n;
    if (g->ev_n > room) { g->res->log_dropped += g->ev_n; return; }
    static char eq[1 << 14];
    char name[48], p[800];
    snprintf(name, sizeof name, "event_%lld", (long long)g->event_no);
    if (ba_write_eq(eq, sizeof eq, name, &g->audit_tr, g->gs) > 0) {
        snprintf(p, sizeof p, "%s/gate/decisions.ba", g->out_dir);
        plat_append(p, eq);
    }
    for (int i = 0; i < g->ev_n; i++) {
        g->log_act[g->log_n] = g->ev_act[i];
        g->log_taint[g->log_n] = g->ev_taint[i];
        g->log_unit[g->log_n++] = g->event_no;
    }
}

/* the self-audit patterns over the newest kept actions: the last flagged events, then the
 * end of the stream. A pattern that cannot be checked is an audit error, not a pass. */
static void audit(sgate *g) {
    if (!g->pkg->audit) return;
    int n = g->log_n < g->audit_tr.cap ? g->log_n : g->audit_tr.cap;
    int from = g->log_n - n;
    log_to_trace(g, g->log_act + from, g->log_taint + from, g->log_unit + from, n, &g->audit_tr);
    for (int k = 0; k < ba_nrules(g->pkg->audit); k++) {
        ba_result r;
        if (ba_match(g->pkg->audit, k, &g->audit_tr, g->ck.work, g->ck.work_bytes, g->cfg->budget, &r)) {
            g->res->audit_error = 1;
            audit_line(g, "audit_error", ba_rule_name(g->pkg->audit, k));
            continue;
        }
        if (!r.fired) continue;
        g->res->audit_violation = 1;
        audit_line(g, "audit_violation", ba_rule_name(g->pkg->audit, k));
    }
}

/* ---------------- primitives ---------------- */
static int check(sgate *g, int tier, int kind) {
    tier_verdict *v = &g->v[tier];
    if (kind == BA_PATTERN) memset(v, 0, sizeof *v);
    v->tier = tier;
    g->pending |= 1 << tier;
    int before = v->nreasons, had = v->error;
    check_rules_kind(&g->ck, &g->pkg->t[tier], &g->tr, kind, v);
    if (v->error && !had) g->res->errors++;
    g->st[g->sv[S_ERR]] |= v->error;
    return v->nreasons - before;
}

static int run_prim(void *ctx, int act) {
    sgate *g = ctx;
    int64_t *st = g->st;
    switch (g->prim_of[act]) {
    case PR_RECV:
        st[g->sv[S_DECODED]] = g->pkt != NULL;
        break;
    case PR_END:      /* the end of the file closes the run of ancillary words still open */
        st[g->sv[S_BLOCK]] = sstream_finish(&g->ss, &g->blk);
        break;
    case PR_UNIT: {
        const sstream *s = &g->ss;
        sgate_result *r = g->res;
        r->blocks = s->blocks; r->gaps = s->gaps; r->lost = s->lost; r->dups = s->dups; r->olders = s->olders;
        g->t2_block = 0;
        trace_unit(g);
        break;
    }
    case PR_MALFORMED:
        memset(&g->v[0], 0, sizeof g->v[0]);
        g->v[0].verdict = V_MALFORMED;
        g->pending = 1;
        g->res->malformed++;
        g->res->flagged[0]++;
        break;
    case PR_FEATURES: trace_packet(g); break;
    case PR_STORE:
        st[g->sv[S_BLOCK]] = sstream_add(&g->ss, &g->p, &g->step, &g->blk);
        trace_window(g);
        break;
    case PR_BLOCK:
        g->t2_block = 1;
        trace_block(g);
        break;
    case PR_P0: st[g->sv[S_P0]] = check(g, 0, BA_PATTERN); break;
    case PR_S0: st[g->sv[S_S0]] = check(g, 0, BA_SPEC); break;
    case PR_P1: st[g->sv[S_P1]] = check(g, 1, BA_PATTERN); break;
    case PR_S1: st[g->sv[S_S1]] = check(g, 1, BA_SPEC); break;
    case PR_P2: st[g->sv[S_P2]] = check(g, 2, BA_PATTERN); break;
    case PR_S2: st[g->sv[S_S2]] = check(g, 2, BA_SPEC); break;
    case PR_MARK: {
        int tier = g->gs->act[act].name[4] - '0';       /* flag0, flag1, flag2 */
        g->ev_flagged = 1;
        if (tier >= 0 && tier < 3) g->res->flagged[tier]++;
        break;
    }
    case PR_RECORD:
        for (int t = 0; t < 3; t++) {
            if (!(g->pending & (1 << t))) continue;
            tier_verdict *v = &g->v[t];
            if (v->verdict != V_MALFORMED) {
                verdict_settle(g->pkg, v, 0);
                if (t == 1 && v->verdict != V_FLAG && v->verdict != V_ERROR) v->verdict = V_ACCEPT;
                count_reasons(g, v);
            }
            write_verdict(g, t, v->verdict == V_MALFORMED ? "bytes" : t == 2 ? (g->t2_block ? "block" : "file")
                                                                           : t == 1 ? "window" : "packet");
        }
        g->pending = 0;
        break;
    case PR_DELIVER: g->res->delivered = 1; break;
    case PR_QUARANTINE: g->res->quarantined = 1; break;
    default: break;
    }
    if (g->ev_n < EVCAP) {
        g->ev_act[g->ev_n] = (uint8_t)act;
        g->ev_taint[g->ev_n++] = st[g->sv[S_TAINT]];
    }
    return 0;
}

static int fire(sgate *g, const char *event) {
    int ev = ba_act(g->gs, event);
    if (ev < 0) { snprintf(g->err, sizeof g->err, "sgate.sem has no event %s", event); return -1; }
    g->ev_n = g->ev_flagged = 0;
    g->event_no++;
    if (interp_event(g->in, g->st, ev, run_prim, g, g->err, sizeof g->err)) return -1;
    event_done(g);
    return 0;
}

int sgate_exit_code(const sgate_result *r) {
    if (r->audit_violation || r->audit_error) return 1;
    if (r->quarantined && !r->delivered) return 3;
    if (r->delivered && !r->quarantined) return 0;
    return 1;       /* no decision, or both: never reported as delivered */
}

/* ---------------- configuration ---------------- */
void sgate_config_default(sgate_config *c) {
    memset(c, 0, sizeof *c);
    c->window = 8;
    c->max_records = 200;
    c->stack_bytes = 8192;
    c->budget = 1000000;
    c->expect_dtid = c->expect_ecc = c->expect_rxch = -1;
    c->r_min_km = 6950;      /* Sentinel-1: about 693 km above a 6,378 km Earth */
    c->r_max_km = 7200;
    c->v_min_ms = 7000;
    c->v_max_ms = 8000;
    c->max_dt_us = 2000000;
}

int sgate_config_load(const char *path, sgate_config *c, char *why, size_t wl) {
    static uint8_t b[1 << 14];
    size_t n = 0;
    char err[128];
    arena a;
    sgate_config_default(c);
    if (plat_read_file(path, b, sizeof b, &n)) { snprintf(why, wl, "cannot read %s", path); return -1; }
    if (arena_init(&a, 1 << 18)) { snprintf(why, wl, "out of memory"); return -1; }
    const jval *v = json_parse(&a, (const char *)b, n, err, sizeof err);
    if (!v) { snprintf(why, wl, "%s: %s", path, err); arena_free(&a); return -1; }
    int rc = sgate_config_from(v, c, why, wl);
    arena_free(&a);
    return rc;
}

int sgate_config_from(const jval *v, sgate_config *c, char *why, size_t wl) {
    sgate_config_default(c);
    const jval *l = json_get(v, "limits"), *p = json_get(v, "policy");
    c->window = (int)json_int(json_get(l, "window"), c->window);
    c->max_records = (int)json_int(json_get(l, "max_records"), c->max_records);
    c->stack_bytes = (size_t)json_int(json_get(l, "stack_bytes"), (int64_t)c->stack_bytes);
    c->budget = (uint64_t)json_int(json_get(l, "budget"), (int64_t)c->budget);
    c->expect_dtid = json_int(json_get(p, "expect_dtid"), c->expect_dtid);
    c->expect_ecc = json_int(json_get(p, "expect_ecc"), c->expect_ecc);
    c->expect_rxch = json_int(json_get(p, "expect_rxch"), c->expect_rxch);
    c->a_len_offset = json_int(json_get(p, "a_len_offset"), c->a_len_offset);
    c->r_min_km = json_int(json_get(p, "r_min_km"), c->r_min_km);
    c->r_max_km = json_int(json_get(p, "r_max_km"), c->r_max_km);
    c->v_min_ms = json_int(json_get(p, "v_min_ms"), c->v_min_ms);
    c->v_max_ms = json_int(json_get(p, "v_max_ms"), c->v_max_ms);
    c->max_dt_us = json_int(json_get(p, "max_dt_us"), c->max_dt_us);
    if (c->window < 2 || c->window > SS_WIN) { snprintf(why, wl, "limits.window must be 2..%d", SS_WIN); return -1; }
    return 0;
}

/* ---------------- the run ---------------- */
static int sync_at(const uint8_t *b) { return b[12] == 0x35 && b[13] == 0x2E && b[14] == 0xF8 && b[15] == 0x53; }

static const char *base_name(const char *p) {
    const char *s = strrchr(p, '/');
    return s ? s + 1 : p;
}

static void write_summary(sgate *g, const char *isp, const char *name) {
    const sgate_result *r = g->res;
    JW(w);
    jw_obj(&w);
    jw_key(&w, "file"); jw_str(&w, isp);
    jw_key(&w, "name"); jw_str(&w, name);
    jw_key(&w, "package"); jw_int(&w, r->version);
    jw_key(&w, "mode"); jw_str(&w, any_enforce(g) ? "enforce" : "measure");
    jw_key(&w, "decision"); jw_str(&w, r->quarantined ? "quarantine" : r->delivered ? "deliver" : "none");
    jw_key(&w, "packets"); jw_int(&w, r->packets);
    jw_key(&w, "bytes"); jw_int(&w, r->bytes);
    jw_key(&w, "annotation_records"); jw_int(&w, r->a_records);
    jw_key(&w, "annotation_stray_octets"); jw_int(&w, r->a_stray);
    jw_key(&w, "malformed"); jw_int(&w, r->malformed);
    jw_key(&w, "skipped"); jw_int(&w, r->skipped);
    jw_key(&w, "trailing"); jw_int(&w, r->trailing);
    jw_key(&w, "gaps"); jw_int(&w, r->gaps);
    jw_key(&w, "lost"); jw_int(&w, r->lost);
    jw_key(&w, "duplicates"); jw_int(&w, r->dups);
    jw_key(&w, "older"); jw_int(&w, r->olders);
    jw_key(&w, "blocks"); jw_int(&w, r->blocks);
    jw_key(&w, "known"); jw_int(&w, r->known);
    jw_key(&w, "size_ok"); jw_int(&w, r->size_ok);
    jw_key(&w, "md5_ok"); jw_int(&w, r->md5_ok);
    jw_key(&w, "flagged"); jw_arr(&w);
    for (int t = 0; t < 3; t++) jw_int(&w, r->flagged[t]);
    jw_end_arr(&w);
    jw_key(&w, "rules"); jw_obj(&w);
    for (int i = 0; i < r->nrules; i++) { jw_key(&w, r->rules[i]); jw_int(&w, r->hits[i]); }
    jw_end_obj(&w);
    jw_key(&w, "audit_violation"); jw_int(&w, r->audit_violation);
    jw_key(&w, "audit_error"); jw_int(&w, r->audit_error);
    jw_key(&w, "decision_log_dropped"); jw_int(&w, r->log_dropped);
    jw_key(&w, "refills"); jw_int(&w, r->refills);
    jw_key(&w, "errors"); jw_int(&w, r->errors);
    jw_key(&w, "seconds"); jw_num(&w, r->seconds, 3);
    jw_end_obj(&w);
    out_line(g, "gate/summary.json", &w);
}

int sgate_config_check(const sgate_config *cfg, char *why, size_t wl) {
    if (cfg->window < 2 || cfg->window > SS_WIN || cfg->max_records < 0) {
        snprintf(why, wl, "configuration: window must be 2..%d and max_records 0 or more", SS_WIN);
        return -1;
    }
    return 0;
}

int sgate_run(const sgate_config *cfg, const char *package_path, const char *isp, const char *annot, const char *name,
              const char *out_dir, sgate_result *res, char *why, size_t wl) {
    arena a;
    int rc = -1;
    memset(res, 0, sizeof *res);
    res->known = res->size_ok = res->md5_ok = -1;
    res->a_records = -1;
    if (sgate_config_check(cfg, why, wl)) return -1;
    if (arena_init(&a, 64u << 20)) { snprintf(why, wl, "out of memory"); return -1; }
    sgate *g = arena_alloc(&a, sizeof *g);
    package *pkg = arena_alloc(&a, sizeof *pkg);
    uint8_t *buf = arena_alloc(&a, BUFCAP), *abuf = arena_alloc(&a, ACACHE * S1_ANNOT);
    if (!g || !pkg || !buf || !abuf) { snprintf(why, wl, "out of memory"); goto out; }
    double t0 = plat_wall();
    if (package_load(&a, package_path, t0, NULL, pkg, why, wl)) goto out;
    g->a = &a;
    g->cfg = cfg;
    g->pkg = pkg;
    g->gs = pkg->gsem;
    g->sem = pkg->sem;
    g->res = res;
    res->version = pkg->version;
    snprintf(g->out_dir, sizeof g->out_dir, "%s", out_dir);
    g->act_recv = ba_act(g->sem, "receivePacket");
    g->act_store = ba_act(g->sem, "storePacket");
    g->act_block = ba_act(g->sem, "ancBlock");
    g->act_unit = ba_act(g->sem, "unit");
    if (g->act_recv < 0 || g->act_store < 0 || g->act_block < 0 || g->act_unit < 0) {
        snprintf(why, wl, "the package's semantics are not for Sentinel-1 packets (constraints/s1/s1.sem)");
        goto out;
    }
    if (!(g->in = interp_load(&a, pkg->proc, pkg->gsem, sgate_prim_names(), why, wl))) goto out;
    const struct { const char *n; int64_t v; } consts[] = {
        {"EXPECT_DTID", cfg->expect_dtid}, {"EXPECT_ECC", cfg->expect_ecc}, {"EXPECT_RXCH", cfg->expect_rxch},
        {"A_LEN_OFFSET", cfg->a_len_offset}, {"R_MIN_KM", cfg->r_min_km}, {"R_MAX_KM", cfg->r_max_km},
        {"V_MIN_MS", cfg->v_min_ms}, {"V_MAX_MS", cfg->v_max_ms}, {"MAX_DT_US", cfg->max_dt_us}, {NULL, 0}};
    for (int i = 0; consts[i].n; i++) ba_set_const(pkg->sem, consts[i].n, consts[i].v);
    ba_sem_init_state(g->gs, g->st);
    for (int i = 0; i < S_N; i++) {
        g->sv[i] = ba_state(g->gs, SNAMES[i]);
        if (g->sv[i] < 0) { snprintf(why, wl, "sgate.sem has no state %s", SNAMES[i]); goto out; }
    }
    for (int t = 0; t < 3; t++) {
        g->st[g->sv[S_MODE0 + t]] = pkg->t[t].mode;
        g->st[g->sv[S_SPECMODE0 + t]] = pkg->t[t].spec_mode;
    }
    for (int k = 0; k < g->gs->nact && k < 64; k++) {
        g->prim_of[k] = PR_NONE;
        for (int i = 0; PRIMS[i].name; i++)
            if (!strcmp(PRIMS[i].name, g->gs->act[k].name)) g->prim_of[k] = PRIMS[i].prim;
    }
    limits lim;
    memset(&lim, 0, sizeof lim);
    lim.stack_bytes = cfg->stack_bytes;
    lim.budget = cfg->budget;
    g->tr = (ba_trace){arena_alloc(&a, sizeof(ba_event) * SS_WIN), 0, SS_WIN};
    g->audit_tr = (ba_trace){arena_alloc(&a, sizeof(ba_event) * 256), 0, 256};
    if (!g->tr.e || !g->audit_tr.e || checker_init(&g->ck, &a, pkg, &lim)) { snprintf(why, wl, "out of memory"); goto out; }
    sstream_init(&g->ss);
    char p[800];
    snprintf(p, sizeof p, "%s/gate", out_dir);
    plat_mkdir_p(p);
    const char *outs[] = {"gate/verdicts.jsonl", "gate/decisions.ba", "gate/audit.jsonl", "gate/summary.json"};
    for (int i = 0; i < 4; i++) {
        snprintf(p, sizeof p, "%s/%s", out_dir, outs[i]);
        remove(p);
    }
    int64_t size = plat_file_size(isp);
    if (size < 0) { snprintf(why, wl, "cannot read %s", isp); goto out; }
    int64_t asize = annot ? plat_file_size(annot) : -1;
    if (annot && asize < 0) { snprintf(why, wl, "cannot read %s", annot); goto out; }
    if (annot) { res->a_records = asize / S1_ANNOT; res->a_stray = asize % S1_ANNOT; }
    res->bytes = size;
    md5_ctx md;
    md5_init(&md);

    /* The file goes through a buffer: [base, base + have) is in buf and the next packet
       starts at buf + off. The buffer is slid and refilled only when less than a largest
       packet and the header after it is left, so an event costs what it consumes. */
    int64_t base = 0, a_index = 0, a_first = -1;
    size_t have = 0, off = 0, a_have = 0;
    int a_aligned = annot != NULL;
    for (;;) {
        size_t avail = have - off;
        if (avail < NEED && base + (int64_t)have < size) {
            memmove(buf, buf + off, avail);
            base += (int64_t)off;
            have = avail;
            off = 0;
            while (have < BUFCAP && base + (int64_t)have < size) {
                size_t n = 0;
                if (plat_read_chunk(isp, (uint64_t)(base + (int64_t)have), buf + have, BUFCAP - have, &n) || !n) {
                    snprintf(why, wl, "read error in %s at %lld", isp, (long long)(base + (int64_t)have));
                    goto out;
                }
                md5_update(&md, buf + have, n);
                have += n;
            }
            res->refills++;
            avail = have;
        }
        int at_eof = base + (int64_t)have >= size;
        if (!avail) break;
        if (avail < S1_HDR) { res->trailing = (int64_t)avail; break; }
        const uint8_t *b = buf + off;
        int d = s1pkt_decode(b, avail, &g->p);
        /* a packet is taken as one if it fits and either carries the sync marker or ends
           exactly where the next packet, or the end of the file, begins */
        size_t end = off + g->p.total;
        int lands = d == S1_OK && ((end == have && at_eof) || (end + 16 <= have && sync_at(buf + end)) ||
                                   (at_eof && have - end < S1_HDR));
        g->sync_ok = sync_at(b);
        g->offset = base + (int64_t)off;
        g->malformed_why = NULL;
        g->skipped_here = 0;
        if (d == S1_OK && (g->sync_ok || lands)) {
            g->pkt = b;
            g->have_annot = -1;
            if (a_aligned) {
                if (a_first < 0 || a_index >= a_first + (int64_t)a_have) {      /* the next ACACHE records */
                    size_t n = 0;
                    int64_t left = res->a_records - a_index;
                    size_t want = (size_t)(left < ACACHE ? left : ACACHE) * S1_ANNOT;
                    a_have = 0;
                    if (left > 0 && plat_read_chunk(annot, (uint64_t)a_index * S1_ANNOT, abuf, want, &n) == 0) a_have = n / S1_ANNOT;
                    a_first = a_index;
                }
                if (a_index >= a_first + (int64_t)a_have) {
                    g->have_annot = 0;
                    a_aligned = 0;
                } else {
                    s1annot_decode(abuf + (size_t)(a_index - a_first) * S1_ANNOT, &g->an);
                    g->have_annot = 1;
                    a_index++;
                    /* once a record does not fit its packet the two files no longer line
                       up: this packet is reported, the following ones are not compared */
                    if (g->an.length != g->p.pdl + cfg->a_len_offset) a_aligned = 0;
                }
            }
            res->packets++;
            off += g->p.total;
        } else {
            g->pkt = NULL;
            g->malformed_why = d == S1_BADLEN ? "length below the secondary header"
                               : d == S1_TRUNC ? "declares more octets than the file has"
                                               : "no sync marker and its length leads to no packet";
            long next = s1pkt_resync(buf, have, off + 1);
            g->skipped_here = next < 0 ? (int64_t)avail : (int64_t)next - (int64_t)off;
            /* no marker in the buffer and more file to come: keep a marker-length tail */
            if (next < 0 && !at_eof) g->skipped_here = (int64_t)avail - 16;
            res->skipped += g->skipped_here;
            off += (size_t)g->skipped_here;
            a_aligned = 0;
        }
        if (fire(g, "recv")) { snprintf(why, wl, "%s", g->err); goto out; }
    }
    /* the end of the stream: the file as a unit, against the catalogue */
    uint8_t dig[16];
    md5_final(&md, dig);
    const char *nm = name ? name : base_name(isp);
    if (pkg->catalogue) {
        const cat_entry *ce = catalogue_find(pkg->catalogue, nm);
        res->known = ce != NULL;
        if (ce) {
            char hex[33];
            for (int i = 0; i < 16; i++) snprintf(hex + 2 * i, 3, "%02x", dig[i]);
            res->size_ok = ce->size == size;
            res->md5_ok = !strcmp(hex, ce->md5);
        }
    }
    g->pkt = NULL;
    g->at_end = 1;
    g->offset = size;
    g->malformed_why = NULL;
    g->skipped_here = 0;
    if (fire(g, "endOfStream")) { snprintf(why, wl, "%s", g->err); goto out; }
    audit(g);
    res->tainted = g->st[g->sv[S_TAINT]] > 0;
    res->seconds = plat_wall() - t0;
    write_summary(g, isp, nm);
    rc = 0;
out:
    arena_free(&a);
    return rc;
}
