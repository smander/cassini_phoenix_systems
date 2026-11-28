#include "cfdp/cgate.h"
#include <limits.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ba/interp.h"
#include "cfdp/passplan.h"
#include "cfdp/xfer.h"
#include "gate/tiers.h"
#include "node/package.h"
#include "plat/plat.h"
#include "stream/sgate.h"
#include "util/hash.h"
#include "util/json.h"

enum { PR_NONE, PR_RECV, PR_CLOSE, PR_MALFORMED, PR_FEATURES, PR_STORE, PR_FILE, PR_P0, PR_S0, PR_P1, PR_S1, PR_P2, PR_S2,
       PR_MARK, PR_DELIVER, PR_QUARANTINE, PR_KEEP, PR_RECORD };
static const struct { const char *name; int prim; } PRIMS[] = {
    {"recv", PR_RECV}, {"closeTransfer", PR_CLOSE}, {"malformed", PR_MALFORMED}, {"features", PR_FEATURES},
    {"store", PR_STORE}, {"fileDone", PR_FILE}, {"checkP0", PR_P0}, {"checkS0", PR_S0}, {"checkP1", PR_P1},
    {"checkS1", PR_S1}, {"checkP2", PR_P2}, {"checkS2", PR_S2}, {"flag0", PR_MARK}, {"flag1", PR_MARK},
    {"flag2", PR_MARK}, {"deliver", PR_DELIVER}, {"quarantine", PR_QUARANTINE}, {"keep", PR_KEEP},
    {"record", PR_RECORD}, {NULL, 0}};

static const char *const *prim_names(void) {
    static const char *names[32];
    if (!names[0])
        for (int i = 0; PRIMS[i].name; i++) names[i] = PRIMS[i].name;
    return names;
}

enum { S_MODE0, S_MODE1, S_MODE2, S_SPECMODE0, S_SPECMODE1, S_SPECMODE2, S_DECODED, S_STORABLE, S_DONE, S_TAINT, S_FLAGGED,
       S_P0, S_S0, S_P1, S_S1, S_P2, S_S2, S_ERR, S_N };
static const char *SNAMES[S_N] = {"MODE0", "MODE1", "MODE2", "SPECMODE0", "SPECMODE1", "SPECMODE2", "DECODED", "STORABLE",
                                  "DONE", "TAINT", "FLAGGED", "P0", "S0", "P1", "S1", "P2", "S2", "ERR"};

#define MAXX 16              /* transfers held at once, at most */
#define LOGCAP 1024          /* actions kept per transfer for its decision log and self-audit */
#define EVCAP 64             /* actions of one event */
#define CLOSED 1024          /* transfers remembered as decided, and as refused */
#define RECMAX 70000         /* a PDU is at most 65,535 octets of data and its header */
#define HOLDMAX (128u << 20) /* hold_bytes, at most: twice the largest file */

typedef struct { uint8_t act[LOGCAP]; int64_t taint[LOGCAP]; int n; } xlog;
typedef struct {
    int64_t size, missing;
    int complete, cksum_type, cksum_ok, content_ok, known, size_ok, md5_ok;
} file_facts;

struct cgate {
    arena a;                     /* everything the gate holds, the gate itself included */
    const cgate_config *cfg;
    package *pkg;
    const ba_sem *gs, *sem;
    interp *in;
    int sv[S_N], prim_of[64];
    int64_t st[BA_MAXSTATE];
    checker ck;
    ba_trace tr, audit_tr;
    tier_verdict v[3];
    int pending;
    int act_pdu, act_meta, act_seg, act_eof, act_file;
    cgate_result *res;
    char out_dir[512], err[256];
    cxfer *x[MAXX];
    xlog *log[MAXX];
    int file_of[MAXX];           /* index in res->files, or -1 */
    double last[MAXX];           /* when the transfer's last PDU came, for cgate_tick */
    uint64_t closed_src[CLOSED], closed_seq[CLOSED], closed_size[CLOSED];
    uint32_t closed_cksum[CLOSED], closed_names[CLOSED];
    int closed_type[CLOSED], closed_eof[CLOSED];
    int closed_repeats[CLOSED];  /* Metadata, EOF and Finished PDUs seen for the transfer after its end */
    uint8_t closed_passed[CLOSED];  /* with a sink: the transfer was delivered and its PDUs handed on */
    uint64_t refused_src[CLOSED], refused_seq[CLOSED];
    int nrefused, refused_next;
    int nclosed, closed_next;
    int64_t next_id;
    /* the current event */
    const uint8_t *dg;
    size_t dgn;
    cf_pdu p;
    int decoded, late, no_room, cur, closing, decision, at_close;
    int late_passed;             /* for a late PDU: its transfer was delivered and handed on */
    int repeats;                 /* for a Metadata, EOF or Finished of a decided transfer: how many came after its end, this one included */
    int64_t trailing, record_no;
    const char *malformed_why;
    cx_step step;
    file_facts ff;
    sgate_config content_cfg;    /* the packet check's settings: the built-in ones, or content_config */
    const passplan *plan;        /* with a pass plan: each file's packet settings and annotation */
    uint8_t ev_act[EVCAP];
    int64_t ev_taint[EVCAP];
    int ev_n, ev_flagged, records;
    int64_t event_no;
    double t0, now;              /* when the gate opened; when the current record came */
    uint8_t *buf;                /* one record read from a capture */
    /* with a sink: each slot's PDUs, held until its file is decided, as records of a
       4-octet length and the PDU (the capture format) */
    arena ha;                    /* the holds: reserved only when a sink is set */
    cgate_forward fwd;
    void *fwd_ctx;
    size_t hold_bytes;
    uint8_t *hold[MAXX];
    size_t held[MAXX];
    int over[MAXX];              /* the transfer's PDUs passed hold_bytes: the gate does not hold it */
    int t0_flag;                 /* this event's PDU was flagged at T0, or is malformed */
    int closed;                  /* cgate_close has run: the gate takes nothing more */
    int failed;                  /* an event the process could not finish: the gate judges nothing more */
};

#define LINE (1 << 16)
static char line[LINE];
#define JW(w) jw w = {line, LINE, 0, 0, 0}

static void out_line(cgate *g, const char *rel, jw *w) {
    char p[800];
    if (w->overflow || snprintf(p, sizeof p, "%s/%s", g->out_dir, rel) >= (int)sizeof p) return;
    plat_append(p, w->buf);
}

static int64_t s64(uint64_t v) { return v > (uint64_t)INT64_MAX ? INT64_MAX : (int64_t)v; }

/* the names of a transfer, as one number for comparison */
static uint32_t names_of(const char *src, const char *dst) { return crc32c(src, strlen(src)) ^ (crc32c(dst, strlen(dst)) * 31u); }

static int any_enforce(const cgate *g) { return g->pkg->t[0].mode || g->pkg->t[1].mode || g->pkg->t[2].mode; }

/* ---------------- observed behaviours ---------------- */
static ba_event *ev_new(cgate *g, int act) {
    if (g->tr.n >= g->tr.cap) return NULL;
    ba_event *e = &g->tr.e[g->tr.n++];
    e->act = (uint8_t)act;
    for (int i = 0; i < ba_nfields(g->sem, act); i++) e->f[i] = ba_field_default(g->sem, act, i);
    return e;
}

static void setf(cgate *g, ba_event *e, const char *name, int64_t v) {
    int i = ba_field(g->sem, e->act, name);
    if (i >= 0) e->f[i] = v;
}

static void trace_pdu(cgate *g) {
    const cf_pdu *p = &g->p;
    g->tr.n = 0;
    ba_event *e = ev_new(g, g->act_pdu);
    if (!e) return;
    setf(g, e, "VERSION", p->version); setf(g, e, "TYPE", p->type); setf(g, e, "DIRECTION", p->direction);
    setf(g, e, "MODE", p->mode); setf(g, e, "CRC_FLAG", p->crc_flag); setf(g, e, "LARGE", p->large);
    setf(g, e, "DATA_LEN", p->data_len); setf(g, e, "SRC", s64(p->src)); setf(g, e, "SEQ", s64(p->seq));
    setf(g, e, "DST", s64(p->dst)); setf(g, e, "DIRECTIVE", p->directive); setf(g, e, "BODY_OK", p->body_ok);
    setf(g, e, "LATE", g->late == 1); setf(g, e, "TRAILING", g->trailing); setf(g, e, "NOT_HELD", g->no_room);
    setf(g, e, "REPEATS", g->repeats);
    if (!p->body_ok) return;
    setf(g, e, "TLV_OK", p->tlv_ok); setf(g, e, "TLV_N", p->n_tlv); setf(g, e, "TLV_BAD", p->n_tlv_bad); setf(g, e, "FILESTORE_REQ", p->n_filestore);
    setf(g, e, "FAULT_OVERRIDE", p->n_fault_override); setf(g, e, "RESERVED_MSG", p->n_reserved_msg);
    setf(g, e, "NAK_OK", p->nak_ok);
    if (p->directive == CF_META) {
        setf(g, e, "DST_PARENT", p->dst_parent); setf(g, e, "DST_ABSOLUTE", p->dst_absolute); setf(g, e, "NAME_CTRL", p->name_ctrl);
    }
    if (p->type == 1) { setf(g, e, "OFF", s64(p->offset)); setf(g, e, "LEN", s64(p->len)); }
    if (p->directive == CF_EOF) { setf(g, e, "COND", p->cond); setf(g, e, "FILE_SIZE", s64(p->file_size)); }
    if (p->directive == CF_META) { setf(g, e, "CKSUM_TYPE", p->cksum_type); setf(g, e, "FILE_SIZE", s64(p->file_size)); }
}

static void trace_transfer(cgate *g) {
    cx_step w[CX_WIN];
    int n = cxfer_window(g->x[g->cur], w, g->cfg->window);
    g->tr.n = 0;
    for (int i = 0; i < n; i++) {
        const cx_step *s = &w[i];
        ba_event *e = ev_new(g, s->kind == CX_META ? g->act_meta : s->kind == CX_SEG ? g->act_seg : g->act_eof);
        if (!e) return;
        setf(g, e, "LAST", s->last); setf(g, e, "COVERED", s->covered); setf(g, e, "N_SEGS", s->n_segs);
        setf(g, e, "MAX_END", s->max_end); setf(g, e, "HDR_SAME", s->hdr_same);
        setf(g, e, "FAULTS_IGNORED", s->faults_ignored);
        if (s->kind == CX_SEG) {
            setf(g, e, "OFF", s->off); setf(g, e, "LEN", s->len); setf(g, e, "OVL", s->ovl);
            setf(g, e, "OVL_DIFF", s->ovl_diff); setf(g, e, "NEW", s->new_bytes); setf(g, e, "BEYOND", s->beyond);
            setf(g, e, "HAVE_META", s->have_meta); setf(g, e, "HAVE_EOF", s->have_eof);
        } else {
            setf(g, e, "FIRST", s->first); setf(g, e, "SAME", s->same); setf(g, e, "SIZE", s->size);
            setf(g, e, "CKSUM_TYPE", s->cksum_type); setf(g, e, "EOF_SIZE", s->eof_size);
            setf(g, e, "COND", s->cond); setf(g, e, "META_SIZE", s->meta_size);
        }
    }
}

static void trace_file(cgate *g) {
    const file_facts *f = &g->ff;
    const cxfer *x = g->x[g->cur];
    g->tr.n = 0;
    ba_event *e = ev_new(g, g->act_file);
    if (!e) return;
    setf(g, e, "SIZE", f->size); setf(g, e, "COMPLETE", f->complete); setf(g, e, "MISSING", f->missing);
    setf(g, e, "HAVE_META", x->have_meta); setf(g, e, "HAVE_EOF", x->have_eof); setf(g, e, "CKSUM_TYPE", f->cksum_type);
    setf(g, e, "CKSUM_OK", f->cksum_ok); setf(g, e, "DIFF_BYTES", (int64_t)x->diff_bytes);
    setf(g, e, "CONTENT_OK", f->content_ok); setf(g, e, "KNOWN", f->known); setf(g, e, "SIZE_OK", f->size_ok);
    setf(g, e, "MD5_OK", f->md5_ok);
}

/* ---------------- the file ---------------- */
/* a name usable as a file name: the last path component, no hidden or control names */
static void safe_name(const cxfer *x, char *out, size_t cap) {
    const char *n = x->dst_name, *s = strrchr(n, '/');
    if (s) n = s + 1;
    int ok = n[0] && n[0] != '.' && strlen(n) < 100;
    for (const char *c = n; *c; c++) ok = ok && *c != '\\' && (unsigned char)*c >= 0x20 && (unsigned char)*c < 0x7F;
    if (ok) snprintf(out, cap, "%s", n);
    else snprintf(out, cap, "transfer_%llu_%llu", (unsigned long long)x->src, (unsigned long long)x->seq);
}

static void file_facts_of(cgate *g, file_facts *f) {
    const cxfer *x = g->x[g->cur];
    memset(f, 0, sizeof *f);
    f->size = cxfer_size(x);
    f->complete = cxfer_complete(x);
    f->missing = cxfer_missing(x);
    f->cksum_type = cxfer_cksum_type(x);
    f->cksum_ok = f->content_ok = f->known = f->size_ok = f->md5_ok = -1;
    if (!f->complete) return;
    const uint8_t *file = cxfer_file(x);
    size_t n = (size_t)f->size;
    if (f->cksum_type == 0) f->cksum_ok = cf_modular(file, n) == x->eof_cksum;
    else if (f->cksum_type == 2) f->cksum_ok = crc32c(file, n) == x->eof_cksum;   /* CRC32C, as ION names type 2 */
    /* other types: not verified (-1) */
    char name[128];
    safe_name(x, name, sizeof name);
    if (g->pkg->catalogue) {
        const cat_entry *ce = catalogue_find(g->pkg->catalogue, name);
        f->known = ce != NULL;
        if (ce) {
            char hex[33];
            md5_hex(file, n, hex);
            f->size_ok = ce->size == f->size;
            f->md5_ok = !strcmp(hex, ce->md5);
        }
    }
    const sgate_config *pc = &g->content_cfg;
    const char *annot = g->cfg->content_annot[0] ? g->cfg->content_annot : NULL;
    sgate_config planned;
    /* a pass plan names each file's packet check; a file it lists without settings is not
       packets. A file it does not list, or of another size, is no file of the pass: rejected,
       or a sender could rename a packet file to skip its check. */
    if (g->plan) {
        pc = passplan_content(g->plan, name, &planned, &annot) ? &planned : NULL;
        if (!passplan_listed(g->plan, name, f->size)) { f->content_ok = 0; pc = NULL; }
    }
    if (g->cfg->content_package[0] && pc) {      /* the packets inside: the stream gate on the reassembled file */
        char dir[700], path[800], w[256];
        sgate_result sr;
        snprintf(dir, sizeof dir, "%s/content/%lld", g->out_dir, (long long)x->id);
        plat_mkdir_p(dir);
        snprintf(path, sizeof path, "%s/file.dat", dir);
        f->content_ok = 0;
        /* the stream gate is given the file's own name, so its catalogue can find it */
        if (plat_write(path, file, n) == 0 &&
            sgate_run(pc, g->cfg->content_package, path, annot, name, dir, &sr, w, sizeof w) == 0)
            f->content_ok = sr.nrules == 0 && !sr.audit_violation && !sr.audit_error;
        remove(path);
    }
}

/* ---------------- verdicts and logs ---------------- */
static void count_reasons(cgate *g, const tier_verdict *v) {
    cgate_result *r = g->res;
    for (int i = 0; i < v->nreasons; i++) {
        int k = 0;
        while (k < r->nrules && strcmp(r->rules[k], v->r[i].rule)) k++;
        if (k == r->nrules) {
            if (r->nrules >= CG_RULES) continue;
            snprintf(r->rules[r->nrules++], sizeof r->rules[0], "%s", v->r[i].rule);
        }
        r->hits[k]++;
    }
}

static void write_verdict(cgate *g, int tier) {
    const tier_verdict *v = &g->v[tier];
    if (tier != 2) {          /* a file's verdict is always written; PDUs only when flagged, up to max_records */
        if (v->verdict != V_FLAG && v->verdict != V_ERROR && v->verdict != V_MALFORMED) return;
        if (g->records >= g->cfg->max_records) return;
        g->records++;
    }
    JW(w);
    jw_obj(&w);
    jw_key(&w, "tier"); jw_int(&w, tier);
    jw_key(&w, "what"); jw_str(&w, v->verdict == V_MALFORMED ? "octets" : tier == 2 ? "file" : tier == 1 ? "transfer" : "pdu");
    jw_key(&w, "record"); jw_int(&w, g->record_no);
    if (g->cur >= 0) {
        const cxfer *x = g->x[g->cur];
        jw_key(&w, "transfer"); jw_int(&w, x->id);
        jw_key(&w, "source"); jw_int(&w, (int64_t)x->src);
        jw_key(&w, "seq"); jw_int(&w, (int64_t)x->seq);
        if (tier == 2 || v->verdict == V_FLAG) { jw_key(&w, "transfer_tainted"); jw_bool(&w, g->st[g->sv[S_TAINT]] > 0); }
    }
    if (g->malformed_why) { jw_key(&w, "malformed"); jw_str(&w, g->malformed_why); }
    if (tier == 1 && g->step.kind == CX_SEG) {
        jw_key(&w, "offset"); jw_int(&w, g->step.off);
        jw_key(&w, "differs"); jw_int(&w, g->step.ovl_diff);
    }
    if (tier == 2) {
        jw_key(&w, "size"); jw_int(&w, g->ff.size);
        jw_key(&w, "missing"); jw_int(&w, g->ff.missing);
        jw_key(&w, "checksum_ok"); jw_int(&w, g->ff.cksum_ok);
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

static void audit_line(cgate *g, const char *key, const char *what) {
    JW(w);
    jw_obj(&w);
    jw_key(&w, key); jw_str(&w, what);
    jw_key(&w, "event"); jw_int(&w, g->event_no);
    jw_end_obj(&w);
    out_line(g, "gate/audit.jsonl", &w);
}

static void log_to_trace(cgate *g, const uint8_t *act, const int64_t *taint, int n, int64_t id, ba_trace *t) {
    t->n = 0;
    for (int i = 0; i < n && t->n < t->cap; i++) {
        ba_event *e = &t->e[t->n++];
        memset(e, 0, sizeof *e);
        e->act = act[i];
        int fs = ba_field(g->gs, e->act, "TRANSFER"), fu = ba_field(g->gs, e->act, "UNIT"), ft = ba_field(g->gs, e->act, "TAINTED");
        if (fs >= 0) e->f[fs] = id;
        if (fu >= 0) e->f[fu] = id;
        if (ft >= 0) e->f[ft] = taint[i];
    }
}

/* the self-audit patterns over a transfer's kept log, when it is decided. A pattern that
 * cannot be checked is an audit error, not a pass. */
static void audit(cgate *g, int slot) {
    const xlog *l = g->log[slot];
    if (!g->pkg->audit) return;
    int n = l->n < g->audit_tr.cap ? l->n : g->audit_tr.cap;
    log_to_trace(g, l->act + (l->n - n), l->taint + (l->n - n), n, g->x[slot]->id, &g->audit_tr);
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

static void record_file(cgate *g, int slot) {
    cgate_result *r = g->res;
    const cxfer *x = g->x[slot];
    r->closed++;
    if (g->decision == CG_DELIVER) r->delivered++;
    else if (g->decision == CG_QUARANTINE) r->quarantined++;
    else if (g->decision == CG_KEPT) r->kept++;
    if (g->ff.complete && g->decision != CG_DELIVER && g->decision != CG_QUARANTINE) r->undecided++;
    int k = g->file_of[slot];
    if (k < 0) return;
    cgate_file *f = &r->files[k];
    f->size = g->ff.size; f->missing = g->ff.missing; f->complete = g->ff.complete; f->cksum_type = g->ff.cksum_type;
    f->cksum_ok = g->ff.cksum_ok; f->content_ok = g->ff.content_ok; f->known = g->ff.known; f->size_ok = g->ff.size_ok;
    f->md5_ok = g->ff.md5_ok; f->diff_bytes = x->diff_bytes; f->tainted = x->taint > 0; f->decision = g->decision;
    safe_name(x, f->name, sizeof f->name);
}

/* after each event: its actions are checked against the process and, if the event was
 * flagged or decided the transfer, kept in the transfer's log (room for the deciding
 * event is reserved). A decided transfer is audited, recorded and closed. */
static void event_done(cgate *g) {
    int64_t id = g->cur >= 0 ? g->x[g->cur]->id : 0;
    log_to_trace(g, g->ev_act, g->ev_taint, g->ev_n, id, &g->audit_tr);
    int f = interp_follows(g->in, &g->audit_tr, g->cfg->budget);
    if (f == 0) {
        g->res->audit_violation = 1;
        audit_line(g, "audit_violation", "process_not_followed");
    } else if (f < 0 && !g->res->audit_error) {
        g->res->audit_error = 1;
        audit_line(g, "audit_error", "the process check ran out of budget");
    }
    if (g->cur < 0) return;
    int deciding = g->closing || g->at_close || g->st[g->sv[S_DONE]] != 0;
    if (g->ev_flagged || deciding) {
        xlog *l = g->log[g->cur];
        int room = (deciding ? LOGCAP : LOGCAP - EVCAP) - l->n;
        if (g->ev_n > room) g->res->log_dropped += g->ev_n;
        else {
            static char eq[1 << 14];
            char name[64], p[800];
            snprintf(name, sizeof name, "transfer_%lld_event_%lld", (long long)id, (long long)g->event_no);
            if (ba_write_eq(eq, sizeof eq, name, &g->audit_tr, g->gs) > 0) {
                snprintf(p, sizeof p, "%s/gate/decisions.ba", g->out_dir);
                plat_append(p, eq);
            }
            for (int i = 0; i < g->ev_n; i++) {
                l->act[l->n] = g->ev_act[i];
                l->taint[l->n++] = g->ev_taint[i];
            }
        }
    }
    if (!g->closing) return;
    audit(g, g->cur);
    record_file(g, g->cur);
    cxfer *x = g->x[g->cur];
    g->closed_src[g->closed_next] = x->src;
    g->closed_seq[g->closed_next] = x->seq;
    g->closed_size[g->closed_next] = (uint64_t)cxfer_size(x);
    g->closed_cksum[g->closed_next] = x->eof_cksum;
    g->closed_eof[g->closed_next] = x->have_eof;
    g->closed_type[g->closed_next] = cxfer_cksum_type(x);
    g->closed_names[g->closed_next] = names_of(x->src_name, x->dst_name);
    g->closed_repeats[g->closed_next] = 0;
    g->closed_passed[g->closed_next] = g->fwd && g->decision == CG_DELIVER && !g->over[g->cur];
    g->closed_next = (g->closed_next + 1) % CLOSED;
    if (g->nclosed < CLOSED) g->nclosed++;
    x->used = 0;
}

/* ---------------- holding and forwarding ---------------- */
static size_t be32(const uint8_t *b) { return (size_t)b[0] << 24 | (size_t)b[1] << 16 | (size_t)b[2] << 8 | b[3]; }

/* a PDU of an open transfer that would take its held octets past hold_bytes: the transfer
 * is one the gate could not hold, from this PDU on. Its PDUs carry NOT_HELD
 * (transfer_not_held) and none of them is handed on. Every PDU of the transfer counts, the
 * directives that are no part of the file too: they go out with it. */
static void hold_check(cgate *g) {
    int i = g->cur;
    if (!g->fwd || i < 0) return;
    if (!g->over[i] && g->held[i] + 4 + g->dgn > g->hold_bytes) {
        g->over[i] = 1;
        g->held[i] = 0;
        g->res->hold_overflows++;
    }
    if (g->over[i]) g->no_room = 1;
}

/* a PDU of an open transfer, kept as it was received until the transfer is decided */
static void hold_pdu(cgate *g) {
    int i = g->cur;
    if (!g->fwd || g->over[i]) return;
    if (g->held[i] + 4 + g->dgn > g->hold_bytes) {    /* hold_check has seen to it; if not, fail closed */
        g->over[i] = 1;
        g->held[i] = 0;
        g->res->hold_overflows++;
        return;
    }
    uint8_t *r = g->hold[i] + g->held[i];
    r[0] = (uint8_t)(g->dgn >> 24); r[1] = (uint8_t)(g->dgn >> 16); r[2] = (uint8_t)(g->dgn >> 8); r[3] = (uint8_t)g->dgn;
    memcpy(r + 4, g->dg, g->dgn);
    g->held[i] += 4 + g->dgn;
    g->res->held_pdus++;
}

/* a delivered transfer: its PDUs, in the order they came; then the hold is empty */
static void forward_held(cgate *g, int i) {
    for (size_t at = 0; g->fwd && !g->over[i] && at + 4 <= g->held[i];) {
        size_t n = be32(g->hold[i] + at);
        g->fwd(g->fwd_ctx, g->hold[i] + at + 4, n);
        g->res->forwarded_pdus++;
        at += 4 + n;
    }
    g->held[i] = 0;
}

/* a PDU checked at T0 only, unless T0 flagged it in enforce mode: one of an open transfer
 * (an acknowledgement, a Prompt, ...) is held and goes out with the transfer; one after a
 * decision goes out only when that transfer was delivered; any other (of no transfer the
 * gate holds) goes out at once. With any tier in enforce mode, only a PDU that decoded whole
 * passes: a malformed record, and a PDU whose body does not decode (a File Data, Metadata or
 * EOF that could not be stored), are ones no tier in enforce mode judged. So are a PDU of a
 * transfer refused a slot and file content after a delivery, which T1 and T2 never saw.
 * Every tier in measure mode: all of them pass. */
static void pass_t0(cgate *g) {
    if (!g->fwd || !g->dg) return;
    if (g->t0_flag && g->pkg->t[0].mode == MODE_ENFORCE) return;
    if ((!g->decoded || !g->p.body_ok) && any_enforce(g)) return;
    if (g->cur >= 0) { hold_pdu(g); return; }
    if (g->late && !g->late_passed) return;
    if ((g->no_room || g->late == 1) && any_enforce(g)) return;
    g->fwd(g->fwd_ctx, g->dg, g->dgn);
    g->res->forwarded_pdus++;
}

/* ---------------- primitives ---------------- */
static int check(cgate *g, int tier, int kind) {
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

static int find(const cgate *g, uint64_t src, uint64_t seq) {
    for (int i = 0; i < g->cfg->max_xfers; i++)
        if (g->x[i]->used && g->x[i]->src == src && g->x[i]->seq == seq) return i;
    return -1;
}

/* the transfer a decoded PDU belongs to: an open one, a new one for a PDU that can start
 * a file, or none (late: already decided; no_room: every slot is in use) */
static void select_transfer(cgate *g) {
    const cf_pdu *p = &g->p;
    g->cur = find(g, p->src, p->seq);
    if (g->cur >= 0) return;
    for (int i = 0; i < g->nclosed; i++)
        if (g->closed_src[i] == p->src && g->closed_seq[i] == p->seq) {
            g->late_passed = g->closed_passed[i];
            /* decided already. Acknowledgements and other directives that carry no part of
               the file are ordinary here (in acknowledged mode they follow the EOF). A Metadata
               or EOF that repeats the one the decision was made on is an ordinary duplicate.
               Anything else that carries file content can no longer be compared. */
            if ((p->directive == CF_META || p->directive == CF_EOF || p->directive == CF_FIN) && g->closed_repeats[i] < INT_MAX)
                g->repeats = ++g->closed_repeats[i];
            if (p->type != 1 && p->directive != CF_META && p->directive != CF_EOF) { g->late = 2; return; }
            int repeat = p->body_ok && ((p->directive == CF_META && p->file_size == g->closed_size[i] && p->cksum_type == g->closed_type[i] &&
                                         names_of(p->src_name, p->dst_name) == g->closed_names[i]) ||
                                        (p->directive == CF_EOF && g->closed_eof[i] && p->cond == 0 && p->file_size == g->closed_size[i] &&
                                         p->checksum == g->closed_cksum[i]));
            g->late = repeat ? 2 : 1;
            return;
        }
    for (int i = 0; i < g->nrefused; i++)       /* refused once: never opened later */
        if (g->refused_src[i] == p->src && g->refused_seq[i] == p->seq) { g->no_room = 1; g->res->no_room++; return; }
    if (p->type != 1 && p->directive != CF_META && p->directive != CF_EOF) return;
    for (int i = 0; i < g->cfg->max_xfers; i++)
        if (!g->x[i]->used) {
            cxfer_reset(g->x[i], p->src, p->seq, p->dst, ++g->next_id);
            g->log[i]->n = 0;
            g->file_of[i] = -1;
            g->held[i] = 0;
            g->over[i] = 0;
            if (g->res->nfiles < CG_FILES) {
                cgate_file *f = &g->res->files[g->res->nfiles];
                memset(f, 0, sizeof *f);
                f->id = g->next_id; f->src = p->src; f->seq = p->seq;
                f->cksum_type = f->cksum_ok = f->content_ok = f->known = f->size_ok = f->md5_ok = -1;
                g->file_of[i] = g->res->nfiles++;
            }
            g->res->nfiles_total++;
            g->cur = i;
            return;
        }
    g->no_room = 1;
    g->res->no_room++;
    g->res->refused++;
    g->refused_src[g->refused_next] = p->src;
    g->refused_seq[g->refused_next] = p->seq;
    g->refused_next = (g->refused_next + 1) % CLOSED;
    if (g->nrefused < CLOSED) g->nrefused++;
}

static void close_with(cgate *g, int decision, const char *sub) {
    cxfer *x = g->x[g->cur];
    g->closing = 1;
    g->decision = decision;
    if (!sub) return;                     /* kept: the file stays where it is */
    char name[128], dir[700], path[900];
    safe_name(x, name, sizeof name);
    snprintf(dir, sizeof dir, "%s/%s", g->out_dir, sub);
    plat_mkdir_p(dir);
    if (decision == CG_QUARANTINE) snprintf(path, sizeof path, "%s/%lld_%s", dir, (long long)x->id, name);
    else snprintf(path, sizeof path, "%s/%s", dir, name);
    /* never overwrite a file already there: the same name again gets .1, .2, ... */
    for (int k = 1; plat_exists(path) && k < 1000; k++)
        if (decision == CG_QUARANTINE) snprintf(path, sizeof path, "%s/%lld_%s.%d", dir, (long long)x->id, name, k);
        else snprintf(path, sizeof path, "%s/%s.%d", dir, name, k);
    uint64_t n = (uint64_t)cxfer_size(x);
    if (n > x->max_end) n = x->max_end;   /* nothing beyond the last octet that arrived */
    if (n > x->cap) n = x->cap;
    if (plat_exists(path) || plat_write(path, cxfer_file(x), (size_t)n)) {
        g->res->write_errors++;
        g->decision = CG_NONE;            /* not written: neither delivered nor kept back */
    }
}

static int run_prim(void *ctx, int act) {
    cgate *g = ctx;
    int64_t *st = g->st;
    switch (g->prim_of[act]) {
    case PR_RECV:
        g->cur = -1;
        g->late = g->no_room = g->repeats = g->late_passed = 0;
        if (g->decoded) select_transfer(g);
        if (g->cur >= 0) g->last[g->cur] = g->now;
        st[g->sv[S_DECODED]] = g->decoded;
        st[g->sv[S_TAINT]] = g->cur >= 0 ? g->x[g->cur]->taint : 0;
        break;
    case PR_CLOSE:
        st[g->sv[S_TAINT]] = g->x[g->cur]->taint;
        file_facts_of(g, &g->ff);
        trace_file(g);
        break;
    case PR_MALFORMED:
        memset(&g->v[0], 0, sizeof g->v[0]);
        g->v[0].verdict = V_MALFORMED;
        g->pending = 1;
        g->t0_flag = 1;
        g->res->malformed++;
        g->res->flagged[0]++;
        break;
    case PR_FEATURES: {
        const cf_pdu *p = &g->p;
        int storable = g->cur >= 0 && p->body_ok && (p->type == 1 || p->directive == CF_META || p->directive == CF_EOF);
        hold_check(g);                   /* before the trace: NOT_HELD is one of its fields */
        trace_pdu(g);
        st[g->sv[S_STORABLE]] = storable;
        if (g->late == 1) g->res->late++;
        break;
    }
    case PR_STORE: {
        cxfer *x = g->x[g->cur];
        if (g->p.type == 1) cxfer_seg(x, &g->p, &g->step);
        else if (g->p.directive == CF_META) cxfer_meta(x, &g->p, &g->step);
        else cxfer_eof(x, &g->p, &g->step);
        hold_pdu(g);
        trace_transfer(g);
        st[g->sv[S_DONE]] = cxfer_complete(x);
        break;
    }
    case PR_FILE:
        file_facts_of(g, &g->ff);
        trace_file(g);
        break;
    case PR_P0: st[g->sv[S_P0]] = check(g, 0, BA_PATTERN); break;
    case PR_S0: st[g->sv[S_S0]] = check(g, 0, BA_SPEC); break;
    case PR_P1: st[g->sv[S_P1]] = check(g, 1, BA_PATTERN); break;
    case PR_S1: st[g->sv[S_S1]] = check(g, 1, BA_SPEC); break;
    case PR_P2: st[g->sv[S_P2]] = check(g, 2, BA_PATTERN); break;
    case PR_S2: st[g->sv[S_S2]] = check(g, 2, BA_SPEC); break;
    case PR_MARK: {
        int tier = g->gs->act[act].name[4] - '0';
        g->ev_flagged = 1;
        if (tier >= 0 && tier < 3) g->res->flagged[tier]++;
        if (tier == 0) g->t0_flag = 1;
        if (g->cur >= 0) g->x[g->cur]->taint = st[g->sv[S_TAINT]];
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
            write_verdict(g, t);
        }
        if (g->pending == 1 && g->cur < 0 && g->v[0].verdict != V_MALFORMED) g->res->stray++;
        if (g->pending == 1) pass_t0(g);         /* only T0 was checked: stray or malformed */
        g->pending = 0;
        break;
    case PR_DELIVER:
        close_with(g, CG_DELIVER, "inbox");
        if (g->decision == CG_DELIVER) forward_held(g, g->cur);   /* written: the file passes */
        g->held[g->cur] = 0;
        break;
    case PR_QUARANTINE: close_with(g, CG_QUARANTINE, "quarantine"); g->held[g->cur] = 0; break;
    case PR_KEEP: close_with(g, CG_KEPT, NULL); g->held[g->cur] = 0; break;
    default: break;
    }
    if (g->ev_n < EVCAP) {
        g->ev_act[g->ev_n] = (uint8_t)act;
        g->ev_taint[g->ev_n++] = st[g->sv[S_TAINT]];
    }
    return 0;
}

static int fire(cgate *g, const char *event) {
    int ev = ba_act(g->gs, event);
    if (ev < 0) { snprintf(g->err, sizeof g->err, "cgate.sem has no event %s", event); return -1; }
    g->ev_n = g->ev_flagged = g->closing = g->pending = g->t0_flag = 0;
    g->decision = CG_NONE;
    g->event_no++;
    /* the process stopped part way: its state can no longer be trusted, and a later event
       could run a decision for a transfer it never judged. Nothing more is judged or handed on. */
    if (interp_event(g->in, g->st, ev, run_prim, g, g->err, sizeof g->err)) {
        g->failed = 1;
        return -1;
    }
    event_done(g);
    return 0;
}

/* ---------------- configuration ---------------- */
void cgate_config_default(cgate_config *c) {
    memset(c, 0, sizeof *c);
    c->window = CX_WIN;
    c->max_records = 200;
    c->max_xfers = 4;
    c->max_file = 4u << 20;
    c->max_segment = 65535;
    c->stack_bytes = 8192;
    c->budget = 1000000;
    c->idle_close_s = 10;
    c->hold_bytes = c->max_file + c->max_file / 8 + 65536;   /* the file, the PDU headers around it, and slack */
    c->expect_src = c->expect_dst = c->require_checksum = -1;
    c->max_repeats = 3;
    c->max_options = 4;
}

/* a policy value the gate cannot use is an error, never the default: a switch read as its
 * default would leave a check off that the operator set on */
int cgate_config_policy(const jval *p, cgate_config *c, const char *where, char *why, size_t wl) {
    static const struct { const char *key; size_t at; int64_t lo, hi; } POL[] = {
        {"expect_src", offsetof(cgate_config, expect_src), -1, INT64_MAX},
        {"expect_dst", offsetof(cgate_config, expect_dst), -1, INT64_MAX},
        {"allow_null_checksum", offsetof(cgate_config, allow_null_checksum), 0, 1},
        {"require_checksum", offsetof(cgate_config, require_checksum), -1, 15},
        {"allow_absolute_destination", offsetof(cgate_config, allow_absolute_destination), 0, 1},
        {"allow_filestore_requests", offsetof(cgate_config, allow_filestore_requests), 0, 1},
        {"allow_fault_override", offsetof(cgate_config, allow_fault_override), 0, 1},
        {"allow_proxy_operations", offsetof(cgate_config, allow_proxy_operations), 0, 1},
        {"class1_only", offsetof(cgate_config, class1_only), 0, 1},
        {"max_repeats", offsetof(cgate_config, max_repeats), 0, INT32_MAX},
        {"max_options", offsetof(cgate_config, max_options), 0, INT32_MAX}};
    for (size_t i = 0; i < sizeof POL / sizeof POL[0]; i++) {
        const jval *x = json_get(p, POL[i].key);
        if (!x) continue;
        if (x->type != J_NUM || !x->is_int || x->i < POL[i].lo || x->i > POL[i].hi) {
            snprintf(why, wl, "%s: policy %s must be a whole number from %lld to %lld", where, POL[i].key,
                     (long long)POL[i].lo, (long long)POL[i].hi);
            return -1;
        }
        *(int64_t *)((char *)c + POL[i].at) = x->i;
    }
    return 0;
}

int cgate_config_load(const char *path, cgate_config *c, char *why, size_t wl) {
    static uint8_t b[1 << 14];
    size_t n = 0;
    char err[128];
    arena a;
    cgate_config_default(c);
    if (plat_read_file(path, b, sizeof b, &n)) { snprintf(why, wl, "cannot read %s", path); return -1; }
    if (arena_init(&a, 1 << 18)) { snprintf(why, wl, "out of memory"); return -1; }
    const jval *v = json_parse(&a, (const char *)b, n, err, sizeof err);
    if (!v) { snprintf(why, wl, "%s: %s", path, err); arena_free(&a); return -1; }
    const jval *l = json_get(v, "limits"), *p = json_get(v, "policy");
    c->window = (int)json_int(json_get(l, "window"), c->window);
    c->max_records = (int)json_int(json_get(l, "max_records"), c->max_records);
    c->max_xfers = (int)json_int(json_get(l, "max_transfers"), c->max_xfers);
    c->max_file = (size_t)json_int(json_get(l, "max_file"), (int64_t)c->max_file);
    c->max_segment = (size_t)json_int(json_get(l, "max_segment"), (int64_t)c->max_segment);
    c->stack_bytes = (size_t)json_int(json_get(l, "stack_bytes"), (int64_t)c->stack_bytes);
    c->budget = (uint64_t)json_int(json_get(l, "budget"), (int64_t)c->budget);
    c->idle_close_s = json_num(json_get(l, "idle_close_s"), c->idle_close_s);
    c->hold_bytes = (size_t)json_int(json_get(l, "hold_bytes"), (int64_t)(c->max_file + c->max_file / 8 + 65536));
    if (cgate_config_policy(p, c, path, why, wl)) { arena_free(&a); return -1; }
    snprintf(c->content_package, sizeof c->content_package, "%s", json_str(json_get(v, "content_package"), ""));
    arena_free(&a);
    return 0;
}

int cgate_exit_code(const cgate_result *r) {
    if (r->audit_violation || r->audit_error || r->refused || r->hold_overflows || r->undecided || r->write_errors) return 1;
    return r->quarantined ? 3 : 0;
}

/* ---------------- the run ---------------- */
static int write_summary(cgate *g, const char *capture) {
    const cgate_result *r = g->res;
    static const char *dn[] = {"none", "deliver", "quarantine", "kept"};
    JW(w);
    jw_obj(&w);
    jw_key(&w, "capture"); jw_str(&w, capture);
    jw_key(&w, "package"); jw_int(&w, r->version);
    jw_key(&w, "mode"); jw_str(&w, any_enforce(g) ? "enforce" : "measure");
    jw_key(&w, "pdus"); jw_int(&w, r->pdus);
    jw_key(&w, "malformed"); jw_int(&w, r->malformed);
    jw_key(&w, "stray"); jw_int(&w, r->stray);
    jw_key(&w, "late"); jw_int(&w, r->late);
    jw_key(&w, "no_room"); jw_int(&w, r->no_room);
    jw_key(&w, "transfers_refused"); jw_int(&w, r->refused);
    jw_key(&w, "transfers"); jw_int(&w, r->nfiles_total);
    jw_key(&w, "transfers_listed"); jw_int(&w, r->nfiles);
    jw_key(&w, "complete_but_undecided"); jw_int(&w, r->undecided);
    jw_key(&w, "write_errors"); jw_int(&w, r->write_errors);
    jw_key(&w, "delivered"); jw_int(&w, r->delivered);
    jw_key(&w, "quarantined"); jw_int(&w, r->quarantined);
    jw_key(&w, "kept"); jw_int(&w, r->kept);
    jw_key(&w, "held_pdus"); jw_int(&w, r->held_pdus);
    jw_key(&w, "forwarded_pdus"); jw_int(&w, r->forwarded_pdus);
    jw_key(&w, "hold_overflows"); jw_int(&w, r->hold_overflows);
    if (g->fwd) { jw_key(&w, "egress_overflows"); jw_int(&w, r->egress_overflows); }   /* a gate in the path only */
    jw_key(&w, "flagged"); jw_arr(&w);
    for (int t = 0; t < 3; t++) jw_int(&w, r->flagged[t]);
    jw_end_arr(&w);
    jw_key(&w, "rules"); jw_obj(&w);
    for (int i = 0; i < r->nrules; i++) { jw_key(&w, r->rules[i]); jw_int(&w, r->hits[i]); }
    jw_end_obj(&w);
    jw_key(&w, "files"); jw_arr(&w);
    for (int i = 0; i < r->nfiles; i++) {
        const cgate_file *f = &r->files[i];
        jw_obj(&w);
        jw_key(&w, "transfer"); jw_int(&w, f->id);
        jw_key(&w, "name"); jw_str(&w, f->name);
        jw_key(&w, "decision"); jw_str(&w, dn[f->decision]);
        jw_key(&w, "size"); jw_int(&w, f->size);
        jw_key(&w, "complete"); jw_int(&w, f->complete);
        jw_key(&w, "missing"); jw_int(&w, f->missing);
        jw_key(&w, "checksum_type"); jw_int(&w, f->cksum_type);
        jw_key(&w, "checksum_ok"); jw_int(&w, f->cksum_ok);
        jw_key(&w, "octets_sent_in_two_versions"); jw_int(&w, (int64_t)f->diff_bytes);
        jw_key(&w, "content_ok"); jw_int(&w, f->content_ok);
        jw_key(&w, "known"); jw_int(&w, f->known);
        jw_key(&w, "size_ok"); jw_int(&w, f->size_ok);
        jw_key(&w, "md5_ok"); jw_int(&w, f->md5_ok);
        jw_key(&w, "tainted"); jw_int(&w, f->tainted);
        jw_end_obj(&w);
    }
    jw_end_arr(&w);
    jw_key(&w, "audit_violation"); jw_int(&w, r->audit_violation);
    jw_key(&w, "audit_error"); jw_int(&w, r->audit_error);
    jw_key(&w, "decision_log_dropped"); jw_int(&w, r->log_dropped);
    jw_key(&w, "errors"); jw_int(&w, r->errors);
    jw_key(&w, "seconds"); jw_num(&w, r->seconds, 3);
    jw_end_obj(&w);
    /* the whole file each time, under another name first: a reader never sees half of it */
    char p[800], tmp[820];
    if (w.overflow || w.len + 1 >= LINE || snprintf(p, sizeof p, "%s/gate/summary.json", g->out_dir) >= (int)sizeof p) return -1;
    snprintf(tmp, sizeof tmp, "%s.part", p);
    line[w.len] = '\n';
    int rc = plat_write(tmp, line, w.len + 1) || plat_rename(tmp, p) ? -1 : 0;
    line[w.len] = 0;
    return rc;
}

cgate *cgate_open(const cgate_config *cfg, const char *package_path, const char *out_dir, cgate_result *res, char *why,
                  size_t wl) {
    arena a;
    memset(res, 0, sizeof *res);
    if (cfg->window < 2 || cfg->window > CX_WIN || cfg->max_records < 0 || cfg->max_xfers < 1 || cfg->max_xfers > MAXX ||
        cfg->max_file < 1 || cfg->max_file > (64u << 20) || cfg->hold_bytes > HOLDMAX) {
        snprintf(why, wl,
                 "configuration: window 2..%d, max_records 0 or more, max_transfers 1..%d, max_file 1 octet to 64 MiB, "
                 "hold_bytes at most 128 MiB",
                 CX_WIN, MAXX);
        return NULL;
    }
    if (!(cfg->idle_close_s > 0)) { snprintf(why, wl, "configuration: idle_close_s must be more than 0 seconds"); return NULL; }
    if (!cfg->content_package[0] && (cfg->content_config[0] || cfg->content_annot[0])) {
        snprintf(why, wl, "the packet check's settings and annotation need a content package");
        return NULL;
    }
    if (arena_init(&a, (size_t)cfg->max_xfers * 2 * cfg->max_file + (64u << 20))) { snprintf(why, wl, "out of memory"); return NULL; }
    cgate *g = arena_alloc(&a, sizeof *g);
    if (!g) { snprintf(why, wl, "out of memory"); arena_free(&a); return NULL; }
    g->a = a;                             /* from here on only g->a */
    package *pkg = arena_alloc(&g->a, sizeof *pkg);
    g->buf = arena_alloc(&g->a, RECMAX);
    if (!pkg || !g->buf) { snprintf(why, wl, "out of memory"); goto out; }
    g->t0 = plat_wall();
    if (package_load(&g->a, package_path, g->t0, NULL, pkg, why, wl)) goto out;
    g->cfg = cfg;
    /* the packet check's inputs are checked once, before the first PDU: a file that cannot be
       used is an error, as for annexa-node s1 */
    sgate_config_default(&g->content_cfg);
    if (cfg->content_config[0]) {
        char w[200];
        if (sgate_config_load(cfg->content_config, &g->content_cfg, why, wl)) goto out;
        if (sgate_config_check(&g->content_cfg, w, sizeof w)) {    /* else every file would be refused, without a reason */
            snprintf(why, wl, "%s: %s", cfg->content_config, w);
            goto out;
        }
    }
    if (cfg->content_annot[0]) {          /* there and readable: a folder or a file nobody may read is no annotation */
        uint8_t one;
        size_t got = 0;
        if (plat_file_size(cfg->content_annot) < 0 || plat_read_chunk(cfg->content_annot, 0, &one, 1, &got)) {
            snprintf(why, wl, "cannot read %s", cfg->content_annot);
            goto out;
        }
    }
    g->pkg = pkg;
    g->gs = pkg->gsem;
    g->sem = pkg->sem;
    g->res = res;
    g->cur = -1;
    res->version = pkg->version;
    snprintf(g->out_dir, sizeof g->out_dir, "%s", out_dir);
    g->act_pdu = ba_act(g->sem, "receivePdu");
    g->act_meta = ba_act(g->sem, "metaPdu");
    g->act_seg = ba_act(g->sem, "storeSeg");
    g->act_eof = ba_act(g->sem, "eofPdu");
    g->act_file = ba_act(g->sem, "file");
    if (g->act_pdu < 0 || g->act_meta < 0 || g->act_seg < 0 || g->act_eof < 0 || g->act_file < 0) {
        snprintf(why, wl, "the package's semantics are not for CFDP (constraints/cfdp/cfdp.sem)");
        goto out;
    }
    if (!(g->in = interp_load(&g->a, pkg->proc, pkg->gsem, prim_names(), why, wl))) goto out;
    const struct { const char *n; int64_t v; } consts[] = {
        {"EXPECT_SRC", cfg->expect_src}, {"EXPECT_DST", cfg->expect_dst}, {"ALLOW_NULL_CHECKSUM", cfg->allow_null_checksum},
        {"REQUIRE_CHECKSUM", cfg->require_checksum}, {"MAX_FILE", (int64_t)cfg->max_file},
        {"MAX_SEGMENT", (int64_t)cfg->max_segment}, {"ALLOW_ABSOLUTE_DESTINATION", cfg->allow_absolute_destination},
        {"ALLOW_FILESTORE_REQUESTS", cfg->allow_filestore_requests}, {"ALLOW_FAULT_OVERRIDE", cfg->allow_fault_override},
        {"ALLOW_PROXY_OPERATIONS", cfg->allow_proxy_operations}, {"CLASS1_ONLY", cfg->class1_only},
        {"MAX_REPEATS", cfg->max_repeats}, {"MAX_OPTIONS", cfg->max_options}, {NULL, 0}};
    for (int i = 0; consts[i].n; i++) ba_set_const(pkg->sem, consts[i].n, consts[i].v);
    ba_sem_init_state(g->gs, g->st);
    for (int i = 0; i < S_N; i++) {
        g->sv[i] = ba_state(g->gs, SNAMES[i]);
        if (g->sv[i] < 0) { snprintf(why, wl, "cgate.sem has no state %s", SNAMES[i]); goto out; }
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
    g->tr = (ba_trace){arena_alloc(&g->a, sizeof(ba_event) * CX_WIN), 0, CX_WIN};
    g->audit_tr = (ba_trace){arena_alloc(&g->a, sizeof(ba_event) * 256), 0, 256};
    if (!g->tr.e || !g->audit_tr.e || checker_init(&g->ck, &g->a, pkg, &lim)) { snprintf(why, wl, "out of memory"); goto out; }
    for (int i = 0; i < cfg->max_xfers; i++) {
        g->x[i] = cxfer_new(&g->a, cfg->max_file);
        g->log[i] = arena_alloc(&g->a, sizeof(xlog));
        if (!g->x[i] || !g->log[i]) { snprintf(why, wl, "out of memory"); goto out; }
    }
    char p[800];
    snprintf(p, sizeof p, "%s/gate", out_dir);
    plat_mkdir_p(p);
    const char *outs[] = {"gate/verdicts.jsonl", "gate/decisions.ba", "gate/audit.jsonl", "gate/summary.json"};
    for (int i = 0; i < 4; i++) {
        snprintf(p, sizeof p, "%s/%s", out_dir, outs[i]);
        remove(p);
    }
    return g;
out:
    cgate_free(g);
    return NULL;
}

const char *cgate_error(const cgate *g) { return g->err; }

int cgate_set_sink(cgate *g, cgate_forward fwd, void *ctx, size_t hold_bytes) {
    if (g->record_no || g->fwd) {             /* PDUs already judged without one would be lost */
        snprintf(g->err, sizeof g->err, "the sink is set once, before the first PDU");
        return -1;
    }
    if (!fwd || hold_bytes < 1 || hold_bytes > g->cfg->hold_bytes) {
        snprintf(g->err, sizeof g->err, "a sink needs hold_bytes 1 to %zu (limits.hold_bytes)", g->cfg->hold_bytes);
        return -1;
    }
    size_t each = (hold_bytes + 7) & ~(size_t)7;    /* the arena's alignment */
    if (arena_init(&g->ha, (size_t)g->cfg->max_xfers * each)) { snprintf(g->err, sizeof g->err, "out of memory"); return -1; }
    for (int i = 0; i < g->cfg->max_xfers; i++)
        if (!(g->hold[i] = arena_alloc(&g->ha, hold_bytes))) {
            snprintf(g->err, sizeof g->err, "out of memory");
            arena_free(&g->ha);
            return -1;
        }
    g->fwd = fwd;
    g->fwd_ctx = ctx;
    g->hold_bytes = hold_bytes;
    return 0;
}

void cgate_set_pass_plan(cgate *g, const passplan *pp) {
    if (!g->record_no) g->plan = pp;          /* files already judged without it would differ */
}

void cgate_free(cgate *g) {
    if (!g) return;
    arena h = g->ha, a = g->a;            /* the gate lives in its own arena */
    arena_free(&h);
    arena_free(&a);
}

/* after cgate_close: nothing more is judged, and the last summary stays as it was written.
 * After a failed event the same, with the first error kept as the reason. */
static int refuse_closed(cgate *g) {
    if (g->failed) return 1;
    if (!g->closed) return 0;
    snprintf(g->err, sizeof g->err, "the gate is closed");
    return 1;
}

/* one record through the process: the "recv" event */
static int take_record(cgate *g, double now) {
    g->now = now;
    g->res->pdus++;
    return fire(g, "recv");
}

static void new_record(cgate *g) {
    g->record_no++;
    g->malformed_why = NULL;
    g->trailing = 0;
    g->decoded = 0;
    g->dg = NULL;
    g->dgn = 0;
    memset(&g->p, 0, sizeof g->p);
}

int cgate_malformed_record(cgate *g, const char *why) {
    if (refuse_closed(g)) return -1;
    new_record(g);
    g->malformed_why = why;
    return take_record(g, g->now);
}

int cgate_pdu(cgate *g, const uint8_t *rec, size_t len, double now) {
    if (refuse_closed(g)) return -1;
    new_record(g);
    if (len > RECMAX) g->malformed_why = "longer than a PDU can be";
    else {
        int d = cf_decode(rec, len, &g->p);
        if (d == CF_SHORT) g->malformed_why = "shorter than a PDU header";
        else if (d == CF_TRUNC) g->malformed_why = "declares more octets than the record has";
        else if (g->p.crc_ok == 0) g->malformed_why = "CRC failure: the PDU is discarded (4.1.2)";
        else {
            g->decoded = 1;
            g->trailing = (int64_t)len - (int64_t)g->p.total;
        }
    }
    g->dg = rec;                                  /* what is handed on is the record as it came */
    g->dgn = len;
    int rc = take_record(g, now);
    g->dg = NULL;                                 /* the caller's buffer: not kept */
    return rc;
}

/* a transfer judged as it is, as at the end of the input */
static int close_slot(cgate *g, int i) {
    g->cur = i;
    if (fire(g, "closeTransfer")) return -1;
    if (g->x[i]->used) {                         /* the process ended without closing it */
        g->decision = CG_NONE;
        record_file(g, i);
        g->x[i]->used = 0;
        g->held[i] = 0;
    }
    return 0;
}

int cgate_tick(cgate *g, double now) {
    int rc = 0;
    if (refuse_closed(g)) return -1;
    g->at_close = 1;
    g->malformed_why = NULL;
    for (int i = 0; i < g->cfg->max_xfers && !rc; i++)
        if (g->x[i]->used && now - g->last[i] > g->cfg->idle_close_s) rc = close_slot(g, i);
    g->at_close = 0;
    return rc;
}

int cgate_summary(cgate *g, const char *source) {
    if (refuse_closed(g)) return -1;
    g->res->seconds = plat_wall() - g->t0;
    if (write_summary(g, source)) { snprintf(g->err, sizeof g->err, "cannot write %.200s/gate/summary.json", g->out_dir); return -1; }
    return 0;
}

/* a gate whose process failed: its open transfers are recorded without a decision, never
 * judged (no event runs), and the summary is written as it stands */
static void close_failed(cgate *g, const char *source) {
    for (int i = 0; i < g->cfg->max_xfers; i++) {
        if (!g->x[i]->used) continue;
        g->cur = i;
        memset(&g->ff, 0, sizeof g->ff);
        g->ff.size = cxfer_size(g->x[i]);
        g->ff.complete = cxfer_complete(g->x[i]);
        g->ff.missing = cxfer_missing(g->x[i]);
        g->ff.cksum_type = cxfer_cksum_type(g->x[i]);
        g->ff.cksum_ok = g->ff.content_ok = g->ff.known = g->ff.size_ok = g->ff.md5_ok = -1;
        g->decision = CG_NONE;
        record_file(g, i);
        g->x[i]->used = 0;
        g->held[i] = 0;
    }
    g->res->seconds = plat_wall() - g->t0;
    write_summary(g, source);
}

int cgate_close(cgate *g, const char *source) {
    if (g->failed && !g->closed) {
        g->closed = 1;
        close_failed(g, source);
        return -1;                        /* cgate_error: the error the gate failed on */
    }
    /* the end of the input: every transfer still open is judged as it is */
    if (refuse_closed(g)) return -1;
    g->closed = 1;
    g->at_close = 1;
    g->malformed_why = NULL;
    for (int i = 0; i < g->cfg->max_xfers; i++)
        if (g->x[i]->used && close_slot(g, i)) return -1;
    g->res->seconds = plat_wall() - g->t0;
    write_summary(g, source);
    return 0;
}

int cgate_run(const cgate_config *cfg, const char *package_path, const char *capture, const char *out_dir, cgate_result *res,
              char *why, size_t wl) {
    cgate *g = cgate_open(cfg, package_path, out_dir, res, why, wl);
    if (!g) return -1;
    int64_t size = plat_file_size(capture), pos = 0;
    if (size < 0) { snprintf(why, wl, "cannot read %s", capture); goto out; }
    while (pos < size) {
        uint8_t lenb[4];
        size_t n = 0;
        int64_t len = -1;
        /* file mode never ticks: each record is 1 µs after the one before */
        double now = g->t0 + (double)(g->record_no + 1) * 1e-6;
        if (size - pos >= 4 && plat_read_chunk(capture, (uint64_t)pos, lenb, 4, &n) == 0 && n == 4)
            len = ((int64_t)lenb[0] << 24) | ((int64_t)lenb[1] << 16) | ((int64_t)lenb[2] << 8) | lenb[3];
        if (len < 0 || len > RECMAX || pos + 4 + len > size) {
            pos = size;                              /* nothing after it can be trusted */
            if (cgate_malformed_record(g, "the record's length does not fit the capture")) goto fail;
            continue;
        }
        if (len && (plat_read_chunk(capture, (uint64_t)pos + 4, g->buf, (size_t)len, &n) || n != (size_t)len)) {
            snprintf(why, wl, "read error in %s at %lld", capture, (long long)pos);
            goto out;
        }
        pos += 4 + len;
        if (cgate_pdu(g, g->buf, (size_t)len, now)) goto fail;
    }
    if (cgate_close(g, capture)) goto fail;
    cgate_free(g);
    return 0;
fail:
    snprintf(why, wl, "%s", g->err);
out:
    cgate_free(g);
    return -1;
}
