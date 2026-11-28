#include "gate/verdicts.h"
#include <stdio.h>
#include "node/product_snt2.h"

static void reasons(jw *w, const tier_verdict *v, int old) {
    jw_key(w, "reasons");
    jw_arr(w);
    for (int i = 0; i < v->nreasons; i++) {
        const reason *r = &v->r[i];
        jw_obj(w);
        jw_key(w, "rule");
        jw_str(w, r->rule);
        if (old) {
            char d[160];
            if (r->kind == BA_SPEC) snprintf(d, sizeof d, "%s: behaviour breaks the specification at event %d", r->rule, r->first);
            else if (r->kind == BA_NODE) snprintf(d, sizeof d, "%s: node-wide finding (not a taint on this set)", r->rule);
            else snprintf(d, sizeof d, "%s fired on events %d..%d", r->rule, r->first, r->last);
            jw_key(w, "at");
            jw_int(w, r->last);
            jw_key(w, "detail");
            jw_str(w, d);
        } else {
            jw_key(w, "kind");
            jw_str(w, r->kind == BA_SPEC ? "S" : r->kind == BA_NODE ? "N" : "P");
            jw_key(w, "first");
            jw_int(w, r->first);
            jw_key(w, "last");
            jw_int(w, r->last);
        }
        jw_end_obj(w);
    }
    if (v->error) {
        jw_obj(w);
        jw_key(w, "rule");
        jw_str(w, "error");
        jw_key(w, "detail");
        jw_str(w, "a rule ran out of its step budget or work area");
        jw_end_obj(w);
    }
    jw_end_arr(w);
}

void gv_write(jw *w, double t, int tier, const char *cp, const char *source, int64_t ts, int64_t seq,
              const tier_verdict *v, const char *action, int version) {
    jw_obj(w);
    jw_key(w, "t"); jw_num(w, t, 6);
    jw_key(w, "tier"); jw_int(w, tier);
    jw_key(w, "checkpoint"); jw_str(w, cp ? cp : "");
    jw_key(w, "set");
    jw_obj(w);
    jw_key(w, "source"); jw_str(w, source);
    jw_key(w, "ts_ms"); jw_int(w, ts);
    jw_key(w, "seq"); jw_int(w, seq);
    jw_end_obj(w);
    jw_key(w, "verdict"); jw_str(w, verdict_name(v->verdict));
    jw_key(w, "action"); jw_str(w, action);
    reasons(w, v, 0);
    jw_key(w, "constraints_version"); jw_int(w, version);
    jw_key(w, "steps"); jw_int(w, (int64_t)v->steps);
    jw_end_obj(w);
}

void t1_old_write(jw *w, double t, const char *cp, int version, const frag_set *fs, const tier_verdict *v, int more,
                  int64_t covered, int64_t total, const char *trace) {
    jw_obj(w);
    jw_key(w, "t"); jw_num(w, t, 6);
    jw_key(w, "checkpoint"); jw_str(w, cp);
    jw_key(w, "constraints_version"); jw_int(w, version);
    jw_key(w, "engine"); jw_str(w, "annexa-node/1");
    jw_key(w, "trace"); jw_str(w, trace);
    jw_key(w, "source"); jw_str(w, fs->source);
    jw_key(w, "ts_ms"); jw_int(w, fs->created);
    jw_key(w, "seq"); jw_int(w, fs->seq);
    jw_key(w, "verdict"); jw_str(w, verdict_name(v->verdict));
    reasons(w, v, 1);
    jw_key(w, "fragments_seen"); jw_int(w, fs->n);
    jw_key(w, "more_contacts"); jw_int(w, more);
    jw_key(w, "bytes_covered"); jw_int(w, covered);
    jw_key(w, "declared_total"); jw_int(w, total);
    jw_key(w, "steps"); jw_int(w, (int64_t)v->steps);
    jw_end_obj(w);
}

void t2_old_write(jw *w, const char *file, double delivered_at, double t, int version, const uint8_t *u, size_t n,
                  const prod_fields *pf, const tier_verdict *v) {
    snt2_hdr h = {-1, -1, -1, -1, -1};
    int64_t actual = -1;
    int product = pf && pf->product == 1;
    if (u && !product) snt2_unit(u, n, &h, &actual);
    jw_obj(w);
    jw_key(w, "file"); jw_str(w, file);
    jw_key(w, "delivered_at"); jw_num(w, delivered_at, 6);
    jw_key(w, "t"); jw_num(w, t, 6);
    jw_key(w, "constraints_version"); jw_int(w, version);
    jw_key(w, "size"); jw_int(w, (int64_t)n);
    if (product) {
        jw_key(w, "product");
        jw_obj(w);
        jw_key(w, "name"); jw_str(w, pf->name);
        jw_key(w, "envelope_ok"); jw_int(w, pf->envelope_ok);
        jw_key(w, "known"); jw_int(w, pf->known);
        jw_key(w, "size_ok"); jw_int(w, pf->size_ok);
        jw_key(w, "md5_ok"); jw_int(w, pf->md5_ok);
        jw_end_obj(w);
    }
    jw_key(w, "header");
    if (!u || product || n < SNT2_HDR_LEN) jw_null(w);
    else {
        char m[20];
        int k = 0;
        for (int i = 0; i < 4; i++)
            k += snprintf(m + k, sizeof m - (size_t)k, (u[i] >= 32 && u[i] < 127) ? "%c" : "\\x%02x", u[i]);
        jw_obj(w);
        jw_key(w, "magic"); jw_str(w, m);
        jw_key(w, "set_id"); jw_int(w, h.set);
        jw_key(w, "product_type"); jw_int(w, h.type);
        jw_key(w, "declared_len"); jw_int(w, h.declared);
        jw_key(w, "actual_len"); jw_int(w, actual);
        jw_end_obj(w);
    }
    jw_key(w, "verdict"); jw_str(w, v->verdict == V_ACCEPT ? "accept" : v->verdict == V_ERROR ? "error" : "reject");
    reasons(w, v, 1);
    jw_end_obj(w);
}
