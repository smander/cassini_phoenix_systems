#include "gate/tiers.h"
#include <stdio.h>
#include <string.h>

int checker_init(checker *c, arena *a, const package *p, const limits *l) {
    c->pkg = p;
    c->work_bytes = l->stack_bytes > 4096 ? l->stack_bytes : 4096;
    c->budget = l->budget;
    c->work = arena_alloc(a, c->work_bytes);
    return c->work ? 0 : -1;
}

static int run_set(checker *c, const ba_rules *r, const ba_trace *t, int only_kind, tier_verdict *v) {
    for (int k = 0; r && k < ba_nrules(r); k++) {
        if (only_kind && ba_rule_kind(r, k) != only_kind) continue;
        ba_result res;
        int rc = ba_match(r, k, t, c->work, c->work_bytes, c->budget, &res);
        v->steps += res.steps;
        v->div0 += res.div0;
        if (rc) {
            v->error = 1;
            continue;
        }
        if (!res.fired) continue;
        if (ba_rule_kind(r, k) == BA_SPEC) v->nspec++;
        else v->npat++;
        if (v->nreasons < 24) {
            reason *x = &v->r[v->nreasons++];
            x->kind = ba_rule_kind(r, k);
            snprintf(x->rule, sizeof x->rule, "%s", ba_rule_name(r, k));
            x->first = res.first;
            x->last = res.last;
        }
    }
    return v->error ? -1 : 0;
}

int check_tier(checker *c, int tier, const ba_trace *t, int patterns_only, tier_verdict *v) {
    v->tier = tier;
    int k = patterns_only ? BA_PATTERN : 0;
    int a = run_set(c, c->pkg->t[tier].rules, t, k, v);
    int b = run_set(c, c->pkg->t[tier].specs, t, k, v);
    return a || b ? -1 : 0;
}

int check_rules_kind(checker *c, const pkg_tier *pt, const ba_trace *t, int kind, tier_verdict *v) {
    int a = run_set(c, pt->rules, t, kind, v);
    int b = run_set(c, pt->specs, t, kind, v);
    return a || b ? -1 : 0;
}

void verdict_settle(const package *p, tier_verdict *v, int complete) {
    int flagged = v->npat > 0 || (v->nspec > 0 && p->t[v->tier].spec_mode == MODE_ENFORCE);
    if (v->error) v->verdict = V_ERROR;
    else if (flagged) v->verdict = V_FLAG;
    else if (v->tier == 1) v->verdict = complete ? V_CLEAN_COMPLETE : V_CLEAN_PARTIAL;
    else v->verdict = V_ACCEPT;
}

const char *verdict_name(int v) {
    static const char *n[] = {"accept", "flag", "clean_partial", "clean_complete", "error", "malformed"};
    return v >= 0 && v <= V_MALFORMED ? n[v] : "?";
}

int check_node(checker *c, const pkg_tier *pt, const ba_trace *t, tier_verdict *v) {
    tier_verdict n;
    memset(&n, 0, sizeof n);
    int rc = check_rules_kind(c, pt, t, BA_PATTERN, &n);
    v->steps += n.steps;
    v->error |= n.error;
    for (int i = 0; i < n.nreasons && v->nreasons < 24; i++) {
        v->r[v->nreasons] = n.r[i];
        v->r[v->nreasons++].kind = BA_NODE;
    }
    return rc;
}
