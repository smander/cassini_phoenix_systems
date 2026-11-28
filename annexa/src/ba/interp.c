#include "ba/interp.h"
#include <stdio.h>
#include <string.h>
#include "ba/expr_int.h"

#define STACK 256

struct interp {
    const ba_eqs *q;
    const ba_sem *s;
    uint64_t *first;          /* per process node: actions that can come first */
    uint64_t events;          /* event actions */
    int32_t stack[STACK];
    int sp;
};

static int root_of(const ba_eqs *q, int eq) { return q->eq[eq].root; }

/* ---- first sets (fixpoint over references) ---- */
static uint64_t first_of(const interp *in, int n) {
    const ba_pnode *x = &in->q->node[n];
    switch (x->kind) {
    case BP_ACT: return 1ull << x->act;
    case BP_SEQ: return in->first[x->a];
    case BP_ALT: return in->first[x->a] | in->first[x->b];
    case BP_REF: return in->first[root_of(in->q, x->a)];
    }
    return 0;
}

/* ---- check 2: a cycle of references with no event on the way ---- */
typedef struct { uint8_t pass; uint64_t refs[4]; } pr;   /* refs: equations reachable before an event */

/* A counted step: precondition V > c and a pure effect V += -k (k > 0). A loop through
 * one ends after finitely many turns, like a loop through an event. */
static int counted(const ba_sem *s, int act) {
    const ba_action *a = &s->act[act];
    for (int i = 0; i < a->neff; i++) {
        const ba_eff *e = &a->eff[i];
        if (e->kind != BA_EFF_ADD || !e->e || !a->pre) continue;
        int64_t k = 0;
        if (e->e->n == 1 && e->e->ops[0].op == OP_INT) k = e->e->ops[0].v;
        else if (e->e->n == 2 && e->e->ops[0].op == OP_INT && e->e->ops[1].op == OP_NEG) k = -e->e->ops[0].v;
        if (k >= 0) continue;
        const ba_expr *p = a->pre;   /* exactly: STATE V, INT c, GT */
        if (!(p->n == 3 && p->ops[0].op == OP_STATE && p->ops[0].a == e->var && p->ops[1].op == OP_INT && p->ops[2].op == OP_GT))
            continue;
        int others = 0;   /* an action that winds the counter back up breaks the bound (events reset it) */
        for (int b = 0; b < s->nact; b++)
            if (b != act && !s->act[b].event && ba_act_writes(s, b, e->var)) others = 1;
        if (!others) return 1;
    }
    return 0;
}

static void pr_of(const ba_eqs *q, const ba_sem *s, int n, const uint8_t *eq_pass, pr *out) {
    const ba_pnode *x = &q->node[n];
    memset(out, 0, sizeof *out);
    if (x->kind == BP_ACT) { out->pass = !s->act[x->act].event && !counted(s, x->act); return; }
    if (x->kind == BP_REF) {
        out->pass = eq_pass[x->a];
        if (x->a < 256) out->refs[x->a / 64] |= 1ull << (x->a % 64);
        return;
    }
    pr a, b;
    pr_of(q, s, x->a, eq_pass, &a);
    pr_of(q, s, x->b, eq_pass, &b);
    if (x->kind == BP_SEQ) {
        out->pass = a.pass && b.pass;
        for (int k = 0; k < 4; k++) out->refs[k] = a.refs[k] | (a.pass ? b.refs[k] : 0);
    } else {
        out->pass = a.pass || b.pass;
        for (int k = 0; k < 4; k++) out->refs[k] = a.refs[k] | b.refs[k];
    }
}

static int cycle_free(const ba_eqs *q, const ba_sem *s, char *why, size_t wl) {
    if (q->n > 256) { snprintf(why, wl, "too many equations (%d, at most 256)", q->n); return -1; }
    int n = q->n;
    uint8_t eq_pass[256] = {0}, color[256] = {0};
    pr info[256];
    for (int it = 0; it <= n; it++)
        for (int e = 0; e < n; e++) {
            if (q->eq[e].root < 0) continue;
            pr_of(q, s, q->eq[e].root, eq_pass, &info[e]);
            eq_pass[e] = info[e].pass;
        }
    /* iterative DFS for a cycle in the graph e -> refs(e) */
    int stack[256], idx[256], sp = 0;
    for (int e0 = 0; e0 < n; e0++) {
        if (color[e0] || q->eq[e0].root < 0) continue;
        stack[sp] = e0; idx[sp++] = 0; color[e0] = 1;
        while (sp) {
            int e = stack[sp - 1], k = idx[sp - 1]++;
            if (k >= n) { color[e] = 2; sp--; continue; }
            if (!(info[e].refs[k / 64] & (1ull << (k % 64))) || q->eq[k].root < 0) continue;
            if (color[k] == 1) {
                snprintf(why, wl, "line %d: cycle without an event or a counted step through B(%s)", q->eq[k].line, q->eq[k].name);
                return -1;
            }
            if (!color[k]) { color[k] = 1; stack[sp] = k; idx[sp++] = 0; }
        }
    }
    return 0;
}

/* ---- check 3: choices over non-event actions are exhaustive ---- */
static void reads(const ba_expr *e, int *vars, int *nv, int64_t *consts, int *nc) {
    for (int i = 0; e && i < e->n; i++) {
        if (e->ops[i].op == OP_STATE) {
            int k;
            for (k = 0; k < *nv && vars[k] != e->ops[i].a; k++) {}
            if (k == *nv) {
                if (*nv < 12) vars[*nv] = e->ops[i].a;
                (*nv)++;          /* counted past 12 so the caller can refuse */
            }
        } else if (e->ops[i].op == OP_INT && *nc < 32) {
            consts[(*nc)++] = e->ops[i].v;
        }
    }
}

static int exhaustive(const interp *in, int n, char *why, size_t wl) {
    const ba_pnode *x = &in->q->node[n];
    uint64_t fs = in->first[n];
    if (fs & in->events) return 0;                  /* a choice among events: decided by the event */
    int vars[12], nv = 0, nc = 0;
    int64_t consts[32];
    for (int a = 0; a < 64; a++)
        if (fs & (1ull << a)) {
            if (!in->s->act[a].pre) return 0;      /* an action that is always enabled */
            reads(in->s->act[a].pre, vars, &nv, consts, &nc);
        }
    if (nv > 12) {
        snprintf(why, wl, "choice too large to check: its preconditions read %d state variables (at most 12)", nv);
        return -1;
    }
    int64_t dom[64];
    int nd = 0;
    int64_t cand[128];
    int ncand = 0;
    int64_t base[] = {0, 1, -1, 2};
    for (int i = 0; i < 4; i++) cand[ncand++] = base[i];
    for (int i = 0; i < nc && ncand < 125; i++) { cand[ncand++] = consts[i] - 1; cand[ncand++] = consts[i]; cand[ncand++] = consts[i] + 1; }
    for (int i = 0; i < ncand && nd < 64; i++) {      /* distinct values only */
        int k;
        for (k = 0; k < nd && dom[k] != cand[i]; k++) {}
        if (k == nd) dom[nd++] = cand[i];
    }
    long long combos = 1;
    for (int i = 0; i < nv; i++) {
        combos *= nd;
        if (combos > 2000000) {
            snprintf(why, wl, "choice too large to check: more than 2 000 000 combinations of %d state variables", nv);
            return -1;
        }
    }
    int64_t st[BA_MAXSTATE], f[BA_MAXF] = {0};
    int digit[12] = {0};
    for (long long c = 0; c < combos; c++) {
        ba_sem_init_state(in->s, st);
        for (int i = 0; i < nv; i++) st[vars[i]] = dom[digit[i]];
        int any = 0;
        for (int a = 0; a < 64 && !any; a++)
            if ((fs & (1ull << a)) && ba_pre(in->s, a, f, st) == 1) any = 1;
        if (!any) {
            char names[200] = "";
            for (int i = 0; i < nv; i++) {
                strncat(names, in->s->sname[vars[i]], sizeof names - strlen(names) - 3);
                if (i + 1 < nv) strcat(names, ", ");
            }
            snprintf(why, wl, "choice not exhaustive over %s (first actions of a branch at node %d)", names, n);
            (void)x;
            return -1;
        }
        for (int i = 0; i < nv; i++) { if (++digit[i] < nd) break; digit[i] = 0; }
    }
    return 0;
}

/* ---- check 4: outputs only after their tier's checks (must-have-run since the last event) ---- */
static const char *REQ[][5] = {
    {"pass", "checkP0", "checkS0", NULL, NULL},
    {"release", "checkP1", "checkS1", "checkP2", "checkS2"},
    {"timeoutRelease", "checkP1", "checkS1", NULL, NULL},
    {"deliver", "checkP2", "checkS2", NULL, NULL},
    {NULL, NULL, NULL, NULL, NULL}};

/* the C primitives that put bytes out, and the checks each needs on every path */
static const char *PREQ[][3] = {
    {"forward_part", "checkP0", "checkS0"},
    {"forward_held", "checkP1", "checkS1"},
    {"move_to_inbox", "checkP2", "checkS2"},
    {NULL, NULL, NULL}};

static uint64_t malformed_bits(const ba_sem *s) {   /* undecodable: T0 has judged it (malformed) */
    int a = ba_act(s, "checkP0"), b = ba_act(s, "checkS0");
    return (a >= 0 ? 1ull << a : 0) | (b >= 0 ? 1ull << b : 0);
}

static uint64_t check_bits(const ba_sem *s) {
    uint64_t m = 0;
    const char *c[] = {"checkP0", "checkS0", "checkP1", "checkS1", "checkP2", "checkS2"};
    for (int i = 0; i < 6; i++) {
        int a = ba_act(s, c[i]);
        if (a >= 0) m |= 1ull << a;
    }
    return m;
}

static uint64_t flow(const interp *in, int n, uint64_t inm, uint64_t *node_in, uint64_t *ref_in, uint64_t checks) {
    const ba_pnode *x = &in->q->node[n];
    node_in[n] &= inm;
    inm = node_in[n];
    switch (x->kind) {
    case BP_ACT:
        if (in->s->act[x->act].event) return 0;
        if (!strcmp(in->s->act[x->act].name, "malformed")) inm |= malformed_bits(in->s);
        return inm | ((1ull << x->act) & checks);
    case BP_SEQ: return flow(in, x->b, flow(in, x->a, inm, node_in, ref_in, checks), node_in, ref_in, checks);
    case BP_ALT: return flow(in, x->a, inm, node_in, ref_in, checks) & flow(in, x->b, inm, node_in, ref_in, checks);
    case BP_REF: ref_in[x->a] &= inm; return 0;   /* after a reference: conservative (nothing known) */
    }
    return 0;
}

static int outputs_checked(const interp *in, char *why, size_t wl) {
    const ba_eqs *q = in->q;
    static uint64_t node_in[8192], ref_in[1024], prev[1024];
    uint64_t checks = check_bits(in->s);
    if (q->nnodes > 8192 || q->n > 1024) { snprintf(why, wl, "process too large"); return -1; }
    for (int i = 0; i < q->nnodes; i++) node_in[i] = ~0ull;
    for (int e = 0; e < q->n; e++) ref_in[e] = ~0ull;
    ref_in[0] = 0;
    for (int it = 0; it < 64; it++) {
        memcpy(prev, ref_in, sizeof(uint64_t) * (size_t)q->n);
        for (int e = 0; e < q->n; e++)
            if (q->eq[e].root >= 0) flow(in, q->eq[e].root, ref_in[e], node_in, ref_in, checks);
        if (!memcmp(prev, ref_in, sizeof(uint64_t) * (size_t)q->n)) break;
    }
    for (int i = 0; i < q->nnodes; i++) {
        if (q->node[i].kind != BP_ACT) continue;
        const char *nm = in->s->act[q->node[i].act].name;
        for (int r = 0; PREQ[r][0]; r++) {
            if (!ba_act_calls(in->s, q->node[i].act, PREQ[r][0])) continue;
            for (int k = 1; k < 3; k++) {
                int c = ba_act(in->s, PREQ[r][k]);
                if (c >= 0 && !(node_in[i] & (1ull << c))) {
                    snprintf(why, wl, "%s reachable before %s on some path (it calls %s)", nm, PREQ[r][k], PREQ[r][0]);
                    return -1;
                }
            }
        }
        for (int r = 0; REQ[r][0]; r++) {
            if (strcmp(REQ[r][0], nm)) continue;
            for (int k = 1; k < 5 && REQ[r][k]; k++) {
                int c = ba_act(in->s, REQ[r][k]);
                if (c >= 0 && !(node_in[i] & (1ull << c))) {
                    snprintf(why, wl, "%s reachable before %s on some path", nm, REQ[r][k]);
                    return -1;
                }
            }
        }
    }
    return 0;
}

interp *interp_load(arena *a, const ba_eqs *q, const ba_sem *s, const char *const *prims, char *why, size_t wl) {
    if (!q || !s) { snprintf(why, wl, "no process"); return NULL; }
    if (q->n == 0 || q->eq[0].root < 0) { snprintf(why, wl, "the first equation must be a process"); return NULL; }
    interp *in = arena_alloc(a, sizeof *in);
    if (!in || !(in->first = arena_alloc(a, sizeof(uint64_t) * (size_t)(q->nnodes ? q->nnodes : 1)))) {
        snprintf(why, wl, "out of memory");
        return NULL;
    }
    in->q = q;
    in->s = s;
    if (s->nact > 64) { snprintf(why, wl, "more than 64 gate actions"); return NULL; }
    for (int i = 0; i < s->nact; i++) {
        if (s->act[i].event) in->events |= 1ull << i;
        int has_prim = 0;
        for (int k = 0; k < s->act[i].neff; k++) has_prim |= s->act[i].eff[k].kind == BA_EFF_PRIM;
        if (!has_prim) continue;
        int found = 0;
        for (int k = 0; prims && prims[k]; k++) found |= !strcmp(prims[k], s->act[i].name);
        if (!found) { snprintf(why, wl, "action %s has no C primitive", s->act[i].name); return NULL; }
    }
    for (int it = 0; it <= q->nnodes; it++) {
        int changed = 0;
        for (int i = 0; i < q->nnodes; i++) {
            uint64_t f = first_of(in, i);
            if (f != in->first[i]) { in->first[i] = f; changed = 1; }
        }
        if (!changed) break;
    }
    if (cycle_free(q, s, why, wl)) return NULL;
    /* a chain A + B + C parses as nested choices; check each chain once, as a whole */
    static uint8_t inner[8192];
    if (q->nnodes > 8192) { snprintf(why, wl, "process too large"); return NULL; }
    memset(inner, 0, (size_t)q->nnodes);
    for (int i = 0; i < q->nnodes; i++)
        if (q->node[i].kind == BP_ALT) {
            if (q->node[q->node[i].a].kind == BP_ALT) inner[q->node[i].a] = 1;
            if (q->node[q->node[i].b].kind == BP_ALT) inner[q->node[i].b] = 1;
        }
    for (int i = 0; i < q->nnodes; i++)
        if (q->node[i].kind == BP_ALT && !inner[i] && exhaustive(in, i, why, wl)) return NULL;
    if (outputs_checked(in, why, wl)) return NULL;
    interp_reset(in);
    return in;
}

void interp_reset(interp *in) {
    in->sp = 0;
    in->stack[in->sp++] = in->q->eq[0].root;
}

static int enabled(const interp *in, uint64_t fs, int ev, int consumed, const int64_t *st) {
    int64_t f[BA_MAXF] = {0};
    for (int a = 0; a < in->s->nact; a++) {
        if (!(fs & (1ull << a))) continue;
        if (in->s->act[a].event) { if (!consumed && a == ev) return 1; continue; }
        if (ba_pre(in->s, a, f, st) == 1) return 1;
    }
    return 0;
}

int interp_event(interp *in, int64_t *st, int ev, interp_run run, void *ctx, char *why, size_t wl) {
    int consumed = 0, steps = 0;
    int64_t f[BA_MAXF] = {0};
    while (in->sp > 0) {
        if (++steps > 100000) { snprintf(why, wl, "process did not reach a blocking event"); return -1; }
        int n = in->stack[--in->sp];
        const ba_pnode *x = &in->q->node[n];
        if (consumed && (in->first[n] & in->events) && x->kind != BP_SEQ) {
            in->stack[in->sp++] = n;        /* the next blocking point */
            return 0;
        }
        switch (x->kind) {
        case BP_SEQ:
            if (in->sp + 2 > STACK) { snprintf(why, wl, "process stack overflow"); return -1; }
            in->stack[in->sp++] = x->b;
            in->stack[in->sp++] = x->a;
            break;
        case BP_REF:
            in->stack[in->sp++] = root_of(in->q, x->a);
            break;
        case BP_ALT:
            if (enabled(in, in->first[x->a], ev, consumed, st)) in->stack[in->sp++] = x->a;
            else if (enabled(in, in->first[x->b], ev, consumed, st)) in->stack[in->sp++] = x->b;
            else {
                snprintf(why, wl, "no branch enabled at a choice (event %s)", in->s->act[ev].name);
                return -1;
            }
            break;
        case BP_ACT: {
            const ba_action *a = &in->s->act[x->act];
            if (a->event) {
                if (consumed || x->act != ev) {
                    snprintf(why, wl, "process expects event %s, got %s", a->name, in->s->act[ev].name);
                    return -1;
                }
                consumed = 1;
            } else if (ba_pre(in->s, x->act, f, st) != 1) {
                snprintf(why, wl, "stuck: %s is not enabled", a->name);
                return -1;
            }
            int64_t before[BA_MAXSTATE];
            memcpy(before, st, sizeof before);
            if (ba_apply(in->s, x->act, f, st)) { snprintf(why, wl, "%s: effect failed", a->name); return -1; }
            int64_t pure[BA_MAXSTATE];
            memcpy(pure, st, sizeof pure);
            if (run && run(ctx, x->act)) { snprintf(why, wl, "%s: primitive failed", a->name); return -1; }
            for (int v = 0; v < in->s->nstate; v++)
                if (st[v] != pure[v] && !ba_act_prim_writes(in->s, x->act, v)) {
                    snprintf(why, wl, "%s's primitive wrote %s, which gate.sem does not allow", a->name, in->s->sname[v]);
                    return -1;
                }
            (void)before;
            break;
        }
        }
    }
    snprintf(why, wl, "process ended");
    return -1;
}

/* ---- does a log follow the process? (nondeterministic, preconditions ignored) ---- */
typedef struct { int32_t stack[64]; int sp, pos; } cfg;

int interp_follows(const interp *in, const ba_trace *t, uint64_t budget) {
    static cfg work[4096];
    uint64_t steps = 0;
    int i = 0;
    while (i < t->n) {
        if (!(in->events & (1ull << t->e[i].act))) return 0;   /* a segment starts with an event */
        int j = i + 1;
        while (j < t->n && !(in->events & (1ull << t->e[j].act))) j++;
        /* DFS: is t[i..j) a path prefix from the start? */
        int w = 0, ok = 0;
        work[w].sp = 1;
        work[w].stack[0] = in->q->eq[0].root;
        work[w].pos = i;
        w++;
        while (w > 0 && !ok) {
            cfg c = work[--w];
            for (;;) {
                if (++steps > budget) return -1;
                if (c.pos == j) { ok = 1; break; }
                if (c.sp == 0) break;
                int n = c.stack[--c.sp];
                const ba_pnode *x = &in->q->node[n];
                if (x->kind == BP_SEQ) {
                    if (c.sp + 2 > 64) break;
                    c.stack[c.sp++] = x->b;
                    c.stack[c.sp++] = x->a;
                } else if (x->kind == BP_REF) {
                    c.stack[c.sp++] = in->q->eq[x->a].root;
                } else if (x->kind == BP_ALT) {
                    if (w >= 4096) return -1;
                    work[w] = c;
                    work[w].stack[work[w].sp++] = x->b;
                    w++;
                    c.stack[c.sp++] = x->a;
                } else {
                    if (x->act != t->e[c.pos].act) break;
                    c.pos++;
                }
            }
        }
        if (!ok) return 0;
        i = j;
    }
    return 1;
}
