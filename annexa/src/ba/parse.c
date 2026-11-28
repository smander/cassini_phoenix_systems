#include <stdio.h>
#include <string.h>
#include "ba/expr_int.h"

#define MAX_NODES 4096
#define MAX_RULES 256

/* "(" raw-name ")" right after the P/S/B keyword; names may hold '-' and '.' */
static int raw_name(lexer *L, char *out, size_t cap) {
    if (!lex_is(L, "(")) { lex_fail(L, "expected '('", NULL); return -1; }
    size_t k = 0, i = L->i;
    while (i < L->n && L->s[i] != ')' && L->s[i] != '\n' && k < cap - 1) {
        char c = L->s[i++];
        if (c != ' ' && c != '\t') out[k++] = c;
    }
    out[k] = 0;
    if (i >= L->n || L->s[i] != ')' || !k) { lex_fail(L, "bad name", NULL); return -1; }
    L->i = i + 1;
    L->depth--;
    lex_next(L);
    return 0;
}

/* ---------------- rules ---------------- */

typedef struct { lexer *L; ba_rules *r; arena *a; char vnames[BA_MAXVARS][BA_NAME]; int nv, depth; } RP;

static int node(RP *p, int kind) {
    if (p->r->nnodes >= MAX_NODES) { lex_fail(p->L, "rule file too large", NULL); return -1; }
    int i = p->r->nnodes++;
    memset(&p->r->node[i], 0, sizeof p->r->node[i]);
    p->r->node[i].kind = (uint8_t)kind;
    p->r->node[i].act = -1;
    p->r->node[i].a = p->r->node[i].b = -1;
    return i;
}

static int r_alt(RP *p, uint32_t in, uint32_t *out);

static int r_atom(RP *p, uint32_t in, uint32_t *out) {
    lexer *L = p->L;
    *out = in;
    if (lex_accept(L, "(")) {
        int n = r_alt(p, in, out);
        lex_expect(L, ")");
        return n;
    }
    if (L->type != T_ID || strcmp(L->text, "B")) { lex_fail(L, "expected B(...) or '(', found '%s'", L->text); return -1; }
    lex_next(L);
    lex_expect(L, "(");
    int neg = lex_accept(L, "!");
    if (L->type != T_STR) { lex_fail(L, "expected a quoted action name", NULL); return -1; }
    int n = node(p, BN_ATOM);
    if (n < 0) return -1;
    ba_node *x = &p->r->node[n];
    x->neg = (uint8_t)neg;
    int act = -1;
    if (strcmp(L->text, "*")) {
        act = ba_act(p->r->sem, L->text);
        if (act < 0) { lex_fail(L, "unknown action %s", L->text); return -1; }
        x->act = (int16_t)act;
    } else if (neg) {
        lex_fail(L, "B(!'*') matches nothing", NULL);
        return -1;
    }
    lex_next(L);
    if (lex_accept(L, ",")) {
        lex_expect(L, "[");
        /* conditions read the fields of the named action; for '*' or a negation only state */
        ex_ctx c = {p->a, p->r->sem, neg ? -1 : act, p->vnames, &p->nv};
        uint32_t b = in;
        x->pre = ex_parse(L, &c, &b, 1);
        lex_expect(L, ",");
        x->post = ex_parse(L, &c, &b, 0);
        lex_expect(L, "]");
        *out = b;
    }
    lex_expect(L, ")");
    return L->failed ? -1 : n;
}

static int r_unit(RP *p, uint32_t in, uint32_t *out) {
    int n = r_atom(p, in, out);
    while (n >= 0 && lex_is(p->L, "*")) {
        lex_next(p->L);
        int s = node(p, BN_STAR);
        if (s < 0) return -1;
        p->r->node[s].a = n;
        n = s;
        *out = in;                         /* zero iterations bind nothing */
    }
    return n;
}

static int r_seq(RP *p, uint32_t in, uint32_t *out) {
    int n = r_unit(p, in, out);
    while (n >= 0 && lex_is(p->L, ".")) {
        lex_next(p->L);
        uint32_t mid = *out;
        int m = r_unit(p, mid, out), s;
        if (m < 0 || (s = node(p, BN_SEQ)) < 0) return -1;
        p->r->node[s].a = n;
        p->r->node[s].b = m;
        n = s;
    }
    return n;
}

static int r_alt(RP *p, uint32_t in, uint32_t *out) {
    if (++p->depth > 64) { lex_fail(p->L, "behaviour nested too deeply", NULL); return -1; }
    int n = r_seq(p, in, out);
    while (n >= 0 && lex_is(p->L, "+")) {
        lex_next(p->L);
        uint32_t o2;
        int m = r_seq(p, in, &o2), s;
        if (m < 0 || (s = node(p, BN_ALT)) < 0) return -1;
        p->r->node[s].a = n;
        p->r->node[s].b = m;
        *out &= o2;                        /* bound after a choice: bound on every branch */
        n = s;
    }
    p->depth--;
    return n;
}

int ba_compile_rule(arena *, ba_rules *, int rule, char *err, size_t errlen);   /* match.c */

ba_rules *ba_rules_load(arena *a, const char *text, size_t n, const ba_sem *s, char *err, size_t errlen) {
    ba_rules *r = arena_alloc(a, sizeof *r);
    if (!r || !(r->rule = arena_alloc(a, sizeof(ba_rule) * MAX_RULES)) ||
        !(r->node = arena_alloc(a, sizeof(ba_node) * MAX_NODES))) {
        snprintf(err, errlen, "out of memory");
        return NULL;
    }
    r->sem = s;
    lexer L;
    lex_init(&L, text, n, 0, err, errlen);
    while (!L.failed && L.type != T_EOF) {
        if (L.type != T_ID || (strcmp(L.text, "P") && strcmp(L.text, "S"))) {
            lex_fail(&L, "expected P(name) = ... or S(name) = ..., found '%s'", L.text);
            break;
        }
        if (r->n >= MAX_RULES) { lex_fail(&L, "too many rules", NULL); break; }
        ba_rule *ru = &r->rule[r->n];
        ru->kind = L.text[0] == 'P' ? BA_PATTERN : BA_SPEC;
        ru->line = L.tline;
        lex_next(&L);
        if (raw_name(&L, ru->name, sizeof ru->name)) break;
        for (int k = 0; k < r->n; k++)
            if (!strcmp(r->rule[k].name, ru->name)) { L.tline = ru->line; lex_fail(&L, "duplicate rule %s", ru->name); }
        if (L.failed || !lex_expect(&L, "=")) break;
        RP p = {&L, r, a, {{0}}, 0, 0};
        uint32_t out;
        ru->root = r_alt(&p, 0, &out);
        ru->nvars = p.nv;
        if (ru->root < 0 || L.failed) break;
        if (!lex_is(&L, ",")) { lex_fail(&L, "expected ',' after rule %s", ru->name); break; }
        lex_next(&L);
        r->n++;
        if (ba_compile_rule(a, r, r->n - 1, err, errlen)) return NULL;
    }
    return L.failed ? NULL : r;
}

int ba_nrules(const ba_rules *r) { return r->n; }
const char *ba_rule_name(const ba_rules *r, int i) { return r->rule[i].name; }
int ba_rule_kind(const ba_rules *r, int i) { return r->rule[i].kind; }

/* ---------------- equations ---------------- */

typedef struct { lexer *L; ba_eqs *q; char refs[MAX_NODES][64]; int depth; } EP;

static int pnode(EP *p, int kind) {
    if (p->q->nnodes >= MAX_NODES) { lex_fail(p->L, "equation file too large", NULL); return -1; }
    int i = p->q->nnodes++;
    p->q->node[i] = (ba_pnode){(uint8_t)kind, -1, -1, -1};
    return i;
}

static int p_alt(EP *p);

static int p_step(EP *p) {
    lexer *L = p->L;
    if (lex_accept(L, "(")) {
        int n = p_alt(p);
        lex_expect(L, ")");
        return n;
    }
    if (L->type != T_ID) { lex_fail(L, "expected an action, B(name) or '(' at '%s'", L->text); return -1; }
    if (!strcmp(L->text, "B")) {
        lex_next(L);
        int n = pnode(p, BP_REF);
        if (n < 0 || raw_name(L, p->refs[n], sizeof p->refs[n])) return -1;
        p->q->node[n].b = L->tline;
        return n;
    }
    int act = ba_act(p->q->sem, L->text);
    if (act < 0) { lex_fail(L, "unknown action %s", L->text); return -1; }
    int n = pnode(p, BP_ACT);
    if (n >= 0) p->q->node[n].act = (int16_t)act;
    lex_next(L);
    return n;
}

static int p_seq(EP *p) {
    int n = p_step(p);
    while (n >= 0 && lex_accept(p->L, ".")) {
        int m = p_step(p), s;
        if (m < 0 || (s = pnode(p, BP_SEQ)) < 0) return -1;
        p->q->node[s].a = n;
        p->q->node[s].b = m;
        n = s;
    }
    return n;
}

static int p_alt(EP *p) {
    if (++p->depth > 64) { lex_fail(p->L, "process nested too deeply", NULL); return -1; }
    int n = p_seq(p);
    while (n >= 0 && lex_accept(p->L, "+")) {
        int m = p_seq(p), s;
        if (m < 0 || (s = pnode(p, BP_ALT)) < 0) return -1;
        p->q->node[s].a = n;
        p->q->node[s].b = m;
        n = s;
    }
    p->depth--;
    return n;
}

/* observed term: act(F=v, ...) . act(...) . 0 */
static int term(lexer *L, arena *a, const ba_sem *s, ba_trace *t) {
    lexer c = *L;      /* count the actions first, so the trace is one allocation */
    int count = 0;
    while (!c.failed && c.type != T_EOF && !(c.type == T_OP && !strcmp(c.text, ",") && c.depth == 0)) {
        if (c.type == T_ID && c.depth == 0) count++;
        lex_next(&c);
    }
    t->cap = count;
    t->n = 0;
    if (count && !(t->e = arena_alloc(a, sizeof(ba_event) * (size_t)count))) { lex_fail(L, "out of memory", NULL); return -1; }
    for (;;) {
        if (L->type == T_INT && L->ival == 0) { lex_next(L); return 0; }
        if (L->type != T_ID) { lex_fail(L, "expected an action or 0 at '%s'", L->text); return -1; }
        int act = ba_act(s, L->text);
        if (act < 0) { lex_fail(L, "unknown action %s", L->text); return -1; }
        ba_event *e = &t->e[t->n++];
        e->act = (uint8_t)act;
        for (int i = 0; i < s->act[act].nf; i++) e->f[i] = s->act[act].fdef[i];
        lex_next(L);
        if (lex_accept(L, "(")) {
            while (!L->failed && !lex_is(L, ")")) {
                if (L->type != T_ID) { lex_fail(L, "expected FIELD=value", NULL); return -1; }
                int f = ba_field(s, act, L->text);
                if (f < 0) { lex_fail(L, "unknown field %s", L->text); return -1; }
                lex_next(L);
                lex_expect(L, "=");
                int neg = lex_accept(L, "-");
                if (L->type != T_INT) { lex_fail(L, "expected a number", NULL); return -1; }
                e->f[f] = neg ? -L->ival : L->ival;
                lex_next(L);
                if (!lex_accept(L, ",")) break;
            }
            lex_expect(L, ")");
        }
        if (!lex_expect(L, ".")) return -1;
    }
}

ba_eqs *ba_eqs_load(arena *a, const char *text, size_t n, const ba_sem *s, char *err, size_t errlen) {
    ba_eqs *q = arena_alloc(a, sizeof *q);
    static EP p;
    if (!q || !(q->eq = arena_alloc(a, sizeof(ba_eq) * MAX_RULES * 4)) ||
        !(q->node = arena_alloc(a, sizeof(ba_pnode) * MAX_NODES))) {
        snprintf(err, errlen, "out of memory");
        return NULL;
    }
    q->sem = s;
    lexer L;
    lex_init(&L, text, n, 0, err, errlen);
    memset(&p, 0, sizeof p);
    p.L = &L;
    p.q = q;
    while (!L.failed && L.type != T_EOF) {
        if (L.type != T_ID || strcmp(L.text, "B")) { lex_fail(&L, "expected B(name) = ..., found '%s'", L.text); break; }
        if (q->n >= MAX_RULES * 4) { lex_fail(&L, "too many equations", NULL); break; }
        ba_eq *e = &q->eq[q->n];
        memset(e, 0, sizeof *e);
        e->line = L.tline;
        lex_next(&L);
        if (raw_name(&L, e->name, sizeof e->name) || !lex_expect(&L, "=")) break;
        if (ba_eq_find(q, e->name) >= 0) { L.tline = e->line; lex_fail(&L, "duplicate equation %s", e->name); break; }
        int observed = 0;
        if (L.type == T_ID && strcmp(L.text, "B")) {
            lexer c = L;
            lex_next(&c);
            observed = lex_is(&c, "(");
        }
        if (observed || (L.type == T_INT && L.ival == 0)) {
            e->root = -1;
            if (term(&L, a, s, &e->trace)) break;
        } else {
            p.depth = 0;
            e->root = p_alt(&p);
            if (e->root < 0) break;
        }
        q->n++;
        if (!lex_is(&L, ",")) { lex_fail(&L, "expected ',' after equation %s", e->name); break; }
        lex_next(&L);
    }
    if (L.failed) return NULL;
    for (int i = 0; i < q->nnodes; i++)
        if (q->node[i].kind == BP_REF) {
            int k = ba_eq_find(q, p.refs[i]);
            if (k < 0) {
                snprintf(err, errlen, "line %d: unknown equation %s", q->node[i].b, p.refs[i]);
                return NULL;
            }
            q->node[i].a = k;
        }
    return q;
}

int ba_neqs(const ba_eqs *q) { return q->n; }

int ba_eq_find(const ba_eqs *q, const char *name) {
    for (int i = 0; i < q->n; i++)
        if (!strcmp(q->eq[i].name, name)) return i;
    return -1;
}

const ba_trace *ba_eq_trace(const ba_eqs *q, int i) { return q->eq[i].root < 0 ? &q->eq[i].trace : NULL; }
