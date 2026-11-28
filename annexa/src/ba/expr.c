#include "util/sat.h"
#include "ba/expr_int.h"
#include <stdio.h>
#include <string.h>

enum { EX_INT, EX_FIELD, EX_STATE, EX_VAR, EX_UN, EX_BIN };
typedef struct ex { int kind, op, idx, line; int64_t v; struct ex *l, *r; } ex;

typedef struct { lexer *L; const ex_ctx *c; int depth; } P;

static ex *mk(P *p, int kind) {
    ex *e = arena_alloc(p->c->a, sizeof *e);
    if (!e) { lex_fail(p->L, "out of memory", NULL); return NULL; }
    e->kind = kind;
    e->line = p->L->tline;
    return e;
}

static ex *p_or(P *p);

static ex *p_primary(P *p) {
    lexer *L = p->L;
    if (L->failed) return NULL;
    if (++p->depth > 64) { lex_fail(L, "expression nested too deeply", NULL); return NULL; }
    ex *e = NULL;
    if (L->type == T_INT) {
        if ((e = mk(p, EX_INT))) e->v = L->ival;
        lex_next(L);
    } else if (L->type == T_ID) {
        const char *t = L->text;
        if (!strcmp(t, "true") || !strcmp(t, "false")) {
            if ((e = mk(p, EX_INT))) e->v = t[0] == 't';
        } else if (t[0] >= 'a' && t[0] <= 'z') {
            if (!p->c->vnames) { lex_fail(L, "pattern variable %s is not allowed here", t); return NULL; }
            int k;
            for (k = 0; k < *p->c->nv; k++)
                if (!strcmp(p->c->vnames[k], t)) break;
            if (k == *p->c->nv) {
                if (k >= BA_MAXVARS) { lex_fail(L, "more than 16 pattern variables in one rule", NULL); return NULL; }
                if (lex_name(L, p->c->vnames[k], t)) return NULL;
                (*p->c->nv)++;
            }
            if ((e = mk(p, EX_VAR))) e->idx = k;
        } else {
            int f = p->c->act >= 0 ? ba_field(p->c->sem, p->c->act, t) : -1;
            int s = f < 0 ? ba_state(p->c->sem, t) : -1;
            if (f < 0 && s < 0) {
                lex_fail(L, p->c->act >= 0 ? "unknown field %s" : "unknown name %s", t);
                return NULL;
            }
            if ((e = mk(p, f >= 0 ? EX_FIELD : EX_STATE))) e->idx = f >= 0 ? f : s;
        }
        lex_next(L);
    } else if (lex_accept(L, "(")) {
        e = p_or(p);
        lex_expect(L, ")");
    } else if (lex_is(L, "-") || lex_is(L, "!")) {
        int op = lex_is(L, "-") ? OP_NEG : OP_NOT;
        lex_next(L);
        ex *x = p_primary(p);
        if (x && (e = mk(p, EX_UN))) { e->op = op; e->l = x; }
    } else {
        lex_fail(L, L->type == T_EOF ? "expected an expression, found the end" : "expected an expression at '%s'",
                 L->text);
    }
    p->depth--;
    return L->failed ? NULL : e;
}

typedef struct { const char *tok; int op; } binop;
static const binop MUL[] = {{"*", OP_MUL}, {"/", OP_DIV}, {"%", OP_MOD}, {0, 0}};
static const binop ADD[] = {{"+", OP_ADD}, {"-", OP_SUB}, {0, 0}};
static const binop REL[] = {{"<", OP_LT}, {"<=", OP_LE}, {">", OP_GT}, {">=", OP_GE}, {0, 0}};
static const binop EQ[] = {{"==", OP_EQ}, {"!=", OP_NE}, {0, 0}};
static const binop AND[] = {{"&&", OP_AND_JZ}, {0, 0}};
static const binop OR[] = {{"||", OP_OR_JNZ}, {0, 0}};
static const binop *LEVELS[] = {OR, AND, EQ, REL, ADD, MUL};

static ex *p_level(P *p, int lv) {
    if (lv == 6) return p_primary(p);
    ex *l = p_level(p, lv + 1);
    for (;;) {
        if (!l || p->L->failed) return NULL;
        const binop *b = LEVELS[lv];
        while (b->tok && !lex_is(p->L, b->tok)) b++;
        if (!b->tok) return l;
        lex_next(p->L);
        ex *r = p_level(p, lv + 1), *e;
        if (!r || !(e = mk(p, EX_BIN))) return NULL;
        e->op = b->op;
        e->l = l;
        e->r = r;
        l = e;
    }
}

static ex *p_or(P *p) { return p_level(p, 0); }

/* ---- binding analysis and code generation ---- */
typedef struct { ba_op ops[512]; int n, depth, maxdepth; lexer *L; const ex_ctx *c; } G;

static int emit(G *g, int op, int32_t a, int64_t v, int dstack) {
    if (g->n >= 512) { lex_fail(g->L, "expression too long", NULL); return -1; }
    g->ops[g->n] = (ba_op){(uint8_t)op, a, v};
    g->depth += dstack;
    if (g->depth > g->maxdepth) g->maxdepth = g->depth;
    return g->n++;
}

static int uses_ok(G *g, const ex *e, uint32_t bound) {
    if (!e) return 1;
    if (e->kind == EX_VAR && !(bound & (1u << e->idx))) {
        g->L->tline = e->line;
        lex_fail(g->L, "%s may be unbound", g->c->vnames[e->idx]);
        return 0;
    }
    return uses_ok(g, e->l, bound) && uses_ok(g, e->r, bound);
}

static void gen(G *g, const ex *e) {
    if (g->L->failed || !e) return;
    switch (e->kind) {
    case EX_INT: emit(g, OP_INT, 0, e->v, 1); break;
    case EX_FIELD: emit(g, OP_FIELD, e->idx, 0, 1); break;
    case EX_STATE: emit(g, OP_STATE, e->idx, 0, 1); break;
    case EX_VAR: emit(g, OP_VAR, e->idx, 0, 1); break;
    case EX_UN: gen(g, e->l); emit(g, e->op, 0, 0, 0); break;
    case EX_BIN:
        if (e->op == OP_AND_JZ || e->op == OP_OR_JNZ) {
            gen(g, e->l);
            int j = emit(g, e->op, 0, 0, -1);
            gen(g, e->r);
            if (j >= 0) g->ops[j].a = g->n;
            emit(g, OP_BOOL, 0, 0, 0);
        } else {
            gen(g, e->l);
            gen(g, e->r);
            emit(g, e->op, 0, 0, -1);
        }
        break;
    }
}

/* top-level conjuncts, left to right */
static int conjuncts(const ex *e, const ex **out, int n) {
    if (e->kind == EX_BIN && e->op == OP_AND_JZ) {
        n = conjuncts(e->l, out, n);
        return n < 0 ? n : conjuncts(e->r, out, n);
    }
    if (n >= 64) return -1;
    out[n] = e;
    return n + 1;
}

ba_expr *ex_parse(lexer *L, const ex_ctx *c, uint32_t *bound, int allow_bind) {
    P p = {L, c, 0};
    ex *e = p_or(&p);
    if (!e || L->failed) return NULL;
    static G g;
    memset(&g, 0, sizeof g);
    g.L = L;
    g.c = c;
    const ex *cj[64];
    int n = conjuncts(e, cj, 0);
    if (n < 0) { lex_fail(L, "too many conjuncts", NULL); return NULL; }
    int jumps[64], nj = 0;
    for (int k = 0; k < n; k++) {
        const ex *x = cj[k];
        if (allow_bind && x->kind == EX_BIN && x->op == OP_EQ && x->l->kind == EX_VAR) {
            if (!uses_ok(&g, x->r, *bound)) return NULL;
            gen(&g, x->r);
            emit(&g, OP_BIND, x->l->idx, 0, 0);
            *bound |= 1u << x->l->idx;
        } else {
            if (!uses_ok(&g, x, *bound)) return NULL;
            gen(&g, x);
        }
        if (k < n - 1) jumps[nj++] = emit(&g, OP_AND_JZ, 0, 0, -1);
    }
    for (int k = 0; k < nj; k++)
        if (jumps[k] >= 0) g.ops[jumps[k]].a = g.n;
    if (n > 1) emit(&g, OP_BOOL, 0, 0, 0);
    if (L->failed) return NULL;
    if (g.maxdepth > 32) { lex_fail(L, "expression too deep", NULL); return NULL; }
    ba_expr *x = arena_alloc(c->a, sizeof *x);
    ba_op *ops = arena_alloc(c->a, sizeof(ba_op) * (size_t)g.n);
    if (!x || !ops) { lex_fail(L, "out of memory", NULL); return NULL; }
    memcpy(ops, g.ops, sizeof(ba_op) * (size_t)g.n);
    x->n = g.n;
    x->ops = ops;
    return x;
}

ba_expr *ba_expr_compile(arena *a, const char *text, const ba_sem *s, int act, char *err, size_t errlen) {
    lexer L;
    lex_init(&L, text, strlen(text), 0, err, errlen);
    ex_ctx c = {a, s, act, NULL, NULL};
    uint32_t bound = 0;
    ba_expr *e = ex_parse(&L, &c, &bound, 0);
    if (e && L.type != T_EOF) { lex_fail(&L, "unexpected '%s' after the expression", L.text); return NULL; }
    return e;
}

/* Saturating arithmetic: a sum past INT64_MAX stays INT64_MAX, so an attacker's huge
 * offset can never wrap round and look small (OFF + LEN > TOTAL still holds). */
static int64_t ADDW(int64_t x, int64_t y) { return sat_add(x, y); }
static int64_t SUBW(int64_t x, int64_t y) { return sat_sub(x, y); }
static int64_t MULW(int64_t x, int64_t y) {
    if (x == 0 || y == 0) return 0;
    int neg = (x < 0) != (y < 0);
    uint64_t ax = x < 0 ? (uint64_t)0 - (uint64_t)x : (uint64_t)x, ay = y < 0 ? (uint64_t)0 - (uint64_t)y : (uint64_t)y;
    if (ax > (uint64_t)INT64_MAX / ay) return neg ? INT64_MIN : INT64_MAX;
    int64_t r = (int64_t)(ax * ay);
    return neg ? -r : r;
}

int ba_expr_eval(const ba_expr *e, const int64_t *f, const int64_t *st, int64_t *vars, uint32_t *bound, int64_t *out) {
    int64_t s[33];
    int sp = 0;
    for (int pc = 0; pc < e->n; pc++) {
        const ba_op *o = &e->ops[pc];
        int64_t x, y;
        switch (o->op) {
        case OP_INT: s[sp++] = o->v; break;
        case OP_FIELD: s[sp++] = f[o->a]; break;
        case OP_STATE: s[sp++] = st[o->a]; break;
        case OP_VAR: s[sp++] = vars[o->a]; break;
        case OP_BIND:
            x = s[--sp];
            if (*bound & (1u << o->a)) s[sp++] = vars[o->a] == x;
            else { vars[o->a] = x; *bound |= 1u << o->a; s[sp++] = 1; }
            break;
        case OP_NEG: s[sp - 1] = SUBW(0, s[sp - 1]); break;
        case OP_NOT: s[sp - 1] = !s[sp - 1]; break;
        case OP_AND_JZ:
            if (s[sp - 1] == 0) pc = o->a - 1;
            else sp--;
            break;
        case OP_OR_JNZ:
            if (s[sp - 1] != 0) { s[sp - 1] = 1; pc = o->a - 1; }
            else sp--;
            break;
        case OP_BOOL: s[sp - 1] = s[sp - 1] != 0; break;
        default:
            y = s[--sp];
            x = s[sp - 1];
            switch (o->op) {
            case OP_ADD: x = ADDW(x, y); break;
            case OP_SUB: x = SUBW(x, y); break;
            case OP_MUL: x = MULW(x, y); break;
            case OP_DIV:
            case OP_MOD:
                if (y == 0 || (x == INT64_MIN && y == -1)) return 1;
                x = o->op == OP_DIV ? x / y : x % y;
                break;
            case OP_EQ: x = x == y; break;
            case OP_NE: x = x != y; break;
            case OP_LT: x = x < y; break;
            case OP_LE: x = x <= y; break;
            case OP_GT: x = x > y; break;
            case OP_GE: x = x >= y; break;
            default: return -1;
            }
            s[sp - 1] = x;
        }
        if (sp < 0 || sp > 32) return -1;
    }
    if (sp != 1) return -1;
    *out = s[0];
    return 0;
}
