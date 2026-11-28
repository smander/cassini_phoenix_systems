/* Matcher for BA rules: each rule is compiled to a small program (atom tests, splits,
 * jumps, star progress marks) and run by a backtracking machine with an explicit
 * stack and a trail, so matching never recurses and every step is counted. */
#include <stdio.h>
#include <string.h>
#include "ba/expr_int.h"

enum { I_ATOM, I_SPLIT, I_JMP, I_MARK, I_PROGRESS, I_MATCH };
typedef struct { uint8_t op, neg; int16_t act; int32_t x, y; const ba_expr *pre, *post; } instr;
typedef struct ba_prog { int n, nslots, nus; instr *code; int16_t us[BA_MAXSTATE]; } ba_prog;

typedef struct { instr code[2048]; int n, nslots, fail; } C;

static int at(C *c, int op) {
    if (c->n >= 2048) { c->fail = 1; return 0; }
    memset(&c->code[c->n], 0, sizeof c->code[0]);
    c->code[c->n].op = (uint8_t)op;
    return c->n++;
}

static void gen(C *c, const ba_rules *r, int ni) {
    if (c->fail || ni < 0) return;
    const ba_node *x = &r->node[ni];
    int a, b, j;
    switch (x->kind) {
    case BN_ATOM:
        a = at(c, I_ATOM);
        c->code[a].act = x->act;
        c->code[a].neg = x->neg;
        c->code[a].pre = x->pre;
        c->code[a].post = x->post;
        break;
    case BN_SEQ:
        gen(c, r, x->a);
        gen(c, r, x->b);
        break;
    case BN_ALT:
        a = at(c, I_SPLIT);
        c->code[a].x = c->n;
        gen(c, r, x->a);
        j = at(c, I_JMP);
        c->code[a].y = c->n;
        gen(c, r, x->b);
        c->code[j].x = c->n;
        break;
    case BN_STAR: {   /* lazy: try to leave first, so P finds the shortest stretch */
        int slot = c->nslots++;
        a = at(c, I_SPLIT);
        b = at(c, I_MARK);
        c->code[b].x = slot;
        c->code[a].y = b;
        gen(c, r, x->a);
        int p = at(c, I_PROGRESS);
        c->code[p].x = slot;
        j = at(c, I_JMP);
        c->code[j].x = a;
        c->code[a].x = c->n;
        break;
    }
    }
}

static void note_state(ba_prog *p, const ba_expr *e) {
    for (int i = 0; e && i < e->n; i++)
        if (e->ops[i].op == OP_STATE) {
            int k;
            for (k = 0; k < p->nus && p->us[k] != e->ops[i].a; k++) {}
            if (k == p->nus) p->us[p->nus++] = (int16_t)e->ops[i].a;
        }
}

int ba_compile_rule(arena *a, ba_rules *r, int rule, char *err, size_t errlen) {
    static C c;
    memset(&c, 0, sizeof c);
    gen(&c, r, r->rule[rule].root);
    at(&c, I_MATCH);
    if (c.fail || c.nslots > 64) {
        snprintf(err, errlen, "line %d: rule %s is too large", r->rule[rule].line, r->rule[rule].name);
        return -1;
    }
    ba_prog *p = arena_alloc(a, sizeof *p);
    instr *code = arena_alloc(a, sizeof(instr) * (size_t)c.n);
    if (!p || !code) { snprintf(err, errlen, "out of memory"); return -1; }
    memcpy(code, c.code, sizeof(instr) * (size_t)c.n);
    p->n = c.n;
    p->nslots = c.nslots;
    p->code = code;
    for (int i = 0; i < c.n; i++) {
        note_state(p, code[i].pre);
        note_state(p, code[i].post);
    }
    r->rule[rule].prog = p;
    return 0;
}

typedef struct { int32_t pc, pos, trail; } frame;
typedef struct { uint8_t kind; uint8_t idx; int32_t old; uint32_t mask; } trail_e;

int ba_match(const ba_rules *r, int rule, const ba_trace *t, void *work, size_t wbytes, uint64_t budget,
             ba_result *res) {
    const ba_prog *p = r->rule[rule].prog;
    const ba_sem *sem = r->sem;
    int spec = r->rule[rule].kind == BA_SPEC, n = t->n;
    memset(res, 0, sizeof *res);
    res->first = res->last = -1;
    /* per-event values of the states this rule reads, before and after each event */
    size_t need = sizeof(int64_t) * (size_t)p->nus * 2 * (size_t)(n + 1);
    if (need + 64 * (sizeof(frame) + sizeof(trail_e)) > wbytes) return -1;
    int64_t *sv = work;
    int64_t st[BA_MAXSTATE];
    ba_sem_init_state(sem, st);
    for (int i = 0; i < n; i++) {
        for (int k = 0; k < p->nus; k++) sv[(2 * i) * p->nus + k] = st[p->us[k]];
        if (ba_apply(sem, t->e[i].act, t->e[i].f, st) != 0) return -1;
        for (int k = 0; k < p->nus; k++) sv[(2 * i + 1) * p->nus + k] = st[p->us[k]];
    }
    size_t rest = wbytes - need;
    size_t nf = rest / 2 / sizeof(frame), nt = rest / 2 / sizeof(trail_e);
    frame *fs = (frame *)((char *)work + need);
    trail_e *tr = (trail_e *)((char *)fs + nf * sizeof(frame));
    int far = 0;
    int last_start = spec ? 0 : n - 1;
    for (int start = 0; start <= last_start; start++) {
        int64_t vars[BA_MAXVARS] = {0}, slots[64];
        for (int k = 0; k < 64; k++) slots[k] = -1;
        uint32_t bound = 0;
        size_t sp = 0, tp = 0;
        int pc = 0, pos = start;
        for (;;) {
            if (++res->steps > budget) return -1;
            const instr *in = &p->code[pc];
            int ok = 1;
            switch (in->op) {
            case I_MATCH:
                if ((spec && pos == n) || (!spec && pos > start)) {
                    res->fired = !spec;
                    if (!spec) { res->first = start; res->last = pos - 1; }
                    return 0;
                }
                ok = 0;
                break;
            case I_JMP: pc = in->x; continue;
            case I_SPLIT:
                if (sp >= nf) return -1;
                fs[sp++] = (frame){in->y, pos, (int32_t)tp};
                pc = in->x;
                continue;
            case I_MARK:
                if (tp >= nt) return -1;
                tr[tp++] = (trail_e){1, (uint8_t)in->x, (int32_t)slots[in->x], 0};
                slots[in->x] = pos;
                pc++;
                continue;
            case I_PROGRESS:
                ok = slots[in->x] != pos;
                break;
            case I_ATOM: {
                if (pos >= n) { ok = 0; break; }
                const ba_event *e = &t->e[pos];
                if (in->act >= 0) ok = in->neg ? e->act != in->act : e->act == in->act;
                if (!ok) break;
                int64_t s[BA_MAXSTATE], out;
                uint32_t before = bound;
                for (int k = 0; k < p->nus; k++) s[p->us[k]] = sv[(2 * pos) * p->nus + k];
                if (in->pre) {
                    int rc = ba_expr_eval(in->pre, e->f, s, vars, &bound, &out);
                    if (rc == 1) res->div0++;
                    if (rc < 0) return -1;
                    ok = rc == 0 && out != 0;
                }
                if (ok && in->post) {
                    for (int k = 0; k < p->nus; k++) s[p->us[k]] = sv[(2 * pos + 1) * p->nus + k];
                    int rc = ba_expr_eval(in->post, e->f, s, vars, &bound, &out);
                    if (rc == 1) res->div0++;
                    if (rc < 0) return -1;
                    ok = rc == 0 && out != 0;
                }
                if (bound != before) {
                    if (tp >= nt) return -1;
                    tr[tp++] = (trail_e){0, 0, 0, before};
                }
                if (ok) pos++;
                break;
            }
            }
            if (ok) { pc++; continue; }
            if (in->op == I_ATOM && pos > far) far = pos;   /* furthest event with no continuation */
            if (sp == 0) break;
            frame f = fs[--sp];
            while (tp > (size_t)f.trail) {
                trail_e *x = &tr[--tp];
                if (x->kind == 0) bound = x->mask;
                else slots[x->idx] = x->old;
            }
            pc = f.pc;
            pos = f.pos;
        }
    }
    if (spec) { res->fired = 1; res->first = res->last = far; }
    return 0;
}

int ba_write_eq(char *buf, size_t cap, const char *name, const ba_trace *t, const ba_sem *s) {
    size_t k = 0;
    int m = snprintf(buf, cap, "B(%s) = ", name);
    if (m < 0 || (size_t)m >= cap) return -1;
    k = (size_t)m;
    for (int i = 0; i < t->n; i++) {
        const ba_action *a = &s->act[t->e[i].act];
        m = snprintf(buf + k, cap - k, "%s(", a->name);
        if (m < 0 || (size_t)m >= cap - k) return -1;
        k += (size_t)m;
        int first = 1;
        for (int f = 0; f < a->nf; f++) {
            if (t->e[i].f[f] == a->fdef[f]) continue;
            m = snprintf(buf + k, cap - k, "%s%s=%lld", first ? "" : ",", a->fname[f], (long long)t->e[i].f[f]);
            if (m < 0 || (size_t)m >= cap - k) return -1;
            k += (size_t)m;
            first = 0;
        }
        m = snprintf(buf + k, cap - k, ").");
        if (m < 0 || (size_t)m >= cap - k) return -1;
        k += (size_t)m;
    }
    m = snprintf(buf + k, cap - k, "0,\n");
    if (m < 0 || (size_t)m >= cap - k) return -1;
    return (int)(k + (size_t)m);
}
