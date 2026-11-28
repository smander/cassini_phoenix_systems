#include <stdio.h>
#include <string.h>
#include "ba/expr_int.h"

int ba_act(const ba_sem *s, const char *name) {
    for (int i = 0; s && i < s->nact; i++)
        if (!strcmp(s->act[i].name, name)) return i;
    return -1;
}

int ba_field(const ba_sem *s, int act, const char *name) {
    if (!s || act < 0 || act >= s->nact) return -1;
    for (int i = 0; i < s->act[act].nf; i++)
        if (!strcmp(s->act[act].fname[i], name)) return i;
    return -1;
}

int ba_nfields(const ba_sem *s, int act) { return act >= 0 && act < s->nact ? s->act[act].nf : 0; }
const char *ba_field_name(const ba_sem *s, int act, int i) { return s->act[act].fname[i]; }
int64_t ba_field_default(const ba_sem *s, int act, int i) { return s->act[act].fdef[i]; }

int ba_state(const ba_sem *s, const char *name) {
    for (int i = 0; s && i < s->nstate; i++)
        if (!strcmp(s->sname[i], name)) return i;
    return -1;
}

int ba_nstate(const ba_sem *s) { return s->nstate; }

int ba_set_const(ba_sem *s, const char *name, int64_t v) {
    int k = ba_state(s, name);
    if (k < 0 || !s->sconst[k]) return -1;
    s->sinit[k] = v;
    return 0;
}

void ba_sem_init_state(const ba_sem *s, int64_t *st) {
    memset(st, 0, sizeof(int64_t) * BA_MAXSTATE);
    for (int i = 0; i < s->nstate; i++) st[i] = s->sinit[i];
}

int ba_act_is_event(const ba_sem *s, int act) { return s->act[act].event; }

int ba_act_prim_writes(const ba_sem *s, int act, int var) {
    for (int i = 0; i < s->act[act].neff; i++)
        if (s->act[act].eff[i].kind == BA_EFF_PRIM && s->act[act].eff[i].var == var) return 1;
    return 0;
}

int ba_act_calls(const ba_sem *s, int act, const char *prim) {
    for (int i = 0; i < s->act[act].neff; i++)
        if (s->act[act].eff[i].kind == BA_EFF_PRIM && !strcmp(s->act[act].eff[i].prim, prim)) return 1;
    return 0;
}

int ba_act_writes(const ba_sem *s, int act, int var) {
    for (int i = 0; i < s->act[act].neff; i++)
        if (s->act[act].eff[i].var == var) return 1;
    return 0;
}

int ba_pre(const ba_sem *s, int act, const int64_t *f, const int64_t *st) {
    const ba_expr *e = s->act[act].pre;
    if (!e) return 1;
    int64_t vars[BA_MAXVARS], out = 0;
    uint32_t bound = 0;
    int r = ba_expr_eval(e, f, st, vars, &bound, &out);
    if (r < 0) return -1;
    return r == 0 && out != 0;
}

int ba_apply(const ba_sem *s, int act, const int64_t *f, int64_t *st) {
    const ba_action *a = &s->act[act];
    for (int i = 0; i < a->neff; i++) {
        const ba_eff *e = &a->eff[i];
        if (e->kind == BA_EFF_PRIM) continue;
        int64_t vars[BA_MAXVARS], v = 0;
        uint32_t bound = 0;
        if (ba_expr_eval(e->e, f, st, vars, &bound, &v) != 0) return -1;
        st[e->var] = e->kind == BA_EFF_ADD ? (int64_t)((uint64_t)st[e->var] + (uint64_t)v) : v;
    }
    return 0;
}

static int add_state(lexer *L, ba_sem *s, const char *name, int64_t v, int is_const) {
    if (ba_state(s, name) >= 0) { lex_fail(L, "duplicate state %s", name); return -1; }
    if (s->nstate >= BA_MAXSTATE) { lex_fail(L, "too many state variables", NULL); return -1; }
    if (lex_name(L, s->sname[s->nstate], name)) return -1;
    s->sinit[s->nstate] = v;
    s->sconst[s->nstate++] = (uint8_t)is_const;
    return 0;
}

static int signed_int(lexer *L, int64_t *v) {
    int neg = lex_accept(L, "-");
    if (L->type != T_INT) { lex_fail(L, "expected a number", NULL); return -1; }
    *v = neg ? -L->ival : L->ival;
    lex_next(L);
    return 0;
}

/* skip a primitive call's argument list: name ( ... ) */
static void skip_call(lexer *L) {
    lex_next(L);   /* name */
    lex_expect(L, "(");
    int d = 1;
    while (!L->failed && L->type != T_EOF && d > 0) {
        if (lex_is(L, "(")) d++;
        if (lex_is(L, ")")) d--;
        lex_next(L);
    }
}

static int peek_call(const lexer *L) {
    if (L->type != T_ID) return 0;
    lexer c = *L;
    lex_next(&c);
    return lex_is(&c, "(");
}

ba_sem *ba_sem_load(arena *a, const char *text, size_t n, char *err, size_t errlen) {
    ba_sem *s = arena_alloc(a, sizeof *s);
    if (!s || !(s->act = arena_alloc(a, sizeof(ba_action) * BA_MAXACTS))) {
        snprintf(err, errlen, "out of memory");
        return NULL;
    }
    lexer L;
    lex_init(&L, text, n, 1, err, errlen);
    char deff[BA_MAXF][BA_NAME];
    int ndeff = 0;
    while (!L.failed && L.type != T_EOF) {
        if (L.type == T_NL) { lex_next(&L); continue; }
        if (L.type != T_ID) { lex_fail(&L, "expected a declaration, found '%s'", L.text); break; }
        if (!strcmp(L.text, "state") || !strcmp(L.text, "const")) {
            int is_const = L.text[0] == 'c';
            lex_next(&L);
            if (L.type != T_ID) { lex_fail(&L, "expected a name", NULL); break; }
            char name[BA_NAME];
            if (lex_name(&L, name, L.text)) return NULL;
            lex_next(&L);
            int64_t v = 0;
            if (!is_const && (!lex_expect(&L, "=") || signed_int(&L, &v))) break;
            add_state(&L, s, name, v, is_const);
        } else if (!strcmp(L.text, "fields")) {
            lex_next(&L);
            ndeff = 0;
            do {
                if (L.type != T_ID || ndeff >= BA_MAXF) { lex_fail(&L, "expected a field name", NULL); break; }
                if (lex_name(&L, deff[ndeff++], L.text)) return NULL;
                lex_next(&L);
            } while (lex_accept(&L, ","));
        } else {
            int event = 0;
            if (!strcmp(L.text, "event")) { event = 1; lex_next(&L); }
            if (L.type != T_ID) { lex_fail(&L, "expected an action name", NULL); break; }
            if (ba_act(s, L.text) >= 0) { lex_fail(&L, "duplicate action %s", L.text); break; }
            if (s->nact >= BA_MAXACTS) { lex_fail(&L, "too many actions", NULL); break; }
            int ai = s->nact++;
            ba_action *ac = &s->act[ai];
            if (lex_name(&L, ac->name, L.text)) return NULL;
            ac->event = event;
            lex_next(&L);
            if (lex_accept(&L, "(")) {
                while (!L.failed && !lex_is(&L, ")")) {
                    if (L.type != T_ID || ac->nf >= BA_MAXF) { lex_fail(&L, "expected a field name", NULL); break; }
                    if (ba_field(s, ai, L.text) >= 0) { lex_fail(&L, "duplicate field %s", L.text); break; }
                    if (lex_name(&L, ac->fname[ac->nf], L.text)) return NULL;
                    lex_next(&L);
                    if (lex_accept(&L, "=") && signed_int(&L, &ac->fdef[ac->nf])) break;
                    ac->nf++;
                    if (!lex_accept(&L, ",")) break;
                }
                lex_expect(&L, ")");
            } else {
                for (int k = 0; k < ndeff; k++) if (lex_name(&L, ac->fname[ac->nf++], deff[k])) return NULL;
            }
            if (!lex_expect(&L, ":")) break;
            ex_ctx c = {a, s, ai, NULL, NULL};
            uint32_t bound = 0;
            if (!(ac->pre = ex_parse(&L, &c, &bound, 0))) break;
            if (!lex_expect(&L, "->")) break;
            while (!L.failed && L.type != T_NL && L.type != T_EOF) {
                if (ac->neff >= 16) { lex_fail(&L, "too many effects", NULL); break; }
                ba_eff *e = &ac->eff[ac->neff];
                if (L.type == T_INT) { lex_next(&L); }
                else if (peek_call(&L)) {
                    e->kind = BA_EFF_PRIM;
                    e->var = -1;
                    if (lex_name(&L, e->prim, L.text)) return NULL;
                    skip_call(&L);
                    ac->neff++;
                }
                else if (L.type == T_ID) {
                    e->var = ba_state(s, L.text);
                    if (e->var < 0) { lex_fail(&L, "unknown state %s", L.text); break; }
                    if (s->sconst[e->var]) { lex_fail(&L, "%s is a constant", L.text); break; }
                    lex_next(&L);
                    int add = lex_is(&L, "+=");
                    if (!lex_accept(&L, ":=") && !lex_accept(&L, "+=")) { lex_fail(&L, "expected ':=' or '+='", NULL); break; }
                    if (peek_call(&L)) {
                        e->kind = BA_EFF_PRIM;
                        if (lex_name(&L, e->prim, L.text)) return NULL;
                        skip_call(&L);
                    }
                    else {
                        e->kind = add ? BA_EFF_ADD : BA_EFF_SET;
                        if (!(e->e = ex_parse(&L, &c, &bound, 0))) break;
                    }
                    ac->neff++;
                } else { lex_fail(&L, "bad effect at '%s'", L.text); break; }
                if (!lex_accept(&L, ",")) break;
            }
            if (!L.failed && L.type != T_NL && L.type != T_EOF) lex_fail(&L, "unexpected '%s' after the effects", L.text);
        }
    }
    if (L.failed) return NULL;
    /* a field may not share a name with a state variable: conditions would read the field */
    for (int i = 0; i < s->nact; i++)
        for (int k = 0; k < s->act[i].nf; k++)
            if (ba_state(s, s->act[i].fname[k]) >= 0) {
                snprintf(err, errlen, "field %s of action %s has the name of a state variable", s->act[i].fname[k],
                         s->act[i].name);
                return NULL;
            }
    static uint64_t loads;
    s->serial = ++loads;
    return s;
}
