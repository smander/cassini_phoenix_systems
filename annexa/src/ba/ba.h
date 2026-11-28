/* Behavior Algebra for annexa-node: semantics files, expressions, rules (attack
 * patterns P and specifications S), and equations (observed behaviours and the
 * checking process). docs/architecture.md section 1, docs/bundle-gate.md section B6. Load-time code may recurse
 * (depth-limited); evaluation and matching do not. */
#ifndef BA_H
#define BA_H
#include <stddef.h>
#include <stdint.h>
#include "util/pool.h"

#define BA_MAXF 80
#define BA_MAXVARS 16
#define BA_MAXSTATE 64
#define BA_MAXACTS 64
#define BA_NAME 32

/* ---- expressions: compiled postfix, evaluated with an explicit stack ---- */
typedef struct { uint8_t op; int32_t a; int64_t v; } ba_op;
typedef struct { int n; ba_op *ops; } ba_expr;

/* ---- semantics ---- */
enum { BA_EFF_SET, BA_EFF_ADD, BA_EFF_PRIM };
typedef struct { int kind, var; ba_expr *e; char prim[BA_NAME]; } ba_eff;   /* PRIM: var = written state var or -1, prim = the C primitive called */
typedef struct {
    char name[BA_NAME];
    int nf, event;
    char fname[BA_MAXF][BA_NAME];
    int64_t fdef[BA_MAXF];
    ba_expr *pre;
    int neff;
    ba_eff eff[16];
} ba_action;
typedef struct {
    int nact, nstate;
    ba_action *act;                       /* BA_MAXACTS */
    char sname[BA_MAXSTATE][BA_NAME];
    int64_t sinit[BA_MAXSTATE];
    uint8_t sconst[BA_MAXSTATE];
    uint64_t serial;                      /* unique per load: caches key on it, not on the address */
} ba_sem;

ba_sem *ba_sem_load(arena *, const char *text, size_t n, char *err, size_t errlen);
int ba_act(const ba_sem *, const char *name);
int ba_field(const ba_sem *, int act, const char *name);
int ba_nfields(const ba_sem *, int act);
const char *ba_field_name(const ba_sem *, int act, int i);
int64_t ba_field_default(const ba_sem *, int act, int i);
int ba_state(const ba_sem *, const char *name);
int ba_nstate(const ba_sem *);
int ba_set_const(ba_sem *, const char *name, int64_t v);
void ba_sem_init_state(const ba_sem *, int64_t *state);
int ba_act_is_event(const ba_sem *, int act);
int ba_act_prim_writes(const ba_sem *, int act, int var);   /* the action's primitive may write var */
int ba_act_calls(const ba_sem *, int act, const char *prim);   /* the action's effects call this primitive */
int ba_act_writes(const ba_sem *, int act, int var);        /* any effect (pure or primitive) writes var */
int ba_pre(const ba_sem *, int act, const int64_t *fields, const int64_t *state);   /* 1 enabled, 0 not, -1 error */
int ba_apply(const ba_sem *, int act, const int64_t *fields, int64_t *state);       /* pure effects; 0 or -1 */

ba_expr *ba_expr_compile(arena *, const char *text, const ba_sem *, int act, char *err, size_t errlen);
/* 0 ok, 1 division by zero (the condition counts as false), -1 malformed code */
int ba_expr_eval(const ba_expr *, const int64_t *fields, const int64_t *state, int64_t *vars, uint32_t *bound,
                 int64_t *out);

/* ---- observed behaviours ---- */
typedef struct { uint8_t act; int64_t f[BA_MAXF]; } ba_event;
typedef struct { ba_event *e; int n, cap; } ba_trace;

/* ---- rules ---- */
enum { BA_PATTERN = 1, BA_SPEC = 2 };
enum { BN_ATOM, BN_SEQ, BN_ALT, BN_STAR };
typedef struct {
    uint8_t kind, neg, nvars_unused;
    int16_t act;                 /* -1 = any action ('*') */
    ba_expr *pre, *post;
    int32_t a, b;                /* children (SEQ, ALT: a then b; STAR: a) */
} ba_node;
typedef struct {
    char name[64];
    int kind, root, nvars, line;
    struct ba_prog *prog;        /* compiled matcher program (match.c) */
} ba_rule;
typedef struct ba_rules {
    const ba_sem *sem;
    int n, nnodes;
    ba_rule *rule;
    ba_node *node;
} ba_rules;

/* Check one rule on one behaviour. P: fired = some stretch [first, last] matches.
 * S: fired = the whole behaviour does not conform; first = the event where no
 * continuation exists (n if it ended too early). work holds the per-event state and
 * the backtracking stack. Returns 0, or -1 when the budget or the work area runs out
 * (an error, never a silent no-match). */
typedef struct { int fired, first, last, div0; uint64_t steps; } ba_result;
int ba_match(const ba_rules *, int rule, const ba_trace *, void *work, size_t work_bytes, uint64_t budget,
             ba_result *);

ba_rules *ba_rules_load(arena *, const char *text, size_t n, const ba_sem *, char *err, size_t errlen);
int ba_nrules(const ba_rules *);
const char *ba_rule_name(const ba_rules *, int);
int ba_rule_kind(const ba_rules *, int);

/* ---- equations: B(name) = observed term | process ---- */
enum { BP_ACT, BP_REF, BP_SEQ, BP_ALT };
typedef struct { uint8_t kind; int16_t act; int32_t a, b; } ba_pnode;   /* REF: a = equation index */
typedef struct {
    char name[64];
    int line, root;              /* process root node, -1 for an observed term */
    ba_trace trace;              /* observed term */
} ba_eq;
typedef struct ba_eqs {
    const ba_sem *sem;
    int n, nnodes;
    ba_eq *eq;
    ba_pnode *node;
} ba_eqs;

ba_eqs *ba_eqs_load(arena *, const char *text, size_t n, const ba_sem *, char *err, size_t errlen);
int ba_neqs(const ba_eqs *);
int ba_eq_find(const ba_eqs *, const char *name);
const ba_trace *ba_eq_trace(const ba_eqs *, int i);     /* NULL for a process equation */

/* write B(name) = act(F=v, ...). ... .0, with absent fields left out; length or -1 */
int ba_write_eq(char *buf, size_t cap, const char *name, const ba_trace *, const ba_sem *);
#endif
