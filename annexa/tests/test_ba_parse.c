#include "t.h"
#include <stdint.h>
#include <stdlib.h>
#include "ba/ba.h"
#include "plat/plat.h"

static arena A;
static char err[256];
static uint8_t buf[1 << 18];

static ba_sem *sem_file(const char *path) {
    size_t n = 0;
    if (plat_read_file(path, buf, sizeof buf, &n)) return NULL;
    return ba_sem_load(&A, (const char *)buf, n, err, sizeof err);
}

static ba_rules *rules_text(const char *text, const ba_sem *s) {
    return ba_rules_load(&A, text, strlen(text), s, err, sizeof err);
}

static ba_rules *rules_file(const char *path, const ba_sem *s) {
    size_t n = 0;
    if (plat_read_file(path, buf, sizeof buf, &n)) return NULL;
    return ba_rules_load(&A, (const char *)buf, n, s, err, sizeof err);
}

TEST(test_bp_sem_v3) {
    ba_sem *s = sem_file("constraints/bp/bp.sem");
    if (!s) fprintf(stderr, "%s\n", err);
    CHECK(s != NULL);
    int rf = ba_act(s, "receiveFrag");
    CHECK(rf >= 0);
    CHECK(ba_act(s, "storeFrag") >= 0);
    CHECK(ba_act(s, "holdFrag") >= 0);
    CHECK(ba_act(s, "unit") >= 0);
    CHECK_EQ_INT(ba_act(s, "nope"), -1);
    CHECK(ba_nfields(s, rf) >= 52);
    CHECK_EQ_INT(ba_field(s, rf, "OFF"), 0);
    CHECK(ba_field(s, rf, "PREV_CL") > 0);
    CHECK_EQ_INT(ba_field(s, rf, "NOPE"), -1);
    CHECK_EQ_STR(ba_field_name(s, rf, 0), "OFF");
    CHECK_EQ_INT(ba_field_default(s, rf, ba_field(s, rf, "HOPS")), -1);
    CHECK_EQ_INT(ba_field_default(s, rf, ba_field(s, rf, "PREV_BLK")), 0);
    CHECK(ba_state(s, "HELD") >= 0);
    CHECK(ba_state(s, "SKEW_MS") >= 0);
    CHECK_EQ_INT(ba_set_const(s, "SKEW_MS", 5000), 0);
    CHECK(ba_set_const(s, "HELD", 1) != 0);              /* HELD is state, not a constant */
}

TEST(test_old_rule_files_load) {
    ba_sem *s = sem_file("constraints/bp/bp.sem");
    ba_rules *r = rules_file("constraints/bp/ba-v1.pat", s);
    if (!r) fprintf(stderr, "%s\n", err);
    CHECK(r != NULL);
    CHECK_EQ_INT(ba_nrules(r), 5);
    CHECK_EQ_STR(ba_rule_name(r, 0), "conflicting_total");
    CHECK_EQ_STR(ba_rule_name(r, 4), "partial_store_over_budget");
    CHECK_EQ_INT(ba_rule_kind(r, 0), BA_PATTERN);
    r = rules_file("constraints/bp/ba-v2.pat", s);
    CHECK(r != NULL);
    CHECK_EQ_INT(ba_nrules(r), 6);
    CHECK_EQ_STR(ba_rule_name(r, 5), "hdr_total_mismatch");
}

TEST(test_spec_and_names) {
    ba_sem *s = sem_file("constraints/bp/bp.sem");
    ba_rules *r = rules_text(
        "S(legal_set) = B('receiveFrag', [t == TOTAL && d == DST_NODE && p == PREV_CL, 1]) .\n"
        "  B('receiveFrag', [TOTAL == t && DST_NODE == d && PREV_CL == p, 1])* .\n"
        "  B('storeFrag', [OFF == 0 && LEN == 0, 1]) . B('storeFrag', [OVL_DIFF == 0, 1])* ,\n"
        "P(CWE-20-version) = B(!'storeFrag') . B('*')* . B('holdFrag', [1, HELD > 65536]),\n", s);
    if (!r) fprintf(stderr, "%s\n", err);
    CHECK(r != NULL);
    CHECK_EQ_INT(ba_nrules(r), 2);
    CHECK_EQ_INT(ba_rule_kind(r, 0), BA_SPEC);
    CHECK_EQ_STR(ba_rule_name(r, 1), "CWE-20-version");
}

static int fails_with(const ba_sem *s, const char *text, const char *want, int line) {
    char lw[32];
    if (rules_text(text, s)) { fprintf(stderr, "accepted: %s\n", text); return 0; }
    snprintf(lw, sizeof lw, "line %d", line);
    if (!strstr(err, want) || !strstr(err, lw)) { fprintf(stderr, "error was: %s\n", err); return 0; }
    return 1;
}

TEST(test_parse_errors) {
    ba_sem *s = sem_file("constraints/bp/bp.sem");
    CHECK(fails_with(s, "# c\nP(x) = B('nope', [1, 1]),\n", "unknown action nope", 2));
    CHECK(fails_with(s, "P(x) = B('receiveFrag', [FOO == 1, 1]),\n", "unknown field FOO", 1));
    CHECK(fails_with(s, "\n\nP(x) = (B('receiveFrag',[1,1]) + B('receiveFrag',[o == OFF,1])) . B('storeFrag',[OFF > o,1]),\n",
                     "o may be unbound", 3));
    CHECK(fails_with(s, "P(x) = B('receiveFrag', [OFF > 0, 1])\nP(y) = B('storeFrag'),\n", "expected ','", 2));
    CHECK(fails_with(s, "P(x) = B('storeFrag'),\nP(x) = B('storeFrag'),\n", "duplicate rule x", 2));
    CHECK(fails_with(s, "P(x) = B('storeFrag', [o > OFF, 1]),\n", "o may be unbound", 1));
    CHECK(fails_with(s, "P(x) = B('storeFrag', [OFF > , 1]),\n", "expected", 1));
    /* a variable bound inside a star is not bound after it */
    CHECK(fails_with(s, "P(x) = B('storeFrag', [o == OFF, 1])* . B('storeFrag', [OFF > o, 1]),\n", "o may be unbound", 1));
    /* a name that does not fit is refused, never truncated */
    const char *longsem = "state ABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456789 = 0\n";
    CHECK(ba_sem_load(&A, longsem, strlen(longsem), err, sizeof err) == NULL);
    CHECK(strstr(err, "longer than 31") != NULL);
    /* a field that shadows a state variable is refused (it would hide the state in conditions) */
    const char *shadowing = "fields SET, TAINT\nstate TAINT = 0\npass : TAINT <= 0 ->\n";
    CHECK(ba_sem_load(&A, shadowing, strlen(shadowing), err, sizeof err) == NULL);
    CHECK(strstr(err, "field TAINT of action pass") != NULL);
    /* bound on both branches of a choice: fine */
    CHECK(rules_text("P(x) = (B('storeFrag',[o == OFF,1]) + B('receiveFrag',[o == LEN,1])) . B('storeFrag',[OFF > o,1]),", s) != NULL);
}

TEST(test_expr_eval) {
    ba_sem *s = sem_file("constraints/bp/bp.sem");
    int rf = ba_act(s, "receiveFrag");
    ba_expr *e = ba_expr_compile(&A, "HDR + 16 != TOTAL", s, rf, err, sizeof err);
    CHECK(e != NULL);
    int64_t f[BA_MAXF] = {0}, st[BA_MAXSTATE] = {0}, vars[BA_MAXVARS] = {0}, out = 7;
    uint32_t bound = 0;
    f[ba_field(s, rf, "HDR")] = -1;
    f[ba_field(s, rf, "TOTAL")] = 15;
    CHECK_EQ_INT(ba_expr_eval(e, f, st, vars, &bound, &out), 0);
    CHECK_EQ_INT(out, 0);                                 /* signed: -1 + 16 == 15 */
    e = ba_expr_compile(&A, "7 / (OFF - OFF)", s, rf, err, sizeof err);
    CHECK_EQ_INT(ba_expr_eval(e, f, st, vars, &bound, &out), 1);
    /* arithmetic saturates instead of wrapping: a huge offset cannot look small */
    e = ba_expr_compile(&A, "OFF + LEN > TOTAL", s, rf, err, sizeof err);
    f[ba_field(s, rf, "OFF")] = INT64_MAX - 100;
    f[ba_field(s, rf, "LEN")] = 512;
    f[ba_field(s, rf, "TOTAL")] = 4016;
    CHECK_EQ_INT(ba_expr_eval(e, f, st, vars, &bound, &out), 0);
    CHECK_EQ_INT(out, 1);
    e = ba_expr_compile(&A, "0 - OFF - LEN < 0 && OFF * 4 > 0", s, rf, err, sizeof err);
    CHECK_EQ_INT(ba_expr_eval(e, f, st, vars, &bound, &out), 0);
    CHECK_EQ_INT(out, 1);
    f[ba_field(s, rf, "OFF")] = 0;
    f[ba_field(s, rf, "LEN")] = 0;
    e = ba_expr_compile(&A, "OFF == 0 || 7 / OFF > 1", s, rf, err, sizeof err);   /* short-circuit */
    CHECK_EQ_INT(ba_expr_eval(e, f, st, vars, &bound, &out), 0);
    CHECK_EQ_INT(out, 1);
    e = ba_expr_compile(&A, "-3 * 4 + 20 % 6 == -10 && !(1 > 2) && 5 >= 5 && 4 <= 3 == 0", s, rf, err, sizeof err);
    CHECK(e != NULL);
    CHECK_EQ_INT(ba_expr_eval(e, f, st, vars, &bound, &out), 0);
    CHECK_EQ_INT(out, 1);
}

TEST(test_semantics_effects) {
    ba_sem *s = sem_file("constraints/bp/bp.sem");
    int h = ba_act(s, "holdFrag");
    int64_t f[BA_MAXF] = {0}, st[BA_MAXSTATE] = {0};
    ba_sem_init_state(s, st);
    f[ba_field(s, h, "LEN")] = 20000;
    CHECK_EQ_INT(ba_apply(s, h, f, st), 0);
    CHECK_EQ_INT(ba_apply(s, h, f, st), 0);
    CHECK_EQ_INT(st[ba_state(s, "HELD")], 40000);
    ba_sem *g = sem_file("constraints/bp/gate.sem");
    if (!g) fprintf(stderr, "%s\n", err);
    CHECK(g != NULL);
    int pass = ba_act(g, "pass"), recv = ba_act(g, "recv");
    CHECK(pass >= 0 && recv >= 0);
    CHECK(ba_act_is_event(g, recv));
    CHECK(!ba_act_is_event(g, pass));
    CHECK(ba_act_prim_writes(g, ba_act(g, "checkP0"), ba_state(g, "P0")));
    int64_t gs[BA_MAXSTATE];
    ba_sem_init_state(g, gs);
    gs[ba_state(g, "TAINT")] = 1;
    gs[ba_state(g, "MODE0")] = gs[ba_state(g, "MODE1")] = gs[ba_state(g, "MODE2")] = 1;
    CHECK_EQ_INT(ba_pre(g, pass, f, gs), 0);              /* enforce + tainted: pass not enabled */
    gs[ba_state(g, "TAINT")] = 0;
    CHECK_EQ_INT(ba_pre(g, pass, f, gs), 0);              /* enforce: parts are held, not passed */
    CHECK_EQ_INT(ba_pre(g, ba_act(g, "hold"), f, gs), 1);
    gs[ba_state(g, "MODE0")] = gs[ba_state(g, "MODE1")] = gs[ba_state(g, "MODE2")] = 0;
    CHECK_EQ_INT(ba_pre(g, pass, f, gs), 1);              /* measure: passed at once */
    gs[ba_state(g, "MODE0")] = 1;                         /* T0 enforcing: a flag taints */
    int flag0 = ba_act(g, "flag0");
    gs[ba_state(g, "P0")] = 2;
    CHECK_EQ_INT(ba_pre(g, flag0, f, gs), 1);
    CHECK_EQ_INT(ba_apply(g, flag0, f, gs), 0);
    CHECK_EQ_INT(gs[ba_state(g, "TAINT")], 1);
}

TEST(test_equations) {
    ba_sem *s = sem_file("constraints/bp/bp.sem");
    const char *t = "# observed\nB(t1_C1_set_6) = receiveFrag(OFF=0, LEN=512, TOTAL=4016).storeFrag(OFF=0).0,\n";
    ba_eqs *q = ba_eqs_load(&A, t, strlen(t), s, err, sizeof err);
    if (!q) fprintf(stderr, "%s\n", err);
    CHECK(q != NULL);
    CHECK_EQ_INT(ba_neqs(q), 1);
    const ba_trace *tr = ba_eq_trace(q, 0);
    CHECK(tr != NULL);
    CHECK_EQ_INT(tr->n, 2);
    int rf = ba_act(s, "receiveFrag");
    CHECK_EQ_INT(tr->e[0].act, rf);
    CHECK_EQ_INT(tr->e[0].f[ba_field(s, rf, "TOTAL")], 4016);
    CHECK_EQ_INT(tr->e[0].f[ba_field(s, rf, "HOPS")], -1);        /* missing field: absent value */
    const char *bad = "B(x) = receiveFrag(NOPE=1).0,\n";
    CHECK(ba_eqs_load(&A, bad, strlen(bad), s, err, sizeof err) == NULL);
    CHECK(strstr(err, "unknown field NOPE") != NULL);
    ba_sem *g = sem_file("constraints/bp/gate.sem");
    const char *p = "B(Gate) = B(Part) + B(Tick),\nB(Part) = recv . checkP0 . (clean0 + flag0) . pass . B(Gate),\n"
                    "B(Tick) = contactEnd . B(Gate),\n";
    q = ba_eqs_load(&A, p, strlen(p), g, err, sizeof err);
    if (!q) fprintf(stderr, "%s\n", err);
    CHECK(q != NULL);
    CHECK_EQ_INT(ba_neqs(q), 3);
    CHECK(ba_eq_trace(q, 0) == NULL);                            /* a process, not an observed term */
    CHECK_EQ_INT(ba_eq_find(q, "Tick"), 2);
    const char *dangling = "B(A) = recv . B(Nowhere),\n";
    CHECK(ba_eqs_load(&A, dangling, strlen(dangling), g, err, sizeof err) == NULL);
    CHECK(strstr(err, "Nowhere") != NULL);
}

int main(void) {
    arena_init(&A, 32 << 20);
    RUN(test_bp_sem_v3);
    RUN(test_old_rule_files_load);
    RUN(test_spec_and_names);
    RUN(test_parse_errors);
    RUN(test_expr_eval);
    RUN(test_semantics_effects);
    RUN(test_equations);
    arena_free(&A);
    return T_DONE("test_ba_parse");
}
