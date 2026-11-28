#include "t.h"
#include <stdint.h>
#include <stdlib.h>
#include "ba/ba.h"
#include "plat/plat.h"

static arena A;
static char err[256];
static uint8_t buf[1 << 18];
static uint8_t work[1 << 16];
static ba_sem *S;

static const ba_trace *tr(const char *text) {
    ba_eqs *q = ba_eqs_load(&A, text, strlen(text), S, err, sizeof err);
    if (!q) { fprintf(stderr, "trace: %s\n", err); return NULL; }
    return ba_eq_trace(q, 0);
}

/* run rule 0 of `rules` on `trace`; returns fired (0/1), -1 on error */
static int run(const char *rules, const ba_trace *t, ba_result *res, uint64_t budget, size_t stack) {
    ba_rules *r = ba_rules_load(&A, rules, strlen(rules), S, err, sizeof err);
    if (!r) { fprintf(stderr, "rules: %s\n", err); return -2; }
    if (ba_match(r, 0, t, work, stack, budget, res) != 0) return -1;
    return res->fired;
}

static int fired(const char *rules, const char *trace, int *first, int *last) {
    ba_result res;
    int f = run(rules, tr(trace), &res, 1000000, sizeof work);
    if (first) *first = res.first;
    if (last) *last = res.last;
    return f;
}

TEST(test_sequence_adjacent) {
    const char *p = "P(x) = B('storeFrag') . B('storeFrag'),";
    CHECK_EQ_INT(fired(p, "B(t) = storeFrag().storeFrag().0,", NULL, NULL), 1);
    CHECK_EQ_INT(fired(p, "B(t) = storeFrag().0,", NULL, NULL), 0);
    CHECK_EQ_INT(fired(p, "B(t) = storeFrag().receiveFrag().storeFrag().0,", NULL, NULL), 0);
}

TEST(test_gap_and_variables) {
    size_t n = 0;
    plat_read_file("constraints/bp/ba-v1.pat", buf, sizeof buf, &n);
    buf[n] = 0;
    int first = -1, last = -1;
    /* conflicting_total is rule 0 of ba-v1 */
    CHECK_EQ_INT(fired((char *)buf, "B(t) = receiveFrag(TOTAL=4016).receiveFrag(TOTAL=4016).receiveFrag(TOTAL=4528).0,",
                       &first, &last), 1);
    CHECK_EQ_INT(first, 0);
    CHECK_EQ_INT(last, 2);
    CHECK_EQ_INT(fired((char *)buf, "B(t) = receiveFrag(TOTAL=4016).receiveFrag(TOTAL=4016).0,", NULL, NULL), 0);
    /* overlapping_fragments: overlap fires, identical duplicates do not */
    const char *ov = "P(o) = B('receiveFrag', [o == OFF && l == LEN, 1]).B('*')*"
                     ".B('receiveFrag', [OFF < o + l && o < OFF + LEN && (OFF != o || LEN != l), 1]),";
    CHECK_EQ_INT(fired(ov, "B(t) = receiveFrag(OFF=0,LEN=512).receiveFrag(OFF=412,LEN=612).0,", NULL, NULL), 1);
    CHECK_EQ_INT(fired(ov, "B(t) = receiveFrag(OFF=412,LEN=612).storeFrag().receiveFrag(OFF=0,LEN=512).0,", NULL, NULL), 1);
    CHECK_EQ_INT(fired(ov, "B(t) = receiveFrag(OFF=0,LEN=512).receiveFrag(OFF=0,LEN=512).0,", NULL, NULL), 0);
    CHECK_EQ_INT(fired(ov, "B(t) = receiveFrag(OFF=0,LEN=512).receiveFrag(OFF=512,LEN=512).0,", NULL, NULL), 0);
}

TEST(test_negation_next_occurrence) {
    const char *p = "P(x) = B('storeFrag') . B(!'storeFrag')* . B('storeFrag'),";
    int first = -1, last = -1;
    CHECK_EQ_INT(fired(p, "B(t) = storeFrag().receiveFrag().storeFrag().0,", &first, &last), 1);
    CHECK_EQ_INT(first, 0);
    CHECK_EQ_INT(last, 2);
    CHECK_EQ_INT(fired(p, "B(t) = storeFrag().storeFrag().storeFrag().0,", &first, &last), 1);
    CHECK_EQ_INT(first, 0);
    CHECK_EQ_INT(last, 1);
}

TEST(test_choice) {
    const char *p = "P(x) = B('holdFrag') + B('unit'),";
    CHECK_EQ_INT(fired(p, "B(t) = storeFrag().unit().0,", NULL, NULL), 1);
    CHECK_EQ_INT(fired(p, "B(t) = holdFrag().0,", NULL, NULL), 1);
    CHECK_EQ_INT(fired(p, "B(t) = storeFrag().0,", NULL, NULL), 0);
}

TEST(test_state_post) {
    const char *p = "P(b) = B('holdFrag', [1, HELD > 65536]),";
    int first = -1;
    CHECK_EQ_INT(fired(p, "B(t) = holdFrag(LEN=20000).holdFrag(LEN=20000).holdFrag(LEN=20000).holdFrag(LEN=20000).0,",
                       &first, NULL), 1);
    CHECK_EQ_INT(first, 3);
    CHECK_EQ_INT(fired(p, "B(t) = holdFrag(LEN=20000).holdFrag(LEN=20000).holdFrag(LEN=20000).0,", NULL, NULL), 0);
}

TEST(test_spec_conformance) {
    const char *spec = "S(legal_set) = B('receiveFrag', [t == TOTAL, 1]) . B('receiveFrag', [TOTAL == t, 1])* ."
                       " B('storeFrag', [OFF == 0 && LEN == 0, 1]) . B('storeFrag', [OVL_DIFF == 0, 1])* ,";
    int first = -1;
    CHECK_EQ_INT(fired(spec, "B(t) = receiveFrag(TOTAL=4016).receiveFrag(TOTAL=4016).storeFrag(OFF=0,LEN=0)"
                             ".storeFrag(OFF=0,LEN=512).storeFrag(OFF=512,LEN=512).0,", &first, NULL), 0);
    CHECK_EQ_INT(fired(spec, "B(t) = receiveFrag(TOTAL=4016).storeFrag(OFF=0,LEN=0).storeFrag(OFF=0,LEN=512)"
                             ".storeFrag(OFF=412,LEN=612,OVL=100,OVL_DIFF=100).0,", &first, NULL), 1);
    CHECK_EQ_INT(first, 3);                      /* the storeFrag whose overlap rewrites bytes */
    CHECK_EQ_INT(fired("S(s) = B('storeFrag')*,", "B(t) = storeFrag().storeFrag().receiveFrag().0,", &first, NULL), 1);
    CHECK_EQ_INT(first, 2);
    CHECK_EQ_INT(fired("S(s) = B('storeFrag')*,", "B(t) = storeFrag().storeFrag().0,", &first, NULL), 0);
    /* a behaviour that stops early does not conform either: no continuation at its end */
    CHECK_EQ_INT(fired("S(s) = B('storeFrag') . B('unit'),", "B(t) = storeFrag().0,", &first, NULL), 1);
    CHECK_EQ_INT(first, 1);
}

TEST(test_match_budget) {
    static char text[1 << 14];
    size_t k = (size_t)snprintf(text, sizeof text, "B(t) = ");
    for (int i = 0; i < 160; i++) k += (size_t)snprintf(text + k, sizeof text - k, "storeFrag(OFF=%d).", i);
    snprintf(text + k, sizeof text - k, "0,");
    const ba_trace *t = tr(text);
    CHECK(t && t->n == 160);
    ba_result res;
    CHECK_EQ_INT(run("P(x) = (B('*')*)* . B('storeFrag', [OFF == 999999, 1]),", t, &res, 100000, sizeof work), -1);
    CHECK(res.steps >= 100000);
    /* a work area too small for the behaviour is an error too, not a silent no-match */
    CHECK_EQ_INT(run("P(x) = B('storeFrag', [OFF == 159, 1]),", t, &res, 100000, 64), -1);
    CHECK_EQ_INT(run("P(x) = B('storeFrag', [OFF == 159, 1]),", t, &res, 100000, 8192), 1);
    CHECK_EQ_INT(res.first, 159);
}

TEST(test_div_zero_counts) {
    ba_result res;
    CHECK_EQ_INT(run("P(x) = B('storeFrag', [7 / OFF > 1, 1]),", tr("B(t) = storeFrag(OFF=0).storeFrag(OFF=2).0,"),
                     &res, 1000, sizeof work), 1);
    CHECK_EQ_INT(res.first, 1);
    CHECK(res.div0 >= 1);
}

TEST(test_trace_write_parse) {
    const ba_trace *t = tr("B(t) = receiveFrag(OFF=0,LEN=512,TOTAL=4016,HOPS=3).storeFrag(OFF=0,LEN=0,MORE=1).0,");
    char out[4096];
    int n = ba_write_eq(out, sizeof out, "again", t, S);
    CHECK(n > 0);
    CHECK(strstr(out, "B(again) = receiveFrag(") == out);
    CHECK(strstr(out, "HOPS=3") != NULL);
    CHECK(strstr(out, "AGE=") == NULL);                 /* absent values are left out */
    const ba_trace *u = tr(out);
    CHECK(u && u->n == 2);
    for (int i = 0; u && i < 2; i++) {
        CHECK_EQ_INT(u->e[i].act, t->e[i].act);
        for (int f = 0; f < BA_MAXF; f++) CHECK_EQ_INT(u->e[i].f[f], t->e[i].f[f]);
    }
    CHECK_EQ_INT(ba_write_eq(out, 16, "again", t, S), -1);
}

int main(void) {
    arena_init(&A, 64 << 20);
    size_t n = 0;
    plat_read_file("constraints/bp/bp.sem", buf, sizeof buf, &n);
    S = ba_sem_load(&A, (const char *)buf, n, err, sizeof err);
    RUN(test_sequence_adjacent);
    RUN(test_gap_and_variables);
    RUN(test_negation_next_occurrence);
    RUN(test_choice);
    RUN(test_state_post);
    RUN(test_spec_conformance);
    RUN(test_match_budget);
    RUN(test_div_zero_counts);
    RUN(test_trace_write_parse);
    arena_free(&A);
    return T_DONE("test_ba_match");
}
