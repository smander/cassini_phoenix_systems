/* Findings of the final whole-branch review, each pinned by a test:
 *  C1  enforce with only T0 enforcing must not pass a part before its set is decided
 *  C2  a measure -> enforce uplink mid-run must not turn earlier measure passes into audit violations
 *  C4  a flood of partial sets must not exhaust the store for good
 *  I9  node-wide rules must still see a flood larger than max_events */
#include "t.h"
#include <stdint.h>
#include <stdlib.h>
#include "gate/gate.h"
#include "plat/plat.h"

static arena A;
static char why[256];
static gate_config C;
static package P, PE;            /* gate-v3 as shipped (measure) and an enforcing copy */
static contact_plan PLAN;
static double T0;
static const jval *M;

typedef struct { int n; int64_t seq[1024]; } sink;
static sink S;
static void fwd(void *u, const part_rec *r, const uint8_t *raw, size_t n) {
    (void)raw; (void)n;
    sink *s = u;
    if (s->n < 1024) s->seq[s->n++] = r->f[F_SEQ];
}
static void dlv(void *u, const char *p) { (void)u; (void)p; }
static int count(int64_t seq) {
    int n = 0;
    for (int i = 0; i < S.n; i++) n += S.seq[i] == seq;
    return n;
}

static gate *open_g(package *p, int max_sets, const char *name) {
    static char out[256];
    snprintf(out, sizeof out, "build/tmp/review/%s_%llu", name, (unsigned long long)plat_mono_ms());
    gate_config c = C;
    c.lim.max_sets = max_sets;
    static gate_config keep[16];
    static int nk;
    keep[nk % 16] = c;
    config_add_peer(&keep[nk % 16], "10.0.0.1", 1);
    memset(&S, 0, sizeof S);
    gate_io io = {fwd, dlv, &S, 1};
    gate *g = gate_open(&A, &keep[nk++ % 16], p, &PLAN, "build/tmp/review", out, &io, why, sizeof why);
    if (!g) fprintf(stderr, "gate_open: %s\n", why);
    return g;
}

/* send every fragment of set `seq` (all phases), in manifest order, from n1, starting at T0+at */
static int send_set(gate *g, int64_t seq, double at) {
    static uint8_t raw[1 << 16];
    const jval *sets = json_get(M, "sets");
    double t = T0 + at;
    for (size_t i = 0; i < json_len(sets); i++) {
        const jval *s = json_at(sets, i);
        if (json_int(json_get(s, "seq"), -1) != seq) continue;
        const jval *fr = json_get(s, "fragments");
        for (size_t k = 0; k < json_len(fr); k++) {
            char p[512];
            size_t n = 0;
            snprintf(p, sizeof p, "tests/fixtures/campaign/bundles/%s", json_str(json_get(json_at(fr, k), "file"), ""));
            if (plat_read_file(p, raw, sizeof raw, &n)) return -1;
            t += 0.01;
            if (gate_recv_raw(g, raw, n, "10.0.0.1", t)) { fprintf(stderr, "recv: %s\n", gate_error(g)); return -1; }
        }
        return 0;
    }
    return -1;
}

static void set_modes(package *p, int m0, int m1, int m2) {
    p->t[0].mode = m0 ? MODE_ENFORCE : MODE_MEASURE;
    p->t[1].mode = m1 ? MODE_ENFORCE : MODE_MEASURE;
    p->t[2].mode = m2 ? MODE_ENFORCE : MODE_MEASURE;
}

/* C1: only T0 enforcing. bad_crc's fragment 0 is clean, fragment 1 has a bad CRC. */
TEST(test_t0_only_enforce_holds_until_decided) {
    set_modes(&PE, 1, 0, 0);
    gate *g = open_g(&PE, 128, "t0only");
    CHECK(g != NULL);
    if (!g) return;
    CHECK_EQ_INT(send_set(g, 33, 6), 0);
    CHECK_EQ_INT(count(33), 0);                       /* no part of the tainted set left */
    CHECK_EQ_INT(gate_audit_violation(g), 0);
    CHECK_EQ_INT(send_set(g, 1, 7), 0);
    CHECK_EQ_INT(count(1), 8);                        /* a clean set still goes out, once complete */
    gate_close(g);
    set_modes(&PE, 1, 1, 1);
}

/* C2: measure, then an enforcing package arrives mid-set. */
TEST(test_measure_to_enforce_swap_keeps_audit_clean) {
    gate *g = open_g(&P, 128, "swap");
    CHECK(g != NULL);
    if (!g) return;
    static uint8_t raw[1 << 16];
    size_t n = 0;
    CHECK_EQ_INT(plat_read_file("tests/fixtures/campaign/bundles/s33_f0_X.bin", raw, sizeof raw, &n), 0);
    CHECK_EQ_INT(gate_recv_raw(g, raw, n, "10.0.0.1", T0 + 6), 0);
    CHECK_EQ_INT(count(33), 1);                       /* measure: passed */
    CHECK_EQ_INT(gate_swap_package(g, &PE, &A, why, sizeof why), 0);
    CHECK_EQ_INT(plat_read_file("tests/fixtures/campaign/bundles/s33_f1_X.bin", raw, sizeof raw, &n), 0);
    CHECK_EQ_INT(gate_recv_raw(g, raw, n, "10.0.0.1", T0 + 6.1), 0);   /* bad CRC: tainted now */
    CHECK_EQ_INT(gate_audit_violation(g), 0);         /* the earlier pass was a measure-mode pass */
    CHECK_EQ_INT(send_set(g, 1, 7), 0);
    CHECK_EQ_INT(count(1), 8);
    gate_close(g);
}

/* C4: a handful of single-fragment sets must not lock the store. */
TEST(test_store_flood_does_not_lock_out_good_sets) {
    for (int enforce = 0; enforce < 2; enforce++) {
        gate *g = open_g(enforce ? &PE : &P, 4, enforce ? "flood_enf" : "flood_meas");
        CHECK(g != NULL);
        if (!g) return;
        for (int k = 0; k < 6; k++) CHECK_EQ_INT(send_set(g, 5000 + k, 6 + 0.1 * k), 0);
        int64_t before = gate_pool_full(g);
        CHECK_EQ_INT(send_set(g, 1, 8), 0);
        CHECK_EQ_INT(gate_pool_full(g) - before, 0);  /* the good set got a slot */
        CHECK_EQ_INT(count(1), 8);                    /* and went out (enforce: after T2) */
        CHECK_EQ_INT(send_set(g, 2, 9), 0);           /* decided sets free their slots too */
        CHECK_EQ_INT(count(2), 8);
        for (int k = 0; k < 6; k++) CHECK_EQ_INT(count(5000 + k), enforce ? 0 : 1);
        CHECK_EQ_INT(gate_audit_violation(g), 0);
        gate_close(g);
    }
}

/* I9: 40 open sets of 5 parts each, more held parts than max_events: node rules still run */
TEST(test_node_rules_see_a_big_flood) {
    store *st = store_new(&A, &(limits){64, 16, 1 << 12, 64, 64, 8192, 1000000, 2.0, 0, 0});
    CHECK(st != NULL);
    int set;
    for (int s = 0; s < 40; s++)
        for (int k = 0; k < 5; k++) {
            part_rec r;
            memset(&r, 0, sizeof r);
            snprintf(r.source, sizeof r.source, "ipn:1.1");
            r.f[F_SEQ] = 100 + s;
            r.f[F_OFF] = 512 * k;
            r.f[F_LEN] = 512;
            r.f[F_TOTAL] = 4016;
            store_add(st, &r, &set);
        }
    ba_trace t = {arena_alloc(&A, sizeof(ba_event) * 64), 0, 64};
    CHECK_EQ_INT(trace_for_node(P.sem, st, &t), 0);
    int ns = ba_act(P.sem, "nodeState");
    CHECK_EQ_INT(t.e[t.n - 1].act, ns);
    CHECK_EQ_INT(t.e[t.n - 1].f[ba_field(P.sem, ns, "OPEN_SETS")], 40);
    int64_t held = 0;
    int hf = ba_act(P.sem, "holdFrag");
    for (int i = 0; i < t.n; i++)
        if (t.e[i].act == hf) held += t.e[i].f[ba_field(P.sem, hf, "LEN")];
    CHECK_EQ_INT(held, 40 * 5 * 512);                 /* every held byte is accounted for */
    checker ck;
    checker_init(&ck, &A, &P, &C.lim);
    tier_verdict v;
    memset(&v, 0, sizeof v);
    CHECK_EQ_INT(check_node(&ck, &P.t[1], &t, &v), 0);
    int open = 0, budget = 0;
    for (int i = 0; i < v.nreasons; i++) {
        open |= !strcmp(v.r[i].rule, "too_many_open_sets");
        budget |= !strcmp(v.r[i].rule, "partial_store_over_budget");
    }
    CHECK(open);
    CHECK(budget);                                    /* 102 400 bytes held > 65 536 */
}

int main(void) {
    arena_init(&A, 1u << 30);
    size_t n = 0;
    static uint8_t mb[1 << 20], jm[1 << 22];
    if (config_load(&A, "config/gate-n2.json", &C, why, sizeof why) ||
        package_load(&A, "constraints/bp/gate-v3.json", 1794863402.0, &C, &P, why, sizeof why) ||
        package_load(&A, "constraints/bp/gate-v3.json", 1794863402.0, &C, &PE, why, sizeof why) ||
        plat_read_file("tests/fixtures/campaign/manifest.json", mb, sizeof mb, &n)) {
        fprintf(stderr, "setup: %s\n", why);
        return 1;
    }
    set_modes(&PE, 1, 1, 1);
    arena ja = {jm, sizeof jm, 0};
    M = json_parse(&ja, (const char *)mb, n, why, sizeof why);
    T0 = json_num(json_get(M, "creation_ts_ms"), 0) / 1000.0 + 946684800.0;
    PLAN.T0 = T0;
    PLAN.n = 3;
    PLAN.c[0] = (contact){"C1", 1, 2, 100000, T0 + 5, T0 + 20};
    PLAN.c[1] = (contact){"C2", 1, 2, 100000, T0 + 45, T0 + 60};
    PLAN.c[2] = (contact){"C3", 2, 3, 100000, T0 + 90, T0 + 110};
    RUN(test_t0_only_enforce_holds_until_decided);
    RUN(test_measure_to_enforce_swap_keeps_audit_clean);
    RUN(test_store_flood_does_not_lock_out_good_sets);
    RUN(test_node_rules_see_a_big_flood);
    arena_free(&A);
    return T_DONE("test_review");
}
