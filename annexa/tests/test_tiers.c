#include "t.h"
#include <stdint.h>
#include <stdlib.h>
#include "gate/tiers.h"
#include "node/trace.h"
#include "plat/plat.h"

static arena A;
static char why[256];
static package P;
static gate_config C;

static part_rec frag(int64_t seq, int64_t off, int64_t len, int64_t total) {
    part_rec r;
    memset(&r, 0, sizeof r);
    snprintf(r.source, sizeof r.source, "ipn:1.1");
    r.f[F_SEQ] = seq;
    r.f[F_OFF] = off;
    r.f[F_LEN] = len;
    r.f[F_TOTAL] = total;
    r.f[F_F_FRAG] = 1;
    r.f[F_HOPS] = r.f[F_HOP_LIMIT] = r.f[F_AGE] = -1;
    return r;
}

static int act(const char *name) { return ba_act(P.sem, name); }
static int64_t fv(const ba_event *e, const char *name) { return e->f[ba_field(P.sem, e->act, name)]; }

TEST(test_part_trace_maps_every_field) {
    part_rec r = frag(6, 0, 512, 4016);
    r.f[F_PREV_CL] = 3;
    r.f[F_HOPS] = 2;
    r.f[F_HDR] = 3000;
    ba_trace t = {arena_alloc(&A, sizeof(ba_event) * 4), 0, 4};
    CHECK_EQ_INT(trace_for_part(P.sem, &r, &t), 0);
    CHECK_EQ_INT(t.n, 1);
    CHECK_EQ_INT(t.e[0].act, act("receiveFrag"));
    CHECK_EQ_INT(fv(&t.e[0], "PREV_CL"), 3);
    CHECK_EQ_INT(fv(&t.e[0], "HOPS"), 2);
    CHECK_EQ_INT(fv(&t.e[0], "HDR"), 3000);
    CHECK_EQ_INT(fv(&t.e[0], "TOTAL"), 4016);
    for (int i = 0; i < F_COUNT; i++) CHECK(ba_field(P.sem, act("receiveFrag"), PART_FIELD_NAMES[i]) >= 0);
}

TEST(test_set_trace_shape) {
    store *s = store_new(&A, &C.lim);
    int set = -1;
    part_rec a = frag(3, 512, 512, 4016), b = frag(3, 0, 512, 4016);
    a.arrival = 10;
    b.arrival = 11;
    store_add(s, &a, &set);
    store_add(s, &b, &set);
    uint8_t pay[512] = {0};
    CHECK_EQ_INT(store_put_payload(s, set, 0, pay, 512), 0);
    CHECK_EQ_INT(store_put_payload(s, set, 1, pay, 512), 0);
    ba_trace t = {arena_alloc(&A, sizeof(ba_event) * 16), 0, 16};
    CHECK_EQ_INT(trace_for_set(P.sem, s, set, 1, 12.5, &t), 0);
    CHECK_EQ_INT(t.n, 6);                                  /* 2 arrivals, boundary, 2 stores, boundary */
    CHECK_EQ_INT(t.e[0].act, act("receiveFrag"));
    CHECK_EQ_INT(fv(&t.e[0], "OFF"), 512);                 /* arrival order */
    CHECK_EQ_INT(t.e[2].act, act("storeFrag"));
    CHECK_EQ_INT(fv(&t.e[2], "OFF"), 0);
    CHECK_EQ_INT(fv(&t.e[2], "LEN"), 0);
    CHECK_EQ_INT(fv(&t.e[3], "OFF"), 0);                   /* offset order */
    CHECK_EQ_INT(fv(&t.e[3], "LEN"), 512);
    CHECK_EQ_INT(fv(&t.e[4], "OFF"), 512);
    CHECK_EQ_INT(fv(&t.e[5], "OFF"), 4016);
    CHECK_EQ_INT(fv(&t.e[5], "MORE"), 1);
    CHECK_EQ_INT(fv(&t.e[4], "N_FRAGS"), 2);
    CHECK_EQ_INT(fv(&t.e[4], "SET_AGE"), 2500);
    CHECK_EQ_INT(fv(&t.e[3], "COVERED"), 1024);            /* fragment 0 arrived second */
    /* too small a trace buffer is an error, not a cut */
    ba_trace small = {arena_alloc(&A, sizeof(ba_event) * 3), 0, 3};
    CHECK_EQ_INT(trace_for_set(P.sem, s, set, 1, 12.5, &small), -1);
}

TEST(test_trace_degenerate) {
    store *s = store_new(&A, &C.lim);
    int set;
    part_rec cases[5][2] = {
        {frag(1, 0, 512, 4016)},
        {frag(2, 0, 0, 0)},
        {frag(3, 0, 0, 4016)},
        {frag(4, 5000, 100, 4016)},
        {frag(5, 0, 512, 4016), frag(5, 0, 600, 4016)},
    };
    int nparts[5] = {1, 1, 1, 1, 2};
    ba_trace t = {arena_alloc(&A, sizeof(ba_event) * 16), 0, 16};
    for (int c = 0; c < 5; c++) {
        for (int k = 0; k < nparts[c]; k++) store_add(s, &cases[c][k], &set);
        CHECK_EQ_INT(trace_for_set(P.sem, s, set, 0, 0, &t), 0);
        CHECK_EQ_INT(t.e[nparts[c]].act, act("storeFrag"));
        CHECK_EQ_INT(fv(&t.e[nparts[c]], "LEN"), 0);
        CHECK_EQ_INT(t.e[t.n - 1].act, act("storeFrag"));
        CHECK_EQ_INT(fv(&t.e[t.n - 1], "LEN"), 0);
        CHECK_EQ_INT(fv(&t.e[t.n - 1], "OFF"), set_max_total(s, set));
    }
}

TEST(test_unit_and_node_traces) {
    static uint8_t u[1 << 16];
    size_t n = 0;
    CHECK_EQ_INT(plat_read_file("tests/fixtures/ion-run-v1/n3/delivered/testfile5", u, sizeof u, &n), 0);
    ba_trace t = {arena_alloc(&A, sizeof(ba_event) * 4), 0, 4};
    CHECK_EQ_INT(trace_for_unit(P.sem, u, n, 2, -1, 6, NULL, &t), 0);
    CHECK_EQ_INT(t.e[0].act, act("unit"));
    CHECK_EQ_INT(fv(&t.e[0], "DECLARED"), 3000);
    CHECK_EQ_INT(fv(&t.e[0], "ACTUAL"), 4000);
    CHECK_EQ_INT(fv(&t.e[0], "SIZE"), 4016);
    CHECK_EQ_INT(fv(&t.e[0], "SRC"), 2);
    checker ck;
    CHECK_EQ_INT(checker_init(&ck, &A, &P, &C.lim), 0);
    tier_verdict v;
    memset(&v, 0, sizeof v);
    CHECK_EQ_INT(check_tier(&ck, 2, &t, 0, &v), 0);
    CHECK_EQ_INT(v.npat, 1);
    CHECK_EQ_STR(v.r[0].rule, "declared_equals_actual");
    store *s = store_new(&A, &C.lim);
    int set;
    part_rec a = frag(1, 0, 512, 4016);
    store_add(s, &a, &set);
    CHECK_EQ_INT(trace_for_node(P.sem, s, &t), 0);
    CHECK_EQ_INT(t.n, 2);                                  /* the held part, then the node's state */
    CHECK_EQ_INT(t.e[0].act, act("holdFrag"));
    CHECK_EQ_INT(fv(&t.e[0], "LEN"), 512);
    CHECK_EQ_INT(t.e[1].act, act("nodeState"));
    CHECK_EQ_INT(fv(&t.e[1], "OPEN_SETS"), 1);
    CHECK_EQ_INT(fv(&t.e[1], "HELD_BYTES"), 512);
}

int main(void) {
    arena_init(&A, 256 << 20);
    if (config_load(&A, "config/gate-n2.json", &C, why, sizeof why) ||
        package_load(&A, "constraints/bp/gate-v1.json", 1794863402.0, &C, &P, why, sizeof why)) {
        fprintf(stderr, "setup: %s\n", why);
        return 1;
    }
    RUN(test_part_trace_maps_every_field);
    RUN(test_set_trace_shape);
    RUN(test_trace_degenerate);
    RUN(test_unit_and_node_traces);
    arena_free(&A);
    return T_DONE("test_tiers");
}
