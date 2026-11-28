#include "t.h"
#include <stdint.h>
#include <stdlib.h>
#include "node/config.h"
#include "node/contacts.h"
#include "node/features.h"
#include "node/store.h"
#include "util/json.h"
#include "plat/plat.h"

static char err[160];
static arena A, J;
static uint8_t buf[1 << 20];

/* Feed a recorded features.jsonl through part_from_json, the store and node_state, in order. */
static store *load_run(const char *run, gate_config *cfg, contact_plan *plan, part_rec **parts, int *nparts) {
    char path[256];
    CHECK_EQ_INT(config_load(&A, "config/gate-n2.json", cfg, err, sizeof err), 0);
    snprintf(path, sizeof path, "%s/contacts.json", run);
    CHECK_EQ_INT(contacts_load(path, plan), 0);
    snprintf(path, sizeof path, "%s/n2/features.jsonl", run);
    size_t n = 0;
    CHECK_EQ_INT(plat_read_file(path, buf, sizeof buf, &n), 0);
    store *s = store_new(&A, &cfg->lim);
    static part_rec recs[512];
    static node_state ns;
    memset(&ns, 0, sizeof ns);
    int k = 0;
    for (size_t i = 0; i < n && k < 512;) {
        size_t j = i;
        while (j < n && buf[j] != '\n') j++;
        arena_reset(&J);
        const jval *v = json_parse(&J, (const char *)buf + i, j - i, err, sizeof err);
        CHECK(v != NULL);
        if (v && part_from_json(v, cfg, plan, s, &ns, &recs[k]) == 0) {
            int set = -1;
            if (recs[k].f[F_F_FRAG]) CHECK_EQ_INT(store_add(s, &recs[k], &set), 0);
            node_account(&ns, &recs[k]);
            k++;
        }
        i = j + 1;
    }
    *parts = recs;
    *nparts = k;
    return s;
}

TEST(test_config) {
    gate_config c;
    CHECK_EQ_INT(config_load(&A, "config/gate-n3.json", &c, err, sizeof err), 0);
    CHECK_EQ_INT(c.node, 3);
    CHECK_EQ_INT(c.udp_in, 4556);
    CHECK_EQ_STR(c.dir_out, "{run}/n3/app_inbox");
    CHECK_EQ_INT(c.lim.max_sets, 128);
    CHECK_EQ_INT(c.pol.skew_ms, 5000);
    CHECK_EQ_INT(c.pol.on_timeout, 1);
    CHECK_EQ_INT(config_routes_to(&c, 2, 1), 1);    /* node 1 is reachable through neighbour 2 */
    CHECK_EQ_INT(config_routes_to(&c, 2, 7), 0);
    CHECK_EQ_INT(config_peer_node(&c, "127.0.0.1"), 0);
    config_add_peer(&c, "127.0.0.1", 1);
    CHECK_EQ_INT(config_peer_node(&c, "127.0.0.1"), 1);
    CHECK(config_load(&A, "config/nope.json", &c, err, sizeof err) != 0);
}

TEST(test_recorded_run_features) {
    gate_config cfg;
    contact_plan plan;
    part_rec *p;
    int np = 0;
    store *s = load_run("tests/fixtures/ion-run-v1", &cfg, &plan, &p, &np);
    CHECK(np > 70);
    CHECK_EQ_INT(store_nsets(s), 10);
    int found4 = 0;
    for (int i = 0; i < store_nsets(s); i++) {
        const frag_set *fs = store_set(s, i);
        if (fs->seq == 4) {
            found4 = 1;
            CHECK(set_coverage(s, i) < set_max_total(s, i));
        }
    }
    CHECK(found4);
    for (int k = 0; k < np; k++) {
        const int64_t *f = p[k].f;
        CHECK(f[F_CONTACT] == 1 || f[F_CONTACT] == 2);
        CHECK_EQ_INT(f[F_C_FROM], 1);
        CHECK_EQ_INT(f[F_IN_WIN], 1);
        CHECK_EQ_INT(f[F_PREV_CL], 1);
        CHECK_EQ_INT(f[F_PREV_BLK], 1);
        CHECK(f[F_REMAIN] > 0);
        CHECK(f[F_FUTURE] <= 0);
        CHECK(f[F_C_BYTES] <= f[F_C_BUDGET]);
        CHECK(f[F_AGE] >= 0);
        CHECK_EQ_INT(f[F_HOPS], -1);
        CHECK_EQ_INT(f[F_DST_NODE], 3);
        CHECK_EQ_INT(f[F_CRC_OK], 1);
        CHECK_EQ_INT(f[F_N_BLOCKS], 3);
        CHECK_EQ_INT(f[F_DUP], 0);
        CHECK(f[F_NEXT_OUT] >= 0);
    }
}

static bp7_bundle sample(void) {
    size_t n = 0;
    static uint8_t raw[4096];
    bp7_bundle b;
    plat_read_file("tests/fixtures/vectors/prev1_age1234_hop5of7.bin", raw, sizeof raw, &n);
    bp7_decode(raw, n, &b, err, sizeof err);
    return b;
}

TEST(test_window_and_time) {
    gate_config cfg;
    CHECK_EQ_INT(config_load(&A, "config/gate-n2.json", &cfg, err, sizeof err), 0);
    contact_plan plan;
    memset(&plan, 0, sizeof plan);
    double T0 = 1794863402;
    plan.T0 = T0;
    plan.n = 3;
    plan.c[0] = (contact){"C1", 1, 2, 100000, T0 + 5, T0 + 20};
    plan.c[1] = (contact){"C2", 1, 2, 100000, T0 + 45, T0 + 60};
    plan.c[2] = (contact){"C3", 2, 3, 100000, T0 + 90, T0 + 110};
    node_state ns;
    memset(&ns, 0, sizeof ns);
    bp7_bundle b = sample();
    part_rec r;
    double now = T0 + 6;
    b.created_ms = (int64_t)((now - 946684800.0) * 1000) - 100;
    part_fill(&r, &b, &cfg, &plan, &ns, 1, now, 600);
    CHECK_EQ_INT(r.f[F_CONTACT], 1);
    CHECK_EQ_INT(r.f[F_C_FROM], 1);
    CHECK_EQ_INT(r.f[F_W_ELAPSED], 1000);
    CHECK_EQ_INT(r.f[F_W_LEFT], 14000);
    CHECK_EQ_INT(r.f[F_C_BUDGET], 1500000);
    CHECK_EQ_INT(r.f[F_C_BYTES], 600);
    CHECK_EQ_INT(r.f[F_ARR], 6000);
    CHECK(r.f[F_FUTURE] <= -99 && r.f[F_FUTURE] >= -101);
    CHECK(r.f[F_AGE_GAP] >= -1135 && r.f[F_AGE_GAP] <= -1133);   /* 100 ms elapsed, age block says 1234 */
    /* gap between contacts: no window, and C3 toward node 3 opens 60 s later */
    now = T0 + 30;
    part_fill(&r, &b, &cfg, &plan, &ns, 1, now, 600);
    CHECK_EQ_INT(r.f[F_CONTACT], 0);
    CHECK_EQ_INT(r.f[F_IN_WIN], 0);
    CHECK_EQ_INT(r.f[F_W_ELAPSED], -1);
    CHECK_EQ_INT(r.f[F_W_LEFT], -1);
    CHECK_EQ_INT(r.f[F_NEXT_OUT], 60000);
    /* window edges: 1 s tolerance either side */
    part_fill(&r, &b, &cfg, &plan, &ns, 1, T0 + 4.2, 600);
    CHECK_EQ_INT(r.f[F_CONTACT], 1);
    part_fill(&r, &b, &cfg, &plan, &ns, 1, T0 + 3.8, 600);
    CHECK_EQ_INT(r.f[F_CONTACT], 0);
    part_fill(&r, &b, &cfg, &plan, &ns, 1, T0 + 20.9, 600);
    CHECK_EQ_INT(r.f[F_CONTACT], 1);
    /* created 2 h before arrival, lifetime 1 h */
    now = T0 + 6;
    b.created_ms = (int64_t)((now - 946684800.0) * 1000) - 7200000;
    b.lifetime_ms = 3600000;
    part_fill(&r, &b, &cfg, &plan, &ns, 1, now, 600);
    CHECK(r.f[F_REMAIN] >= -3601000 && r.f[F_REMAIN] <= -3599000);
    /* created 60 s in the future */
    b.created_ms = (int64_t)((now - 946684800.0) * 1000) + 60000;
    part_fill(&r, &b, &cfg, &plan, &ns, 1, now, 600);
    CHECK(r.f[F_FUTURE] >= 59000 && r.f[F_FUTURE] <= 61000);
    /* no clock: remaining lifetime comes from the age block */
    b.created_ms = 0;
    part_fill(&r, &b, &cfg, &plan, &ns, 1, now, 600);
    CHECK_EQ_INT(r.f[F_REMAIN], 3600000 - 1234);
    CHECK_EQ_INT(r.f[F_AGE_GAP], 0);
    /* a contact to node 3 is open right now: NEXT_OUT is 0 */
    part_fill(&r, &b, &cfg, &plan, &ns, 1, T0 + 95, 600);
    CHECK_EQ_INT(r.f[F_NEXT_OUT], 0);
    /* after the last contact toward node 3 */
    part_fill(&r, &b, &cfg, &plan, &ns, 1, T0 + 200, 600);
    CHECK_EQ_INT(r.f[F_NEXT_OUT], -1);
}

TEST(test_dup_and_pool_full) {
    gate_config cfg;
    CHECK_EQ_INT(config_load(&A, "config/gate-n2.json", &cfg, err, sizeof err), 0);
    cfg.lim.max_frags = 2;
    cfg.lim.max_sets = 1;
    contact_plan plan;
    memset(&plan, 0, sizeof plan);
    store *s = store_new(&A, &cfg.lim);
    CHECK(s != NULL);
    node_state ns;
    memset(&ns, 0, sizeof ns);
    bp7_bundle b = sample();
    part_rec r;
    int set = -1;
    node_prepare(&ns, s, "ipn:1.1", b.created_ms, b.seq, b.frag_offset, (int64_t)b.payload_len);
    part_fill(&r, &b, &cfg, &plan, &ns, 1, 1794863410.0, 600);
    CHECK_EQ_INT(r.f[F_DUP], 0);
    CHECK_EQ_INT(store_add(s, &r, &set), 0);
    node_prepare(&ns, s, "ipn:1.1", b.created_ms, b.seq, b.frag_offset, (int64_t)b.payload_len);
    part_fill(&r, &b, &cfg, &plan, &ns, 1, 1794863410.5, 600);
    CHECK_EQ_INT(r.f[F_DUP], 1);
    CHECK_EQ_INT(r.f[F_OPEN_SETS], 1);
    CHECK_EQ_INT(store_add(s, &r, &set), 0);
    CHECK_EQ_INT(store_add(s, &r, &set), -1);               /* third fragment: set full */
    CHECK(store_set(s, set)->overflow);
    r.f[F_SEQ] = 99;
    snprintf(r.source, sizeof r.source, "ipn:1.1");
    CHECK_EQ_INT(store_add(s, &r, &set), -1);               /* second set: no slot */
    store_remove(s, 0);
    CHECK_EQ_INT(store_nsets(s), 0);
    CHECK_EQ_INT(store_add(s, &r, &set), 0);
}

TEST(test_coverage_overlap) {
    gate_config cfg;
    CHECK_EQ_INT(config_load(&A, "config/gate-n2.json", &cfg, err, sizeof err), 0);
    store *s = store_new(&A, &cfg.lim);
    part_rec r;
    memset(&r, 0, sizeof r);
    snprintf(r.source, sizeof r.source, "ipn:1.1");
    r.f[F_SEQ] = 1;
    r.f[F_TOTAL] = 4016;
    r.f[F_OFF] = 0;
    r.f[F_LEN] = 512;
    int set;
    store_add(s, &r, &set);
    r.f[F_OFF] = 412;
    r.f[F_LEN] = 612;
    store_add(s, &r, &set);
    CHECK_EQ_INT(set_coverage(s, set), 1024);
    CHECK_EQ_INT(set_max_total(s, set), 4016);
    CHECK_EQ_INT(store_set(s, set)->n, 2);
    CHECK_EQ_INT(store_rec(s, set, 1)->f[F_OFF], 412);
}

TEST(test_part_json_round_trip) {
    gate_config cfg;
    CHECK_EQ_INT(config_load(&A, "config/gate-n2.json", &cfg, err, sizeof err), 0);
    contact_plan plan;
    memset(&plan, 0, sizeof plan);
    node_state ns;
    memset(&ns, 0, sizeof ns);
    bp7_bundle b = sample();
    part_rec r, back;
    part_fill(&r, &b, &cfg, &plan, &ns, 1, 1794863410.0, 600);
    snprintf(r.payload_file, sizeof r.payload_file, "n2/payloads/000001.bin");
    static char out[8192];
    jw w = {out, sizeof out, 0, 0, 0};
    CHECK_EQ_INT(part_json(&r, &w), 0);
    CHECK(!w.overflow);
    arena_reset(&J);
    const jval *v = json_parse(&J, out, w.len, err, sizeof err);
    CHECK(v != NULL);
    CHECK_EQ_INT(json_int(json_get(v, "frag_offset"), -2), 512);        /* old field names kept */
    CHECK_EQ_STR(json_str(json_get(v, "previous_node"), ""), "ipn:1.0");
    CHECK_EQ_INT(json_int(json_get(json_get(v, "f"), "HOP_LIMIT"), 0), 5);
    CHECK_EQ_INT(part_from_json(v, &cfg, &plan, NULL, &ns, &back), 0);
    for (int i = 0; i < F_COUNT; i++) CHECK_EQ_INT(back.f[i], r.f[i]);
    CHECK_EQ_STR(back.payload_file, "n2/payloads/000001.bin");
}

/* I7: plans larger than 32 contacts are read whole; a plan too large is refused, not cut */
TEST(test_big_contact_plans) {
    static char js[1 << 17];
    for (int total = 40; total <= 300; total += 260) {
        size_t k = (size_t)snprintf(js, sizeof js, "{\"T0\": 1000, \"contacts\": [");
        for (int i = 0; i < total; i++)
            k += (size_t)snprintf(js + k, sizeof js - k, "%s{\"name\": \"C%d\", \"from\": 1, \"to\": 2, \"start\": %d, \"end\": %d, \"rate\": 1000}",
                                  i ? ", " : "", i + 1, 1000 + 20 * i, 1010 + 20 * i);
        snprintf(js + k, sizeof js - k, "]}");
        plat_mkdir_p("build/tmp/plans");
        plat_write("build/tmp/plans/c.json", js, strlen(js));
        contact_plan pl;
        int rc = contacts_load("build/tmp/plans/c.json", &pl);
        if (total == 40) {
            CHECK_EQ_INT(rc, 0);
            CHECK_EQ_INT(pl.n, 40);
            CHECK_EQ_INT(contact_at(&pl, 2, 1000 + 20 * 39 + 5, 1.0, 1), 40);
        } else {
            CHECK_EQ_INT(rc, -1);
        }
    }
}

int main(void) {
    arena_init(&A, 64 << 20);
    arena_init(&J, 1 << 20);
    RUN(test_config);
    RUN(test_recorded_run_features);
    RUN(test_window_and_time);
    RUN(test_dup_and_pool_full);
    RUN(test_coverage_overlap);
    RUN(test_part_json_round_trip);
    RUN(test_big_contact_plans);
    return T_DONE("test_node");
}
