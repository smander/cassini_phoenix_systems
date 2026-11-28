/* Attack wave 1: every rule fires on its case and not on its control; recorded good
 * traffic stays clean; every new attack set, sent through the gate, is caught by the
 * rule the catalog names (docs/history/bp-features-and-attacks.md). */
#include "t.h"
#include <stdint.h>
#include <stdlib.h>
#include "gate/gate.h"
#include "gate/replay.h"
#include "plat/plat.h"

static arena A;
static char why[256];
static gate_config C;
static package P;
static uint8_t buf[1 << 21];

/* does `rule` fire on the observed behaviour `text` (checked with every rule of `tier`)? */
static int fires(int tier, const char *rule, const char *text) {
    ba_eqs *q = ba_eqs_load(&A, text, strlen(text), P.sem, why, sizeof why);
    if (!q) { fprintf(stderr, "trace: %s\n", why); return -1; }
    checker ck;
    checker_init(&ck, &A, &P, &C.lim);
    tier_verdict v;
    memset(&v, 0, sizeof v);
    check_tier(&ck, tier, ba_eq_trace(q, 0), 0, &v);
    for (int i = 0; i < v.nreasons; i++)
        if (!strcmp(v.r[i].rule, rule)) return 1;
    return 0;
}

#define FIELDS "VERSION=7,F_FRAG=1,CRC_TYPE=2,CRC_OK=1,DST_SCHEME=2,DST_NODE=3,DST_SVC=1,SRC_NODE=1," \
               "SRC_SVC=1,RPT_NODE=1,CREATED=1000,LIFETIME=3600000,IN_WIN=1,PREV_CL=1,C_FROM=1,PREV_BLK=1," \
               "REMAIN=3500000,NEXT_OUT=80000,AGE=12000,OFF=0,LEN=512,TOTAL=4016"
#define RF "B(t) = receiveFrag(" FIELDS
#define TWO(second) "B(t) = receiveFrag(" FIELDS ").receiveFrag(" FIELDS second ").0,"
typedef struct { const char *rule; int tier; const char *yes, *no; } kase;
static const kase CASES[] = {
    {"offset_out_of_range", 0, RF ",OFF=3900).0,", RF ").0,"},
    {"offset_out_of_range", 0, RF ",OFF=9223372036854775700).0,", RF ").0,"},   /* OFF + LEN must not wrap */
    {"legal_part", 0, RF ",OFF=9223372036854775700).0,", RF ").0,"},
    {"total_too_large", 0, RF ",TOTAL=1073741824).0,", RF ",TOTAL=1048576).0,"},
    {"replayed_fragment", 0, RF ",DUP=3).0,", RF ",DUP=2).0,"},
    {"outside_contact", 0, RF ",IN_WIN=0).0,", RF ").0,"},
    {"wrong_neighbour", 0, RF ",PREV_CL=3,PREV_BLK=3).0,", RF ").0,"},
    {"prev_node_mismatch", 0, RF ",PREV_BLK=1,PREV_CL=3).0,", RF ",PREV_BLK=0,PREV_CL=3,C_FROM=3).0,"},
    {"hop_limit_exceeded", 0, RF ",HOPS=8,HOP_LIMIT=7).0,", RF ",HOPS=8).0,"},
    {"expired_on_arrival", 0, RF ",REMAIN=-1).0,", RF ",REMAIN=0,NEXT_OUT=0).0,"},
    {"created_in_future", 0, RF ",FUTURE=5001).0,", RF ",FUTURE=5000).0,"},
    {"no_clock_no_age", 0, RF ",CREATED=0,AGE=-1).0,", RF ",CREATED=0).0,"},
    {"age_inconsistent", 0, RF ",AGE_GAP=-990000).0,", RF ",AGE_GAP=1).0,"},
    {"lifetime_too_long", 0, RF ",LIFETIME=864000000).0,", RF ",LIFETIME=86400000).0,"},
    {"cannot_arrive", 0, RF ",REMAIN=30000,NEXT_OUT=60000).0,", RF ",REMAIN=30000,NEXT_OUT=-1).0,"},
    {"primary_crc_bad", 0, RF ",CRC_OK=0).0,", RF ",CRC_OK=-1,CRC_TYPE=0).0,"},
    {"security_on_fragment", 0, RF ",BIB=1).0,", RF ",F_FRAG=0,OFF=-1,TOTAL=-1,BIB=1).0,"},
    {"report_reflection", 0, RF ",F_RPT=2,RPT_NODE=3).0,", RF ",F_RPT=2).0,"},
    {"admin_fragment", 0, RF ",F_ADMIN=1).0,", RF ",F_ADMIN=1,F_FRAG=0,OFF=-1,TOTAL=-1).0,"},
    {"too_many_open_sets", 1, "B(t) = nodeState(OPEN_SETS=33).0,", "B(t) = nodeState(OPEN_SETS=32).0,"},
    {"overlap_rewrite", 1, "B(t) = storeFrag(OFF=412,LEN=612,OVL=100,OVL_DIFF=100).0,",
     "B(t) = storeFrag(OFF=412,LEN=612,OVL=100,OVL_DIFF=0).0,"},
    {"unit_fields_differ", 1, TWO(",DST_SVC=2"), TWO("")},
    {"mixed_prev_node", 1, TWO(",PREV_CL=3"), TWO("")},
    {"set_too_old", 1, "B(t) = storeFrag(SET_AGE=120001,MORE=0).0,", "B(t) = storeFrag(SET_AGE=120001,MORE=1).0,"},
    {"bad_magic", 1, "B(t) = storeFrag(HDR_MAGIC_OK=0).0,", "B(t) = storeFrag().0,"},
    {"unknown_type", 1, "B(t) = storeFrag(HDR_TYPE=7).0,", "B(t) = storeFrag(HDR_TYPE=1).0,"},
    {"header_overlap", 1, "B(t) = storeFrag(OFF=0,OVL_DIFF=4).0,", "B(t) = storeFrag(OFF=16,OVL_DIFF=4,HDR_TYPE=1).0,"},
    {"header_set_mismatch", 1, "B(t) = storeFrag(HDR_SET=99,SEQ=54).0,", "B(t) = storeFrag(HDR_SET=54,SEQ=54).0,"},
    {NULL, 0, NULL, NULL}};

TEST(test_wave1_rules_fire_and_hold_back) {
    for (int i = 0; CASES[i].rule; i++) {
        int y = fires(CASES[i].tier, CASES[i].rule, CASES[i].yes), n = fires(CASES[i].tier, CASES[i].rule, CASES[i].no);
        if (y != 1 || n != 0) fprintf(stderr, "  %s: fires=%d on its case, %d on its control\n", CASES[i].rule, y, n);
        CHECK_EQ_INT(y, 1);
        CHECK_EQ_INT(n, 0);
    }
}

/* ---- recorded traffic ---- */
typedef struct { int64_t seq; int tier; char rules[512], node[256]; char verdict[24]; } vline;
static vline V[4096];
static int NV;

static void read_verdicts(const char *path) {
    size_t n = 0;
    NV = 0;
    if (plat_read_file(path, buf, sizeof buf, &n)) return;
    static uint8_t jm[1 << 20];
    for (size_t i = 0; i < n && NV < 4096;) {
        size_t j = i;
        while (j < n && buf[j] != '\n') j++;
        arena a = {jm, sizeof jm, 0};
        const jval *v = json_parse(&a, (const char *)buf + i, j - i, why, sizeof why);
        i = j + 1;
        if (!v) continue;
        vline *l = &V[NV++];
        l->seq = json_int(json_get(json_get(v, "set"), "seq"), -1);
        l->tier = (int)json_int(json_get(v, "tier"), -1);
        snprintf(l->verdict, sizeof l->verdict, "%s", json_str(json_get(v, "verdict"), ""));
        l->rules[0] = 0;
        const jval *rs = json_get(v, "reasons");
        l->node[0] = 0;
        for (size_t r = 0; r < json_len(rs); r++) {
            int node = !strcmp(json_str(json_get(json_at(rs, r), "kind"), ""), "N");
            char *dst = node ? l->node : l->rules;
            size_t cap = node ? sizeof l->node : sizeof l->rules;
            strncat(dst, json_str(json_get(json_at(rs, r), "rule"), ""), cap - strlen(dst) - 2);
            strcat(dst, " ");
        }
    }
}

static int any_reason(int64_t seq) {
    for (int i = 0; i < NV; i++)
        if (V[i].seq == seq && V[i].rules[0]) return 1;
    return 0;
}

static int has_rule(int64_t seq, const char *rule) {
    char w[80];
    snprintf(w, sizeof w, "%s ", rule);
    for (int i = 0; i < NV; i++)
        if (V[i].seq == seq && (strstr(V[i].rules, w) || strstr(V[i].node, w))) return 1;
    return 0;
}

TEST(test_no_false_positives_on_recorded_traffic) {
    const char *runs[2] = {"tests/fixtures/ion-run-v1", "tests/fixtures/ion-run-v2"};
    double cps[2][2] = {{1794863424.1, 1794863464.1}, {1794863549.1, 1794863589.1}};
    for (int r = 0; r < 2; r++)
        for (int c = 0; c < 2; c++) {
            char out[256], path[300];
            snprintf(out, sizeof out, "build/tmp/wave1/run%d_C%d", r + 1, c + 1);
            replay_opts o = {"config/gate-n2.json", "constraints/bp/gate-v3.json", runs[r], out, cps[r][c], c ? "C2" : "C1", 0};
            CHECK_EQ_INT(replay_run(&o, why, sizeof why), 0);
            snprintf(path, sizeof path, "%s/gate/verdicts.jsonl", out);
            read_verdicts(path);
            CHECK(NV > 50);
            CHECK(!any_reason(1));
            CHECK(!any_reason(2));
            if (c == 1)
                for (int s = 3; s <= 10; s++) {
                    if (!any_reason(s)) fprintf(stderr, "  run%d C2: bad set %d caught by nothing\n", r + 1, s);
                    CHECK(any_reason(s));
                }
        }
}

/* ---- the new attack sets, through the gate ---- */
static void nofwd(void *u, const part_rec *r, const uint8_t *raw, size_t n) { (void)u; (void)r; (void)raw; (void)n; }
static void nodlv(void *u, const char *p) { (void)u; (void)p; }

TEST(test_wave1_sets_through_the_gate) {
    size_t n = 0;
    static uint8_t mb[1 << 20], jm[1 << 22], raw[1 << 16];
    CHECK_EQ_INT(plat_read_file("tests/fixtures/campaign/manifest.json", mb, sizeof mb, &n), 0);
    arena ja = {jm, sizeof jm, 0};
    const jval *m = json_parse(&ja, (const char *)mb, n, why, sizeof why);
    CHECK(m != NULL);
    if (!m) return;
    double T0 = json_num(json_get(m, "creation_ts_ms"), 0) / 1000.0 + 946684800.0;
    contact_plan plan;
    memset(&plan, 0, sizeof plan);
    plan.T0 = T0;
    plan.n = 3;
    plan.c[0] = (contact){"C1", 1, 2, 100000, T0 + 5, T0 + 20};
    plan.c[1] = (contact){"C2", 1, 2, 100000, T0 + 45, T0 + 60};
    plan.c[2] = (contact){"C3", 2, 3, 100000, T0 + 90, T0 + 110};
    gate_config cfg = C;
    cfg.lim.max_sets = 128;
    config_add_peer(&cfg, "10.0.0.1", 1);
    config_add_peer(&cfg, "10.0.0.3", 3);
    const char *out = "build/tmp/wave1/sets";
    char p[512];
    snprintf(p, sizeof p, "%s/gate/verdicts.jsonl", out);
    remove(p);
    gate_io io = {nofwd, nodlv, NULL, 1};
    gate *g = gate_open(&A, &cfg, &P, &plan, "build/tmp/wave1", out, &io, why, sizeof why);
    CHECK(g != NULL);
    if (!g) { fprintf(stderr, "%s\n", why); return; }
    /* send in the test bed's order: phase A via n1 (in C1), direct and n3 at T0+10, C1 ends,
       direct at T0+30, phase B via n1 (in C2), C2 ends */
    struct { const char *phase, *via; double send_at, at; const char *cp; double cp_at; } steps[] = {
        {"A", "n1", -1, 6, NULL, 0}, {"X", "direct", 10, 10, NULL, 0}, {"X", "n3", 10, 10, "C1", 22},
        {"X", "direct", 30, 30, NULL, 0}, {"B", "n1", -1, 46, "C2", 62}};
    const jval *sets = json_get(m, "sets");
    for (int st = 0; st < 5; st++) {
        double t = T0 + steps[st].at;
        for (size_t i = 0; i < json_len(sets); i++) {
            const jval *fr = json_get(json_at(sets, i), "fragments");
            for (size_t k = 0; k < json_len(fr); k++) {
                const jval *f = json_at(fr, k);
                if (strcmp(json_str(json_get(f, "phase"), ""), steps[st].phase) ||
                    strcmp(json_str(json_get(f, "via"), ""), steps[st].via))
                    continue;
                if (steps[st].send_at >= 0 && json_num(json_get(f, "send_at"), -2) != steps[st].send_at) continue;
                snprintf(p, sizeof p, "tests/fixtures/campaign/bundles/%s", json_str(json_get(f, "file"), ""));
                size_t rn = 0;
                if (plat_read_file(p, raw, sizeof raw, &rn)) continue;
                const char *peer = !strcmp(steps[st].via, "n3") ? "10.0.0.3" : "10.0.0.1";
                for (int rep = 0; rep < json_int(json_get(f, "repeat"), 1); rep++) {
                    t += 0.002;
                    CHECK_EQ_INT(gate_recv_raw(g, raw, rn, peer, t), 0);
                }
            }
        }
        if (steps[st].cp) CHECK_EQ_INT(gate_contact_end(g, steps[st].cp, T0 + steps[st].cp_at), 0);
    }
    gate_close(g);
    snprintf(p, sizeof p, "%s/gate/verdicts.jsonl", out);
    read_verdicts(p);
    struct { int64_t seq; const char *rules[3]; } want[] = {
        {11, {"outside_contact"}}, {12, {"prev_node_mismatch", "wrong_neighbour", "mixed_prev_node"}},
        {13, {"expired_on_arrival"}}, {14, {"unit_fields_differ"}}, {16, {"offset_out_of_range"}},
        {17, {"total_too_large"}}, {19, {"replayed_fragment"}}, {21, {"unit_fields_differ"}},
        {25, {"hop_limit_exceeded"}}, {28, {"created_in_future"}}, {29, {"no_clock_no_age"}},
        {30, {"age_inconsistent"}}, {31, {"lifetime_too_long"}}, {32, {"cannot_arrive"}}, {33, {"primary_crc_bad"}},
        {47, {"report_reflection"}}, {49, {"admin_fragment"}}, {51, {"bad_magic"}}, {52, {"unknown_type"}},
        {53, {"header_overlap"}}, {54, {"header_set_mismatch"}}, {0, {NULL}}};
    for (int i = 0; want[i].seq; i++)
        for (int k = 0; k < 3 && want[i].rules[k]; k++) {
            if (!has_rule(want[i].seq, want[i].rules[k])) fprintf(stderr, "  set %lld: %s did not fire\n", (long long)want[i].seq, want[i].rules[k]);
            CHECK(has_rule(want[i].seq, want[i].rules[k]));
        }
    int open_hit = 0;
    for (int s = 5000; s < 5034; s++) open_hit |= has_rule(s, "too_many_open_sets");
    CHECK(open_hit);
    /* the controls: the good sets and the same-bytes overlap are caught by nothing (node-wide
       findings during the flood are reported on them, but never taint them) */
    const int64_t clean[] = {1, 2, 15};
    for (int i = 0; i < 3; i++) {
        if (any_reason(clean[i])) fprintf(stderr, "  control set %lld has reasons\n", (long long)clean[i]);
        CHECK(!any_reason(clean[i]));
    }
}

int main(void) {
    arena_init(&A, 512u << 20);
    if (config_load(&A, "config/gate-n2.json", &C, why, sizeof why) ||
        package_load(&A, "constraints/bp/gate-v3.json", 1794863402.0, &C, &P, why, sizeof why)) {
        fprintf(stderr, "setup: %s\n", why);
        return 1;
    }
    RUN(test_wave1_rules_fire_and_hold_back);
    RUN(test_no_false_positives_on_recorded_traffic);
    RUN(test_wave1_sets_through_the_gate);
    arena_free(&A);
    return T_DONE("test_wave1");
}
