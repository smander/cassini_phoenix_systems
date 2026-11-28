/* Attack wave 2 (decoder extensions): every rule fires on its case and not on its control,
 * and every wave 2 set, sent through the gates, is caught by the rule the catalog names. */
#include "t.h"
#include <stdint.h>
#include <stdlib.h>
#include "gate/gate.h"
#include "plat/plat.h"

static arena A;
static char why[256];
static gate_config C, C3;
static package P;
static uint8_t buf[1 << 21];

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

#define FIELDS "VERSION=7,F_FRAG=1,CRC_TYPE=2,CRC_OK=1,DST_SCHEME=2,DST_NODE=3,DST_SVC=1,SRC_NODE=1,SRC_SVC=1," \
               "RPT_NODE=1,CREATED=1000,LIFETIME=3600000,IN_WIN=1,PREV_CL=1,C_FROM=1,PREV_BLK=1,REMAIN=3500000," \
               "NEXT_OUT=80000,AGE=12000,OFF=0,LEN=512,TOTAL=4016,SRC_PLAUSIBLE=1,C_BYTES=600,C_BUDGET=1500000"
#define RF(x) "B(t) = receiveFrag(" FIELDS x ").0,"
typedef struct { const char *rule; int tier; const char *yes, *no; } kase;
static const kase CASES[] = {
    {"frag_too_small", 0, RF(",LEN=8"), RF(",OFF=4008,LEN=8")},
    {"fragment_of_mnf", 0, RF(",F_MNF=1"), RF(",F_MNF=1,F_FRAG=0,OFF=-1,TOTAL=-1")},
    {"nonreplicated_ext", 0, RF(",NONREPL_EXT=1"), RF("")},
    {"unknown_peer", 0, RF(",PREV_CL=0,IN_WIN=0,SRC_PLAUSIBLE=-1"), RF("")},
    {"implausible_source", 0, RF(",SRC_PLAUSIBLE=0"), RF(",SRC_PLAUSIBLE=-1")},
    {"contact_overrun", 0, RF(",C_BYTES=1800,C_BUDGET=1000"), RF(",C_BYTES=1000,C_BUDGET=1000")},
    {"crc_required", 0, RF(",CRC_TYPE=0,CRC_OK=-1"), RF("")},
    {"block_crc_bad", 0, RF(",BLK_CRC_BAD=1"), RF("")},
    {"trailing_bytes", 0, RF(",TRAILING=3"), RF("")},
    {"dup_block_number", 0, RF(",DUP_BLKNUM=1"), RF("")},
    {"payload_layout", 0, RF(",N_PAYLOAD=2"), RF("")},
    {"payload_layout", 0, RF(",PAYLOAD_LAST=0"), RF("")},
    {"unknown_delete_block", 0, RF(",UNK_BLOCKS=1,UNK_DELETE=1"), RF(",UNK_BLOCKS=1")},
    {"bad_flags_or_version", 0, RF(",F_RESV=8388608"), RF("")},
    {"bad_flags_or_version", 0, RF(",VERSION=6"), RF("")},
    {"sec_target_missing", 0, RF(",SEC_TGT_BAD=1"), RF("")},
    {"sec_forbidden_target", 0, RF(",BCB_ON_PRIMARY=1"), RF("")},
    {"sec_forbidden_target", 0, RF(",BIB_ON_BCB=1"), RF("")},
    {"admin_from_unexpected", 0, RF(",F_ADMIN=1,F_FRAG=0,OFF=-1,TOTAL=-1,SRC_PLAUSIBLE=0"),
     RF(",F_ADMIN=1,F_FRAG=0,OFF=-1,TOTAL=-1")},
    {"legal_part", 0, RF(",CBOR_CANON=0"), RF("")},
    {"too_many_fragments", 1, "B(t) = storeFrag(TOTAL=216,N_FRAGS=27).0,", "B(t) = storeFrag(TOTAL=4016,N_FRAGS=8).0,"},
    {"shadow_mismatch", 2, "B(t) = unit(SIZE=4016,SRC=2,SHADOW_MATCH=0).0,", "B(t) = unit(SIZE=4016,SRC=2,SHADOW_MATCH=-1).0,"},
    {NULL, 0, NULL, NULL}};

TEST(test_wave2_rules_fire_and_hold_back) {
    for (int i = 0; CASES[i].rule; i++) {
        int y = fires(CASES[i].tier, CASES[i].rule, CASES[i].yes), n = fires(CASES[i].tier, CASES[i].rule, CASES[i].no);
        if (y != 1 || n != 0) fprintf(stderr, "  %s: fires=%d on its case, %d on its control\n", CASES[i].rule, y, n);
        CHECK_EQ_INT(y, 1);
        CHECK_EQ_INT(n, 0);
    }
    /* [E4] stripped BIB, offline: only where the node requires a BIB (set 46 is not sent live) */
    CHECK_EQ_INT(fires(0, "bib_missing", RF("")), 0);
    CHECK_EQ_INT(ba_set_const(P.sem, "REQUIRE_BIB", 1), 0);
    CHECK_EQ_INT(fires(0, "bib_missing", RF("")), 1);
    CHECK_EQ_INT(fires(0, "bib_missing", RF(",BIB_ON_PAYLOAD=1,F_FRAG=0,OFF=-1,TOTAL=-1")), 0);
    ba_set_const(P.sem, "REQUIRE_BIB", 0);
}

/* ---- through the gates ---- */
typedef struct { int64_t seq; int tier; char rules[512], node[256]; char verdict[24]; } vline;
static vline V[8192];
static int NV;

static void read_verdicts(const char *path) {
    size_t n = 0;
    NV = 0;
    if (plat_read_file(path, buf, sizeof buf, &n)) return;
    static uint8_t jm[1 << 20];
    for (size_t i = 0; i < n && NV < 8192;) {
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
        l->rules[0] = l->node[0] = 0;
        const jval *rs = json_get(v, "reasons");
        for (size_t r = 0; r < json_len(rs); r++) {
            int node = !strcmp(json_str(json_get(json_at(rs, r), "kind"), ""), "N");
            char *dst = node ? l->node : l->rules;
            size_t cap = node ? sizeof l->node : sizeof l->rules;
            strncat(dst, json_str(json_get(json_at(rs, r), "rule"), ""), cap - strlen(dst) - 2);
            strcat(dst, " ");
        }
    }
}

static int has_rule(int64_t seq, const char *rule) {
    char w[80];
    snprintf(w, sizeof w, "%s ", rule);
    for (int i = 0; i < NV; i++)
        if (V[i].seq == seq && strstr(V[i].rules, w)) return 1;
    return 0;
}

static int verdicts_with(const char *verdict) {
    int n = 0;
    for (int i = 0; i < NV; i++) n += !strcmp(V[i].verdict, verdict);
    return n;
}

static void nofwd(void *u, const part_rec *r, const uint8_t *raw, size_t n) { (void)u; (void)r; (void)raw; (void)n; }
static void nodlv(void *u, const char *p) { (void)u; (void)p; }

static const jval *M;
static double T0;
static contact_plan PLAN;

static int send_step(gate *g, const char *phase, const char *via, double send_at, double at, const char *peer,
                     int only_seq) {
    static uint8_t raw[1 << 16];
    char p[512];
    double t = T0 + at;
    const jval *sets = json_get(M, "sets");
    for (size_t i = 0; i < json_len(sets); i++) {
        const jval *s = json_at(sets, i), *fr = json_get(s, "fragments");
        if (only_seq && json_int(json_get(s, "seq"), -1) != only_seq) continue;
        for (size_t k = 0; k < json_len(fr); k++) {
            const jval *f = json_at(fr, k);
            if (phase && strcmp(json_str(json_get(f, "phase"), ""), phase)) continue;
            if (via && strcmp(json_str(json_get(f, "via"), ""), via)) continue;
            if (send_at >= 0 && json_num(json_get(f, "send_at"), -2) != send_at) continue;
            snprintf(p, sizeof p, "tests/fixtures/campaign/bundles/%s", json_str(json_get(f, "file"), ""));
            size_t rn = 0;
            if (plat_read_file(p, raw, sizeof raw, &rn)) continue;
            for (int rep = 0; rep < json_int(json_get(f, "repeat"), 1); rep++) {
                t += 0.002;
                if (gate_recv_raw(g, raw, rn, peer, t)) { fprintf(stderr, "recv: %s\n", gate_error(g)); return -1; }
            }
        }
    }
    return 0;
}

TEST(test_wave2_sets_through_the_gates) {
    size_t n = 0;
    static uint8_t mb[1 << 20], jm[1 << 22];
    CHECK_EQ_INT(plat_read_file("tests/fixtures/campaign/manifest.json", mb, sizeof mb, &n), 0);
    arena ja = {jm, sizeof jm, 0};
    M = json_parse(&ja, (const char *)mb, n, why, sizeof why);
    CHECK(M != NULL);
    if (!M) return;
    T0 = json_num(json_get(M, "creation_ts_ms"), 0) / 1000.0 + 946684800.0;
    memset(&PLAN, 0, sizeof PLAN);
    PLAN.T0 = T0;
    PLAN.n = 3;
    PLAN.c[0] = (contact){"C1", 1, 2, 100000, T0 + 5, T0 + 20};
    PLAN.c[1] = (contact){"C2", 1, 2, 100000, T0 + 45, T0 + 60};
    PLAN.c[2] = (contact){"C3", 2, 3, 100000, T0 + 90, T0 + 110};
    /* the satellite (n2) */
    gate_config cfg = C;
    cfg.lim.max_sets = 128;
    config_add_peer(&cfg, "10.0.0.1", 1);
    config_add_peer(&cfg, "10.0.0.3", 3);
    const char *out = "build/tmp/wave2/n2";
    char p[512];
    snprintf(p, sizeof p, "%s/gate/verdicts.jsonl", out);
    remove(p);
    gate_io io = {nofwd, nodlv, NULL, 1};
    gate *g = gate_open(&A, &cfg, &P, &PLAN, "build/tmp/wave2", out, &io, why, sizeof why);
    CHECK(g != NULL);
    if (!g) { fprintf(stderr, "%s\n", why); return; }
    CHECK_EQ_INT(send_step(g, "A", "n1", -1, 6, "10.0.0.1", 0), 0);
    CHECK_EQ_INT(send_step(g, "X", "direct", 10, 10, "10.0.0.1", 0), 0);
    CHECK_EQ_INT(send_step(g, "X", "n3", 10, 10, "10.0.0.3", 0), 0);
    CHECK_EQ_INT(send_step(g, "X", "stranger", 10, 10, "10.0.0.9", 0), 0);
    CHECK_EQ_INT(gate_contact_end(g, "C1", T0 + 22), 0);
    CHECK_EQ_INT(send_step(g, "X", "direct", 30, 30, "10.0.0.1", 0), 0);
    CHECK_EQ_INT(send_step(g, "B", "n1", -1, 46, "10.0.0.1", 0), 0);
    CHECK_EQ_INT(gate_contact_end(g, "C2", T0 + 62), 0);
    gate_close(g);
    read_verdicts(p);
    struct { int64_t seq; const char *rules[2]; } want[] = {
        {18, {"frag_too_small", "too_many_fragments"}}, {20, {"fragment_of_mnf"}}, {22, {"nonreplicated_ext"}},
        {23, {"unknown_peer"}}, {24, {"implausible_source"}}, {34, {"crc_required"}}, {35, {"block_crc_bad"}},
        {37, {"trailing_bytes"}}, {38, {"legal_part"}}, {39, {"dup_block_number"}}, {40, {"payload_layout"}},
        {41, {"unknown_delete_block"}}, {42, {"bad_flags_or_version"}}, {43, {"security_on_fragment"}},
        {44, {"sec_target_missing"}}, {45, {"sec_forbidden_target"}}, {48, {"admin_from_unexpected"}}, {0, {NULL}}};
    for (int i = 0; want[i].seq; i++)
        for (int k = 0; k < 2 && want[i].rules[k]; k++) {
            if (!has_rule(want[i].seq, want[i].rules[k]))
                fprintf(stderr, "  set %lld: %s did not fire\n", (long long)want[i].seq, want[i].rules[k]);
            CHECK(has_rule(want[i].seq, want[i].rules[k]));
        }
    CHECK(verdicts_with("malformed") >= 1);          /* set 36's truncated fragment */
    /* the good sets stay clean in the same mixed traffic */
    for (int i = 0; i < NV; i++)
        if (V[i].seq == 1 || V[i].seq == 2) CHECK_EQ_STR(V[i].rules, "");
    /* the dish (n3): genuine fragments of set 26 from n2 in C3, and a forgery straight from n1 */
    gate_config c3 = C3;
    config_add_peer(&c3, "10.0.0.1", 1);
    config_add_peer(&c3, "10.0.0.2", 2);
    out = "build/tmp/wave2/n3";
    snprintf(p, sizeof p, "%s/gate/verdicts.jsonl", out);
    remove(p);
    g = gate_open(&A, &c3, &P, &PLAN, "build/tmp/wave2", out, &io, why, sizeof why);
    CHECK(g != NULL);
    if (!g) return;
    CHECK_EQ_INT(send_step(g, NULL, "n1", -1, 92, "10.0.0.2", 26), 0);
    CHECK_EQ_INT(send_step(g, "X", "n1_to_n3", 95, 95, "10.0.0.1", 26), 0);
    gate_close(g);
    read_verdicts(p);
    CHECK(has_rule(26, "wrong_neighbour"));
    CHECK(has_rule(26, "overlap_rewrite"));
}

int main(void) {
    arena_init(&A, 512u << 20);
    if (config_load(&A, "config/gate-n2.json", &C, why, sizeof why) ||
        config_load(&A, "config/gate-n3.json", &C3, why, sizeof why) ||
        package_load(&A, "constraints/bp/gate-v3.json", 1794863402.0, &C, &P, why, sizeof why)) {
        fprintf(stderr, "setup: %s\n", why);
        return 1;
    }
    RUN(test_wave2_rules_fire_and_hold_back);
    RUN(test_wave2_sets_through_the_gates);
    arena_free(&A);
    return T_DONE("test_wave2");
}
