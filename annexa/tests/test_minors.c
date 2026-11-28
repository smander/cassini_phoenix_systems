/* The minors deferred by the final review (annexa-deferred-minors.txt), each pinned by a test:
 *  m1  the quarantined parts of one set are released together, however many entries they made
 *  m2  a part past max_frags never overwrites a quarantined part or orphans held ones
 *  m3  a late part of a set released on timeout is held for its own time, then decided
 *  m4  a decision log holds a whole set; one too long to keep fails its next check (closed)
 *  m5  attacker-sized lifetimes, ages, offsets and lengths do not overflow (UBSan is fatal)
 *  m6  the receiveFrag field map follows a new semantics even at the same address
 *  m7  quarantine and the measurement records stay within their byte budgets
 *  m8  limits that would crash or silently skip work are refused at load */
#include "t.h"
#include <stdint.h>
#include <stdlib.h>
#include "gate/gate.h"
#include "node/trace.h"
#include "plat/plat.h"

static arena A;
static char why[256];
static gate_config C;
static package P, PE;
static contact_plan PLAN;
static double T0;
static const jval *M;
static char OUT[256];

typedef struct { int n; int64_t seq[4096]; } sink;
static sink S;
static void fwd(void *u, const part_rec *r, const uint8_t *raw, size_t n) {
    (void)raw; (void)n;
    sink *s = u;
    if (s->n < 4096) s->seq[s->n++] = r->f[F_SEQ];
}
static void dlv(void *u, const char *p) { (void)u; (void)p; }
static int count(int64_t seq) {
    int n = 0;
    for (int i = 0; i < S.n; i++) n += S.seq[i] == seq;
    return n;
}

static gate *open_g(package *p, gate_config *c, const char *name) {
    snprintf(OUT, sizeof OUT, "build/tmp/minors/%s_%llu", name, (unsigned long long)plat_mono_ms());
    static gate_config keep[16];
    static int nk;
    gate_config *k = &keep[nk++ % 16];
    *k = *c;
    config_add_peer(k, "10.0.0.1", 1);
    memset(&S, 0, sizeof S);
    gate_io io = {fwd, dlv, &S, 0};
    gate *g = gate_open(&A, k, p, &PLAN, OUT, OUT, &io, why, sizeof why);
    if (!g) fprintf(stderr, "gate_open: %s\n", why);
    return g;
}

/* fragments of set `seq` whose index is in [from, to), in manifest order */
static int send_frags(gate *g, int64_t seq, int from, int to, double at) {
    static uint8_t raw[1 << 16];
    const jval *sets = json_get(M, "sets");
    double t = T0 + at;
    for (size_t i = 0; i < json_len(sets); i++) {
        const jval *s = json_at(sets, i);
        if (json_int(json_get(s, "seq"), -1) != seq) continue;
        const jval *fr = json_get(s, "fragments");
        for (size_t k = 0; k < json_len(fr); k++) {
            int idx = (int)json_int(json_get(json_at(fr, k), "index"), -1);
            if (idx < from || idx >= to) continue;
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

static int release(gate *g, int64_t seq) {
    char cmd[256];
    snprintf(cmd, sizeof cmd, "{\"cmd\": \"release\", \"set\": [\"ipn:1.1\", %lld, %lld]}",
             (long long)gate_set_ts(g, seq), (long long)seq);
    static uint8_t jm[1 << 14];
    arena ja = {jm, sizeof jm, 0};
    const jval *v = json_parse(&ja, cmd, strlen(cmd), why, sizeof why);
    return gate_command(g, v);
}

typedef struct { int n; uint64_t bytes; } tally;
static void tally_cb(const char *name, uint64_t size, double mtime, void *u) {
    (void)name; (void)mtime;
    tally *t = u;
    t->n++;
    t->bytes += size;
}
static tally scan(const char *rel) {
    char p[512];
    tally t = {0, 0};
    snprintf(p, sizeof p, "%s/%s", OUT, rel);
    plat_scan(p, "", tally_cb, &t);
    return t;
}

static int file_count(const char *rel, const char *needle) {
    static uint8_t b[1 << 22];
    char p[512];
    size_t n = 0;
    snprintf(p, sizeof p, "%s/%s", OUT, rel);
    if (plat_read_file(p, b, sizeof b - 1, &n)) return 0;
    b[n] = 0;
    int c = 0;
    for (char *s = (char *)b; (s = strstr(s, needle)); s++) c++;
    return c;
}

/* m1 + m2: max_frags 2, so 6 of set 1's 8 parts have no fragment slot */
TEST(test_overflow_parts_release_together) {
    gate_config c = C;
    c.lim.max_frags = 2;
    c.lim.max_events = 16;
    gate *g = open_g(&PE, &c, "overflow");
    CHECK(g != NULL);
    if (!g) return;
    CHECK_EQ_INT(send_frags(g, 1, 0, 8, 6), 0);
    CHECK_EQ_INT(count(1), 0);                       /* enforce: nothing out yet */
    CHECK_EQ_INT(gate_hold_expired(g, T0 + 6 + 121), 0);   /* the two held parts: timeout -> quarantine */
    CHECK_EQ_INT(scan("gate/held").n, 0);            /* no held part left behind (m2) */
    tally q = scan("gate/quarantine");
    CHECK(q.n >= 1 && q.n <= 3);                     /* entries, not one per part */
    CHECK_EQ_INT(release(g, 1), 0);
    CHECK_EQ_INT(count(1), 8);                       /* every part of the set (m1) */
    CHECK_EQ_INT(gate_quarantined(g), 0);
    gate_close(g);
}

/* m3: on_timeout release; parts 0..5 time out and are released, part 6 arrives later, in a
 * contact. Only T0 enforces (the set-level rules set_too_old / unfillable_gap would taint the
 * set at its timeout and quarantine it, which is not the case under test). */
TEST(test_late_part_after_timeout_release) {
    gate_config c = C;
    c.pol.on_timeout = 0;
    static package p0;
    p0 = P;
    p0.t[0].mode = MODE_ENFORCE;
    p0.t[1].mode = p0.t[2].mode = MODE_MEASURE;
    PLAN.n = 4;
    PLAN.c[3] = (contact){"C4", 1, 2, 100000, T0 + 130, T0 + 150};
    gate *g = open_g(&p0, &c, "late");
    CHECK(g != NULL);
    if (!g) { PLAN.n = 3; return; }
    CHECK_EQ_INT(send_frags(g, 1, 0, 6, 6), 0);
    CHECK_EQ_INT(count(1), 0);
    CHECK_EQ_INT(gate_hold_expired(g, T0 + 6 + 121), 0);
    CHECK_EQ_INT(count(1), 6);                       /* timeoutRelease */
    CHECK_EQ_INT(send_frags(g, 1, 6, 7, 140), 0);   /* late part: held */
    CHECK_EQ_INT(count(1), 6);
    CHECK_EQ_INT(gate_hold_expired(g, T0 + 140 + 60), 0);
    CHECK_EQ_INT(count(1), 6);                       /* its own hold time has not run out */
    CHECK_EQ_INT(gate_hold_expired(g, T0 + 140 + 121), 0);
    CHECK_EQ_INT(count(1), 7);                       /* decided by the timeout policy: released */
    CHECK_EQ_INT(scan("gate/held").n, 0);
    CHECK_EQ_INT(gate_audit_violation(g), 0);
    gate_close(g);
    PLAN.n = 3;
}

/* m4: a set of 8 parts and 30 contact ends: more than 256 log entries, all kept */
TEST(test_long_decision_log_kept_whole) {
    gate *g = open_g(&PE, &C, "longlog");
    CHECK(g != NULL);
    if (!g) return;
    CHECK_EQ_INT(send_frags(g, 1, 0, 7, 6), 0);      /* incomplete: stays open through the checkpoints */
    for (int k = 0; k < 30; k++) {
        char cp[16];
        snprintf(cp, sizeof cp, "C%d", k);
        CHECK_EQ_INT(gate_contact_end(g, cp, T0 + 20 + k * 0.1), 0);
    }
    CHECK_EQ_INT(send_frags(g, 1, 7, 8, 46), 0);     /* in C2, complete: T2, released */
    CHECK_EQ_INT(count(1), 8);
    CHECK_EQ_INT(gate_audit_violation(g), 0);
    gate_close(g);
    /* the set's decision log: one equation with every recv and every checkpoint */
    CHECK_EQ_INT(file_count("gate/decisions.ba", "recv"), 8);
    CHECK_EQ_INT(file_count("gate/decisions.ba", "contactEnd"), 30);
}

TEST(test_overlong_log_fails_closed) {
    gate_config c = C;
    c.lim.max_frags = 2;           /* log room: 2 x 16 + 256 entries */
    c.lim.max_events = 16;
    gate *g = open_g(&PE, &c, "loglimit");
    CHECK(g != NULL);
    if (!g) return;
    CHECK_EQ_INT(send_frags(g, 1, 0, 1, 6), 0);
    for (int k = 0; k < 60; k++) {
        char cp[16];
        snprintf(cp, sizeof cp, "C%d", k);
        CHECK_EQ_INT(gate_contact_end(g, cp, T0 + 20 + k * 0.1), 0);
    }
    CHECK(gate_log_overflows(g) > 0);
    CHECK_EQ_INT(gate_quarantined(g), 1);            /* a set it cannot audit is not released */
    CHECK_EQ_INT(count(1), 0);
    gate_close(g);
}

/* m5: extreme values from a hostile primary block and fragment header */
TEST(test_hostile_values_do_not_overflow) {
    bp7_bundle b;
    memset(&b, 0, sizeof b);
    b.created_ms = INT64_MIN + 1;
    b.lifetime_ms = INT64_MAX;
    b.age_ms = INT64_MAX;
    b.f_frag = 1;
    b.frag_offset = INT64_MAX - 10;
    b.total_adu_len = INT64_MAX;
    b.payload_len = 512;
    part_rec r;
    part_fill(&r, &b, &C, &PLAN, NULL, 1, T0 + 6, 600);
    CHECK(r.f[F_FUTURE] == INT64_MIN);                /* created long ago: saturated, not wrapped to positive */
    CHECK(r.f[F_AGE_GAP] == 0);
    b.created_ms = INT64_MAX;
    b.lifetime_ms = INT64_MIN;
    b.age_ms = 0;
    part_fill(&r, &b, &C, &PLAN, NULL, 1, T0 + 6, 600);
    CHECK(r.f[F_REMAIN] < 0);
    CHECK(r.f[F_FUTURE] > 0);
    /* coverage and held bytes with offsets near the top of int64 */
    store *st = store_new(&A, &(limits){4, 8, 64, 8, 64, 8192, 1000000, 2.0, 0, 0});
    int set;
    part_rec x;
    memset(&x, 0, sizeof x);
    snprintf(x.source, sizeof x.source, "ipn:1.1");
    x.f[F_SEQ] = 9;
    x.f[F_TOTAL] = INT64_MAX;
    x.f[F_OFF] = INT64_MAX - 100;
    x.f[F_LEN] = INT64_MAX;
    store_add(st, &x, &set);
    x.f[F_OFF] = 0;
    x.f[F_LEN] = 10;
    store_add(st, &x, &set);
    CHECK_EQ_INT(set_coverage(st, set), 110);          /* [0,10) and [MAX-100, MAX) */
    ba_trace t = {arena_alloc(&A, sizeof(ba_event) * 16), 0, 16};
    CHECK_EQ_INT(trace_for_node(P.sem, st, &t), 0);
    int hf = ba_act(P.sem, "holdFrag");
    CHECK(t.e[0].f[ba_field(P.sem, hf, "LEN")] == INT64_MAX);   /* saturated, not wrapped */
}

/* m6: a second semantics at the same address, with receiveFrag's fields in another order */
TEST(test_field_map_follows_new_semantics) {
    static uint8_t text[1 << 16];
    size_t n = 0;
    CHECK_EQ_INT(plat_read_file("constraints/bp/bp.sem", text, sizeof text - 1, &n), 0);
    text[n] = 0;
    arena a2;
    arena_init(&a2, 8u << 20);
    char err[256];
    ba_sem *s1 = ba_sem_load(&a2, (const char *)text, n, err, sizeof err);
    CHECK(s1 != NULL);
    part_rec r;
    memset(&r, 0, sizeof r);
    r.f[F_OFF] = 1111;
    r.f[F_LEN] = 2222;
    ba_trace t = {arena_alloc(&A, sizeof(ba_event) * 4), 0, 4};
    CHECK_EQ_INT(trace_for_part(s1, &r, &t), 0);
    char *p = strstr((char *)text, "receiveFrag(OFF=-1, LEN,");
    CHECK(p != NULL);
    if (!p) return;
    memcpy(p, "receiveFrag(LEN, OFF=-1,", 24);       /* same length, fields swapped */
    arena_reset(&a2);
    ba_sem *s2 = ba_sem_load(&a2, (const char *)text, n, err, sizeof err);
    CHECK(s2 == s1);                                 /* the case: same address */
    CHECK_EQ_INT(trace_for_part(s2, &r, &t), 0);
    int rf = ba_act(s2, "receiveFrag");
    CHECK_EQ_INT(t.e[0].f[ba_field(s2, rf, "OFF")], 1111);
    CHECK_EQ_INT(t.e[0].f[ba_field(s2, rf, "LEN")], 2222);
    arena_free(&a2);
}

/* m7: 300 malformed datagrams in enforce, a small quarantine budget, a small record budget */
TEST(test_disk_budgets) {
    gate_config c = C;
    c.lim.quarantine_bytes = 20000;
    c.lim.record_bytes = 30000;
    gate *g = open_g(&PE, &c, "budget");
    CHECK(g != NULL);
    if (!g) return;
    uint8_t junk[100];
    memset(junk, 0xff, sizeof junk);
    for (int i = 0; i < 300; i++) CHECK_EQ_INT(gate_recv_raw(g, junk, sizeof junk, "10.0.0.1", T0 + 6 + i * 0.001), 0);
    tally q = scan("gate/quarantine");
    CHECK(q.n <= 256);                                /* directories: bounded by the table */
    CHECK(gate_quarantine_bytes(g) <= 20000);         /* bytes the gate wrote under quarantine/ */
    CHECK(gate_quarantine_dropped(g) > 0);
    for (int s = 1; s <= 12; s++) send_frags(g, s, 0, 8, 7 + s);
    tally pay = scan("n2/payloads");
    CHECK(pay.bytes <= 30000);
    CHECK(gate_records_dropped(g) > 0);
    gate_close(g);
}

/* m8: limits refused at load (config) and at gate_open (a config built in code) */
TEST(test_limits_validated) {
    static const char *bad[] = {"\"max_sets\": 0", "\"max_sets\": 300", "\"max_frags\": 0", "\"max_frags\": 300",
                                "\"max_frags\": 100, \"max_events\": 160", "\"max_unit\": 0", "\"max_events\": 0", NULL};
    plat_mkdir_p("build/tmp/minors");
    for (int i = 0; bad[i]; i++) {
        char cfg[512];
        snprintf(cfg, sizeof cfg, "{\"node\": 2, \"limits\": {%s}}", bad[i]);
        plat_write("build/tmp/minors/cfg.json", cfg, strlen(cfg));
        gate_config c;
        arena a2;
        arena_init(&a2, 1 << 20);
        int rc = config_load(&a2, "build/tmp/minors/cfg.json", &c, why, sizeof why);
        if (rc == 0) fprintf(stderr, "accepted: %s\n", bad[i]);
        CHECK(rc != 0);
        CHECK(strstr(why, "limits") != NULL);
        arena_free(&a2);
    }
    const char *good = "{\"node\": 2, \"limits\": {\"max_sets\": 256, \"max_frags\": 64, \"max_events\": 130}}";
    plat_write("build/tmp/minors/cfg.json", good, strlen(good));
    gate_config c;
    arena a2;
    arena_init(&a2, 1 << 20);
    CHECK_EQ_INT(config_load(&a2, "build/tmp/minors/cfg.json", &c, why, sizeof why), 0);
    arena_free(&a2);
    gate_config z = C;
    z.lim.max_sets = 0;
    snprintf(OUT, sizeof OUT, "build/tmp/minors/zero");
    gate_io io = {fwd, dlv, &S, 0};
    CHECK(gate_open(&A, &z, &P, &PLAN, OUT, OUT, &io, why, sizeof why) == NULL);
    CHECK(strstr(why, "max_sets") != NULL);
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
    PE.t[0].mode = PE.t[1].mode = PE.t[2].mode = MODE_ENFORCE;
    arena ja = {jm, sizeof jm, 0};
    M = json_parse(&ja, (const char *)mb, n, why, sizeof why);
    T0 = json_num(json_get(M, "creation_ts_ms"), 0) / 1000.0 + 946684800.0;
    PLAN.T0 = T0;
    PLAN.n = 3;
    PLAN.c[0] = (contact){"C1", 1, 2, 100000, T0 + 5, T0 + 20};
    PLAN.c[1] = (contact){"C2", 1, 2, 100000, T0 + 45, T0 + 60};
    PLAN.c[2] = (contact){"C3", 2, 3, 100000, T0 + 90, T0 + 110};
    RUN(test_overflow_parts_release_together);
    RUN(test_late_part_after_timeout_release);
    RUN(test_long_decision_log_kept_whole);
    RUN(test_overlong_log_fails_closed);
    RUN(test_field_map_follows_new_semantics);
    RUN(test_disk_budgets);
    RUN(test_limits_validated);
    RUN(test_hostile_values_do_not_overflow);   /* last: before the fix UBSan stops the run here */
    arena_free(&A);
    return T_DONE("test_minors");
}
