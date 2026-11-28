#include "t.h"
#include <stdint.h>
#include <stdlib.h>
#include "ba/interp.h"
#include "gate/gate.h"
#include "gate/replay.h"
#include "plat/plat.h"

static arena A;
static char why[256];
static uint8_t buf[1 << 20];
static ba_sem *G;

static ba_sem *sem_file(const char *path) {
    size_t n = 0;
    if (plat_read_file(path, buf, sizeof buf, &n)) return NULL;
    return ba_sem_load(&A, (const char *)buf, n, why, sizeof why);
}

static interp *load_proc(const char *text) {
    ba_eqs *q = ba_eqs_load(&A, text, strlen(text), G, why, sizeof why);
    if (!q) return NULL;
    return interp_load(&A, q, G, gate_prim_names(), why, sizeof why);
}

static int refused(const char *text, const char *want) {
    if (load_proc(text)) { fprintf(stderr, "accepted:\n%s\n", text); return 0; }
    if (!strstr(why, want)) { fprintf(stderr, "reason was: %s (wanted %s)\n", why, want); return 0; }
    return 1;
}

TEST(test_gate_ba_load_checks) {
    size_t n = 0;
    CHECK_EQ_INT(plat_read_file("constraints/bp/gate.ba", buf, sizeof buf, &n), 0);
    buf[n] = 0;
    static char shipped[1 << 16];
    memcpy(shipped, buf, n + 1);
    interp *ok = load_proc(shipped);
    if (!ok) fprintf(stderr, "shipped gate.ba refused: %s\n", why);
    CHECK(ok != NULL);
    CHECK(refused("B(Gate) = B(Part),\nB(Part) = recv . pass . B(Gate),\n", "pass reachable before checkP0"));
    CHECK(refused("B(Gate) = recv . B(Loop),\nB(Loop) = features . B(Loop),\n", "cycle without an event"));
    CHECK(refused("B(Gate) = recv . features . checkP0 . checkS0 . (clean1 + hold) . B(Gate),\n", "not exhaustive"));
    CHECK(refused("B(Gate) = recv . features . checkP0 . checkS0 . (clean0 + flag0) . B(Gate) + nope . B(Gate),\n",
                  "unknown action nope"));
    CHECK(refused("B(Gate) = recv . features . checkP0 . checkS0 . checkP1 . checkS1 . checkP2 . checkS2 . (clean2 + flag2)"
                  " . (release + quarantine) . B(Gate) + delivered . deliver . B(Gate),\n",
                  "deliver reachable before checkP2"));
}

/* load checks on a process over a small, hand-written semantics */
static int refused_with(const char *sem, const char *proc, const char *want) {
    ba_sem *s = ba_sem_load(&A, sem, strlen(sem), why, sizeof why);
    if (!s) { fprintf(stderr, "sem: %s\n", why); return 0; }
    ba_eqs *q = ba_eqs_load(&A, proc, strlen(proc), s, why, sizeof why);
    if (!q) { fprintf(stderr, "proc: %s\n", why); return 0; }
    if (interp_load(&A, q, s, gate_prim_names(), why, sizeof why)) { fprintf(stderr, "accepted: %s\n", proc); return 0; }
    if (!strstr(why, want)) { fprintf(stderr, "reason was: %s (wanted %s)\n", why, want); return 0; }
    return 1;
}

TEST(test_load_check_holes_closed) {
    /* (a) the output is the primitive: `forward` calls forward_part like `pass` */
    CHECK(refused("B(Gate) = recv . features . forward . checkP0 . checkS0 . (clean0 + flag0) . B(Gate),\n",
                  "forward reachable before checkP0"));
    /* (b) a choice whose preconditions read no state is evaluated, not waved through */
    CHECK(refused_with("event e : 1 ->\na : 0 ->\nb : 0 ->\n", "B(G) = e . (a + b) . B(G),\n", "not exhaustive"));
    /* (c) a choice too large to enumerate is refused, not accepted */
    static char sem[4096];
    size_t k = (size_t)snprintf(sem, sizeof sem, "event e : 1 ->\n");
    for (int i = 0; i < 13; i++) k += (size_t)snprintf(sem + k, sizeof sem - k, "state V%d = 0\n", i);
    k += (size_t)snprintf(sem + k, sizeof sem - k, "a : V0 == 0");
    for (int i = 1; i < 13; i++) k += (size_t)snprintf(sem + k, sizeof sem - k, " && V%d == 0", i);
    snprintf(sem + k, sizeof sem - k, " ->\nb : V0 != 0 ->\n");
    CHECK(refused_with(sem, "B(G) = e . (a + b) . B(G),\n", "too large to check"));
    /* (d) a "counted" loop that another action winds back up is not bounded */
    CHECK(refused_with("state N = 0\nevent e : 1 -> N := 3\nstep : N > 0 -> N += -1\nup : 1 -> N += 1\nstop : N <= 0 ->\n",
                       "B(G) = e . B(L),\nB(L) = step . up . B(L) + stop . B(G),\n", "cycle without an event"));
    /* (e) every equation takes part in the cycle check: more than 256 are refused */
    static char many[1 << 16];
    k = 0;
    for (int i = 0; i < 300; i++) k += (size_t)snprintf(many + k, sizeof many - k, "B(E%d) = e . B(E%d),\n", i, (i + 1) % 300);
    CHECK(refused_with("event e : 1 ->\n", many, "too many equations"));
}

/* ---- in-process gate runs over recorded run1, with a fake egress ---- */
typedef struct { int n; int64_t seq[512], off[512]; int delivered; } sink;
static void fwd(void *u, const part_rec *r, const uint8_t *raw, size_t n) {
    (void)raw; (void)n;
    sink *s = u;
    if (s->n < 512) { s->seq[s->n] = r->f[F_SEQ]; s->off[s->n] = r->f[F_OFF]; s->n++; }
}
static void dlv(void *u, const char *path) { (void)path; ((sink *)u)->delivered++; }

static char OUT[256];
static gate *open_gate(const char *pkgfile, int enforce, const char *gate_sem_override, sink *s, const char *base) {
    snprintf(OUT, sizeof OUT, "%s_%llu", base, (unsigned long long)plat_mono_ms());
    const char *out = OUT;
    const char *outs[] = {"gate/decisions.ba", "gate/verdicts.jsonl", "gate/audit.jsonl", "gate/quarantine/index.jsonl",
                          "tier1/verdicts.jsonl", "tier2/verdicts.jsonl", NULL};
    for (int i = 0; outs[i]; i++) {
        char p[512];
        snprintf(p, sizeof p, "%s/%s", out, outs[i]);
        remove(p);
    }
    static gate_config cfg;
    static package pkg;
    static contact_plan plan;
    if (config_load(&A, "config/gate-n2.json", &cfg, why, sizeof why)) return NULL;
    if (package_load(&A, pkgfile, 1794863402.0, &cfg, &pkg, why, sizeof why)) return NULL;
    if (contacts_load("tests/fixtures/ion-run-v1/contacts.json", &plan)) return NULL;
    for (int t = 0; t < 3 && enforce; t++) pkg.t[t].mode = MODE_ENFORCE;
    if (gate_sem_override) {
        ba_sem *gs = sem_file(gate_sem_override);
        size_t n = 0;
        plat_read_file(strstr(gate_sem_override, "broken") ? "build/tmp/broken-gate.ba" : "constraints/bp/gate.ba", buf,
                       sizeof buf, &n);
        pkg.gsem = gs;
        pkg.proc = ba_eqs_load(&A, (const char *)buf, n, gs, why, sizeof why);
        plat_read_file("constraints/bp/gate-audit.pat", buf, sizeof buf, &n);
        pkg.audit = ba_rules_load(&A, (const char *)buf, n, gs, why, sizeof why);
    }
    gate_io io = {fwd, dlv, s, 1};
    memset(s, 0, sizeof *s);
    return gate_open(&A, &cfg, &pkg, &plan, "tests/fixtures/ion-run-v1", out, &io, why, sizeof why);
}

/* feed run1's n2 records up to `until`, then a contact end */
static int feed(gate *g, double from, double until, const char *cp) {
    size_t n = 0;
    static uint8_t lines[1 << 20], jm[1 << 20], pay[1 << 16];
    if (plat_read_file("tests/fixtures/ion-run-v1/n2/features.jsonl", lines, sizeof lines, &n)) return -1;
    for (size_t i = 0; i < n;) {
        size_t j = i;
        while (j < n && lines[j] != '\n') j++;
        arena ja = {jm, sizeof jm, 0};
        const jval *v = json_parse(&ja, (const char *)lines + i, j - i, why, sizeof why);
        i = j + 1;
        double t = v ? json_num(json_get(v, "arrival"), 0) : 0;
        if (!v || t <= from || t > until) continue;
        char p[256];
        size_t pn = 0;
        snprintf(p, sizeof p, "tests/fixtures/ion-run-v1/%s", json_str(json_get(v, "payload_file"), ""));
        plat_read_file(p, pay, sizeof pay, &pn);
        if (gate_recv_record(g, v, pay, pn)) { fprintf(stderr, "recv: %s\n", gate_error(g)); return -1; }
    }
    return cp ? gate_contact_end(g, cp, until) : 0;
}

#define C1 1794863424.1
#define C2 1794863464.1

TEST(test_measure_passes_everything) {
    sink s;
    gate *g = open_gate("constraints/bp/gate-v1.json", 0, NULL, &s, "build/tmp/interp/measure");
    CHECK(g != NULL);
    CHECK_EQ_INT(feed(g, 0, C1, "C1"), 0);
    CHECK_EQ_INT(feed(g, C1, C2, "C2"), 0);
    CHECK_EQ_INT(s.n, 81);                 /* every recorded part, at once */
    CHECK_EQ_INT(gate_audit_violation(g), 0);
    gate_close(g);
}

TEST(test_enforce_holds_and_quarantines) {
    sink s;
    gate *g = open_gate("constraints/bp/gate-v1.json", 1, NULL, &s, "build/tmp/interp/enforce");
    CHECK(g != NULL);
    CHECK_EQ_INT(feed(g, 0, C1, "C1"), 0);
    CHECK_EQ_INT(s.n, 0);                  /* nothing passes before a set is decided */
    CHECK_EQ_INT(feed(g, C1, C2, "C2"), 0);
    int per_set[11] = {0};
    for (int i = 0; i < s.n; i++) per_set[s.seq[i] < 11 ? s.seq[i] : 0]++;
    CHECK_EQ_INT(per_set[1], 8);
    CHECK_EQ_INT(per_set[2], 8);
    for (int k = 3; k <= 10; k++) CHECK_EQ_INT(per_set[k], 0);   /* overlap, gap, totals, header, forgeries */
    CHECK_EQ_INT(s.n, 16);
    int prev = -1, inorder = 1;     /* each released set goes out in arrival order */
    for (int i = 0; i < s.n; i++) if (s.seq[i] == 1) { if (s.off[i] < prev) inorder = 0; prev = (int)s.off[i]; }
    CHECK(inorder);
    CHECK_EQ_INT(gate_quarantined(g), 8);
    CHECK_EQ_INT(gate_audit_violation(g), 0);
    /* release a quarantined set by command: its parts go out; drop removes the next */
    char cmd[128];
    arena ja;
    static uint8_t jm[1 << 16];
    ja = (arena){jm, sizeof jm, 0};
    snprintf(cmd, sizeof cmd, "{\"cmd\":\"release\",\"set\":[\"ipn:1.1\",%lld,3]}", (long long)gate_set_ts(g, 3));
    const jval *c = json_parse(&ja, cmd, strlen(cmd), why, sizeof why);
    int before = s.n;
    CHECK_EQ_INT(gate_command(g, c), 0);
    CHECK_EQ_INT(s.n - before, 8);
    snprintf(cmd, sizeof cmd, "{\"cmd\":\"drop\",\"set\":[\"ipn:1.1\",%lld,4]}", (long long)gate_set_ts(g, 4));
    ja.used = 0;
    c = json_parse(&ja, cmd, strlen(cmd), why, sizeof why);
    CHECK_EQ_INT(gate_command(g, c), 0);
    CHECK_EQ_INT(gate_quarantined(g), 6);
    gate_close(g);
}

TEST(test_enforce_no_leak_late_flag) {
    sink s;
    gate *g = open_gate("constraints/bp/gate-v1.json", 1, NULL, &s, "build/tmp/interp/late");
    CHECK_EQ_INT(feed(g, 0, C2, "C2"), 0);
    for (int i = 0; i < s.n; i++) CHECK(s.seq[i] != 9);
    gate_close(g);
    /* the decision log is Behavior Algebra, follows gate.ba, and the audit never fires */
    size_t n = 0;
    CHECK_EQ_INT(plat_read_file(strcat(strcpy((char[300]){0}, OUT), "/gate/decisions.ba"), buf, sizeof buf, &n), 0);
    ba_eqs *q = ba_eqs_load(&A, (const char *)buf, n, G, why, sizeof why);
    if (!q) fprintf(stderr, "decisions.ba: %s\n", why);
    CHECK(q != NULL);
    CHECK(q && ba_neqs(q) >= 10);
    static uint8_t gb[1 << 16], ab[1 << 16];
    size_t gn = 0, an = 0;
    plat_read_file("constraints/bp/gate.ba", gb, sizeof gb, &gn);
    plat_read_file("constraints/bp/gate-audit.pat", ab, sizeof ab, &an);
    interp *in = interp_load(&A, ba_eqs_load(&A, (const char *)gb, gn, G, why, sizeof why), G, gate_prim_names(), why,
                             sizeof why);
    ba_rules *audit = ba_rules_load(&A, (const char *)ab, an, G, why, sizeof why);
    static uint8_t work[1 << 16];
    for (int e = 0; q && e < ba_neqs(q); e++) {
        const ba_trace *t = ba_eq_trace(q, e);
        CHECK(t != NULL);
        CHECK_EQ_INT(interp_follows(in, t, 1000000), 1);
        for (int k = 0; k < ba_nrules(audit); k++) {
            ba_result r;
            CHECK_EQ_INT(ba_match(audit, k, t, work, sizeof work, 1000000, &r), 0);
            CHECK_EQ_INT(r.fired, 0);
        }
    }
}

TEST(test_audit_stops_a_broken_process) {
    /* a gate.sem whose release ignores TAINT: the audit must catch the release of a tainted set */
    size_t n = 0;
    plat_read_file("constraints/bp/gate.sem", buf, sizeof buf, &n);
    buf[n] = 0;
    char *r = strstr((char *)buf, "release           : TAINT <= 0 -> forward_held()");
    CHECK(r != NULL);
    if (!r) return;
    memcpy(r, "release           : 1          -> forward_held()", 47);
    plat_write("build/tmp/broken-gate.sem", buf, n);
    /* and a process that offers release before quarantine: it still passes the load checks */
    plat_read_file("constraints/bp/gate.ba", buf, sizeof buf, &n);
    buf[n] = 0;
    char *u = strstr((char *)buf, "( quarantine . B(Gate) + release . B(Gate) )");
    CHECK(u != NULL);
    if (!u) return;
    memcpy(u, "( release . B(Gate) + quarantine . B(Gate) )", 44);
    plat_write("build/tmp/broken-gate.ba", buf, n);
    sink s;
    gate *g = open_gate("constraints/bp/gate-v1.json", 1, "build/tmp/broken-gate.sem", &s, "build/tmp/interp/broken");
    CHECK(g != NULL);
    if (!g) { fprintf(stderr, "%s\n", why); return; }
    feed(g, 0, C2, "C2");
    CHECK_EQ_INT(gate_audit_violation(g), 1);
    for (int i = 0; i < s.n; i++) CHECK(s.seq[i] == 1 || s.seq[i] == 2);   /* nothing tainted got out */
    gate_close(g);
}

int main(void) {
    arena_init(&A, 512u << 20);
    G = sem_file("constraints/bp/gate.sem");
    if (!G) { fprintf(stderr, "gate.sem: %s\n", why); return 1; }
    RUN(test_gate_ba_load_checks);
    RUN(test_load_check_holes_closed);
    RUN(test_measure_passes_everything);
    RUN(test_enforce_holds_and_quarantines);
    RUN(test_enforce_no_leak_late_flag);
    RUN(test_audit_stops_a_broken_process);
    arena_free(&A);
    return T_DONE("test_interp");
}
