#include "t.h"
#include <stdint.h>
#include <stdlib.h>
#include "gate/daemon.h"
#include "plat/plat.h"
#include "util/hash.h"

static char why[256], dir[256];
static uint8_t buf[1 << 20];
#define T0 1794863402.0

static void wr(const char *rel, const char *text) {
    char p[512];
    snprintf(p, sizeof p, "%s/%s", dir, rel);
    plat_write(p, text, strlen(text));
}

static int count_lines(const char *rel, const char *needle) {
    char p[512];
    size_t n = 0;
    snprintf(p, sizeof p, "%s/%s", dir, rel);
    if (plat_read_file(p, buf, sizeof buf - 1, &n)) return 0;
    buf[n] = 0;
    int c = 0;
    for (char *s = (char *)buf; (s = strstr(s, needle)); s++) c++;
    return c;
}

static void copy(const char *from, const char *rel) {
    size_t n = 0;
    char p[512];
    snprintf(p, sizeof p, "%s/%s", dir, rel);
    if (plat_read_file(from, buf, sizeof buf, &n) == 0) plat_write(p, buf, n);
}

/* a fresh node: run r1 with run1's contact plan, a package copy, a config */
static const char *cat_text(void) {
    static uint8_t c[8192];
    size_t n = 0;
    if (plat_read_file("tests/fixtures/products/catalogue.json", c, sizeof c - 1, &n)) return "";
    c[n] = 0;
    return (const char *)c;
}

static char egress_cfg[256] = "\"udp_out\": \"127.0.0.1:9\"";
static char ingress_cfg[64] = "";

static gated *setup(const char *name, int max_sets, const char *mode) {
    snprintf(dir, sizeof dir, "build/tmp/daemon/%s_%llu", name, (unsigned long long)plat_mono_ms());
    char p[512];
    snprintf(p, sizeof p, "%s/runs/r1/n2/delivered", dir);
    plat_mkdir_p(p);
    snprintf(p, sizeof p, "%s/uplink", dir);
    plat_mkdir_p(p);
    copy("tests/fixtures/ion-run-v1/contacts.json", "runs/r1/contacts.json");
    wr("runs/CURRENT", "r1\n");
    const char *files[] = {"gate-v1.json", "gate-v2.json", "bp.sem", "t0-v1.pat", "ba-v1.pat", "ba-v2.pat", "t2-v1.pat",
                           "t0-spec-v1.pat", "t1-spec-v1.pat", "t2-spec-v1.pat", "gate.sem", "gate.ba", "gate-audit.pat", NULL};
    for (int i = 0; files[i]; i++) {
        char from[256], to[256];
        snprintf(from, sizeof from, "constraints/bp/%s", files[i]);
        snprintf(to, sizeof to, "uplink/%s", files[i]);
        copy(from, to);
    }
    if (!strcmp(mode, "enforce")) {   /* every tier enforcing in the copy */
        snprintf(p, sizeof p, "%s/uplink/gate-v1.json", dir);
        size_t n = 0;
        plat_read_file(p, buf, sizeof buf - 1, &n);
        buf[n] = 0;
        for (char *s = (char *)buf; (s = strstr(s, "\"mode\": \"measure\"")); s++) memcpy(s, "\"mode\": \"enforce\"", 17);
        plat_write(p, buf, n);
        package_rehash(p, why, sizeof why);
    }
    char cfg[1024];
    snprintf(cfg, sizeof cfg,
             "{\"node\": 2, \"peers\": {\"127.0.0.1\": 1}, \"routes\": {\"1\": [1], \"3\": [3]},"
             " \"contact_plan\": \"{run}/contacts.json\", \"constraints\": \"%s/uplink/gate-v1.json\","
             " \"ingress\": {\"udp_in\": 0, \"dir_in\": \"{run}/n2/delivered\"%s},"
             " \"egress\": {%s, \"dir_out\": \"{run}/n2/inbox\"},"
             " \"limits\": {\"max_sets\": %d, \"max_frags\": 16, \"max_unit\": 65536, \"max_events\": 64,"
             " \"checkpoint_delay\": 2.0}, \"policy\": {\"on_timeout\": \"quarantine\"}}",
             dir, ingress_cfg, egress_cfg, max_sets);
    wr("gate.json", cfg);
    char cp[512], rp[512];
    snprintf(cp, sizeof cp, "%s/gate.json", dir);
    snprintf(rp, sizeof rp, "%s/runs", dir);
    gated *d = daemon_open(cp, rp, NULL, why, sizeof why);
    if (!d) fprintf(stderr, "daemon_open: %s\n", why);
    return d;
}

static int inject_set(gated *d, int set, double t, const char *phases) {
    char p[256];
    int n = 0;
    for (int k = 0; k < 9; k++) {
        const char *ph[] = {"A", "B"};
        for (int q = 0; q < 2; q++) {
            if (!strchr(phases, ph[q][0])) continue;
            size_t len = 0;
            snprintf(p, sizeof p, "tests/fixtures/ion-run-v1/sender/bundles/s%d_f%d_%s.bin", set, k, ph[q]);
            if (plat_read_file(p, buf, sizeof buf, &len)) continue;
            if (daemon_inject(d, buf, len, "127.0.0.1", t + 0.01 * k)) return -1;
            n++;
        }
    }
    return n;
}

TEST(test_checkpoint_fires_once) {
    gated *d = setup("cp", 64, "measure");
    CHECK(d != NULL);
    if (!d) return;
    double c1_end = T0 + 20;                                /* run1: C1 is [T0+5, T0+20) */
    CHECK_EQ_INT(inject_set(d, 1, T0 + 6, "A"), 4);              /* phase A only: 4 fragments */
    CHECK_EQ_INT(daemon_step(d, c1_end + 1.9), 0);
    CHECK_EQ_INT(count_lines("runs/r1/n2/tier1/verdicts.jsonl", "\"checkpoint\":\"C1\""), 0);
    CHECK_EQ_INT(daemon_step(d, c1_end + 2.1), 0);
    CHECK_EQ_INT(count_lines("runs/r1/n2/tier1/verdicts.jsonl", "\"checkpoint\":\"C1\""), 1);
    CHECK_EQ_INT(daemon_step(d, c1_end + 3.0), 0);
    CHECK_EQ_INT(count_lines("runs/r1/n2/tier1/verdicts.jsonl", "\"checkpoint\":\"C1\""), 1);
    CHECK_EQ_INT(count_lines("runs/r1/n2/tier1/verdicts.jsonl", "clean_partial"), 1);
    daemon_close(d);
}

TEST(test_pool_full) {
    gated *d = setup("pool", 2, "measure");
    CHECK(d != NULL);
    if (!d) return;
    CHECK(inject_set(d, 1, T0 + 6, "A") > 0);
    CHECK(inject_set(d, 2, T0 + 7, "A") > 0);
    int before = daemon_forwarded(d);
    CHECK(inject_set(d, 3, T0 + 8, "A") > 0);              /* a third set: the poorest partial set is evicted */
    CHECK_EQ_INT(gate_pool_full(daemon_gate(d)), 0);
    CHECK_EQ_INT(daemon_forwarded(d) - before, 4);         /* measure: forwarded, and checked */
    daemon_close(d);
    d = setup("pool_enf", 2, "enforce");
    CHECK(d != NULL);
    if (!d) return;
    inject_set(d, 1, T0 + 6, "A");
    inject_set(d, 2, T0 + 7, "A");
    before = daemon_forwarded(d);
    inject_set(d, 3, T0 + 8, "A");
    CHECK_EQ_INT(gate_pool_full(daemon_gate(d)), 0);
    CHECK_EQ_INT(daemon_forwarded(d) - before, 0);         /* enforce: held (incomplete), nothing out */
    CHECK_EQ_INT(count_lines("runs/r1/n2/gate/quarantine/index.jsonl", "evicted: store full"), 1);
    daemon_close(d);
}

TEST(test_sighup_bad_uplink) {
    gated *d = setup("hup", 64, "measure");
    CHECK(d != NULL);
    if (!d) return;
    CHECK_EQ_INT(gate_version(daemon_gate(d)), 1);
    char p[512];
    size_t n = 0;
    snprintf(p, sizeof p, "%s/uplink/ba-v1.pat", dir);
    plat_read_file(p, buf, sizeof buf, &n);
    buf[n - 2] ^= 1;
    plat_write(p, buf, n);
    CHECK(daemon_reload(d, why, sizeof why) != 0);
    CHECK(strstr(why, "sha256") != NULL);
    CHECK_EQ_INT(gate_version(daemon_gate(d)), 1);
    CHECK_EQ_INT(count_lines("runs/r1/n2/gate/uplink.jsonl", "package refused"), 1);
    /* the uplink now names v2 (valid): the swap happens, and new verdicts carry version 2 */
    snprintf(p, sizeof p, "%s/uplink/gate-v2.json", dir);
    daemon_set_constraints(d, p);
    CHECK_EQ_INT(daemon_reload(d, why, sizeof why), 0);
    CHECK_EQ_INT(gate_version(daemon_gate(d)), 2);
    inject_set(d, 6, T0 + 6, "AB");
    CHECK(count_lines("runs/r1/n2/gate/verdicts.jsonl", "\"constraints_version\":2") > 0);
    /* a gate.ba that fails the load checks is refused the same way */
    snprintf(p, sizeof p, "%s/uplink/gate.ba", dir);
    const char *bad = "B(Gate) = recv . pass . B(Gate),\n";
    plat_write(p, bad, strlen(bad));
    snprintf(p, sizeof p, "%s/uplink/gate-v2.json", dir);
    package_rehash(p, why, sizeof why);
    CHECK(daemon_reload(d, why, sizeof why) != 0);
    CHECK(strstr(why, "before checkP0") != NULL);
    CHECK_EQ_INT(gate_version(daemon_gate(d)), 2);
    daemon_close(d);
}

TEST(test_delivered_scan) {
    gated *d = setup("dir", 64, "measure");
    CHECK(d != NULL);
    if (!d) return;
    size_t n = 0;
    plat_read_file("tests/fixtures/ion-run-v1/n3/delivered/testfile5", buf, sizeof buf, &n);
    char p[512];
    snprintf(p, sizeof p, "%s/runs/r1/n2/delivered/testfile1", dir);
    plat_write(p, buf, n / 2);                               /* still being written */
    double t = T0 + 100;
    daemon_step(d, t);
    plat_write(p, buf, n);                                   /* grew */
    daemon_step(d, t + 1.5);
    CHECK_EQ_INT(count_lines("runs/r1/n2/tier2/verdicts.jsonl", "testfile1"), 0);
    daemon_step(d, t + 3.0);
    CHECK_EQ_INT(count_lines("runs/r1/n2/tier2/verdicts.jsonl", "testfile1"), 0);   /* stable only 1.5 s */
    daemon_step(d, t + 3.6);
    CHECK_EQ_INT(count_lines("runs/r1/n2/tier2/verdicts.jsonl", "testfile1"), 1);
    CHECK_EQ_INT(count_lines("runs/r1/n2/tier2/verdicts.jsonl", "\"rule\":\"declared_equals_actual\""), 1);
    daemon_step(d, t + 5);
    CHECK_EQ_INT(count_lines("runs/r1/n2/tier2/verdicts.jsonl", "testfile1"), 1);   /* judged once */
    snprintf(p, sizeof p, "%s/runs/r1/n2/inbox/testfile1", dir);
    CHECK(plat_exists(p));                                    /* measure: delivered to the application */
    daemon_close(d);
}


/* a Copernicus product delivered at the dish reaches the application as the published file:
 * named by its product name, without the envelope, its MD5 the catalogue's */
TEST(test_product_delivered_bare) {
    gated *d = setup("prod", 64, "measure");
    CHECK(d != NULL);
    if (!d) return;
    const char *files[] = {"gate-v4.json", "t0-v3.pat", "t1-v3.pat", "t2-v4.pat", "t0-spec-v3.pat", "t1-spec-v3.pat",
                           "t2-spec-v4.pat", NULL};
    char from[256], to[256], p[512];
    for (int i = 0; files[i]; i++) {
        snprintf(from, sizeof from, "constraints/bp/%s", files[i]);
        snprintf(to, sizeof to, "uplink/%s", files[i]);
        copy(from, to);
    }
    copy("tests/fixtures/products/catalogue.json", "uplink/copernicus-catalogue-v1.json");
    snprintf(p, sizeof p, "%s/uplink/gate-v4.json", dir);
    CHECK_EQ_INT(package_rehash(p, why, sizeof why), 0);
    daemon_set_constraints(d, p);
    CHECK_EQ_INT(daemon_reload(d, why, sizeof why), 0);
    const char *S2 = "S2B_MSIL2A_20261101T091019_N0511_R050_T35UQR_20261101T120000.SAFE.zip";
    snprintf(from, sizeof from, "tests/fixtures/products/%s.cpr", S2);
    copy(from, "runs/r1/n2/delivered/testfile7");
    double t = T0 + 100;
    daemon_step(d, t);
    daemon_step(d, t + 2.5);
    CHECK_EQ_INT(count_lines("runs/r1/n2/tier2/verdicts.jsonl", "testfile7"), 1);
    snprintf(p, sizeof p, "%s/runs/r1/n2/inbox/%s", dir, S2);
    CHECK(plat_exists(p));
    size_t n = 0;
    static uint8_t got[1 << 18];
    CHECK_EQ_INT(plat_read_file(p, got, sizeof got, &n), 0);
    char md5[33];
    md5_hex(got, n, md5);
    CHECK_EQ_INT(n, 50000);
    CHECK(strstr(cat_text(), md5) != NULL);                   /* the MD5 the catalogue publishes */
    snprintf(p, sizeof p, "%s/runs/r1/n2/inbox/testfile7", dir);
    CHECK(!plat_exists(p));                                   /* the envelope file itself is not handed over */
    /* the same product name delivered again never overwrites what the application has */
    copy(from, "runs/r1/n2/delivered/testfile9");
    daemon_step(d, t + 5);
    daemon_step(d, t + 7.5);
    snprintf(p, sizeof p, "%s/runs/r1/n2/inbox/%s", dir, S2);
    CHECK(plat_exists(p));
    snprintf(p, sizeof p, "%s/runs/r1/n2/inbox/%s.1", dir, S2);
    CHECK(plat_exists(p));
    /* a product name that tries to leave the inbox is never used as a path */
    static uint8_t evil[1 << 17];
    size_t en = 0;
    snprintf(from, sizeof from, "tests/fixtures/products/%s.cpr", S2);
    plat_read_file(from, evil, sizeof evil, &en);
    memcpy(evil + 5, "../../../escape.zip", 19);              /* same length as nothing: overwrite the name start */
    snprintf(p, sizeof p, "%s/runs/r1/n2/delivered/testfile8", dir);
    plat_write(p, evil, en);
    daemon_step(d, t + 10);
    daemon_step(d, t + 12.5);
    snprintf(p, sizeof p, "%s/runs/escape.zip", dir);
    CHECK(!plat_exists(p));
    snprintf(p, sizeof p, "%s/runs/r1/escape.zip", dir);
    CHECK(!plat_exists(p));
    daemon_close(d);
}

/* C3: no run open, a process that fails its load checks must still be refused */
TEST(test_reload_checks_process_without_a_run) {
    gated *d = setup("norun", 64, "measure");
    CHECK(d != NULL);
    if (!d) return;
    char p[512];
    snprintf(p, sizeof p, "%s/runs/CURRENT", dir);
    remove(p);
    daemon_step(d, T0 + 1);
    CHECK(daemon_gate(d) == NULL);
    snprintf(p, sizeof p, "%s/uplink/gate.ba", dir);
    const char *bad = "B(Gate) = recv . pass . B(Gate),\n";
    plat_write(p, bad, strlen(bad));
    snprintf(p, sizeof p, "%s/uplink/gate-v1.json", dir);
    package_rehash(p, why, sizeof why);
    CHECK(daemon_reload(d, why, sizeof why) != 0);
    CHECK(strstr(why, "before checkP0") != NULL);
    daemon_close(d);
}

/* C3: a current run whose gate cannot open: enforce drops, measure forwards; retries back off */
TEST(test_no_gate_fails_closed_in_enforce) {
    for (int enforce = 0; enforce < 2; enforce++) {
        gated *d = setup(enforce ? "nogate_enf" : "nogate_meas", 64, enforce ? "enforce" : "measure");
        CHECK(d != NULL);
        if (!d) return;
        wr("runs/CURRENT", "r2\n");                    /* r2 has no contact plan */
        int before = daemon_forwarded(d), fails = daemon_open_failures(d);
        CHECK_EQ_INT(inject_set(d, 1, T0 + 6, "A"), 4); /* four datagrams within 0.03 s */
        CHECK(daemon_gate(d) == NULL);
        CHECK_EQ_INT(daemon_forwarded(d) - before, enforce ? 0 : 4);
        CHECK_EQ_INT(daemon_open_failures(d) - fails, 1);   /* one attempt, not one per datagram */
        inject_set(d, 1, T0 + 8, "A");                  /* two seconds later: tried again */
        CHECK_EQ_INT(daemon_open_failures(d) - fails, 2);
        daemon_close(d);
    }
}

/* I8: many units, and one too large to read: none is left behind */
TEST(test_delivery_never_stalls) {
    for (int enforce = 0; enforce < 2; enforce++) {
        gated *d = setup(enforce ? "many_enf" : "many_meas", 64, enforce ? "enforce" : "measure");
        CHECK(d != NULL);
        if (!d) return;
        size_t n = 0;
        plat_read_file("tests/fixtures/ion-run-v1/n3/delivered/testfile1", buf, sizeof buf, &n);
        char p[512];
        for (int i = 0; i < 300; i++) {
            snprintf(p, sizeof p, "%s/runs/r1/n2/delivered/testfile%d", dir, i + 1);
            plat_write(p, buf, n);
        }
        static uint8_t big[2u << 20];
        snprintf(p, sizeof p, "%s/runs/r1/n2/delivered/huge", dir);
        plat_write(p, big, sizeof big);
        double t = T0 + 200;
        for (int k = 0; k < 8; k++) daemon_step(d, t + 2.5 * k);
        CHECK_EQ_INT(count_lines("runs/r1/n2/tier2/verdicts.jsonl", "\"file\":\"testfile"), 300);
        snprintf(p, sizeof p, "%s/runs/r1/n2/delivered/huge", dir);
        CHECK(!plat_exists(p));                          /* moved on, not retried forever */
        snprintf(p, sizeof p, enforce ? "%s/runs/r1/n2/gate/quarantine/units/huge" : "%s/runs/r1/n2/inbox/huge", dir);
        CHECK(plat_exists(p));
        CHECK_EQ_INT(count_lines("runs/r1/n2/gate/errors.jsonl", "unit too large"), 1);
        daemon_close(d);
    }
}

static int drain_socket(int fd, int *last, int *in_order) {
    static uint8_t r[65536];
    int got = 0, ready = 0;
    while (plat_poll(&fd, 1, 0, &ready) > 0 && ready) {
        char ip[46];
        uint16_t port;
        long n = plat_udp_recv(fd, r, sizeof r, ip, &port);
        if (n < 2) break;
        int id = r[0] << 8 | r[1];
        if (id != *last + 1) *in_order = 0;
        *last = id;
        got++;
    }
    return got;
}

/* a released burst leaves at the egress rate: ION's induct dropped 11 of 17 product
   fragments when n2 sent a whole held set back to back */
TEST(test_forwarding_is_paced) {
    int rx = plat_udp_bind(0);
    CHECK(rx >= 0);
    snprintf(egress_cfg, sizeof egress_cfg, "\"udp_out\": \"127.0.0.1:%u\", \"rate_bytes_per_s\": 400000",
             (unsigned)plat_udp_port(rx));
    gated *d = setup("paced", 8, "measure");
    snprintf(egress_cfg, sizeof egress_cfg, "\"udp_out\": \"127.0.0.1:9\"");
    CHECK(d != NULL);
    if (!d) return;
    static uint8_t b[8000];
    for (int i = 1; i <= 40; i++) {   /* not bundles: measure forwards them unchanged */
        b[0] = (uint8_t)(i >> 8);
        b[1] = (uint8_t)i;
        daemon_inject(d, b, sizeof b, "127.0.0.1", T0);
    }
    int last = 0, in_order = 1;
    int first = drain_socket(rx, &last, &in_order);
    CHECK(first >= 1 && first <= 10);          /* 64 KiB of burst, the rest waits */
    CHECK_EQ_INT(daemon_forwarded(d), 40);      /* every one was passed by the gate */
    int got = first;
    for (int k = 1; k <= 120; k++) {           /* 320 kB at 400 kB/s: under a second */
        daemon_step(d, T0 + 0.01 * k);
        got += drain_socket(rx, &last, &in_order);
    }
    CHECK_EQ_INT(got, 40);
    CHECK(in_order);
    CHECK_EQ_INT(daemon_egress_pending(d), 0);
    daemon_close(d);
}

/* A burst must not wait in the kernel's socket buffer while the gate checks one datagram
 * at a time: the relay lost the last 7 of 191 CFDP bundles that way (RcvbufErrors 7).
 * One turn of the loop takes everything that is waiting and checks a bounded part of it. */
TEST(test_a_burst_is_taken_in_one_turn) {
    gated *d = setup("burst", 8, "measure");
    CHECK(d != NULL);
    if (!d) return;
    int port = daemon_listen(d), tx = plat_udp_bind(0);
    CHECK(port > 0 && tx >= 0);
    static uint8_t b[1000];
    for (int i = 0; i < 150; i++) {              /* 150 kB: fits a default socket buffer on both platforms */
        b[0] = (uint8_t)i;
        plat_udp_send(tx, "127.0.0.1", (uint16_t)port, b, sizeof b);
    }
    int ready = 0;
    plat_poll(&tx, 1, 50, &ready);               /* loopback delivery settles */
    CHECK_EQ_INT(daemon_poll(d, 200), DAEMON_TURN_MAX);
    CHECK_EQ_INT(daemon_queued(d), 150 - DAEMON_TURN_MAX);   /* the kernel's buffer is empty: all taken */
    int total = DAEMON_TURN_MAX;
    for (int k = 0; k < 10; k++) total += daemon_poll(d, 0);
    CHECK_EQ_INT(total, 150);
    CHECK_EQ_INT(daemon_forwarded(d), 150);
    daemon_close(d);
}

/* review: one turn takes at most a bounded number of datagrams, so timers, holds, the
 * directory scan and signals still run under sustained input; the queue keeps the rest, in
 * order, and wraps around its end */
TEST(test_turns_are_bounded_and_the_queue_wraps) {
    int rx = plat_udp_bind(0);
    snprintf(egress_cfg, sizeof egress_cfg, "\"udp_out\": \"127.0.0.1:%u\", \"rate_bytes_per_s\": 0", (unsigned)plat_udp_port(rx));
    snprintf(ingress_cfg, sizeof ingress_cfg, ", \"queue_bytes\": 262144");
    gated *d = setup("bounded", 8, "measure");
    ingress_cfg[0] = 0;
    snprintf(egress_cfg, sizeof egress_cfg, "\"udp_out\": \"127.0.0.1:9\"");
    CHECK(d != NULL);
    if (!d) return;
    int port = daemon_listen(d), tx = plat_udp_bind(0), last = 0, in_order = 1, got = 0;
    static uint8_t b[1000];
    for (int round = 0; round < 3; round++) {          /* 3 x 300 kB through a 256 kB queue */
        for (int i = 0; i < 150; i++) {
            int id = round * 150 + i + 1;
            b[0] = (uint8_t)(id >> 8); b[1] = (uint8_t)id;
            plat_udp_send(tx, "127.0.0.1", (uint16_t)port, b, sizeof b);
        }
        int ready = 0;
        plat_poll(&tx, 1, 50, &ready);
        int n1 = daemon_poll(d, 200);
        CHECK(n1 <= DAEMON_TURN_MAX);
        for (int k = 0; k < 10 && n1; k++) n1 = daemon_poll(d, 0);
        got += drain_socket(rx, &last, &in_order);
    }
    CHECK_EQ_INT(daemon_forwarded(d), 450);
    CHECK_EQ_INT(got, 450);
    CHECK(in_order);
    daemon_close(d);
}

/* m9: a package older than the active one is refused; every uplink outcome is also written next
 * to the package (status-nN.jsonl), with the version and modes, whether or not a run is open */
TEST(test_uplink_refuses_downgrade) {
    gated *d = setup("down", 64, "measure");
    CHECK(d != NULL);
    if (!d) return;
    char p[512];
    snprintf(p, sizeof p, "%s/uplink/gate-v2.json", dir);
    daemon_set_constraints(d, p);
    CHECK_EQ_INT(daemon_reload(d, why, sizeof why), 0);
    CHECK_EQ_INT(gate_version(daemon_gate(d)), 2);
    snprintf(p, sizeof p, "%s/uplink/gate-v1.json", dir);
    daemon_set_constraints(d, p);
    CHECK(daemon_reload(d, why, sizeof why) != 0);
    CHECK(strstr(why, "older") != NULL);
    CHECK_EQ_INT(gate_version(daemon_gate(d)), 2);
    CHECK_EQ_INT(count_lines("uplink/status-n2.jsonl", "\"event\":\"package swapped\""), 1);
    CHECK_EQ_INT(count_lines("uplink/status-n2.jsonl", "\"event\":\"package refused\""), 1);
    CHECK_EQ_INT(count_lines("uplink/status-n2.jsonl", "\"version\":2"), 1);
    CHECK(count_lines("uplink/status-n2.jsonl", "\"modes\":[\"measure\",\"measure\",\"measure\"]") >= 1);
    daemon_close(d);
}

/* m12: what the gate sent on (udp-out) is recorded, so a relay-side leak can be counted */
TEST(test_forwarded_parts_recorded) {
    gated *d = setup("fwdlog", 64, "measure");
    CHECK(d != NULL);
    if (!d) return;
    int n = inject_set(d, 6, T0 + 6, "AB");
    CHECK(n > 0);
    CHECK_EQ_INT(count_lines("runs/r1/n2/gate/forwarded.jsonl", "payload_sha256"), daemon_forwarded(d));
    CHECK(daemon_forwarded(d) > 0);
    daemon_close(d);
}

int main(void) {
    RUN(test_checkpoint_fires_once);
    RUN(test_pool_full);
    RUN(test_sighup_bad_uplink);
    RUN(test_delivered_scan);
    RUN(test_product_delivered_bare);
    RUN(test_reload_checks_process_without_a_run);
    RUN(test_no_gate_fails_closed_in_enforce);
    RUN(test_delivery_never_stalls);
    RUN(test_forwarding_is_paced);
    RUN(test_a_burst_is_taken_in_one_turn);
    RUN(test_turns_are_bounded_and_the_queue_wraps);
    RUN(test_uplink_refuses_downgrade);
    RUN(test_forwarded_parts_recorded);
    return T_DONE("test_daemon");
}
