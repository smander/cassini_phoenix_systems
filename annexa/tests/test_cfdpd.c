/* annexa-node cfdpd: the CFDP gate on a live link. PDUs go in as if received (or over UDP);
 * what the daemon forwards is read from a UDP socket the test binds, as the next hop would
 * read it. A legal transfer goes out whole, in order, byte for byte, only after its EOF; a
 * transfer kept back, or still open at the end, sends nothing. */
#include "t.h"
#include <stdint.h>
#include <stdlib.h>
#include "cfdp/cfdpd.h"
#include "cfdp/cgate.h"
#include "cfdp/passplan.h"
#include "util/json.h"
#include "util/pool.h"
#include "cfdp/pdu.h"
#include "node/package.h"
#include "plat/plat.h"

#define FIX "build/tmp/cfdp"
#define TMP "build/tmp/cfdpd"
static char why[256], out[256], fwd[64];
static uint8_t CAP[1 << 20], buf[1 << 20], got[1 << 16], RXB[1 << 21];
static size_t rec_at[4096], rec_len[4096], rx_at[4096], rx_len[4096], rxn;
static int nrec, nrx, rx = -1;
/* the forwarding rate: what goes out at once is at most a 64 kB burst (gate/egress.h), so
 * no socket buffer has to hold a whole transfer (Linux caps one at about 212 kB) */
#define RATE 2000000

static size_t be32(const uint8_t *b) { return (size_t)b[0] << 24 | (size_t)b[1] << 16 | (size_t)b[2] << 8 | b[3]; }

/* the CFDP package with tier t in enforce mode where e[t], as a copy in TMP/`tag`
 * (constraints/ never changes); its path into `path` */
static const char *mode_pkg(const char *tag, const int e[3], char *path, size_t cap) {
    const char *files[] = {"gate-cfdp-v2.json", "cfdp.sem", "t0-cfdp-v2.pat", "t0-spec-cfdp-v2.pat", "t1-cfdp-v2.pat",
                           "t1-spec-cfdp-v2.pat", "t2-cfdp-v2.pat", "t2-spec-cfdp-v2.pat", "cgate.sem", "cgate.ba",
                           "cgate-audit.pat", NULL};
    char dir[200], from[256], to[256];
    size_t n = 0;
    snprintf(dir, sizeof dir, TMP "/%s", tag);
    plat_mkdir_p(dir);
    for (int i = 0; files[i]; i++) {
        snprintf(from, sizeof from, "constraints/cfdp/%s", files[i]);
        snprintf(to, sizeof to, "%s/%s", dir, files[i]);
        if (plat_read_file(from, buf, sizeof buf, &n) == 0) plat_write(to, buf, n);
    }
    snprintf(path, cap, "%s/gate-cfdp-v2.json", dir);
    plat_read_file(path, buf, sizeof buf - 1, &n);
    buf[n] = 0;
    char *s = (char *)buf;                                 /* the tiers' modes, in tier order */
    for (int t = 0; t < 3 && (s = strstr(s, "\"mode\": \"measure\"")); t++, s++)
        if (e[t]) memcpy(s, "\"mode\": \"enforce\"", 17);
    plat_write(path, buf, n);
    if (package_rehash(path, why, sizeof why)) fprintf(stderr, "rehash: %s\n", why);
    return path;
}

/* the CFDP package with every tier in enforce mode */
static const char *enforce_pkg(void) {
    static char path[256];
    static const int all[3] = {1, 1, 1};
    return path[0] ? path : mode_pkg("pkg_enforce", all, path, sizeof path);
}

static void rm_tree(const char *dir) {
    char c[600];
    snprintf(c, sizeof c, "rm -rf '%s'", dir);
    if (system(c)) fprintf(stderr, "cannot remove %s\n", dir);
}

/* a fresh output folder TMP/TAG_TIME into `out`. The one made before is removed then, and the
 * last at the end: the tests leave no timestamped folders behind. */
static void fresh_out(const char *tag) {
    if (out[0]) rm_tree(out);
    snprintf(out, sizeof out, TMP "/%s_%llu", tag, (unsigned long long)plat_mono_ms());
    plat_mkdir_p(out);
}

/* a fixture capture into CAP, its records indexed; the index of its last EOF, or -1 */
static int load(const char *name) {
    char p[256];
    size_t n = 0;
    int eof = -1;
    snprintf(p, sizeof p, FIX "/%s.cfdp", name);
    nrec = 0;
    if (plat_read_file(p, CAP, sizeof CAP, &n)) { fprintf(stderr, "cannot read %s\n", p); return -1; }
    for (size_t at = 0; at + 4 <= n && nrec < 4096; at += 4 + be32(CAP + at)) {
        cf_pdu pdu;
        rec_at[nrec] = at + 4;
        rec_len[nrec] = be32(CAP + at);
        if (cf_decode(CAP + at + 4, rec_len[nrec], &pdu) == 0 && pdu.type == 0 && pdu.directive == CF_EOF) eof = nrec;
        nrec++;
    }
    return eof;
}

/* the next datagram the next hop got, into `got`: its length, or -1 when none came in time */
static long receive(int timeout_ms) {
    int ready = 0;
    if (plat_poll(&rx, 1, timeout_ms, &ready) <= 0 || !ready) return -1;
    return plat_udp_recv(rx, got, sizeof got, NULL, NULL);
}

/* everything waiting on the next hop's socket into the list of what it received; called
 * after every PDU and every step, so the socket never has to hold more than one burst */
static void drain(void) {
    for (long n; (n = receive(0)) >= 0; nrx++)
        if (nrx < 4096 && rxn + (size_t)n <= sizeof RXB) {
            memcpy(RXB + rxn, got, (size_t)n);
            rx_at[nrx] = rxn;
            rx_len[nrx] = (size_t)n;
            rxn += (size_t)n;
        }
}

/* a daemon with the package `pkg` forwarding to the test's socket at RATE, listening on a
 * free port; out is fresh */
static cfdpd *start_with(const char *tag, const char *config, const char *plan, const char *pkg) {
    fresh_out(tag);
    if (rx < 0) rx = plat_udp_bind(0);
    drain();                                           /* nothing left from a test before */
    nrx = 0;
    rxn = 0;
    snprintf(fwd, sizeof fwd, "127.0.0.1:%u", (unsigned)plat_udp_port(rx));
    cfdpd *d = cfdpd_open(config, pkg, plan, NULL, out, fwd, RATE, why, sizeof why);
    if (!d) { fprintf(stderr, "cfdpd_open %s: %s\n", tag, why); return NULL; }
    if (cfdpd_listen(d, 0) <= 0) { fprintf(stderr, "cfdpd_listen %s failed\n", tag); cfdpd_close(d); return NULL; }
    return d;
}

/* the same with the package with every tier in enforce mode */
static cfdpd *start(const char *tag, const char *config, const char *plan) { return start_with(tag, config, plan, enforce_pkg()); }

static int summary_has(const char *needle) {
    char p[400];
    size_t n = 0;
    snprintf(p, sizeof p, "%s/gate/summary.json", out);
    if (plat_read_file(p, buf, sizeof buf - 1, &n)) return 0;
    buf[n] = 0;
    return strstr((char *)buf, needle) != NULL;
}

/* the one transfer was closed incomplete (enforce: quarantined), and nothing went out */
static int closed_incomplete(void) {
    return summary_has("\"transfers\":1,") && summary_has("\"complete\":0") && summary_has("\"file_incomplete\":1") &&
           summary_has("\"delivered\":0") && !summary_has("\"decision\":\"deliver\"") && !summary_has("\"decision\":\"none\"") &&
           summary_has("\"forwarded_pdus\":0");
}

/* Time goes on until the egress queue has let everything out: steps of 10 ms from `t` (or,
 * with t < 0, turns of the real poll loop), the socket drained after each. Then every record
 * of CAP came out, in order, byte for byte, and nothing else. */
static int received_all(cfdpd *d, double t) {
    for (int k = 0; k < 600 && nrx <= nrec; k++) {
        if (t < 0) cfdpd_poll(d, 10);
        else cfdpd_step(d, t + k * 0.01);
        drain();
        if (nrx == nrec && k % 50 == 49) break;       /* and a while longer: nothing more comes */
    }
    int same = nrx == nrec;
    for (int k = 0; k < nrx && k < nrec && k < 4096; k++)
        same = same && rx_len[k] == rec_len[k] && !memcmp(RXB + rx_at[k], CAP + rec_at[k], rec_len[k]);
    if (!same) fprintf(stderr, "received %d datagrams, sent %d%s\n", nrx, nrec, nrx == nrec ? ", not the same" : "");
    return same;
}

/* records [from, to) as if received, each followed by a step, at 1 ms apart from t0 */
static int inject(cfdpd *d, int from, int to, double t0) {
    for (int i = from; i < to; i++) {
        if (cfdpd_inject(d, CAP + rec_at[i], rec_len[i], t0 + i * 0.001)) return -1;
        drain();
        if (cfdpd_step(d, t0 + i * 0.001)) return -1;
        drain();
    }
    return 0;
}

/* nothing came out, now or after a while */
static int received_nothing(void) {
    drain();
    return nrx == 0 && receive(300) < 0;
}

TEST(t_legal_forwarded_whole_after_the_eof) {
    int eof = load("good");
    CHECK(eof > 0);
    cfdpd *d = start("legal", "config/gate-cfdp.json", NULL);
    CHECK(d != NULL);
    if (!d || eof <= 0) return;
    int early = 0;
    for (int i = 0; i < nrec; i++) {
        CHECK_EQ_INT(inject(d, i, i + 1, 0), 0);
        if (i < eof) early += nrx;
    }
    CHECK_EQ_INT(early, 0);                              /* nothing before the EOF's T2 */
    CHECK(summary_has("\"delivered\":1"));               /* written at the decision, before the end */
    CHECK(summary_has("\"egress_overflows\":0"));
    CHECK(received_all(d, 1));
    cfdpd_close(d);
    CHECK(summary_has("\"delivered\":1") && summary_has("\"forwarded_pdus\":"));
}

TEST(t_attacked_in_enforce_forwards_nothing) {
    load("forged_first");
    cfdpd *d = start("forged", "config/gate-cfdp.json", NULL);
    CHECK(d != NULL);
    if (!d) return;
    CHECK_EQ_INT(inject(d, 0, nrec, 0), 0);
    CHECK(summary_has("\"quarantined\":1"));
    cfdpd_close(d);
    CHECK(received_nothing());
    CHECK(summary_has("\"quarantined\":1") && summary_has("\"delivered\":0") && summary_has("\"forwarded_pdus\":0"));
}

/* half a transfer, then the end (as SIGTERM): checked as incomplete, nothing forwarded */
TEST(t_half_a_transfer_at_the_end_forwards_nothing) {
    load("good");
    cfdpd *d = start("half", "config/gate-cfdp.json", NULL);
    CHECK(d != NULL);
    if (!d) return;
    CHECK_EQ_INT(inject(d, 0, nrec / 2, 0), 0);
    CHECK(!summary_has("file_incomplete"));
    cfdpd_close(d);
    CHECK(received_nothing());
    CHECK(closed_incomplete());
    CHECK(summary_has("\"capture\":\"udp:"));
}

/* a transfer quiet for idle_close_s is closed by a step, and the summary says so at once */
TEST(t_idle_transfer_closed_by_a_step) {
    load("good");
    cfdpd *d = start("idle", "config/gate-cfdp.json", NULL);
    CHECK(d != NULL);
    if (!d) return;
    CHECK_EQ_INT(inject(d, 0, nrec / 2, 0), 0);
    CHECK_EQ_INT(cfdpd_step(d, 5), 0);
    CHECK(!summary_has("file_incomplete"));
    CHECK_EQ_INT(cfdpd_step(d, 11), 0);
    CHECK(closed_incomplete());
    CHECK(received_nothing());
    cfdpd_close(d);
}

/* the PDUs over UDP, through the socket, the queue and the poll loop; each datagram is
 * taken in by a turn of the loop before the next is sent, as a link at a set rate would */
TEST(t_udp_in_udp_out) {
    load("good");
    fresh_out("udp");
    if (rx < 0) rx = plat_udp_bind(0);
    drain();
    nrx = 0;
    rxn = 0;
    snprintf(fwd, sizeof fwd, "localhost:%u", (unsigned)plat_udp_port(rx));   /* a name, resolved once */
    cfdpd *d = cfdpd_open("config/gate-cfdp.json", enforce_pkg(), NULL, NULL, out, fwd, RATE, why, sizeof why);
    CHECK(d != NULL);
    if (!d) { fprintf(stderr, "cfdpd_open: %s\n", why); return; }
    int port = cfdpd_listen(d, 0);
    CHECK(port > 0);
    int tx = plat_udp_bind(0);
    for (int i = 0; i < nrec; i++) {
        CHECK_EQ_INT(plat_udp_send(tx, "127.0.0.1", (uint16_t)port, CAP + rec_at[i], rec_len[i]), 0);
        cfdpd_poll(d, 0);
        drain();
    }
    CHECK(received_all(d, -1));
    CHECK(summary_has("\"delivered\":1"));
    cfdpd_close(d);
    plat_close(tx);
}

/* a pass plan: one whose annotation cannot be read is refused at the start, with its path;
 * with the annotation there, the planned file goes through */
TEST(t_pass_plan) {
    cfdpd *d = cfdpd_open("config/gate-cfdp.json", enforce_pkg(), "tests/fixtures/passplan/pass-plan.json", NULL, TMP "/plan_refused",
                          "127.0.0.1:9", 0, why, sizeof why);
    CHECK(d == NULL);
    if (d) cfdpd_close(d);
    CHECK(strstr(why, "inputs/annot.dat") != NULL);
    size_t n = 0;
    plat_mkdir_p(TMP "/plan/inputs");
    if (plat_read_file("tests/fixtures/passplan/pass-plan.json", buf, sizeof buf, &n) == 0) plat_write(TMP "/plan/pass-plan.json", buf, n);
    plat_write(TMP "/plan/inputs/annot.dat", "x", 1);
    load("good");
    d = start("plan", "config/gate-cfdp.json", TMP "/plan/pass-plan.json");
    CHECK(d != NULL);
    if (!d) return;
    CHECK_EQ_INT(inject(d, 0, nrec, 0), 0);
    CHECK(summary_has("\"delivered\":1"));
    CHECK(received_all(d, 1));
    cfdpd_close(d);
    rm_tree(TMP "/plan");
}

/* a forwarding queue that runs out of room (nine transfers released while no time passes):
 * counted in the summary as egress_overflows; what it held went out first (egress.h) */
TEST(t_egress_overflow_reported) {
    const char *cfg = TMP "/small.json";            /* hold_bytes 360,448: a queue of 1.44 MB */
    plat_mkdir_p(TMP);
    plat_write(cfg, "{\"limits\": {\"max_file\": 262144}}", 32);
    load("good");
    cfdpd *d = start("overflow", cfg, NULL);
    CHECK(d != NULL);
    if (!d) return;
    for (uint8_t seq = 1; seq <= 9; seq++) {
        for (int i = 0; i < nrec; i++) {
            CAP[rec_at[i] + 9] = seq;                  /* another transfer: the sequence number's last octet (no CRC) */
            CHECK_EQ_INT(cfdpd_inject(d, CAP + rec_at[i], rec_len[i], 0), 0);
            drain();
        }
    }
    CHECK(summary_has("\"delivered\":9"));
    cfdpd_close(d);
    const char *at = summary_has("\"egress_overflows\":") ? strstr((char *)buf, "\"egress_overflows\":") : NULL;
    CHECK(at != NULL && atoi(at + 19) > 0);
    drain();
}

/* a record longer than a UDP datagram cannot have come off the link: refused, not judged */
TEST(t_inject_longer_than_a_datagram) {
    cfdpd *d = start("long", "config/gate-cfdp.json", NULL);
    CHECK(d != NULL);
    if (!d) return;
    memset(buf, 0, 65537);
    CHECK_EQ_INT(cfdpd_inject(d, buf, 65537, 0), -1);
    CHECK_EQ_INT(cfdpd_inject(d, buf, 3, 0), 0);
    cfdpd_close(d);
    CHECK(summary_has("\"pdus\":1,"));
}

/* final review: on the first gate error the daemon forwards nothing more, stops reading,
 * closes the gate and exits 1. The error: a package copy (every tier in enforce mode) whose
 * `record` needs a decoded PDU, so a malformed datagram stops the checking process part way. */
TEST(t_gate_error_stops_the_daemon) {
    static char pkg[256];
    static const int all[3] = {1, 1, 1};
    char sem[300];
    size_t n = 0;
    mode_pkg("pkg_stuck", all, pkg, sizeof pkg);
    snprintf(sem, sizeof sem, TMP "/pkg_stuck/cgate.sem");
    CHECK_EQ_INT(plat_read_file(sem, buf, sizeof buf - 1, &n), 0);
    buf[n] = 0;
    char *at = strstr((char *)buf, "record     : 1 ->");
    CHECK(at != NULL);
    if (!at) return;
    static char patched[1 << 16];
    const char *from = "record     : 1 ->";
    int k = snprintf(patched, sizeof patched, "%.*srecord     : DECODED != 0 ->%s", (int)(at - (char *)buf), (char *)buf,
                     at + strlen(from));
    plat_write(sem, patched, (size_t)k);
    CHECK_EQ_INT(package_rehash(pkg, why, sizeof why), 0);
    int eof = load("good");
    cfdpd *d = start_with("stuck", "config/gate-cfdp.json", NULL, pkg);
    CHECK(d != NULL && eof > 0);
    if (!d || eof <= 0) return;
    CHECK_EQ_INT(inject(d, 0, eof, 0), 0);               /* everything but the EOF: held */
    uint8_t three[3] = {0x20, 0, 1};
    CHECK_EQ_INT(cfdpd_inject(d, three, 3, 1), -1);      /* the process stops part way */
    CHECK_EQ_INT(inject(d, eof, nrec, 2), -1);           /* the EOF that would complete the file: not judged */
    CHECK_EQ_INT(cfdpd_step(d, 3), -1);
    /* it reads nothing more: a datagram sent now is never checked, and the loop ends by itself
       (only asked once it has stopped reading: otherwise it would run until a signal) */
    int port = cfdpd_listen(d, 0), tx = plat_udp_bind(0);
    CHECK_EQ_INT(plat_udp_send(tx, "127.0.0.1", (uint16_t)port, CAP + rec_at[eof], rec_len[eof]), 0);
    int checked = cfdpd_poll(d, 100);
    CHECK_EQ_INT(checked, 0);
    if (checked == 0) CHECK_EQ_INT(cfdpd_run(d), 1);
    cfdpd_close(d);
    plat_close(tx);
    CHECK(received_nothing());
    CHECK(summary_has("\"delivered\":0,") && summary_has("\"forwarded_pdus\":0,") && summary_has("\"decision\":\"none\""));
}

/* final review: the summary is rewritten when a PDU is counted malformed, stray or refused,
 * not only after a decision */
TEST(t_summary_on_counters) {
    const char *cfg = TMP "/one.json";                  /* one transfer at a time */
    const char *one = "{\"limits\": {\"max_transfers\": 1}}";
    plat_mkdir_p(TMP);
    plat_write(cfg, one, strlen(one));
    load("good");
    cfdpd *d = start("counters", cfg, NULL);
    CHECK(d != NULL);
    if (!d) return;
    uint8_t three[3] = {0x20, 0, 1}, ack[15];
    CHECK_EQ_INT(cfdpd_inject(d, three, 3, 0), 0);
    CHECK(summary_has("\"malformed\":1,"));
    memcpy(ack, CAP + rec_at[0], 12);                    /* the fixture's header: 12 octets, no CRC */
    ack[0] &= (uint8_t)~0x10;                            /* a directive */
    ack[1] = 0; ack[2] = 3;
    ack[9] = 99;                                         /* of a transfer that never began */
    ack[12] = CF_ACK; ack[13] = CF_EOF << 4; ack[14] = 0;
    CHECK_EQ_INT(cfdpd_inject(d, ack, sizeof ack, 0), 0);
    CHECK(summary_has("\"stray\":1,"));
    CHECK_EQ_INT(cfdpd_inject(d, CAP + rec_at[0], rec_len[0], 0), 0);   /* opens the one slot */
    CAP[rec_at[0] + 9] ^= 1;                             /* another transfer: no slot for it */
    CHECK_EQ_INT(cfdpd_inject(d, CAP + rec_at[0], rec_len[0], 0), 0);
    CAP[rec_at[0] + 9] ^= 1;
    CHECK(summary_has("\"transfers_refused\":1,") && summary_has("\"no_room\":1,"));
    CHECK(summary_has("\"delivered\":0,") && summary_has("\"transfers\":1,"));
    cfdpd_close(d);
    for (int k = 0; k < 30 && nrx == 0; k++) { drain(); if (!nrx) plat_poll(&rx, 1, 10, NULL); }
    CHECK_EQ_INT(nrx, 1);                                /* the stray ACK went out at once; nothing else */
    CHECK(nrx >= 1 && rx_len[0] == sizeof ack && !memcmp(RXB + rx_at[0], ack, sizeof ack));
    nrx = 0;
    CHECK(received_nothing());
}

/* final review: a turn of the loop that leaves datagrams queued ticks at the arrival time
 * of the oldest of them, not at the time the turn ends, so a backlog never closes a transfer
 * whose next PDU is waiting. 63 malformed datagrams, then a transfer's first two PDUs, all
 * waiting before the first turn: it checks 64 (the last the Metadata) and ticks while the
 * segment is queued. idle_close_s is 5 ms: the datagrams are taken in together, well within
 * it, and checking 64 of them (each rewrites the summary) takes longer. */
TEST(t_backlog_does_not_idle_close) {
    const char *cfg = TMP "/fast_idle.json";
    const char *fast = "{\"limits\": {\"idle_close_s\": 0.005}}";
    plat_mkdir_p(TMP);
    plat_write(cfg, fast, strlen(fast));
    load("good");
    cfdpd *d = start("backlog", cfg, NULL);
    CHECK(d != NULL);
    if (!d) return;
    int port = cfdpd_listen(d, 0), tx = plat_udp_bind(0);
    uint8_t three[3] = {0x20, 0, 1};
    for (int i = 0; i < CFDPD_TURN_MAX - 1; i++) CHECK_EQ_INT(plat_udp_send(tx, "127.0.0.1", (uint16_t)port, three, 3), 0);
    for (int i = 0; i < 2; i++) CHECK_EQ_INT(plat_udp_send(tx, "127.0.0.1", (uint16_t)port, CAP + rec_at[i], rec_len[i]), 0);
    CHECK_EQ_INT(cfdpd_poll(d, 100), CFDPD_TURN_MAX);
    CHECK(summary_has("\"malformed\":63,"));
    CHECK(!summary_has("file_incomplete"));             /* still open: not closed, so no summary since */
    CHECK_EQ_INT(cfdpd_poll(d, 0), 1);                   /* the segment, in the same transfer */
    cfdpd_close(d);
    plat_close(tx);
    CHECK(summary_has("\"transfers\":1,") && summary_has("\"file_incomplete\":1"));
    CHECK(received_nothing());
}

/* options that cannot be used are refused with the reason, before anything is opened */
TEST(t_bad_options) {
    const char *bad[] = {"127.0.0.1", "127.0.0.1:", "127.0.0.1:0", "127.0.0.1:70000", "127.0.0.1:12x", ":4000",
                         NULL};
    for (int i = 0; bad[i]; i++) {
        why[0] = 0;
        cfdpd *d = cfdpd_open(NULL, enforce_pkg(), NULL, NULL, TMP "/bad", bad[i], 0, why, sizeof why);
        CHECK(d == NULL);
        if (d) { fprintf(stderr, "--forward %s accepted\n", bad[i]); cfdpd_close(d); }
        CHECK(why[0] != 0);
    }
    cfdpd *d = cfdpd_open(NULL, TMP "/no-package.json", NULL, NULL, TMP "/bad", "127.0.0.1:9", 0, why, sizeof why);
    CHECK(d == NULL);
    if (d) cfdpd_close(d);
    d = cfdpd_open(TMP "/no-config.json", enforce_pkg(), NULL, NULL, TMP "/bad", "127.0.0.1:9", 0, why, sizeof why);
    CHECK(d == NULL);
    if (d) cfdpd_close(d);
    CHECK(strstr(why, "no-config.json") != NULL);
}

/* ---- live equals file, on the captures of datasets/sample (and its ion/) ---- */
static uint8_t FW[1 << 23];                       /* what the sink was handed: records of a length and a PDU */
static size_t fwn;
static int fw_over;

static void collect(void *ctx, const uint8_t *pdu, size_t n) {
    (void)ctx;
    if (fwn + 4 + n > sizeof FW) { fw_over = 1; return; }
    FW[fwn] = (uint8_t)(n >> 24); FW[fwn + 1] = (uint8_t)(n >> 16); FW[fwn + 2] = (uint8_t)(n >> 8); FW[fwn + 3] = (uint8_t)n;
    memcpy(FW + fwn + 4, pdu, n);
    fwn += 4 + n;
}

/* the capture in CAP through the gate one record at a time, as the daemon does: with a sink
 * (live) or without (the file side's loop); the plan, when there is one, is set as the daemon sets it */
static int split_run(const cgate_config *cfg, const char *pkg, const passplan *pp, int sink, size_t n, const char *dir,
                     cgate_result *res) {
    cgate *g = cgate_open(cfg, pkg, dir, res, why, sizeof why);
    if (!g) { fprintf(stderr, "cgate_open: %s\n", why); return -1; }
    fwn = 0;
    fw_over = 0;
    if (sink && cgate_set_sink(g, collect, NULL, cfg->hold_bytes)) { fprintf(stderr, "sink: %s\n", cgate_error(g)); cgate_free(g); return -1; }
    if (pp) cgate_set_pass_plan(g, pp);
    int rc = 0;
    for (size_t at = 0; at + 4 <= n; at += 4 + be32(CAP + at)) {
        size_t len = be32(CAP + at);
        if (at + 4 + len > n) rc |= cgate_malformed_record(g, "truncated record");
        else rc |= cgate_pdu(g, CAP + at + 4, len, 0);
    }
    rc |= cgate_close(g, "capture");
    cgate_free(g);
    return rc ? -1 : 0;
}

/* the verdicts: counts, every file's decision and checks, every rule's hits (not what a sink adds) */
static int same_verdicts(const cgate_result *a, const cgate_result *b) {
    int same = a->pdus == b->pdus && a->malformed == b->malformed && a->stray == b->stray && a->late == b->late &&
               a->no_room == b->no_room && a->refused == b->refused && a->nfiles_total == b->nfiles_total &&
               a->undecided == b->undecided && a->write_errors == b->write_errors && a->flagged[0] == b->flagged[0] &&
               a->flagged[1] == b->flagged[1] && a->flagged[2] == b->flagged[2] && a->nfiles == b->nfiles &&
               a->delivered == b->delivered && a->quarantined == b->quarantined && a->kept == b->kept &&
               a->audit_violation == b->audit_violation && a->audit_error == b->audit_error && a->errors == b->errors &&
               a->closed == b->closed && a->nrules == b->nrules;
    for (int i = 0; same && i < a->nfiles && i < CG_FILES; i++) {
        const cgate_file *x = &a->files[i], *y = &b->files[i];
        same = x->id == y->id && x->size == y->size && x->missing == y->missing && x->src == y->src && x->seq == y->seq &&
               x->diff_bytes == y->diff_bytes && !strcmp(x->name, y->name) && x->complete == y->complete &&
               x->cksum_type == y->cksum_type && x->cksum_ok == y->cksum_ok && x->content_ok == y->content_ok &&
               x->known == y->known && x->size_ok == y->size_ok && x->md5_ok == y->md5_ok && x->tainted == y->tainted &&
               x->decision == y->decision;
    }
    for (int i = 0; same && i < a->nrules && i < CG_RULES; i++) same = !strcmp(a->rules[i], b->rules[i]) && a->hits[i] == b->hits[i];
    return same;
}

/* ---- what the sink should have got, from the capture and the live run's own verdicts ----
 * Each record of the capture (numbered from 1, as the gate numbers them) with its transaction
 * (source entity and sequence number from its header) when it decodes as a PDU whose CRC
 * holds. From the verdict log (every flagged PDU has a line: max_records is raised): the
 * record each file was decided on (its T2 line), and the PDUs T0 flagged, and those flagged as
 * late content (pdu_after_decision). */
#define NREC 65536
static uint64_t r_src[NREC], r_seq[NREC];
static uint8_t r_clean[NREC], r_body[NREC], r_content[NREC], r_t0flag[NREC], r_late[NREC];
static int nrecs;
static char VL[1 << 22];

static void index_capture(size_t n) {
    nrecs = 0;
    for (size_t at = 0; at + 4 <= n && nrecs + 1 < NREC; at += 4 + be32(CAP + at)) {
        int r = ++nrecs;
        size_t len = be32(CAP + at);
        cf_pdu p;
        r_clean[r] = at + 4 + len <= n && cf_decode(CAP + at + 4, len, &p) == CF_OK && p.crc_ok != 0;
        r_src[r] = r_clean[r] ? p.src : 0;
        r_seq[r] = r_clean[r] ? p.seq : 0;
        r_body[r] = r_clean[r] && p.body_ok;
        r_content[r] = r_clean[r] && (p.type == 1 || p.directive == CF_META || p.directive == CF_EOF);
        r_t0flag[r] = r_late[r] = 0;
    }
}

/* the T0 flags of the verdict log into r_t0flag and r_late; the record each transfer id was
 * decided on (its T2 line) into dec[id], ids up to ndec. 0, or -1 when the log cannot be read */
static int read_verdicts(const char *dir, int *dec, int ndec) {
    char p[400], err[128];
    size_t n = 0;
    arena a;
    snprintf(p, sizeof p, "%s/gate/verdicts.jsonl", dir);
    for (int i = 0; i < ndec; i++) dec[i] = 0;
    if (plat_read_file(p, (uint8_t *)VL, sizeof VL - 1, &n)) return plat_exists(p) ? -1 : 0;   /* none: nothing flagged */
    if (n >= sizeof VL - 1 || arena_init(&a, 1 << 20)) return -1;
    VL[n] = 0;
    for (char *s = VL, *e; *s; s = e + 1) {
        if (!(e = strchr(s, '\n'))) break;
        arena_reset(&a);
        const jval *v = json_parse(&a, s, (size_t)(e - s), err, sizeof err);
        if (!v) { arena_free(&a); return -1; }
        int tier = (int)json_int(json_get(v, "tier"), -1);
        int64_t r = json_int(json_get(v, "record"), 0), id = json_int(json_get(v, "transfer"), -1);
        const char *verdict = json_str(json_get(v, "verdict"), "");
        if (tier == 2 && id >= 0 && id < ndec) dec[id] = (int)r;
        if (tier != 0 || r < 1 || r > nrecs || !strcmp(verdict, "accept")) continue;
        r_t0flag[r] = 1;
        const jval *rs = json_get(v, "reasons");
        for (size_t k = 0; k < json_len(rs); k++)
            if (!strcmp(json_str(json_get(json_at(rs, k), "rule"), ""), "pdu_after_decision")) r_late[r] = 1;
    }
    arena_free(&a);
    return 0;
}

/* The sink got exactly the records the forwarding rules give, grouped by transaction, each
 * transaction's records in their capture order (transfers released at different times are
 * not interleaved as in the capture), and forwarded_pdus counts them. With a tier enforcing
 * (both passes here): a record that is malformed, or whose body does not decode, never goes;
 * nor one T0 flagged when T0 enforces. A transaction with no file goes at once (strays); so do
 * the PDUs of a transaction before its first File Data, Metadata or EOF opened its file.
 * From that one to the record its file was decided on: held, and forwarded only when the file
 * was delivered. After: only for a delivered file, and never late content. */
static int forwarded_as_judged(const cgate_result *r, const char *dir, int e0) {
    static int dec[CG_FILES + 2], exp_at[NREC];
    static uint8_t got_used[NREC];
    int nexp = 0, ok = 1;
    if (fw_over || r->nfiles_total > CG_FILES || r->refused || r->hold_overflows || read_verdicts(dir, dec, CG_FILES + 2)) {
        fprintf(stderr, "%s: the forwarding check cannot be made (over %d, %lld transfers, refused %lld, overflows %lld)\n",
                dir, fw_over, (long long)r->nfiles_total, (long long)r->refused, (long long)r->hold_overflows);
        return 0;
    }
    for (int k = 1; k <= nrecs; k++) {
        int go;
        const cgate_file *f = NULL;
        for (int i = 0; i < r->nfiles; i++)
            if (r_clean[k] && r->files[i].src == r_src[k] && r->files[i].seq == r_seq[k]) f = &r->files[i];
        int opened = 0;                                    /* the transaction's file is open by record k */
        for (int j = 1; f && j <= k && !opened; j++)
            opened = r_content[j] && r_src[j] == r_src[k] && r_seq[j] == r_seq[k];
        if (!r_clean[k] || !r_body[k] || (e0 && r_t0flag[k])) go = 0;
        else if (!f || !opened) go = 1;
        else if (f->decision != CG_DELIVER || f->id < 0 || f->id > CG_FILES || !dec[f->id]) go = 0;
        else go = k <= dec[f->id] || !r_late[k];
        if (go) exp_at[nexp++] = k;
    }
    /* each forwarded record is the next expected record of its transaction */
    int nfw = 0;
    memset(got_used, 0, sizeof got_used);
    for (size_t f = 0; f + 4 <= fwn; f += 4 + be32(FW + f), nfw++) {
        size_t len = be32(FW + f);
        cf_pdu p;
        int match = -1;
        if (cf_decode(FW + f + 4, len, &p) != CF_OK) { ok = 0; break; }
        for (int i = 0; i < nexp && match < 0; i++) {
            int k = exp_at[i];
            if (got_used[i] || r_src[k] != p.src || r_seq[k] != p.seq) continue;
            match = i;                                     /* the first not yet seen of this transaction */
        }
        size_t at = 0;
        int k = match >= 0 ? exp_at[match] : 0;
        for (int j = 1; j < k; j++) at += 4 + be32(CAP + at);
        if (match < 0 || be32(CAP + at) != len || memcmp(CAP + at + 4, FW + f + 4, len)) {
            fprintf(stderr, "%s: forwarded record %d is not the next of its transaction (record %d expected)\n", dir, nfw + 1, k);
            ok = 0;
            break;
        }
        got_used[match] = 1;
    }
    if (ok && nfw != nexp) {
        fprintf(stderr, "%s: %d records forwarded, %d expected\n", dir, nfw, nexp);
        ok = 0;
    }
    nfw = 0;
    for (size_t f = 0; f + 4 <= fwn; f += 4 + be32(FW + f)) nfw++;
    if (r->forwarded_pdus != nfw) {
        fprintf(stderr, "%s: forwarded_pdus %lld, the sink got %d\n", dir, (long long)r->forwarded_pdus, nfw);
        ok = 0;
    }
    return ok;
}

/* every capture listed in dir/dataset.json, judged four ways: cgate_run (no plan) against the
 * same loop without a sink; and, with the dataset's plan, the loop without a sink (the
 * file side, as cgate_run would run it with the plan) against the live side with a sink.
 * e0: T0 of the package `pkg` enforces. */
static void sample_dir(const char *dir, const char *tag, const char *s1, const char *pkg, int e0) {
    char p[400], dj[400], w[256];
    size_t n = 0;
    arena a;
    CHECK(arena_init(&a, 8u << 20) == 0);
    snprintf(dj, sizeof dj, "%s/dataset.json", dir);
    CHECK(plat_read_file(dj, buf, sizeof buf - 1, &n) == 0);
    buf[n] = 0;
    jval *ds = json_parse(&a, (const char *)buf, n, w, sizeof w);
    snprintf(p, sizeof p, "%s/pass-plan.json", dir);
    passplan *pp = passplan_load(&a, p, w, sizeof w);
    CHECK(ds != NULL && pp != NULL);
    if (!ds || !pp) { arena_free(&a); return; }
    cgate_config plain, planned;
    cgate_config_default(&plain);
    plain.max_records = 1 << 20;                     /* a verdict line for every flagged PDU */
    snprintf(plain.content_package, sizeof plain.content_package, "%s", s1);
    planned = plain;
    passplan_apply(pp, &planned);
    const jval *caps = json_get(ds, "captures");
    CHECK(json_len(caps) > 0);
    int delivered_seen = 0;
    for (size_t i = 0; i < json_len(caps); i++) {
        const char *file = json_str(json_get(json_at(caps, i), "file"), "");
        char cap[400], d1[300], d2[300], d3[300], d4[300];
        cgate_result r_run, r_plain, r_file, r_live;
        memset(&r_run, 0, sizeof r_run); memset(&r_plain, 0, sizeof r_plain);
        memset(&r_file, 0, sizeof r_file); memset(&r_live, 0, sizeof r_live);
        snprintf(cap, sizeof cap, "%s/%s", dir, file);
        snprintf(d1, sizeof d1, TMP "/%s_%zu_run", tag, i);
        snprintf(d2, sizeof d2, TMP "/%s_%zu_plain", tag, i);
        snprintf(d3, sizeof d3, TMP "/%s_%zu_file", tag, i);
        snprintf(d4, sizeof d4, TMP "/%s_%zu_live", tag, i);
        if (plat_read_file(cap, CAP, sizeof CAP, &n)) { fprintf(stderr, "cannot read %s\n", cap); t_fail++; continue; }
        plat_mkdir_p(d1); plat_mkdir_p(d2); plat_mkdir_p(d3); plat_mkdir_p(d4);
        int ok = cgate_run(&plain, pkg, cap, d1, &r_run, why, sizeof why) == 0;
        ok = ok && split_run(&plain, pkg, NULL, 0, n, d2, &r_plain) == 0;
        ok = ok && split_run(&planned, pkg, pp, 0, n, d3, &r_file) == 0;
        ok = ok && split_run(&planned, pkg, pp, 1, n, d4, &r_live) == 0;
        if (!ok) fprintf(stderr, "%s: a run failed: %s\n", cap, why);
        CHECK(ok);
        if (ok) {
            if (!same_verdicts(&r_run, &r_plain)) fprintf(stderr, "%s: cgate_run differs from the record loop\n", cap);
            if (!same_verdicts(&r_file, &r_live)) fprintf(stderr, "%s: live differs from file, with the plan\n", cap);
            CHECK(same_verdicts(&r_run, &r_plain));
            CHECK(same_verdicts(&r_file, &r_live));
            index_capture(n);
            CHECK(forwarded_as_judged(&r_live, d4, e0));
            if (r_live.delivered == 0) CHECK_EQ_INT(fwn, 0);         /* nothing delivered, nothing out */
            if (r_live.nfiles == 1 && r_live.delivered == 1 && r_live.flagged[0] == 0) {
                delivered_seen++;
                if (fwn != n || memcmp(FW, CAP, n)) fprintf(stderr, "%s: delivered but not forwarded whole, in order\n", cap);
                CHECK(fwn == n && !memcmp(FW, CAP, n));              /* the whole capture, byte for byte */
            }
        }
        rm_tree(d1); rm_tree(d2); rm_tree(d3); rm_tree(d4);
    }
    CHECK(delivered_seen > 0);                       /* the check above was made on something */
    arena_free(&a);
}

TEST(t_sample_live_equals_file) {
    const char *s1 = "constraints/s1/gate-s1-v1.json";
    sample_dir("../datasets/sample", "sample", s1, enforce_pkg(), 1);
    sample_dir("../datasets/sample/ion", "ion", s1, enforce_pkg(), 1);
}

/* final review: T0 in measure, T1 and T2 in enforce, with the same checks */
TEST(t_sample_live_equals_file_mixed) {
    static char pkg[256];
    static const int mixed[3] = {0, 1, 1};
    const char *s1 = "constraints/s1/gate-s1-v1.json";
    mode_pkg("pkg_mixed", mixed, pkg, sizeof pkg);
    sample_dir("../datasets/sample", "mixed", s1, pkg, 0);
    sample_dir("../datasets/sample/ion", "mixed_ion", s1, pkg, 0);
}

int main(void) {
    RUN(t_legal_forwarded_whole_after_the_eof);
    RUN(t_attacked_in_enforce_forwards_nothing);
    RUN(t_half_a_transfer_at_the_end_forwards_nothing);
    RUN(t_idle_transfer_closed_by_a_step);
    RUN(t_udp_in_udp_out);
    RUN(t_pass_plan);
    RUN(t_egress_overflow_reported);
    RUN(t_inject_longer_than_a_datagram);
    RUN(t_bad_options);
    RUN(t_gate_error_stops_the_daemon);
    RUN(t_summary_on_counters);
    RUN(t_backlog_does_not_idle_close);
    RUN(t_sample_live_equals_file);
    RUN(t_sample_live_equals_file_mixed);
    if (out[0]) rm_tree(out);
    return T_DONE("test_cfdpd");
}
