/* The stream gate on generated Sentinel-1 packet files (build/tmp/s1 and s1big, made by
 * prepare/s1packets.py): the package and its checking process load, a good stream is clean
 * and delivered, every attack is named by the rule written for it, each tier alone
 * keeps its own attacks back, hostile files neither pass nor stall the gate, and a
 * broken checking process is caught by the self-audit and never reported as delivered. */
#include "t.h"
#include <stdint.h>
#include <stdlib.h>
#include "node/package.h"
#include "plat/plat.h"
#include "stream/sgate.h"

static char why[256];
static uint8_t buf[2 << 20];
#define FIX "build/tmp/s1"
#define BIG "build/tmp/s1big"
#define NAME "s1d-ew-raw-s-hh-20261118t152946-20261118t153041-005523-00a90e.dat"

/* a copy of the package: tier t enforces if e[t]; with or without the fixture catalogue */
static const char *package_copy(const char *tag, int e0, int e1, int e2, int cat) {
    static char paths[8][256];
    static int slot;
    char *path = paths[slot++ % 8];
    char dir[200], from[256], to[256];
    snprintf(dir, sizeof dir, "build/tmp/s1pkg_%s", tag);
    plat_mkdir_p(dir);
    const char *files[] = {"gate-s1-v1.json", "s1.sem", "t0-s1-v1.pat", "t0-spec-s1-v1.pat", "t1-s1-v1.pat",
                           "t1-spec-s1-v1.pat", "t2-s1-v1.pat", "t2-spec-s1-v1.pat", "sgate.sem", "sgate.ba",
                           "sgate-audit.pat", NULL};
    size_t n = 0;
    for (int i = 0; files[i]; i++) {
        snprintf(from, sizeof from, "constraints/s1/%s", files[i]);
        snprintf(to, sizeof to, "%s/%s", dir, files[i]);
        if (plat_read_file(from, buf, sizeof buf, &n) == 0) plat_write(to, buf, n);
    }
    snprintf(to, sizeof to, "%s/catalogue.json", dir);
    if (plat_read_file(FIX "/catalogue.json", buf, sizeof buf, &n) == 0) plat_write(to, buf, n);
    snprintf(path, 256, "%s/gate-s1-v1.json", dir);
    plat_read_file(path, buf, sizeof buf - 200, &n);
    buf[n] = 0;
    const int e[3] = {e0, e1, e2};
    char *s = (char *)buf;
    for (int t = 0; t < 3 && (s = strstr(s, "\"mode\": \"measure\"")); t++, s++)
        if (e[t]) memcpy(s, "\"mode\": \"enforce\"", 17);
    static char out[1 << 16];
    char *at = strstr((char *)buf, "\"issued_rules\"");
    int k = snprintf(out, sizeof out, "%.*s%s\n %s", (int)(at - (char *)buf), (char *)buf,
                     cat ? "\"catalogue\": {\"file\": \"catalogue.json\", \"sha256\": {\"file\": \"\"}}," : "", at);
    plat_write(path, out, (size_t)k);
    if (package_rehash(path, why, sizeof why)) fprintf(stderr, "rehash: %s\n", why);
    return path;
}

/* replace the first `from` in one file of a package copy, then rehash the package */
static int patch(const char *pkg, const char *file, const char *from, const char *to) {
    char p[300];
    size_t n = 0;
    snprintf(p, sizeof p, "%.*s/%s", (int)(strrchr(pkg, '/') - pkg), pkg, file);
    if (plat_read_file(p, buf, sizeof buf - 1, &n)) return -1;
    buf[n] = 0;
    char *at = strstr((char *)buf, from);
    if (!at) { fprintf(stderr, "patch: '%s' not in %s\n", from, p); return -1; }
    static char out[1 << 16];
    int k = snprintf(out, sizeof out, "%.*s%s%s", (int)(at - (char *)buf), (char *)buf, to, at + strlen(from));
    plat_write(p, out, (size_t)k);
    return package_rehash(pkg, why, sizeof why);
}

static sgate_config config(void) {
    sgate_config c;
    sgate_config_default(&c);
    c.expect_dtid = 0x00A90E00;
    c.expect_ecc = 7;
    c.expect_rxch = 1;
    return c;
}

/* one file through a package; annot: with the fixture's annotation file; named: under the
 * good file's catalogue name */
static int run_in(const char *pkg, const char *fix, const char *file, int annot, int named, const sgate_config *c,
                  const char *tag, sgate_result *r) {
    char isp[256], an[256], out[256];
    snprintf(isp, sizeof isp, "%s/%s.dat", fix, file);
    snprintf(an, sizeof an, "%s/annot.dat", fix);
    snprintf(out, sizeof out, "build/tmp/s1out/%s/%s", tag, file);
    plat_mkdir_p(out);
    int rc = sgate_run(c, pkg, isp, annot ? an : NULL, named ? NAME : NULL, out, r, why, sizeof why);
    if (rc) fprintf(stderr, "sgate_run %s %s: %s\n", tag, file, why);
    return rc;
}

static int run(const char *mode, const char *file, sgate_result *r) {
    int e = !strcmp(mode, "enforce");
    sgate_config c = config();
    return run_in(package_copy(mode, e, e, e, 1), FIX, file, 1, 1, &c, mode, r);
}

static int hit(const sgate_result *r, const char *rule) {
    for (int i = 0; i < r->nrules; i++)
        if (!strcmp(r->rules[i], rule)) return (int)r->hits[i];
    return 0;
}

TEST(test_good_stream_is_clean_and_delivered) {
    sgate_result r;
    CHECK_EQ_INT(run("measure", "good", &r), 0);
    CHECK_EQ_INT(r.packets, 700);
    CHECK_EQ_INT(r.a_records, 700);
    CHECK_EQ_INT(r.nrules, 0);                       /* no rule and no specification fired */
    CHECK_EQ_INT(r.malformed, 0);
    CHECK(r.blocks >= 8);                            /* 700 packets: about ten ancillary blocks */
    CHECK_EQ_INT(r.known, 1); CHECK_EQ_INT(r.size_ok, 1); CHECK_EQ_INT(r.md5_ok, 1);
    CHECK_EQ_INT(r.delivered, 1); CHECK_EQ_INT(r.quarantined, 0);
    CHECK_EQ_INT(r.audit_violation, 0); CHECK_EQ_INT(r.audit_error, 0);
    CHECK_EQ_INT(sgate_exit_code(&r), 0);
    CHECK_EQ_INT(run("enforce", "good", &r), 0);
    CHECK_EQ_INT(r.nrules, 0);
    CHECK_EQ_INT(r.delivered, 1);
    CHECK_EQ_INT(sgate_exit_code(&r), 0);
}

static const struct { const char *file, *rule; } ATTACKS[] = {
    {"duplicate", "duplicate_packet"}, {"dropped_run", "packets_lost"}, {"swapped", "swapped_pair"},
    {"replayed_old", "older_packet"}, {"word_rewritten", "ancillary_word_rewritten"},
    {"orbit_shift", "orbit_radius_implausible"}, {"spliced", "data_take_changed"}, {"spliced", "wrong_data_take"},
    {"broken_sync", "sync_marker_bad"}, {"wrong_length", "stream_desynchronised"},
    {"wrong_length", "annotation_length_mismatch"}, {"channel_swapped", "wrong_channel"},
    {"payload_changed", "file_checksum_bad"}, {"truncated_file", "stream_desynchronised"},
    {"duplicate", "packet_count_mismatch"}, {"tail_orbit", "orbit_radius_implausible"},
    {"junk_gap", "stream_desynchronised"}, {"index_jump", "word_index_broken"}, {NULL, NULL}};

TEST(test_each_attack_is_named_and_measure_blocks_nothing) {
    for (int i = 0; ATTACKS[i].file; i++) {
        sgate_result r;
        if (run("measure", ATTACKS[i].file, &r)) { CHECK(0); continue; }
        if (!hit(&r, ATTACKS[i].rule)) {
            fprintf(stderr, "%s: %s did not fire\n", ATTACKS[i].file, ATTACKS[i].rule);
            CHECK(0);
        }
        CHECK_EQ_INT(r.delivered, 1);                /* measure mode only records */
        CHECK_EQ_INT(r.audit_violation, 0);
    }
}

TEST(test_enforce_keeps_flagged_files_back) {
    for (int i = 0; ATTACKS[i].file; i++) {
        sgate_result r;
        if (run("enforce", ATTACKS[i].file, &r)) { CHECK(0); continue; }
        if (r.delivered || !r.quarantined || sgate_exit_code(&r) != 3) {
            fprintf(stderr, "%s: delivered in enforce mode\n", ATTACKS[i].file);
            CHECK(0);
        }
        CHECK_EQ_INT(r.audit_violation, 0);
    }
}

/* One tier enforcing, no catalogue and no annotation file: the file checksum and the
 * packet count cannot decide. Each tier keeps back the attacks that are its own and
 * delivers those that only another tier sees. */
TEST(test_each_tier_alone_decides) {
    static const struct { int tier; const char *file; int kept; } C[] = {
        {0, "broken_sync", 1}, {0, "channel_swapped", 1}, {0, "spliced", 1},
        {0, "duplicate", 0}, {0, "dropped_run", 0}, {0, "swapped", 0}, {0, "replayed_old", 0}, {0, "word_rewritten", 0},
        {1, "duplicate", 1}, {1, "dropped_run", 1}, {1, "swapped", 1}, {1, "replayed_old", 1}, {1, "spliced", 1},
        {1, "index_jump", 1}, {1, "broken_sync", 0}, {1, "channel_swapped", 0}, {1, "word_rewritten", 0}, {1, "orbit_shift", 0},
        {2, "word_rewritten", 1}, {2, "orbit_shift", 1}, {2, "tail_orbit", 1}, {2, "wrong_length", 1},
        {2, "truncated_file", 1}, {2, "junk_gap", 1},
        {2, "duplicate", 0}, {2, "channel_swapped", 0}, {2, "swapped", 0}, {2, "payload_changed", 0},
        {-1, NULL, 0}};
    const char *tag[3] = {"t0only", "t1only", "t2only"};
    char pkg[3][256];
    for (int t = 0; t < 3; t++) snprintf(pkg[t], sizeof pkg[t], "%s", package_copy(tag[t], t == 0, t == 1, t == 2, 0));
    sgate_config c = config();
    for (int i = 0; C[i].file; i++) {
        sgate_result r;
        if (run_in(pkg[C[i].tier], FIX, C[i].file, 0, 0, &c, tag[C[i].tier], &r)) { CHECK(0); continue; }
        if (r.quarantined != C[i].kept || r.delivered == C[i].kept) {
            fprintf(stderr, "T%d alone, %s: %s, expected %s\n", C[i].tier, C[i].file, r.quarantined ? "kept back" : "delivered",
                    C[i].kept ? "kept back" : "delivered");
            CHECK(0);
        }
    }
}

TEST(test_exact_findings) {
    sgate_result r;
    run("measure", "payload_changed", &r);           /* headers intact: only the file checksum sees it */
    CHECK_EQ_INT(r.nrules, 2);                       /* file_checksum_bad and the unit specification */
    CHECK_EQ_INT(hit(&r, "legal_unit"), 1);
    run("measure", "wrong_length", &r);
    CHECK_EQ_INT(r.malformed, 1); CHECK_EQ_INT(r.skipped, 8); CHECK_EQ_INT(r.packets, 700);
    run("measure", "broken_sync", &r);               /* its length still leads to the next packet */
    CHECK_EQ_INT(r.malformed, 0); CHECK_EQ_INT(hit(&r, "sync_marker_bad"), 1); CHECK_EQ_INT(r.packets, 700);
    run("measure", "dropped_run", &r);
    CHECK_EQ_INT(hit(&r, "packets_lost"), 1); CHECK_EQ_INT(r.lost, 5); CHECK_EQ_INT(r.packets, 695);
    run("measure", "channel_swapped", &r);
    CHECK_EQ_INT(hit(&r, "wrong_channel"), 700);     /* counted for every packet */
    run("measure", "junk_gap", &r);                  /* longer than the read buffer: skipped, every packet still found */
    CHECK_EQ_INT(r.skipped, 300000); CHECK_EQ_INT(r.packets, 700); CHECK_EQ_INT(hit(&r, "packets_lost"), 0);
    run("measure", "tail_orbit", &r);                /* the run still open at the end of the file is checked */
    CHECK_EQ_INT(hit(&r, "orbit_radius_implausible"), 1);
}

/* 730 kB: the 256 KiB read buffer is refilled several times, packets and the junk cross
 * its edge, and the 14-bit sequence count wraps (the first packet's count is 16000) */
TEST(test_stream_larger_than_the_buffer) {
    sgate_result r;
    sgate_config c = config();
    const char *pkg = package_copy("big", 1, 1, 1, 0);
    CHECK_EQ_INT(run_in(pkg, BIG, "good", 1, 0, &c, "big", &r), 0);
    CHECK_EQ_INT(r.packets, 5000); CHECK_EQ_INT(r.nrules, 0); CHECK_EQ_INT(r.delivered, 1);
    CHECK(r.refills >= 3 && r.refills <= 8);
    CHECK_EQ_INT(run_in(pkg, BIG, "duplicate", 0, 0, &c, "big", &r), 0);
    CHECK_EQ_INT(hit(&r, "duplicate_packet"), 1); CHECK_EQ_INT(r.packets, 5001); CHECK_EQ_INT(r.quarantined, 1);
    CHECK_EQ_INT(run_in(pkg, BIG, "junk_gap", 0, 0, &c, "big", &r), 0);
    CHECK_EQ_INT(r.skipped, 300000); CHECK_EQ_INT(r.packets, 5000); CHECK_EQ_INT(r.quarantined, 1);
    CHECK_EQ_INT(run_in(pkg, BIG, "truncated_file", 0, 0, &c, "big", &r), 0);
    CHECK_EQ_INT(r.packets, 4999); CHECK(r.skipped + r.trailing > 0); CHECK_EQ_INT(r.quarantined, 1);
}

static void write_file(const char *path, const uint8_t *unit, size_t ulen, size_t total) {
    static uint8_t f[1 << 20];
    for (size_t i = 0; i < total; i++) f[i] = unit[i % ulen];
    plat_write(path, f, total);
}

TEST(test_hostile_files_neither_pass_nor_stall) {
    sgate_result r;
    sgate_config c = config();
    const char *pkg = package_copy("hostile", 1, 1, 1, 0);
    plat_mkdir_p("build/tmp/s1hostile");
    /* nothing at all */
    plat_write("build/tmp/s1hostile/empty.dat", "", 0);
    CHECK_EQ_INT(run_in(pkg, "build/tmp/s1hostile", "empty", 0, 0, &c, "hostile", &r), 0);
    CHECK_EQ_INT(hit(&r, "empty_file"), 1); CHECK_EQ_INT(r.delivered, 0); CHECK_EQ_INT(sgate_exit_code(&r), 3);
    /* a megabyte with a sync marker every 16 octets: 65,536 malformed stretches. The
       reader must not slide and refill its whole buffer for each one. */
    const uint8_t p16[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x35, 0x2E, 0xF8, 0x53};
    write_file("build/tmp/s1hostile/markers.dat", p16, 16, 1 << 20);
    CHECK_EQ_INT(run_in(pkg, "build/tmp/s1hostile", "markers", 0, 0, &c, "hostile", &r), 0);
    CHECK_EQ_INT(r.packets, 0); CHECK(r.malformed > 60000); CHECK_EQ_INT(r.delivered, 0);
    CHECK(r.refills <= 8);                           /* 1 MiB through a 256 KiB buffer */
    CHECK_EQ_INT(r.skipped + r.trailing, 1 << 20);
    /* a megabyte with no marker at all */
    const uint8_t ee[1] = {0xEE};
    write_file("build/tmp/s1hostile/junk.dat", ee, 1, 1 << 20);
    CHECK_EQ_INT(run_in(pkg, "build/tmp/s1hostile", "junk", 0, 0, &c, "hostile", &r), 0);
    CHECK_EQ_INT(r.packets, 0); CHECK_EQ_INT(r.skipped + r.trailing, 1 << 20); CHECK_EQ_INT(r.delivered, 0);
    CHECK(r.refills <= 8);
}

TEST(test_annotation_with_a_partial_record) {
    sgate_result r;
    sgate_config c = config();
    size_t n = 0;
    plat_mkdir_p("build/tmp/s1hostile");
    plat_read_file(FIX "/good.dat", buf, sizeof buf, &n);
    plat_write("build/tmp/s1hostile/good.dat", buf, n);
    plat_read_file(FIX "/annot.dat", buf, sizeof buf - 13, &n);
    memset(buf + n, 7, 13);                          /* 700 records and 13 stray octets */
    plat_write("build/tmp/s1hostile/annot.dat", buf, n + 13);
    CHECK_EQ_INT(run_in(package_copy("hostile", 1, 1, 1, 0), "build/tmp/s1hostile", "good", 1, 0, &c, "stray", &r), 0);
    CHECK_EQ_INT(hit(&r, "annotation_partial_record"), 1); CHECK_EQ_INT(r.quarantined, 1);
}

/* A checking process that is wrong must not turn into a quiet "delivered". */
TEST(test_broken_process_does_not_pass) {
    sgate_result r;
    sgate_config c = config();
    char pkg[256];
    /* deliver always enabled and tried first: a tainted file is delivered. The
       self-audit must see it, also when hundreds of packets were flagged before. */
    snprintf(pkg, sizeof pkg, "%s", package_copy("m_deliver", 1, 1, 1, 0));
    CHECK_EQ_INT(patch(pkg, "sgate.sem", "deliver    : TAINT <= 0 ->", "deliver    : 1 ->"), 0);
    CHECK_EQ_INT(patch(pkg, "sgate.ba", "( quarantine . B(Gate) + deliver . B(Gate) )", "( deliver . B(Gate) + quarantine . B(Gate) )"), 0);
    CHECK_EQ_INT(run_in(pkg, FIX, "duplicate", 0, 0, &c, "m_deliver", &r), 0);
    CHECK_EQ_INT(r.delivered, 1); CHECK_EQ_INT(r.audit_violation, 1); CHECK_EQ_INT(sgate_exit_code(&r), 1);
    CHECK_EQ_INT(run_in(pkg, FIX, "channel_swapped", 0, 0, &c, "m_deliver", &r), 0);     /* 700 flagged packets */
    CHECK_EQ_INT(r.delivered, 1); CHECK_EQ_INT(r.audit_violation, 1); CHECK_EQ_INT(sgate_exit_code(&r), 1);
    CHECK(r.log_dropped > 0);                        /* the kept log overflowed, and the audit still saw the end */
    /* an audit that cannot finish is not a clean audit */
    sgate_config small = config();
    small.budget = 60;
    CHECK_EQ_INT(run_in(pkg, FIX, "duplicate", 0, 0, &small, "m_deliver", &r), 0);
    CHECK(r.audit_error || r.audit_violation);
    CHECK_EQ_INT(sgate_exit_code(&r), 1);
    /* a process that ends without deciding: neither delivered nor kept back */
    snprintf(pkg, sizeof pkg, "%s", package_copy("m_nodecision", 1, 1, 1, 0));
    CHECK_EQ_INT(patch(pkg, "sgate.ba", ". ( quarantine . B(Gate) + deliver . B(Gate) )", ". B(Gate)"), 0);
    CHECK_EQ_INT(run_in(pkg, FIX, "duplicate", 0, 0, &c, "m_nodecision", &r), 0);
    CHECK_EQ_INT(r.delivered, 0); CHECK_EQ_INT(r.quarantined, 0);
    CHECK_EQ_INT(sgate_exit_code(&r), 1);
}

TEST(test_config_is_validated) {
    sgate_result r;
    sgate_config c = config();
    const char *pkg = package_copy("measure", 0, 0, 0, 1);
    c.window = 0;
    CHECK(run_in(pkg, FIX, "good", 0, 0, &c, "cfg", &r) != 0);
    c.window = -1;
    CHECK(run_in(pkg, FIX, "good", 0, 0, &c, "cfg", &r) != 0);
    c.window = 17;
    CHECK(run_in(pkg, FIX, "good", 0, 0, &c, "cfg", &r) != 0);
    c = config();
    c.max_records = -5;
    CHECK(run_in(pkg, FIX, "good", 0, 0, &c, "cfg", &r) != 0);
}

/* the line of gate/verdicts.jsonl that holds `needle`, or NULL */
static char *line_with(const char *path, const char *needle) {
    size_t n = 0;
    if (plat_read_file(path, buf, sizeof buf - 1, &n)) return NULL;
    buf[n] = 0;
    char *at = strstr((char *)buf, needle);
    if (!at) return NULL;
    while (at > (char *)buf && at[-1] != '\n') at--;
    char *end = strchr(at, '\n');
    if (end) *end = 0;
    return at;
}

TEST(test_logs_are_written) {
    sgate_result r;
    size_t n = 0;
    run("enforce", "duplicate", &r);
    CHECK_EQ_INT(plat_read_file("build/tmp/s1out/enforce/duplicate/gate/summary.json", buf, sizeof buf - 1, &n), 0);
    buf[n] = 0;
    CHECK(strstr((char *)buf, "\"decision\":\"quarantine\"") != NULL);
    CHECK(strstr((char *)buf, "duplicate_packet") != NULL);
    CHECK(line_with("build/tmp/s1out/enforce/duplicate/gate/verdicts.jsonl", "duplicate_packet") != NULL);
    CHECK_EQ_INT(plat_read_file("build/tmp/s1out/enforce/duplicate/gate/decisions.ba", buf, sizeof buf - 1, &n), 0);
    buf[n] = 0;
    CHECK(strstr((char *)buf, "flag1") != NULL && strstr((char *)buf, "quarantine") != NULL);
    /* the file's line says the stream is tainted even when no file-level rule fired,
       and does not carry the last malformed stretch's details */
    sgate_config c = config();
    run_in(package_copy("t1only", 0, 1, 0, 0), FIX, "swapped", 0, 0, &c, "t1only", &r);
    char *l = line_with("build/tmp/s1out/t1only/swapped/gate/verdicts.jsonl", "\"what\":\"file\"");
    CHECK(l != NULL && strstr(l, "\"stream_tainted\":true") != NULL);
    run("measure", "truncated_file", &r);
    l = line_with("build/tmp/s1out/measure/truncated_file/gate/verdicts.jsonl", "\"what\":\"file\"");
    CHECK(l != NULL && strstr(l, "\"malformed\"") == NULL);
}

/* 48 packets as downlinked (tests/fixtures/s1real): nothing fires on real data, the
 * reassembled position is Sentinel-1's orbit, and the direct restart of the ancillary
 * word index (22 to 1, no packet with index 0) is legal */
TEST(test_real_packets_are_clean) {
    sgate_result r;
    sgate_config c;
    sgate_config_default(&c);                         /* nothing expected: data take, mode and channel unknown */
    char isp[] = "tests/fixtures/s1real/excerpt-vv.dat", an[] = "tests/fixtures/s1real/excerpt-vv-annot.dat";
    plat_mkdir_p("build/tmp/s1out/real");
    CHECK_EQ_INT(sgate_run(&c, package_copy("real", 1, 1, 1, 0), isp, an, NULL, "build/tmp/s1out/real", &r, why, sizeof why), 0);
    CHECK_EQ_INT(r.packets, 48); CHECK_EQ_INT(r.a_records, 48);
    CHECK_EQ_INT(r.malformed, 0); CHECK_EQ_INT(r.skipped + r.trailing, 0);
    for (int i = 0; i < r.nrules; i++) fprintf(stderr, "real packets: %s fired %lld\n", r.rules[i], (long long)r.hits[i]);
    CHECK_EQ_INT(r.nrules, 0);
    CHECK(r.blocks >= 2);                             /* the run cut at word 22 and the one open at the end */
    CHECK_EQ_INT(r.delivered, 1);
    /* the same packets with a position that is not the orbit's are kept back */
    c.r_max_km = 7000;
    CHECK_EQ_INT(sgate_run(&c, package_copy("real", 1, 1, 1, 0), isp, an, NULL, "build/tmp/s1out/real", &r, why, sizeof why), 0);
    CHECK(hit(&r, "orbit_radius_implausible") >= 1); CHECK_EQ_INT(r.quarantined, 1);
}

TEST(test_missing_file_is_an_error) {
    sgate_result r;
    sgate_config c = config();
    CHECK(sgate_run(&c, package_copy("measure", 0, 0, 0, 1), FIX "/nope.dat", NULL, NAME, "build/tmp/s1out/x", &r, why, sizeof why) != 0);
}

int main(void) {
    RUN(test_good_stream_is_clean_and_delivered);
    RUN(test_each_attack_is_named_and_measure_blocks_nothing);
    RUN(test_enforce_keeps_flagged_files_back);
    RUN(test_each_tier_alone_decides);
    RUN(test_exact_findings);
    RUN(test_stream_larger_than_the_buffer);
    RUN(test_hostile_files_neither_pass_nor_stall);
    RUN(test_annotation_with_a_partial_record);
    RUN(test_broken_process_does_not_pass);
    RUN(test_config_is_validated);
    RUN(test_logs_are_written);
    RUN(test_real_packets_are_clean);
    RUN(test_missing_file_is_an_error);
    return T_DONE("test_s1_gate");
}
