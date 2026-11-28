/* The CFDP gate on generated transfers whose cargo is real Sentinel-1 packets
 * (build/tmp/cfdp, made by prepare/cfdp_pdus.py): legal transfers are clean and the file that
 * comes out is the cargo; every attack is named by the rule written for it; each tier
 * alone keeps its own attacks back; a broken process is caught; hostile input is safe. */
#include "t.h"
#include <stdint.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#include "cfdp/cgate.h"
#include "cfdp/passplan.h"
#include "cfdp/pdu.h"
#include "node/package.h"
#include "plat/plat.h"
#include "util/hash.h"
#include "util/json.h"

static char why[256];
static uint8_t buf[2 << 20], cargo[1 << 20];
static size_t cargo_n;
#define FIX "build/tmp/cfdp"
#define NAME "excerpt-vv.dat"

static const char *package_copy(const char *tag, int e0, int e1, int e2, int cat) {
    static char paths[8][256];
    static int slot;
    char *path = paths[slot++ % 8];
    char dir[200], from[256], to[256];
    snprintf(dir, sizeof dir, "build/tmp/cfdppkg_%s", tag);
    plat_mkdir_p(dir);
    const char *files[] = {"gate-cfdp-v2.json", "cfdp.sem", "t0-cfdp-v2.pat", "t0-spec-cfdp-v2.pat", "t1-cfdp-v2.pat",
                           "t1-spec-cfdp-v2.pat", "t2-cfdp-v2.pat", "t2-spec-cfdp-v2.pat", "cgate.sem", "cgate.ba",
                           "cgate-audit.pat", NULL};
    size_t n = 0;
    for (int i = 0; files[i]; i++) {
        snprintf(from, sizeof from, "constraints/cfdp/%s", files[i]);
        snprintf(to, sizeof to, "%s/%s", dir, files[i]);
        if (plat_read_file(from, buf, sizeof buf, &n) == 0) plat_write(to, buf, n);
    }
    snprintf(to, sizeof to, "%s/catalogue.json", dir);
    if (plat_read_file(FIX "/catalogue.json", buf, sizeof buf, &n) == 0) plat_write(to, buf, n);
    snprintf(path, 256, "%s/gate-cfdp-v2.json", dir);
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

/* content: also check the reassembled file as Sentinel-1 packets */
static cgate_config config(int content) {
    cgate_config c;
    cgate_config_default(&c);
    c.expect_src = 21;
    c.expect_dst = 10;
    if (content) snprintf(c.content_package, sizeof c.content_package, "constraints/s1/gate-s1-v1.json");
    return c;
}

static char OUT[256], STAMPED[256];

static void rm_tree(const char *dir) {
    char c[600];
    snprintf(c, sizeof c, "rm -rf '%s'", dir);
    if (system(c)) fprintf(stderr, "cannot remove %s\n", dir);
}

/* a fresh output folder build/tmp/cfdpout/KIND/TAG_TIME into OUT. Each one is removed when the
 * next is made, and the last at the end: the tests leave no timestamped folders behind. */
static void stamped(const char *kind, const char *tag) {
    if (STAMPED[0]) rm_tree(STAMPED);
    snprintf(OUT, sizeof OUT, "build/tmp/cfdpout/%s/%s_%llu", kind, tag, (unsigned long long)plat_mono_ms());
    snprintf(STAMPED, sizeof STAMPED, "%s", OUT);
    plat_mkdir_p(OUT);
}

static int run_in(const char *pkg, const char *file, const cgate_config *c, const char *tag, cgate_result *r) {
    char cap[256];
    snprintf(cap, sizeof cap, FIX "/%s.cfdp", file);
    snprintf(OUT, sizeof OUT, "build/tmp/cfdpout/%s/%s", tag, file);
    rm_tree(OUT);                                     /* fresh: a delivered file is never overwritten, so files would pile up */
    plat_mkdir_p(OUT);
    int rc = cgate_run(c, pkg, cap, OUT, r, why, sizeof why);
    if (rc) fprintf(stderr, "cgate_run %s %s: %s\n", tag, file, why);
    return rc;
}

static int run(const char *mode, const char *file, cgate_result *r) {
    int e = !strcmp(mode, "enforce");
    cgate_config c = config(1);
    return run_in(package_copy(mode, e, e, e, 1), file, &c, mode, r);
}

static int hit(const cgate_result *r, const char *rule) {
    for (int i = 0; i < r->nrules; i++)
        if (!strcmp(r->rules[i], rule)) return (int)r->hits[i];
    return 0;
}

/* the file the gate put in its inbox equals the cargo */
static int inbox_is_cargo(void) {
    char p[400];
    size_t n = 0;
    snprintf(p, sizeof p, "%s/inbox/" NAME, OUT);
    return plat_read_file(p, buf, sizeof buf, &n) == 0 && n == cargo_n && !memcmp(buf, cargo, n);
}

TEST(test_legal_transfers_are_clean_and_deliver_the_cargo) {
    const char *good[] = {"good", "good_out_of_order", "good_duplicates", "good_two_transfers", NULL};
    for (int m = 0; m < 2; m++)
        for (int i = 0; good[i]; i++) {
            cgate_result r;
            if (run(m ? "enforce" : "measure", good[i], &r)) { CHECK(0); continue; }
            for (int k = 0; k < r.nrules; k++) fprintf(stderr, "%s: %s fired %lld\n", good[i], r.rules[k], (long long)r.hits[k]);
            CHECK_EQ_INT(r.nrules, 0);
            CHECK_EQ_INT(r.malformed, 0);
            CHECK_EQ_INT(r.nfiles, i == 3 ? 2 : 1);
            CHECK_EQ_INT(r.delivered, i == 3 ? 2 : 1); CHECK_EQ_INT(r.quarantined, 0);
            CHECK_EQ_INT(r.files[0].cksum_ok, 1); CHECK_EQ_INT(r.files[0].content_ok, 1);
            CHECK_EQ_INT(r.files[0].known, 1); CHECK_EQ_INT(r.files[0].md5_ok, 1);
            CHECK(inbox_is_cargo());
            CHECK_EQ_INT(r.audit_violation, 0); CHECK_EQ_INT(r.audit_error, 0);
            CHECK_EQ_INT(cgate_exit_code(&r), 0);
        }
}

static const struct { const char *file, *rule; } ATTACKS[] = {
    {"forged_first", "repeated_data_differs"}, {"forged_first", "file_checksum_mismatch"},
    {"rewrite_after", "repeated_data_differs"}, {"overlap_shifted", "repeated_data_differs"},
    {"meta_null_first", "null_checksum_requested"}, {"meta_null_first", "metadata_changed"},
    {"meta_null_first", "checksum_switched"}, {"meta_null_and_forged", "file_not_checksummed"},
    {"meta_null_and_forged", "repeated_data_differs"}, {"meta_renamed", "metadata_changed"},
    {"beyond_size", "segment_beyond_file_size"}, {"beyond_size", "data_beyond_eof"},
    {"eof_size_wrong", "size_conflict"}, {"eof_checksum_wrong", "file_checksum_mismatch"},
    {"missing_segment", "file_incomplete"}, {"sum_preserving_swap", "file_md5_bad"},
    {"truncated_pdu", "file_incomplete"}, {"bad_crc", "file_incomplete"}, {"late_segment", "pdu_after_decision"},
    {"wrong_destination", "wrong_destination"}, {"trailing", "trailing_octets"},
    {"cargo_missing_packet", "file_content_rejected"},
    /* public reports and options that act on the receiver */
    {"name_escapes", "destination_path_escapes"}, {"name_absolute", "destination_absolute"},
    {"name_length_overrun", "body_malformed"}, {"filestore_delete", "filestore_request_present"},
    {"faults_ignored_and_forged", "fault_handler_override"}, {"faults_ignored_and_forged", "faults_silenced_then_data_conflict"},
    {"proxy_put", "proxy_operation_requested"}, {"option_overrun", "options_malformed"},
    {"eof_five_options", "too_many_options"}, {"mode_changed", "header_changed"},
    {"offset_near_4g", "offset_beyond_limit"}, {"data_before_metadata", "data_beyond_metadata"},
    {"nak_backwards", "nak_range_invalid"}, {"late_eof_replayed", "pdu_replayed_after_end"}, {NULL, NULL}};

TEST(test_each_attack_is_named) {
    for (int i = 0; ATTACKS[i].file; i++) {
        cgate_result r;
        if (run("measure", ATTACKS[i].file, &r)) { CHECK(0); continue; }
        if (!hit(&r, ATTACKS[i].rule)) {
            fprintf(stderr, "%s: %s did not fire\n", ATTACKS[i].file, ATTACKS[i].rule);
            CHECK(0);
        }
        CHECK_EQ_INT(r.quarantined, 0);              /* measure mode keeps nothing back */
        CHECK_EQ_INT(r.audit_violation, 0);
    }
}

TEST(test_enforce_keeps_attacked_files_back) {
    for (int i = 0; ATTACKS[i].file; i++) {
        cgate_result r;
        if (run("enforce", ATTACKS[i].file, &r)) { CHECK(0); continue; }
        /* late_...: the file was complete and delivered before the forged or replayed PDU came */
        int late = !strncmp(ATTACKS[i].file, "late_", 5);
        if (r.quarantined != !late || r.delivered != late || cgate_exit_code(&r) != (late ? 0 : 3)) {
            fprintf(stderr, "%s: delivered %d, kept back %d in enforce mode\n", ATTACKS[i].file, r.delivered, r.quarantined);
            CHECK(0);
        }
        CHECK_EQ_INT(r.audit_violation, 0);
    }
}

/* One tier enforcing, no catalogue and no content check. Each tier keeps back the attacks
 * that are its own and delivers those only another tier sees. */
TEST(test_each_tier_alone_decides) {
    static const struct { int tier; const char *file; int kept; } C[] = {
        {0, "meta_null_first", 1}, {0, "wrong_destination", 1}, {0, "trailing", 1},
        {0, "forged_first", 0}, {0, "rewrite_after", 0}, {0, "eof_checksum_wrong", 0},
        {1, "forged_first", 1}, {1, "rewrite_after", 1}, {1, "overlap_shifted", 1}, {1, "meta_renamed", 1},
        {1, "beyond_size", 1}, {1, "eof_size_wrong", 1}, {1, "meta_null_first", 1},
        {1, "eof_checksum_wrong", 0}, {1, "wrong_destination", 0}, {1, "sum_preserving_swap", 0},
        {2, "forged_first", 1}, {2, "eof_checksum_wrong", 1}, {2, "meta_null_and_forged", 1}, {2, "missing_segment", 1},
        {2, "rewrite_after", 0}, {2, "wrong_destination", 0}, {2, "meta_renamed", 0},
        /* the modular checksum is a sum: without a published MD5 nothing in CFDP sees this one */
        {2, "sum_preserving_swap", 0},
        {-1, NULL, 0}};
    const char *tag[3] = {"t0only", "t1only", "t2only"};
    char pkg[3][256];
    for (int t = 0; t < 3; t++) snprintf(pkg[t], sizeof pkg[t], "%s", package_copy(tag[t], t == 0, t == 1, t == 2, 0));
    cgate_config c = config(0);
    for (int i = 0; C[i].file; i++) {
        cgate_result r;
        if (run_in(pkg[C[i].tier], C[i].file, &c, tag[C[i].tier], &r)) { CHECK(0); continue; }
        if ((r.quarantined > 0) != C[i].kept || (r.delivered > 0) == C[i].kept) {
            fprintf(stderr, "T%d alone, %s: %s, expected %s\n", C[i].tier, C[i].file, r.quarantined ? "kept back" : "delivered",
                    C[i].kept ? "kept back" : "delivered");
            CHECK(0);
        }
    }
}

/* what a receiver that follows the standard would hand on, shown in measure mode */
TEST(test_measure_shows_what_a_plain_receiver_delivers) {
    cgate_result r;
    run("measure", "forged_first", &r);              /* the forged segment came first: it is in the file */
    CHECK_EQ_INT(r.delivered, 1); CHECK(!inbox_is_cargo());
    CHECK_EQ_INT(r.files[0].cksum_ok, 0); CHECK_EQ_INT(r.files[0].md5_ok, 0);
    run("measure", "rewrite_after", &r);             /* the forged segment came second: discarded, the file is the cargo */
    CHECK_EQ_INT(r.delivered, 1); CHECK(inbox_is_cargo());
    CHECK_EQ_INT(r.files[0].cksum_ok, 1); CHECK(r.files[0].diff_bytes > 0);
    run("measure", "sum_preserving_swap", &r);       /* the checksum agrees and the file is not the cargo */
    CHECK_EQ_INT(r.files[0].cksum_ok, 1); CHECK(!inbox_is_cargo()); CHECK_EQ_INT(r.files[0].md5_ok, 0);
    run("measure", "meta_null_and_forged", &r);      /* no checksum at all, forged content */
    CHECK_EQ_INT(r.files[0].cksum_type, 15); CHECK_EQ_INT(r.files[0].cksum_ok, -1); CHECK(!inbox_is_cargo());
    run("measure", "missing_segment", &r);           /* never complete: nothing is delivered */
    CHECK_EQ_INT(r.delivered, 0); CHECK_EQ_INT(r.files[0].complete, 0); CHECK_EQ_INT(r.files[0].missing, 1024);
    run("measure", "bad_crc", &r);                   /* a PDU whose CRC fails is discarded (4.1.2) */
    CHECK_EQ_INT(r.malformed, 1); CHECK_EQ_INT(r.files[0].complete, 0);
    run("enforce", "forged_first", &r);              /* kept back: in quarantine, not in the inbox */
    CHECK(plat_exists("build/tmp/cfdpout/enforce/forged_first/inbox/" NAME) == 0);
    CHECK_EQ_INT(r.quarantined, 1);
}

TEST(test_broken_process_does_not_pass) {
    cgate_result r;
    cgate_config c = config(0);
    char pkg[256];
    snprintf(pkg, sizeof pkg, "%s", package_copy("m_deliver", 1, 1, 1, 0));
    CHECK_EQ_INT(patch(pkg, "cgate.sem", "deliver    : TAINT <= 0 ->", "deliver    : 1 ->"), 0);
    CHECK_EQ_INT(patch(pkg, "cgate.ba", "( quarantine . B(Gate) + deliver . B(Gate) )", "( deliver . B(Gate) + quarantine . B(Gate) )"), 0);
    CHECK_EQ_INT(run_in(pkg, "forged_first", &c, "m_deliver", &r), 0);
    CHECK_EQ_INT(r.delivered, 1); CHECK_EQ_INT(r.audit_violation, 1); CHECK_EQ_INT(cgate_exit_code(&r), 1);
    cgate_config small = config(0);
    small.budget = 60;                               /* an audit that cannot finish is not a clean audit */
    CHECK_EQ_INT(run_in(pkg, "forged_first", &small, "m_deliver", &r), 0);
    CHECK(r.audit_error || r.audit_violation); CHECK_EQ_INT(cgate_exit_code(&r), 1);
    snprintf(pkg, sizeof pkg, "%s", package_copy("m_nodecision", 1, 1, 1, 0));
    CHECK_EQ_INT(patch(pkg, "cgate.ba", ". ( quarantine . B(Gate) + deliver . B(Gate) )", ". B(Gate)"), 0);
    CHECK_EQ_INT(run_in(pkg, "good", &c, "m_nodecision", &r), 0);
    CHECK_EQ_INT(r.delivered, 0); CHECK_EQ_INT(r.quarantined, 0); CHECK_EQ_INT(cgate_exit_code(&r), 1);
}

static void put32(uint8_t *b, uint32_t v) { b[0] = (uint8_t)(v >> 24); b[1] = (uint8_t)(v >> 16); b[2] = (uint8_t)(v >> 8); b[3] = (uint8_t)v; }

TEST(test_hostile_captures) {
    cgate_result r;
    cgate_config c = config(0);
    const char *pkg = package_copy("hostile", 1, 1, 1, 0);
    plat_mkdir_p("build/tmp/cfdphostile");
    plat_write("build/tmp/cfdphostile/empty.cfdp", "", 0);
    CHECK_EQ_INT(cgate_run(&c, pkg, "build/tmp/cfdphostile/empty.cfdp", "build/tmp/cfdpout/hostile", &r, why, sizeof why), 0);
    CHECK_EQ_INT(r.pdus, 0); CHECK_EQ_INT(r.nfiles, 0);
    static uint8_t h[200000];
    /* a record that declares more octets than the capture has, after one of garbage */
    put32(h, 40); memset(h + 4, 0xEE, 40); put32(h + 44, 0xFFFFFFF0u); memset(h + 48, 1, 100);
    plat_write("build/tmp/cfdphostile/lying.cfdp", h, 148);
    CHECK_EQ_INT(cgate_run(&c, pkg, "build/tmp/cfdphostile/lying.cfdp", "build/tmp/cfdpout/hostile", &r, why, sizeof why), 0);
    CHECK(r.malformed >= 2); CHECK_EQ_INT(r.delivered, 0);
    /* 3000 Metadata PDUs, each opening a transfer: more than the gate holds at once */
    size_t at = 0;
    for (uint32_t i = 0; i < 3000; i++) {
        uint8_t *p = h + at + 4;
        p[0] = (1 << 5) | (1 << 2); p[1] = 0; p[2] = 14; p[3] = (1 << 4) | 3;
        p[4] = 0; p[5] = 21; put32(p + 6, i + 1); p[10] = 0; p[11] = 10;
        p[12] = 7; p[13] = 0; put32(p + 14, 5000); p[18] = 1; p[19] = 'a'; p[20] = 5; memcpy(p + 21, "b.dat", 5);
        put32(h + at, 26);
        at += 30;
    }
    plat_write("build/tmp/cfdphostile/flood.cfdp", h, at);
    CHECK_EQ_INT(cgate_run(&c, pkg, "build/tmp/cfdphostile/flood.cfdp", "build/tmp/cfdpout/hostile", &r, why, sizeof why), 0);
    CHECK_EQ_INT(r.pdus, 3000); CHECK_EQ_INT(r.delivered, 0); CHECK(r.no_room > 0);
    CHECK(cgate_run(&c, pkg, "build/tmp/cfdphostile/nope.cfdp", "build/tmp/cfdpout/hostile", &r, why, sizeof why) != 0);
    c.window = 0;
    CHECK(cgate_run(&c, pkg, FIX "/good.cfdp", "build/tmp/cfdpout/hostile", &r, why, sizeof why) != 0);
    c = config(0);
    c.max_xfers = 0;
    CHECK(cgate_run(&c, pkg, FIX "/good.cfdp", "build/tmp/cfdpout/hostile", &r, why, sizeof why) != 0);
}

TEST(test_logs_are_written) {
    cgate_result r;
    size_t n = 0;
    run("enforce", "forged_first", &r);
    CHECK_EQ_INT(plat_read_file("build/tmp/cfdpout/enforce/forged_first/gate/summary.json", buf, sizeof buf - 1, &n), 0);
    buf[n] = 0;
    CHECK(strstr((char *)buf, "\"decision\":\"quarantine\"") != NULL);
    CHECK(strstr((char *)buf, "repeated_data_differs") != NULL);
    CHECK_EQ_INT(plat_read_file("build/tmp/cfdpout/enforce/forged_first/gate/verdicts.jsonl", buf, sizeof buf - 1, &n), 0);
    buf[n] = 0;
    CHECK(strstr((char *)buf, "file_checksum_mismatch") != NULL);
    CHECK_EQ_INT(plat_read_file("build/tmp/cfdpout/enforce/forged_first/gate/decisions.ba", buf, sizeof buf - 1, &n), 0);
    buf[n] = 0;
    CHECK(strstr((char *)buf, "flag1") != NULL && strstr((char *)buf, "quarantine") != NULL);
}


/* ---- hand-built transfers (review findings) ---- */
static uint8_t CAP[1 << 20];
static size_t capn;

static void be_put(uint8_t *b, size_t at, int n, uint64_t v) {
    for (int i = 0; i < n; i++) b[at + (size_t)i] = (uint8_t)(v >> (8 * (n - 1 - i)));
}

static uint8_t HX;            /* bits turned in the first header octet of the next PDUs: 0x04 mode, 0x08 direction */

/* one PDU into the capture: version 1, unacknowledged, 2-octet entity IDs, 4-octet sequence number */
static void put_pdu(int type, int large, uint64_t seq, const uint8_t *body, size_t blen) {
    uint8_t *p = CAP + capn + 4;
    p[0] = (uint8_t)(((1 << 5) | (type << 4) | (1 << 2) | large) ^ HX);
    be_put(p, 1, 2, blen);
    p[3] = (uint8_t)((1 << 4) | 3);
    be_put(p, 4, 2, 21); be_put(p, 6, 4, seq); be_put(p, 10, 2, 10);
    memcpy(p + 12, body, blen);
    be_put(CAP, capn, 4, 12 + blen);
    capn += 4 + 12 + blen;
}

static void c_meta(int large, uint64_t seq, uint64_t size, int ck, const char *name) {
    uint8_t b[300];
    size_t f = large ? 8 : 4, at = 0, n = strlen(name);
    b[at++] = 7; b[at++] = (uint8_t)ck;
    be_put(b, at, (int)f, size); at += f;
    b[at++] = 3; memcpy(b + at, "src", 3); at += 3;
    b[at++] = (uint8_t)n; memcpy(b + at, name, n); at += n;
    put_pdu(0, large, seq, b, at);
}

static void c_seg(int large, uint64_t seq, uint64_t off, const uint8_t *d, size_t n) {
    static uint8_t b[70000];
    size_t f = large ? 8 : 4;
    be_put(b, 0, (int)f, off);
    memcpy(b + f, d, n);
    put_pdu(1, large, seq, b, f + n);
}

static void c_eof(int large, uint64_t seq, int cond, uint32_t ck, uint64_t size) {
    uint8_t b[16];
    size_t f = large ? 8 : 4;
    b[0] = 4; b[1] = (uint8_t)(cond << 4);
    be_put(b, 2, 4, ck);
    be_put(b, 6, (int)f, size);
    put_pdu(0, large, seq, b, 6 + f);
}

/* a whole small transfer of `data` */
static void c_file(uint64_t seq, const char *name, const uint8_t *d, size_t n, int ck) {
    c_meta(0, seq, n, ck, name);
    for (size_t o = 0; o < n; o += 100) c_seg(0, seq, o, d + o, n - o < 100 ? n - o : 100);
    c_eof(0, seq, 0, ck == 2 ? crc32c(d, n) : cf_modular(d, n), n);
}

static int run_cap(const char *pkg, const cgate_config *c, const char *tag, cgate_result *r) {
    char cap[256];
    snprintf(cap, sizeof cap, "build/tmp/cfdphand/%s.cfdp", tag);
    plat_mkdir_p("build/tmp/cfdphand");
    plat_write(cap, CAP, capn);
    stamped("hand", tag);                                 /* fresh each run */
    int rc = cgate_run(c, pkg, cap, OUT, r, why, sizeof why);
    if (rc) fprintf(stderr, "cgate_run %s: %s\n", tag, why);
    capn = 0;
    return rc;
}

static uint8_t A100[300], B100[300];

TEST(test_large_values_are_flagged) {
    cgate_result r;
    cgate_config c = config(0);
    const char *pkg = package_copy("enforce", 1, 1, 1, 0);
    c_meta(1, 1, UINT64_MAX, 0, "big.dat");              /* 2^64 - 1 must not read as -1 */
    c_eof(1, 1, 0, 0, 5000);
    CHECK_EQ_INT(run_cap(pkg, &c, "size_max", &r), 0);
    CHECK(hit(&r, "file_too_large") >= 1); CHECK_EQ_INT(r.delivered, 0);
    c_seg(1, 2, UINT64_MAX - 1, A100, 10);               /* offset + length wraps */
    c_file(2, "w.dat", A100, 300, 0);
    CHECK_EQ_INT(run_cap(pkg, &c, "wrap64", &r), 0);
    CHECK(hit(&r, "offset_beyond_limit") >= 1); CHECK_EQ_INT(r.delivered, 0);
    c_eof(1, 3, 0, 0, (uint64_t)1 << 63);                 /* one EOF of 2^63: no overflow */
    CHECK_EQ_INT(run_cap(pkg, &c, "eof2_63", &r), 0);
    CHECK(r.files[0].missing > 0); CHECK_EQ_INT(r.delivered, 0);
}

TEST(test_cancelled_transfer_is_not_delivered) {
    cgate_result r;
    cgate_config c = config(0);
    for (int e = 0; e < 2; e++) {
        c_meta(0, 1, 300, 0, "c.dat");
        c_seg(0, 1, 0, A100, 100);
        c_eof(0, 1, 15, 0, 300);                         /* the sender cancelled */
        c_seg(0, 1, 100, A100 + 100, 200);
        c_eof(0, 1, 0, cf_modular(A100, 300), 300);
        CHECK_EQ_INT(run_cap(package_copy(e ? "enforce" : "measure", e, e, e, 0), &c, e ? "cancel_e" : "cancel_m", &r), 0);
        CHECK(hit(&r, "transfer_cancelled") >= 1);
        CHECK_EQ_INT(r.delivered, 0);
    }
}

TEST(test_checksum_types) {
    cgate_result r;
    cgate_config c = config(0);
    const char *pkg = package_copy("enforce", 1, 1, 1, 0);
    c_file(1, "k2.dat", A100, 300, 2);                   /* CRC32C, right */
    CHECK_EQ_INT(run_cap(pkg, &c, "crc32c_ok", &r), 0);
    CHECK_EQ_INT(r.nrules, 0); CHECK_EQ_INT(r.delivered, 1); CHECK_EQ_INT(r.files[0].cksum_ok, 1);
    c_meta(0, 2, 300, 2, "k2.dat");
    for (int o = 0; o < 300; o += 100) c_seg(0, 2, (uint64_t)o, B100 + o, 100);
    c_eof(0, 2, 0, crc32c(A100, 300), 300);              /* CRC32C of other data */
    CHECK_EQ_INT(run_cap(pkg, &c, "crc32c_bad", &r), 0);
    CHECK(hit(&r, "file_checksum_mismatch") >= 1); CHECK_EQ_INT(r.delivered, 0);
    c_meta(0, 3, 300, 3, "k3.dat");                      /* a type this gate cannot verify */
    for (int o = 0; o < 300; o += 100) c_seg(0, 3, (uint64_t)o, B100 + o, 100);
    c_eof(0, 3, 0, 0xDEADBEEF, 300);
    CHECK_EQ_INT(run_cap(pkg, &c, "cksum3", &r), 0);
    CHECK(hit(&r, "checksum_type_unsupported") >= 1); CHECK(hit(&r, "file_checksum_unverified") >= 1);
    CHECK_EQ_INT(r.delivered, 0);
}

TEST(test_a_transfer_the_gate_could_not_hold_is_never_delivered) {
    cgate_result r;
    cgate_config c = config(0);
    const char *pkg = package_copy("measure", 0, 0, 0, 0);
    for (uint64_t s = 1; s <= 4; s++) c_meta(0, s, 300, 0, "stuck.dat");      /* every slot taken */
    c_file(9, "nine.dat", A100, 300, 0);
    CHECK_EQ_INT(run_cap(pkg, &c, "slots_blocked", &r), 0);
    CHECK(hit(&r, "transfer_not_held") >= 1); CHECK_EQ_INT(r.delivered, 0);
    CHECK_EQ_INT(cgate_exit_code(&r), 1);
    c.max_xfers = 2;
    pkg = package_copy("enforce", 1, 1, 1, 0);
    c_meta(0, 1, 300, 0, "stuck.dat");
    c_meta(0, 2, 300, 0, "fill.dat");
    c_seg(0, 9, 0, B100, 100);                           /* refused: no slot */
    for (int o = 0; o < 300; o += 100) c_seg(0, 2, (uint64_t)o, A100 + o, 100);
    c_eof(0, 2, 0, cf_modular(A100, 300), 300);          /* a slot frees */
    c_file(9, "nine.dat", A100, 300, 0);                 /* the refused transfer, now clean */
    CHECK_EQ_INT(run_cap(pkg, &c, "no_room_then_clean", &r), 0);
    char p9[300];
    snprintf(p9, sizeof p9, "build/tmp/cfdpout/hand/%s/inbox/nine.dat", strrchr(OUT, '/') + 1);
    CHECK(!plat_exists(p9));
    CHECK_EQ_INT(cgate_exit_code(&r), 1);
}

static int file_is(const char *path, const uint8_t *d, size_t n) {
    size_t got = 0;
    return plat_read_file(path, buf, sizeof buf, &got) == 0 && got == n && !memcmp(buf, d, n);
}

TEST(test_a_delivered_file_is_never_overwritten) {
    cgate_result r;
    cgate_config c = config(0);
    c_file(1, "f.dat", A100, 300, 0);
    c_file(2, "f.dat", B100, 300, 0);
    CHECK_EQ_INT(run_cap(package_copy("measure", 0, 0, 0, 0), &c, "same_name", &r), 0);
    CHECK_EQ_INT(r.delivered, 2);
    char p1[300], p2[300];
    snprintf(p1, sizeof p1, "%s/inbox/f.dat", OUT);
    snprintf(p2, sizeof p2, "%s/inbox/f.dat.1", OUT);
    CHECK(file_is(p1, A100, 300));
    CHECK(file_is(p2, B100, 300));
}

TEST(test_late_metadata_with_another_name_is_reported) {
    cgate_result r;
    cgate_config c = config(0);
    c_file(1, "f.dat", A100, 300, 0);
    c_meta(0, 1, 300, 0, "other.dat");
    CHECK_EQ_INT(run_cap(package_copy("measure", 0, 0, 0, 0), &c, "late_meta", &r), 0);
    CHECK_EQ_INT(hit(&r, "pdu_after_decision"), 1);
}

TEST(test_unbounded_size_is_legal) {
    cgate_result r;
    cgate_config c = config(0);
    c_meta(0, 1, 0, 0, "u.dat");                         /* size 0: unbounded (table 5-9) */
    for (int o = 0; o < 300; o += 100) c_seg(0, 1, (uint64_t)o, A100 + o, 100);
    c_eof(0, 1, 0, cf_modular(A100, 300), 300);
    CHECK_EQ_INT(run_cap(package_copy("enforce", 1, 1, 1, 0), &c, "unbounded", &r), 0);
    CHECK_EQ_INT(r.nrules, 0); CHECK_EQ_INT(r.delivered, 1);
}

TEST(test_a_kept_file_holds_only_its_own_octets) {
    cgate_result r;
    cgate_config c = config(0);
    c.max_xfers = 1;
    c_file(1, "g.dat", A100, 300, 0);                    /* delivered; its slot is reused */
    c_meta(0, 2, 300, 0, "g.dat");
    c_seg(0, 2, 0, B100, 100);
    c_eof(0, 2, 0, 0, 300);                              /* never complete */
    CHECK_EQ_INT(run_cap(package_copy("enforce", 1, 1, 1, 0), &c, "stale", &r), 0);
    size_t n = 0;
    char pq[300];
    snprintf(pq, sizeof pq, "%s/quarantine/2_g.dat", OUT);
    CHECK_EQ_INT(plat_read_file(pq, buf, sizeof buf, &n), 0);
    CHECK_EQ_INT(n, 100);                                /* only what arrived: nothing of transfer 1 */
    CHECK(!memcmp(buf, B100, 100));
}

/* the content check names the file as the transfer did, so a catalogue in the packet
   package can find it */
TEST(test_content_check_with_a_catalogue) {
    cgate_result r;
    char dir[] = "build/tmp/s1pkg_withcat", from[256], to[256], md5[33];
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
    md5_hex(cargo, cargo_n, md5);
    char cat[512];
    int k = snprintf(cat, sizeof cat, "{\"products\": [{\"name\": \"" NAME "\", \"id\": \"t\", \"size\": %zu, \"md5\": \"%s\"}]}",
                     cargo_n, md5);
    plat_write("build/tmp/s1pkg_withcat/catalogue.json", cat, (size_t)k);
    plat_read_file("build/tmp/s1pkg_withcat/gate-s1-v1.json", buf, sizeof buf - 200, &n);
    buf[n] = 0;
    static char out[1 << 16];
    char *at = strstr((char *)buf, "\"issued_rules\"");
    k = snprintf(out, sizeof out, "%.*s\"catalogue\": {\"file\": \"catalogue.json\", \"sha256\": {\"file\": \"\"}},\n %s",
                 (int)(at - (char *)buf), (char *)buf, at);
    plat_write("build/tmp/s1pkg_withcat/gate-s1-v1.json", out, (size_t)k);
    CHECK_EQ_INT(package_rehash("build/tmp/s1pkg_withcat/gate-s1-v1.json", why, sizeof why), 0);
    cgate_config c = config(0);
    snprintf(c.content_package, sizeof c.content_package, "build/tmp/s1pkg_withcat/gate-s1-v1.json");
    CHECK_EQ_INT(run_in(package_copy("enforce", 1, 1, 1, 1), "good", &c, "withcat", &r), 0);
    CHECK_EQ_INT(r.files[0].content_ok, 1); CHECK_EQ_INT(r.delivered, 1); CHECK_EQ_INT(r.nrules, 0);
}

/* ---- the packet check's settings and annotation (--content-config, --content-annot) ---- */
#define CDIR "build/tmp/cfdpcontent"

/* 1 when a line of the JSON-lines file starts {"tier":T, and names "rule":"R" */
static int record_has(const char *path, int tier, const char *rule) {
    size_t n = 0;
    char head[32], want[96];
    if (plat_read_file(path, buf, sizeof buf - 1, &n)) return 0;
    buf[n] = 0;
    snprintf(head, sizeof head, "{\"tier\":%d,", tier);
    snprintf(want, sizeof want, "\"rule\":\"%s\"", rule);
    for (char *line = (char *)buf; line && *line;) {
        char *end = strchr(line, '\n');
        if (end) *end = 0;
        if (!strncmp(line, head, strlen(head)) && strstr(line, want)) return 1;
        line = end ? end + 1 : NULL;
    }
    return 0;
}

/* the packet gate's settings for the cargo: its data take, mode and channel (octets 16-21 of a packet) */
static void write_s1_config(const char *path) {
    char j[200];
    uint32_t dtid = (uint32_t)cargo[16] << 24 | (uint32_t)cargo[17] << 16 | (uint32_t)cargo[18] << 8 | cargo[19];
    int k = snprintf(j, sizeof j, "{\"policy\": {\"expect_dtid\": %u, \"expect_ecc\": %d, \"expect_rxch\": %d}}",
                     (unsigned)dtid, cargo[20], cargo[21] & 15);
    plat_write(path, j, (size_t)k);
}

TEST(test_content_config_names_a_swapped_channel) {
    static uint8_t swapped[1 << 20];
    char p[400];
    cgate_result r;
    plat_mkdir_p(CDIR);
    write_s1_config(CDIR "/s1.json");
    memcpy(swapped, cargo, cargo_n);
    for (size_t at = 0; at + 22 <= cargo_n; at += ((size_t)swapped[at + 4] << 8 | swapped[at + 5]) + 7)
        swapped[at + 21] ^= 1;                        /* every packet names the other receive channel */
    const char *pkg = package_copy("contentenf", 1, 1, 1, 0);
    cgate_config c = config(1);
    snprintf(c.content_config, sizeof c.content_config, CDIR "/s1.json");
    c_file(1, NAME, swapped, cargo_n, 0);
    CHECK_EQ_INT(run_cap(pkg, &c, "chan_cfg", &r), 0);
    CHECK_EQ_INT(hit(&r, "file_content_rejected"), 1);
    CHECK_EQ_INT(r.quarantined, 1); CHECK_EQ_INT(r.delivered, 0);
    snprintf(p, sizeof p, "%s/content/1/gate/verdicts.jsonl", OUT);
    CHECK(record_has(p, 0, "wrong_channel"));
    c.content_config[0] = 0;                          /* the built-in settings expect no channel */
    c_file(1, NAME, swapped, cargo_n, 0);
    CHECK_EQ_INT(run_cap(pkg, &c, "chan_nocfg", &r), 0);
    CHECK_EQ_INT(hit(&r, "file_content_rejected"), 0); CHECK_EQ_INT(r.delivered, 1);
    snprintf(p, sizeof p, "%s/content/1/gate/verdicts.jsonl", OUT);
    CHECK(!record_has(p, 0, "wrong_channel"));
}

TEST(test_content_annot_names_a_mismatch) {
    /* the cargo is the first 12 packets of the excerpt: 12 annotation records of 26 octets */
    size_t n = 0;
    char p[400];
    cgate_result r;
    plat_mkdir_p(CDIR);
    CHECK_EQ_INT(plat_read_file("tests/fixtures/s1real/excerpt-vv-annot.dat", buf, sizeof buf, &n), 0);
    plat_write(CDIR "/annot12.dat", buf, 12 * 26);
    plat_write(CDIR "/annot11.dat", buf, 11 * 26);
    const char *pkg = package_copy("contentenf", 1, 1, 1, 0);
    cgate_config c = config(1);
    snprintf(c.content_annot, sizeof c.content_annot, CDIR "/annot12.dat");
    CHECK_EQ_INT(run_in(pkg, "good", &c, "annot12", &r), 0);
    CHECK_EQ_INT(r.nrules, 0); CHECK_EQ_INT(r.delivered, 1);
    snprintf(c.content_annot, sizeof c.content_annot, CDIR "/annot11.dat");
    CHECK_EQ_INT(run_in(pkg, "good", &c, "annot11", &r), 0);
    CHECK_EQ_INT(hit(&r, "file_content_rejected"), 1); CHECK_EQ_INT(r.quarantined, 1);
    snprintf(p, sizeof p, "%s/content/1/gate/verdicts.jsonl", OUT);
    CHECK(record_has(p, 2, "packet_count_mismatch"));
    CHECK(record_has(p, 0, "annotation_missing"));
}

TEST(test_content_inputs_that_cannot_be_used) {
    cgate_result r;
    const char *pkg = package_copy("contentenf", 1, 1, 1, 0);
    plat_mkdir_p(CDIR);
    plat_write(CDIR "/broken.json", "{", 1);
    cgate_config c = config(1);
    snprintf(c.content_config, sizeof c.content_config, CDIR "/nope.json");
    CHECK_EQ_INT(cgate_run(&c, pkg, FIX "/good.cfdp", "build/tmp/cfdpout/contentbad", &r, why, sizeof why), -1);
    CHECK(strstr(why, "cannot read " CDIR "/nope.json") != NULL);
    snprintf(c.content_config, sizeof c.content_config, CDIR "/broken.json");
    CHECK_EQ_INT(cgate_run(&c, pkg, FIX "/good.cfdp", "build/tmp/cfdpout/contentbad", &r, why, sizeof why), -1);
    CHECK(strstr(why, CDIR "/broken.json") != NULL);
    c = config(1);
    snprintf(c.content_annot, sizeof c.content_annot, CDIR "/nope-annot.dat");
    CHECK_EQ_INT(cgate_run(&c, pkg, FIX "/good.cfdp", "build/tmp/cfdpout/contentbad", &r, why, sizeof why), -1);
    CHECK(strstr(why, "cannot read " CDIR "/nope-annot.dat") != NULL);
    c = config(0);                                     /* no content package */
    snprintf(c.content_config, sizeof c.content_config, CDIR "/s1.json");
    CHECK_EQ_INT(cgate_run(&c, pkg, FIX "/good.cfdp", "build/tmp/cfdpout/contentbad", &r, why, sizeof why), -1);
    CHECK(strstr(why, "need a content package") != NULL);
    /* found by the final review: a folder, or a file nobody may read, is no annotation */
    c = config(1);
    snprintf(c.content_annot, sizeof c.content_annot, CDIR);
    CHECK_EQ_INT(cgate_run(&c, pkg, FIX "/good.cfdp", "build/tmp/cfdpout/contentbad", &r, why, sizeof why), -1);
    CHECK(strstr(why, "cannot read " CDIR) != NULL);
    if (geteuid() != 0) {                              /* root may read any file */
        chmod(CDIR "/locked-annot.dat", 0644);
        plat_write(CDIR "/locked-annot.dat", "x", 1);
        chmod(CDIR "/locked-annot.dat", 0);
        snprintf(c.content_annot, sizeof c.content_annot, CDIR "/locked-annot.dat");
        CHECK_EQ_INT(cgate_run(&c, pkg, FIX "/good.cfdp", "build/tmp/cfdpout/contentbad", &r, why, sizeof why), -1);
        CHECK(strstr(why, "cannot read " CDIR "/locked-annot.dat") != NULL);
        chmod(CDIR "/locked-annot.dat", 0644);
    }
    /* settings the packet gate cannot use are an error before the first PDU, not a refusal of every file */
    plat_write(CDIR "/bad-limits.json", "{\"limits\": {\"max_records\": -1}}", 31);
    c = config(1);
    snprintf(c.content_config, sizeof c.content_config, CDIR "/bad-limits.json");
    CHECK_EQ_INT(cgate_run(&c, pkg, FIX "/good.cfdp", "build/tmp/cfdpout/contentbad", &r, why, sizeof why), -1);
    CHECK(strstr(why, CDIR "/bad-limits.json") != NULL && strstr(why, "max_records") != NULL);
}

/* ---- publicly reported weaknesses of CFDP implementations, and options of the standard that
 *      let a sender act on the receiver (docs/cfdp-front-end.md section 12) ---- */

/* a Metadata PDU with any destination name and options */
static void c_meta_opt(uint64_t seq, uint64_t size, const char *dst, size_t dl, const uint8_t *opt, size_t ol) {
    uint8_t b[600];
    size_t at = 0;
    b[at++] = 7; b[at++] = 0;
    be_put(b, at, 4, size); at += 4;
    b[at++] = 3; memcpy(b + at, "src", 3); at += 3;
    b[at++] = (uint8_t)dl; memcpy(b + at, dst, dl); at += dl;
    if (ol) memcpy(b + at, opt, ol);
    put_pdu(0, 0, seq, b, at + ol);
}

/* a whole transfer of A100[0..300) with that Metadata */
static void c_file_opt(uint64_t seq, const char *dst, size_t dl, const uint8_t *opt, size_t ol) {
    c_meta_opt(seq, 300, dst, dl, opt, ol);
    for (int o = 0; o < 300; o += 100) c_seg(0, seq, (uint64_t)o, A100 + o, 100);
    c_eof(0, seq, 0, cf_modular(A100, 300), 300);
}

static int in_dir(const char *sub, const char *name) {
    char p[500];
    snprintf(p, sizeof p, "%s/%s/%s", OUT, sub, name);
    return plat_exists(p);
}

/* CVE-2026-67972 (NASA cFS CF, CF_CFDP_RecvMd) and F' issue 5583: the sender's destination
 * name decides where the receiver writes */
TEST(test_destination_name_that_leaves_the_inbox) {
    cgate_result r;
    cgate_config c = config(0);
    const char *enf = package_copy("enforce", 1, 1, 1, 0);
    c_file_opt(1, "../../etc/passwd", 16, NULL, 0);
    CHECK_EQ_INT(run_cap(enf, &c, "name_up", &r), 0);
    CHECK_EQ_INT(hit(&r, "destination_path_escapes"), 1); CHECK_EQ_INT(r.delivered, 0); CHECK_EQ_INT(r.quarantined, 1);
    c_file_opt(1, "/etc/cron.d/x", 13, NULL, 0);
    CHECK_EQ_INT(run_cap(enf, &c, "name_abs", &r), 0);
    CHECK_EQ_INT(hit(&r, "destination_absolute"), 1); CHECK_EQ_INT(r.delivered, 0);
    c.allow_absolute_destination = 1;                    /* a link whose sender names full paths (ION's cfdptest does) */
    c_file_opt(1, "/data/in/x.dat", 14, NULL, 0);
    CHECK_EQ_INT(run_cap(enf, &c, "name_abs_ok", &r), 0);
    CHECK_EQ_INT(r.nrules, 0); CHECK_EQ_INT(r.delivered, 1);
    CHECK(in_dir("inbox", "x.dat"));                     /* and still only the last component is used */
    c = config(0);
    c_file_opt(1, "a\0b.dat", 7, NULL, 0);
    CHECK_EQ_INT(run_cap(enf, &c, "name_nul", &r), 0);
    CHECK_EQ_INT(hit(&r, "name_has_control_octets"), 1); CHECK_EQ_INT(r.delivered, 0);
    c_file_opt(1, "sub/ok.dat", 10, NULL, 0);            /* a relative path below the inbox is not an attack */
    CHECK_EQ_INT(run_cap(enf, &c, "name_rel", &r), 0);
    CHECK_EQ_INT(r.nrules, 0); CHECK_EQ_INT(r.delivered, 1);
}

/* CVE-2026-67973 (NASA cFS issue 1075): the final PDU of a finished transfer sent again and again */
TEST(test_final_pdu_replayed_after_the_end) {
    cgate_result r;
    cgate_config c = config(0);
    const char *pkg = package_copy("enforce", 1, 1, 1, 0);
    c_file(1, "f.dat", A100, 300, 0);
    for (int i = 0; i < 3; i++) c_eof(0, 1, 0, cf_modular(A100, 300), 300);      /* a few repeats are ordinary */
    CHECK_EQ_INT(run_cap(pkg, &c, "replay3", &r), 0);
    CHECK_EQ_INT(r.nrules, 0); CHECK_EQ_INT(r.delivered, 1);
    c_file(1, "f.dat", A100, 300, 0);
    for (int i = 0; i < 8; i++) c_eof(0, 1, 0, cf_modular(A100, 300), 300);
    CHECK_EQ_INT(run_cap(pkg, &c, "replay8", &r), 0);
    CHECK_EQ_INT(hit(&r, "pdu_replayed_after_end"), 5);                          /* the 4th to the 8th */
    CHECK_EQ_INT(r.delivered, 1);                        /* the file was complete and delivered before */
    c.max_repeats = 10;
    c_file(1, "f.dat", A100, 300, 0);
    for (int i = 0; i < 8; i++) c_eof(0, 1, 0, cf_modular(A100, 300), 300);
    CHECK_EQ_INT(run_cap(pkg, &c, "replay8_of_10", &r), 0);
    CHECK_EQ_INT(r.nrules, 0);
    /* the Metadata of an ended transfer replayed: a receiver that has forgotten the
       transaction opens a new one for each */
    c = config(0);
    c_file(1, "f.dat", A100, 300, 0);
    for (int i = 0; i < 3; i++) c_meta(0, 1, 300, 0, "f.dat");
    CHECK_EQ_INT(run_cap(pkg, &c, "meta_replay3", &r), 0);
    CHECK_EQ_INT(r.nrules, 0); CHECK_EQ_INT(r.delivered, 1);
    c_file(1, "f.dat", A100, 300, 0);
    for (int i = 0; i < 10; i++) c_meta(0, 1, 300, 0, "f.dat");
    CHECK_EQ_INT(run_cap(pkg, &c, "meta_replay10", &r), 0);
    CHECK_EQ_INT(hit(&r, "pdu_replayed_after_end"), 7);                          /* the 4th to the 10th */
    c_file(1, "f.dat", A100, 300, 0);                     /* Metadata and EOF share one count */
    for (int i = 0; i < 2; i++) { c_meta(0, 1, 300, 0, "f.dat"); c_eof(0, 1, 0, cf_modular(A100, 300), 300); }
    CHECK_EQ_INT(run_cap(pkg, &c, "meta_eof_replay", &r), 0);
    CHECK_EQ_INT(hit(&r, "pdu_replayed_after_end"), 1);
}

/* NASA CF issue 537: a receiver that keeps only the first four options acts on another set
 * than the one the gate saw */
TEST(test_more_options_than_a_receiver_keeps) {
    cgate_result r;
    cgate_config c = config(0);
    const char *enf = package_copy("enforce", 1, 1, 1, 0);
    uint8_t opt[64];
    size_t n = 0;
    for (int i = 0; i < 5; i++) { opt[n++] = 0x02; opt[n++] = 2; opt[n++] = 'm'; opt[n++] = (uint8_t)('0' + i); }
    c_file_opt(1, "f.dat", 5, opt, 16);                  /* four messages to the user */
    CHECK_EQ_INT(run_cap(enf, &c, "opt4", &r), 0);
    CHECK_EQ_INT(r.nrules, 0); CHECK_EQ_INT(r.delivered, 1);
    c_file_opt(1, "f.dat", 5, opt, 20);                  /* five */
    CHECK_EQ_INT(run_cap(enf, &c, "opt5", &r), 0);
    CHECK_EQ_INT(hit(&r, "too_many_options"), 1); CHECK_EQ_INT(r.delivered, 0);
    c.max_options = 8;                                   /* a receiver that keeps more */
    c_file_opt(1, "f.dat", 5, opt, 20);
    CHECK_EQ_INT(run_cap(enf, &c, "opt5_of_8", &r), 0);
    CHECK_EQ_INT(r.nrules, 0); CHECK_EQ_INT(r.delivered, 1);
}

/* a policy value the gate cannot use is refused when the config is read, not read as the default */
static int load(const char *policy, cgate_config *c) {
    char p[] = "build/tmp/cfdpout/policy.json", j[512];
    plat_mkdir_p("build/tmp/cfdpout");
    int k = snprintf(j, sizeof j, "{\"protocol\": \"cfdp\", \"policy\": {%s}}", policy);
    plat_write(p, j, (size_t)k);
    return cgate_config_load(p, c, why, sizeof why);
}

TEST(test_policy_values_are_checked) {
    cgate_config c;
    CHECK_EQ_INT(cgate_config_load("config/gate-cfdp.json", &c, why, sizeof why), 0);
    CHECK_EQ_INT(c.max_options, 4);
    CHECK_EQ_INT(load("\"class1_only\": 1, \"max_repeats\": 0, \"max_options\": 0", &c), 0);
    CHECK_EQ_INT(c.class1_only, 1); CHECK_EQ_INT(c.max_repeats, 0); CHECK_EQ_INT(c.max_options, 0);
    CHECK_EQ_INT(load("\"class1_only\": true", &c), -1);
    CHECK(strstr(why, "class1_only") != NULL);
    CHECK_EQ_INT(load("\"allow_absolute_destination\": 2", &c), -1);
    CHECK_EQ_INT(load("\"allow_fault_override\": \"1\"", &c), -1);
    CHECK_EQ_INT(load("\"max_repeats\": -1", &c), -1);
    CHECK(strstr(why, "max_repeats") != NULL);
    CHECK_EQ_INT(load("\"max_options\": 1.5", &c), -1);
    CHECK_EQ_INT(load("\"expect_src\": -1, \"require_checksum\": -1", &c), 0);   /* -1 = not set */
    CHECK_EQ_INT(load("\"expect_src\": -2", &c), -1);
}

/* options of a Metadata PDU that act on the receiver (5.4.1, 5.4.4, 6.1) */
TEST(test_options_that_act_on_the_receiver) {
    cgate_result r;
    cgate_config c = config(0);
    const char *enf = package_copy("enforce", 1, 1, 1, 0);
    const uint8_t del[] = {0x00, 7, 0x10, 5, 'o', 'l', 'd', '.', 'x'};           /* filestore request: delete "old.x" */
    const uint8_t ign[] = {0x04, 1, (5 << 4) | 3};                               /* file checksum failure -> ignore */
    const uint8_t prx[] = {0x02, 6, 'c', 'f', 'd', 'p', 0x00, 0x01};             /* reserved message: proxy put request */
    const uint8_t usr[] = {0x02, 5, 'h', 'e', 'l', 'l', 'o', 0x05, 2, 0xAB, 0xCD};   /* a user's message and a flow label */
    c_file_opt(1, "f.dat", 5, del, sizeof del);
    CHECK_EQ_INT(run_cap(enf, &c, "opt_del", &r), 0);
    CHECK_EQ_INT(hit(&r, "filestore_request_present"), 1); CHECK_EQ_INT(r.delivered, 0);
    c_file_opt(1, "f.dat", 5, ign, sizeof ign);
    CHECK_EQ_INT(run_cap(enf, &c, "opt_ign", &r), 0);
    CHECK_EQ_INT(hit(&r, "fault_handler_override"), 1); CHECK_EQ_INT(r.delivered, 0);
    c_file_opt(1, "f.dat", 5, prx, sizeof prx);
    CHECK_EQ_INT(run_cap(enf, &c, "opt_prx", &r), 0);
    CHECK_EQ_INT(hit(&r, "proxy_operation_requested"), 1); CHECK_EQ_INT(r.delivered, 0);
    c_file_opt(1, "f.dat", 5, usr, sizeof usr);
    CHECK_EQ_INT(run_cap(enf, &c, "opt_usr", &r), 0);
    CHECK_EQ_INT(r.nrules, 0); CHECK_EQ_INT(r.delivered, 1);
    c.allow_filestore_requests = c.allow_fault_override = c.allow_proxy_operations = 1;   /* a link set up to use them */
    c_file_opt(1, "f.dat", 5, del, sizeof del);
    CHECK_EQ_INT(run_cap(enf, &c, "opt_del_ok", &r), 0);
    CHECK_EQ_INT(r.nrules, 0); CHECK_EQ_INT(r.delivered, 1);
    c_file_opt(1, "f.dat", 5, ign, sizeof ign);
    CHECK_EQ_INT(run_cap(enf, &c, "opt_ign_ok", &r), 0);
    CHECK_EQ_INT(r.nrules, 0);
}

/* NASA CF issue 537: options that do not fit, or that the PDU must not carry */
TEST(test_malformed_and_misplaced_options) {
    cgate_result r;
    cgate_config c = config(0);
    const char *enf = package_copy("enforce", 1, 1, 1, 0);
    const uint8_t over[] = {0x05, 9, 0xAA};
    const uint8_t eid[] = {0x06, 2, 0x00, 0x15};
    c_file_opt(1, "f.dat", 5, over, sizeof over);
    CHECK_EQ_INT(run_cap(enf, &c, "opt_over", &r), 0);
    CHECK_EQ_INT(hit(&r, "options_malformed"), 1); CHECK_EQ_INT(r.delivered, 0);
    c_file_opt(1, "f.dat", 5, eid, sizeof eid);          /* a fault location in a Metadata PDU */
    CHECK_EQ_INT(run_cap(enf, &c, "opt_eid", &r), 0);
    CHECK_EQ_INT(hit(&r, "option_not_allowed"), 1); CHECK_EQ_INT(r.delivered, 0);
}

/* the combination: the sender first switches a fault handler to "ignore", then two versions
 * of the same octets arrive */
TEST(test_faults_silenced_then_conflicting_data) {
    cgate_result r;
    cgate_config c = config(0);
    const uint8_t ign[] = {0x04, 1, (5 << 4) | 3};
    c_meta_opt(1, 300, "f.dat", 5, ign, sizeof ign);
    c_seg(0, 1, 100, B100 + 100, 100);                   /* the forged version of the second segment, first */
    for (int o = 0; o < 300; o += 100) c_seg(0, 1, (uint64_t)o, A100 + o, 100);
    c_eof(0, 1, 0, cf_modular(A100, 300), 300);
    CHECK_EQ_INT(run_cap(package_copy("measure", 0, 0, 0, 0), &c, "silenced", &r), 0);
    CHECK_EQ_INT(hit(&r, "fault_handler_override"), 1);
    CHECK_EQ_INT(hit(&r, "repeated_data_differs"), 1);
    CHECK_EQ_INT(hit(&r, "faults_silenced_then_data_conflict"), 1);
    c_file(1, "f.dat", A100, 300, 0);                    /* without the override the combination does not fire */
    c_seg(0, 2, 100, B100 + 100, 100);
    c_file(2, "g.dat", A100, 300, 0);
    CHECK_EQ_INT(run_cap(package_copy("measure", 0, 0, 0, 0), &c, "not_silenced", &r), 0);
    CHECK_EQ_INT(hit(&r, "repeated_data_differs"), 1);
    CHECK_EQ_INT(hit(&r, "faults_silenced_then_data_conflict"), 0);
}

/* 4.6.1.2.2: the header of a transaction does not change on the way */
TEST(test_header_that_changes_inside_a_transfer) {
    cgate_result r;
    cgate_config c = config(0);
    c_meta(0, 1, 300, 0, "f.dat");
    c_seg(0, 1, 0, A100, 100);
    HX = 0x04;                                           /* one segment claims acknowledged mode */
    c_seg(0, 1, 100, A100 + 100, 100);
    HX = 0;
    c_seg(0, 1, 200, A100 + 200, 100);
    c_eof(0, 1, 0, cf_modular(A100, 300), 300);
    CHECK_EQ_INT(run_cap(package_copy("enforce", 1, 1, 1, 0), &c, "hdr", &r), 0);
    CHECK_EQ_INT(hit(&r, "header_changed"), 1); CHECK_EQ_INT(r.delivered, 0);
}

/* a one-way Class 1 downlink carries no acknowledged-mode traffic */
TEST(test_class_1_only_link) {
    cgate_result r;
    cgate_config c = config(0);
    const char *pkg = package_copy("measure", 0, 0, 0, 0);
    uint8_t nak[17] = {8}, ack[3] = {6, 4 << 4, 1};
    be_put(nak, 1, 4, 0); be_put(nak, 5, 4, 300); be_put(nak, 9, 4, 100); be_put(nak, 13, 4, 200);
    c_file(1, "f.dat", A100, 300, 0);
    HX = 0x08 | 0x04;                                    /* toward the file sender, acknowledged mode */
    put_pdu(0, 0, 1, nak, sizeof nak);
    put_pdu(0, 0, 1, ack, sizeof ack);
    HX = 0;
    CHECK_EQ_INT(run_cap(pkg, &c, "class2_any", &r), 0);
    CHECK_EQ_INT(r.nrules, 0);                           /* not set: any class passes */
    c.class1_only = 1;
    c_file(1, "f.dat", A100, 300, 0);
    HX = 0x08 | 0x04;
    put_pdu(0, 0, 1, nak, sizeof nak);
    put_pdu(0, 0, 1, ack, sizeof ack);
    HX = 0;
    CHECK_EQ_INT(run_cap(pkg, &c, "class1_only", &r), 0);
    CHECK_EQ_INT(hit(&r, "not_class1"), 2);
    c.class1_only = 0;
    be_put(nak, 9, 4, 200); be_put(nak, 13, 4, 100);     /* a segment request that runs backwards */
    c_file(1, "f.dat", A100, 300, 0);
    HX = 0x08 | 0x04;
    put_pdu(0, 0, 1, nak, sizeof nak);
    HX = 0;
    CHECK_EQ_INT(run_cap(pkg, &c, "nak_bad", &r), 0);
    CHECK_EQ_INT(hit(&r, "nak_range_invalid"), 1);
}

/* F' pull request 6363: file data that arrives before the Metadata and lies beyond the size it then declares */
TEST(test_data_before_metadata_beyond_the_declared_size) {
    cgate_result r;
    cgate_config c = config(0);
    c_seg(0, 1, 4096, A100, 16);
    c_meta(0, 1, 16, 0, "f.dat");
    c_seg(0, 1, 0, A100, 16);
    c_eof(0, 1, 0, cf_modular(A100, 16), 16);
    CHECK_EQ_INT(run_cap(package_copy("enforce", 1, 1, 1, 0), &c, "early", &r), 0);
    CHECK_EQ_INT(hit(&r, "data_beyond_metadata"), 1); CHECK_EQ_INT(r.delivered, 0);
    c_seg(0, 1, 8, A100 + 8, 8);                         /* data before the Metadata, inside the size: legal */
    c_meta(0, 1, 16, 0, "f.dat");
    c_seg(0, 1, 0, A100, 8);
    c_eof(0, 1, 0, cf_modular(A100, 16), 16);
    CHECK_EQ_INT(run_cap(package_copy("enforce", 1, 1, 1, 0), &c, "early_inside", &r), 0);
    CHECK_EQ_INT(r.nrules, 0); CHECK_EQ_INT(r.delivered, 1);
}

/* inputs from public reports against other implementations: the gate names each and delivers nothing */
TEST(test_inputs_of_reported_weaknesses) {
    cgate_result r;
    cgate_config c = config(0);
    const char *enf = package_copy("enforce", 1, 1, 1, 0);
    uint8_t b[40];
    /* NASA CF issue 491: both name lengths say 255, three octets each are present */
    size_t at = 0;
    b[at++] = 7; b[at++] = 0; be_put(b, at, 4, 300); at += 4;
    b[at++] = 0xFF; memcpy(b + at, "abc", 3); at += 3;
    b[at++] = 0xFF; memcpy(b + at, "def", 3); at += 3;
    put_pdu(0, 0, 1, b, at);
    for (int o = 0; o < 300; o += 100) c_seg(0, 1, (uint64_t)o, A100 + o, 100);
    c_eof(0, 1, 0, cf_modular(A100, 300), 300);
    CHECK_EQ_INT(run_cap(enf, &c, "cf491", &r), 0);
    CHECK_EQ_INT(hit(&r, "body_malformed"), 1); CHECK_EQ_INT(r.delivered, 0);
    CHECK_EQ_INT(hit(&r, "checksum_type_unsupported"), 0);       /* nothing is said about fields that were not read */
    /* NASA CF issue 520: a 4-octet file, then file data at offset 0x7F000000 */
    c_meta(0, 1, 4, 0, "f.dat");
    c_seg(0, 1, 0, A100, 4);
    c_seg(0, 1, 0x7F000000u, A100, 12);
    c_eof(0, 1, 0, cf_modular(A100, 4), 4);
    CHECK_EQ_INT(run_cap(enf, &c, "cf520", &r), 0);
    CHECK(hit(&r, "offset_beyond_limit") >= 1); CHECK(hit(&r, "segment_beyond_file_size") >= 1); CHECK_EQ_INT(r.delivered, 0);
    /* F' issue 5583: an offset near 2^32 whose end wraps in 32-bit arithmetic */
    c_meta(0, 1, 300, 0, "f.dat");
    c_seg(0, 1, 0xFFFFFFF0u, A100, 100);
    for (int o = 0; o < 300; o += 100) c_seg(0, 1, (uint64_t)o, A100 + o, 100);
    c_eof(0, 1, 0, cf_modular(A100, 300), 300);
    CHECK_EQ_INT(run_cap(enf, &c, "fp_wrap32", &r), 0);
    CHECK(hit(&r, "offset_beyond_limit") >= 1); CHECK_EQ_INT(r.delivered, 0);
    /* F' issue 5583: a File Data PDU cut inside its offset field */
    c_meta(0, 1, 300, 0, "f.dat");
    b[0] = 0; b[1] = 0;
    put_pdu(1, 0, 1, b, 2);
    for (int o = 0; o < 300; o += 100) c_seg(0, 1, (uint64_t)o, A100 + o, 100);
    c_eof(0, 1, 0, cf_modular(A100, 300), 300);
    CHECK_EQ_INT(run_cap(enf, &c, "fp_cut", &r), 0);
    CHECK_EQ_INT(hit(&r, "body_malformed"), 1); CHECK_EQ_INT(r.delivered, 0);
    /* F' issue 5583: a file of no octets is legal */
    c_meta(0, 1, 0, 0, "empty.dat");
    c_eof(0, 1, 0, 0, 0);
    CHECK_EQ_INT(run_cap(enf, &c, "fp_empty", &r), 0);
    CHECK_EQ_INT(r.nrules, 0); CHECK_EQ_INT(r.delivered, 1);
}

/* ---- the gate one PDU at a time (cgate_open, cgate_pdu, cgate_tick, cgate_close) ---- */
static uint32_t be32(const uint8_t *b) { return (uint32_t)b[0] << 24 | (uint32_t)b[1] << 16 | (uint32_t)b[2] << 8 | b[3]; }

/* the records of a capture in memory, each through cgate_pdu, as a live feed hands them over */
static int feed(cgate *g, const uint8_t *cap, size_t n, double now) {
    for (size_t at = 0; at < n;) {
        if (n - at < 4 || be32(cap + at) > n - at - 4)
            return cgate_malformed_record(g, "the record's length does not fit the capture");
        size_t len = be32(cap + at);
        if (cgate_pdu(g, cap + at + 4, len, now)) return -1;
        at += 4 + len;
    }
    return 0;
}

static int run_split(const char *pkg, const char *cap, const cgate_config *c, const char *out, cgate_result *r) {
    static uint8_t capb[1 << 20];
    size_t n = 0;
    if (plat_read_file(cap, capb, sizeof capb, &n)) return -1;
    cgate *g = cgate_open(c, pkg, out, r, why, sizeof why);
    if (!g) { fprintf(stderr, "cgate_open %s: %s\n", cap, why); return -1; }
    int rc = feed(g, capb, n, 0) || cgate_close(g, cap) ? -1 : 0;
    if (rc) fprintf(stderr, "split %s: %s\n", cap, cgate_error(g));
    cgate_free(g);
    return rc;
}

TEST(test_split_equals_run) {
    const char *files[] = {"good", "forged_first", NULL};
    const char *pkg = package_copy("enforce", 1, 1, 1, 1);
    cgate_config c = config(1);
    static uint8_t v1[1 << 18], v2[1 << 18];
    for (int i = 0; files[i]; i++) {
        cgate_result a, b;
        char cap[256], oa[256], ob[256], p[400];
        snprintf(cap, sizeof cap, FIX "/%s.cfdp", files[i]);
        snprintf(oa, sizeof oa, "build/tmp/cfdpout/split/run/%s", files[i]);
        snprintf(ob, sizeof ob, "build/tmp/cfdpout/split/pdu/%s", files[i]);
        rm_tree(oa);
        rm_tree(ob);
        plat_mkdir_p(oa);
        plat_mkdir_p(ob);
        CHECK_EQ_INT(cgate_run(&c, pkg, cap, oa, &a, why, sizeof why), 0);
        CHECK_EQ_INT(run_split(pkg, cap, &c, ob, &b), 0);
        CHECK_EQ_INT(b.pdus, a.pdus); CHECK_EQ_INT(b.malformed, a.malformed); CHECK_EQ_INT(b.nfiles, a.nfiles);
        CHECK_EQ_INT(b.delivered, a.delivered); CHECK_EQ_INT(b.quarantined, a.quarantined); CHECK_EQ_INT(b.kept, a.kept);
        for (int k = 0; k < a.nfiles && k < b.nfiles; k++) CHECK_EQ_INT(b.files[k].decision, a.files[k].decision);
        CHECK_EQ_INT(b.nrules, a.nrules);
        for (int k = 0; k < a.nrules && k < b.nrules; k++) {
            CHECK_EQ_STR(b.rules[k], a.rules[k]);
            CHECK_EQ_INT(b.hits[k], a.hits[k]);
        }
        size_t na = 0, nb = 0;
        snprintf(p, sizeof p, "%s/gate/verdicts.jsonl", oa);
        CHECK_EQ_INT(plat_read_file(p, v1, sizeof v1, &na), 0);
        snprintf(p, sizeof p, "%s/gate/verdicts.jsonl", ob);
        CHECK_EQ_INT(plat_read_file(p, v2, sizeof v2, &nb), 0);
        CHECK(na > 0 && na == nb && !memcmp(v1, v2, na));
    }
}

/* a transfer that stops half way is closed once it has been quiet for idle_close_s, and
 * judged as a capture that ends there */
TEST(test_idle_close) {
    cgate_result r, whole;
    cgate_config c = config(0);
    const char *pkg = package_copy("enforce", 1, 1, 1, 0);
    c_meta(0, 1, 300, 0, "idle.dat");
    for (int o = 0; o < 150; o += 50) c_seg(0, 1, (uint64_t)o, A100 + o, 50);
    size_t n = capn;
    stamped("hand", "idle");
    cgate *g = cgate_open(&c, pkg, OUT, &r, why, sizeof why);
    CHECK(g != NULL);
    if (!g) { fprintf(stderr, "cgate_open: %s\n", why); capn = 0; return; }
    CHECK_EQ_INT(feed(g, CAP, n, 0), 0);
    CHECK_EQ_INT(cgate_tick(g, 5), 0);                   /* quiet for 5 s: still open */
    CHECK_EQ_INT(r.nfiles, 1); CHECK_EQ_INT(r.files[0].decision, CG_NONE); CHECK_EQ_INT(hit(&r, "file_incomplete"), 0);
    CHECK_EQ_INT(cgate_tick(g, 11), 0);                  /* 11 s: closed */
    CHECK(r.files[0].decision != CG_NONE && r.files[0].decision != CG_DELIVER);
    CHECK_EQ_INT(r.delivered, 0); CHECK_EQ_INT(hit(&r, "file_incomplete"), 1);
    CHECK_EQ_INT(cgate_tick(g, 30), 0);                  /* nothing left to close */
    CHECK_EQ_INT(cgate_close(g, "idle"), 0);
    CHECK_EQ_INT(hit(&r, "file_incomplete"), 1);
    cgate_free(g);
    CHECK_EQ_INT(run_cap(pkg, &c, "idle_whole", &whole), 0);    /* the same PDUs as a capture that ends there */
    CHECK_EQ_INT(r.files[0].decision, whole.files[0].decision);
    CHECK_EQ_INT(r.nrules, whole.nrules);
}

static cgate *hand_open(const char *tag, const cgate_config *c, cgate_result *r) {
    stamped("hand", tag);
    cgate *g = cgate_open(c, package_copy("enforce", 1, 1, 1, 0), OUT, r, why, sizeof why);
    if (!g) fprintf(stderr, "cgate_open %s: %s\n", tag, why);
    return g;
}

/* a PDU starts the quiet time again: PDUs at 0 and at 8, and a tick at 11 leaves the
 * transfer open; it closes 10 s after the last one */
TEST(t_idle_reset_by_a_pdu) {
    cgate_result r;
    cgate_config c = config(0);
    c_meta(0, 1, 300, 0, "reset.dat");
    size_t first = capn;
    c_seg(0, 1, 0, A100, 50);
    size_t n = capn;
    capn = 0;
    cgate *g = hand_open("idle_reset", &c, &r);
    CHECK(g != NULL);
    if (!g) return;
    CHECK_EQ_INT(feed(g, CAP, first, 0), 0);
    CHECK_EQ_INT(feed(g, CAP + first, n - first, 8), 0);
    CHECK_EQ_INT(cgate_tick(g, 11), 0);
    CHECK_EQ_INT(r.nfiles, 1); CHECK_EQ_INT(r.files[0].decision, CG_NONE); CHECK_EQ_INT(hit(&r, "file_incomplete"), 0);
    CHECK_EQ_INT(cgate_tick(g, 18.5), 0);
    CHECK(r.files[0].decision != CG_NONE && r.files[0].decision != CG_DELIVER);
    CHECK_EQ_INT(hit(&r, "file_incomplete"), 1);
    CHECK_EQ_INT(cgate_close(g, "idle_reset"), 0);
    cgate_free(g);
}

/* two transfers: the quiet one closes, the busy one stays open until the end */
TEST(t_idle_quiet_closes_busy_stays) {
    cgate_result r;
    cgate_config c = config(0);
    c_meta(0, 1, 300, 0, "quiet.dat");
    c_seg(0, 1, 0, A100, 50);
    c_meta(0, 2, 300, 0, "busy.dat");
    c_seg(0, 2, 0, A100, 50);
    size_t at8 = capn;
    c_seg(0, 2, 50, A100 + 50, 50);
    size_t n = capn;
    capn = 0;
    cgate *g = hand_open("idle_two", &c, &r);
    CHECK(g != NULL);
    if (!g) return;
    CHECK_EQ_INT(feed(g, CAP, at8, 0), 0);
    CHECK_EQ_INT(feed(g, CAP + at8, n - at8, 8), 0);
    CHECK_EQ_INT(cgate_tick(g, 11), 0);
    CHECK_EQ_INT(r.nfiles, 2);
    CHECK(r.files[0].decision != CG_NONE && r.files[0].decision != CG_DELIVER);   /* quiet since 0 */
    CHECK_EQ_INT(r.files[1].decision, CG_NONE);                                 /* a PDU at 8 */
    CHECK_EQ_INT(hit(&r, "file_incomplete"), 1);
    CHECK_EQ_INT(cgate_close(g, "idle_two"), 0);
    CHECK(r.files[1].decision != CG_NONE && r.files[1].decision != CG_DELIVER);
    CHECK_EQ_INT(hit(&r, "file_incomplete"), 2);
    cgate_free(g);
}

static int summary_has(const char *needle) {
    char p[400];
    size_t n = 0;
    snprintf(p, sizeof p, "%s/gate/summary.json", OUT);
    if (plat_read_file(p, buf, sizeof buf - 1, &n)) return 0;
    buf[n] = 0;
    return strstr((char *)buf, needle) != NULL;
}

/* gate/summary.json can be written at any time (a live gate, after each decision): each
 * write replaces the one before */
TEST(t_summary_rewritten) {
    cgate_result r;
    cgate_config c = config(0);
    cgate *g = hand_open("summary", &c, &r);
    CHECK(g != NULL);
    if (!g) return;
    CHECK_EQ_INT(cgate_summary(g, "udp:first"), 0);
    CHECK(summary_has("\"capture\":\"udp:first\""));
    c_file(1, "s.dat", A100, 300, 0);
    CHECK_EQ_INT(feed(g, CAP, capn, 0), 0);
    capn = 0;
    CHECK_EQ_INT(r.delivered, 1);
    CHECK_EQ_INT(cgate_summary(g, "udp:second"), 0);
    CHECK(summary_has("\"capture\":\"udp:second\"") && !summary_has("udp:first") && summary_has("\"delivered\":1"));
    CHECK(strchr((char *)buf, '\n') == (char *)buf + strlen((char *)buf) - 1);   /* one line */
    CHECK_EQ_INT(cgate_close(g, "udp:end"), 0);
    CHECK(summary_has("\"capture\":\"udp:end\"") && !summary_has("udp:second"));
    cgate_free(g);
}

/* after cgate_close the gate takes nothing more and writes nothing more */
TEST(t_closed_gate_refuses) {
    cgate_result r;
    cgate_config c = config(0);
    cgate *g = hand_open("closed", &c, &r);
    CHECK(g != NULL);
    if (!g) return;
    CHECK_EQ_INT(cgate_close(g, "first"), 0);
    CHECK(summary_has("\"capture\":\"first\""));
    uint8_t three[3] = {0x20, 0, 1};
    CHECK_EQ_INT(cgate_close(g, "second"), -1);
    CHECK(strstr(cgate_error(g), "closed") != NULL);
    CHECK_EQ_INT(cgate_pdu(g, three, 3, 1), -1);
    CHECK_EQ_INT(cgate_malformed_record(g, "x"), -1);
    CHECK_EQ_INT(cgate_tick(g, 100), -1);
    CHECK_EQ_INT(cgate_summary(g, "third"), -1);
    CHECK(summary_has("\"capture\":\"first\"") && !summary_has("\"capture\":\"second\"") && !summary_has("third"));
    CHECK_EQ_INT(r.pdus, 0);
    cgate_free(g);
}

/* ---- hold, then forward (cgate_set_sink) ---- */
static uint8_t FWD[1 << 21];          /* what the sink was given, as a capture */
static size_t fwdn;
static int nfwd, fed, fwd_at[4096];   /* fed: records given to the gate so far; fwd_at: fed when each came out */

static void sink(void *ctx, const uint8_t *pdu, size_t n) {
    (void)ctx;
    if (nfwd < 4096) fwd_at[nfwd] = fed;
    nfwd++;
    if (fwdn + 4 + n > sizeof FWD) return;
    be_put(FWD, fwdn, 4, n);
    memcpy(FWD + fwdn + 4, pdu, n);
    fwdn += 4 + n;
}

/* a fixture capture into CAP; its length */
static size_t load_cap(const char *file) {
    char p[256];
    size_t n = 0;
    snprintf(p, sizeof p, FIX "/%s.cfdp", file);
    if (plat_read_file(p, CAP, sizeof CAP, &n)) fprintf(stderr, "cannot read %s\n", p);
    capn = 0;
    return n;
}

/* the records of `cap` one at a time through a gate with a sink that holds `hold` octets */
/* a gate with the recording sink, writing to a fresh OUT; NULL when it cannot be set up */
static cgate *sink_open(const char *pkg, const cgate_config *c, size_t hold, const char *tag, cgate_result *r) {
    fwdn = 0;
    nfwd = fed = 0;
    stamped("hold", tag);
    cgate *g = cgate_open(c, pkg, OUT, r, why, sizeof why);
    if (!g) { fprintf(stderr, "cgate_open %s: %s\n", tag, why); return NULL; }
    if (cgate_set_sink(g, sink, NULL, hold)) { fprintf(stderr, "cgate_set_sink %s: %s\n", tag, cgate_error(g)); cgate_free(g); return NULL; }
    return g;
}

/* the records of `cap` one at a time, each received at `now` */
static int sink_feed(cgate *g, const uint8_t *cap, size_t n, double now) {
    for (size_t at = 0; at + 4 <= n;) {
        size_t len = be32(cap + at);
        fed++;
        if (cgate_pdu(g, cap + at + 4, len, now)) { fprintf(stderr, "cgate_pdu: %s\n", cgate_error(g)); return -1; }
        at += 4 + len;
    }
    return 0;
}

/* the records of `cap` one at a time through a gate with a sink that holds `hold` octets */
static int run_sink(const char *pkg, const cgate_config *c, size_t hold, const uint8_t *cap, size_t n, const char *tag,
                    cgate_result *r) {
    cgate *g = sink_open(pkg, c, hold, tag, r);
    int rc = !g || sink_feed(g, cap, n, 0) || cgate_close(g, tag) ? -1 : 0;
    if (rc && g) fprintf(stderr, "run_sink %s: %s\n", tag, cgate_error(g));
    cgate_free(g);
    capn = 0;
    return rc;
}

/* the record numbers (from 1) of `cap`: how many, the last EOF, and how many of transfer `seq` */
static int records_of(const uint8_t *cap, size_t n, int *eof_at, uint64_t seq, int *of_seq) {
    int k = 0;
    *eof_at = *of_seq = 0;
    for (size_t at = 0; at + 4 <= n; at += 4 + be32(cap + at)) {
        cf_pdu p;
        k++;
        if (cf_decode(cap + at + 4, be32(cap + at), &p) != 0) continue;
        if (p.type == 0 && p.directive == CF_EOF) *eof_at = k;
        if (p.seq == seq) (*of_seq)++;
    }
    return k;
}

/* the sequence number of every record the sink was given is `seq` */
static int forwarded_all_of(uint64_t seq) {
    for (size_t at = 0; at + 4 <= fwdn; at += 4 + be32(FWD + at)) {
        cf_pdu p;
        if (cf_decode(FWD + at + 4, be32(FWD + at), &p) != 0 || p.seq != seq) return 0;
    }
    return 1;
}

/* every PDU the sink was given came out while record `k` was judged */
static int all_forwarded_at(int k) {
    for (int i = 0; i < nfwd && i < 4096; i++)
        if (fwd_at[i] != k) { fprintf(stderr, "PDU %d forwarded at record %d, not %d\n", i, fwd_at[i], k); return 0; }
    return 1;
}

TEST(t_hold_delivers_in_order) {
    cgate_result r;
    cgate_config c = config(0);
    size_t n = load_cap("good");
    int eof_at, of_seq, k = records_of(CAP, n, &eof_at, 0, &of_seq);
    CHECK_EQ_INT(run_sink(package_copy("enforce", 1, 1, 1, 0), &c, c.hold_bytes, CAP, n, "in_order", &r), 0);
    CHECK_EQ_INT(r.delivered, 1);
    CHECK_EQ_INT(nfwd, k); CHECK_EQ_INT(r.forwarded_pdus, k); CHECK_EQ_INT(r.held_pdus, k); CHECK_EQ_INT(r.hold_overflows, 0);
    CHECK(eof_at > 0);
    CHECK(all_forwarded_at(eof_at));                       /* none before the EOF's T2 */
    CHECK(fwdn == n && !memcmp(FWD, CAP, n));               /* every PDU, as it came, in arrival order */
}

TEST(t_hold_drops_kept_back) {
    cgate_result r;
    cgate_config c = config(0);
    size_t n = load_cap("forged_first");
    CHECK_EQ_INT(run_sink(package_copy("t1enf", 0, 1, 0, 0), &c, c.hold_bytes, CAP, n, "kept_back", &r), 0);
    CHECK_EQ_INT(r.quarantined, 1); CHECK_EQ_INT(r.delivered, 0);
    CHECK(r.held_pdus > 0);
    CHECK_EQ_INT(nfwd, 0); CHECK_EQ_INT(r.forwarded_pdus, 0);
}

TEST(t_measure_forwards_after_t2) {
    cgate_result r;
    cgate_config c = config(0);
    size_t n = load_cap("forged_first");
    int eof_at, of_seq, k = records_of(CAP, n, &eof_at, 0, &of_seq);
    CHECK_EQ_INT(run_sink(package_copy("measure", 0, 0, 0, 0), &c, c.hold_bytes, CAP, n, "measure", &r), 0);
    CHECK_EQ_INT(r.delivered, 1);
    CHECK_EQ_INT(nfwd, k); CHECK_EQ_INT(r.forwarded_pdus, k);
    CHECK(all_forwarded_at(eof_at));                       /* none before the decision, which came with the EOF */
    CHECK(fwdn == n && !memcmp(FWD, CAP, n));
}

/* a PDU whose CRC fails: an EOF of transfer `seq` with the CRC flag and a wrong CRC */
static void c_bad_crc(uint64_t seq) {
    size_t at = capn;
    c_eof(0, seq, 0, 0, 0);
    uint8_t *p = CAP + at + 4;
    size_t dl = (((size_t)p[1] << 8) | p[2]) + 2;
    p[0] |= 0x02;
    be_put(p, 1, 2, dl);
    be_put(p, 12 + dl - 2, 2, cf_crc16(p, 12 + dl - 2) ^ 1u);
    be_put(CAP, at, 4, 12 + dl);
    capn += 2;
}

TEST(t_malformed_modes) {
    for (int e = 0; e < 2; e++) {
        cgate_result r;
        cgate_config c = config(0);
        static uint8_t mal[64];
        size_t mn;
        put32(CAP, 3); CAP[4] = 0x20; CAP[5] = 0; CAP[6] = 1;  /* 3 octets: shorter than a header */
        capn = 7;
        c_bad_crc(7);
        mn = capn;
        memcpy(mal, CAP, mn);
        c_file(1, "m.dat", A100, 300, 0);
        size_t n = capn;
        const char *pkg = package_copy(e ? "enforce" : "measure", e, e, e, 0);
        CHECK_EQ_INT(run_sink(pkg, &c, c.hold_bytes, CAP, n, e ? "mal_e" : "mal_m", &r), 0);
        CHECK_EQ_INT(r.malformed, 2); CHECK_EQ_INT(r.delivered, 1);
        if (e) {                                         /* enforce: the malformed records are dropped */
            CHECK_EQ_INT(nfwd, 5);
            CHECK(fwdn == n - mn && !memcmp(FWD, CAP + mn, fwdn));
        } else {                                         /* measure: each forwarded at once, before any later PDU */
            CHECK_EQ_INT(nfwd, 7);
            CHECK_EQ_INT(fwd_at[0], 1); CHECK_EQ_INT(fwd_at[1], 2); CHECK_EQ_INT(fwd_at[2], 7);
            CHECK(fwdn == n && !memcmp(FWD, mal, mn) && !memcmp(FWD + mn, CAP + mn, n - mn));
        }
    }
}

TEST(t_no_slot_not_forwarded) {
    cgate_result r;
    cgate_config c = config(0);
    c.max_xfers = 1;
    size_t n = load_cap("good_two_transfers");
    cf_pdu first;
    CHECK_EQ_INT(cf_decode(CAP + 4, be32(CAP), &first), 0);
    int eof_at, of_first;
    records_of(CAP, n, &eof_at, first.seq, &of_first);
    CHECK_EQ_INT(run_sink(package_copy("enforce", 1, 1, 1, 0), &c, c.hold_bytes, CAP, n, "no_slot", &r), 0);
    CHECK_EQ_INT(r.refused, 1); CHECK_EQ_INT(r.delivered, 1);
    CHECK_EQ_INT(nfwd, of_first);                        /* the first transfer, and nothing of the second */
    CHECK(forwarded_all_of(first.seq));
    char p[400];
    size_t sn = 0;
    snprintf(p, sizeof p, "%s/gate/summary.json", OUT);
    CHECK_EQ_INT(plat_read_file(p, buf, sizeof buf - 1, &sn), 0);
    buf[sn] = 0;
    CHECK(strstr((char *)buf, "\"transfers_refused\":1") != NULL);
    CHECK(strstr((char *)buf, "\"hold_overflows\":0") != NULL);
    /* measure: the refused transfer's PDUs are checked at T0 only and pass at once */
    n = load_cap("good_two_transfers");
    int k = records_of(CAP, n, &eof_at, first.seq, &of_first);
    CHECK_EQ_INT(run_sink(package_copy("measure", 0, 0, 0, 0), &c, c.hold_bytes, CAP, n, "no_slot_m", &r), 0);
    CHECK_EQ_INT(r.refused, 1); CHECK_EQ_INT(r.delivered, 1);
    CHECK_EQ_INT(nfwd, k);
}

TEST(t_hold_overflow) {
    cgate_result r;
    cgate_config c = config(0);
    static uint8_t big[100000];
    for (size_t i = 0; i < sizeof big; i++) big[i] = (uint8_t)(i * 7 + 3);
    c_file(1, "big.dat", big, sizeof big, 0);
    c_file(2, "next.dat", A100, 300, 0);                 /* the next transfer is held and forwarded as usual */
    size_t n = capn;
    CHECK_EQ_INT(run_sink(package_copy("enforce", 1, 1, 1, 0), &c, 4096, CAP, n, "overflow", &r), 0);
    CHECK_EQ_INT(r.hold_overflows, 1);
    CHECK(hit(&r, "transfer_not_held") >= 1);
    CHECK_EQ_INT(r.nfiles, 2);
    CHECK(r.files[0].decision != CG_DELIVER);
    CHECK_EQ_INT(r.files[1].decision, CG_DELIVER);
    CHECK_EQ_INT(nfwd, 5); CHECK_EQ_INT(r.forwarded_pdus, 5);
    CHECK(forwarded_all_of(2));                          /* nothing of the transfer that overflowed */
    CHECK_EQ_INT(cgate_exit_code(&r), 1);
    char p[400];
    size_t sn = 0;
    snprintf(p, sizeof p, "%s/gate/summary.json", OUT);
    CHECK_EQ_INT(plat_read_file(p, buf, sizeof buf - 1, &sn), 0);
    buf[sn] = 0;
    CHECK(strstr((char *)buf, "\"hold_overflows\":1") != NULL && strstr((char *)buf, "\"forwarded_pdus\":5") != NULL);
}

/* ---- fix round 1: directives of an open transfer, PDUs after a decision, and the ends ---- */
static uint8_t FIXB[1 << 20];

/* fixture `file` into CAP with extra PDUs of its transfer: `at` records copied, then a
 * Prompt (`prompt`) and an ACK of the EOF (`ack`), then the rest; `repeat`: its Metadata and
 * EOF again and an ACK after the end. The number of records. */
static int build(const char *file, int at, int prompt, int ack, int repeat) {
    char p[256];
    size_t n = 0, meta = 0, eof = 0;
    snprintf(p, sizeof p, FIX "/%s.cfdp", file);
    if (plat_read_file(p, FIXB, sizeof FIXB, &n)) { fprintf(stderr, "cannot read %s\n", p); return 0; }
    cf_pdu d;
    capn = 0;
    int k = 0;
    uint64_t seq = 0;
    for (size_t o = 0; o + 4 <= n; o += 4 + be32(FIXB + o)) {
        size_t len = be32(FIXB + o);
        if (cf_decode(FIXB + o + 4, len, &d) == 0) {
            seq = d.seq;
            if (d.type == 0 && d.directive == CF_META && !meta) meta = o + 1;
            if (d.type == 0 && d.directive == CF_EOF) eof = o + 1;
        }
        memcpy(CAP + capn, FIXB + o, 4 + len);
        capn += 4 + len;
        if (++k == at) {
            static const uint8_t PR[] = {CF_PROMPT, 0x00}, AK[] = {CF_ACK, CF_EOF << 4, 0x00};
            if (prompt) { put_pdu(0, 0, seq, PR, sizeof PR); k++; }
            if (ack) { put_pdu(0, 0, seq, AK, sizeof AK); k++; }
        }
    }
    if (repeat && meta && eof) {
        static const uint8_t AK[] = {CF_ACK, CF_EOF << 4, 0x00};
        size_t m = meta - 1, e = eof - 1;
        memcpy(CAP + capn, FIXB + m, 4 + be32(FIXB + m)); capn += 4 + be32(FIXB + m);
        memcpy(CAP + capn, FIXB + e, 4 + be32(FIXB + e)); capn += 4 + be32(FIXB + e);
        put_pdu(0, 0, seq, AK, sizeof AK);
        k += 3;
    }
    return k;
}

TEST(t_directive_held_with_transfer) {
    cgate_result r;
    cgate_config c = config(0);
    build("forged_first", 5, 1, 1, 0);                   /* kept back by T1: the Prompt and the ACK too */
    size_t n = capn;
    CHECK_EQ_INT(run_sink(package_copy("t1enf", 0, 1, 0, 0), &c, c.hold_bytes, CAP, n, "dir_kept", &r), 0);
    CHECK_EQ_INT(r.quarantined, 1);
    CHECK_EQ_INT(nfwd, 0); CHECK_EQ_INT(r.forwarded_pdus, 0);
    int k = build("good", 5, 1, 0, 0);                   /* delivered: the Prompt goes with it, in its place */
    n = capn;
    int eof_at, of_seq;
    records_of(CAP, n, &eof_at, 0, &of_seq);
    CHECK_EQ_INT(run_sink(package_copy("enforce", 1, 1, 1, 0), &c, c.hold_bytes, CAP, n, "dir_legal", &r), 0);
    for (int i = 0; i < r.nrules; i++) fprintf(stderr, "dir_legal: %s fired %lld\n", r.rules[i], (long long)r.hits[i]);
    CHECK_EQ_INT(r.nrules, 0); CHECK_EQ_INT(r.delivered, 1);
    CHECK_EQ_INT(nfwd, k);
    CHECK(all_forwarded_at(eof_at));
    CHECK(fwdn == n && !memcmp(FWD, CAP, n));
}

TEST(t_late_after_quarantine) {
    cgate_result r;
    cgate_config c = config(0);
    build("forged_first", 0, 0, 0, 1);                   /* quarantined, then its Metadata, EOF and an ACK again */
    size_t n = capn;
    CHECK_EQ_INT(run_sink(package_copy("t1enf", 0, 1, 0, 0), &c, c.hold_bytes, CAP, n, "late_kept", &r), 0);
    CHECK_EQ_INT(r.quarantined, 1);
    CHECK_EQ_INT(nfwd, 0);
    int k = build("good", 0, 0, 0, 1);                   /* delivered: the same three pass, each at once */
    n = capn;
    CHECK_EQ_INT(run_sink(package_copy("enforce", 1, 1, 1, 0), &c, c.hold_bytes, CAP, n, "late_legal", &r), 0);
    for (int i = 0; i < r.nrules; i++) fprintf(stderr, "late_legal: %s fired %lld\n", r.rules[i], (long long)r.hits[i]);
    CHECK_EQ_INT(r.nrules, 0); CHECK_EQ_INT(r.delivered, 1);
    CHECK_EQ_INT(nfwd, k);
    CHECK(nfwd >= 3 && fwd_at[nfwd - 3] == k - 2 && fwd_at[nfwd - 2] == k - 1 && fwd_at[nfwd - 1] == k);
    CHECK(fwdn == n && !memcmp(FWD, CAP, n));
}

/* a transfer closed for being quiet, or open at the end of the input, is never handed on */
TEST(t_sink_idle_and_end_forward_nothing) {
    cgate_result r;
    cgate_config c = config(0);
    const char *pkg = package_copy("measure", 0, 0, 0, 0);
    c_meta(0, 1, 300, 0, "idle.dat");
    for (int o = 0; o < 150; o += 50) c_seg(0, 1, (uint64_t)o, A100 + o, 50);
    size_t n = capn;
    cgate *g = sink_open(pkg, &c, c.hold_bytes, "idle", &r);
    CHECK(g != NULL);
    if (g) {
        CHECK_EQ_INT(sink_feed(g, CAP, n, 0), 0);
        CHECK_EQ_INT(cgate_tick(g, 11), 0);
        CHECK(r.files[0].decision != CG_NONE && r.files[0].decision != CG_DELIVER);
        CHECK_EQ_INT(cgate_close(g, "idle"), 0);
        cgate_free(g);
    }
    CHECK(r.held_pdus > 0); CHECK_EQ_INT(nfwd, 0);
    CHECK_EQ_INT(run_sink(pkg, &c, c.hold_bytes, CAP, n, "end_open", &r), 0);    /* open at the end */
    CHECK_EQ_INT(r.nfiles, 1); CHECK(r.files[0].decision != CG_DELIVER);
    CHECK(r.held_pdus > 0); CHECK_EQ_INT(nfwd, 0);
}

/* a delivery whose file cannot be written hands nothing on */
TEST(t_sink_write_error_forwards_nothing) {
    cgate_result r;
    cgate_config c = config(0);
    c_file(1, "w.dat", A100, 300, 0);
    size_t n = capn;
    cgate *g = sink_open(package_copy("enforce", 1, 1, 1, 0), &c, c.hold_bytes, "write_err", &r);
    CHECK(g != NULL);
    if (!g) { capn = 0; return; }
    char p[400];
    snprintf(p, sizeof p, "%s/inbox", OUT);
    plat_write(p, "x", 1);                               /* a file where the inbox folder should be */
    CHECK_EQ_INT(sink_feed(g, CAP, n, 0), 0);
    CHECK_EQ_INT(cgate_close(g, "write_err"), 0);
    cgate_free(g);
    capn = 0;
    CHECK_EQ_INT(r.write_errors, 1); CHECK_EQ_INT(r.delivered, 0);
    CHECK(r.held_pdus > 0); CHECK_EQ_INT(nfwd, 0);
}

/* the hold overflows on the PDU that completes the file: that PDU is flagged, nothing passes */
TEST(t_overflow_on_the_completing_eof) {
    cgate_result r;
    cgate_config c = config(0);
    c_file(1, "e.dat", A100, 300, 0);                    /* records: Metadata 32, segments 3 x 120, EOF 26 */
    size_t n = capn;
    CHECK_EQ_INT(run_sink(package_copy("enforce", 1, 1, 1, 0), &c, 400, CAP, n, "overflow_eof", &r), 0);
    CHECK_EQ_INT(r.hold_overflows, 1); CHECK_EQ_INT(hit(&r, "transfer_not_held"), 1);
    CHECK(r.files[0].decision != CG_DELIVER);
    CHECK_EQ_INT(nfwd, 0);
}

/* a tier in enforce mode that never saw a PDU cannot have let it pass: with T0 in measure
 * and T1 in enforce, a refused transfer's PDUs and a late segment of a delivered transfer
 * are not handed on; with every tier in measure both pass at once */
TEST(t_mixed_modes_refused_and_late) {
    for (int m = 0; m < 2; m++) {
        cgate_result r;
        cgate_config c = config(0);
        const char *pkg = m ? package_copy("measure", 0, 0, 0, 0) : package_copy("t1enf", 0, 1, 0, 0);
        c.max_xfers = 1;
        size_t n = load_cap("good_two_transfers");
        cf_pdu first;
        CHECK_EQ_INT(cf_decode(CAP + 4, be32(CAP), &first), 0);
        int eof_at, of_first, k = records_of(CAP, n, &eof_at, first.seq, &of_first);
        CHECK_EQ_INT(run_sink(pkg, &c, c.hold_bytes, CAP, n, m ? "mixed_refused_m" : "mixed_refused", &r), 0);
        CHECK_EQ_INT(r.refused, 1); CHECK_EQ_INT(r.delivered, 1);
        CHECK_EQ_INT(nfwd, m ? k : of_first);            /* mixed: the first transfer, nothing of the second */
        if (!m) CHECK(forwarded_all_of(first.seq));
        c = config(0);
        n = load_cap("good");
        CHECK_EQ_INT(cf_decode(CAP + 4, be32(CAP), &first), 0);
        k = records_of(CAP, n, &eof_at, first.seq, &of_first);
        capn = n;
        c_seg(first.large, first.seq, 0, A100, 100);     /* a forged segment after the delivery */
        CHECK_EQ_INT(run_sink(pkg, &c, c.hold_bytes, CAP, n + 4 + 12 + (first.large ? 8 : 4) + 100,
                              m ? "mixed_late_m" : "mixed_late", &r), 0);
        CHECK_EQ_INT(r.delivered, 1); CHECK_EQ_INT(r.late, 1);
        CHECK_EQ_INT(nfwd, m ? k + 1 : k);               /* mixed: the delivered transfer only */
        CHECK(fwdn >= n && !memcmp(FWD, CAP, n));
    }
}

/* final review: with T0 in measure and T1 in enforce, a record whose CRC fails and a File Data
 * PDU whose body does not decode (cut inside its offset field) were judged by no tier in
 * enforce mode: neither is handed on, and the transfer's other PDUs are, on its delivery.
 * With every tier in measure both pass as before: the malformed one at once, the other held
 * and forwarded with its transfer, in its place. */
TEST(t_mixed_modes_malformed_and_bad_body) {
    for (int m = 0; m < 2; m++) {
        cgate_result r;
        cgate_config c = config(0);
        static uint8_t want[4096];
        static const uint8_t two[2] = {0, 0};
        capn = 0;
        c_meta(0, 1, 300, 0, "mx.dat");
        for (size_t o = 0; o < 300; o += 100) c_seg(0, 1, o, A100 + o, 100);
        size_t legal = capn;
        c_bad_crc(1);
        size_t crc_end = capn;
        put_pdu(1, 0, 1, two, sizeof two);
        size_t bad_end = capn;
        c_eof(0, 1, 0, cf_modular(A100, 300), 300);
        size_t n = capn, w = 0;
        if (m) { memcpy(want, CAP + legal, crc_end - legal); w = crc_end - legal; }   /* measure: at once */
        memcpy(want + w, CAP, legal); w += legal;
        if (m) { memcpy(want + w, CAP + crc_end, bad_end - crc_end); w += bad_end - crc_end; }
        memcpy(want + w, CAP + bad_end, n - bad_end); w += n - bad_end;
        const char *pkg = m ? package_copy("measure", 0, 0, 0, 0) : package_copy("t1enf", 0, 1, 0, 0);
        CHECK_EQ_INT(run_sink(pkg, &c, c.hold_bytes, CAP, n, m ? "mixed_bad_m" : "mixed_bad", &r), 0);
        CHECK_EQ_INT(r.delivered, 1); CHECK_EQ_INT(r.malformed, 1); CHECK(hit(&r, "body_malformed") >= 1);
        CHECK_EQ_INT(nfwd, m ? 7 : 5); CHECK_EQ_INT(r.forwarded_pdus, m ? 7 : 5);
        if (m) CHECK_EQ_INT(fwd_at[0], 5);
        CHECK(fwdn == w && !memcmp(FWD, want, w));
    }
}

/* final review: an event the checking process cannot finish leaves the gate judging nothing
 * more. Here a package copy whose `record` needs a decoded PDU: a malformed record stops the
 * process part way. The rest of a legal transfer is then refused, nothing is handed on, no
 * file is written, and the end records the open transfer without a decision. */
TEST(t_failed_process_judges_nothing_more) {
    cgate_result r;
    cgate_config c = config(0);
    char pkg[256], first[256], p[400];
    snprintf(pkg, sizeof pkg, "%s", package_copy("m_stuck", 1, 1, 1, 0));
    CHECK_EQ_INT(patch(pkg, "cgate.sem", "record     : 1 ->", "record     : DECODED != 0 ->"), 0);
    c_file(1, "stuck.dat", A100, 300, 0);
    size_t n = capn, eof = n - 26;                        /* the EOF: the last record, 26 octets */
    capn = 0;
    cgate *g = sink_open(pkg, &c, c.hold_bytes, "stuck", &r);
    CHECK(g != NULL);
    if (!g) return;
    CHECK_EQ_INT(sink_feed(g, CAP, eof, 0), 0);
    uint8_t three[3] = {0x20, 0, 1};
    CHECK_EQ_INT(cgate_pdu(g, three, 3, 0), -1);
    snprintf(first, sizeof first, "%s", cgate_error(g));
    CHECK(strstr(first, "record") != NULL);
    CHECK_EQ_INT(cgate_pdu(g, CAP + eof + 4, n - eof - 4, 0), -1);   /* the EOF that would complete the file */
    CHECK_EQ_INT(cgate_malformed_record(g, "x"), -1);
    CHECK_EQ_INT(cgate_tick(g, 100), -1);
    CHECK_EQ_INT(cgate_summary(g, "mid"), -1);
    CHECK_EQ_STR(cgate_error(g), first);
    CHECK_EQ_INT(cgate_close(g, "stuck"), -1);
    CHECK_EQ_STR(cgate_error(g), first);
    CHECK_EQ_INT(cgate_close(g, "again"), -1);
    cgate_free(g);
    CHECK_EQ_INT(nfwd, 0); CHECK_EQ_INT(r.forwarded_pdus, 0);
    CHECK_EQ_INT(r.delivered, 0); CHECK_EQ_INT(r.quarantined, 0);
    CHECK_EQ_INT(r.nfiles, 1); CHECK_EQ_INT(r.files[0].decision, CG_NONE); CHECK_EQ_INT(r.closed, 1);
    snprintf(p, sizeof p, "%s/inbox/stuck.dat", OUT);
    CHECK(!plat_exists(p));
    CHECK(summary_has("\"capture\":\"stuck\"") && summary_has("\"decision\":\"none\"") && !summary_has("again"));
}

/* ---- the pass plan (passplan_load, passplan_apply, passplan_content, cgate_set_pass_plan) ---- */
#define PLAN "tests/fixtures/passplan/pass-plan.json"
#define PDIR "build/tmp/cfdpplan"

/* the fixture plan in `dir`, with `extra` members put first; its path */
static const char *plan_copy(const char *dir, const char *extra) {
    static char path[256];
    static char out[1 << 14];
    size_t n = 0;
    plat_mkdir_p(dir);
    snprintf(path, sizeof path, "%s/pass-plan.json", dir);
    if (plat_read_file(PLAN, buf, sizeof buf - 1, &n)) { fprintf(stderr, "cannot read " PLAN "\n"); return path; }
    buf[n] = 0;
    int k = snprintf(out, sizeof out, "{%s%s", extra, (char *)buf + 1);
    plat_write(path, out, (size_t)k);
    return path;
}

static void put_text(const char *path, const char *s) { plat_write(path, s, strlen(s)); }

static int same_content(const passplan *a, const passplan *b, const char *name, size_t da, size_t db) {
    sgate_config sa, sb;
    const char *na, *nb;
    int ka = passplan_content(a, name, &sa, &na), kb = passplan_content(b, name, &sb, &nb);
    if (ka != kb || !na != !nb) return 0;
    return !ka || (!memcmp(&sa, &sb, sizeof sa) && (!na || !strcmp(na + da, nb + db)));
}

TEST(t_passplan_load) {
    arena a;
    CHECK_EQ_INT(arena_init(&a, 1 << 22), 0);
    passplan *pp = passplan_load(&a, PLAN, why, sizeof why);
    CHECK(pp != NULL);
    if (!pp) { fprintf(stderr, "passplan_load: %s\n", why); arena_free(&a); return; }
    cgate_config c;
    cgate_config_default(&c);
    passplan_apply(pp, &c);
    CHECK_EQ_INT(c.expect_src, 21); CHECK_EQ_INT(c.expect_dst, 10); CHECK_EQ_INT(c.max_file, 1048576);
    CHECK_EQ_INT(c.max_xfers, 2);
    CHECK_EQ_INT(c.class1_only, 1); CHECK_EQ_INT(c.allow_absolute_destination, 0);   /* only what the policy names */
    sgate_config s, want;
    const char *annot = "x";
    CHECK_EQ_INT(passplan_content(pp, NAME, &s, &annot), 1);
    sgate_config_default(&want);
    want.expect_dtid = 22166080; want.expect_ecc = 8; want.expect_rxch = 0; want.a_len_offset = 0;
    CHECK(!memcmp(&s, &want, sizeof s));
    CHECK(annot && !strcmp(annot, "tests/fixtures/passplan/inputs/annot.dat"));   /* from the plan's folder */
    annot = "x";
    CHECK_EQ_INT(passplan_content(pp, "notes.txt", &s, &annot), 0);   /* settings null */
    CHECK(annot == NULL);
    CHECK_EQ_INT(passplan_content(pp, "other.dat", &s, &annot), 0);   /* not in the plan */
    arena_free(&a);
}

TEST(t_passplan_missing_files) {
    arena a;
    CHECK_EQ_INT(arena_init(&a, 1 << 22), 0);
    plat_mkdir_p(PDIR);
    put_text(PDIR "/nofiles.json", "{\"src\": 21, \"passes\": {}}");
    CHECK(passplan_load(&a, PDIR "/nofiles.json", why, sizeof why) == NULL);
    CHECK(strstr(why, "files") != NULL);
    CHECK(passplan_load(&a, PDIR "/nope.json", why, sizeof why) == NULL);
    CHECK(strstr(why, "cannot read " PDIR "/nope.json") != NULL);
    /* settings or a policy the gate cannot use are an error that names them, before any PDU */
    put_text(PDIR "/badpolicy.json", "{\"files\": {}, \"policy\": {\"class1_only\": 2}}");
    CHECK(passplan_load(&a, PDIR "/badpolicy.json", why, sizeof why) == NULL);
    CHECK(strstr(why, "class1_only") != NULL);
    put_text(PDIR "/badwin.json", "{\"files\": {\"a.dat\": {\"size\": 1, \"packet_settings\": {\"limits\": {\"window\": 1}}}}}");
    CHECK(passplan_load(&a, PDIR "/badwin.json", why, sizeof why) == NULL);
    CHECK(strstr(why, "a.dat") != NULL && strstr(why, "window") != NULL);
    /* fix round 1: a protocol that is not a string is not taken as s1-isp */
    put_text(PDIR "/badproto.json", "{\"files\": {\"a.dat\": {\"size\": 1, \"packet_settings\": {\"protocol\": 5}}}}");
    CHECK(passplan_load(&a, PDIR "/badproto.json", why, sizeof why) == NULL);
    CHECK(strstr(why, "a.dat") != NULL && strstr(why, "protocol") != NULL);
    put_text(PDIR "/nosize.json", "{\"files\": {\"a.dat\": {\"packet_settings\": null}}}");
    CHECK(passplan_load(&a, PDIR "/nosize.json", why, sizeof why) == NULL);
    CHECK(strstr(why, "a.dat") != NULL && strstr(why, "size") != NULL);
    arena_free(&a);
}

TEST(t_passplan_ignores_answers) {
    arena a;
    CHECK_EQ_INT(arena_init(&a, 1 << 22), 0);
    passplan *plain = passplan_load(&a, plan_copy(PDIR "/plain", ""), why, sizeof why);
    passplan *ans = passplan_load(&a, plan_copy(PDIR "/answers", "\"answers\": {\"" NAME "\": {\"attack\": \"none\"}, "
                                                                  "\"file\": \"answers.json\"}, "), why, sizeof why);
    CHECK(plain != NULL && ans != NULL);
    if (!plain || !ans) { fprintf(stderr, "passplan_load: %s\n", why); arena_free(&a); return; }
    const char *names[] = {NAME, "notes.txt", "other.dat", NULL};
    for (int i = 0; names[i]; i++) CHECK(same_content(plain, ans, names[i], strlen(PDIR "/plain"), strlen(PDIR "/answers")));
    cgate_config c1, c2;
    cgate_config_default(&c1);
    cgate_config_default(&c2);
    passplan_apply(plain, &c1);
    passplan_apply(ans, &c2);
    CHECK(!memcmp(&c1, &c2, sizeof c1));
    arena_free(&a);
}

/* `cap` one PDU at a time through a gate given the pass plan before the first PDU, or
 * (`late`) only after it */
static int run_plan(const char *pkg, const cgate_config *c, const passplan *pp, int late, const uint8_t *cap, size_t n,
                    const char *tag, cgate_result *r) {
    stamped("plan", tag);
    cgate *g = cgate_open(c, pkg, OUT, r, why, sizeof why);
    if (!g) { fprintf(stderr, "cgate_open %s: %s\n", tag, why); return -1; }
    size_t first = 4 + be32(cap);
    if (!late) cgate_set_pass_plan(g, pp);
    int rc = feed(g, cap, first, 0);
    if (late) cgate_set_pass_plan(g, pp);
    rc = rc || feed(g, cap + first, n - first, 0) || cgate_close(g, tag) ? -1 : 0;
    if (rc) fprintf(stderr, "run_plan %s: %s\n", tag, cgate_error(g));
    cgate_free(g);
    return rc;
}

/* the plan's packet check of a file is the one `annexa-node cfdp --content-config
 * --content-annot` makes with the same settings and annotation */
TEST(t_passplan_content_check) {
    static char tree[1 << 14], va[1 << 16], vb[1 << 16];
    static uint8_t ann[12 * 26];
    arena a;
    CHECK_EQ_INT(arena_init(&a, 1 << 22), 0);
    size_t n = 0;
    char p[400];
    /* the fixture's packet settings for the cargo, as a file for --content-config */
    CHECK_EQ_INT(plat_read_file(PLAN, buf, sizeof buf, &n), 0);
    const jval *v = json_parse(&a, (const char *)buf, n, why, sizeof why);
    CHECK(v != NULL);
    if (!v) { arena_free(&a); return; }
    jw w = {tree, sizeof tree, 0, 0, 0};
    json_write_tree(&w, json_get(json_get(json_get(v, "files"), NAME), "packet_settings"), 1, NULL, NULL);
    plat_mkdir_p(CDIR);
    plat_write(CDIR "/plan-s1.json", tree, w.len);
    CHECK_EQ_INT(plat_read_file("tests/fixtures/s1real/excerpt-vv-annot.dat", buf, sizeof buf, &n), 0);
    memcpy(ann, buf, sizeof ann);                          /* the first 12 records: the cargo's packets */
    const char *pkg = package_copy("contentenf", 1, 1, 1, 0);
    for (int records = 12; records >= 11; records--) {    /* 12: the cargo's annotation; 11: one record short */
        cgate_result ra, rb;
        char dir[200];
        snprintf(dir, sizeof dir, PDIR "/content%d", records);
        const char *plan = plan_copy(dir, "");
        snprintf(p, sizeof p, "%s/inputs", dir);
        plat_mkdir_p(p);
        snprintf(p, sizeof p, "%s/inputs/annot.dat", dir);
        plat_write(p, ann, (size_t)records * 26);
        cgate_config c = config(1);
        snprintf(c.content_config, sizeof c.content_config, CDIR "/plan-s1.json");
        snprintf(c.content_annot, sizeof c.content_annot, "%.255s", p);
        CHECK_EQ_INT(run_in(pkg, "good", &c, records == 12 ? "plan_opts12" : "plan_opts11", &ra), 0);
        snprintf(p, sizeof p, "%s/content/1/gate/verdicts.jsonl", OUT);
        size_t na = 0, nb = 0;
        plat_read_file(p, (uint8_t *)va, sizeof va, &na);
        passplan *pp = passplan_load(&a, plan, why, sizeof why);
        CHECK(pp != NULL);
        if (!pp) { fprintf(stderr, "passplan_load: %s\n", why); continue; }
        c = config(1);                                    /* no --content-config, no --content-annot: the plan */
        size_t cn = load_cap("good");
        CHECK_EQ_INT(run_plan(pkg, &c, pp, 0, CAP, cn, records == 12 ? "plan12" : "plan11", &rb), 0);
        snprintf(p, sizeof p, "%s/content/1/gate/verdicts.jsonl", OUT);
        plat_read_file(p, (uint8_t *)vb, sizeof vb, &nb);
        CHECK_EQ_INT(rb.files[0].content_ok, ra.files[0].content_ok);
        CHECK_EQ_INT(rb.files[0].decision, ra.files[0].decision);
        CHECK_EQ_INT(rb.nrules, ra.nrules);
        for (int k = 0; k < ra.nrules && k < rb.nrules; k++) {
            CHECK_EQ_STR(rb.rules[k], ra.rules[k]);
            CHECK_EQ_INT(rb.hits[k], ra.hits[k]);
        }
        CHECK(na > 0 && na == nb && !memcmp(va, vb, na));  /* the packet gate's own verdicts too */
        if (records == 12) { CHECK_EQ_INT(rb.files[0].content_ok, 1); CHECK_EQ_INT(rb.delivered, 1); }
        else { CHECK_EQ_INT(hit(&rb, "file_content_rejected"), 1); CHECK_EQ_INT(rb.quarantined, 1); }
        if (records == 12) continue;
        /* given after the first PDU, the plan is not taken: the built-in settings, no annotation */
        CHECK_EQ_INT(run_plan(pkg, &c, pp, 1, CAP, cn, "plan_late", &rb), 0);
        CHECK_EQ_INT(rb.files[0].content_ok, 1); CHECK_EQ_INT(rb.delivered, 1);
        /* a file the plan lists with settings null, at its planned size: not packets, no packet check */
        c_file(1, "notes.txt", cargo, 300, 0);
        CHECK_EQ_INT(run_plan(pkg, &c, pp, 0, CAP, capn, "notes", &rb), 0);
        capn = 0;
        CHECK_EQ_INT(rb.files[0].content_ok, -1); CHECK_EQ_INT(rb.delivered, 1);
        snprintf(p, sizeof p, "%s/content/1", OUT);
        CHECK(!plat_exists(p));
        /* fix round 1: a name the plan does not list is kept back, never let through unchecked
           (a sender could otherwise rename a packet file to skip its check) */
        c_file(1, "other.dat", cargo, cargo_n, 0);
        CHECK_EQ_INT(run_plan(pkg, &c, pp, 0, CAP, capn, "other", &rb), 0);
        capn = 0;
        CHECK_EQ_INT(rb.files[0].content_ok, 0); CHECK_EQ_INT(hit(&rb, "file_content_rejected"), 1);
        CHECK_EQ_INT(rb.quarantined, 1); CHECK_EQ_INT(rb.delivered, 0);
    }
    arena_free(&a);
}

/* fix round 1: an annotation is a relative path inside the plan's folder */
TEST(t_passplan_annot_paths) {
    const char *bad[] = {"/etc/annot.dat", "../x", "inputs/../../x", "", NULL};
    char extra[200];
    arena a;
    CHECK_EQ_INT(arena_init(&a, 1 << 22), 0);
    for (int i = 0; bad[i]; i++) {
        snprintf(extra, sizeof extra, "\"passes\": {\"p\": {\"annot\": \"%s\", \"files\": [\"" NAME "\"]}}, ", bad[i]);
        CHECK(passplan_load(&a, plan_copy(PDIR "/badannot", extra), why, sizeof why) == NULL);
        CHECK(strstr(why, "annotation") != NULL);
    }
    /* final review: the answers are never read, not even when a plan names them as an annotation */
    const char *answers[] = {"answers.json", "inputs/answers.json", NULL};
    for (int i = 0; answers[i]; i++) {
        snprintf(extra, sizeof extra, "\"passes\": {\"p\": {\"annot\": \"%s\", \"files\": [\"" NAME "\"]}}, ", answers[i]);
        why[0] = 0;
        CHECK(passplan_load(&a, plan_copy(PDIR "/badannot", extra), why, sizeof why) == NULL);
        CHECK(strstr(why, "answers.json") != NULL);
    }
    arena_free(&a);
}

/* fix round 1: every annotation the plan names is a readable file, checked before the gate opens */
TEST(t_passplan_check_annots) {
    arena a;
    CHECK_EQ_INT(arena_init(&a, 1 << 22), 0);
    passplan *pp = passplan_load(&a, plan_copy(PDIR "/annots", ""), why, sizeof why);
    CHECK(pp != NULL);
    if (!pp) { arena_free(&a); return; }
    remove(PDIR "/annots/inputs/annot.dat");
    CHECK_EQ_INT(passplan_check_annots(pp, why, sizeof why), -1);
    CHECK(strstr(why, PDIR "/annots/inputs/annot.dat") != NULL);
    plat_mkdir_p(PDIR "/annots/inputs/annot.dat");        /* a folder is no annotation */
    CHECK_EQ_INT(passplan_check_annots(pp, why, sizeof why), -1);
    rmdir(PDIR "/annots/inputs/annot.dat");
    put_text(PDIR "/annots/inputs/annot.dat", "x");
    CHECK_EQ_INT(passplan_check_annots(pp, why, sizeof why), 0);
    arena_free(&a);
}

/* fix round 1: a plan whose max_file is more than hold_bytes covers raises hold_bytes */
TEST(t_passplan_raises_hold_bytes) {
    arena a;
    cgate_config c;
    CHECK_EQ_INT(arena_init(&a, 1 << 22), 0);
    passplan *small = passplan_load(&a, PLAN, why, sizeof why);
    passplan *big = passplan_load(&a, plan_copy(PDIR "/bigfile", "\"max_file\": 8388608, "), why, sizeof why);
    CHECK(small != NULL && big != NULL);
    if (!small || !big) { arena_free(&a); return; }
    cgate_config_default(&c);
    size_t before = c.hold_bytes;
    passplan_apply(small, &c);                            /* 1 MiB: covered already */
    CHECK_EQ_INT(c.hold_bytes, before);
    passplan_apply(big, &c);
    CHECK_EQ_INT(c.max_file, 8388608);
    CHECK_EQ_INT(c.hold_bytes, 8388608 + 8388608 / 8 + 65536);
    arena_free(&a);
}

/* fix round 1: a listed file of another size than the plan's is kept back, packets or not */
TEST(t_passplan_size_mismatch) {
    arena a;
    cgate_result r;
    CHECK_EQ_INT(arena_init(&a, 1 << 22), 0);
    passplan *pp = passplan_load(&a, PLAN, why, sizeof why);
    CHECK(pp != NULL);
    if (!pp) { arena_free(&a); return; }
    const char *pkg = package_copy("contentenf", 1, 1, 1, 0);
    size_t eleven = 0;                                    /* the first 11 packets of the cargo */
    for (int k = 0; k < 11; k++) eleven += ((size_t)cargo[eleven + 4] << 8 | cargo[eleven + 5]) + 7;
    for (int content = 1; content >= 0; content--) {     /* with a content package, and without one */
        cgate_config c = config(content);
        c_file(1, "notes.txt", cargo, 299, 0);            /* planned: 300 octets, settings null */
        CHECK_EQ_INT(run_plan(pkg, &c, pp, 0, CAP, capn, "size_notes", &r), 0);
        capn = 0;
        CHECK_EQ_INT(r.files[0].content_ok, 0); CHECK_EQ_INT(hit(&r, "file_content_rejected"), 1);
        CHECK_EQ_INT(r.quarantined, 1); CHECK_EQ_INT(r.delivered, 0);
        c_file(1, NAME, cargo, eleven, 0);                /* planned: 12 packets */
        CHECK_EQ_INT(run_plan(pkg, &c, pp, 0, CAP, capn, "size_packets", &r), 0);
        capn = 0;
        CHECK_EQ_INT(r.files[0].content_ok, 0); CHECK_EQ_INT(hit(&r, "file_content_rejected"), 1);
        CHECK_EQ_INT(r.quarantined, 1); CHECK_EQ_INT(r.delivered, 0);
    }
    arena_free(&a);
}

/* a sink is set once, before the first PDU, and holds at most what the gate reserved */
TEST(t_sink_set_before_the_first_pdu) {
    cgate_result r;
    cgate_config c = config(0);
    stamped("hold", "set");
    cgate *g = cgate_open(&c, package_copy("enforce", 1, 1, 1, 0), OUT, &r, why, sizeof why);
    CHECK(g != NULL);
    if (!g) return;
    CHECK(cgate_set_sink(g, sink, NULL, c.hold_bytes + 1) != 0);
    CHECK(cgate_set_sink(g, sink, NULL, 0) != 0);
    uint8_t three[3] = {0x20, 0, 1};
    CHECK_EQ_INT(cgate_pdu(g, three, 3, 0), 0);
    CHECK(cgate_set_sink(g, sink, NULL, c.hold_bytes) != 0);
    CHECK(strlen(cgate_error(g)) > 0);
    cgate_free(g);
}

int main(void) {
    plat_read_file(FIX "/cargo.dat", cargo, sizeof cargo, &cargo_n);
    RUN(test_legal_transfers_are_clean_and_deliver_the_cargo);
    RUN(test_each_attack_is_named);
    RUN(test_enforce_keeps_attacked_files_back);
    RUN(test_each_tier_alone_decides);
    RUN(test_measure_shows_what_a_plain_receiver_delivers);
    RUN(test_broken_process_does_not_pass);
    RUN(test_hostile_captures);
    RUN(test_logs_are_written);
    for (int i = 0; i < 300; i++) { A100[i] = (uint8_t)('A' + i % 26); B100[i] = (uint8_t)('B' + i % 7); }
    RUN(test_large_values_are_flagged);
    RUN(test_cancelled_transfer_is_not_delivered);
    RUN(test_checksum_types);
    RUN(test_a_transfer_the_gate_could_not_hold_is_never_delivered);
    RUN(test_a_delivered_file_is_never_overwritten);
    RUN(test_late_metadata_with_another_name_is_reported);
    RUN(test_unbounded_size_is_legal);
    RUN(test_a_kept_file_holds_only_its_own_octets);
    RUN(test_content_check_with_a_catalogue);
    RUN(test_content_config_names_a_swapped_channel);
    RUN(test_content_annot_names_a_mismatch);
    RUN(test_content_inputs_that_cannot_be_used);
    RUN(test_destination_name_that_leaves_the_inbox);
    RUN(test_final_pdu_replayed_after_the_end);
    RUN(test_more_options_than_a_receiver_keeps);
    RUN(test_policy_values_are_checked);
    RUN(test_options_that_act_on_the_receiver);
    RUN(test_malformed_and_misplaced_options);
    RUN(test_faults_silenced_then_conflicting_data);
    RUN(test_header_that_changes_inside_a_transfer);
    RUN(test_class_1_only_link);
    RUN(test_data_before_metadata_beyond_the_declared_size);
    RUN(test_inputs_of_reported_weaknesses);
    RUN(test_split_equals_run);
    RUN(test_idle_close);
    RUN(t_idle_reset_by_a_pdu);
    RUN(t_idle_quiet_closes_busy_stays);
    RUN(t_summary_rewritten);
    RUN(t_closed_gate_refuses);
    RUN(t_hold_delivers_in_order);
    RUN(t_hold_drops_kept_back);
    RUN(t_measure_forwards_after_t2);
    RUN(t_malformed_modes);
    RUN(t_no_slot_not_forwarded);
    RUN(t_hold_overflow);
    RUN(t_sink_set_before_the_first_pdu);
    RUN(t_directive_held_with_transfer);
    RUN(t_late_after_quarantine);
    RUN(t_sink_idle_and_end_forward_nothing);
    RUN(t_sink_write_error_forwards_nothing);
    RUN(t_overflow_on_the_completing_eof);
    RUN(t_mixed_modes_refused_and_late);
    RUN(t_mixed_modes_malformed_and_bad_body);
    RUN(t_failed_process_judges_nothing_more);
    RUN(t_passplan_load);
    RUN(t_passplan_missing_files);
    RUN(t_passplan_ignores_answers);
    RUN(t_passplan_content_check);
    RUN(t_passplan_annot_paths);
    RUN(t_passplan_check_annots);
    RUN(t_passplan_raises_hold_bytes);
    RUN(t_passplan_size_mismatch);
    if (STAMPED[0]) rm_tree(STAMPED);
    return T_DONE("test_cfdp_gate");
}
