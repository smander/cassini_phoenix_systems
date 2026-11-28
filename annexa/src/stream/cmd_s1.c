/* annexa-node s1: one Sentinel-1 packet file through the stream gate, or (--inspect)
 * the headers of a file as they are, for a first look at a real product. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ccsds/s1pkt.h"
#include "plat/plat.h"
#include "stream/sgate.h"

/* headers of the first `show` packets as JSON lines, then counts over the whole file:
 * how the counters step, how the ancillary word index moves, and how the annotation
 * record's length relates to the packet's length field */
static int inspect(const char *isp, const char *annot, long show) {
    int64_t size = plat_file_size(isp), pos = 0, n = 0, asize = annot ? plat_file_size(annot) : -1;
    if (size < 0) { fprintf(stderr, "annexa-node s1: cannot read %s\n", isp); return 1; }
    uint8_t h[S1_HDR], rec[S1_ANNOT];
    s1pkt p, prev;
    int64_t seq_ok = 0, spct_ok = 0, pri_ok = 0, widx_next = 0, widx_zero = 0, widx_restart = 0, widx_other = 0, bad_sync = 0,
            time_back = 0, a_off[5] = {0}, a_other = 0, sig[16] = {0}, min_len = 1 << 30, max_len = 0;
    memset(&prev, 0, sizeof prev);
    while (pos + S1_HDR <= size) {
        size_t got = 0;
        if (plat_read_chunk(isp, (uint64_t)pos, h, S1_HDR, &got) || got != S1_HDR) break;
        int d = s1pkt_decode(h, (size_t)(size - pos), &p);
        if (d != S1_OK) { printf("{\"offset\":%lld,\"stop\":\"%s\"}\n", (long long)pos, d == S1_TRUNC ? "truncated" : "bad length"); break; }
        int have_a = 0;
        s1annot a;
        memset(&a, 0, sizeof a);
        if (annot && (n + 1) * S1_ANNOT <= asize && plat_read_chunk(annot, (uint64_t)n * S1_ANNOT, rec, S1_ANNOT, &got) == 0 &&
            got == S1_ANNOT) {
            s1annot_decode(rec, &a);
            have_a = 1;
            int off = a.length - p.pdl;
            if (off >= 0 && off < 5) a_off[off]++;
            else a_other++;
        }
        if (n < show) {
            printf("{\"n\":%lld,\"offset\":%lld,\"len\":%zu,\"pid\":%d,\"pcat\":%d,\"flags\":%d,\"seq\":%d,\"sync\":\"%08X\","
                   "\"dtid\":\"%08X\",\"ecc\":%d,\"rxch\":%d,\"widx\":%d,\"word\":%u,\"spct\":%u,\"prict\":%u,\"baq\":%d,"
                   "\"sig\":%d,\"swath\":%d,\"nq\":%d,\"time_us\":%lld",
                   (long long)n, (long long)pos, p.total, p.pid, p.pcat, p.seq_flags, p.seq, p.sync, p.dtid, p.ecc, p.rx_ch,
                   p.widx, (unsigned)p.word, p.spct, p.prict, p.baq_mode, p.sig_type, p.swath, p.nq, (long long)p.time_us);
            if (have_a) printf(",\"a_len\":%d,\"a_frames\":%d,\"a_missing\":%d,\"a_vcid\":%d,\"a_channel\":%d", a.length, a.frames,
                               a.missing, a.vcid, a.channel);
            printf("}\n");
        }
        bad_sync += p.sync != S1_SYNC;
        sig[p.sig_type & 15]++;
        if ((int64_t)p.total < min_len) min_len = (int64_t)p.total;
        if ((int64_t)p.total > max_len) max_len = (int64_t)p.total;
        if (n) {
            seq_ok += ((p.seq - prev.seq) & 0x3FFF) == 1;
            spct_ok += p.spct == prev.spct + 1;
            pri_ok += p.prict == prev.prict + 1;
            time_back += p.time_us < prev.time_us;
            if (p.widx == 0) widx_zero++;
            else if (p.widx == prev.widx + 1) widx_next++;
            else if (p.widx == 1) widx_restart++;
            else widx_other++;
        }
        prev = p;
        pos += (int64_t)p.total;
        n++;
    }
    printf("{\"packets\":%lld,\"bytes\":%lld,\"left_over\":%lld,\"len_min\":%lld,\"len_max\":%lld,\"bad_sync\":%lld,"
           "\"seq_plus1\":%lld,\"spct_plus1\":%lld,\"pri_plus1\":%lld,\"time_back\":%lld,"
           "\"widx_next\":%lld,\"widx_zero\":%lld,\"widx_restart\":%lld,\"widx_other\":%lld,"
           "\"annot_records\":%lld,\"a_len_minus_pdl\":{\"0\":%lld,\"1\":%lld,\"2\":%lld,\"3\":%lld,\"4\":%lld,\"other\":%lld},\"signal_types\":[",
           (long long)n, (long long)size, (long long)(size - pos), (long long)(n ? min_len : 0), (long long)max_len,
           (long long)bad_sync, (long long)seq_ok, (long long)spct_ok, (long long)pri_ok, (long long)time_back,
           (long long)widx_next, (long long)widx_zero, (long long)widx_restart, (long long)widx_other,
           (long long)(asize < 0 ? -1 : asize / S1_ANNOT), (long long)a_off[0], (long long)a_off[1], (long long)a_off[2],
           (long long)a_off[3], (long long)a_off[4], (long long)a_other);
    for (int i = 0; i < 16; i++) printf("%s%lld", i ? "," : "", (long long)sig[i]);
    printf("]}\n");
    return 0;
}

int cmd_s1(int argc, char **argv) {
    const char *package = NULL, *config = NULL, *isp = NULL, *annot = NULL, *name = NULL, *out = NULL;
    long show = -1;
    for (int i = 1; i + 1 < argc; i += 2) {
        const char *v = argv[i + 1];
        if (!strcmp(argv[i], "--package")) package = v;
        else if (!strcmp(argv[i], "--config")) config = v;
        else if (!strcmp(argv[i], "--isp")) isp = v;
        else if (!strcmp(argv[i], "--annot")) annot = v;
        else if (!strcmp(argv[i], "--name")) name = v;
        else if (!strcmp(argv[i], "--out-dir")) out = v;
        else if (!strcmp(argv[i], "--inspect")) show = atol(v);
        else { fprintf(stderr, "annexa-node s1: unknown option %s\n", argv[i]); return 1; }
    }
    if (argc % 2 == 0) { fprintf(stderr, "annexa-node s1: option %s has no value\n", argv[argc - 1]); return 1; }
    if (show >= 0 && isp) return inspect(isp, annot, show);
    if (!package || !isp || !out) {
        fprintf(stderr, "usage: annexa-node s1 --package P --isp FILE.dat [--annot FILE-annot.dat] [--name CATALOGUE-NAME]\n"
                        "                      [--config F] --out-dir D        exit 0 delivered, 3 kept back, 1 error\n"
                        "       annexa-node s1 --inspect N --isp FILE.dat [--annot FILE-annot.dat]   headers as they are\n");
        return 1;
    }
    char why[256];
    sgate_config c;
    sgate_config_default(&c);
    if (config && sgate_config_load(config, &c, why, sizeof why)) { fprintf(stderr, "annexa-node s1: %s\n", why); return 1; }
    sgate_result r;
    if (sgate_run(&c, package, isp, annot, name, out, &r, why, sizeof why)) {
        fprintf(stderr, "annexa-node s1: %s\n", why);
        return 1;
    }
    printf("%lld packets, %lld blocks, %lld malformed, %lld octets skipped: %s (package v%d, %.2f s)\n", (long long)r.packets,
           (long long)r.blocks, (long long)r.malformed, (long long)(r.skipped + r.trailing),
           r.quarantined && !r.delivered ? "kept back (quarantine)" : r.delivered && !r.quarantined ? "deliver" : "NO DECISION",
           r.version, r.seconds);
    for (int i = 0; i < r.nrules; i++) printf("  %-28s %lld\n", r.rules[i], (long long)r.hits[i]);
    if (r.errors) printf("  %lld check errors (budget or work area)\n", (long long)r.errors);
    if (r.audit_violation || r.audit_error)
        fprintf(stderr, "annexa-node s1: self-audit %s, see %s/gate/audit.jsonl\n", r.audit_violation ? "violation" : "error", out);
    else if (r.delivered == r.quarantined)
        fprintf(stderr, "annexa-node s1: the checking process ended without one decision for the file\n");
    return sgate_exit_code(&r);
}
