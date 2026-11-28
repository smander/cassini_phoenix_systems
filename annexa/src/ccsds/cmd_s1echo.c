/* annexa-node s1echo: the radar samples out of Sentinel-1 echo packets.
 *
 *   s1echo check FILE...                  decode every FDBAQ packet; exit 0 if none failed, 3 if any did
 *   s1echo index FILE...                  one line per packet: the header fields an image needs
 *   s1echo decode FILE OFFSET COUNT OUT   COUNT packets from OFFSET, appended to OUT as float32 I, Q
 *                                         pairs: one row of 2 * NQ complex samples per packet
 * exit 1: a file cannot be read, holds no packet, or is not a whole number of packets; an
 * argument is not a plain number; or (decode) one of the COUNT packets is not an FDBAQ packet
 * of the first one's row length that decodes to the end of its user data. decode checks every
 * packet before it writes anything: after exit 1, OUT is as it was. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ccsds/s1fdbaq.h"
#include "ccsds/s1pkt.h"
#include "plat/plat.h"

#define WIN (1u << 20)                       /* read window; a packet is at most 65,542 octets */
static uint8_t win[WIN];
static uint64_t win_at;
static size_t win_n;
static const char *win_path;

/* the octets [pos, pos + need) of path, or NULL if the file ends before pos + need. Every
 * comparison is on differences, so no position near 2^64 can wrap it. */
static const uint8_t *at(const char *path, uint64_t pos, size_t need) {
    if (need > WIN) return NULL;
    if (win_path != path || pos < win_at || pos - win_at > win_n || need > win_n - (size_t)(pos - win_at)) {
        win_path = path;
        win_at = pos;
        win_n = 0;
        if (plat_read_chunk(path, pos, win, WIN, &win_n)) win_n = 0;
    }
    return need <= win_n - (size_t)(pos - win_at) ? win + (pos - win_at) : NULL;
}

/* the packet at pos: 0 and *b, *p; 1 at the end of the file; -1 if what is there is not a whole packet */
static int packet(const char *path, uint64_t pos, int64_t size, const uint8_t **b, s1pkt *p) {
    if (pos >= (uint64_t)size) return pos == (uint64_t)size ? 1 : -1;
    const uint8_t *h = at(path, pos, S1_HDR);
    if (!h || s1pkt_decode(h, S1_HDR, p) == S1_BADLEN || p->sync != S1_SYNC) return -1;
    if (!(*b = at(path, pos, p->total))) return -1;
    return 0;
}

static s1fdbaq W;
static float row[4 * S1FDBAQ_MAX_NQ];

static int is_fdbaq(const s1pkt *p) { return p->baq_mode >= 12 && p->baq_mode <= 14; }

static int scan(int argc, char **argv, int check) {
    long long echo = 0, good = 0, failed = 0, other = 0, samples = 0, by_brc[5] = {0};
    if (!check)
        printf("fileno\toffset\ttotal\ttime_us\tprict\tsig\tswath\tnq\tbaq\tbaqblk\trgdec\trxgain\ttxprr\ttxpsf\ttxpl\trank\t"
               "pri\tswst\tswl\tpol\tebadr\tabadr\tcalmode\ttxpulse\tecc\n");
    for (int a = 0; a < argc; a++) {
        int64_t size = plat_file_size(argv[a]);
        uint64_t pos = 0;
        if (size < 0) { fprintf(stderr, "annexa-node s1echo: cannot read %s\n", argv[a]); return 1; }
        if (size == 0) { fprintf(stderr, "annexa-node s1echo: %s holds no packet\n", argv[a]); return 1; }
        for (;;) {
            const uint8_t *b;
            s1pkt p;
            int rc = packet(argv[a], pos, size, &b, &p);
            if (rc == 1) break;
            if (rc) { fprintf(stderr, "annexa-node s1echo: %s: no whole packet at octet %llu\n", argv[a], (unsigned long long)pos); return 1; }
            if (!check)
                printf("%d\t%llu\t%zu\t%lld\t%u\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%u\t%d\t%u\t%u\t%u\t%d\t%d\t%d\t%d\t%d\t%d\n",
                       a, (unsigned long long)pos, p.total, (long long)p.time_us, p.prict, p.sig_type, p.swath, p.nq, p.baq_mode,
                       p.baq_block, p.range_dec, p.rx_gain, p.txprr_code, p.txpsf_code, p.txpl, p.rank, p.pri, p.swst, p.swl,
                       p.pol, p.el_beam, p.az_beam, p.cal_mode, p.tx_pulse, p.ecc);
            else if (is_fdbaq(&p)) {
                size_t used, ud = p.total - S1_HDR;
                echo++;
                if (s1fdbaq_decode(&W, b + S1_HDR, ud, p.nq, &used) != S1F_OK || !(used == ud || used + 2 == ud)) failed++;
                else {
                    good++;
                    samples += 4LL * p.nq;
                    for (int k = 0; k < (p.nq + S1FDBAQ_BLOCK - 1) / S1FDBAQ_BLOCK; k++) by_brc[W.brc[k]]++;
                }
            } else other++;
            pos += p.total;
        }
    }
    if (check)
        printf("echo packets %lld: decoded %lld, failed %lld; %lld sample values; blocks by bit rate code 0..4: %lld %lld %lld %lld %lld; "
               "other packets %lld\n", echo, good, failed, samples, by_brc[0], by_brc[1], by_brc[2], by_brc[3], by_brc[4], other);
    return check && failed ? 3 : 0;
}

/* a plain decimal number of at most 18 digits: 0 and *v, or -1 */
static int number(const char *t, uint64_t *v) {
    size_t n = strlen(t);
    if (n < 1 || n > 18) return -1;
    *v = 0;
    for (size_t i = 0; i < n; i++) {
        if (t[i] < '0' || t[i] > '9') return -1;
        *v = *v * 10 + (uint64_t)(t[i] - '0');
    }
    return 0;
}

static int decode(const char *path, const char *off_s, const char *count_s, const char *out) {
    uint64_t start, count;
    int64_t size = plat_file_size(path);
    if (number(off_s, &start) || number(count_s, &count) || count < 1) {
        fprintf(stderr, "annexa-node s1echo: OFFSET and COUNT must be plain numbers, COUNT at least 1\n");
        return 1;
    }
    if (size < 0) { fprintf(stderr, "annexa-node s1echo: cannot read %s\n", path); return 1; }
    if (start >= (uint64_t)size) { fprintf(stderr, "annexa-node s1echo: OFFSET %s is not inside %s\n", off_s, path); return 1; }
    int nq = 0;
    /* pass 0 checks every packet; pass 1 writes, so a refused run leaves OUT as it was */
    for (int pass = 0; pass < 2; pass++) {
        uint64_t pos = start;
        for (uint64_t i = 0; i < count; i++) {
            const uint8_t *b;
            s1pkt p;
            size_t used, ud;
            if (packet(path, pos, size, &b, &p)) { fprintf(stderr, "annexa-node s1echo: %s: no whole packet at octet %llu\n", path, (unsigned long long)pos); return 1; }
            if (!is_fdbaq(&p)) { fprintf(stderr, "annexa-node s1echo: packet %llu is not an FDBAQ packet (BAQ mode %d)\n", (unsigned long long)i, p.baq_mode); return 1; }
            if (i == 0) nq = p.nq;
            if (p.nq != nq) { fprintf(stderr, "annexa-node s1echo: packet %llu has %d quads, the first has %d\n", (unsigned long long)i, p.nq, nq); return 1; }
            ud = p.total - S1_HDR;
            if (s1fdbaq_decode(&W, b + S1_HDR, ud, p.nq, &used) != S1F_OK || !(used == ud || used + 2 == ud)) {
                fprintf(stderr, "annexa-node s1echo: packet %llu does not decode to the end of its user data\n", (unsigned long long)i);
                return 1;
            }
            if (pass) {
                s1fdbaq_values(&W, row);
                if (plat_append_bytes(out, row, sizeof(float) * 4 * (size_t)nq)) { fprintf(stderr, "annexa-node s1echo: cannot write %s\n", out); return 1; }
            }
            pos += p.total;
        }
    }
    printf("%llu rows of %d complex samples appended to %s\n", (unsigned long long)count, 2 * nq, out);
    return 0;
}

int cmd_s1echo(int argc, char **argv) {
    if (argc >= 3 && !strcmp(argv[1], "check")) return scan(argc - 2, argv + 2, 1);
    if (argc >= 3 && !strcmp(argv[1], "index")) return scan(argc - 2, argv + 2, 0);
    if (argc == 6 && !strcmp(argv[1], "decode")) return decode(argv[2], argv[3], argv[4], argv[5]);
    fprintf(stderr, "usage: annexa-node s1echo check FILE... | index FILE... | decode FILE OFFSET COUNT OUT\n"
                    "       check: exit 0 every FDBAQ packet decodes to the end of its user data, 3 some do not, 1 error\n");
    return 1;
}
