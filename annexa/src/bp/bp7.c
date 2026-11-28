#include "bp/bp7.h"
#include <stdio.h>
#include <string.h>
#include "bp/cbor.h"
#include "util/hash.h"

#define DEFINED_FLAGS (0x1 | 0x2 | 0x4 | 0x20 | 0x40 | 0x4000 | 0x10000 | 0x20000 | 0x40000)

static int bad(char *err, size_t errlen, const char *what, size_t at) {
    if (err) snprintf(err, errlen, "%s at byte %zu", what, at);
    return -1;
}

static int eid(cbor_rd *r, bp_eid *e) {
    uint64_t n;
    int indef;
    if (cbor_array(r, &n, &indef) || indef || n != 2 || cbor_uint(r, &e->scheme)) return -1;
    e->node = e->svc = 0;
    if (e->scheme == 2) {
        if (cbor_array(r, &n, &indef) || indef || n != 2) return -1;
        return cbor_uint(r, &e->node) || cbor_uint(r, &e->svc) ? -1 : 0;
    }
    return cbor_skip(r);   /* dtn:none (0) or a dtn URI: node stays 0 */
}

void bp7_derive_flags(bp7_bundle *b) {
    b->f_frag = (b->flags & 0x1) != 0;
    b->f_admin = (b->flags & 0x2) != 0;
    b->f_mnf = (b->flags & 0x4) != 0;
    b->f_appack = (b->flags & 0x20) != 0;
    b->f_statustime = (b->flags & 0x40) != 0;
    b->f_rpt = !!(b->flags & 0x4000) + !!(b->flags & 0x10000) + !!(b->flags & 0x20000) + !!(b->flags & 0x40000);
    b->f_resv = b->flags & ~(int64_t)DEFINED_FLAGS;
}

/* CRC of a canonical block [type, number, flags, crc type, data, crc]: computed over the
 * block with the CRC value zeroed, like the primary block */
static int block_crc_ok(const uint8_t *blk, size_t len, const uint8_t *cv, size_t cl, int64_t type) {
    static uint8_t copy[1 << 16];
    if (len > sizeof copy) return -1;
    memcpy(copy, blk, len);
    memset(copy + (cv - blk), 0, cl);
    if (type == 1) {
        uint16_t c = crc16_x25(copy, len);
        return cl == 2 && cv[0] == (c >> 8) && cv[1] == (c & 0xFF);
    }
    uint32_t c = crc32c(copy, len);
    return cl == 4 && cv[0] == (c >> 24) && cv[1] == ((c >> 16) & 0xFF) && cv[2] == ((c >> 8) & 0xFF) && cv[3] == (c & 0xFF);
}

typedef struct { int64_t type, num; int ntgt; int64_t tgt[8]; } secblk;

/* abstract security block (RFC 9172 3.6): [targets, context id, context flags, source, (params), results] */
static int asb(const uint8_t *d, size_t n, secblk *s, int *noncanon) {
    cbor_rd r = {d, n, 0, 0};
    uint64_t cnt, tn;
    int indef;
    if (cbor_array(&r, &cnt, &indef) || indef || cnt < 5 || cbor_array(&r, &tn, &indef) || indef) return -1;
    s->ntgt = 0;
    for (uint64_t i = 0; i < tn; i++) {
        int64_t t;
        if (cbor_uint(&r, &t)) return -1;
        if (s->ntgt < 8) s->tgt[s->ntgt++] = t;
    }
    int64_t ctx;
    if (cbor_uint(&r, &ctx)) return -1;
    *noncanon += r.noncanon;
    return (int)(ctx > 0x7fffffff ? 0x7fffffff : ctx);
}

int bp7_decode(const uint8_t *raw, size_t n, bp7_bundle *b, char *err, size_t errlen) {
    cbor_rd r = {raw, n, 0, 0};
    uint64_t cnt;
    int indef;
    memset(b, 0, sizeof *b);
    b->frag_offset = b->total_adu_len = -1;
    b->previous_node = b->age_ms = b->hop_limit = b->hop_count = -1;
    b->crc_ok = -1;
    b->sec_ctx = -1;
    int64_t nums[64];
    int nnums = 0, last_type = -1, noncanon = 0;
    int64_t payload_num = -1;
    secblk sec[8];
    int nsec = 0;

    if (cbor_array(&r, &cnt, &indef)) return bad(err, errlen, "bundle is not a CBOR array", r.i);
    int outer_indef = indef;
    uint64_t outer_left = cnt;

    /* primary block */
    size_t pstart = r.i;
    if (cbor_array(&r, &cnt, &indef) || indef || cnt < 8 || cnt > 11)
        return bad(err, errlen, "bad primary block", pstart);
    if (cbor_uint(&r, &b->version) || cbor_uint(&r, &b->flags) || cbor_uint(&r, &b->crc_type))
        return bad(err, errlen, "bad primary fields", r.i);
    if (eid(&r, &b->dest) || eid(&r, &b->src) || eid(&r, &b->report_to))
        return bad(err, errlen, "bad endpoint id", r.i);
    uint64_t tn;
    if (cbor_array(&r, &tn, &indef) || indef || tn != 2 || cbor_uint(&r, &b->created_ms) ||
        cbor_uint(&r, &b->seq) || cbor_uint(&r, &b->lifetime_ms))
        return bad(err, errlen, "bad creation timestamp or lifetime", r.i);
    bp7_derive_flags(b);
    if (b->f_frag && (cbor_uint(&r, &b->frag_offset) || cbor_uint(&r, &b->total_adu_len)))
        return bad(err, errlen, "bad fragment fields", r.i);
    uint64_t want = 8 + (b->f_frag ? 2 : 0) + (b->crc_type ? 1 : 0);
    if (cnt != want) return bad(err, errlen, "primary block has the wrong number of fields", pstart);
    if (b->crc_type) {
        const uint8_t *cv;
        size_t cl;
        if (b->crc_type > 2 || cbor_bstr(&r, &cv, &cl) || cl != (b->crc_type == 1 ? 2u : 4u))
            return bad(err, errlen, "bad primary CRC field", r.i);
        size_t plen = r.i - pstart;
        uint8_t copy[1024];
        if (plen > sizeof copy) return bad(err, errlen, "primary block too large", pstart);
        memcpy(copy, raw + pstart, plen);
        memset(copy + (cv - (raw + pstart)), 0, cl);
        if (b->crc_type == 1) {
            uint16_t c = crc16_x25(copy, plen);
            b->crc_ok = cv[0] == (c >> 8) && cv[1] == (c & 0xFF);
        } else {
            uint32_t c = crc32c(copy, plen);
            b->crc_ok = cv[0] == (c >> 24) && cv[1] == ((c >> 16) & 0xFF) && cv[2] == ((c >> 8) & 0xFF) &&
                        cv[3] == (c & 0xFF);
        }
    }
    if (!outer_indef) outer_left--;

    /* canonical blocks */
    for (;;) {
        if (outer_indef) {
            if (r.i >= r.n) return bad(err, errlen, "bundle not terminated", r.i);
            if (cbor_at_break(&r)) { r.i++; break; }
        } else if (outer_left-- == 0) {
            break;
        }
        size_t bstart = r.i;
        int64_t type, num, bflags, bcrc;
        const uint8_t *data;
        size_t dlen;
        if (cbor_array(&r, &cnt, &indef) || indef || (cnt != 5 && cnt != 6) || cbor_uint(&r, &type) ||
            cbor_uint(&r, &num) || cbor_uint(&r, &bflags) || cbor_uint(&r, &bcrc) || cbor_bstr(&r, &data, &dlen))
            return bad(err, errlen, "bad canonical block", bstart);
        if (cnt == 6) {
            const uint8_t *cv;
            size_t cl;
            if (bcrc == 0 || bcrc > 2 || cbor_bstr(&r, &cv, &cl)) return bad(err, errlen, "bad block CRC field", r.i);
            if (block_crc_ok(raw + bstart, r.i - bstart, cv, cl, bcrc) == 0) b->blk_crc_bad++;
        } else if (bcrc != 0) {
            return bad(err, errlen, "block declares a CRC but has none", bstart);
        }
        b->n_blocks++;
        for (int k = 0; k < nnums; k++) if (nums[k] == num) { b->dup_blknum++; break; }
        if (nnums < 64) nums[nnums++] = num;
        last_type = (int)(type > 255 ? 255 : type);
        if (type == 1) {
            b->n_payload++;
            b->payload = data;
            b->payload_len = dlen;
            payload_num = num;
            continue;
        }
        int known = type == 6 || type == 7 || type == 10 || type == 11 || type == 12;
        if (!known) { b->unk_blocks++; if (bflags & 0x04) b->unk_delete++; }
        /* blocks added per hop (previous node, age, hop count) are exempt from the replicate rule */
        if (b->f_frag && b->frag_offset > 0 && type != 6 && type != 7 && type != 10 && !(bflags & 0x01)) b->nonrepl_ext++;
        if (b->n_ext < 16) b->ext_types[b->n_ext] = (uint8_t)(type > 255 ? 255 : type);
        b->n_ext++;
        cbor_rd in = {data, dlen, 0, 0};
        if (type == 6) {
            bp_eid e;
            if (eid(&in, &e) == 0) b->previous_node = e.scheme == 2 ? e.node : 0;
        } else if (type == 7) {
            int64_t age;
            if (cbor_uint(&in, &age) == 0) b->age_ms = age;
        } else if (type == 10) {
            uint64_t hn;
            int64_t lim, hc;
            if (cbor_array(&in, &hn, &indef) == 0 && !indef && hn == 2 && cbor_uint(&in, &lim) == 0 &&
                cbor_uint(&in, &hc) == 0) {
                b->hop_limit = lim;
                b->hop_count = hc;
            }
        } else if (type == 11 || type == 12) {
            if (type == 11) b->bib++;
            else b->bcb++;
            if (nsec < 8) {
                int ctx = asb(data, dlen, &sec[nsec], &noncanon);
                sec[nsec].type = type;
                sec[nsec].num = num;
                if (ctx < 0) b->sec_tgt_bad++;   /* a security block that does not parse names no valid target */
                else {
                    if (b->sec_ctx < 0) b->sec_ctx = ctx;
                    nsec++;
                }
            }
        }
        noncanon += in.noncanon;
    }
    b->trailing = r.n - r.i;
    b->payload_last = last_type == 1;
    b->payload_blknum_ok = payload_num == 1;
    for (int i = 0; i < nsec; i++)
        for (int t = 0; t < sec[i].ntgt; t++) {
            int64_t tg = sec[i].tgt[t];
            int present = tg == 0;
            for (int k = 0; k < nnums && !present; k++) present = nums[k] == tg;
            if (!present) b->sec_tgt_bad++;
            if (sec[i].type == 12 && tg == 0) b->bcb_on_primary++;
            if (sec[i].type == 11 && tg == payload_num) b->bib_on_payload = 1;
            for (int k = 0; k < nsec; k++)
                if (sec[i].type == 11 && sec[k].type == 12 && sec[k].num == tg) b->bib_on_bcb++;
        }
    b->cbor_canon = (noncanon + r.noncanon) == 0;
    return 0;
}
