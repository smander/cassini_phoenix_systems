#include "node/features.h"
#include <math.h>
#include <stdio.h>
#include <string.h>
#include "node/product_snt2.h"
#include "util/sat.h"

#define PF_NAME(n) #n,
const char *const PART_FIELD_NAMES[F_COUNT] = {PART_FIELDS(PF_NAME)};
#undef PF_NAME

int part_field_index(const char *name) {
    for (int i = 0; i < F_COUNT; i++)
        if (!strcmp(PART_FIELD_NAMES[i], name)) return i;
    return -1;
}

int64_t next_out_ms(const contact_plan *p, const gate_config *c, int64_t dst, double now) {
    if (dst == c->node) return 0;
    double best = -1;
    for (int i = 0; i < p->n; i++) {
        const contact *k = &p->c[i];
        if (k->from != c->node || k->end <= now || !config_routes_to(c, k->to, (int)dst)) continue;
        double wait = k->start > now ? k->start - now : 0;
        if (best < 0 || wait < best) best = wait;
    }
    return best < 0 ? -1 : (int64_t)llround(best * 1000);
}

void part_fill(part_rec *r, const bp7_bundle *b, const gate_config *c, const contact_plan *p, const node_state *ns,
               int prev_cl, double arrival, size_t wire) {
    int64_t *f = r->f;
    memset(r, 0, sizeof *r);
    r->arrival = arrival;
    r->node = c->node;
    snprintf(r->source, sizeof r->source, "ipn:%lld.%lld", (long long)b->src.node, (long long)b->src.svc);
    f[F_OFF] = b->f_frag ? b->frag_offset : -1;
    f[F_LEN] = (int64_t)b->payload_len;
    f[F_TOTAL] = b->f_frag ? b->total_adu_len : -1;
    f[F_HDR] = f[F_HDR_MAGIC_OK] = f[F_HDR_TYPE] = f[F_HDR_SET] = -1;
    f[F_VERSION] = b->version;
    f[F_FLAGS] = b->flags;
    f[F_F_FRAG] = b->f_frag;
    f[F_F_ADMIN] = b->f_admin;
    f[F_F_MNF] = b->f_mnf;
    f[F_F_APPACK] = b->f_appack;
    f[F_F_STATUSTIME] = b->f_statustime;
    f[F_F_RPT] = b->f_rpt;
    f[F_F_RESV] = b->f_resv;
    f[F_CRC_TYPE] = b->crc_type;
    f[F_CRC_OK] = b->crc_ok;
    f[F_DST_SCHEME] = b->dest.scheme;
    f[F_DST_NODE] = b->dest.node;
    f[F_DST_SVC] = b->dest.svc;
    f[F_SRC_SCHEME] = b->src.scheme;
    f[F_SRC_NODE] = b->src.node;
    f[F_SRC_SVC] = b->src.svc;
    f[F_RPT_NODE] = b->report_to.node;
    f[F_RPT_SVC] = b->report_to.svc;
    f[F_CREATED] = b->created_ms;
    f[F_SEQ] = b->seq;
    f[F_LIFETIME] = b->lifetime_ms;
    f[F_N_BLOCKS] = b->n_blocks;
    f[F_PREV_BLK] = b->previous_node >= 0 ? b->previous_node : 0;
    f[F_AGE] = b->age_ms;
    f[F_HOPS] = b->hop_count;
    f[F_HOP_LIMIT] = b->hop_limit;
    f[F_BIB] = b->bib;
    f[F_BCB] = b->bcb;
    r->n_ext = b->n_ext < 16 ? b->n_ext : 16;
    memcpy(r->ext_types, b->ext_types, (size_t)r->n_ext);
    f[F_WIRE] = (int64_t)wire;
    f[F_PREV_CL] = prev_cl;
    f[F_ARR] = (int64_t)llround((arrival - p->T0) * 1000);
    int k = contact_at(p, c->node, arrival, 1.0, prev_cl);
    f[F_CONTACT] = k;
    if (k) {
        const contact *ct = &p->c[k - 1];
        f[F_C_FROM] = ct->from;
        f[F_IN_WIN] = 1;
        f[F_W_ELAPSED] = (int64_t)llround((arrival - ct->start) * 1000);
        f[F_W_LEFT] = (int64_t)llround((ct->end - arrival) * 1000);
        f[F_C_BUDGET] = (int64_t)llround(ct->rate * (ct->end - ct->start));
        f[F_C_BYTES] = (ns ? ns->contact_bytes[k] : 0) + (int64_t)wire;
    } else {
        f[F_W_ELAPSED] = f[F_W_LEFT] = -1;
    }
    int64_t now = (int64_t)llround((arrival - DTN_EPOCH_UNIX) * 1000);
    if (b->created_ms) {
        int64_t since = sat_sub(now, b->created_ms);   /* hostile times saturate (rules still see them) */
        f[F_REMAIN] = sat_sub(b->lifetime_ms, since);
        f[F_FUTURE] = sat_sub(b->created_ms, now);
        f[F_AGE_GAP] = b->age_ms >= 0 ? sat_sub(since, b->age_ms) : 0;
    } else {
        f[F_REMAIN] = sat_sub(b->lifetime_ms, b->age_ms >= 0 ? b->age_ms : 0);
    }
    f[F_NEXT_OUT] = next_out_ms(p, c, b->dest.node, arrival);
    f[F_OPEN_SETS] = ns ? ns->open_sets : 0;
    f[F_DUP] = ns ? ns->dup : 0;
    f[F_N_PAYLOAD] = b->n_payload;
    f[F_PAYLOAD_LAST] = b->payload_last;
    f[F_PAYLOAD_BLKNUM_OK] = b->payload_blknum_ok;
    f[F_DUP_BLKNUM] = b->dup_blknum;
    f[F_UNK_BLOCKS] = b->unk_blocks;
    f[F_UNK_DELETE] = b->unk_delete;
    f[F_BLK_CRC_BAD] = b->blk_crc_bad;
    f[F_NONREPL_EXT] = b->nonrepl_ext;
    f[F_SEC_TGT_BAD] = b->sec_tgt_bad;
    f[F_BCB_ON_PRIMARY] = b->bcb_on_primary;
    f[F_BIB_ON_BCB] = b->bib_on_bcb;
    f[F_BIB_ON_PAYLOAD] = b->bib_on_payload;
    f[F_SEC_CTX] = b->sec_ctx;
    f[F_TRAILING] = (int64_t)b->trailing;
    f[F_CBOR_CANON] = b->cbor_canon;
    /* is the source a node the routes put behind this neighbour? (-1: unknown neighbour) */
    f[F_SRC_PLAUSIBLE] = prev_cl ? config_routes_to(c, prev_cl, (int)b->src.node) : -1;
}

void node_account(node_state *ns, const part_rec *r) {
    int64_t k = r->f[F_CONTACT];
    if (k >= 0 && k <= 32) ns->contact_bytes[k] += r->f[F_WIRE];
}

static void eid(jw *w, const char *key, int64_t scheme, int64_t node, int64_t svc) {
    char s[48];
    if (scheme == 2) snprintf(s, sizeof s, "ipn:%lld.%lld", (long long)node, (long long)svc);
    else snprintf(s, sizeof s, "dtn:none");
    jw_key(w, key);
    jw_str(w, s);
}

static void opt(jw *w, const char *key, int64_t v) {
    jw_key(w, key);
    if (v < 0) jw_null(w);
    else jw_int(w, v);
}

int part_json(const part_rec *r, jw *w) {
    const int64_t *f = r->f;
    jw_obj(w);
    jw_key(w, "arrival");
    jw_num(w, r->arrival, 6);
    jw_key(w, "node");
    jw_int(w, r->node);
    jw_key(w, "prev_node_cl");
    if (f[F_PREV_CL]) jw_int(w, f[F_PREV_CL]);
    else jw_null(w);
    jw_key(w, "cl_src");
    jw_str(w, r->cl_src);
    jw_key(w, "wire_len");
    jw_int(w, f[F_WIRE]);
    if (r->decode_error[0]) {
        jw_key(w, "decode_error");
        jw_str(w, r->decode_error);
        jw_end_obj(w);
        return w->overflow ? -1 : 0;
    }
    jw_key(w, "version"); jw_int(w, f[F_VERSION]);
    jw_key(w, "flags"); jw_int(w, f[F_FLAGS]);
    jw_key(w, "is_fragment"); jw_bool(w, (int)f[F_F_FRAG]);
    jw_key(w, "is_admin"); jw_bool(w, (int)f[F_F_ADMIN]);
    jw_key(w, "crc_type"); jw_int(w, f[F_CRC_TYPE]);
    eid(w, "dest", f[F_DST_SCHEME], f[F_DST_NODE], f[F_DST_SVC]);
    eid(w, "source", f[F_SRC_SCHEME], f[F_SRC_NODE], f[F_SRC_SVC]);
    eid(w, "report_to", 2, f[F_RPT_NODE], f[F_RPT_SVC]);
    jw_key(w, "ts_ms"); jw_int(w, f[F_CREATED]);
    jw_key(w, "seq"); jw_int(w, f[F_SEQ]);
    jw_key(w, "lifetime_ms"); jw_int(w, f[F_LIFETIME]);
    opt(w, "frag_offset", f[F_OFF]);
    opt(w, "total_adu_len", f[F_TOTAL]);
    jw_key(w, "ext_blocks");
    jw_arr(w);
    for (int i = 0; i < r->n_ext; i++) jw_int(w, r->ext_types[i]);
    jw_end_arr(w);
    opt(w, "hop_count", f[F_HOPS]);
    opt(w, "hop_limit", f[F_HOP_LIMIT]);
    opt(w, "bundle_age_ms", f[F_AGE]);
    jw_key(w, "previous_node");
    if (f[F_PREV_BLK]) {
        char s[32];
        snprintf(s, sizeof s, "ipn:%lld.0", (long long)f[F_PREV_BLK]);
        jw_str(w, s);
    } else {
        jw_null(w);
    }
    jw_key(w, "primary_crc_ok");
    if (f[F_CRC_OK] < 0) jw_null(w);
    else jw_bool(w, (int)f[F_CRC_OK]);
    jw_key(w, "payload_len"); jw_int(w, f[F_LEN]);
    jw_key(w, "payload_file"); jw_str(w, r->payload_file);
    jw_key(w, "in_planned_contact"); jw_bool(w, f[F_IN_WIN] && f[F_C_FROM] == f[F_PREV_CL]);
    jw_key(w, "bib_present"); jw_bool(w, f[F_BIB] > 0);
    jw_key(w, "bcb_present"); jw_bool(w, f[F_BCB] > 0);
    jw_key(w, "f");
    jw_obj(w);
    for (int i = 0; i < F_COUNT; i++) {
        jw_key(w, PART_FIELD_NAMES[i]);
        jw_int(w, f[i]);
    }
    jw_end_obj(w);
    jw_end_obj(w);
    return w->overflow ? -1 : 0;
}

void part_set_header(part_rec *r, const uint8_t *p, size_t n) {
    if (r->f[F_OFF] > 0) return;
    snt2_hdr h;
    snt2_header(p, n, &h);
    r->f[F_HDR] = h.declared;
    r->f[F_HDR_MAGIC_OK] = h.magic_ok;
    r->f[F_HDR_TYPE] = h.type;
    r->f[F_HDR_SET] = h.set;
}
