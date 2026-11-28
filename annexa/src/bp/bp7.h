/* BPv7 (RFC 9171) decoder for the gate. It allocates nothing: payload points into the
 * caller's buffer. Absent optional values are -1. Wave 2 fields (block layout, block
 * CRCs, BPSec structure, canonical encoding) are added in plan Task 13. */
#ifndef BP7_H
#define BP7_H
#include <stddef.h>
#include <stdint.h>

typedef struct { int64_t scheme, node, svc; } bp_eid;   /* scheme 2 ipn, 1 dtn (dtn:none = node 0) */

typedef struct {
    int64_t version, flags, crc_type;
    int f_frag, f_admin, f_mnf, f_appack, f_statustime, f_rpt;
    int64_t f_resv;
    int crc_ok;                     /* 1 checks, 0 fails, -1 no CRC */
    bp_eid dest, src, report_to;
    int64_t created_ms, seq, lifetime_ms;
    int64_t frag_offset, total_adu_len;  /* -1 when not a fragment */
    int n_blocks, n_ext, n_payload;
    uint8_t ext_types[16];
    int64_t previous_node, age_ms, hop_limit, hop_count;
    int bib, bcb;
    const uint8_t *payload;
    size_t payload_len;
    size_t trailing;                /* bytes after the bundle's closing break */
    /* wave 2: block layout, block CRCs, replication, BPSec structure, encoding */
    int payload_last, payload_blknum_ok, dup_blknum, unk_blocks, unk_delete, blk_crc_bad, nonrepl_ext;
    int sec_tgt_bad, bcb_on_primary, bib_on_bcb, bib_on_payload;
    int64_t sec_ctx;                /* security context id of the first BIB/BCB, -1 if none */
    int cbor_canon;                 /* 1 if every head is the shortest encoding and inner items are definite */
} bp7_bundle;

/* fill the f_* flag fields from flags (used by the decoder and by record replay) */
void bp7_derive_flags(bp7_bundle *);
int bp7_decode(const uint8_t *raw, size_t n, bp7_bundle *out, char *err, size_t errlen);
#endif
