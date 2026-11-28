/* One CFDP transfer as the gate holds it. The shadow file is assembled as the standard
 * tells a receiver to (CCSDS 727.0-B-5 4.6.1.2.7 a: "any repeated data shall be
 * discarded", so the first arrival wins), and unlike a receiver the gate compares
 * repeated data with what it holds. The first Metadata and the first EOF (No error) are
 * kept (4.6.1.2.4); later ones are compared with them. Fixed size, no allocation after
 * cxfer_new. */
#ifndef CFDP_XFER_H
#define CFDP_XFER_H
#include "cfdp/pdu.h"
#include "util/pool.h"

#define CX_WIN 8
enum { CX_META = 1, CX_SEG, CX_EOF };

/* what one stored PDU did to the transfer (the fields of metaPdu, storeSeg, eofPdu) */
typedef struct {
    int kind;
    int64_t last, first, same, size, cksum_type, eof_size, meta_size, cond, off, len, ovl, ovl_diff, new_bytes, beyond,
            have_meta, have_eof, covered, n_segs, max_end,
            hdr_same,        /* the PDU's header agrees with the first stored PDU of the transfer (4.6.1.2.2) */
            faults_ignored;  /* fault handler overrides to "ignore" in the transfer's Metadata */
} cx_step;

typedef struct {
    int used, have_meta, have_eof, cancelled, meta_cksum, wn, wnext;
    int have_hdr, hdr, faults_ignored;       /* the header of the first stored PDU, as one number */
    uint64_t src, seq, dst, meta_size, eof_size, covered, max_end, diff_bytes;
    int64_t id, taint, n_segs, n_pdus;
    uint32_t eof_cksum;
    char src_name[256], dst_name[256];
    uint8_t *shadow, *map;
    size_t cap;
    cx_step win[CX_WIN];
} cxfer;

cxfer *cxfer_new(arena *, size_t cap);                     /* cap: the largest file the gate can hold */
void cxfer_reset(cxfer *, uint64_t src, uint64_t seq, uint64_t dst, int64_t id);
void cxfer_meta(cxfer *, const cf_pdu *, cx_step *);
int cxfer_seg(cxfer *, const cf_pdu *, cx_step *);         /* -1 if part of it lies beyond the capacity */
void cxfer_eof(cxfer *, const cf_pdu *, cx_step *);
int cxfer_complete(const cxfer *);      /* Metadata, EOF (No error) and every octet of the file are here */
int64_t cxfer_size(const cxfer *);      /* the EOF's size, else the Metadata's, else the highest octet seen */
int64_t cxfer_missing(const cxfer *);   /* octets of the declared file not yet held */
const uint8_t *cxfer_file(const cxfer *);
uint64_t cxfer_diff_bytes(const cxfer *);
int cxfer_cksum_type(const cxfer *);
int cxfer_cancelled(const cxfer *);    /* an EOF reported an error (Cancel, ...): the transfer ended */    /* of the first Metadata; -1 if none yet */
int cxfer_window(const cxfer *, cx_step *out, int cap);    /* the last steps, oldest first; last = 1 on the newest */
#endif
