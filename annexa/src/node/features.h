/* Part features: everything T0 knows about one arriving bundle or fragment, as the
 * integer fields of the BA action receiveFrag (docs/history/bp-features-and-attacks.md,
 * sections 1.1-1.7). Field names are the BA operand names in constraints/bp/bp.sem. */
#ifndef FEATURES_H
#define FEATURES_H
#include <stddef.h>
#include <stdint.h>
#include "bp/bp7.h"
#include "node/config.h"
#include "node/contacts.h"
#include "util/json.h"

#define PART_FIELDS(X) \
    X(OFF) X(LEN) X(TOTAL) X(HDR) X(HDR_MAGIC_OK) X(HDR_TYPE) X(HDR_SET) \
    X(VERSION) X(FLAGS) X(F_FRAG) X(F_ADMIN) X(F_MNF) X(F_APPACK) X(F_STATUSTIME) X(F_RPT) X(F_RESV) \
    X(CRC_TYPE) X(CRC_OK) X(DST_SCHEME) X(DST_NODE) X(DST_SVC) X(SRC_SCHEME) X(SRC_NODE) X(SRC_SVC) \
    X(RPT_NODE) X(RPT_SVC) X(CREATED) X(SEQ) X(LIFETIME) \
    X(N_BLOCKS) X(PREV_BLK) X(AGE) X(HOPS) X(HOP_LIMIT) X(BIB) X(BCB) \
    X(WIRE) X(PREV_CL) X(ARR) X(CONTACT) X(C_FROM) X(IN_WIN) X(W_ELAPSED) X(W_LEFT) X(C_BYTES) X(C_BUDGET) \
    X(REMAIN) X(FUTURE) X(AGE_GAP) X(NEXT_OUT) X(OPEN_SETS) X(DUP) \
    X(N_PAYLOAD) X(PAYLOAD_LAST) X(PAYLOAD_BLKNUM_OK) X(DUP_BLKNUM) X(UNK_BLOCKS) X(UNK_DELETE) X(BLK_CRC_BAD) \
    X(NONREPL_EXT) X(SEC_TGT_BAD) X(BCB_ON_PRIMARY) X(BIB_ON_BCB) X(BIB_ON_PAYLOAD) X(SEC_CTX) X(TRAILING) \
    X(CBOR_CANON) X(SRC_PLAUSIBLE)

#define PF_ENUM(n) F_##n,
enum { PART_FIELDS(PF_ENUM) F_COUNT };
#undef PF_ENUM
extern const char *const PART_FIELD_NAMES[F_COUNT];
int part_field_index(const char *name);          /* -1 if unknown */

typedef struct {
    int64_t f[F_COUNT];
    double arrival;                  /* Unix seconds */
    int node;
    char cl_src[46], source[32], payload_file[64], decode_error[96];
    uint8_t ext_types[16];
    int n_ext;
    /* shadow facts at this part's arrival (storeFrag fields) */
    int64_t ovl, ovl_diff, covered, prefix;
    int held;                        /* held back by the gate in enforce mode */
} part_rec;

/* SNT2 header fields for the part at offset 0 (or a whole bundle) from its payload */
void part_set_header(part_rec *, const uint8_t *payload, size_t len);

/* Node state at the moment of a part's arrival (catalog section 1.6). */
typedef struct {
    int64_t open_sets, dup;
    int64_t contact_bytes[33];       /* bytes received per contact index, 0 = outside any */
} node_state;

#define DTN_EPOCH_UNIX 946684800.0

void part_fill(part_rec *, const bp7_bundle *, const gate_config *, const contact_plan *, const node_state *,
               int prev_cl, double arrival, size_t wire);
void node_account(node_state *, const part_rec *);
int64_t next_out_ms(const contact_plan *, const gate_config *, int64_t dst_node, double now);
int part_json(const part_rec *, jw *);
#endif
