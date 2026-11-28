/* Fragment-set store: the parts of each unit held at this node, in arrival order.
 * Fixed slots from the arena: max_sets sets of max_frags parts. A full store refuses
 * (pool_full) instead of growing. Set indices stay valid until the next store_remove. */
#ifndef STORE_H
#define STORE_H
#include "node/features.h"
#include "node/shadow.h"

typedef struct {
    char source[32];
    int64_t created, seq;
    int n, overflow;
    double first_arrival;
    part_rec *recs;
    shadow sh;              /* this node's copy of the unit (lowest offset wins) */
    int shadow_err;         /* a payload could not be put (no fragment slot) */
    int64_t taint, flagged; /* set by the checking process */
    int64_t gid;            /* the gate's number for this set (decision log SET) */
    int decided, quarantined;
} frag_set;

typedef struct store store;

store *store_new(arena *, const limits *);
int store_add(store *, const part_rec *, int *set_idx);    /* 0, or -1 when a pool is full */
int store_find(const store *, const char *source, int64_t created, int64_t seq);
int store_nsets(const store *);
const frag_set *store_set(const store *, int i);
const part_rec *store_rec(const store *, int set, int k);
int64_t set_coverage(const store *, int set);
int64_t set_max_total(const store *, int set);
int64_t store_open_sets(const store *);
void store_remove(store *, int set);
/* this node's own copy of a delivered unit: identified by product name (pname, if any) or
 * by the SNT2 set id; 1 if any complete copy so identified equals the unit (bytes u, or the
 * file at path when u is NULL), 0 if copies exist but none equals it, -1 if there is none */
int store_shadow_match(const store *, const char *pname, int64_t snt2_set, const uint8_t *u, size_t n,
                       const char *path);
/* put the payload of part k of a set into the set's shadow; records OVL, OVL_DIFF,
 * COVERED, PREFIX on that part. 0, or -1 if the shadow has no room. */
int store_put_payload(store *, int set, int k, const uint8_t *payload, size_t len);
frag_set *store_set_rw(store *, int i);
/* DUP and OPEN_SETS for a part about to be filled */
void node_prepare(node_state *, const store *, const char *source, int64_t created, int64_t seq, int64_t off,
                  int64_t len);
/* a recorded features.jsonl line back into a part (replay); 0 ok, 1 record of a malformed datagram, -1 error */
int part_from_json(const jval *, const gate_config *, const contact_plan *, const store *, node_state *, part_rec *);
#endif
