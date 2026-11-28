/* Observed behaviours: a part (T0), a fragment set (T1), the node's held bytes (T1,
 * node-wide) and a combined unit (T2), as BA traces over the actions of bp.sem.
 * Fields are filled by name; a field the semantics file lacks is an error. */
#ifndef TRACE_H
#define TRACE_H
#include "ba/ba.h"
#include "node/store.h"
#include "node/product_cop.h"

int trace_for_part(const ba_sem *, const part_rec *, ba_trace *);
/* arrivals in order, then the store view: boundary (0,0,T), parts by (offset, arrival),
 * boundary (T,0,T); T = the largest declared total; now gives SET_AGE */
int trace_for_set(const ba_sem *, const store *, int set, int more, double now, ba_trace *);
int trace_for_node(const ba_sem *, const store *, ba_trace *);
/* u may be NULL for a unit checked by streaming (SNT2 fields then stay absent); pf may be NULL */
int trace_for_unit(const ba_sem *, const uint8_t *, size_t, int src, int shadow_match, int64_t seq,
                   const prod_fields *pf, ba_trace *);
#endif
