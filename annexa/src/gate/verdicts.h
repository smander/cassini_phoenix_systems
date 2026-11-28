/* Downlink records of verdicts (docs/bundle-gate.md section B8): the gate's own
 * gate/verdicts.jsonl, and the tier1/ and tier2/ forms of the recorded runs. */
#ifndef VERDICTS_H
#define VERDICTS_H
#include "gate/tiers.h"
#include "node/product_cop.h"
#include "util/json.h"

void gv_write(jw *, double t, int tier, const char *cp, const char *source, int64_t ts, int64_t seq,
              const tier_verdict *, const char *action, int version);
void t1_old_write(jw *, double t, const char *cp, int version, const frag_set *, const tier_verdict *, int more,
                  int64_t covered, int64_t total, const char *trace);
/* unit may be NULL (checked by streaming); pf may be NULL */
void t2_old_write(jw *, const char *file, double delivered_at, double t, int version, const uint8_t *unit, size_t n,
                  const prod_fields *pf,
                  const tier_verdict *);
#endif
