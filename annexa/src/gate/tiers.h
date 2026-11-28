/* The check primitives of the tiers (checkP0..checkS2 of gate.sem): every rule of the
 * tier, in file order, on the tier's observed behaviour; every hit becomes a reason. */
#ifndef TIERS_H
#define TIERS_H
#include "node/package.h"
#include "node/trace.h"

#define BA_NODE 3   /* a node-wide finding: reported, never a taint */
enum { V_ACCEPT, V_FLAG, V_CLEAN_PARTIAL, V_CLEAN_COMPLETE, V_ERROR, V_MALFORMED };
typedef struct { int kind; char rule[64]; int first, last; } reason;
typedef struct {
    int tier, verdict, nreasons, error, npat, nspec, div0;
    reason r[24];
    uint64_t steps;
} tier_verdict;

typedef struct { const package *pkg; void *work; size_t work_bytes; uint64_t budget; } checker;

int checker_init(checker *, arena *, const package *, const limits *);
/* patterns_only: skip S rules (node-wide behaviour is not a set). 0, or -1 when a rule
 * ran out of budget or work area (v->error is set; the verdict becomes error). */
int check_tier(checker *, int tier, const ba_trace *, int patterns_only, tier_verdict *);
/* flag / clean from the counts and the tier's spec mode; incomplete: T1 partial set */
/* run only the rules of one kind (BA_PATTERN or BA_SPEC) of a tier */
int check_rules_kind(checker *, const pkg_tier *, const ba_trace *, int kind, tier_verdict *);
/* node-wide behaviour: P rules only; hits are added as BA_NODE reasons */
int check_node(checker *, const pkg_tier *, const ba_trace *, tier_verdict *);
void verdict_settle(const package *, tier_verdict *, int complete_or_unit);
const char *verdict_name(int);
#endif
