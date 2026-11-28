/* Interpreter for the checking process: BA process equations (constraints/bp/gate.ba)
 * over the gate's actions (constraints/bp/gate.sem). The first equation is the start.
 * interp_event runs from a blocking point through one event to the next blocking
 * point: priority choice (first branch whose first action is enabled), pure effects
 * by the interpreter, the primitive by the caller's callback. No recursion at run time. */
#ifndef INTERP_H
#define INTERP_H
#include "ba/ba.h"

typedef struct interp interp;
/* called for each performed action after its pure effects; returns 0, or -1 to stop */
typedef int (*interp_run)(void *ctx, int act);

/* Load-time checks; NULL with the reason when one fails:
 *  - every action with a primitive effect has a C primitive (prim_names);
 *  - every cycle passes an event action (the process cannot spin);
 *  - every choice between non-event actions is exhaustive over the state it reads;
 *  - output actions come after their tier's check actions on every path. */
interp *interp_load(arena *, const ba_eqs *proc, const ba_sem *gate_sem, const char *const *prim_names, char *why,
                    size_t);
int interp_event(interp *, int64_t *state, int event_act, interp_run, void *ctx, char *why, size_t);
void interp_reset(interp *);
/* 1 if every event-started segment of the log is a path prefix of the process, 0 if
 * not, -1 if the budget ran out (preconditions are not evaluated) */
int interp_follows(const interp *, const ba_trace *, uint64_t budget);
#endif
