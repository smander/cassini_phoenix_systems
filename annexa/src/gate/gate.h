/* The gate at run time: the BA checking process (gate.ba) run by the interpreter, and
 * the C primitives of its actions (gate.sem). Inputs are the four events; outputs go
 * through gate_io, so the same code runs live (UDP, files) and in replay (recorded). */
#ifndef GATE_H
#define GATE_H
#include "gate/tiers.h"
#include "util/json.h"

typedef struct {
    void (*forward)(void *user, const part_rec *, const uint8_t *raw, size_t n);   /* raw NULL in replay */
    void (*deliver)(void *user, const char *unit_path);
    void *user;
    int replay;            /* 1: no features/payload records are written, outputs only reported */
} gate_io;

typedef struct gate gate;

const char *const *gate_prim_names(void);
gate *gate_open(arena *, const gate_config *, package *, const contact_plan *, const char *run_dir, const char *out_dir,
                const gate_io *, char *why, size_t);
int gate_recv_raw(gate *, const uint8_t *, size_t, const char *peer_ip, double now);
int gate_recv_record(gate *, const jval *rec, const uint8_t *payload, size_t n);
int gate_contact_end(gate *, const char *cp, double now);
int gate_hold_expired(gate *, double now);                 /* fires holdExpired for each set held too long */
int gate_delivered(gate *, const char *path, const char *name, const uint8_t *, size_t, double delivered_at, double now);
int gate_command(gate *, const jval *cmd);                 /* {"cmd": "release"|"drop", "set": [source, ts, seq]} */
int gate_swap_package(gate *, package *, arena *, char *why, size_t);   /* load-checked before the swap */
const char *gate_error(const gate *);
int gate_audit_violation(const gate *);
int gate_quarantined(const gate *);
int64_t gate_set_ts(const gate *, int64_t seq);
int64_t gate_pool_full(const gate *);
int gate_version(const gate *);
int64_t gate_log_overflows(const gate *);      /* decision logs too long to keep whole */
int64_t gate_quarantine_bytes(const gate *);   /* bytes written under quarantine/ */
int64_t gate_quarantine_dropped(const gate *); /* quarantined parts not kept (table or budget full) */
int64_t gate_records_dropped(const gate *);    /* measurement records not written (budget full) */
/* a measurement line into <out_dir>/<rel>, within the record budget: 0, or -1 if not kept */
int gate_record_line(gate *, const char *rel, const char *line);
void gate_close(gate *);
#endif
