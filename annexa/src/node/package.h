/* Constraint package (uplink): constraints/bp/gate-vN.json names the BA semantics file and,
 * per tier, a rule file (P patterns), a specification file (S rules) and their modes.
 * Every file is checked against its sha256 and the package against its validity
 * period before anything is used; a package that fails any check is refused whole. */
#ifndef PACKAGE_H
#define PACKAGE_H
#include "ba/ba.h"
#include "node/catalogue.h"
#include "node/config.h"

typedef enum { MODE_MEASURE = 0, MODE_ENFORCE = 1 } gate_mode;
typedef struct { ba_rules *rules, *specs; gate_mode mode, spec_mode; } pkg_tier;
typedef struct {
    int version;
    double valid_from, valid_until;
    ba_sem *sem;
    pkg_tier t[3];
    ba_sem *gsem;            /* the gate's actions (gate.sem) */
    ba_eqs *proc;            /* the checking process (gate.ba) */
    ba_rules *audit;         /* self-audit patterns over decision logs */
    catalogue *catalogue;    /* Copernicus products the dish checks (NULL: none uplinked) */
    char dir[256], path[256];
} package;

int package_load(arena *, const char *json_path, double now, const gate_config *, package *, char *why, size_t);
/* recompute every sha256 in a package file from the files it names, in place */
int package_rehash(const char *json_path, char *why, size_t);
#endif
