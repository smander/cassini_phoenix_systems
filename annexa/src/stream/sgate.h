/* The stream gate: a Sentinel-1 packet file (one channel of one data take) through
 * three tiers. T0 each packet, T1 the window of the last packets, T2 each reassembled
 * ancillary block and the complete file. The rules are Behavior Algebra over
 * constraints/s1/s1.sem; the checking process is Behavior Algebra too (constraints/s1/
 * sgate.sem + sgate.ba), run by the same interpreter as the bundle gate. The file is
 * the unit that is delivered or kept back. docs/sentinel1-packet-front-end.md. */
#ifndef SGATE_H
#define SGATE_H
#include <stddef.h>
#include <stdint.h>

typedef struct {
    int window;                       /* packets in the T1 window, 2..SS_WIN */
    int max_records;                  /* verdict lines written for flagged packets; the rest are only counted */
    size_t stack_bytes;
    uint64_t budget;
    /* policy constants of constraints/s1/s1.sem; -1 = not known */
    int64_t expect_dtid, expect_ecc, expect_rxch, a_len_offset, r_min_km, r_max_km, v_min_ms, v_max_ms, max_dt_us;
} sgate_config;

void sgate_config_default(sgate_config *);
int sgate_config_load(const char *json_path, sgate_config *, char *why, size_t);
/* the same settings from a parsed object ({"limits": ..., "policy": ...}), as a pass plan
 * carries them for each file */
struct jval;
int sgate_config_from(const struct jval *, sgate_config *, char *why, size_t);
/* 0 when sgate_run can use the configuration's limits, -1 with the reason otherwise */
int sgate_config_check(const sgate_config *, char *why, size_t);

#define SG_RULES 48
typedef struct {
    int version;
    int64_t packets, bytes, malformed, skipped, trailing, a_records, a_stray, blocks, gaps, lost, dups, olders;
    int64_t flagged[3];               /* events a tier flagged */
    int known, size_ok, md5_ok;       /* the file against the catalogue; -1 = no entry or no catalogue */
    int tainted, delivered, quarantined, audit_violation, errors;
    int audit_error;                  /* the self-audit could not finish: never a clean audit */
    int64_t refills, log_dropped;     /* read-buffer refills; decision-log actions not kept */
    int nrules;
    char rules[SG_RULES][64];         /* every rule that fired */
    int64_t hits[SG_RULES];
    double seconds;
} sgate_result;

/* Check one packet file. annot_path may be NULL. name is the file's name in the
 * catalogue (NULL: the base name of isp_path). Logs go to out_dir/gate/. 0 when the
 * file was judged (see delivered / quarantined), -1 with the reason otherwise. */
int sgate_run(const sgate_config *, const char *package_path, const char *isp_path, const char *annot_path,
              const char *name, const char *out_dir, sgate_result *, char *why, size_t);
/* the command's exit code: 0 delivered, 3 kept back, 1 anything else (no decision, both,
 * a self-audit violation or error) */
int sgate_exit_code(const sgate_result *);
const char *const *sgate_prim_names(void);
int cmd_s1(int argc, char **argv);
#endif
