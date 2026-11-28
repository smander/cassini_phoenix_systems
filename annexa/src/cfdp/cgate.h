/* The CFDP gate: a stream of CFDP PDUs through three tiers. T0 each PDU, T1 the transfer
 * it belongs to (with the gate's own shadow of the file), T2 the reassembled file. The
 * rules are Behavior Algebra over constraints/cfdp/cfdp.sem; the checking process is Behavior
 * Algebra too (constraints/cfdp/cgate.sem + cgate.ba), run by the same interpreter as the
 * other gates. The file is what is delivered or kept back. docs/cfdp-front-end.md. */
#ifndef CGATE_H
#define CGATE_H
#include <stddef.h>
#include <stdint.h>

typedef struct {
    int window;                       /* PDUs of a transfer in its T1 window, 2..CX_WIN */
    int max_records;                  /* verdict lines written for flagged PDUs; the rest are only counted */
    int max_xfers;                    /* transfers held at once, 1..16 */
    size_t max_file, max_segment;     /* the largest file the gate holds, the largest segment it accepts */
    size_t stack_bytes;
    uint64_t budget;
    double idle_close_s;              /* a transfer quiet this long is closed by cgate_tick (limits.idle_close_s; more than 0) */
    size_t hold_bytes;                /* octets of PDUs held for one transfer with a sink, at most (limits.hold_bytes) */
    /* policy constants of constraints/cfdp/cfdp.sem; -1 = not set */
    int64_t expect_src, expect_dst, allow_null_checksum, require_checksum;
    /* switches for what a sender may ask of this receiver (0 = flag it), and for the link */
    int64_t allow_absolute_destination;   /* a destination name that starts with '/' */
    int64_t allow_filestore_requests;     /* filestore requests in a Metadata PDU (create, delete, rename, ...) */
    int64_t allow_fault_override;         /* fault handler overrides in a Metadata PDU */
    int64_t allow_proxy_operations;       /* reserved "cfdp" messages to user: proxy and directory operations */
    int64_t class1_only;                  /* 1: a one-way unacknowledged link; acknowledged-mode traffic is flagged */
    int64_t max_repeats;                  /* Metadata, EOF or Finished PDUs accepted for a transfer after its end; more are flagged */
    int64_t max_options;                  /* options one PDU may carry (a receiver may keep only this many); more are flagged */
    /* "" = no content check; else a Sentinel-1 package: each complete file is also checked
       as a space packet file by the stream gate */
    char content_package[256];
    /* the packet check's settings, as `annexa-node s1 --config` reads them, and the annotation
       file of the cargo, as `--annot`. "" = the built-in settings and no annotation. Either
       needs content_package. */
    char content_config[256], content_annot[256];
} cgate_config;

void cgate_config_default(cgate_config *);
int cgate_config_load(const char *json_path, cgate_config *, char *why, size_t);
/* the policy switches present in `policy` (a parsed JSON object, or NULL) into the
 * configuration; a value the gate cannot use is an error that names `where` */
struct jval;
int cgate_config_policy(const struct jval *policy, cgate_config *, const char *where, char *why, size_t);

enum { CG_NONE = 0, CG_DELIVER, CG_QUARANTINE, CG_KEPT };
typedef struct {
    int64_t id, size, missing;
    uint64_t src, seq, diff_bytes;
    char name[128];
    int complete, cksum_type, cksum_ok, content_ok, known, size_ok, md5_ok, tainted, decision;
} cgate_file;

#define CG_RULES 48
#define CG_FILES 32
typedef struct {
    int version;
    int64_t pdus, malformed, stray, late, no_room, refused, nfiles_total, undecided, write_errors;
    int64_t flagged[3];
    int nfiles, delivered, quarantined, kept;
    cgate_file files[CG_FILES];       /* the first CG_FILES transfers, in order of their first PDU */
    int audit_violation, audit_error, errors;
    int64_t log_dropped;
    int64_t forwarded_pdus, held_pdus, hold_overflows;   /* with a sink: PDUs handed on, PDUs held, transfers too big to hold */
    int64_t closed;                   /* transfers closed so far, with a decision or without one */
    int64_t egress_overflows;         /* with a sink: times the forwarding queue was full (set by the daemon; egress.h) */
    int nrules;
    char rules[CG_RULES][64];
    int64_t hits[CG_RULES];
    double seconds;
} cgate_result;

/* Check one capture: records of a 4-octet big-endian length and one PDU. Logs go to
 * out_dir/gate/, delivered files to out_dir/inbox/, files kept back to out_dir/quarantine/.
 * 0 when the capture was judged, -1 with the reason otherwise. */
int cgate_run(const cgate_config *, const char *package_path, const char *capture, const char *out_dir, cgate_result *,
              char *why, size_t);

/* The same gate fed one PDU at a time, for a live link. cgate_run is open, every record of
 * the capture through cgate_pdu (or cgate_malformed_record), cgate_close and cgate_free.
 * The times given to cgate_pdu and cgate_tick are compared only with each other (a PDU's
 * time with a later tick's): one clock, in seconds, for both. The daemon uses a monotonic
 * one, so a wall clock set back or forward never closes a transfer early or keeps it open.
 * After cgate_close, cgate_pdu, cgate_malformed_record, cgate_tick, cgate_summary and
 * cgate_close return -1 ("the gate is closed") and write nothing. After one of them failed
 * in the checking process (the process stopped part way), the gate judges and hands on
 * nothing more: they return -1 with that first error, and cgate_close records the open
 * transfers without a decision (no event runs), writes the summary and returns -1. */
typedef struct cgate cgate;
/* the checks, the package, the interpreter and fresh output files; NULL with the reason */
cgate *cgate_open(const cgate_config *, const char *package_path, const char *out_dir, cgate_result *, char *why, size_t);
/* one record, received at `now` (seconds); a record longer than a PDU can be is malformed.
 * 0, or -1 with the reason in cgate_error */
int cgate_pdu(cgate *, const uint8_t *rec, size_t len, double now);
/* a record the capture format itself broke, for the reason given; it carries no time of
 * its own and is taken at the time of the record before */
int cgate_malformed_record(cgate *, const char *why);
/* closes every transfer whose last PDU came more than idle_close_s before `now`, as the
 * end of the input would; 0 or -1 */
int cgate_tick(cgate *, double now);
/* the end of the input: every open transfer closed, gate/summary.json written with
 * `source` as its capture; 0 or -1 */
int cgate_close(cgate *, const char *source);
/* gate/summary.json as it stands now, replacing the one before, with `source` as its
 * capture: for a live gate, after each decision (cgate_close writes the last one); 0 or -1 */
int cgate_summary(cgate *, const char *source);
const char *cgate_error(const cgate *);   /* why the last call returned -1 */
/* Where the PDUs that pass go, for a gate in the path. Each is the record as it was
 * received. Every PDU of an open transfer (its file's PDUs, and the directives that are no
 * part of the file: ACK, Prompt, NAK, ...) is held, up to hold_bytes for the transfer as
 * records of a 4-octet length and the PDU, and handed on in arrival order only when the
 * file is delivered; kept back, closed idle or open at the end, the held PDUs are dropped.
 * A PDU that T0 flagged in enforce mode is never handed on. A PDU of a transfer already
 * decided goes out at once only if that transfer was delivered; any other PDU checked at
 * T0 only (of no transfer the gate holds) goes out at once. With any tier in enforce mode,
 * a malformed record, a PDU whose body does not decode, a PDU of a transfer refused a slot
 * and file content after a delivery are never handed on: no tier in enforce mode judged
 * them. A transfer whose PDUs would pass hold_bytes is one the gate could not hold: never
 * handed on. Set once, before the first PDU; hold_bytes 1 to the configuration's
 * hold_bytes, reserved then. 0, or -1 with the reason in cgate_error. Without a sink
 * nothing is handed on. */
typedef void (*cgate_forward)(void *ctx, const uint8_t *pdu, size_t n);
int cgate_set_sink(cgate *, cgate_forward, void *ctx, size_t hold_bytes);
/* The dataset's pass plan (cfdp/passplan.h), set before the first PDU (later it is not
 * taken). The plan's limits and policy are not taken here: apply them to the configuration
 * with passplan_apply before cgate_open. The packet check of each complete file then takes its
 * settings and annotation from the plan, by the file's name, instead of content_config and
 * content_annot (and still needs content_package). A file the plan lists with settings null
 * gets no packet check; a file it does not list, or of another size than the plan's, is
 * rejected (content_ok 0: file_content_rejected). The plan must outlive the gate. */
struct passplan;
void cgate_set_pass_plan(cgate *, const struct passplan *);
void cgate_free(cgate *);
/* 0: nothing kept back and every complete file decided; 3: at least one file kept back;
 * 1: a self-audit violation or error, a transfer the gate could not hold (no free slot, or
 * with a sink more than hold_bytes), a complete file that got no decision, or a file that
 * could not be written */
int cgate_exit_code(const cgate_result *);
int cmd_cfdp(int argc, char **argv);
#endif
