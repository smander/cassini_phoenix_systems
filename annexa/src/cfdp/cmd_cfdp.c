/* annexa-node cfdp: one capture of CFDP PDUs through the CFDP gate. */
#include <stdio.h>
#include <string.h>
#include "cfdp/cgate.h"

/* a content option's path into its field: refused, not cut, when it does not fit */
static int put_path(char *to, size_t cap, const char *opt, const char *v) {
    if (!v) return 0;
    if (strlen(v) >= cap) {
        fprintf(stderr, "annexa-node cfdp: %s: path longer than %zu octets\n", opt, cap - 1);
        return -1;
    }
    snprintf(to, cap, "%s", v);
    return 0;
}

int cmd_cfdp(int argc, char **argv) {
    const char *package = NULL, *config = NULL, *pdus = NULL, *out = NULL, *content = NULL, *content_config = NULL,
               *content_annot = NULL;
    for (int i = 1; i + 1 < argc; i += 2) {
        const char *v = argv[i + 1];
        if (!strcmp(argv[i], "--package")) package = v;
        else if (!strcmp(argv[i], "--config")) config = v;
        else if (!strcmp(argv[i], "--pdus")) pdus = v;
        else if (!strcmp(argv[i], "--content-package")) content = v;
        else if (!strcmp(argv[i], "--content-config")) content_config = v;
        else if (!strcmp(argv[i], "--content-annot")) content_annot = v;
        else if (!strcmp(argv[i], "--out-dir")) out = v;
        else { fprintf(stderr, "annexa-node cfdp: unknown option %s\n", argv[i]); return 1; }
    }
    if (argc % 2 == 0) { fprintf(stderr, "annexa-node cfdp: option %s has no value\n", argv[argc - 1]); return 1; }
    if (!package || !pdus || !out) {
        fprintf(stderr, "usage: annexa-node cfdp --package P --pdus CAPTURE [--config F] --out-dir D\n"
                        "                        [--content-package S1-PACKAGE [--content-config S1-CONFIG] [--content-annot ANNOT]]\n"
                        "       CAPTURE: records of a 4-octet big-endian length and one CFDP PDU\n"
                        "       S1-CONFIG, ANNOT: the packet check's settings and the cargo's annotation, as annexa-node s1\n"
                        "       --config and --annot take them; each applies to every file of the capture\n"
                        "       exit 0 nothing kept back, 3 a file kept back, 1 error\n");
        return 1;
    }
    char why[256];
    cgate_config c;
    cgate_config_default(&c);
    if (config && cgate_config_load(config, &c, why, sizeof why)) { fprintf(stderr, "annexa-node cfdp: %s\n", why); return 1; }
    if (put_path(c.content_package, sizeof c.content_package, "--content-package", content) ||
        put_path(c.content_config, sizeof c.content_config, "--content-config", content_config) ||
        put_path(c.content_annot, sizeof c.content_annot, "--content-annot", content_annot))
        return 1;
    cgate_result r;
    if (cgate_run(&c, package, pdus, out, &r, why, sizeof why)) { fprintf(stderr, "annexa-node cfdp: %s\n", why); return 1; }
    static const char *dn[] = {"NO DECISION", "deliver", "kept back (quarantine)", "left incomplete"};
    printf("%lld PDUs, %lld malformed, %d transfers: %d delivered, %d kept back, %d left incomplete (package v%d, %.2f s)\n",
           (long long)r.pdus, (long long)r.malformed, r.nfiles, r.delivered, r.quarantined, r.kept, r.version, r.seconds);
    for (int i = 0; i < r.nfiles; i++)
        printf("  transfer %lld %s, %lld octets: %s\n", (long long)r.files[i].id, r.files[i].name, (long long)r.files[i].size,
               dn[r.files[i].decision]);
    for (int i = 0; i < r.nrules; i++) printf("  %-28s %lld\n", r.rules[i], (long long)r.hits[i]);
    if (r.errors) printf("  %d check errors (budget or work area)\n", r.errors);
    if (r.hold_overflows) printf("  %lld transfers too large to hold (hold_bytes)\n", (long long)r.hold_overflows);
    if (r.audit_violation || r.audit_error)
        fprintf(stderr, "annexa-node cfdp: self-audit %s, see %s/gate/audit.jsonl\n", r.audit_violation ? "violation" : "error", out);
    return cgate_exit_code(&r);
}
