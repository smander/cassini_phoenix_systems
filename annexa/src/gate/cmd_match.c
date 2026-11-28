/* annexa-node match --sem S --rules R --trace T [--budget N] [--work BYTES]
 * Checks every rule of R on every observed equation of T. Prints one line per hit:
 *   <equation> <rule> fired <first>..<last>          (pattern P)
 *   <equation> <rule> nonconformant at <event>       (specification S)
 * Exit: 0 nothing fired, 2 something fired, 1 error. The later central part checks
 * candidate rules with exactly this engine. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ba/ba.h"
#include "gate/cmds.h"
#include "plat/plat.h"

static uint8_t *slurp(const char *path, size_t *n) {
    static uint8_t bufs[3][1 << 22];
    static int next;
    uint8_t *b = bufs[next++ % 3];
    if (plat_read_file(path, b, sizeof bufs[0] - 1, n)) {
        fprintf(stderr, "annexa-node match: cannot read %s\n", path);
        return NULL;
    }
    b[*n] = 0;
    return b;
}

int cmd_match(int argc, char **argv) {
    const char *sem_p = NULL, *rules_p = NULL, *trace_p = NULL;
    uint64_t budget = 1000000;
    size_t work_bytes = 1 << 16;
    for (int i = 1; i + 1 < argc; i += 2) {
        if (!strcmp(argv[i], "--sem")) sem_p = argv[i + 1];
        else if (!strcmp(argv[i], "--rules")) rules_p = argv[i + 1];
        else if (!strcmp(argv[i], "--trace")) trace_p = argv[i + 1];
        else if (!strcmp(argv[i], "--budget")) budget = strtoull(argv[i + 1], NULL, 10);
        else if (!strcmp(argv[i], "--work")) work_bytes = strtoull(argv[i + 1], NULL, 10);
        else { fprintf(stderr, "annexa-node match: unknown option %s\n", argv[i]); return 1; }
    }
    if (!sem_p || !rules_p || !trace_p) {
        fprintf(stderr, "usage: annexa-node match --sem S --rules R --trace T [--budget N] [--work BYTES]\n");
        return 1;
    }
    arena a;
    char err[256];
    size_t n1, n2, n3;
    if (arena_init(&a, 256u << 20)) return 1;
    uint8_t *ts = slurp(sem_p, &n1), *tr = ts ? slurp(rules_p, &n2) : NULL, *tt = tr ? slurp(trace_p, &n3) : NULL;
    if (!tt) return 1;
    ba_sem *s = ba_sem_load(&a, (char *)ts, n1, err, sizeof err);
    if (!s) { fprintf(stderr, "%s: %s\n", sem_p, err); return 1; }
    ba_rules *r = ba_rules_load(&a, (char *)tr, n2, s, err, sizeof err);
    if (!r) { fprintf(stderr, "%s: %s\n", rules_p, err); return 1; }
    ba_eqs *q = ba_eqs_load(&a, (char *)tt, n3, s, err, sizeof err);
    if (!q) { fprintf(stderr, "%s: %s\n", trace_p, err); return 1; }
    void *work = arena_alloc(&a, work_bytes);
    if (!work) return 1;
    int hits = 0;
    for (int e = 0; e < ba_neqs(q); e++) {
        const ba_trace *t = ba_eq_trace(q, e);
        if (!t) continue;
        for (int k = 0; k < ba_nrules(r); k++) {
            ba_result res;
            if (ba_match(r, k, t, work, work_bytes, budget, &res)) {
                fprintf(stderr, "%s: rule %s: step budget or work area exhausted after %llu steps\n",
                        q->eq[e].name, ba_rule_name(r, k), (unsigned long long)res.steps);
                return 1;
            }
            if (!res.fired) continue;
            hits++;
            if (ba_rule_kind(r, k) == BA_SPEC) printf("%s %s nonconformant at %d\n", q->eq[e].name, ba_rule_name(r, k), res.first);
            else printf("%s %s fired %d..%d\n", q->eq[e].name, ba_rule_name(r, k), res.first, res.last);
        }
    }
    arena_free(&a);
    return hits ? 2 : 0;
}
