#include "cfdp/passplan.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "plat/plat.h"
#include "util/json.h"

#define PLANMAX (16 << 20)   /* a plan larger than this is not one prepare writes */

typedef struct {
    const char *name;
    const char *annot;       /* the annotation of the pass that carries it, from the working folder; NULL: none */
    int in_pass;             /* a pass names it: its annotation is set */
    int has;                 /* packet settings: the file is packets */
    int64_t size;
    sgate_config pc;
} pp_file;

struct passplan {
    int nfiles;
    pp_file *f;
    int has_src, has_dst, has_max_file, has_max_xfers;
    int64_t src, dst, max_file, max_xfers;
    const jval *policy;      /* checked when the plan was loaded */
};

/* a whole number of at least lo, or absent (null too): *has 0 */
static int whole(const jval *v, const char *key, int64_t lo, int64_t hi, int *has, int64_t *out, const char *path,
                 char *why, size_t wl) {
    const jval *x = json_get(v, key);
    *has = 0;
    if (!x || json_is_null(x)) return 0;
    if (x->type != J_NUM || !x->is_int || x->i < lo || x->i > hi) {
        snprintf(why, wl, "%s: %s must be a whole number from %lld to %lld", path, key, (long long)lo, (long long)hi);
        return -1;
    }
    *has = 1;
    *out = x->i;
    return 0;
}

static pp_file *find_file(const passplan *pp, const char *name) {
    for (int i = 0; i < pp->nfiles; i++)
        if (!strcmp(pp->f[i].name, name)) return &pp->f[i];
    return NULL;
}

/* one file of `files`: its size and its packet settings, checked now so that settings the
 * stream gate cannot use are an error before the first PDU, not a refusal of the file */
static int load_file(passplan *pp, int i, const jval *e, const char *path, char *why, size_t wl) {
    pp_file *f = &pp->f[i];
    char w[200];
    int has;
    f->name = e->key;
    f->size = -1;
    if (e->type != J_OBJ) { snprintf(why, wl, "%s: files.%s must be an object", path, f->name); return -1; }
    /* the size is required: a file of another size than the plan's is kept back */
    if (whole(e, "size", 0, INT64_MAX, &has, &f->size, path, why, wl) || !has) {
        snprintf(why, wl, "%s: files.%s.size must be a whole number of octets", path, f->name);
        return -1;
    }
    const jval *ps = json_get(e, "packet_settings");
    if (!ps || json_is_null(ps)) return 0;
    const jval *proto = json_get(ps, "protocol");
    if (ps->type != J_OBJ || (proto && (proto->type != J_STR || strcmp(proto->s, "s1-isp")))) {
        snprintf(why, wl, "%s: files.%s.packet_settings must be null or Sentinel-1 packet settings (protocol s1-isp)", path,
                 f->name);
        return -1;
    }
    if (sgate_config_from(ps, &f->pc, w, sizeof w) || sgate_config_check(&f->pc, w, sizeof w)) {
        snprintf(why, wl, "%s: files.%s.packet_settings: %s", path, f->name, w);
        return -1;
    }
    f->has = 1;
    return 0;
}

/* the annotation of each pass, for every file it carries, as a path from the working folder.
 * A file two passes give different annotations is an error: its packet check would be a guess. */
static int load_passes(arena *a, passplan *pp, const jval *passes, const char *path, char *why, size_t wl) {
    const char *slash = strrchr(path, '/');
    int dl = slash ? (int)(slash - path) + 1 : 0;    /* the plan's folder, with its '/' */
    for (size_t i = 0; i < json_len(passes); i++) {
        const jval *e = json_at(passes, i), *files = json_get(e, "files"), *an = json_get(e, "annot");
        if (e->type != J_OBJ || (files && files->type != J_ARR) || (an && !json_is_null(an) && an->type != J_STR)) {
            snprintf(why, wl, "%s: passes.%s must have a list of files and an annotation (a name or null)", path, e->key);
            return -1;
        }
        const char *annot = NULL;
        if (an && an->type == J_STR) {
            /* inside the plan's folder: the plan names no file elsewhere */
            if (!an->s[0] || an->s[0] == '/' || strstr(an->s, "..")) {
                snprintf(why, wl, "%s: passes.%s: the annotation must be a path inside the plan's folder "
                         "(not empty, not from '/', no '..')", path, e->key);
                return -1;
            }
            /* annexa never reads the answers, even when a plan names them as an annotation */
            const char *base = strrchr(an->s, '/');
            if (!strcmp(base ? base + 1 : an->s, "answers.json")) {
                snprintf(why, wl, "%s: passes.%s: the annotation may not be answers.json (annexa never reads the answers)",
                         path, e->key);
                return -1;
            }
            size_t n = (size_t)dl + strlen(an->s) + 1;
            char *p = arena_alloc(a, n);
            if (!p) { snprintf(why, wl, "out of memory"); return -1; }
            snprintf(p, n, "%.*s%s", dl, path, an->s);
            annot = p;
        }
        for (size_t k = 0; k < json_len(files); k++) {
            pp_file *f = find_file(pp, json_str(json_at(files, k), ""));
            if (!f) continue;                  /* not a file of the plan: nothing to check it with */
            if (f->in_pass && (!f->annot != !annot || (annot && strcmp(f->annot, annot)))) {
                snprintf(why, wl, "%s: passes give %s two annotations", path, f->name);
                return -1;
            }
            f->in_pass = 1;
            f->annot = annot;
        }
    }
    return 0;
}

passplan *passplan_load(arena *a, const char *path, char *why, size_t wl) {
    char err[128];
    size_t n = 0;
    int64_t size = plat_file_size(path);
    if (size < 0) { snprintf(why, wl, "cannot read %s", path); return NULL; }
    if (size > PLANMAX) { snprintf(why, wl, "%s: larger than %d MiB", path, PLANMAX >> 20); return NULL; }
    uint8_t *b = arena_alloc(a, (size_t)size + 1);
    passplan *pp = arena_alloc(a, sizeof *pp);
    if (!b || !pp) { snprintf(why, wl, "out of memory"); return NULL; }
    if (plat_read_file(path, b, (size_t)size + 1, &n)) { snprintf(why, wl, "cannot read %s", path); return NULL; }
    const jval *v = json_parse(a, (const char *)b, n, err, sizeof err);
    if (!v) { snprintf(why, wl, "%s: %s", path, err); return NULL; }
    const jval *files = json_get(v, "files"), *passes = json_get(v, "passes"), *pol = json_get(v, "policy");
    if (!files || files->type != J_OBJ) {
        snprintf(why, wl, "%s: no files (an object of each file's size and packet settings)", path);
        return NULL;
    }
    if ((passes && passes->type != J_OBJ && !json_is_null(passes)) || (pol && pol->type != J_OBJ && !json_is_null(pol))) {
        snprintf(why, wl, "%s: passes and policy must be objects", path);
        return NULL;
    }
    pp->nfiles = (int)json_len(files);
    pp->f = arena_alloc(a, sizeof(pp_file) * (pp->nfiles ? (size_t)pp->nfiles : 1));
    if (!pp->f) { snprintf(why, wl, "out of memory"); return NULL; }
    for (int i = 0; i < pp->nfiles; i++)
        if (load_file(pp, i, json_at(files, (size_t)i), path, why, wl)) return NULL;
    if (load_passes(a, pp, passes, path, why, wl)) return NULL;
    if (whole(v, "src", 0, INT64_MAX, &pp->has_src, &pp->src, path, why, wl) ||
        whole(v, "dst", 0, INT64_MAX, &pp->has_dst, &pp->dst, path, why, wl) ||
        whole(v, "max_file", 1, 64 << 20, &pp->has_max_file, &pp->max_file, path, why, wl) ||
        whole(v, "max_transfers", 1, INT32_MAX, &pp->has_max_xfers, &pp->max_xfers, path, why, wl))
        return NULL;
    cgate_config scratch;                      /* the policy is checked now: passplan_apply cannot fail */
    cgate_config_default(&scratch);
    if (cgate_config_policy(pol, &scratch, path, why, wl)) return NULL;
    pp->policy = pol;
    return pp;
}

void passplan_apply(const passplan *pp, cgate_config *c) {
    char why[200];
    if (pp->has_src) c->expect_src = pp->src;
    if (pp->has_dst) c->expect_dst = pp->dst;
    if (pp->has_max_file) {
        c->max_file = (size_t)pp->max_file;
        /* the hold must take the plan's largest file, or that file could never pass a sink */
        size_t need = c->max_file + c->max_file / 8 + 65536;
        if (c->hold_bytes < need) c->hold_bytes = need;
    }
    if (pp->has_max_xfers) c->max_xfers = (int)pp->max_xfers;
    cgate_config_policy(pp->policy, c, "", why, sizeof why);
}

int passplan_content(const passplan *pp, const char *file_name, sgate_config *out, const char **annot) {
    const pp_file *f = find_file(pp, file_name);
    *annot = NULL;
    if (!f || !f->has) return 0;
    *out = f->pc;
    *annot = f->annot;
    return 1;
}

int passplan_listed(const passplan *pp, const char *file_name, int64_t size) {
    const pp_file *f = find_file(pp, file_name);
    return f && f->size == size;
}

int passplan_check_annots(const passplan *pp, char *why, size_t wl) {
    for (int i = 0; i < pp->nfiles; i++) {
        const char *an = pp->f[i].annot;
        uint8_t one;
        size_t got = 0;
        /* there and readable: a folder or a file nobody may read is no annotation */
        if (an && (plat_file_size(an) < 0 || plat_read_chunk(an, 0, &one, 1, &got))) {
            snprintf(why, wl, "cannot read %s", an);
            return -1;
        }
    }
    return 0;
}
