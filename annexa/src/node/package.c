#include "node/package.h"
#include <stdio.h>
#include <string.h>
#include "plat/plat.h"
#include "util/hash.h"
#include "util/json.h"

static uint8_t fbuf[1 << 22];

static int hash_file(const char *dir, const char *name, char hex[65]) {
    char p[512];
    size_t n = 0;
    snprintf(p, sizeof p, "%s/%s", dir, name);
    if (plat_read_file(p, fbuf, sizeof fbuf, &n)) return -1;
    sha256_hex(fbuf, n, hex);
    return 0;
}

static void dir_of(const char *path, char *dir, size_t cap) {
    const char *s = strrchr(path, '/');
    if (!s) snprintf(dir, cap, ".");
    else snprintf(dir, cap, "%.*s", (int)(s - path), path);
}

/* the file named by member `key` of `obj`, checked against `want`; text into fbuf */
static int checked(const char *dir, const char *name, const char *want, size_t *n, char *why, size_t wl) {
    char hex[65], p[512];
    snprintf(p, sizeof p, "%s/%s", dir, name);
    if (plat_read_file(p, fbuf, sizeof fbuf - 1, n)) { snprintf(why, wl, "cannot read %s", p); return -1; }
    fbuf[*n] = 0;
    sha256_hex(fbuf, *n, hex);
    if (!want || strcmp(hex, want)) { snprintf(why, wl, "%s does not match its sha256 in the package", name); return -1; }
    return 0;
}

static gate_mode mode_of(const jval *v) { return !strcmp(json_str(v, "measure"), "enforce") ? MODE_ENFORCE : MODE_MEASURE; }

int package_load(arena *a, const char *path, double now, const gate_config *cfg, package *p, char *why, size_t wl) {
    static uint8_t jbuf[1 << 16];
    size_t n = 0;
    char err[256];
    memset(p, 0, sizeof *p);
    snprintf(p->path, sizeof p->path, "%s", path);
    dir_of(path, p->dir, sizeof p->dir);
    if (plat_read_file(path, jbuf, sizeof jbuf, &n)) { snprintf(why, wl, "cannot read %s", path); return -1; }
    const jval *v = json_parse(a, (const char *)jbuf, n, err, sizeof err);
    if (!v) { snprintf(why, wl, "%s: %s", path, err); return -1; }
    if (strcmp(json_str(json_get(v, "format"), ""), "annexa-gate")) {
        snprintf(why, wl, "%s is not an annexa-gate package", path);
        return -1;
    }
    p->version = (int)json_int(json_get(v, "version"), 0);
    p->valid_from = json_num(json_get(v, "valid_from"), 0);
    p->valid_until = json_num(json_get(v, "valid_until"), 0);
    if (now < p->valid_from || now > p->valid_until) {
        snprintf(why, wl, "package v%d is outside its validity period", p->version);
        return -1;
    }
    const char *sem = json_str(json_get(v, "semantics"), "");
    if (checked(p->dir, sem, json_str(json_get(v, "semantics_sha256"), NULL), &n, why, wl)) return -1;
    if (!(p->sem = ba_sem_load(a, (const char *)fbuf, n, err, sizeof err))) {
        snprintf(why, wl, "%s: %s", sem, err);
        return -1;
    }
    if (cfg) {
        const policy_knobs *k = &cfg->pol;
        ba_set_const(p->sem, "SKEW_MS", k->skew_ms);
        ba_set_const(p->sem, "MAX_LIFETIME_MS", k->max_lifetime_ms);
        ba_set_const(p->sem, "MAX_TOTAL", k->max_total);
        ba_set_const(p->sem, "MAX_OPEN", k->max_open);
        ba_set_const(p->sem, "MAX_HOLD_MS", k->max_hold_ms);
        ba_set_const(p->sem, "MIN_FRAG", k->min_frag);
        ba_set_const(p->sem, "REQUIRE_CRC", k->require_crc);
        ba_set_const(p->sem, "REQUIRE_BIB", k->require_bib);
    }
    const char *tiers[3] = {"t0", "t1", "t2"};
    for (int t = 0; t < 3; t++) {
        const jval *tv = json_get(json_get(v, "tiers"), tiers[t]), *sh = json_get(tv, "sha256");
        if (!tv) { snprintf(why, wl, "package has no tier %s", tiers[t]); return -1; }
        const char *keys[2] = {"rules", "specs"};
        for (int k = 0; k < 2; k++) {
            const char *f = json_str(json_get(tv, keys[k]), NULL);
            if (!f) {
                if (k == 0) { snprintf(why, wl, "tier %s has no rules file", tiers[t]); return -1; }
                continue;
            }
            if (checked(p->dir, f, json_str(json_get(sh, keys[k]), NULL), &n, why, wl)) return -1;
            ba_rules *r = ba_rules_load(a, (const char *)fbuf, n, p->sem, err, sizeof err);
            if (!r) { snprintf(why, wl, "%s: %s", f, err); return -1; }
            if (k == 0) p->t[t].rules = r;
            else p->t[t].specs = r;
        }
        p->t[t].mode = mode_of(json_get(tv, "mode"));
        p->t[t].spec_mode = mode_of(json_get(tv, "spec_mode"));
    }
    /* the product catalogue (optional): checked like every other file of the package */
    const jval *cv = json_get(v, "catalogue");
    if (cv) {
        const char *cf = json_str(json_get(cv, "file"), "");
        if (checked(p->dir, cf, json_str(json_get(json_get(cv, "sha256"), "file"), NULL), &n, why, wl)) return -1;
        if (!(p->catalogue = catalogue_load(a, (const char *)fbuf, n, err, sizeof err))) {
            snprintf(why, wl, "%s: %s", cf, err);
            return -1;
        }
    }
    /* the checking process: its semantics, its equations, its audit */
    const jval *g = json_get(v, "gate"), *gs = json_get(g, "sha256");
    if (!g) { snprintf(why, wl, "package has no gate section (gate.sem, gate.ba, gate-audit.pat)"); return -1; }
    const char *f = json_str(json_get(g, "semantics"), "");
    if (checked(p->dir, f, json_str(json_get(gs, "semantics"), NULL), &n, why, wl)) return -1;
    if (!(p->gsem = ba_sem_load(a, (const char *)fbuf, n, err, sizeof err))) { snprintf(why, wl, "%s: %s", f, err); return -1; }
    f = json_str(json_get(g, "process"), "");
    if (checked(p->dir, f, json_str(json_get(gs, "process"), NULL), &n, why, wl)) return -1;
    if (!(p->proc = ba_eqs_load(a, (const char *)fbuf, n, p->gsem, err, sizeof err))) { snprintf(why, wl, "%s: %s", f, err); return -1; }
    f = json_str(json_get(g, "audit"), "");
    if (checked(p->dir, f, json_str(json_get(gs, "audit"), NULL), &n, why, wl)) return -1;
    if (!(p->audit = ba_rules_load(a, (const char *)fbuf, n, p->gsem, err, sizeof err))) { snprintf(why, wl, "%s: %s", f, err); return -1; }
    return 0;
}

/* ---- rehash ---- */
typedef struct { const char *dir; char hex[16][65]; int n, failed; char why[256]; } RH;

static const char *subst(const jval *parent, const char *key, const jval *v, void *ctx) {
    RH *h = ctx;
    (void)v;
    if (!key || !parent || h->n >= 16) return NULL;
    /* "semantics_sha256" next to "semantics", and members of a "sha256" object */
    size_t kl = strlen(key);
    const char *file = NULL;
    if (kl > 7 && !strcmp(key + kl - 7, "_sha256")) {
        char base[64];
        snprintf(base, sizeof base, "%.*s", (int)(kl - 7), key);
        file = json_str(json_get(parent, base), NULL);
    } else if (parent->key && !strcmp(parent->key, "sha256")) {
        return NULL;   /* rewritten as a whole below */
    }
    if (!file) return NULL;
    char *out = h->hex[h->n++];
    if (hash_file(h->dir, file, out)) { h->failed = 1; snprintf(h->why, sizeof h->why, "cannot read %s", file); }
    return out;
}

int package_rehash(const char *path, char *why, size_t wl) {
    static uint8_t jbuf[1 << 16], mem[1 << 20], out[1 << 16];
    static char dir[256];
    size_t n = 0;
    char err[256];
    if (plat_read_file(path, jbuf, sizeof jbuf, &n)) { snprintf(why, wl, "cannot read %s", path); return -1; }
    arena a = {mem, sizeof mem, 0};
    jval *v = json_parse(&a, (const char *)jbuf, n, err, sizeof err);
    if (!v) { snprintf(why, wl, "%s: %s", path, err); return -1; }
    dir_of(path, dir, sizeof dir);
    /* every "sha256" object: one member per file-valued sibling (rules, specs, process, ...) */
    static char hexes[64][65];
    int nh = 0;
    for (jval *top = v->first; top; top = top->next) {
        jval *groups[8];
        int ng = 0;
        if (top->type == J_OBJ && json_get(top, "sha256")) groups[ng++] = top;
        for (jval *c = top->type == J_OBJ ? top->first : NULL; c && ng < 8; c = c->next)
            if (c->type == J_OBJ && json_get(c, "sha256")) groups[ng++] = c;
        for (int g = 0; g < ng; g++) {
            jval *sh = (jval *)json_get(groups[g], "sha256");
            jval **tail = &sh->first;
            sh->first = NULL;
            sh->len = 0;
            for (jval *m = groups[g]->first; m; m = m->next) {
                if (m->type != J_STR || !strchr(m->s, '.') || nh >= 64) continue;
                if (strcmp(m->key, "rules") && strcmp(m->key, "specs") && strcmp(m->key, "process") &&
                    strcmp(m->key, "audit") && strcmp(m->key, "semantics") && strcmp(m->key, "file")) continue;
                if (hash_file(dir, m->s, hexes[nh])) { snprintf(why, wl, "cannot read %s", m->s); return -1; }
                jval *e = arena_alloc(&a, sizeof *e);
                if (!e) return -1;
                e->type = J_STR;
                e->key = m->key;
                e->s = hexes[nh++];
                *tail = e;
                tail = &e->next;
                sh->len++;
            }
        }
    }
    RH h = {dir, {{0}}, 0, 0, {0}};
    jw w = {(char *)out, sizeof out, 0, 0, 0};
    json_write_tree(&w, v, 1, subst, &h);
    if (h.failed) { snprintf(why, wl, "%s", h.why); return -1; }
    if (w.overflow) { snprintf(why, wl, "package too large"); return -1; }
    return plat_write(path, out, w.len);
}
