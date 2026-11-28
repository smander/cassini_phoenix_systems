#include "node/catalogue.h"
#include <stdio.h>
#include <string.h>
#include "util/json.h"

struct catalogue { int n; cat_entry *e; };

static int is_md5(const char *s) {
    if (strlen(s) != 32) return 0;
    for (; *s; s++)
        if (!((*s >= '0' && *s <= '9') || (*s >= 'a' && *s <= 'f'))) return 0;
    return 1;
}

catalogue *catalogue_load(arena *a, const char *text, size_t n, char *err, size_t el) {
    const jval *v = json_parse(a, text, n, err, el);
    if (!v) return NULL;
    const jval *ps = json_get(v, "products");
    catalogue *c = arena_alloc(a, sizeof *c);
    if (!c || !(c->e = arena_alloc(a, sizeof(cat_entry) * (json_len(ps) ? json_len(ps) : 1)))) {
        snprintf(err, el, "out of memory");
        return NULL;
    }
    for (size_t i = 0; i < json_len(ps); i++) {
        const jval *p = json_at(ps, i);
        const char *name = json_str(json_get(p, "name"), ""), *md5 = json_str(json_get(p, "md5"), "");
        int64_t size = json_int(json_get(p, "size"), -1);
        if (!name[0] || strlen(name) > 255) { snprintf(err, el, "product %zu: bad name", i); return NULL; }
        if (size < 0) { snprintf(err, el, "product %s: no size", name); return NULL; }
        char low[33];
        snprintf(low, sizeof low, "%s", md5);
        for (char *q = low; *q; q++) if (*q >= 'A' && *q <= 'F') *q = (char)(*q - 'A' + 'a');
        if (!is_md5(low)) { snprintf(err, el, "product %s: md5 is not 32 hex digits", name); return NULL; }
        if (catalogue_find(c, name)) { snprintf(err, el, "duplicate product %s", name); return NULL; }
        cat_entry *e = &c->e[c->n++];
        snprintf(e->name, sizeof e->name, "%s", name);
        snprintf(e->id, sizeof e->id, "%s", json_str(json_get(p, "id"), ""));
        memcpy(e->md5, low, 33);
        e->size = size;
    }
    return c;
}

const cat_entry *catalogue_find(const catalogue *c, const char *name) {
    for (int i = 0; c && i < c->n; i++)
        if (!strcmp(c->e[i].name, name)) return &c->e[i];
    return NULL;
}

int catalogue_count(const catalogue *c) { return c ? c->n : 0; }
