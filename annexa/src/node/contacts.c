#include "node/contacts.h"
#include <stdio.h>
#include <string.h>
#include "plat/plat.h"
#include "util/json.h"

int contacts_load(const char *path, contact_plan *p) {
    static uint8_t buf[1 << 20];
    static uint8_t mem[1 << 22];
    size_t n = 0;
    char err[128];
    memset(p, 0, sizeof *p);
    if (plat_read_file(path, buf, sizeof buf, &n)) return -1;
    arena a = {mem, sizeof mem, 0};
    const jval *v = json_parse(&a, (const char *)buf, n, err, sizeof err);
    if (!v) return -1;
    p->T0 = json_num(json_get(v, "T0"), 0);
    const jval *cs = json_get(v, "contacts");
    if (json_len(cs) > MAX_CONTACTS) return -1;
    for (size_t i = 0; i < json_len(cs); i++) {
        const jval *c = json_at(cs, i);
        contact *k = &p->c[p->n++];
        snprintf(k->name, sizeof k->name, "%s", json_str(json_get(c, "name"), ""));
        k->from = (int)json_int(json_get(c, "from"), 0);
        k->to = (int)json_int(json_get(c, "to"), 0);
        k->rate = (int)json_int(json_get(c, "rate"), 0);
        k->start = json_num(json_get(c, "start"), 0);
        k->end = json_num(json_get(c, "end"), 0);
    }
    return 0;
}

int contact_at(const contact_plan *p, int to, double t, double tol, int prefer_from) {
    int any = 0;
    for (int i = 0; i < p->n; i++) {
        const contact *c = &p->c[i];
        if (c->to != to || t < c->start - tol || t > c->end + tol) continue;
        if (c->from == prefer_from) return i + 1;
        if (!any) any = i + 1;
    }
    return any;
}

int contacts_more(const contact_plan *p, int to, int from, double now) {
    int n = 0;
    for (int i = 0; i < p->n; i++)
        if (p->c[i].to == to && (from == 0 || p->c[i].from == from) && p->c[i].end > now) n++;
    return n;
}
