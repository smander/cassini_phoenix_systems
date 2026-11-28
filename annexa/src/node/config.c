#include "node/config.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "plat/plat.h"
#include "util/json.h"

static void copy(char *dst, size_t cap, const char *src) {
    size_t n = src ? strlen(src) : 0;
    if (n >= cap) n = cap - 1;
    if (n) memmove(dst, src, n);
    dst[n] = 0;
}

static int is_ipv4(const char *s) {
    int dots = 0;
    for (; *s; s++) {
        if (*s == '.') dots++;
        else if (*s < '0' || *s > '9') return 0;
    }
    return dots == 3;
}

int config_load(arena *a, const char *path, gate_config *c, char *err, size_t errlen) {
    static uint8_t buf[1 << 16];
    size_t n = 0;
    memset(c, 0, sizeof *c);
    if (plat_read_file(path, buf, sizeof buf, &n)) {
        snprintf(err, errlen, "cannot read %s", path);
        return -1;
    }
    size_t mark = a->used;
    const jval *v = json_parse(a, (const char *)buf, n, err, errlen);
    if (!v) return -1;
    c->node = (int)json_int(json_get(v, "node"), 0);
    if (c->node <= 0) {
        snprintf(err, errlen, "%s: node missing", path);
        return -1;
    }
    const jval *pe = json_get(v, "peers");
    for (size_t i = 0; i < json_len(pe) && c->npeers < 16; i++) {
        peer *p = &c->peers[c->npeers++];
        copy(p->host, sizeof p->host, json_key_at(pe, i));
        p->node = (int)json_int(json_at(pe, i), 0);
        if (is_ipv4(p->host)) copy(p->ip, sizeof p->ip, p->host);
    }
    const jval *ro = json_get(v, "routes");
    for (size_t i = 0; i < json_len(ro) && c->nroutes < 16; i++) {
        route *r = &c->routes[c->nroutes++];
        r->neighbour = atoi(json_key_at(ro, i));
        const jval *l = json_at(ro, i);
        for (size_t k = 0; k < json_len(l) && r->n < 16; k++) r->nodes[r->n++] = (int)json_int(json_at(l, k), 0);
    }
    copy(c->contact_plan, sizeof c->contact_plan, json_str(json_get(v, "contact_plan"), ""));
    copy(c->constraints, sizeof c->constraints, json_str(json_get(v, "constraints"), ""));
    copy(c->product, sizeof c->product, json_str(json_get(v, "product"), "snt2"));
    const jval *in = json_get(v, "ingress"), *out = json_get(v, "egress");
    c->udp_in = (uint16_t)json_int(json_get(in, "udp_in"), 0);
    copy(c->dir_in, sizeof c->dir_in, json_str(json_get(in, "dir_in"), ""));
    c->ingress_queue = (size_t)json_int(json_get(in, "queue_bytes"), 8 << 20);
    const char *uo = json_str(json_get(out, "udp_out"), "");
    const char *colon = strrchr(uo, ':');
    if (colon) {
        snprintf(c->udp_out_host, sizeof c->udp_out_host, "%.*s", (int)(colon - uo), uo);
        c->udp_out_port = (uint16_t)atoi(colon + 1);
    }
    copy(c->dir_out, sizeof c->dir_out, json_str(json_get(out, "dir_out"), ""));
    copy(c->quarantine, sizeof c->quarantine, json_str(json_get(out, "quarantine"), ""));
    c->egress_rate = (uint64_t)json_int(json_get(out, "rate_bytes_per_s"), 4000000);
    c->egress_queue = (size_t)json_int(json_get(out, "queue_bytes"), 8 << 20);
    const jval *l = json_get(v, "limits");
    c->lim.max_sets = (int)json_int(json_get(l, "max_sets"), 64);
    c->lim.max_frags = (int)json_int(json_get(l, "max_frags"), 64);
    c->lim.max_unit = (size_t)json_int(json_get(l, "max_unit"), 1 << 16);
    c->lim.max_events = (int)json_int(json_get(l, "max_events"), 160);
    c->lim.max_rules = (int)json_int(json_get(l, "max_rules"), 64);
    c->lim.stack_bytes = (size_t)json_int(json_get(l, "stack_bytes"), 8192);
    c->lim.budget = (uint64_t)json_int(json_get(l, "budget"), 1000000);
    c->lim.checkpoint_delay = json_num(json_get(l, "checkpoint_delay"), 2.0);
    const jval *p = json_get(v, "policy");
    c->pol.skew_ms = json_int(json_get(p, "skew_ms"), 5000);
    c->pol.max_lifetime_ms = json_int(json_get(p, "max_lifetime_ms"), 86400000);
    c->pol.max_total = json_int(json_get(p, "max_total"), 1 << 20);
    c->pol.max_open = json_int(json_get(p, "max_open"), 32);
    c->pol.max_hold_ms = json_int(json_get(p, "max_hold_ms"), 120000);
    c->pol.min_frag = json_int(json_get(p, "min_frag"), 64);
    c->pol.require_crc = (int)json_int(json_get(p, "require_crc"), 0);
    c->pol.require_bib = (int)json_int(json_get(p, "require_bib"), 0);
    c->pol.on_timeout = !strcmp(json_str(json_get(p, "on_timeout"), "quarantine"), "quarantine");
    c->lim.quarantine_bytes = (uint64_t)json_int(json_get(l, "quarantine_bytes"), 256ll << 20);
    c->lim.record_bytes = (uint64_t)json_int(json_get(l, "record_bytes"), 4ll << 30);
    a->used = mark;   /* the tree is not needed once copied */
    if (config_check_limits(&c->lim, err, errlen)) return -1;
    return 0;
}

int config_check_limits(const limits *l, char *err, size_t errlen) {
    const char *bad = NULL;
    if (l->max_sets < 1 || l->max_sets > CONFIG_MAX_SETS) bad = "max_sets must be 1..256";
    else if (l->max_frags < 1 || l->max_frags > CONFIG_MAX_FRAGS) bad = "max_frags must be 1..256";
    /* a set's T1 behaviour: one receiveFrag per part and a storeFrag per part plus two ends */
    else if (l->max_events < 2 * l->max_frags + 2) bad = "max_events must be at least 2 x max_frags + 2";
    else if (l->max_unit < 1) bad = "max_unit must be at least 1";
    else if (l->max_rules < 1) bad = "max_rules must be at least 1";
    else if (l->stack_bytes < 256) bad = "stack_bytes must be at least 256";
    else if (l->budget < 1) bad = "budget must be at least 1";
    if (!bad) return 0;
    snprintf(err, errlen, "limits: %s (max_sets %d, max_frags %d, max_events %d)", bad, l->max_sets, l->max_frags,
             l->max_events);
    return -1;
}

void config_resolve_peers(gate_config *c) {
    for (int i = 0; i < c->npeers; i++)
        if (!c->peers[i].ip[0] && plat_resolve(c->peers[i].host, c->peers[i].ip) != 0) c->peers[i].ip[0] = 0;
}

void config_add_peer(gate_config *c, const char *ip, int node) {
    if (c->npeers >= 16) return;
    peer *p = &c->peers[c->npeers++];
    copy(p->host, sizeof p->host, ip);
    copy(p->ip, sizeof p->ip, ip);
    p->node = node;
}

int config_peer_node(const gate_config *c, const char *ip) {
    for (int i = 0; i < c->npeers; i++)
        if (c->peers[i].ip[0] && !strcmp(c->peers[i].ip, ip)) return c->peers[i].node;
    return 0;
}

int config_routes_to(const gate_config *c, int neighbour, int node) {
    if (node == neighbour) return 1;
    for (int i = 0; i < c->nroutes; i++)
        if (c->routes[i].neighbour == neighbour)
            for (int k = 0; k < c->routes[i].n; k++)
                if (c->routes[i].nodes[k] == node) return 1;
    return 0;
}

void config_path(const char *tmpl, const char *run_dir, char *out, size_t cap) {
    const char *m = strstr(tmpl, "{run}");
    if (!m) snprintf(out, cap, "%s", tmpl);
    else snprintf(out, cap, "%.*s%s%s", (int)(m - tmpl), tmpl, run_dir, m + 5);
}
