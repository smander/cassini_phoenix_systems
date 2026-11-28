#include "gate/daemon.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "node/product_cop.h"
#include "gate/egress.h"
#include "plat/plat.h"
#include "util/hash.h"

typedef struct { char name[64]; uint64_t size; double since; int judged, seen; } dfile;
typedef struct { double at; char name[16]; int fired; } timer;
#include "ba/interp.h"

/* The ingress queue: one turn of the loop takes every datagram waiting on the socket
 * before it checks any, so a burst does not sit in the kernel's buffer (about 212 kB on
 * Linux) while the gate works. Preallocated ring. */
typedef struct { uint8_t *buf; size_t cap, head, used; int count; } inq;
typedef struct { uint32_t len; double t; char ip[46]; } qhdr;

static void q_put(inq *q, const void *p, size_t n) {
    const uint8_t *b = p;
    size_t tail = (q->head + q->used) % q->cap;
    for (size_t i = 0; i < n; i++) q->buf[(tail + i) % q->cap] = b[i];
    q->used += n;
}

static void q_get(inq *q, void *p, size_t n) {
    uint8_t *b = p;
    for (size_t i = 0; i < n; i++) b[i] = q->buf[(q->head + i) % q->cap];
    q->head = (q->head + n) % q->cap;
    q->used -= n;
}

struct gated {
    arena cfg_a, run_a, pkg_a[2], eg_a, in_a;
    egress *eg;
    inq q;       /* datagrams taken from the socket, waiting to be checked */
    double now;     /* time of the datagram or step being handled, seconds */
    int pkg_cur;
    gate_config cfg;
    package pkg[2];
    char config_path[512], runs[512], constraints[512], label[128], run_dir[700], out_dir[800];
    contact_plan plan;
    gate *g;
    int out_fd, in_fd;
    timer t[MAX_CONTACTS];
    int nt;
    dfile files[256];
    int nfiles;
    double last_resolve;
    size_t commands_done;
    int forwarded, open_failures;
    char failed_label[128];
    double failed_at;
};

static void udp_out(void *u, const uint8_t *b, size_t n) {
    gated *d = u;
    plat_udp_send(d->out_fd, d->cfg.udp_out_host, d->cfg.udp_out_port, b, n);
}

/* what the gate sent on, one line per datagram (gate/forwarded.jsonl, in the record budget):
   a relay that passes attacker bytes shows here even if the destination stops them later */
static void record_forward(gated *d, const part_rec *r, const uint8_t *raw, size_t n) {
    static bp7_bundle b;
    char err[96], hex[65] = "", line[512];
    if (bp7_decode(raw, n, &b, err, sizeof err) == 0) sha256_hex(b.payload, b.payload_len, hex);
    jw w = {line, sizeof line, 0, 0, 0};
    jw_obj(&w);
    jw_key(&w, "t"); jw_num(&w, d->now, 6);
    jw_key(&w, "source"); jw_str(&w, r->source);
    jw_key(&w, "ts_ms"); jw_int(&w, r->f[F_CREATED]);
    jw_key(&w, "seq"); jw_int(&w, r->f[F_SEQ]);
    jw_key(&w, "off"); jw_int(&w, r->f[F_OFF]);
    jw_key(&w, "len"); jw_int(&w, r->f[F_LEN]);
    jw_key(&w, "wire_len"); jw_int(&w, (int64_t)n);
    jw_key(&w, "payload_sha256"); jw_str(&w, hex);
    jw_end_obj(&w);
    if (!w.overflow && d->g) gate_record_line(d->g, "gate/forwarded.jsonl", line);
}

/* what the gate passes goes out through the paced egress queue, in order */
static void forward_live(void *u, const part_rec *r, const uint8_t *raw, size_t n) {
    gated *d = u;
    d->forwarded++;
    if (!raw || !d->cfg.udp_out_port) return;
    if (r) record_forward(d, r, raw, n);
    if (!d->eg || egress_send(d->eg, raw, n, d->now * 1000.0, udp_out, d)) udp_out(d, raw, n);
}

/* a product name usable as a file name in the inbox: no path, no hidden or parent names */
static int safe_name(const char *n) {
    if (!n[0] || n[0] == '.' || strlen(n) > 200) return 0;
    for (const char *c = n; *c; c++)
        if (*c == '/' || *c == '\\' || (unsigned char)*c < 0x20) return 0;
    return 1;
}

static void deliver_live(void *u, const char *path) {
    gated *d = u;
    char dir[1200], to[1400];
    const char *base = strrchr(path, '/');
    config_path(d->cfg.dir_out, d->run_dir, dir, sizeof dir);
    if (!dir[0]) return;
    plat_mkdir_p(dir);
    /* a Copernicus product goes to the application as published: its own name, no envelope */
    static uint8_t chunk[1 << 16];
    size_t n = 0;
    char name[256];
    if (plat_read_chunk(path, 0, chunk, 512, &n) == 0) {
        product_name(chunk, n, name);
        size_t hl = 4 + 1 + strlen(name) + 8;
        if (name[0] && safe_name(name) && snprintf(to, sizeof to, "%s/%s", dir, name) < (int)sizeof to) {
            /* never overwrite what the application already has: the same name again gets .1, .2, ... */
            for (int k = 1; plat_exists(to) && k < 1000; k++)
                if (snprintf(to, sizeof to, "%s/%.200s.%d", dir, name, k) >= (int)sizeof to) goto as_is;
            if (plat_exists(to)) goto as_is;
            int ok = 1;
            for (uint64_t off = hl;; off += n) {
                if (plat_read_chunk(path, off, chunk, sizeof chunk, &n)) { ok = 0; break; }
                if (!n) break;
                if (plat_append_bytes(to, chunk, n)) { ok = 0; break; }
            }
            if (ok) { remove(path); return; }
            remove(to);
        }
    }
as_is:
    snprintf(to, sizeof to, "%s/%s", dir, base ? base + 1 : path);
    plat_rename(path, to);
}

static void note(gated *d, const char *file, const char *what, const char *detail) {
    char p[1200], line[1024];
    if (!d->out_dir[0]) return;
    snprintf(p, sizeof p, "%s/gate", d->out_dir);
    plat_mkdir_p(p);
    snprintf(p, sizeof p, "%s/gate/%s", d->out_dir, file);
    jw w = {line, sizeof line, 0, 0, 0};
    jw_obj(&w);
    jw_key(&w, "t"); jw_num(&w, plat_wall(), 6);
    jw_key(&w, "event"); jw_str(&w, what);
    jw_key(&w, "detail"); jw_str(&w, detail);
    jw_end_obj(&w);
    if (!w.overflow) plat_append(p, line);
}

/* every uplink outcome, next to the package (status-nN.jsonl) and on stderr, run or no run:
   the campaign reads it to know which package and modes a gate is really running */
static void uplink_status(gated *d, const char *event, const package *p, const char *detail) {
    static const char *mode_name[2] = {"measure", "enforce"};
    char path[700], line[1024];
    const char *slash = strrchr(d->constraints, '/');
    snprintf(path, sizeof path, "%.*s/status-n%d.jsonl", slash ? (int)(slash - d->constraints) : 1,
             slash ? d->constraints : ".", d->cfg.node);
    jw w = {line, sizeof line, 0, 0, 0};
    jw_obj(&w);
    jw_key(&w, "t"); jw_num(&w, plat_wall(), 6);
    jw_key(&w, "node"); jw_int(&w, d->cfg.node);
    jw_key(&w, "event"); jw_str(&w, event);
    jw_key(&w, "version"); jw_int(&w, p ? p->version : -1);
    jw_key(&w, "modes");
    jw_arr(&w);
    for (int t = 0; t < 3; t++) jw_str(&w, p ? mode_name[p->t[t].mode ? 1 : 0] : "");
    jw_end_arr(&w);
    jw_key(&w, "detail"); jw_str(&w, detail ? detail : "");
    jw_end_obj(&w);
    if (!w.overflow) plat_append(path, line);
    fprintf(stderr, "annexa-node: %s: %s\n", event, line);
}

static int open_run(gated *d, const char *label, char *why, size_t wl) {
    if (d->g) gate_close(d->g);
    d->g = NULL;
    arena_reset(&d->run_a);
    snprintf(d->label, sizeof d->label, "%s", label);
    snprintf(d->run_dir, sizeof d->run_dir, "%s/%s", d->runs, label);
    snprintf(d->out_dir, sizeof d->out_dir, "%s/n%d", d->run_dir, d->cfg.node);
    char p[1200];
    config_path(d->cfg.contact_plan, d->run_dir, p, sizeof p);
    if (contacts_load(p, &d->plan)) {
        if (snprintf(why, wl, "contact plan missing, malformed or over %d contacts: %.150s", MAX_CONTACTS, p) < 0) why[0] = 0;
        return -1;
    }
    d->nt = 0;
    for (int i = 0; i < d->plan.n && d->nt < MAX_CONTACTS; i++) {
        if (d->plan.c[i].to != d->cfg.node) continue;
        timer *t = &d->t[d->nt++];
        t->at = d->plan.c[i].end + d->cfg.lim.checkpoint_delay;
        memcpy(t->name, d->plan.c[i].name, sizeof t->name);   /* both 16 bytes, NUL-terminated */
        t->name[sizeof t->name - 1] = 0;
        t->fired = 0;
    }
    d->nfiles = 0;
    gate_io io = {forward_live, deliver_live, d, 0};
    d->g = gate_open(&d->run_a, &d->cfg, &d->pkg[d->pkg_cur], &d->plan, d->run_dir, d->out_dir, &io, why, wl);
    return d->g ? 0 : -1;
}

/* the current run label, or "" */
static void current(const gated *d, char *label, size_t cap) {
    char p[700];
    uint8_t b[128];
    size_t n = 0;
    label[0] = 0;
    snprintf(p, sizeof p, "%s/CURRENT", d->runs);
    if (plat_read_file(p, b, sizeof b - 1, &n)) return;
    while (n && (b[n - 1] == '\n' || b[n - 1] == ' ' || b[n - 1] == '\r')) n--;
    b[n] = 0;
    snprintf(label, cap, "%s", (char *)b);
}

static int enforcing(const gated *d) {
    const package *p = &d->pkg[d->pkg_cur];
    return p->t[0].mode || p->t[1].mode || p->t[2].mode;
}

/* Open the current run's gate when CURRENT names a new run. A run that fails to open is
 * retried at most once a second, not on every datagram. */
static int check_run(gated *d, double now) {
    char label[128], why[256];
    current(d, label, sizeof label);
    if (!label[0]) {
        if (d->g) { gate_close(d->g); d->g = NULL; d->label[0] = 0; }
        return 0;
    }
    if (d->g && !strcmp(label, d->label)) return 0;
    if (!strcmp(label, d->failed_label) && now - d->failed_at < 1.0) return -1;
    if (open_run(d, label, why, sizeof why)) {
        fprintf(stderr, "annexa-node: run %s: %s\n", label, why);
        snprintf(d->failed_label, sizeof d->failed_label, "%s", label);
        d->failed_at = now;
        d->open_failures++;
        d->label[0] = 0;
        return -1;
    }
    d->failed_label[0] = 0;
    return 0;
}

gated *daemon_open(const char *config, const char *runs, const char *constraints, char *why, size_t wl) {
    static gated dd;
    gated *d = &dd;
    if (d->g) gate_close(d->g);
    arena_free(&d->cfg_a);
    arena_free(&d->run_a);
    arena_free(&d->pkg_a[0]);
    arena_free(&d->pkg_a[1]);
    arena_free(&d->eg_a);
    arena_free(&d->in_a);
    memset(d, 0, sizeof *d);
    d->in_fd = d->out_fd = -1;
    snprintf(d->config_path, sizeof d->config_path, "%s", config);
    snprintf(d->runs, sizeof d->runs, "%s", runs);
    if (arena_init(&d->cfg_a, 1 << 20) || config_load(&d->cfg_a, config, &d->cfg, why, wl)) return NULL;
    snprintf(d->constraints, sizeof d->constraints, "%.500s", constraints ? constraints : d->cfg.constraints);
    config_resolve_peers(&d->cfg);
    /* memory: one run arena (store, shadows, traces, logs), two package arenas (active and standby) */
    size_t per_set = (size_t)d->cfg.lim.max_frags * sizeof(part_rec) + 2 * d->cfg.lim.max_unit + sizeof(frag_set);
    size_t run_bytes = (size_t)d->cfg.lim.max_sets * per_set + (64u << 20);
    if (arena_init(&d->run_a, run_bytes) || arena_init(&d->pkg_a[0], 48u << 20) || arena_init(&d->pkg_a[1], 48u << 20)) {
        snprintf(why, wl, "out of memory");
        return NULL;
    }
    if (package_load(&d->pkg_a[0], d->constraints, plat_wall() > 1.7e9 ? plat_wall() : 1.8e9, &d->cfg, &d->pkg[0], why, wl))
        return NULL;
    uplink_status(d, "package loaded", &d->pkg[0], d->constraints);
    d->out_fd = plat_udp_bind(0);
    if (d->cfg.egress_rate) {
        if (arena_init(&d->eg_a, d->cfg.egress_queue + 4096) ||
            !(d->eg = egress_new(&d->eg_a, d->cfg.egress_queue, d->cfg.egress_rate))) {
            snprintf(why, wl, "out of memory for the egress queue");
            return NULL;
        }
    }
    size_t qcap = d->cfg.ingress_queue > (256u << 10) ? d->cfg.ingress_queue : (256u << 10);
    if (arena_init(&d->in_a, qcap + 4096) || !(d->q.buf = arena_alloc(&d->in_a, qcap))) {
        snprintf(why, wl, "out of memory for the ingress queue");
        return NULL;
    }
    d->q.cap = qcap;
    check_run(d, plat_wall());
    return d;
}

void daemon_set_constraints(gated *d, const char *p) { snprintf(d->constraints, sizeof d->constraints, "%s", p); }

static void run_commands(gated *d) {
    char p[600];
    const char *slash = strrchr(d->constraints, '/');
    snprintf(p, sizeof p, "%.*s/commands.jsonl", slash ? (int)(slash - d->constraints) : 1, slash ? d->constraints : ".");
    static uint8_t b[1 << 20], jm[1 << 16];
    size_t n = 0;
    if (!d->g || plat_read_file(p, b, sizeof b, &n)) return;
    size_t i = d->commands_done;
    while (i < n) {
        size_t j = i;
        while (j < n && b[j] != '\n') j++;
        if (j >= n) break;                     /* an unfinished last line waits for the next reload */
        arena a = {jm, sizeof jm, 0};
        char err[128];
        const jval *v = json_parse(&a, (const char *)b + i, j - i, err, sizeof err);
        if (v && gate_command(d->g, v)) note(d, "uplink.jsonl", "command refused", gate_error(d->g));
        else if (v) note(d, "uplink.jsonl", "command", json_str(json_get(v, "cmd"), ""));
        i = j + 1;
    }
    d->commands_done = i;
}

int daemon_reload(gated *d, char *why, size_t wl) {
    int sb = 1 - d->pkg_cur;
    arena_reset(&d->pkg_a[sb]);
    package *p = &d->pkg[sb];
    /* the process is load-checked whether or not a run is open: a package is never active unchecked.
       An older version than the active one is refused (a replayed old package would undo a fix);
       the same version may come again, e.g. with other modes. */
    int active = d->pkg[d->pkg_cur].version, rc = package_load(&d->pkg_a[sb], d->constraints,
                                                              plat_wall() > 1.7e9 ? plat_wall() : 1.8e9, &d->cfg, p, why, wl);
    if (rc == 0 && p->version < active) {
        snprintf(why, wl, "package v%d is older than the active v%d", p->version, active);
        rc = -1;
    }
    if (rc == 0 && (d->g ? gate_swap_package(d->g, p, &d->pkg_a[sb], why, wl)
                         : !interp_load(&d->pkg_a[sb], p->proc, p->gsem, gate_prim_names(), why, wl)))
        rc = -1;
    if (rc) {
        char m[400];
        snprintf(m, sizeof m, "refused: %s", why);
        note(d, "uplink.jsonl", "package refused", m);
        uplink_status(d, "package refused", p->version ? p : NULL, why);
        return -1;
    }
    d->pkg_cur = sb;
    char m[64];
    snprintf(m, sizeof m, "version %d", p->version);
    note(d, "uplink.jsonl", "package swapped", m);
    uplink_status(d, "package swapped", p, d->constraints);
    run_commands(d);
    return 0;
}

int daemon_inject(gated *d, const uint8_t *b, size_t n, const char *peer, double now) {
    d->now = now;
    if (d->eg) egress_drain(d->eg, now * 1000.0, udp_out, d);
    check_run(d, now);
    if (!config_peer_node(&d->cfg, peer) && now - d->last_resolve > 1.0) {
        config_resolve_peers(&d->cfg);
        d->last_resolve = now;
    }
    if (!d->g) {
        char label[128];
        current(d, label, sizeof label);
        /* a run is current but its gate could not open: enforce must not let anything through
           unchecked; measure (and no run at all) forwards unchanged, as in the recorded runs */
        if (label[0] && enforcing(d)) { note(d, "errors.jsonl", "dropped", "no gate open for the current run"); return 0; }
        forward_live(d, NULL, b, n);
        return 0;
    }
    if (gate_recv_raw(d->g, b, n, peer, now)) {
        note(d, "errors.jsonl", "recv", gate_error(d->g));
        /* measure: the datagram must still pass; enforce keeps it back */
        const package *p = &d->pkg[d->pkg_cur];
        if (!p->t[0].mode && !p->t[1].mode && !p->t[2].mode) forward_live(d, NULL, b, n);
    }
    return 0;
}

static void scan_cb(const char *name, uint64_t size, double mtime, void *ctx) {
    gated *d = ctx;
    (void)mtime;
    for (int i = 0; i < d->nfiles; i++)
        if (!strcmp(d->files[i].name, name)) {
            d->files[i].seen = 1;
            if (d->files[i].size != size) { d->files[i].size = size; d->files[i].since = -1; }
            return;
        }
    if (d->nfiles < 256) {   /* more waiting files are picked up once judged ones are pruned */
        dfile *f = &d->files[d->nfiles++];
        snprintf(f->name, sizeof f->name, "%s", name);
        f->size = size;
        f->since = -1;
        f->judged = 0;
        f->seen = 1;
    }
}

/* a unit too large to read whole: never judged, so measure delivers it as is and enforce
   quarantines it; either way it is logged once and not retried */
static void too_large(gated *d, const char *dir, dfile *f) {
    char from[1400], to[1400], m[200];
    snprintf(from, sizeof from, "%s/%s", dir, f->name);
    snprintf(m, sizeof m, "unit too large to judge: %s (%llu bytes)", f->name, (unsigned long long)f->size);
    note(d, "errors.jsonl", "oversize unit", m);
    if (enforcing(d)) {
        snprintf(to, sizeof to, "%s/gate/quarantine/units", d->out_dir);
        plat_mkdir_p(to);
        snprintf(to, sizeof to, "%s/gate/quarantine/units/%s", d->out_dir, f->name);
        plat_rename(from, to);
    } else {
        deliver_live(d, from);
    }
}

int daemon_step(gated *d, double now) {
    d->now = now;
    if (d->eg) egress_drain(d->eg, now * 1000.0, udp_out, d);
    check_run(d, now);
    if (!d->g) return 0;
    for (int i = 0; i < d->nt; i++)
        if (!d->t[i].fired && now >= d->t[i].at) {
            d->t[i].fired = 1;
            if (gate_contact_end(d->g, d->t[i].name, now)) note(d, "errors.jsonl", "contactEnd", gate_error(d->g));
        }
    if (gate_hold_expired(d->g, now)) note(d, "errors.jsonl", "holdExpired", gate_error(d->g));
    if (d->cfg.dir_in[0]) {
        char dir[1200];
        config_path(d->cfg.dir_in, d->run_dir, dir, sizeof dir);
        for (int i = 0; i < d->nfiles; i++) d->files[i].seen = 0;
        if (plat_scan(dir, "", scan_cb, d) == 0) {
            int keep = 0;   /* drop files that are gone (delivered or quarantined) */
            for (int i = 0; i < d->nfiles; i++)
                if (d->files[i].seen) d->files[keep++] = d->files[i];
            d->nfiles = keep;
        }
        for (int i = 0; i < d->nfiles; i++) {
                dfile *f = &d->files[i];
                if (f->judged) continue;
                if (f->since < 0) { f->since = now; continue; }
                if (now - f->since < 2.0) continue;
                static uint8_t u[1 << 20];
                size_t n = 0;
                char p[1400];
                snprintf(p, sizeof p, "%s/%s", dir, f->name);
                if (f->size > sizeof u) {
                    f->judged = 1;
                    if (!strcmp(d->cfg.product, "snt2")) { too_large(d, dir, f); continue; }
                    /* a product: the gate checks it by streaming the file (MD5 in chunks) */
                    if (gate_delivered(d->g, p, f->name, NULL, (size_t)f->size, now, now))
                        note(d, "errors.jsonl", "delivered", gate_error(d->g));
                    continue;
                }
                if (plat_read_file(p, u, sizeof u, &n)) continue;
                f->judged = 1;
                if (gate_delivered(d->g, p, f->name, u, n, now, now)) note(d, "errors.jsonl", "delivered", gate_error(d->g));
            }
    }
    return 0;
}

gate *daemon_gate(gated *d) { return d->g; }
int daemon_forwarded(const gated *d) { return d->forwarded; }

void daemon_close(gated *d) {
    if (d->eg) egress_drain(d->eg, 1e300, udp_out, d);   /* what was passed still goes */
    if (d->g) gate_close(d->g);
    d->g = NULL;
}

int daemon_listen(gated *d) {
    if (d->in_fd < 0) d->in_fd = plat_udp_bind(d->cfg.udp_in);
    return d->in_fd < 0 ? -1 : (int)plat_udp_port(d->in_fd);
}

/* take every datagram waiting on the socket into the queue, with its arrival time; stops
   when the queue has no room for a largest datagram (the rest stays in the kernel) */
static void take(gated *d) {
    static uint8_t tmp[65536];
    int ready = 0;
    while (d->q.used + sizeof(qhdr) + sizeof tmp <= d->q.cap && plat_poll(&d->in_fd, 1, 0, &ready) > 0 && ready) {
        qhdr h;
        uint16_t port;
        memset(&h, 0, sizeof h);
        long r = plat_udp_recv(d->in_fd, tmp, sizeof tmp, h.ip, &port);
        if (r < 0) break;
        h.len = (uint32_t)r;
        h.t = plat_wall();
        q_put(&d->q, &h, sizeof h);
        q_put(&d->q, tmp, (size_t)r);
        d->q.count++;
    }
}

int daemon_poll(gated *d, int timeout_ms) {
    static uint8_t buf[65536];
    int ready = 0, n = 0;
    if (!d->q.count) plat_poll(&d->in_fd, 1, timeout_ms, &ready);
    take(d);
    while (d->q.count && n < DAEMON_TURN_MAX) {     /* bounded, so timers and signals still run */
        qhdr h;
        q_get(&d->q, &h, sizeof h);
        q_get(&d->q, buf, h.len);
        d->q.count--;
        daemon_inject(d, buf, h.len, h.ip, h.t);
        if (++n % 16 == 0) take(d);      /* keep the kernel's buffer empty while checking */
    }
    daemon_step(d, plat_wall());
    return n;
}

int daemon_queued(const gated *d) { return d->q.count; }

int daemon_run(gated *d) {
    if (daemon_listen(d) < 0) { fprintf(stderr, "annexa-node: cannot bind udp port %d\n", d->cfg.udp_in); return 1; }
    plat_catch_signals();
    fprintf(stderr, "annexa-node: node %d listening on %d, forwarding to %s:%d\n", d->cfg.node, d->cfg.udp_in,
            d->cfg.udp_out_host, d->cfg.udp_out_port);
    for (;;) {
        int sig = plat_signals();
        if (sig & PLAT_SIGTERM) break;
        if (sig & PLAT_SIGHUP) {
            char why[256];
            if (daemon_reload(d, why, sizeof why)) fprintf(stderr, "annexa-node: uplink refused: %s\n", why);
        }
        int wait = d->q.count ? 0 : 200;
        int64_t next = d->eg ? egress_next_ms(d->eg, plat_wall() * 1000.0) : -1;
        if (next >= 0 && next < wait) wait = (int)next;
        daemon_poll(d, wait);
    }
    daemon_close(d);
    return 0;
}

int cmd_run(int argc, char **argv) {
    const char *config = NULL, *runs = "/work/runs", *cons = NULL;
    for (int i = 1; i + 1 < argc; i += 2) {
        if (!strcmp(argv[i], "--config")) config = argv[i + 1];
        else if (!strcmp(argv[i], "--runs")) runs = argv[i + 1];
        else if (!strcmp(argv[i], "--constraints")) cons = argv[i + 1];
        else { fprintf(stderr, "annexa-node run: unknown option %s\n", argv[i]); return 1; }
    }
    if (!config) { fprintf(stderr, "usage: annexa-node run --config F [--runs DIR] [--constraints PKG]\n"); return 1; }
    char why[256];
    gated *d = daemon_open(config, runs, cons, why, sizeof why);
    if (!d) { fprintf(stderr, "annexa-node run: %s\n", why); return 1; }
    return daemon_run(d);
}

int daemon_open_failures(const gated *d) { return d->open_failures; }
size_t daemon_egress_pending(const gated *d) { return d->eg ? egress_pending(d->eg) : 0; }
