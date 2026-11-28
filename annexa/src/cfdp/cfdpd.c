#include "cfdp/cfdpd.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "cfdp/cgate.h"
#include "cfdp/passplan.h"
#include "gate/egress.h"
#include "plat/plat.h"
#include "util/pool.h"

#define INQ_BYTES (4u << 20)       /* datagrams taken from the socket, waiting to be checked */
#define EGRESS_MIN (1u << 20)      /* the egress queue: 4 x hold_bytes, at least this */
#define DGMAX 65536                /* the largest UDP datagram */

/* The ingress queue: one turn of the loop takes every datagram waiting on the socket before
 * it checks any, so a burst does not sit in the kernel's buffer while the gate works (as
 * gate/daemon.c). Preallocated ring of a header and the datagram. */
typedef struct { uint8_t *buf; size_t cap, head, used; int count; } inq;
typedef struct { uint32_t len; double t; } qhdr;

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

/* the arrival time of the oldest datagram in the queue, which is not empty; nothing taken */
static double q_oldest(const inq *q) {
    qhdr h;
    uint8_t *b = (uint8_t *)&h;
    for (size_t i = 0; i < sizeof h; i++) b[i] = q->buf[(q->head + i) % q->cap];
    return h.t;
}

struct cfdpd {
    arena a, pa;                  /* the daemon and its queues; the pass plan */
    cgate_config cfg;             /* the gate keeps a pointer to it: it lives as long as the gate */
    cgate_result res;
    cgate *g;
    passplan *pp;
    egress *eg;
    inq q;
    uint8_t *dg;                  /* one datagram out of the queue */
    int in_fd, out_fd;
    char ip[46];                  /* --forward, resolved once */
    uint16_t port;
    char source[32];              /* "udp:PORT": the summary's capture */
    double now;                   /* the time of the datagram or step being handled, seconds */
    int64_t seen[5];              /* the counts after() compares, as when the summary was last written */
    int ended, failed;            /* failed: the exit code is 1 */
    int stopped;                  /* a gate error: nothing more is read, judged or forwarded */
    int64_t send_errors;
};

static double mono_s(void) { return (double)plat_mono_ms() / 1000.0; }

static void udp_out(void *u, const uint8_t *b, size_t n) {
    cfdpd *d = u;
    if (plat_udp_send(d->out_fd, d->ip, d->port, b, n)) d->send_errors++;
}

/* the gate's sink: what it hands on goes out through the paced egress queue, in order. A
 * full queue is flushed in order first (egress.h); that is counted. egress_send refuses only
 * a datagram longer than 65,536 octets, and cfdpd_inject takes none (a UDP datagram is at
 * most 65,507): such a one is counted as not sent, never sent out of order. */
static void forward(void *u, const uint8_t *b, size_t n) {
    cfdpd *d = u;
    if (d->stopped) return;                  /* after a gate error the sink is detached */
    if (egress_send(d->eg, b, n, d->now * 1000.0, udp_out, d)) d->send_errors++;
    d->res.egress_overflows = (int64_t)egress_overflows(d->eg);
}

static void gate_failed(cfdpd *d, const char *what) {
    d->failed = 1;
    fprintf(stderr, "annexa-node cfdpd: %s: %s\n", what, cgate_error(d->g));
}

/* the first error of the gate on a datagram or a tick: the sink is detached (forward hands on
 * nothing more), nothing more is read or judged, and the loop ends; finish closes the gate
 * (which then judges nothing) and the exit code is 1. What the gate released before the
 * error is in the egress queue and still leaves. */
static void gate_stopped(cfdpd *d, const char *what) {
    d->stopped = 1;
    gate_failed(d, what);
}

/* the summary as it stands, after a transfer is decided (or closed without a decision) and
 * after a PDU is counted malformed, stray or refused (no_room, transfers_refused) */
static void after(cfdpd *d) {
    const cgate_result *r = &d->res;
    int64_t now[5] = {r->closed, r->malformed, r->stray, r->no_room, r->refused};
    if (!memcmp(now, d->seen, sizeof now)) return;
    memcpy(d->seen, now, sizeof now);
    if (cgate_summary(d->g, d->source)) gate_failed(d, "summary");
}

/* HOST:PORT, the port 1 to 65535 */
static int parse_forward(const char *f, char *host, size_t hcap, uint16_t *port, char *why, size_t wl) {
    const char *c = f ? strrchr(f, ':') : NULL;
    char *end = NULL;
    long p = c && c[1] ? strtol(c + 1, &end, 10) : -1;
    if (!c || c == f || (size_t)(c - f) >= hcap || !end || *end || p < 1 || p > 65535) {
        snprintf(why, wl, "--forward %s: not HOST:PORT (a port 1 to 65535)", f ? f : "(none)");
        return -1;
    }
    snprintf(host, hcap, "%.*s", (int)(c - f), f);
    *port = (uint16_t)p;
    return 0;
}

/* the configuration, the pass plan applied to it; the plan into `pa` */
static int load_config(const char *config, const char *pass_plan, const char *content, cgate_config *c, arena *pa,
                       passplan **pp, char *why, size_t wl) {
    if (config) {
        if (cgate_config_load(config, c, why, wl)) return -1;
    } else cgate_config_default(c);
    if (content) {
        if (strlen(content) >= sizeof c->content_package) {
            snprintf(why, wl, "--content-package: path longer than %zu octets", sizeof c->content_package - 1);
            return -1;
        }
        snprintf(c->content_package, sizeof c->content_package, "%s", content);
    }
    *pp = NULL;
    if (!pass_plan) return 0;
    int64_t size = plat_file_size(pass_plan);
    if (size < 0) { snprintf(why, wl, "cannot read %s", pass_plan); return -1; }
    if (arena_init(pa, (size_t)size * 8 + (1u << 20))) { snprintf(why, wl, "out of memory for the pass plan"); return -1; }
    /* the plan's limits and policy are fixed at cgate_open; a missing annotation would
       reject every file of its pass, so the daemon does not start */
    if (!(*pp = passplan_load(pa, pass_plan, why, wl)) || passplan_check_annots(*pp, why, wl)) return -1;
    passplan_apply(*pp, c);
    return 0;
}

cfdpd *cfdpd_open(const char *config, const char *package, const char *pass_plan, const char *content,
                  const char *out_dir, const char *fwd, uint64_t rate, char *why, size_t wl) {
    char host[256], ip[46];
    uint16_t port;
    cgate_config c;
    passplan *pp = NULL;
    arena a, pa;
    memset(&a, 0, sizeof a);
    memset(&pa, 0, sizeof pa);
    if (parse_forward(fwd, host, sizeof host, &port, why, wl)) return NULL;
    if (plat_resolve(host, ip)) { snprintf(why, wl, "--forward %s: cannot resolve %s", fwd, host); return NULL; }
    if (load_config(config, pass_plan, content, &c, &pa, &pp, why, wl)) { arena_free(&pa); return NULL; }
    size_t eq = 4 * c.hold_bytes > EGRESS_MIN ? 4 * c.hold_bytes : EGRESS_MIN;
    if (arena_init(&a, sizeof(cfdpd) + INQ_BYTES + DGMAX + eq + (1u << 16))) {
        snprintf(why, wl, "out of memory");
        arena_free(&pa);
        return NULL;
    }
    cfdpd *d = arena_alloc(&a, sizeof *d);   /* zeroed */
    d->a = a;                                /* from here on only d->a */
    d->pa = pa;
    d->cfg = c;
    d->pp = pp;
    d->in_fd = d->out_fd = -1;
    snprintf(d->ip, sizeof d->ip, "%s", ip);
    d->port = port;
    snprintf(d->source, sizeof d->source, "udp:unbound");
    d->q.cap = INQ_BYTES;
    d->q.buf = arena_alloc(&d->a, INQ_BYTES);
    d->dg = arena_alloc(&d->a, DGMAX);
    if (!(d->eg = egress_new(&d->a, eq, rate)) || !d->q.buf || !d->dg) { snprintf(why, wl, "out of memory"); goto out; }
    if ((d->out_fd = plat_udp_bind(0)) < 0) { snprintf(why, wl, "cannot open a udp socket to forward"); goto out; }
    if (!(d->g = cgate_open(&d->cfg, package, out_dir, &d->res, why, wl))) goto out;
    if (cgate_set_sink(d->g, forward, d, d->cfg.hold_bytes)) { snprintf(why, wl, "%s", cgate_error(d->g)); goto out; }
    if (d->pp) cgate_set_pass_plan(d->g, d->pp);
    return d;
out:
    d->ended = 1;                            /* nothing was judged: nothing to close */
    cfdpd_close(d);
    return NULL;
}

int cfdpd_inject(cfdpd *d, const uint8_t *b, size_t n, double now) {
    if (n > DGMAX || d->stopped) return -1;  /* not a UDP datagram: nothing that came off the link */
    d->now = now;
    egress_drain(d->eg, now * 1000.0, udp_out, d);
    if (cgate_pdu(d->g, b, n, now)) { gate_stopped(d, "pdu"); return -1; }
    after(d);
    return 0;
}

int cfdpd_step(cfdpd *d, double now) {
    d->now = now;
    egress_drain(d->eg, now * 1000.0, udp_out, d);
    if (d->stopped) return -1;
    if (cgate_tick(d->g, now)) { gate_stopped(d, "tick"); return -1; }
    after(d);
    return 0;
}

int cfdpd_listen(cfdpd *d, uint16_t port) {
    if (d->in_fd < 0 && (d->in_fd = plat_udp_bind(port)) < 0) return -1;
    int p = (int)plat_udp_port(d->in_fd);
    snprintf(d->source, sizeof d->source, "udp:%d", p);
    return p;
}

/* every datagram waiting on the socket into the queue, with its arrival time; stops when
 * the queue has no room for a largest datagram (the rest stays in the kernel) */
static void take(cfdpd *d) {
    int ready = 0;
    while (d->in_fd >= 0 && d->q.used + sizeof(qhdr) + DGMAX <= d->q.cap && plat_poll(&d->in_fd, 1, 0, &ready) > 0 && ready) {
        qhdr h;
        memset(&h, 0, sizeof h);
        long r = plat_udp_recv(d->in_fd, d->dg, DGMAX, NULL, NULL);
        if (r < 0) break;
        h.len = (uint32_t)r;
        h.t = mono_s();
        q_put(&d->q, &h, sizeof h);
        q_put(&d->q, d->dg, (size_t)r);
        d->q.count++;
    }
}

int cfdpd_poll(cfdpd *d, int timeout_ms) {
    int ready = 0, n = 0;
    if (d->stopped) return 0;                       /* after a gate error nothing more is read */
    if (d->in_fd >= 0 && !d->q.count) plat_poll(&d->in_fd, 1, timeout_ms, &ready);
    take(d);
    while (d->q.count && n < CFDPD_TURN_MAX && !d->stopped) {   /* bounded, so timers and signals still run */
        qhdr h;
        q_get(&d->q, &h, sizeof h);
        q_get(&d->q, d->dg, h.len);
        d->q.count--;
        cfdpd_inject(d, d->dg, h.len, h.t);
        if (++n % 16 == 0) take(d);                 /* keep the kernel's buffer empty while checking */
    }
    if (d->stopped) return n;
    /* with datagrams still queued, the time is that of the oldest: a transfer whose next PDU
       waits there was not quiet, however long this turn took */
    cfdpd_step(d, d->q.count ? q_oldest(&d->q) : mono_s());
    return n;
}

/* The end: no more reading; the open transfers closed as the end of a capture closes them
 * (incomplete: nothing of them forwarded); what was released before leaves at the rate (a
 * second SIGTERM or SIGINT sends the rest at once); the summary written. The exit code. */
static int finish(cfdpd *d) {
    if (d->ended) return 1;
    d->ended = 1;
    d->now = mono_s();
    /* after a gate error cgate_close judges nothing and returns -1 with that error, told already */
    if (cgate_close(d->g, d->source) && !d->stopped) gate_failed(d, "close");
    while (egress_pending(d->eg)) {
        int64_t wait = egress_next_ms(d->eg, mono_s() * 1000.0);
        if (plat_signals() & PLAT_SIGTERM) { egress_drain(d->eg, 1e300, udp_out, d); break; }
        if (wait > 0) plat_poll(&d->out_fd, 0, wait > 200 ? 200 : (int)wait, NULL);
        egress_drain(d->eg, mono_s() * 1000.0, udp_out, d);
    }
    if (d->res.egress_overflows)
        fprintf(stderr, "annexa-node cfdpd: forwarding queue full (%lld): what it held was sent at once, not at the rate\n",
                (long long)d->res.egress_overflows);
    if (d->send_errors) {
        fprintf(stderr, "annexa-node cfdpd: %lld datagrams could not be sent\n", (long long)d->send_errors);
        d->failed = 1;
    }
    int code = cgate_exit_code(&d->res);
    return d->failed ? 1 : code;
}

int cfdpd_run(cfdpd *d) {
    if (d->in_fd < 0) { fprintf(stderr, "annexa-node cfdpd: not listening\n"); return 1; }
    plat_catch_signals();
    for (;;) {
        if (plat_signals() & PLAT_SIGTERM) break;     /* SIGTERM or SIGINT; SIGHUP is ignored */
        if (d->stopped) break;                        /* a gate error: the end, exit 1 */
        int wait = d->q.count ? 0 : 200;
        int64_t next = egress_next_ms(d->eg, mono_s() * 1000.0);
        if (next >= 0 && next < wait) wait = (int)next;
        cfdpd_poll(d, wait);
    }
    return finish(d);
}

void cfdpd_close(cfdpd *d) {
    if (!d) return;
    finish(d);
    if (d->in_fd >= 0) plat_close(d->in_fd);
    if (d->out_fd >= 0) plat_close(d->out_fd);
    cgate_free(d->g);
    arena a = d->a, pa = d->pa;              /* the daemon lives in its own arena */
    arena_free(&pa);
    arena_free(&a);
}

int cmd_cfdpd(int argc, char **argv) {
    const char *package = NULL, *config = NULL, *plan = NULL, *content = NULL, *out = NULL, *fwd = NULL, *listen = NULL,
               *rate_s = "0";
    for (int i = 1; i + 1 < argc; i += 2) {
        const char *v = argv[i + 1];
        if (!strcmp(argv[i], "--package")) package = v;
        else if (!strcmp(argv[i], "--config")) config = v;
        else if (!strcmp(argv[i], "--pass-plan")) plan = v;
        else if (!strcmp(argv[i], "--content-package")) content = v;
        else if (!strcmp(argv[i], "--out-dir")) out = v;
        else if (!strcmp(argv[i], "--forward")) fwd = v;
        else if (!strcmp(argv[i], "--listen")) listen = v;
        else if (!strcmp(argv[i], "--rate")) rate_s = v;
        else { fprintf(stderr, "annexa-node cfdpd: unknown option %s\n", argv[i]); return 1; }
    }
    if (argc % 2 == 0) { fprintf(stderr, "annexa-node cfdpd: option %s has no value\n", argv[argc - 1]); return 1; }
    if (!package || !listen || !fwd || !out) {
        fprintf(stderr, "usage: annexa-node cfdpd --package P --listen PORT --forward HOST:PORT --out-dir D\n"
                        "                         [--config F] [--pass-plan F] [--content-package S1-PACKAGE] [--rate OCTETS_PER_S]\n"
                        "       CFDP PDUs over UDP, one per datagram, through the CFDP gate; a transfer's PDUs are held\n"
                        "       until its file is decided and forwarded only when it is delivered. --rate 0: no pacing.\n"
                        "       Runs until SIGTERM or SIGINT. exit 0 nothing kept back, 3 a file kept back, 1 error\n");
        return 1;
    }
    char *end = NULL;
    long port = strtol(listen, &end, 10);
    if (!listen[0] || *end || port < 0 || port > 65535) { fprintf(stderr, "annexa-node cfdpd: --listen %s: not a port\n", listen); return 1; }
    unsigned long long rate = strtoull(rate_s, &end, 10);
    if (!rate_s[0] || *end || rate_s[0] == '-') { fprintf(stderr, "annexa-node cfdpd: --rate %s: not octets per second\n", rate_s); return 1; }
    char why[256];
    cfdpd *d = cfdpd_open(config, package, plan, content, out, fwd, (uint64_t)rate, why, sizeof why);
    if (!d) { fprintf(stderr, "annexa-node cfdpd: %s\n", why); return 1; }
    int p = cfdpd_listen(d, (uint16_t)port);
    if (p < 0) {
        fprintf(stderr, "annexa-node cfdpd: cannot bind udp port %ld\n", port);
        d->ended = 1;                        /* it never listened: no summary */
        cfdpd_close(d);
        return 1;
    }
    plat_catch_signals();                    /* before the start line: a SIGTERM after it is always caught */
    printf("annexa-node cfdpd: listening on %d, forwarding to %s\n", p, fwd);
    fflush(stdout);
    int code = cfdpd_run(d);
    const cgate_result *r = &d->res;
    printf("%lld PDUs, %lld malformed, %d transfers: %d delivered, %d kept back, %d left incomplete; %lld PDUs forwarded\n",
           (long long)r->pdus, (long long)r->malformed, r->nfiles, r->delivered, r->quarantined, r->kept,
           (long long)r->forwarded_pdus);
    if (r->audit_violation || r->audit_error)
        fprintf(stderr, "annexa-node cfdpd: self-audit %s, see %s/gate/audit.jsonl\n", r->audit_violation ? "violation" : "error", out);
    cfdpd_close(d);
    return code;
}
