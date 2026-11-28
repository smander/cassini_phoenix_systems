#include "gate/egress.h"
#include <string.h>

#define EGRESS_BURST 65536.0   /* one product fragment: a Linux UDP socket holds ~212 kB */

struct egress {
    uint8_t *ring;
    size_t cap, head, used, count;
    double rate, next_free;     /* bytes per ms; earliest time the next datagram may go */
    double burst_ms;            /* catch-up allowed after a late drain: at most BURST bytes */
    uint64_t overflows;
};

egress *egress_new(arena *a, size_t cap, uint64_t rate) {
    egress *e = arena_alloc(a, sizeof *e);
    if (!e || !(e->ring = arena_alloc(a, cap ? cap : 1))) return NULL;
    e->cap = cap;
    e->rate = rate ? (double)rate / 1000.0 : 1e18;
    e->burst_ms = EGRESS_BURST / e->rate;
    return e;
}

static void put(egress *e, const void *p, size_t n) {
    const uint8_t *b = p;
    size_t tail = (e->head + e->used) % e->cap;
    for (size_t i = 0; i < n; i++) e->ring[(tail + i) % e->cap] = b[i];
    e->used += n;
}

static void get(egress *e, void *p, size_t n) {
    uint8_t *b = p;
    for (size_t i = 0; i < n; i++) b[i] = e->ring[(e->head + i) % e->cap];
    e->head = (e->head + n) % e->cap;
    e->used -= n;
}

/* Token bucket: the schedule advances by n/rate per datagram. A drain that comes late may
 * catch up, but only by EGRESS_BURST bytes, so a long gap never becomes a flood. */
static void go(egress *e, const uint8_t *d, size_t n, double now, egress_sink s, void *ctx) {
    s(ctx, d, n);
    double floor = now - e->burst_ms;
    e->next_free = (e->next_free > floor ? e->next_free : floor) + (double)n / e->rate;
}

static uint8_t scratch[65536];

static void pop_send(egress *e, double now, egress_sink s, void *ctx) {
    uint32_t n;
    get(e, &n, sizeof n);
    get(e, scratch, n);
    e->count--;
    go(e, scratch, n, now, s, ctx);
}

int egress_send(egress *e, const uint8_t *d, size_t n, double now, egress_sink s, void *ctx) {
    if (n > sizeof scratch) return -1;
    if (!e->count && now >= e->next_free) { go(e, d, n, now, s, ctx); return 0; }
    if (e->used + sizeof(uint32_t) + n > e->cap) {   /* full: flush in order, then this one */
        e->overflows++;
        while (e->count) pop_send(e, now, s, ctx);
        go(e, d, n, now, s, ctx);
        return 0;
    }
    uint32_t len = (uint32_t)n;
    put(e, &len, sizeof len);
    put(e, d, n);
    e->count++;
    return 0;
}

void egress_drain(egress *e, double now, egress_sink s, void *ctx) {
    while (e->count && now >= e->next_free) pop_send(e, now, s, ctx);
}

size_t egress_pending(const egress *e) { return e->count; }
uint64_t egress_overflows(const egress *e) { return e->overflows; }

int64_t egress_next_ms(const egress *e, double now) {
    if (!e->count) return -1;
    return e->next_free > now ? (int64_t)(e->next_free - now) + 1 : 0;
}
