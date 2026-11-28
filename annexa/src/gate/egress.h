/* Egress pacing. A released set can be many datagrams at once; sending them back to back
 * floods the next hop's UDP socket (ION's induct dropped 11 of 17 product fragments in the
 * first enforce run). Datagrams leave at a set byte rate, in order. A datagram that finds
 * the queue empty and the rate unused goes at once, so measure mode still forwards at
 * once. The queue is preallocated; if it is full the queue is flushed and the datagram
 * sent anyway (counted): the gate never drops what it decided to pass. */
#ifndef EGRESS_H
#define EGRESS_H
#include <stddef.h>
#include <stdint.h>
#include "util/pool.h"

typedef struct egress egress;
typedef void (*egress_sink)(void *ctx, const uint8_t *, size_t);

egress *egress_new(arena *, size_t queue_bytes, uint64_t rate_bytes_per_s);
int egress_send(egress *, const uint8_t *, size_t, double now_ms, egress_sink, void *ctx);
void egress_drain(egress *, double now_ms, egress_sink, void *ctx);
size_t egress_pending(const egress *);            /* datagrams waiting */
int64_t egress_next_ms(const egress *, double now_ms);   /* ms until the next may go; -1 if none waits */
uint64_t egress_overflows(const egress *);
#endif
