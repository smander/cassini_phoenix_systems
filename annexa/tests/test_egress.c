/* Egress pacing: a released set (many datagrams at once) leaves the gate at a set byte
 * rate, in order, so the next hop's UDP socket is not flooded. */
#include "t.h"
#include <stdint.h>
#include <stdlib.h>
#include "gate/egress.h"

static arena A;
static int sent, order_ok, last_id;
static size_t sent_bytes;

static void sink(void *ctx, const uint8_t *d, size_t n) {
    (void)ctx;
    int id = d[0] << 8 | d[1];
    if (id != last_id + 1) order_ok = 0;
    last_id = id;
    sent++;
    sent_bytes += n;
}

TEST(test_single_datagram_goes_at_once) {
    egress *e = egress_new(&A, 1 << 20, 4000000);
    sent = 0; last_id = 0; order_ok = 1;
    uint8_t d[600] = {0, 1};
    CHECK_EQ_INT(egress_send(e, d, sizeof d, 1000, sink, NULL), 0);
    CHECK_EQ_INT(sent, 1);                     /* nothing queued: no delay */
    CHECK_EQ_INT(egress_pending(e), 0);
}

TEST(test_burst_is_paced_in_order) {
    egress *e = egress_new(&A, 4 << 20, 4000000);   /* 4 MB/s: a 60 kB datagram every 15 ms */
    sent = 0; last_id = 0; order_ok = 1; sent_bytes = 0;
    static uint8_t d[60000];
    for (int i = 1; i <= 20; i++) {
        d[0] = (uint8_t)(i >> 8);
        d[1] = (uint8_t)i;
        CHECK_EQ_INT(egress_send(e, d, sizeof d, 0, sink, NULL), 0);
    }
    CHECK(sent <= 2);                          /* the rest waits */
    egress_drain(e, 50, sink, NULL);
    CHECK(sent >= 3 && sent <= 5);
    for (int t = 60; t <= 400; t += 10) egress_drain(e, t, sink, NULL);   /* as the daemon polls */
    CHECK_EQ_INT(sent, 20);
    CHECK(order_ok);
    CHECK_EQ_INT(egress_pending(e), 0);
    CHECK_EQ_INT(egress_next_ms(e, 400), -1);
}

TEST(test_full_queue_sends_rather_than_drops) {
    egress *e = egress_new(&A, 100000, 1000);      /* tiny queue, slow rate */
    sent = 0; last_id = 0; order_ok = 1;
    static uint8_t d[60000];
    for (int i = 1; i <= 3; i++) {
        d[0] = 0;
        d[1] = (uint8_t)i;
        egress_send(e, d, sizeof d, 0, sink, NULL);
    }
    for (int t = 0; t <= 1000000; t += 1000) egress_drain(e, t, sink, NULL);
    CHECK_EQ_INT(sent, 3);                     /* nothing lost: an overflow is sent at once and counted */
    CHECK(egress_overflows(e) >= 1);
    CHECK(order_ok);
}

TEST(test_late_drain_bursts_at_most_the_bucket) {
    egress *e = egress_new(&A, 4 << 20, 4000000);
    sent = 0; last_id = 0; order_ok = 1;
    static uint8_t d[60000];
    for (int i = 1; i <= 20; i++) {
        d[0] = 0;
        d[1] = (uint8_t)i;
        egress_send(e, d, sizeof d, 0, sink, NULL);
    }
    egress_drain(e, 10000, sink, NULL);        /* the daemon was busy for 10 s */
    CHECK(sent <= 4);                          /* 1 at once + 64 KiB of catch-up, not all 20 */
    CHECK(egress_next_ms(e, 10000) > 0);
}

int main(void) {
    arena_init(&A, 16 << 20);
    RUN(test_single_datagram_goes_at_once);
    RUN(test_burst_is_paced_in_order);
    RUN(test_full_queue_sends_rather_than_drops);
    RUN(test_late_drain_bursts_at_most_the_bucket);
    arena_free(&A);
    return T_DONE("test_egress");
}
