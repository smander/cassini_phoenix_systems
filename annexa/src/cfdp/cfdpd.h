/* annexa-node cfdpd: the CFDP gate on a live link. CFDP PDUs come in over UDP, one per
 * datagram, and go through the same gate as annexa-node cfdp (cgate_pdu). The gate holds
 * each transfer's PDUs until T2 decides its file, then hands on all of them in arrival
 * order, or none; what it hands on leaves through the paced egress queue (gate/egress.h)
 * to --forward. A transfer quiet for idle_close_s is closed as incomplete (cgate_tick);
 * SIGTERM or SIGINT closes the rest the same way. gate/summary.json is rewritten after
 * every decision, and when a PDU is counted malformed, stray or refused. On the gate's first
 * error the daemon stops: it forwards nothing more, reads nothing more and exits 1. Every
 * time the gate sees comes from one monotonic clock, in seconds. Follows the bundle daemon
 * (gate/daemon.c) for the socket, the queue, signals and the poll loop. The daemon reads
 * only its config, its package and the pass plan. */
#ifndef CFDPD_H
#define CFDPD_H
#include <stddef.h>
#include <stdint.h>

typedef struct cfdpd cfdpd;

/* config (NULL = the built-in settings), the package, a pass plan (NULL = none), a
 * Sentinel-1 package for the packet check (NULL = none), where the gate writes, HOST:PORT
 * to forward to, and the forwarding rate in octets per second (0 = no pacing). With a pass
 * plan, its limits and policy are applied to the configuration before the gate opens, and
 * every annotation it names must be readable. NULL with the reason. */
cfdpd *cfdpd_open(const char *config, const char *package, const char *pass_plan, const char *content_package,
                  const char *out_dir, const char *forward, uint64_t rate, char *why, size_t);
/* one datagram, as if received at `now`; 0, or -1 when the gate failed on it or it is longer
 * than a UDP datagram can be (65,536 octets: then it is not judged). After the gate's first
 * error (on a datagram or a tick) the daemon has stopped: nothing more is judged or handed on
 * (-1), and the end's exit code is 1. */
int cfdpd_inject(cfdpd *, const uint8_t *, size_t, double now);
/* the timers: transfers quiet for idle_close_s closed (cgate_tick), the egress queue
 * drained as the rate allows; 0 or -1 (-1 too once the daemon has stopped) */
int cfdpd_step(cfdpd *, double now);
/* bind the input socket; the port it listens on, or -1 (port 0 = any free port) */
int cfdpd_listen(cfdpd *, uint16_t port);
/* one turn of the loop: wait up to timeout_ms for datagrams (not at all while some are
 * queued), take everything waiting into the queue, check at most CFDPD_TURN_MAX of them,
 * then a step at the arrival time of the oldest datagram still queued (now, when none is),
 * so a backlog never closes a transfer whose next PDU is waiting. The number of datagrams
 * checked; once the daemon has stopped, 0 and nothing is read. */
#define CFDPD_TURN_MAX 64
int cfdpd_poll(cfdpd *, int timeout_ms);
/* the poll loop until SIGTERM or SIGINT, or until the gate's first error, then the end as
 * cfdpd_close makes it: the exit code (cgate_exit_code, or 1 when the gate or the link failed) */
int cfdpd_run(cfdpd *);
/* the end of the input: reading stops, open transfers are closed as incomplete (nothing of
 * them forwarded), what was already released leaves at the rate, gate/summary.json is
 * written (with egress_overflows: how often the forwarding queue was full); then everything
 * is freed */
void cfdpd_close(cfdpd *);
int cmd_cfdpd(int argc, char **argv);
#endif
