/* annexa-node run: the daemon. It turns sockets, timers, signals and delivered files into
 * the four events of gate.ba and makes no decisions itself. The run directory comes from
 * <runs>/CURRENT (re-read on each datagram; a new label starts a new store). Without a
 * current run it forwards every datagram unchanged. */
#ifndef DAEMON_H
#define DAEMON_H
#include "gate/gate.h"

typedef struct gated gated;

/* constraints: package path override (NULL = the config's) */
gated *daemon_open(const char *config, const char *runs_dir, const char *constraints, char *why, size_t);
int daemon_inject(gated *, const uint8_t *, size_t, const char *peer_ip, double now);   /* as if received */
int daemon_step(gated *, double now);          /* checkpoints, hold timeouts, delivered units */
int daemon_reload(gated *, char *why, size_t); /* SIGHUP: package (standby, verify, swap) and commands */
void daemon_set_constraints(gated *, const char *path);
/* bind the input socket; the port it listens on, or -1 */
int daemon_listen(gated *);
/* one turn of the loop: wait up to timeout_ms for datagrams (not at all while some are
 * queued), take everything that is waiting into the queue, check at most DAEMON_TURN_MAX
 * of them, then the timers, holds and the directory scan. The number of datagrams checked. */
#define DAEMON_TURN_MAX 64          /* datagrams checked in one turn of the loop, at most */
int daemon_queued(const gated *);   /* datagrams taken from the socket, not yet checked */
int daemon_poll(gated *, int timeout_ms);
int daemon_run(gated *);                       /* the poll loop, until SIGTERM */
gate *daemon_gate(gated *);
int daemon_forwarded(const gated *);
size_t daemon_egress_pending(const gated *);   /* datagrams waiting for the egress rate */
int daemon_open_failures(const gated *);
void daemon_close(gated *);
int cmd_run(int argc, char **argv);
#endif
