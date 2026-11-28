/* Node configuration (config/gate-nN.json): who this node is, its neighbours, where
 * parts come in and go out, memory limits, and the policy constants rules may use. */
#ifndef CONFIG_H
#define CONFIG_H
#include <stddef.h>
#include <stdint.h>
#include "util/pool.h"

typedef struct {
    int max_sets, max_frags, max_events, max_rules;
    size_t max_unit, stack_bytes;
    uint64_t budget;
    double checkpoint_delay;
    uint64_t quarantine_bytes;   /* bytes the gate may write under quarantine/ (0: no limit) */
    uint64_t record_bytes;       /* bytes of measurement records: payloads, features, traces (0: no limit) */
} limits;

typedef struct {
    int64_t skew_ms, max_lifetime_ms, max_total, max_open, max_hold_ms, min_frag;
    int require_crc, require_bib;
    int on_timeout;          /* 0 release, 1 quarantine */
} policy_knobs;

typedef struct { char host[64]; char ip[46]; int node; } peer;
typedef struct { int neighbour, n; int nodes[16]; } route;

typedef struct {
    int node;
    peer peers[16];
    int npeers;
    route routes[16];
    int nroutes;
    char contact_plan[256], constraints[256], product[16];
    uint16_t udp_in, udp_out_port;
    char udp_out_host[64], dir_in[256], dir_out[256], quarantine[256];
    uint64_t egress_rate;    /* bytes/s the next hop is sent at; 0 = unpaced */
    size_t egress_queue;     /* bytes that may wait for the rate */
    size_t ingress_queue;    /* bytes of received datagrams that may wait to be checked */
    limits lim;
    policy_knobs pol;
} gate_config;

/* the store's set and fragment tables are walked through fixed 256-entry arrays */
#define CONFIG_MAX_SETS 256
#define CONFIG_MAX_FRAGS 256
int config_load(arena *, const char *path, gate_config *, char *err, size_t errlen);
/* limits the gate can run with (config_load and gate_open check them): 0, or -1 and why */
int config_check_limits(const limits *, char *err, size_t errlen);
void config_resolve_peers(gate_config *);              /* fill ip from host names */
void config_add_peer(gate_config *, const char *ip, int node);
int config_peer_node(const gate_config *, const char *ip);   /* 0 = unknown peer */
int config_routes_to(const gate_config *, int neighbour, int node);  /* node reachable via neighbour */
/* "{run}" in a configured path becomes run_dir */
void config_path(const char *tmpl, const char *run_dir, char *out, size_t cap);
#endif
