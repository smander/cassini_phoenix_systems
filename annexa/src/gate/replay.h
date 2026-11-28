/* annexa-node replay: a recorded capture through the tiers, without the network.
 * checkpoint set: features up to `at` -> T0 per part, store + shadow, then T1 on every
 * set and the node, and T2 on every complete shadow copy. delivered: T2 on the units ION
 * delivered (n3/delivered/testfileN). Writes tier1/, tier2/ and gate/ under out_dir. */
#ifndef REPLAY_H
#define REPLAY_H
#include <stddef.h>
typedef struct {
    const char *config, *package, *run_dir, *out_dir;
    double at;
    const char *checkpoint;
    int delivered;
} replay_opts;

int replay_run(const replay_opts *, char *why, size_t whylen);
int cmd_replay(int argc, char **argv);
#endif
