/* annexa-node: the multi-tier gates for CFDP, Sentinel-1 packets and bundles. See docs/architecture.md. */
#include <stdio.h>
#include <string.h>
#include "gate/cmds.h"
#include "gate/daemon.h"
#include "gate/replay.h"
#include "ccsds/s1fdbaq.h"
#include "cfdp/cfdpd.h"
#include "cfdp/cgate.h"
#include "stream/sgate.h"

typedef int (*subcmd)(int argc, char **argv);

static const struct { const char *name; subcmd fn; const char *help; } CMDS[] = {
    {"run", cmd_run, "run --config F            the gate daemon"},
    {"replay", cmd_replay, "replay --config F --run-dir D --at T   recorded capture through the tiers"},
    {"rehash", cmd_rehash, "rehash PACKAGE.json        recompute the sha256 of the files a package names"},
    {"match", cmd_match, "match --sem S --rules R --trace T     BA rules on one behaviour"},
    {"s1", cmd_s1, "s1 --package P --isp FILE --out-dir D   a Sentinel-1 packet file through the stream gate"},
    {"s1echo", cmd_s1echo, "s1echo check|index|decode ...   radar samples out of Sentinel-1 echo packets"},
    {"cfdp", cmd_cfdp, "cfdp --package P --pdus CAPTURE --out-dir D   CFDP PDUs through the CFDP gate"},
    {"cfdpd", cmd_cfdpd, "cfdpd --package P --listen PORT --forward HOST:PORT --out-dir D   the CFDP gate live over UDP"},
};

static int usage(void) {
    fprintf(stderr, "usage: annexa-node <subcommand> ...\n");
    for (size_t i = 0; i < sizeof CMDS / sizeof CMDS[0]; i++) fprintf(stderr, "  %s\n", CMDS[i].help);
    return 2;
}

int main(int argc, char **argv) {
    if (argc < 2) return usage();
    for (size_t i = 0; i < sizeof CMDS / sizeof CMDS[0]; i++)
        if (!strcmp(argv[1], CMDS[i].name)) return CMDS[i].fn(argc - 1, argv + 1);
    return usage();
}
