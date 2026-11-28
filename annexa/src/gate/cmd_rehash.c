/* annexa-node rehash PACKAGE.json: recompute the sha256 of every file a package names. */
#include <stdio.h>
#include "gate/cmds.h"
#include "node/package.h"

int cmd_rehash(int argc, char **argv) {
    char why[256];
    if (argc < 2) { fprintf(stderr, "usage: annexa-node rehash PACKAGE.json ...\n"); return 1; }
    for (int i = 1; i < argc; i++)
        if (package_rehash(argv[i], why, sizeof why)) { fprintf(stderr, "%s: %s\n", argv[i], why); return 1; }
    return 0;
}
