/* A dataset's pass plan (pass-plan.json, written by prepare): what the link carries. Its
 * files, each with its size and the packet check's settings (or null: not packets), the
 * passes that carry them with each pass's annotation, the entities, the limits and the
 * policy switches. The CFDP gate takes from it what `annexa-node cfdp` takes from its
 * options: the policy, and each file's packet check. Only the plan itself is read; no other
 * file of the dataset folder is opened (the answers are never seen: an annotation named
 * answers.json is refused). */
#ifndef PASSPLAN_H
#define PASSPLAN_H
#include <stddef.h>
#include <stdint.h>
#include "cfdp/cgate.h"
#include "stream/sgate.h"
#include "util/pool.h"

typedef struct passplan passplan;

/* the plan at `path`, kept in the arena; NULL with the reason (a missing `files` names the
 * key). Unknown keys are ignored. */
passplan *passplan_load(arena *, const char *path, char *why, size_t);
/* expect_src, expect_dst, max_file and max_xfers from the plan's src, dst, max_file and
 * max_transfers, then the policy switches present in its policy; what the plan does not
 * name stays as it is. hold_bytes is raised to max_file + max_file/8 + 65536 when it is less. */
void passplan_apply(const passplan *, cgate_config *);
/* 1 when the plan has packet settings for the file `file_name`: *out filled from them (as
 * sgate_config_load reads them from a file) and *annot the annotation of the pass that
 * carries it (a path inside the plan's folder, joined to that folder), or NULL. 0 when the
 * plan lists the file with settings null (not packets: no packet check) or does not list it
 * (then passplan_listed is 0 too, and the gate rejects the file). */
int passplan_content(const passplan *, const char *file_name, sgate_config *out, const char **annot);
/* 1 when the plan lists the file `file_name` with this size. With a plan, any other complete
 * file is kept back: a sender may not rename a packet file, or change its size, to skip its
 * packet check. */
int passplan_listed(const passplan *, const char *file_name, int64_t size);
/* 0 when every annotation the plan names is a file that can be read, -1 with its path
 * otherwise; for the daemon to call before it opens the gate */
int passplan_check_annots(const passplan *, char *why, size_t);
#endif
