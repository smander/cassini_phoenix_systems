/* Shadow reassembly: the gate's own copy of a unit while its fragments arrive.
 * Overlap rule: for every byte, the fragment with the lowest offset covering it wins,
 * whatever the arrival order (what ION 4.2.0 was observed to keep; ties keep the first
 * arrival). The total is the first fragment's declared total, as ION uses it. Memory
 * is the caller's: one data buffer and one owner byte per unit byte. */
#ifndef SHADOW_H
#define SHADOW_H
#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint8_t *data, *owner;      /* owner[i] = fragment index that holds byte i, 0xFF = empty */
    size_t cap;
    uint64_t total, covered, prefix;
    int64_t frag_off[255];
    int nfrag;
} shadow;

void shadow_init(shadow *, uint8_t *data, uint8_t *owner, size_t cap, uint64_t total);
/* ovl: bytes of this fragment already held; ovl_diff: those whose content differs.
 * Returns 0, or -1 when the shadow has no fragment slot left (255). */
int shadow_put(shadow *, uint64_t off, const uint8_t *, size_t len, uint64_t *ovl, uint64_t *ovl_diff);
uint64_t shadow_covered(const shadow *);
uint64_t shadow_prefix(const shadow *);
int shadow_complete(const shadow *);
const uint8_t *shadow_bytes(const shadow *);
#endif
