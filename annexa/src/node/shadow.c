#include "node/shadow.h"
#include <string.h>

void shadow_init(shadow *s, uint8_t *data, uint8_t *owner, size_t cap, uint64_t total) {
    memset(s, 0, sizeof *s);
    s->data = data;
    s->owner = owner;
    s->cap = cap;
    s->total = total;
    size_t n = total < cap ? (size_t)total : cap;
    memset(owner, 0xFF, n);
}

int shadow_put(shadow *s, uint64_t off, const uint8_t *p, size_t len, uint64_t *ovl, uint64_t *ovl_diff) {
    *ovl = *ovl_diff = 0;
    if (s->nfrag >= 255) return -1;
    int idx = s->nfrag++;
    s->frag_off[idx] = (int64_t)off;
    uint64_t lim = s->total < s->cap ? s->total : s->cap;
    for (size_t k = 0; k < len; k++) {
        uint64_t j = off + k;
        if (j >= lim) break;
        uint8_t o = s->owner[j];
        if (o == 0xFF) {
            s->data[j] = p[k];
            s->owner[j] = (uint8_t)idx;
            s->covered++;
            continue;
        }
        (*ovl)++;
        if (s->data[j] != p[k]) (*ovl_diff)++;
        if ((int64_t)off < s->frag_off[o]) {
            s->data[j] = p[k];
            s->owner[j] = (uint8_t)idx;
        }
    }
    while (s->prefix < lim && s->owner[s->prefix] != 0xFF) s->prefix++;
    return 0;
}

uint64_t shadow_covered(const shadow *s) { return s->covered; }
uint64_t shadow_prefix(const shadow *s) { return s->prefix; }
int shadow_complete(const shadow *s) { return s->total > 0 && s->total <= s->cap && s->covered >= s->total; }
const uint8_t *shadow_bytes(const shadow *s) { return s->data; }
