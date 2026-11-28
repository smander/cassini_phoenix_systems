#include "util/pool.h"
#include <stdlib.h>
#include <string.h>

int arena_init(arena *a, size_t cap) {
    a->base = malloc(cap ? cap : 1);
    a->cap = a->base ? cap : 0;
    a->used = 0;
    return a->base ? 0 : -1;
}

void *arena_alloc(arena *a, size_t n) {
    size_t start = (a->used + 7) & ~(size_t)7;
    if (start > a->cap || n > a->cap - start) return NULL;
    a->used = start + n;
    memset(a->base + start, 0, n);
    return a->base + start;
}

void arena_reset(arena *a) { a->used = 0; }

void arena_free(arena *a) {
    free(a->base);
    a->base = NULL;
    a->cap = a->used = 0;
}
