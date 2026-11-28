/* Bump allocator. arena_init is the only malloc the gate does, at start-up; everything
 * after comes from an arena, and a full arena returns NULL instead of growing. */
#ifndef POOL_H
#define POOL_H
#include <stddef.h>
#include <stdint.h>

typedef struct { uint8_t *base; size_t cap, used; } arena;

int arena_init(arena *, size_t cap);
void *arena_alloc(arena *, size_t n);     /* 8-byte aligned, zeroed; NULL when full */
void arena_reset(arena *);
void arena_free(arena *);
#endif
