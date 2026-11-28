/* The CBOR subset BPv7 uses (RFC 8949): reads heads, unsigned ints, byte strings,
 * arrays, and skips any item without recursion (nesting limit 16). Every length is
 * checked against the bytes left before it is used. */
#ifndef CBOR_H
#define CBOR_H
#include <stddef.h>
#include <stdint.h>

/* noncanon counts heads that are not the shortest encoding of their value */
typedef struct { const uint8_t *p; size_t n, i; int noncanon; } cbor_rd;

int cbor_head(cbor_rd *, int *major, uint64_t *arg, int *indef);    /* 0 or -1 */
int cbor_uint(cbor_rd *, int64_t *);                                /* major 0, <= INT64_MAX */
int cbor_bstr(cbor_rd *, const uint8_t **p, size_t *len);           /* definite byte string */
int cbor_array(cbor_rd *, uint64_t *count, int *indef);
int cbor_at_break(const cbor_rd *);
int cbor_skip(cbor_rd *);
#endif
