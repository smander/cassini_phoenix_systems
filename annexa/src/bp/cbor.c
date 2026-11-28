#include "bp/cbor.h"

int cbor_head(cbor_rd *r, int *major, uint64_t *arg, int *indef) {
    if (r->i >= r->n) return -1;
    uint8_t ib = r->p[r->i++];
    int ai = ib & 31;
    *major = ib >> 5;
    *indef = 0;
    if (ai < 24) { *arg = (uint64_t)ai; return 0; }
    if (ai == 31) {
        if (*major == 0 || *major == 1 || *major == 6) return -1;
        *indef = 1;
        *arg = 0;
        return 0;
    }
    if (ai > 27) return -1;
    size_t k = (size_t)1 << (ai - 24);
    if (r->n - r->i < k) return -1;
    uint64_t v = 0;
    for (size_t j = 0; j < k; j++) v = v << 8 | r->p[r->i++];
    *arg = v;
    if (*major != 7 && ((k == 1 && v < 24) || (k == 2 && v <= 0xFF) || (k == 4 && v <= 0xFFFF) || (k == 8 && v <= 0xFFFFFFFFu)))
        r->noncanon++;
    return 0;
}

int cbor_uint(cbor_rd *r, int64_t *out) {
    int major, indef;
    uint64_t v;
    if (cbor_head(r, &major, &v, &indef) || major != 0 || v > (uint64_t)INT64_MAX) return -1;
    *out = (int64_t)v;
    return 0;
}

int cbor_bstr(cbor_rd *r, const uint8_t **p, size_t *len) {
    int major, indef;
    uint64_t v;
    if (cbor_head(r, &major, &v, &indef) || major != 2 || indef || v > r->n - r->i) return -1;
    *p = r->p + r->i;
    *len = (size_t)v;
    r->i += (size_t)v;
    return 0;
}

int cbor_array(cbor_rd *r, uint64_t *count, int *indef) {
    int major;
    if (cbor_head(r, &major, count, indef) || major != 4) return -1;
    if (!*indef && *count > r->n - r->i) return -1;     /* each item takes at least one byte */
    return 0;
}

int cbor_at_break(const cbor_rd *r) { return r->i < r->n && r->p[r->i] == 0xff; }

int cbor_skip(cbor_rd *r) {
    int64_t left[17];     /* items still to read per open container; -1 = indefinite */
    int d = 0;
    left[0] = 1;
    while (d >= 0) {
        if (left[d] == 0) { d--; continue; }
        if (left[d] < 0) {
            if (r->i >= r->n) return -1;
            if (r->p[r->i] == 0xff) { r->i++; d--; continue; }
        } else {
            left[d]--;
        }
        int major, indef;
        uint64_t v;
        if (cbor_head(r, &major, &v, &indef)) return -1;
        switch (major) {
        case 0: case 1: break;
        case 7: if (indef) return -1; break;          /* a break where no item may end */
        case 6: if (left[d] >= 0) left[d]++; break;  /* the tagged item follows */
        case 2: case 3:
            if (indef) { if (d == 16) return -1; left[++d] = -1; break; }
            if (v > r->n - r->i) return -1;
            r->i += (size_t)v;
            break;
        case 4: case 5:
            if (d == 16) return -1;
            if (indef) { left[++d] = -1; break; }
            if (v > r->n - r->i || (major == 5 && v > (r->n - r->i) / 2)) return -1;
            left[++d] = (int64_t)(major == 5 ? 2 * v : v);
            break;
        }
    }
    return 0;
}
