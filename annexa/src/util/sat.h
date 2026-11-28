/* Saturating int64 arithmetic for values an attacker controls (primary-block times,
 * fragment offsets and lengths): a result past the range sticks at INT64_MAX / INT64_MIN
 * instead of wrapping, so a rule comparing it still sees "very large" or "very small". */
#ifndef SAT_H
#define SAT_H
#include <stdint.h>

static inline int64_t sat_add(int64_t a, int64_t b) {
    if (b > 0 && a > INT64_MAX - b) return INT64_MAX;
    if (b < 0 && a < INT64_MIN - b) return INT64_MIN;
    return a + b;
}

static inline int64_t sat_sub(int64_t a, int64_t b) {
    if (b < 0 && a > INT64_MAX + b) return INT64_MAX;
    if (b > 0 && a < INT64_MIN + b) return INT64_MIN;
    return a - b;
}
#endif
