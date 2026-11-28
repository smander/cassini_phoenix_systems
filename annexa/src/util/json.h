/* JSON for the gate's records and configuration. The reader builds a tree in an
 * arena (load time and replay only, depth <= 64); the writer appends compact JSON
 * to a caller buffer and never writes past it. */
#ifndef JSON_H
#define JSON_H
#include <stddef.h>
#include <stdint.h>
#include "util/pool.h"

typedef enum { J_NULL, J_BOOL, J_NUM, J_STR, J_ARR, J_OBJ } jtype;
typedef struct jval jval;
struct jval {
    jtype type;
    int is_int;          /* J_NUM written without fraction or exponent, and fits int64 */
    int64_t i;
    double d;
    const char *s;       /* J_STR: NUL-terminated, unescaped */
    size_t len;          /* J_STR length, or number of children */
    const char *key;     /* member name when inside an object */
    jval *first, *next;  /* children */
};

jval *json_parse(arena *, const char *s, size_t n, char *err, size_t errlen);
const jval *json_get(const jval *obj, const char *key);       /* NULL if missing or not an object */
size_t json_len(const jval *);
const jval *json_at(const jval *, size_t i);
const char *json_key_at(const jval *obj, size_t i);
int json_is_null(const jval *);
int64_t json_int(const jval *, int64_t dflt);
double json_num(const jval *, double dflt);
const char *json_str(const jval *, const char *dflt);
int json_bool(const jval *, int dflt);

typedef struct { char *buf; size_t cap, len; int overflow, need_comma; } jw;
void jw_obj(jw *);
void jw_end_obj(jw *);
void jw_arr(jw *);
void jw_end_arr(jw *);
void jw_key(jw *, const char *);
void jw_int(jw *, int64_t);
void jw_num(jw *, double, int decimals);
void jw_str(jw *, const char *);
void jw_bool(jw *, int);
void jw_null(jw *);
/* Pretty-print a parsed tree (indent 1, like the Python test bed). `subst` may replace a
 * string member's value: it returns a replacement or NULL to keep the value. */
typedef const char *(*json_subst)(const jval *parent, const char *key, const jval *v, void *ctx);
void json_write_tree(jw *, const jval *, int indent, json_subst, void *ctx);
#endif
