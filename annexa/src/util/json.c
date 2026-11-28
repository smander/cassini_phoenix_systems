#include "util/json.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct { const char *s; size_t n, i; arena *a; char *err; size_t errlen; int failed; } P;

static void fail(P *p, const char *what) {
    if (!p->failed) snprintf(p->err, p->errlen, "%s at offset %zu", what, p->i);
    p->failed = 1;
}

static void ws(P *p) {
    while (p->i < p->n && (p->s[p->i] == ' ' || p->s[p->i] == '\t' || p->s[p->i] == '\n' || p->s[p->i] == '\r'))
        p->i++;
}

static jval *node(P *p, jtype t) {
    jval *v = arena_alloc(p->a, sizeof *v);
    if (!v) fail(p, "out of memory");
    else v->type = t;
    return v;
}

static int hex4(P *p, unsigned *out) {
    if (p->n - p->i < 4) return -1;
    unsigned v = 0;
    for (int k = 0; k < 4; k++) {
        char c = p->s[p->i++];
        v <<= 4;
        if (c >= '0' && c <= '9') v |= (unsigned)(c - '0');
        else if (c >= 'a' && c <= 'f') v |= (unsigned)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') v |= (unsigned)(c - 'A' + 10);
        else return -1;
    }
    *out = v;
    return 0;
}

static size_t utf8(unsigned cp, char *o) {
    if (cp < 0x80) { o[0] = (char)cp; return 1; }
    if (cp < 0x800) { o[0] = (char)(0xC0 | cp >> 6); o[1] = (char)(0x80 | (cp & 0x3F)); return 2; }
    if (cp < 0x10000) {
        o[0] = (char)(0xE0 | cp >> 12); o[1] = (char)(0x80 | ((cp >> 6) & 0x3F)); o[2] = (char)(0x80 | (cp & 0x3F));
        return 3;
    }
    o[0] = (char)(0xF0 | cp >> 18); o[1] = (char)(0x80 | ((cp >> 12) & 0x3F));
    o[2] = (char)(0x80 | ((cp >> 6) & 0x3F)); o[3] = (char)(0x80 | (cp & 0x3F));
    return 4;
}

/* p->i is just past the opening quote. The unescaped string is never longer than the raw one. */
static const char *string(P *p, size_t *len) {
    size_t start = p->i, end = start;
    while (end < p->n && p->s[end] != '"') end += (p->s[end] == '\\') ? 2 : 1;
    if (end >= p->n) { p->i = p->n; fail(p, "unterminated string"); return NULL; }
    char *o = arena_alloc(p->a, end - start + 1);
    if (!o) { fail(p, "out of memory"); return NULL; }
    size_t k = 0;
    while (p->i < end) {
        char c = p->s[p->i++];
        if ((unsigned char)c < 0x20) { fail(p, "control character in string"); return NULL; }
        if (c != '\\') { o[k++] = c; continue; }
        c = p->s[p->i++];
        switch (c) {
        case '"': o[k++] = '"'; break;
        case '\\': o[k++] = '\\'; break;
        case '/': o[k++] = '/'; break;
        case 'b': o[k++] = '\b'; break;
        case 'f': o[k++] = '\f'; break;
        case 'n': o[k++] = '\n'; break;
        case 'r': o[k++] = '\r'; break;
        case 't': o[k++] = '\t'; break;
        case 'u': {
            unsigned cp, lo;
            if (hex4(p, &cp)) { fail(p, "bad \\u escape"); return NULL; }
            if (cp >= 0xD800 && cp < 0xDC00 && p->i + 6 <= end && p->s[p->i] == '\\' && p->s[p->i + 1] == 'u') {
                p->i += 2;
                if (hex4(p, &lo) || lo < 0xDC00 || lo > 0xDFFF) { fail(p, "bad surrogate pair"); return NULL; }
                cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
            }
            char tmp[4];
            size_t m = utf8(cp, tmp);
            if (k + m > end - start) { fail(p, "bad \\u escape"); return NULL; }
            memcpy(o + k, tmp, m);
            k += m;
            break;
        }
        default: fail(p, "bad escape"); return NULL;
        }
    }
    p->i = end + 1;
    o[k] = 0;
    *len = k;
    return o;
}

static jval *value(P *p, int depth);

static jval *container(P *p, int depth, int obj) {
    jval *v = node(p, obj ? J_OBJ : J_ARR), **tail;
    if (!v) return NULL;
    tail = &v->first;
    p->i++;
    ws(p);
    if (p->i < p->n && p->s[p->i] == (obj ? '}' : ']')) { p->i++; return v; }
    for (;;) {
        const char *key = NULL;
        size_t kl;
        if (obj) {
            ws(p);
            if (p->i >= p->n || p->s[p->i] != '"') { fail(p, p->i >= p->n ? "unexpected end" : "expected key"); return NULL; }
            p->i++;
            if (!(key = string(p, &kl))) return NULL;
            ws(p);
            if (p->i >= p->n || p->s[p->i] != ':') { fail(p, p->i >= p->n ? "unexpected end" : "expected ':'"); return NULL; }
            p->i++;
        }
        jval *c = value(p, depth + 1);
        if (!c) return NULL;
        c->key = key;
        *tail = c;
        tail = &c->next;
        v->len++;
        ws(p);
        if (p->i >= p->n) { fail(p, "unexpected end"); return NULL; }
        char ch = p->s[p->i++];
        if (ch == ',') continue;
        if (ch == (obj ? '}' : ']')) return v;
        p->i--;
        fail(p, obj ? "expected ',' or '}'" : "expected ',' or ']'");
        return NULL;
    }
}

static jval *number(P *p) {
    size_t start = p->i;
    int frac = 0;
    if (p->s[p->i] == '-') p->i++;
    while (p->i < p->n) {
        char c = p->s[p->i];
        if (c >= '0' && c <= '9') p->i++;
        else if (c == '.' || c == 'e' || c == 'E' || c == '+' || (c == '-' && p->i > start)) { frac = 1; p->i++; }
        else break;
    }
    char tmp[64];
    size_t len = p->i - start;
    if (len == 0 || len >= sizeof tmp) { fail(p, "bad number"); return NULL; }
    memcpy(tmp, p->s + start, len);
    tmp[len] = 0;
    char *end;
    jval *v = node(p, J_NUM);
    if (!v) return NULL;
    v->d = strtod(tmp, &end);
    if (*end) { p->i = start; fail(p, "bad number"); return NULL; }
    if (!frac) {
        long long ll = strtoll(tmp, &end, 10);
        if (!*end && (double)ll == v->d) { v->is_int = 1; v->i = ll; }
    }
    if (!v->is_int) v->i = (int64_t)v->d;
    return v;
}

static int lit(P *p, const char *w) {
    size_t n = strlen(w);
    if (p->n - p->i >= n && !memcmp(p->s + p->i, w, n)) { p->i += n; return 1; }
    return 0;
}

static jval *value(P *p, int depth) {
    if (depth > 64) { fail(p, "nesting depth over 64"); return NULL; }
    ws(p);
    if (p->i >= p->n) { fail(p, "unexpected end"); return NULL; }
    char c = p->s[p->i];
    jval *v;
    if (c == '{' || c == '[') return container(p, depth, c == '{');
    if (c == '"') {
        p->i++;
        if (!(v = node(p, J_STR))) return NULL;
        return (v->s = string(p, &v->len)) ? v : NULL;
    }
    if (c == '-' || (c >= '0' && c <= '9')) return number(p);
    if (lit(p, "true")) { if ((v = node(p, J_BOOL))) v->i = 1; return v; }
    if (lit(p, "false")) return node(p, J_BOOL);
    if (lit(p, "null")) return node(p, J_NULL);
    fail(p, "unexpected character");
    return NULL;
}

jval *json_parse(arena *a, const char *s, size_t n, char *err, size_t errlen) {
    char dummy[8];
    P p = {s, n, 0, a, err ? err : dummy, err ? errlen : sizeof dummy, 0};
    jval *v = value(&p, 1);
    if (!v) return NULL;
    ws(&p);
    if (p.i != n) { fail(&p, "trailing characters"); return NULL; }
    return v;
}

const jval *json_get(const jval *o, const char *key) {
    if (!o || o->type != J_OBJ) return NULL;
    for (const jval *c = o->first; c; c = c->next)
        if (!strcmp(c->key, key)) return c;
    return NULL;
}

size_t json_len(const jval *v) { return v && (v->type == J_ARR || v->type == J_OBJ) ? v->len : 0; }

const jval *json_at(const jval *v, size_t i) {
    if (!v || (v->type != J_ARR && v->type != J_OBJ)) return NULL;
    const jval *c = v->first;
    while (c && i--) c = c->next;
    return c;
}

const char *json_key_at(const jval *o, size_t i) {
    const jval *c = (o && o->type == J_OBJ) ? json_at(o, i) : NULL;
    return c ? c->key : NULL;
}

int json_is_null(const jval *v) { return v && v->type == J_NULL; }
int64_t json_int(const jval *v, int64_t d) { return v && v->type == J_NUM ? v->i : d; }
double json_num(const jval *v, double d) { return v && v->type == J_NUM ? v->d : d; }
const char *json_str(const jval *v, const char *d) { return v && v->type == J_STR ? v->s : d; }
int json_bool(const jval *v, int d) { return v && v->type == J_BOOL ? (int)v->i : d; }

/* ---- writer ---- */

static void put(jw *w, const char *s, size_t n) {
    if (w->overflow) return;
    if (w->len + n >= w->cap) {
        w->overflow = 1;
        if (w->cap) w->buf[w->len] = 0;
        return;
    }
    memcpy(w->buf + w->len, s, n);
    w->len += n;
    w->buf[w->len] = 0;
}

static void sep(jw *w) {
    if (w->need_comma) put(w, ",", 1);
    w->need_comma = 0;
}

void jw_obj(jw *w) { sep(w); put(w, "{", 1); }
void jw_end_obj(jw *w) { put(w, "}", 1); w->need_comma = 1; }
void jw_arr(jw *w) { sep(w); put(w, "[", 1); }
void jw_end_arr(jw *w) { put(w, "]", 1); w->need_comma = 1; }

static void raw_str(jw *w, const char *s) {
    put(w, "\"", 1);
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        char e[8];
        if (c == '"' || c == '\\') { e[0] = '\\'; e[1] = (char)c; put(w, e, 2); }
        else if (c == '\n') put(w, "\\n", 2);
        else if (c == '\r') put(w, "\\r", 2);
        else if (c == '\t') put(w, "\\t", 2);
        else if (c < 0x20) { snprintf(e, sizeof e, "\\u%04x", c); put(w, e, 6); }
        else put(w, (const char *)&c, 1);
    }
    put(w, "\"", 1);
}

void jw_key(jw *w, const char *k) { sep(w); raw_str(w, k); put(w, ":", 1); }
void jw_str(jw *w, const char *s) { sep(w); raw_str(w, s); w->need_comma = 1; }

void jw_int(jw *w, int64_t v) {
    char b[32];
    sep(w);
    put(w, b, (size_t)snprintf(b, sizeof b, "%lld", (long long)v));
    w->need_comma = 1;
}

void jw_num(jw *w, double v, int dec) {
    char b[64];
    sep(w);
    put(w, b, (size_t)snprintf(b, sizeof b, "%.*f", dec, v));
    w->need_comma = 1;
}

void jw_bool(jw *w, int v) { sep(w); put(w, v ? "true" : "false", v ? 4 : 5); w->need_comma = 1; }
void jw_null(jw *w) { sep(w); put(w, "null", 4); w->need_comma = 1; }

static void nl(jw *w, int depth) {
    put(w, "\n", 1);
    for (int i = 0; i < depth; i++) put(w, " ", 1);
}

static void tree(jw *w, const jval *parent, const jval *v, int depth, json_subst f, void *ctx) {
    switch (v->type) {
    case J_NULL: put(w, "null", 4); break;
    case J_BOOL: put(w, v->i ? "true" : "false", v->i ? 4 : 5); break;
    case J_NUM: {
        char b[64];
        int n = v->is_int ? snprintf(b, sizeof b, "%lld", (long long)v->i) : snprintf(b, sizeof b, "%.17g", v->d);
        put(w, b, (size_t)n);
        break;
    }
    case J_STR: {
        const char *r = f ? f(parent, v->key, v, ctx) : NULL;
        raw_str(w, r ? r : v->s);
        break;
    }
    case J_ARR: case J_OBJ: {
        put(w, v->type == J_ARR ? "[" : "{", 1);
        int k = 0;
        for (const jval *c = v->first; c; c = c->next, k++) {
            if (k) put(w, ",", 1);
            nl(w, depth + 1);
            if (v->type == J_OBJ) { raw_str(w, c->key); put(w, ": ", 2); }
            tree(w, v, c, depth + 1, f, ctx);
        }
        if (k) nl(w, depth);
        put(w, v->type == J_ARR ? "]" : "}", 1);
        break;
    }
    }
}

void json_write_tree(jw *w, const jval *v, int indent, json_subst f, void *ctx) {
    (void)indent;
    tree(w, NULL, v, 0, f, ctx);
    put(w, "\n", 1);
}
