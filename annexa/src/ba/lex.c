#include "ba/lex.h"
#include <stdio.h>
#include <string.h>

void lex_fail(lexer *L, const char *fmt, const char *arg) {
    if (L->failed) return;
    char m[200];
    snprintf(m, sizeof m, fmt, arg ? arg : "");
    snprintf(L->err, L->errlen, "line %d: %s", L->tline ? L->tline : L->line, m);
    L->failed = 1;
    L->type = T_EOF;
}

void lex_init(lexer *L, const char *s, size_t n, int nl_mode, char *err, size_t errlen) {
    memset(L, 0, sizeof *L);
    L->s = s;
    L->n = n;
    L->line = 1;
    L->nl_mode = nl_mode;
    L->err = err;
    L->errlen = errlen;
    lex_next(L);
}

static const char *OPS[] = {"&&", "||", "==", "!=", "<=", ">=", ":=", "+=", "->",
                            "(", ")", "[", "]", ",", ".", "+", "-", "*", "/", "%", "!", "<", ">", "=", ":", NULL};

void lex_next(lexer *L) {
    if (L->failed) return;
    for (;;) {
        while (L->i < L->n && (L->s[L->i] == ' ' || L->s[L->i] == '\t' || L->s[L->i] == '\r')) L->i++;
        if (L->i < L->n && L->s[L->i] == '#') {
            while (L->i < L->n && L->s[L->i] != '\n') L->i++;
            continue;
        }
        if (L->i < L->n && L->s[L->i] == '\n') {
            L->i++;
            L->line++;
            if (L->nl_mode && L->depth == 0) {
                L->type = T_NL;
                L->tline = L->line - 1;
                return;
            }
            continue;
        }
        break;
    }
    L->tline = L->line;
    if (L->i >= L->n) { L->type = T_EOF; return; }
    char c = L->s[L->i];
    if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_') {
        size_t k = 0;
        while (L->i < L->n && k < sizeof L->text - 1) {
            char d = L->s[L->i];
            if (!((d >= 'A' && d <= 'Z') || (d >= 'a' && d <= 'z') || (d >= '0' && d <= '9') || d == '_')) break;
            L->text[k++] = d;
            L->i++;
        }
        L->text[k] = 0;
        L->type = T_ID;
        return;
    }
    if (c >= '0' && c <= '9') {
        int64_t v = 0;
        int hex = L->i + 1 < L->n && c == '0' && (L->s[L->i + 1] == 'x' || L->s[L->i + 1] == 'X');
        if (hex) L->i += 2;
        size_t start = L->i;
        while (L->i < L->n) {
            char d = L->s[L->i];
            int dv = (d >= '0' && d <= '9') ? d - '0' : (hex && d >= 'a' && d <= 'f') ? d - 'a' + 10
                   : (hex && d >= 'A' && d <= 'F') ? d - 'A' + 10 : -1;
            if (dv < 0) break;
            if (v > (INT64_MAX - dv) / (hex ? 16 : 10)) { lex_fail(L, "number too large", NULL); return; }
            v = v * (hex ? 16 : 10) + dv;
            L->i++;
        }
        if (L->i == start) { lex_fail(L, "bad number", NULL); return; }
        L->ival = v;
        snprintf(L->text, sizeof L->text, "%lld", (long long)v);
        L->type = T_INT;
        return;
    }
    if (c == '\'') {
        size_t k = 0;
        L->i++;
        while (L->i < L->n && L->s[L->i] != '\'' && L->s[L->i] != '\n' && k < sizeof L->text - 1) L->text[k++] = L->s[L->i++];
        if (L->i >= L->n || L->s[L->i] != '\'') { lex_fail(L, "unterminated quote", NULL); return; }
        L->i++;
        L->text[k] = 0;
        L->type = T_STR;
        return;
    }
    for (int k = 0; OPS[k]; k++) {
        size_t m = strlen(OPS[k]);
        if (L->n - L->i >= m && !memcmp(L->s + L->i, OPS[k], m)) {
            memcpy(L->text, OPS[k], m + 1);
            L->i += m;
            L->type = T_OP;
            if (c == '(' || c == '[') L->depth++;
            if ((c == ')' || c == ']') && L->depth > 0) L->depth--;
            return;
        }
    }
    char bad[2] = {c, 0};
    lex_fail(L, "unexpected character '%s'", bad);
}

int lex_is(const lexer *L, const char *op) { return L->type == T_OP && !strcmp(L->text, op); }

int lex_accept(lexer *L, const char *op) {
    if (!lex_is(L, op)) return 0;
    lex_next(L);
    return 1;
}

int lex_expect(lexer *L, const char *op) {
    if (lex_accept(L, op)) return 1;
    lex_fail(L, "expected '%s'", op);
    return 0;
}

int lex_name(lexer *L, char *dst, const char *src) {
    size_t n = strlen(src);
    if (n >= 32) { lex_fail(L, "name %s is longer than 31 characters", src); return -1; }
    memcpy(dst, src, n + 1);
    return 0;
}
