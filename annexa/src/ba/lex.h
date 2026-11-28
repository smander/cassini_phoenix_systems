/* Lexer shared by the semantics, rule and equation parsers (load time only). */
#ifndef BA_LEX_H
#define BA_LEX_H
#include <stddef.h>
#include <stdint.h>

enum { T_EOF, T_NL, T_ID, T_INT, T_STR, T_OP };
typedef struct {
    const char *s;
    size_t n, i;
    int line, depth, nl_mode;    /* nl_mode: newlines at bracket depth 0 are tokens */
    int type, tline;
    char text[128];
    int64_t ival;
    char *err;
    size_t errlen;
    int failed;
} lexer;

void lex_init(lexer *, const char *s, size_t n, int nl_mode, char *err, size_t errlen);
void lex_next(lexer *);
int lex_is(const lexer *, const char *op);        /* current token is this operator */
int lex_accept(lexer *, const char *op);
int lex_expect(lexer *, const char *op);           /* error "expected 'op'" if not */
void lex_fail(lexer *, const char *fmt, const char *arg);
/* copy a name into a BA_NAME (32) buffer; a longer name is an error, never truncated */
int lex_name(lexer *, char *dst, const char *src);
#endif
