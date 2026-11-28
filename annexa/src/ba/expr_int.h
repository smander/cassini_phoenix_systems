/* Internal: expression parsing shared by the semantics and rule parsers. */
#ifndef BA_EXPR_INT_H
#define BA_EXPR_INT_H
#include "ba/ba.h"
#include "ba/lex.h"

enum { OP_INT, OP_FIELD, OP_STATE, OP_VAR, OP_BIND, OP_NEG, OP_NOT, OP_ADD, OP_SUB, OP_MUL, OP_DIV, OP_MOD,
       OP_EQ, OP_NE, OP_LT, OP_LE, OP_GT, OP_GE, OP_AND_JZ, OP_OR_JNZ, OP_BOOL };

typedef struct {
    arena *a;
    const ba_sem *sem;
    int act;                        /* fields of this action are in scope; -1 none */
    char (*vnames)[BA_NAME];        /* pattern variables; NULL = not allowed */
    int *nv;
} ex_ctx;

/* Parse an expression at the lexer and compile it. bound: variables bound before it
 * (updated with variables it binds when allow_bind). NULL on error (lexer failed). */
ba_expr *ex_parse(lexer *, const ex_ctx *, uint32_t *bound, int allow_bind);
#endif
