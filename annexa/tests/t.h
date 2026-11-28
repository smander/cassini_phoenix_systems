/* Minimal test harness: TEST(name) defines a test, RUN(name) runs it, T_DONE(file) prints
 * the summary and gives the exit code. Every CHECK failure prints file:line and continues. */
#ifndef T_H
#define T_H
#include <stdio.h>
#include <string.h>

static int t_fail, t_count;
static const char *t_name = "";

#define TEST(n) static void n(void)
#define RUN(n) do { int f0_ = t_fail; t_name = #n; n(); t_count++; \
                    if (t_fail != f0_) fprintf(stderr, "FAIL %s\n", #n); } while (0)
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "%s:%d: %s: CHECK(%s)\n", \
                    __FILE__, __LINE__, t_name, #c); t_fail++; } } while (0)
#define CHECK_EQ_INT(a, b) do { long long a_ = (long long)(a), b_ = (long long)(b); if (a_ != b_) { \
                    fprintf(stderr, "%s:%d: %s: %s == %lld, expected %lld\n", __FILE__, __LINE__, \
                    t_name, #a, a_, b_); t_fail++; } } while (0)
#define CHECK_EQ_STR(a, b) do { const char *a_ = (a), *b_ = (b); \
                    if (!a_ || !b_ || strcmp(a_, b_)) { fprintf(stderr, "%s:%d: %s: %s == \"%s\", expected \"%s\"\n", \
                    __FILE__, __LINE__, t_name, #a, a_ ? a_ : "(null)", b_ ? b_ : "(null)"); t_fail++; } } while (0)
#define T_DONE(file) (t_fail ? (fprintf(stderr, "%s: %d check(s) failed in %d tests\n", file, t_fail, t_count), 1) \
                             : (printf("%s: all passed (%d tests)\n", file, t_count), 0))
#endif
