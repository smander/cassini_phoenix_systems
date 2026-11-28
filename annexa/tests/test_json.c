#include "t.h"
#include <stdint.h>
#include <stdlib.h>
#include "util/json.h"
#include "util/pool.h"
#include "plat/plat.h"

static uint8_t buf[1 << 22];
static arena A;

/* Parse every non-empty line of a JSONL file; returns lines parsed, -1 on the first failure. */
static int parse_lines(const char *path) {
    size_t n = 0;
    if (plat_read_file(path, buf, sizeof buf, &n) != 0) return -1;
    int count = 0;
    char err[128];
    for (size_t i = 0; i < n;) {
        size_t j = i;
        while (j < n && buf[j] != '\n') j++;
        if (j > i) {
            arena_reset(&A);
            if (!json_parse(&A, (const char *)buf + i, j - i, err, sizeof err)) {
                fprintf(stderr, "%s line %d: %s\n", path, count + 1, err);
                return -1;
            }
            count++;
        }
        i = j + 1;
    }
    return count;
}

TEST(test_fixture_lines_parse) {
    CHECK(parse_lines("tests/fixtures/ion-run-v1/n2/features.jsonl") > 50);
    CHECK(parse_lines("tests/fixtures/ion-run-v1/tier1/verdicts.jsonl") > 10);
    CHECK(parse_lines("tests/fixtures/ion-run-v1/tier2/verdicts.jsonl") == 9);
    CHECK(parse_lines("tests/fixtures/ion-run-v2/n2/features.jsonl") > 50);
}

TEST(test_contacts_T0) {
    size_t n = 0;
    char err[128];
    CHECK_EQ_INT(plat_read_file("tests/fixtures/ion-run-v1/contacts.json", buf, sizeof buf, &n), 0);
    arena_reset(&A);
    const jval *c = json_parse(&A, (const char *)buf, n, err, sizeof err);
    CHECK(c != NULL);
    CHECK_EQ_INT(json_int(json_get(c, "T0"), 0), 1794863402);
    const jval *cs = json_get(c, "contacts");
    CHECK_EQ_INT(json_len(cs), 3);
    CHECK_EQ_STR(json_str(json_get(json_at(cs, 2), "name"), ""), "C3");
    CHECK_EQ_INT(json_int(json_get(json_at(cs, 0), "from"), 0), 1);
    CHECK(json_get(c, "nope") == NULL);
    CHECK_EQ_INT(json_int(json_get(c, "nope"), -7), -7);
    CHECK_EQ_STR(json_key_at(c, 0), "label");
}

TEST(test_values) {
    char err[128];
    const char *s = "{\"i\": -42, \"f\": 1.5e3, \"t\": true, \"n\": null, \"big\": 1794863494.2107522, \"a\": []}";
    arena_reset(&A);
    const jval *v = json_parse(&A, s, strlen(s), err, sizeof err);
    CHECK(v != NULL);
    CHECK_EQ_INT(json_int(json_get(v, "i"), 0), -42);
    CHECK(json_num(json_get(v, "f"), 0) == 1500.0);
    CHECK_EQ_INT(json_bool(json_get(v, "t"), 0), 1);
    CHECK(json_is_null(json_get(v, "n")));
    CHECK(json_num(json_get(v, "big"), 0) > 1794863494.21 && json_num(json_get(v, "big"), 0) < 1794863494.22);
    CHECK_EQ_INT(json_len(json_get(v, "a")), 0);
    CHECK_EQ_STR(json_str(json_get(v, "i"), "dflt"), "dflt");   /* wrong type gives the default */
}

TEST(test_escapes_round_trip) {
    char out[256], err[128];
    jw w = {out, sizeof out, 0, 0, 0};
    jw_obj(&w);
    jw_key(&w, "s");
    jw_str(&w, "q\" b\\ n\n e\xc3\xa9 c\x01");
    jw_key(&w, "k");
    jw_arr(&w);
    jw_int(&w, 1);
    jw_num(&w, 2.25, 2);
    jw_null(&w);
    jw_bool(&w, 0);
    jw_end_arr(&w);
    jw_end_obj(&w);
    CHECK(!w.overflow);
    CHECK_EQ_STR(out, "{\"s\":\"q\\\" b\\\\ n\\n e\xc3\xa9 c\\u0001\",\"k\":[1,2.25,null,false]}");
    arena_reset(&A);
    const jval *v = json_parse(&A, out, strlen(out), err, sizeof err);
    CHECK(v != NULL);
    CHECK_EQ_STR(json_str(json_get(v, "s"), ""), "q\" b\\ n\n e\xc3\xa9 c\x01");
    const char *u = "\"\\u00e9\\ud83d\\ude00\"";
    arena_reset(&A);
    v = json_parse(&A, u, strlen(u), err, sizeof err);
    CHECK_EQ_STR(json_str(v, ""), "\xc3\xa9\xf0\x9f\x98\x80");
}

TEST(test_errors) {
    char err[128];
    arena_reset(&A);
    CHECK(json_parse(&A, "{\"a\":[1,", 8, err, sizeof err) == NULL);
    CHECK(strstr(err, "offset 8") != NULL);
    CHECK(json_parse(&A, "{\"a\" 1}", 7, err, sizeof err) == NULL);
    CHECK(json_parse(&A, "[1] x", 5, err, sizeof err) == NULL);     /* trailing garbage */
    CHECK(json_parse(&A, "\"abc", 4, err, sizeof err) == NULL);
    char deep[200];
    int k = 0;
    for (; k < 65; k++) deep[k] = '[';
    for (int m = 0; m < 65; m++) deep[k++] = ']';
    CHECK(json_parse(&A, deep, (size_t)k, err, sizeof err) == NULL);
    CHECK(strstr(err, "depth") != NULL);
    CHECK(json_parse(&A, deep + 1, (size_t)k - 2, err, sizeof err) != NULL);   /* depth 64 is fine */
    arena tiny;
    arena_init(&tiny, 16);
    CHECK(json_parse(&tiny, "[1,2,3,4,5,6]", 13, err, sizeof err) == NULL);  /* arena full: refused */
    arena_free(&tiny);
}

TEST(test_writer_overflow) {
    char out[16];
    jw w = {out, sizeof out, 0, 0, 0};
    jw_obj(&w);
    jw_key(&w, "a_long_key_name");
    jw_str(&w, "value");
    jw_end_obj(&w);
    CHECK(w.overflow);
    CHECK(w.len < sizeof out);
    CHECK(out[w.len] == 0);
}

int main(void) {
    arena_init(&A, 1 << 20);
    RUN(test_fixture_lines_parse);
    RUN(test_contacts_T0);
    RUN(test_values);
    RUN(test_escapes_round_trip);
    RUN(test_errors);
    RUN(test_writer_overflow);
    arena_free(&A);
    return T_DONE("test_json");
}
