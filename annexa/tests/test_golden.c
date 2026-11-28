/* Golden replay: the recorded Python runs, fed through the gate's tiers, must give the
 * recorded Tier 1 and Tier 2 verdicts; and the relay's own T2 (on its shadow copy) must
 * reject the units the dish rejected. */
#include "t.h"
#include <stdint.h>
#include <stdlib.h>
#include "gate/replay.h"
#include "util/json.h"
#include "plat/plat.h"

static char why[256];
static uint8_t A_buf[1 << 20], B_buf[1 << 20];
static uint8_t mem[1 << 22];

typedef struct { char key[64]; char verdict[32]; char rules[256]; } row;

/* rows of a JSONL file: key = checkpoint/seq (tier 1) or file (tier 2), rules = sorted unique names */
static int rows(const char *path, int tier, const char *only_cp, row *out, int max) {
    size_t n = 0;
    uint8_t *buf = out == (row *)0 ? NULL : (max < 0 ? B_buf : A_buf);
    if (max < 0) max = -max;
    if (plat_read_file(path, buf, sizeof A_buf, &n)) return -1;
    int k = 0;
    for (size_t i = 0; i < n && k < max;) {
        size_t j = i;
        while (j < n && buf[j] != '\n') j++;
        arena a = {mem, sizeof mem, 0};
        const jval *v = json_parse(&a, (const char *)buf + i, j - i, why, sizeof why);
        i = j + 1;
        if (!v) continue;
        if (tier == 1) {
            const char *cp = json_str(json_get(v, "checkpoint"), "");
            if (only_cp && strcmp(cp, only_cp)) continue;
            snprintf(out[k].key, sizeof out[k].key, "%s/%lld", cp, (long long)json_int(json_get(v, "seq"), -1));
        } else {
            snprintf(out[k].key, sizeof out[k].key, "%s", json_str(json_get(v, "file"), ""));
        }
        snprintf(out[k].verdict, sizeof out[k].verdict, "%s", json_str(json_get(v, "verdict"), ""));
        const char *names[16];
        int nn = 0;
        const jval *rs = json_get(v, "reasons");
        for (size_t r = 0; r < json_len(rs) && nn < 16; r++) {
            const char *nm = json_str(json_get(json_at(rs, r), "rule"), "");
            int dup = 0;
            for (int q = 0; q < nn; q++) dup |= !strcmp(names[q], nm);
            if (!dup) names[nn++] = nm;
        }
        for (int x = 0; x < nn; x++)
            for (int y = x + 1; y < nn; y++)
                if (strcmp(names[x], names[y]) > 0) { const char *t = names[x]; names[x] = names[y]; names[y] = t; }
        out[k].rules[0] = 0;
        for (int x = 0; x < nn; x++) {
            strncat(out[k].rules, names[x], sizeof out[k].rules - strlen(out[k].rules) - 2);
            strcat(out[k].rules, " ");
        }
        k++;
    }
    return k;
}

static int same(const char *want_path, const char *got_path, int tier, const char *cp) {
    static row w[64], g[64];
    int nw = rows(want_path, tier, cp, w, 64), ng = rows(got_path, tier, cp, g, -64), ok = 1;
    if (nw <= 0 || nw != ng) { fprintf(stderr, "%s: %d rows recorded, %d replayed\n", got_path, nw, ng); return 0; }
    for (int i = 0; i < nw; i++) {
        int found = 0;
        for (int j = 0; j < ng; j++)
            if (!strcmp(w[i].key, g[j].key)) {
                found = 1;
                if (strcmp(w[i].verdict, g[j].verdict) || strcmp(w[i].rules, g[j].rules)) {
                    fprintf(stderr, "%s %s: recorded %s [%s], replayed %s [%s]\n", got_path, w[i].key, w[i].verdict,
                            w[i].rules, g[j].verdict, g[j].rules);
                    ok = 0;
                }
            }
        if (!found) { fprintf(stderr, "%s: %s not replayed\n", got_path, w[i].key); ok = 0; }
    }
    return ok;
}

static double cp_time(const char *run, const char *cp) {
    static row unused[1];
    (void)unused;
    char path[256];
    size_t n = 0;
    snprintf(path, sizeof path, "%s/tier1/verdicts.jsonl", run);
    if (plat_read_file(path, A_buf, sizeof A_buf, &n)) return 0;
    for (size_t i = 0; i < n;) {
        size_t j = i;
        while (j < n && A_buf[j] != '\n') j++;
        arena a = {mem, sizeof mem, 0};
        const jval *v = json_parse(&a, (const char *)A_buf + i, j - i, why, sizeof why);
        i = j + 1;
        if (v && !strcmp(json_str(json_get(v, "checkpoint"), ""), cp)) return json_num(json_get(v, "t"), 0);
    }
    return 0;
}

static int replay_cp(const char *run, const char *pkg, const char *cp, const char *out) {
    replay_opts o = {"config/gate-n2.json", pkg, run, out, cp_time(run, cp), cp, 0};
    if (replay_run(&o, why, sizeof why)) { fprintf(stderr, "replay %s %s: %s\n", run, cp, why); return -1; }
    return 0;
}

TEST(test_golden_tier1) {
    const char *runs[2] = {"tests/fixtures/ion-run-v1", "tests/fixtures/ion-run-v2"};
    const char *pkgs[2] = {"constraints/bp/gate-v1.json", "constraints/bp/gate-v2.json"};
    const char *cps[2] = {"C1", "C2"};
    for (int r = 0; r < 2; r++)
        for (int c = 0; c < 2; c++) {
            char out[256], want[600], got[600];
            snprintf(out, sizeof out, "build/tmp/golden/run%d_%s", r + 1, cps[c]);
            CHECK_EQ_INT(replay_cp(runs[r], pkgs[r], cps[c], out), 0);
            snprintf(want, sizeof want, "%s/tier1/verdicts.jsonl", runs[r]);
            snprintf(got, sizeof got, "%s/tier1/verdicts.jsonl", out);
            CHECK(same(want, got, 1, cps[c]));
        }
}

TEST(test_golden_tier2) {
    const char *runs[2] = {"tests/fixtures/ion-run-v1", "tests/fixtures/ion-run-v2"};
    const char *pkgs[2] = {"constraints/bp/gate-v1.json", "constraints/bp/gate-v2.json"};
    for (int r = 0; r < 2; r++) {
        char out[256], want[600], got[600];
        snprintf(out, sizeof out, "build/tmp/golden/run%d_t2", r + 1);
        replay_opts o = {"config/gate-n3.json", pkgs[r], runs[r], out, 0, NULL, 1};
        CHECK_EQ_INT(replay_run(&o, why, sizeof why), 0);
        snprintf(want, sizeof want, "%s/tier2/verdicts.jsonl", runs[r]);
        snprintf(got, sizeof got, "%s/tier2/verdicts.jsonl", out);
        CHECK(same(want, got, 2, NULL));
    }
}

/* the relay's T2 on its own shadow copies at C2: the same rejects as the dish */
TEST(test_golden_shadow_t2_at_relay) {
    CHECK_EQ_INT(replay_cp("tests/fixtures/ion-run-v1", "constraints/bp/gate-v1.json", "C2", "build/tmp/golden/relay_t2"), 0);
    size_t n = 0;
    CHECK_EQ_INT(plat_read_file("build/tmp/golden/relay_t2/gate/verdicts.jsonl", A_buf, sizeof A_buf, &n), 0);
    int seen = 0, rejects = 0;
    for (size_t i = 0; i < n;) {
        size_t j = i;
        while (j < n && A_buf[j] != '\n') j++;
        arena a = {mem, sizeof mem, 0};
        const jval *v = json_parse(&a, (const char *)A_buf + i, j - i, why, sizeof why);
        i = j + 1;
        if (!v || json_int(json_get(v, "tier"), -1) != 2) continue;
        seen++;
        int64_t seq = json_int(json_get(json_get(v, "set"), "seq"), -1);
        const char *verdict = json_str(json_get(v, "verdict"), "");
        const jval *rs = json_get(v, "reasons");
        const char *rule = json_len(rs) ? json_str(json_get(json_at(rs, 0), "rule"), "") : "";
        if (seq == 6) CHECK_EQ_STR(rule, "declared_equals_actual");
        if (seq == 9 || seq == 10) CHECK_EQ_STR(rule, "body_crc");
        if (seq == 1 || seq == 2) CHECK_EQ_STR(verdict, "accept");
        rejects += !strcmp(verdict, "flag");
    }
    CHECK_EQ_INT(seen, 9);          /* every complete set; set 4 (gap) never completes */
    CHECK_EQ_INT(rejects, 3);
}

int main(void) {
    RUN(test_golden_tier1);
    RUN(test_golden_tier2);
    RUN(test_golden_shadow_t2_at_relay);
    return T_DONE("test_golden");
}
