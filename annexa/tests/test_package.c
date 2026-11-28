#include "t.h"
#include <stdint.h>
#include <stdlib.h>
#include "node/package.h"
#include "plat/plat.h"

static arena A;
static char why[256];
static uint8_t buf[1 << 18];
#define NOW 1794863402.0

static int copy_file(const char *from, const char *to) {
    size_t n = 0;
    return plat_read_file(from, buf, sizeof buf, &n) || plat_write(to, buf, n) ? -1 : 0;
}

TEST(test_packages_load) {
    package p;
    gate_config cfg;
    CHECK_EQ_INT(config_load(&A, "config/gate-n2.json", &cfg, why, sizeof why), 0);
    int rc = package_load(&A, "constraints/bp/gate-v1.json", NOW, &cfg, &p, why, sizeof why);
    if (rc) fprintf(stderr, "%s\n", why);
    CHECK_EQ_INT(rc, 0);
    CHECK_EQ_INT(p.version, 1);
    CHECK_EQ_INT(ba_nrules(p.t[1].rules), 5);
    CHECK_EQ_INT(ba_nrules(p.t[2].rules), 5);
    CHECK_EQ_STR(ba_rule_name(p.t[2].rules, 3), "declared_equals_actual");
    CHECK_EQ_INT(p.t[0].mode, MODE_MEASURE);
    CHECK_EQ_INT(p.t[1].spec_mode, MODE_MEASURE);
    CHECK_EQ_INT(p.sem->sinit[ba_state(p.sem, "SKEW_MS")], 5000);
    CHECK_EQ_INT(p.sem->sinit[ba_state(p.sem, "MAX_TOTAL")], 1048576);
    rc = package_load(&A, "constraints/bp/gate-v2.json", NOW, &cfg, &p, why, sizeof why);
    if (rc) fprintf(stderr, "%s\n", why);
    CHECK_EQ_INT(rc, 0);
    CHECK_EQ_INT(p.version, 2);
    CHECK_EQ_INT(ba_nrules(p.t[1].rules), 6);
}

TEST(test_package_refusals) {
    package p;
    const char *d = "build/tmp/pkg";
    char path[256];
    plat_mkdir_p(d);
    const char *files[] = {"gate-v1.json", "bp.sem", "t0-v1.pat", "ba-v1.pat", "t2-v1.pat", "t0-spec-v1.pat",
                           "t1-spec-v1.pat", "t2-spec-v1.pat", "gate.sem", "gate.ba", "gate-audit.pat", NULL};
    for (int i = 0; files[i]; i++) {
        char from[256];
        snprintf(from, sizeof from, "constraints/bp/%s", files[i]);
        snprintf(path, sizeof path, "%s/%s", d, files[i]);
        CHECK_EQ_INT(copy_file(from, path), 0);
    }
    snprintf(path, sizeof path, "%s/gate-v1.json", d);
    CHECK_EQ_INT(package_load(&A, path, NOW, NULL, &p, why, sizeof why), 0);
    /* one byte changed in a rule file */
    char pat[256];
    size_t n = 0;
    snprintf(pat, sizeof pat, "%s/ba-v1.pat", d);
    plat_read_file(pat, buf, sizeof buf, &n);
    buf[n - 2] ^= 1;
    plat_write(pat, buf, n);
    CHECK(package_load(&A, path, NOW, NULL, &p, why, sizeof why) != 0);
    CHECK(strstr(why, "sha256") != NULL);
    CHECK(strstr(why, "ba-v1.pat") != NULL);
    copy_file("constraints/bp/ba-v1.pat", pat);
    /* outside the validity period */
    CHECK(package_load(&A, path, 1950000000.0, NULL, &p, why, sizeof why) != 0);
    CHECK(strstr(why, "valid") != NULL);
    /* a T2 rule that does not parse (hash updated, so the parse is what fails) */
    snprintf(pat, sizeof pat, "%s/t2-v1.pat", d);
    const char *bad = "# bad\nP(x) = B('unit', [NOPE == 1, 1]),\n";
    plat_write(pat, bad, strlen(bad));
    CHECK_EQ_INT(package_rehash(path, why, sizeof why), 0);
    CHECK(package_load(&A, path, NOW, NULL, &p, why, sizeof why) != 0);
    CHECK(strstr(why, "line 2") != NULL);
    CHECK(strstr(why, "unknown field NOPE") != NULL);
}

int main(void) {
    arena_init(&A, 128 << 20);
    RUN(test_packages_load);
    RUN(test_package_refusals);
    arena_free(&A);
    return T_DONE("test_package");
}
