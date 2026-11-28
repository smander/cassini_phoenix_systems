/* The product catalogue (name, id, size, MD5 as the Copernicus Data Space Ecosystem
 * publishes them), carried and hash-checked in the constraint package. */
#include "t.h"
#include <stdint.h>
#include <stdlib.h>
#include "node/catalogue.h"
#include "node/package.h"
#include "plat/plat.h"

static arena A;
static char why[256];
static uint8_t buf[1 << 16];

static const char *CAT =
    "{\"source\": \"test\", \"products\": ["
    "{\"name\": \"S2B_MSIL2A_A.SAFE.zip\", \"id\": \"aaaa\", \"size\": 1000, \"md5\": \"0123456789abcdef0123456789abcdef\"},"
    "{\"name\": \"S1A_IW_GRDH_B.SAFE.zip\", \"id\": \"bbbb\", \"size\": 2000, \"md5\": \"fedcba9876543210fedcba9876543210\"}]}";

TEST(test_catalogue_load_and_find) {
    catalogue *c = catalogue_load(&A, CAT, strlen(CAT), why, sizeof why);
    if (!c) fprintf(stderr, "%s\n", why);
    CHECK(c != NULL);
    CHECK_EQ_INT(catalogue_count(c), 2);
    const cat_entry *e = catalogue_find(c, "S1A_IW_GRDH_B.SAFE.zip");
    CHECK(e != NULL);
    CHECK_EQ_INT(e ? e->size : 0, 2000);
    CHECK_EQ_STR(e ? e->md5 : "", "fedcba9876543210fedcba9876543210");
    CHECK(catalogue_find(c, "nope.zip") == NULL);
}

TEST(test_catalogue_refusals) {
    const char *dup = "{\"products\": [{\"name\": \"x\", \"size\": 1, \"md5\": \"0123456789abcdef0123456789abcdef\"},"
                      "{\"name\": \"x\", \"size\": 2, \"md5\": \"0123456789abcdef0123456789abcdef\"}]}";
    CHECK(catalogue_load(&A, dup, strlen(dup), why, sizeof why) == NULL);
    CHECK(strstr(why, "duplicate") != NULL);
    const char *badmd5 = "{\"products\": [{\"name\": \"x\", \"size\": 1, \"md5\": \"xyz\"}]}";
    CHECK(catalogue_load(&A, badmd5, strlen(badmd5), why, sizeof why) == NULL);
    const char *nosize = "{\"products\": [{\"name\": \"x\", \"md5\": \"0123456789abcdef0123456789abcdef\"}]}";
    CHECK(catalogue_load(&A, nosize, strlen(nosize), why, sizeof why) == NULL);
}

static int copy(const char *from, const char *to) {
    size_t n = 0;
    return plat_read_file(from, buf, sizeof buf, &n) || plat_write(to, buf, n) ? -1 : 0;
}

TEST(test_catalogue_hash) {
    const char *d = "build/tmp/catpkg";
    char p[512];
    plat_mkdir_p(d);
    const char *files[] = {"bp.sem", "t0-v3.pat", "t1-v3.pat", "t2-v3.pat", "t0-spec-v3.pat", "t1-spec-v3.pat",
                           "t2-spec-v3.pat", "gate.sem", "gate.ba", "gate-audit.pat", NULL};
    for (int i = 0; files[i]; i++) {
        char from[256];
        snprintf(from, sizeof from, "constraints/bp/%s", files[i]);
        snprintf(p, sizeof p, "%s/%s", d, files[i]);
        CHECK_EQ_INT(copy(from, p), 0);
    }
    snprintf(p, sizeof p, "%s/cat.json", d);
    plat_write(p, CAT, strlen(CAT));
    /* gate-v3 plus a catalogue section */
    size_t n = 0;
    plat_read_file("constraints/bp/gate-v3.json", buf, sizeof buf - 1, &n);
    buf[n] = 0;
    char *g = strstr((char *)buf, " \"issued_rules\"");
    CHECK(g != NULL);
    if (!g) return;
    static char pkg[1 << 16];
    snprintf(pkg, sizeof pkg, "%.*s \"catalogue\": {\"file\": \"cat.json\", \"sha256\": {}},\n%s", (int)(g - (char *)buf),
             (char *)buf, g);
    snprintf(p, sizeof p, "%s/gate.json", d);
    plat_write(p, pkg, strlen(pkg));
    CHECK_EQ_INT(package_rehash(p, why, sizeof why), 0);
    package P;
    int rc = package_load(&A, p, 1794863402.0, NULL, &P, why, sizeof why);
    if (rc) fprintf(stderr, "%s\n", why);
    CHECK_EQ_INT(rc, 0);
    CHECK(P.catalogue != NULL);
    CHECK(P.catalogue && catalogue_find(P.catalogue, "S2B_MSIL2A_A.SAFE.zip") != NULL);
    /* one byte of the catalogue changed after hashing: the package is refused */
    char cp[512];
    snprintf(cp, sizeof cp, "%s/cat.json", d);
    char changed[1024];
    snprintf(changed, sizeof changed, "%s", CAT);
    changed[strlen(changed) - 5] = '9';
    plat_write(cp, changed, strlen(changed));
    CHECK(package_load(&A, p, 1794863402.0, NULL, &P, why, sizeof why) != 0);
    CHECK(strstr(why, "cat.json") != NULL);
    /* a package without a catalogue still loads */
    CHECK_EQ_INT(package_load(&A, "constraints/bp/gate-v3.json", 1794863402.0, NULL, &P, why, sizeof why), 0);
    CHECK(P.catalogue == NULL);
}

int main(void) {
    arena_init(&A, 128 << 20);
    RUN(test_catalogue_load_and_find);
    RUN(test_catalogue_refusals);
    RUN(test_catalogue_hash);
    arena_free(&A);
    return T_DONE("test_catalogue");
}
