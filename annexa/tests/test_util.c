#include "t.h"
#include <stdint.h>
#include <stdlib.h>
#include "util/hash.h"
#include "util/pool.h"
#include "plat/plat.h"

TEST(test_crc32c) { CHECK_EQ_INT(crc32c("123456789", 9), 0xE3069283u); }
TEST(test_crc16_x25) { CHECK_EQ_INT(crc16_x25("123456789", 9), 0x906E); }
TEST(test_crc32_zlib) { CHECK_EQ_INT(crc32_zlib("123456789", 9), 0xCBF43926u); }

TEST(test_sha256_abc) {
    char hex[65];
    sha256_hex("abc", 3, hex);
    CHECK_EQ_STR(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    sha256_hex("", 0, hex);
    CHECK_EQ_STR(hex, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
}

TEST(test_sha256_matches_constraint_set) {
    static uint8_t pat[1 << 16], js[1 << 16];
    size_t np = 0, nj = 0;
    char hex[65], want[128];
    CHECK_EQ_INT(plat_read_file("constraints/bp/ba-v1.pat", pat, sizeof pat, &np), 0);
    CHECK_EQ_INT(plat_read_file("constraints/bp/gate-v1.json", js, sizeof js - 1, &nj), 0);
    js[nj] = 0;
    sha256_hex(pat, np, hex);
    snprintf(want, sizeof want, "\"%s\"", hex);
    CHECK(strstr((char *)js, want) != NULL);   /* the package pins this file's hash */
}

TEST(test_md5) {
    char hex[33];
    md5_hex("", 0, hex);
    CHECK_EQ_STR(hex, "d41d8cd98f00b204e9800998ecf8427e");
    md5_hex("abc", 3, hex);
    CHECK_EQ_STR(hex, "900150983cd24fb0d6963f7d28e17f72");
    const char *d = "12345678901234567890123456789012345678901234567890123456789012345678901234567890";
    md5_hex(d, 80, hex);
    CHECK_EQ_STR(hex, "57edf4a22be3c955ac49da2e2107b67a");
    /* chunked updates give the same digest as one call */
    const size_t cuts[] = {1, 63, 64, 65};
    for (int c = 0; c < 4; c++) {
        md5_ctx m;
        uint8_t dg[16];
        md5_init(&m);
        for (size_t i = 0; i < 80; i += cuts[c]) md5_update(&m, d + i, i + cuts[c] <= 80 ? cuts[c] : 80 - i);
        md5_final(&m, dg);
        char h2[33];
        for (int k = 0; k < 16; k++) snprintf(h2 + 2 * k, 3, "%02x", dg[k]);
        CHECK_EQ_STR(h2, "57edf4a22be3c955ac49da2e2107b67a");
    }
}

TEST(test_read_chunk) {
    const char *p = "build/tmp/test_util/chunk.bin";
    plat_mkdir_p("build/tmp/test_util");
    CHECK_EQ_INT(plat_write(p, "0123456789", 10), 0);
    uint8_t b[8];
    size_t n = 0;
    CHECK_EQ_INT(plat_read_chunk(p, 6, b, sizeof b, &n), 0);
    CHECK_EQ_INT(n, 4);
    CHECK(!memcmp(b, "6789", 4));
    CHECK_EQ_INT(plat_read_chunk(p, 10, b, sizeof b, &n), 0);
    CHECK_EQ_INT(n, 0);
    CHECK_EQ_INT(plat_file_size(p), 10);
    CHECK(plat_read_chunk("build/tmp/test_util/none", 0, b, sizeof b, &n) != 0);
}

TEST(test_arena) {
    arena a;
    CHECK_EQ_INT(arena_init(&a, 100), 0);
    CHECK(arena_alloc(&a, 64) != NULL);
    CHECK(arena_alloc(&a, 64) == NULL);
    arena_reset(&a);
    CHECK(arena_alloc(&a, 64) != NULL);
    arena_free(&a);
}

static int seen;
static void on_file(const char *name, uint64_t size, double mtime, void *ctx) {
    (void)ctx;
    if (!strcmp(name, "hello.txt") && size == 5 && mtime > 0) seen++;
}

TEST(test_files_and_scan) {
    const char *dir = "build/tmp/test_util/a/b";
    char path[256];
    CHECK_EQ_INT(plat_mkdir_p(dir), 0);
    snprintf(path, sizeof path, "%s/hello.txt", dir);
    CHECK_EQ_INT(plat_write(path, "hello", 5), 0);
    seen = 0;
    CHECK_EQ_INT(plat_scan(dir, "hel", on_file, NULL), 0);
    CHECK_EQ_INT(seen, 1);
    snprintf(path, sizeof path, "%s/log.jsonl", dir);
    remove(path);
    CHECK_EQ_INT(plat_append(path, "{\"a\":1}"), 0);
    CHECK_EQ_INT(plat_append(path, "{\"a\":2}"), 0);
    uint8_t buf[64];
    size_t n = 0;
    CHECK_EQ_INT(plat_read_file(path, buf, sizeof buf, &n), 0);
    CHECK_EQ_INT(n, 16);
    CHECK(plat_read_file(path, buf, 4, &n) != 0);   /* does not fit: refused, not truncated */
}

TEST(test_udp_loopback) {
    int rx = plat_udp_bind(0);
    CHECK(rx >= 0);
    uint16_t port = plat_udp_port(rx);
    CHECK(port != 0);
    int tx = plat_udp_bind(0);
    CHECK_EQ_INT(plat_udp_send(tx, "127.0.0.1", port, "ping", 4), 0);
    int ready = 0;
    CHECK_EQ_INT(plat_poll(&rx, 1, 1000, &ready), 1);
    CHECK_EQ_INT(ready, 1);
    char buf[16], ip[46];
    uint16_t from = 0;
    CHECK_EQ_INT(plat_udp_recv(rx, buf, sizeof buf, ip, &from), 4);
    CHECK_EQ_STR(ip, "127.0.0.1");
    CHECK_EQ_INT(from, plat_udp_port(tx));
    plat_close(rx);
    plat_close(tx);
}

TEST(test_clocks) {
    CHECK(plat_wall() > 1.7e9);
    uint64_t a = plat_mono_ms(), b = plat_mono_ms();
    CHECK(b >= a);
}

int main(void) {
    RUN(test_crc32c);
    RUN(test_crc16_x25);
    RUN(test_crc32_zlib);
    RUN(test_sha256_abc);
    RUN(test_sha256_matches_constraint_set);
    RUN(test_md5);
    RUN(test_read_chunk);
    RUN(test_arena);
    RUN(test_files_and_scan);
    RUN(test_udp_loopback);
    RUN(test_clocks);
    return T_DONE("test_util");
}
