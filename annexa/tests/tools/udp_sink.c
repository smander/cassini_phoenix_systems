/* udp_sink PORT DIR SECONDS: write every datagram received on PORT to DIR/NNNNNN.bin until
 * SECONDS pass without traffic. Test helper. */
#include <stdio.h>
#include <stdlib.h>
#include "plat/plat.h"

int main(int argc, char **argv) {
    if (argc < 4) return 2;
    int fd = plat_udp_bind((uint16_t)atoi(argv[1]));
    if (fd < 0) { perror("bind"); return 1; }
    plat_mkdir_p(argv[2]);
    static uint8_t buf[65536];
    int n = 0, idle = atoi(argv[3]) * 10;
    for (int quiet = 0; quiet < idle;) {
        int ready = 0;
        if (plat_poll(&fd, 1, 100, &ready) <= 0 || !ready) { quiet++; continue; }
        quiet = 0;
        long k = plat_udp_recv(fd, buf, sizeof buf, NULL, NULL);
        if (k < 0) continue;
        char p[512];
        snprintf(p, sizeof p, "%s/%06d.bin", argv[2], ++n);
        plat_write(p, buf, (size_t)k);
    }
    return 0;
}
