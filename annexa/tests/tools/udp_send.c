/* udp_send HOST PORT FILE...: send each file as one datagram, 5 ms apart. Test helper. */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include "plat/plat.h"

int main(int argc, char **argv) {
    if (argc < 4) return 2;
    int fd = plat_udp_bind(0);
    static uint8_t buf[65536];
    for (int i = 3; i < argc; i++) {
        size_t n = 0;
        if (plat_read_file(argv[i], buf, sizeof buf, &n)) { fprintf(stderr, "cannot read %s\n", argv[i]); return 1; }
        if (plat_udp_send(fd, argv[1], (uint16_t)atoi(argv[2]), buf, n)) { fprintf(stderr, "send failed\n"); return 1; }
        struct timespec ts = {0, 5000000};
        nanosleep(&ts, NULL);
    }
    return 0;
}
