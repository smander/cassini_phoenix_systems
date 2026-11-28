#define _POSIX_C_SOURCE 200809L
#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#endif
#include "plat/plat.h"
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

int plat_udp_bind(uint16_t port) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_ANY);
    a.sin_port = htons(port);
    if (bind(fd, (struct sockaddr *)&a, sizeof a) < 0) {
        close(fd);
        return -1;
    }
    int want = 4 << 20;      /* as much receive buffer as the system allows; it may give less */
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &want, sizeof want);
    return fd;
}

uint16_t plat_udp_port(int fd) {
    struct sockaddr_in a;
    socklen_t n = sizeof a;
    if (getsockname(fd, (struct sockaddr *)&a, &n) < 0) return 0;
    return ntohs(a.sin_port);
}

int plat_resolve(const char *host, char ip[46]) {
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    if (getaddrinfo(host, NULL, &hints, &res) != 0 || !res) return -1;
    const struct sockaddr_in *a = (const struct sockaddr_in *)res->ai_addr;
    inet_ntop(AF_INET, &a->sin_addr, ip, 46);
    freeaddrinfo(res);
    return 0;
}

int plat_udp_send(int fd, const char *host, uint16_t port, const void *p, size_t n) {
    char ip[46];
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    if (inet_pton(AF_INET, host, &a.sin_addr) != 1) {
        if (plat_resolve(host, ip) != 0 || inet_pton(AF_INET, ip, &a.sin_addr) != 1) return -1;
    }
    return sendto(fd, p, n, 0, (struct sockaddr *)&a, sizeof a) == (ssize_t)n ? 0 : -1;
}

long plat_udp_recv(int fd, void *buf, size_t cap, char ip[46], uint16_t *port) {
    struct sockaddr_in a;
    socklen_t n = sizeof a;
    ssize_t r = recvfrom(fd, buf, cap, 0, (struct sockaddr *)&a, &n);
    if (r < 0) return -1;
    if (ip) inet_ntop(AF_INET, &a.sin_addr, ip, 46);
    if (port) *port = ntohs(a.sin_port);
    return (long)r;
}

int plat_poll(const int *fds, int n, int timeout_ms, int *ready) {
    struct pollfd p[16];
    if (n > 16) return -1;
    for (int i = 0; i < n; i++) {
        p[i].fd = fds[i];
        p[i].events = POLLIN;
        p[i].revents = 0;
    }
    int r = poll(p, (nfds_t)n, timeout_ms);
    if (r < 0) return errno == EINTR ? 0 : -1;
    for (int i = 0; i < n; i++) ready[i] = (p[i].revents & POLLIN) != 0;
    return r;
}

void plat_close(int fd) { close(fd); }

double plat_wall(void) {
    struct timespec t;
    clock_gettime(CLOCK_REALTIME, &t);
    return (double)t.tv_sec + t.tv_nsec / 1e9;
}

uint64_t plat_mono_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000u + (uint64_t)(t.tv_nsec / 1000000);
}

int plat_read_file(const char *path, uint8_t *buf, size_t cap, size_t *len) {
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    size_t n = fread(buf, 1, cap, f);
    int more = fgetc(f) != EOF;
    int err = ferror(f);
    fclose(f);
    if (more || err) return -1;
    *len = n;
    return 0;
}

int plat_read_chunk(const char *path, uint64_t off, uint8_t *buf, size_t cap, size_t *n) {
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    int rc = fseeko(f, (off_t)off, SEEK_SET) == 0 ? 0 : -1;
    *n = rc ? 0 : fread(buf, 1, cap, f);
    if (ferror(f)) rc = -1;
    fclose(f);
    return rc;
}

int64_t plat_file_size(const char *path) {
    struct stat st;
    return stat(path, &st) == 0 ? (int64_t)st.st_size : -1;
}

int plat_write(const char *path, const void *p, size_t n) {
    FILE *f = fopen(path, "wb");
    if (!f) return -1;
    int ok = fwrite(p, 1, n, f) == n;
    return (fclose(f) == 0 && ok) ? 0 : -1;
}

int plat_append(const char *path, const char *line) {
    FILE *f = fopen(path, "ab");
    if (!f) return -1;
    int ok = fputs(line, f) >= 0 && fputc('\n', f) != EOF;
    return (fclose(f) == 0 && ok) ? 0 : -1;
}

int plat_append_bytes(const char *path, const void *p, size_t n) {
    FILE *f = fopen(path, "ab");
    if (!f) return -1;
    int ok = fwrite(p, 1, n, f) == n;
    return (fclose(f) == 0 && ok) ? 0 : -1;
}

int plat_rename(const char *from, const char *to) { return rename(from, to) == 0 ? 0 : -1; }

int plat_exists(const char *path) {
    struct stat st;
    return stat(path, &st) == 0;
}

int plat_mkdir_p(const char *path) {
    char p[1024];
    size_t n = strlen(path);
    if (n == 0 || n >= sizeof p) return -1;
    memcpy(p, path, n + 1);
    for (size_t i = 1; i <= n; i++) {
        if (p[i] == '/' || p[i] == 0) {
            char c = p[i];
            p[i] = 0;
            if (mkdir(p, 0775) != 0 && errno != EEXIST) return -1;
            p[i] = c;
        }
    }
    return 0;
}

int plat_scan(const char *dir, const char *prefix,
              void (*cb)(const char *, uint64_t, double, void *), void *ctx) {
    DIR *d = opendir(dir);
    if (!d) return -1;
    struct dirent *e;
    char path[1024];
    size_t pl = prefix ? strlen(prefix) : 0;
    while ((e = readdir(d))) {
        if (e->d_name[0] == '.' || (pl && strncmp(e->d_name, prefix, pl))) continue;
        snprintf(path, sizeof path, "%s/%s", dir, e->d_name);
        struct stat st;
        if (stat(path, &st) != 0 || !S_ISREG(st.st_mode)) continue;
#ifdef __APPLE__
        double mt = st.st_mtimespec.tv_sec + st.st_mtimespec.tv_nsec / 1e9;
#else
        double mt = st.st_mtim.tv_sec + st.st_mtim.tv_nsec / 1e9;
#endif
        cb(e->d_name, (uint64_t)st.st_size, mt, ctx);
    }
    closedir(d);
    return 0;
}

static volatile sig_atomic_t pending;

static void on_signal(int s) { pending |= (s == SIGHUP) ? PLAT_SIGHUP : PLAT_SIGTERM; }

void plat_catch_signals(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_signal;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGHUP, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);
}

int plat_signals(void) {
    int p = pending;
    pending = 0;
    return p;
}
