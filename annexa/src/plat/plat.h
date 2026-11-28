/* Platform layer: the only place annexa-node touches the operating system. A flight
 * port (RTEMS, FreeRTOS + lwIP) reimplements this header and nothing else. */
#ifndef PLAT_H
#define PLAT_H
#include <stddef.h>
#include <stdint.h>

/* UDP */
int plat_udp_bind(uint16_t port);                 /* fd, or -1; port 0 = any free port */
uint16_t plat_udp_port(int fd);                   /* local port of a bound socket */
int plat_udp_send(int fd, const char *host, uint16_t port, const void *, size_t);   /* 0 or -1 */
long plat_udp_recv(int fd, void *, size_t, char ip[46], uint16_t *port);           /* bytes or -1 */
int plat_poll(const int *fds, int n, int timeout_ms, int *ready);   /* number ready, 0 timeout, -1 error */
void plat_close(int fd);
int plat_resolve(const char *host, char ip[46]);  /* IPv4 dotted form; 0 or -1 */

/* clocks */
double plat_wall(void);                           /* Unix seconds */
uint64_t plat_mono_ms(void);

/* files: whole-file reads into caller storage; a file larger than cap is refused */
int plat_read_file(const char *path, uint8_t *buf, size_t cap, size_t *len);
int plat_write(const char *path, const void *, size_t);
/* read up to cap bytes at offset (n = 0 at or past the end); -1 if the file cannot be read */
int plat_read_chunk(const char *path, uint64_t offset, uint8_t *buf, size_t cap, size_t *n);
int64_t plat_file_size(const char *path);         /* -1 if absent */
int plat_append(const char *path, const char *line);      /* appends line + '\n' */
int plat_append_bytes(const char *path, const void *, size_t);
int plat_rename(const char *from, const char *to);
int plat_mkdir_p(const char *path);
int plat_exists(const char *path);
int plat_scan(const char *dir, const char *prefix,
              void (*cb)(const char *name, uint64_t size, double mtime, void *), void *ctx);

/* signals: the handler only records the signal; the main loop asks for pending ones */
enum { PLAT_SIGHUP = 1, PLAT_SIGTERM = 2 };
void plat_catch_signals(void);
int plat_signals(void);                           /* pending PLAT_SIG* bits, cleared on read */
#endif
