/* FDBAQ decompression of Sentinel-1 radar samples: data format type D, "Decimation + FDBAQ"
 * (S1-IF-ASD-PL-0007 issue 13, sections 3.3.2.4 and 4.4, annex 5.2).
 *
 * The user data field of an echo packet holds four sections, IE, IO, QE, QO (in-phase and
 * quadrature, even and odd samples), each filled to a 16-bit word. Samples come in blocks of
 * 128. In IE every block starts with a 3-bit bit rate code (BRC); in QE with an 8-bit
 * threshold index (THIDX). A sample is a sign bit and a Huffman code of its magnitude; the
 * code table is chosen by the block's BRC. The value is rebuilt from BRC, THIDX and the
 * magnitude code with the tables of annex 5.2.
 *
 * Decoding only reads; it never looks beyond the octets it was given. */
#ifndef S1FDBAQ_H
#define S1FDBAQ_H
#include <stddef.h>
#include <stdint.h>

#define S1FDBAQ_MAX_NQ 32768             /* the header field holds up to 65,535; a packet of 65,542 octets cannot hold
                                            that many quads, and real IW packets have about 12,000 */
#define S1FDBAQ_BLOCK 128

enum { S1F_OK = 0, S1F_BAD_NQ = -1, S1F_BAD_BRC = -2, S1F_SHORT = -3 };

typedef struct {
    int nq;                                              /* quads decoded: 2 complex samples each */
    int8_t ie[S1FDBAQ_MAX_NQ], io[S1FDBAQ_MAX_NQ], qe[S1FDBAQ_MAX_NQ], qo[S1FDBAQ_MAX_NQ];   /* +-(magnitude code + 1) */
    uint8_t brc[S1FDBAQ_MAX_NQ / S1FDBAQ_BLOCK + 1], thidx[S1FDBAQ_MAX_NQ / S1FDBAQ_BLOCK + 1];
} s1fdbaq;

/* Decode the four sections of one packet's user data (n octets, nq quads) into w.
 * S1F_OK: *used is the number of octets the sections took (real packets: n or n - 2).
 * S1F_BAD_NQ: nq outside 1..S1FDBAQ_MAX_NQ. S1F_BAD_BRC: a bit rate code above 4.
 * S1F_SHORT: the sections do not fit into n octets. */
int s1fdbaq_decode(s1fdbaq *w, const uint8_t *ud, size_t n, int nq, size_t *used);
/* the sample values of the last decode: 4 * nq floats, per quad IE, QE, IO, QO
 * (two complex samples, real then imaginary) */
void s1fdbaq_values(const s1fdbaq *w, float *iq);
/* one value by the reconstruction law of section 4.4 (brc 0..4, thidx 0..255, mcode below the
 * number of levels of that BRC); 0 for arguments outside these ranges */
float s1fdbaq_value(int brc, int thidx, int mcode, int negative);

int cmd_s1echo(int argc, char **argv);            /* annexa-node s1echo (cmd_s1echo.c) */
#endif
