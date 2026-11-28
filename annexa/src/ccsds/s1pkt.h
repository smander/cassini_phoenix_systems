/* Sentinel-1 SAR space packet (ISP): CCSDS primary header (6 octets) and the SAR
 * secondary header (62 octets), as in S1-IF-ASD-PL-0007 issue 13 section 3, and the
 * ground station's annotation record (26 octets per packet, S1PD.SP.00110.ASTR Table 9).
 * Decoding only reads; it never trusts a length beyond the bytes it was given. */
#ifndef S1PKT_H
#define S1PKT_H
#include <stddef.h>
#include <stdint.h>

#define S1_SYNC 0x352EF853u
#define S1_HDR 68            /* primary + secondary header */
#define S1_ANNOT 26

enum { S1_OK = 0, S1_SHORT = -1, S1_TRUNC = -2, S1_BADLEN = -3 };

typedef struct {
    int version, type, shf, pid, pcat, seq_flags, seq, pdl;
    size_t total;                    /* whole packet: 6 + pdl + 1 */
    uint32_t coarse;
    uint16_t fine;
    int64_t time_us;                 /* coarse seconds + fine/65536 s, in microseconds */
    uint32_t sync, dtid, icid;
    int ecc, test_mode, rx_ch;
    int widx;                        /* sub-commutated ancillary word index: 0 none, 1..64 */
    uint16_t word;
    uint32_t spct, prict;            /* space packet count, PRI count */
    int err_flag, baq_mode, baq_block, range_dec, rx_gain, cal_mode, tx_pulse, sig_type, swap, swath;
    int nq;                          /* number of quads */
    /* radar configuration, as coded (sections 3.2.5.6 to 3.2.5.13); times in units of 1/f_ref */
    int txprr_code, txpsf_code;      /* Tx pulse ramp rate and start frequency: bit 0 polarity, 15 bits magnitude */
    uint32_t txpl, pri, swst, swl;   /* Tx pulse length, pulse repetition interval, sampling window start and length */
    int rank;                        /* PRIs between a Tx pulse and its echo */
    int pol, el_beam, az_beam;       /* SAS SSB message: polarisation, elevation and azimuth beam address */
} s1pkt;

/* S1_OK; S1_SHORT: fewer than 68 octets; S1_BADLEN: the length field is below the
 * secondary header; S1_TRUNC: the packet declares more than avail (fields are filled). */
int s1pkt_decode(const uint8_t *b, size_t avail, s1pkt *p);
/* offset of the first packet start at or after from whose sync marker is intact, or -1 */
long s1pkt_resync(const uint8_t *b, size_t n, size_t from);

typedef struct {
    int64_t sensing_us, downlink_us;     /* microseconds since 2000-01-01 */
    int length, frames, missing, crc_flag, vcid_present, vcid, channel;
} s1annot;
void s1annot_decode(const uint8_t b[S1_ANNOT], s1annot *r);
#endif
