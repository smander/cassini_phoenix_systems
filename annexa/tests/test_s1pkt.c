/* Sentinel-1 SAR space packet (S1-IF-ASD-PL-0007 issue 13, section 3): the test builds
 * packets octet by octet from the spec's tables, independent of the decoder. */
#include "t.h"
#include <stdint.h>
#include "ccsds/s1pkt.h"
#include "plat/plat.h"

static void be(uint8_t *b, int off, int n, uint64_t v) {
    for (int i = 0; i < n; i++) b[off + i] = (uint8_t)(v >> (8 * (n - 1 - i)));
}

/* a packet of total length len (a multiple of 4, >= 68), with distinct field values */
static void mk(uint8_t *b, size_t len) {
    memset(b, 0, len);
    be(b, 0, 2, (0u << 13) | (0u << 12) | (1u << 11) | (65u << 4) | 12u);   /* version, type, SH flag, PID, PCAT */
    be(b, 2, 2, (3u << 14) | 1234u);                                        /* sequence flags, count */
    be(b, 4, 2, len - 6 - 1);                                               /* packet data length */
    be(b, 6, 4, 1400000000u);                                               /* coarse time */
    be(b, 10, 2, 0x8000);                                                   /* fine time: half a second */
    be(b, 12, 4, 0x352EF853u);
    be(b, 16, 4, 0x00A90E00u);                                              /* data take ID */
    b[20] = 7;                                                              /* ECC number */
    b[21] = (uint8_t)((2u << 4) | 1u);                                      /* test mode (bits 1-3), Rx channel (bits 4-7) */
    be(b, 22, 4, 0x11223344u);                                              /* instrument configuration ID */
    b[26] = 22;                                                             /* sub-commutated word index */
    be(b, 27, 2, 0xBEEF);
    be(b, 29, 4, 100000u);                                                  /* space packet count */
    be(b, 33, 4, 100002u);                                                  /* PRI count */
    b[37] = (uint8_t)(0x80 | 12u);                                          /* error flag, BAQ mode */
    b[38] = 31;                                                             /* BAQ block length */
    b[40] = 4;                                                              /* range decimation */
    b[41] = 9;                                                              /* Rx gain */
    be(b, 42, 2, 0x8000u | 1605u);                                          /* Tx pulse ramp rate: up-chirp, magnitude */
    be(b, 44, 2, 12335u);                                                   /* Tx pulse start frequency: negative */
    be(b, 46, 3, 1967u);                                                    /* Tx pulse length */
    b[49] = (uint8_t)(0xE0 | 9u);                                           /* 3 spare bits, rank */
    be(b, 50, 3, 21859u);                                                   /* PRI */
    be(b, 53, 3, 3951u);                                                    /* sampling window start time */
    be(b, 56, 3, 13974u);                                                   /* sampling window length */
    b[59] = (uint8_t)(0x80u | (5u << 4) | 0x0Fu);                           /* SAS SSB: flag bit, polarisation (bits 1-3), other bits set */
    be(b, 60, 2, (6u << 12) | 0x0C00u | 732u);                              /* elevation beam, 2 spare bits (set), azimuth beam */
    b[62] = (uint8_t)((1u << 6) | 5u);                                      /* cal mode, Tx pulse number */
    b[63] = (uint8_t)((8u << 4) | 1u);                                      /* signal type, swap flag */
    b[64] = 3;                                                              /* swath number */
    be(b, 65, 2, 777);                                                      /* number of quads */
}

TEST(test_fields) {
    uint8_t b[200];
    s1pkt p;
    mk(b, 200);
    CHECK_EQ_INT(s1pkt_decode(b, 200, &p), S1_OK);
    CHECK_EQ_INT(p.version, 0); CHECK_EQ_INT(p.type, 0); CHECK_EQ_INT(p.shf, 1);
    CHECK_EQ_INT(p.pid, 65); CHECK_EQ_INT(p.pcat, 12);
    CHECK_EQ_INT(p.seq_flags, 3); CHECK_EQ_INT(p.seq, 1234);
    CHECK_EQ_INT(p.pdl, 193); CHECK_EQ_INT(p.total, 200);
    CHECK_EQ_INT(p.coarse, 1400000000u); CHECK_EQ_INT(p.fine, 0x8000);
    CHECK_EQ_INT(p.time_us, 1400000000LL * 1000000 + 500000);
    CHECK_EQ_INT(p.sync, 0x352EF853u); CHECK_EQ_INT(p.dtid, 0x00A90E00u);
    CHECK_EQ_INT(p.ecc, 7); CHECK_EQ_INT(p.test_mode, 2); CHECK_EQ_INT(p.rx_ch, 1);
    CHECK_EQ_INT(p.icid, 0x11223344u);
    CHECK_EQ_INT(p.widx, 22); CHECK_EQ_INT(p.word, 0xBEEF);
    CHECK_EQ_INT(p.spct, 100000); CHECK_EQ_INT(p.prict, 100002);
    CHECK_EQ_INT(p.err_flag, 1); CHECK_EQ_INT(p.baq_mode, 12); CHECK_EQ_INT(p.baq_block, 31);
    CHECK_EQ_INT(p.range_dec, 4); CHECK_EQ_INT(p.rx_gain, 9);
    CHECK_EQ_INT(p.cal_mode, 1); CHECK_EQ_INT(p.tx_pulse, 5);
    CHECK_EQ_INT(p.sig_type, 8); CHECK_EQ_INT(p.swap, 1); CHECK_EQ_INT(p.swath, 3);
    CHECK_EQ_INT(p.nq, 777);
    CHECK_EQ_INT(p.txprr_code, 0x8000 | 1605); CHECK_EQ_INT(p.txpsf_code, 12335); CHECK_EQ_INT(p.txpl, 1967);
    CHECK_EQ_INT(p.rank, 9); CHECK_EQ_INT(p.pri, 21859); CHECK_EQ_INT(p.swst, 3951); CHECK_EQ_INT(p.swl, 13974);
    CHECK_EQ_INT(p.pol, 5); CHECK_EQ_INT(p.el_beam, 6); CHECK_EQ_INT(p.az_beam, 732);
}

TEST(test_refuses_short_truncated_and_bad_length) {
    uint8_t b[200];
    s1pkt p;
    mk(b, 200);
    CHECK_EQ_INT(s1pkt_decode(b, 67, &p), S1_SHORT);       /* less than the two headers */
    CHECK_EQ_INT(s1pkt_decode(b, 199, &p), S1_TRUNC);      /* declares more than there is */
    CHECK_EQ_INT(p.total, 200);                            /* the header was still read */
    be(b, 4, 2, 60);                                       /* data field shorter than the secondary header */
    CHECK_EQ_INT(s1pkt_decode(b, 200, &p), S1_BADLEN);
}

TEST(test_resync_on_the_sync_marker) {
    static uint8_t b[600];
    memset(b, 0xEE, sizeof b);
    mk(b + 100, 200);
    mk(b + 300, 200);
    CHECK_EQ_INT(s1pkt_resync(b, sizeof b, 0), 100);       /* the packet starts 12 octets before the marker */
    CHECK_EQ_INT(s1pkt_resync(b, sizeof b, 101), 300);
    CHECK_EQ_INT(s1pkt_resync(b, sizeof b, 301), -1);
    CHECK_EQ_INT(s1pkt_resync(b, 110, 0), -1);             /* marker cut off */
}

/* annotation record (S1PD.SP.00110.ASTR Table 9): 26 bytes per packet */
TEST(test_annotation_record) {
    uint8_t a[26] = {0};
    s1annot r;
    be(a, 0, 2, 9818); be(a, 2, 4, 55786123); be(a, 6, 2, 456);    /* sensing: days, ms, us */
    be(a, 8, 2, 9818); be(a, 10, 4, 59000000); be(a, 14, 2, 0);    /* downlink */
    be(a, 16, 2, 193);                                              /* packet length */
    be(a, 18, 2, 5);                                                /* frames */
    be(a, 20, 2, 1);                                                /* missing frames */
    a[22] = 0;
    a[23] = (uint8_t)(0x80 | 17u);                                  /* VCID present, VCID */
    a[24] = (uint8_t)(1u << 6);                                     /* channel 01 */
    s1annot_decode(a, &r);
    CHECK_EQ_INT(r.sensing_us, (9818LL * 86400000 + 55786123) * 1000 + 456);
    CHECK_EQ_INT(r.downlink_us, (9818LL * 86400000 + 59000000) * 1000);
    CHECK_EQ_INT(r.length, 193); CHECK_EQ_INT(r.frames, 5); CHECK_EQ_INT(r.missing, 1);
    CHECK_EQ_INT(r.crc_flag, 0); CHECK_EQ_INT(r.vcid_present, 1); CHECK_EQ_INT(r.vcid, 17);
    CHECK_EQ_INT(r.channel, 1);
}

/* the radar configuration of a real packet (IW2, VV): the values are physically what IW2 is.
 * Pulse: 2327 / 37.53472224 MHz = 62.0 us; PRI 25857 -> PRF 1451.6 Hz; ramp rate code 33928
 * is an up-chirp of 0.7793 MHz/us, times the pulse length 48.3 MHz, the IW2 bandwidth. */
TEST(test_radar_configuration_of_a_real_packet) {
    static uint8_t b[20000];
    size_t n = 0;
    s1pkt p;
    CHECK_EQ_INT(plat_read_chunk("tests/fixtures/s1real/excerpt-vv.dat", 0, b, sizeof b, &n), 0);
    CHECK_EQ_INT(s1pkt_decode(b, n, &p), S1_OK);
    CHECK_EQ_INT(p.swath, 11); CHECK_EQ_INT(p.nq, 12070); CHECK_EQ_INT(p.baq_mode, 12); CHECK_EQ_INT(p.range_dec, 11);
    CHECK_EQ_INT(p.txprr_code, 33928); CHECK_EQ_INT(p.txpsf_code, 10546); CHECK_EQ_INT(p.txpl, 2327);
    CHECK_EQ_INT(p.rank, 8); CHECK_EQ_INT(p.pri, 25857); CHECK_EQ_INT(p.swst, 5419); CHECK_EQ_INT(p.swl, 16648);
    CHECK_EQ_INT(p.pol, 7); CHECK_EQ_INT(p.el_beam, 7); CHECK_EQ_INT(p.az_beam, 503);
    double fref = 37.53472224, rate = (p.txprr_code & 0x7FFF) * fref * fref / 2097152.0, band = rate * p.txpl / fref;
    CHECK(p.txprr_code >> 15 == 1);                                  /* up-chirp */
    CHECK(band > 48.0 && band < 48.6);                               /* MHz */
}

int main(void) {
    RUN(test_fields);
    RUN(test_refuses_short_truncated_and_bad_length);
    RUN(test_resync_on_the_sync_marker);
    RUN(test_annotation_record);
    RUN(test_radar_configuration_of_a_real_packet);
    return T_DONE("test_s1pkt");
}
