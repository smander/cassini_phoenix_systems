/* CFDP PDUs (CCSDS 727.0-B-5 section 5): the test builds each PDU octet by octet from
 * the standard's tables, independent of the decoder. */
#include "t.h"
#include <stdint.h>
#include "cfdp/pdu.h"

static uint8_t B[70000];

static size_t be(uint8_t *b, size_t at, int n, uint64_t v) {
    for (int i = 0; i < n; i++) b[at + i] = (uint8_t)(v >> (8 * (n - 1 - i)));
    return at + (size_t)n;
}

/* fixed header (table 5-1): 2-octet entity IDs, 4-octet sequence number; returns its length */
static size_t hdr(uint8_t *b, int type, int mode, int crc, int large, int segmeta, size_t data_len) {
    b[0] = (uint8_t)((1 << 5) | (type << 4) | (0 << 3) | (mode << 2) | (crc << 1) | large);
    be(b, 1, 2, data_len);
    b[3] = (uint8_t)((0 << 7) | (1 << 4) | (segmeta << 3) | 3);      /* entity ID length 2, sequence length 4 */
    be(b, 4, 2, 0x0102);          /* source entity */
    be(b, 6, 4, 0x00A0B0C0);      /* transaction sequence number */
    be(b, 10, 2, 0x0304);         /* destination entity */
    return 12;
}

TEST(test_file_data) {
    cf_pdu p;
    size_t h = hdr(B, 1, 1, 0, 0, 0, 4 + 5);
    be(B, h, 4, 70000);
    memcpy(B + h + 4, "hello", 5);
    CHECK_EQ_INT(cf_decode(B, h + 9, &p), CF_OK);
    CHECK_EQ_INT(p.version, 1); CHECK_EQ_INT(p.type, 1); CHECK_EQ_INT(p.direction, 0); CHECK_EQ_INT(p.mode, 1);
    CHECK_EQ_INT(p.crc_flag, 0); CHECK_EQ_INT(p.large, 0); CHECK_EQ_INT(p.crc_ok, -1);
    CHECK_EQ_INT(p.src, 0x0102); CHECK_EQ_INT(p.seq, 0x00A0B0C0); CHECK_EQ_INT(p.dst, 0x0304);
    CHECK_EQ_INT(p.hdr_len, 12); CHECK_EQ_INT(p.total, 21); CHECK_EQ_INT(p.directive, -1);
    CHECK_EQ_INT(p.body_ok, 1); CHECK_EQ_INT(p.offset, 70000); CHECK_EQ_INT(p.len, 5);
    CHECK(p.data == B + h + 4);
}

TEST(test_file_data_large_and_segment_metadata) {
    cf_pdu p;
    size_t h = hdr(B, 1, 1, 0, 1, 1, 1 + 3 + 8 + 2);
    B[h] = (uint8_t)((1 << 6) | 3);                  /* record continuation state, 3 octets of segment metadata */
    memcpy(B + h + 1, "abc", 3);
    be(B, h + 4, 8, 0x100000000ull + 7);            /* 64-bit offset: large file */
    memcpy(B + h + 12, "xy", 2);
    CHECK_EQ_INT(cf_decode(B, h + 14, &p), CF_OK);
    CHECK_EQ_INT(p.large, 1); CHECK_EQ_INT(p.seg_meta, 1);
    CHECK(p.offset == 0x100000000ull + 7); CHECK_EQ_INT(p.len, 2); CHECK(p.data[0] == 'x');
}

TEST(test_metadata) {
    cf_pdu p;
    size_t h = hdr(B, 0, 1, 0, 0, 0, 0), at = h;
    B[at++] = 7;                                     /* directive code: Metadata */
    B[at++] = (uint8_t)((1 << 6) | 15);              /* closure requested, checksum type 15 (null) */
    at = be(B, at, 4, 123456);
    B[at++] = 6; memcpy(B + at, "in.dat", 6); at += 6;
    B[at++] = 7; memcpy(B + at, "out.dat", 7); at += 7;
    be(B, 1, 2, at - h);
    CHECK_EQ_INT(cf_decode(B, at, &p), CF_OK);
    CHECK_EQ_INT(p.directive, CF_META); CHECK_EQ_INT(p.body_ok, 1);
    CHECK_EQ_INT(p.closure, 1); CHECK_EQ_INT(p.cksum_type, 15); CHECK_EQ_INT(p.file_size, 123456);
    CHECK_EQ_STR(p.src_name, "in.dat"); CHECK_EQ_STR(p.dst_name, "out.dat");
    be(B, 1, 2, at - h - 3);                         /* the destination name is cut short */
    CHECK_EQ_INT(cf_decode(B, at - 3, &p), CF_OK);
    CHECK_EQ_INT(p.body_ok, 0);
}

TEST(test_eof_finished_ack_nak) {
    cf_pdu p;
    size_t h = hdr(B, 0, 1, 0, 0, 0, 10);
    B[h] = 4; B[h + 1] = (uint8_t)(0 << 4);          /* EOF, condition: no error */
    be(B, h + 2, 4, 0xDEADBEEF);
    be(B, h + 6, 4, 123456);
    CHECK_EQ_INT(cf_decode(B, h + 10, &p), CF_OK);
    CHECK_EQ_INT(p.directive, CF_EOF); CHECK_EQ_INT(p.cond, 0);
    CHECK(p.checksum == 0xDEADBEEFu); CHECK_EQ_INT(p.file_size, 123456); CHECK_EQ_INT(p.body_ok, 1);
    h = hdr(B, 0, 0, 0, 0, 0, 2);
    B[h] = 5; B[h + 1] = (uint8_t)((5 << 4) | (1 << 2) | 2);     /* Finished: checksum failure, incomplete, retained */
    CHECK_EQ_INT(cf_decode(B, h + 2, &p), CF_OK);
    CHECK_EQ_INT(p.directive, CF_FIN); CHECK_EQ_INT(p.cond, 5); CHECK_EQ_INT(p.delivery_code, 1); CHECK_EQ_INT(p.file_status, 2);
    h = hdr(B, 0, 0, 0, 0, 0, 3);
    B[h] = 6; B[h + 1] = (uint8_t)(4 << 4); B[h + 2] = (uint8_t)((0 << 4) | 1);
    CHECK_EQ_INT(cf_decode(B, h + 3, &p), CF_OK);
    CHECK_EQ_INT(p.directive, CF_ACK); CHECK_EQ_INT(p.acked, 4); CHECK_EQ_INT(p.cond, 0);
    h = hdr(B, 0, 0, 0, 0, 0, 1 + 8 + 16);
    B[h] = 8;
    be(B, h + 1, 4, 0); be(B, h + 5, 4, 5000);       /* scope */
    be(B, h + 9, 4, 1000); be(B, h + 13, 4, 2000); be(B, h + 17, 4, 3000); be(B, h + 21, 4, 3500);
    CHECK_EQ_INT(cf_decode(B, h + 25, &p), CF_OK);
    CHECK_EQ_INT(p.directive, CF_NAK); CHECK_EQ_INT(p.scope_end, 5000); CHECK_EQ_INT(p.n_requests, 2);
}

TEST(test_crc) {
    cf_pdu p;
    size_t h = hdr(B, 1, 1, 1, 0, 0, 4 + 3 + 2);
    be(B, h, 4, 0);
    memcpy(B + h + 4, "abc", 3);
    be(B, h + 7, 2, cf_crc16(B, h + 7));             /* the CRC covers the header and the data before it (4.1.3.2) */
    CHECK_EQ_INT(cf_decode(B, h + 9, &p), CF_OK);
    CHECK_EQ_INT(p.crc_ok, 1); CHECK_EQ_INT(p.len, 3);
    B[h + 5] ^= 1;
    CHECK_EQ_INT(cf_decode(B, h + 9, &p), CF_OK);
    CHECK_EQ_INT(p.crc_ok, 0);
    CHECK_EQ_INT(cf_crc16((const uint8_t *)"123456789", 9), 0x29B1);    /* CRC-16 with polynomial 1021, preset FFFF */
}

TEST(test_refuses_short_and_truncated) {
    cf_pdu p;
    size_t h = hdr(B, 1, 1, 0, 0, 0, 4 + 5);
    be(B, h, 4, 0);
    CHECK_EQ_INT(cf_decode(B, 3, &p), CF_SHORT);
    CHECK_EQ_INT(cf_decode(B, 11, &p), CF_SHORT);       /* the header's own IDs do not fit */
    CHECK_EQ_INT(cf_decode(B, h + 8, &p), CF_TRUNC);    /* declares more data than there is */
    CHECK_EQ_INT(p.total, h + 9);
    h = hdr(B, 1, 1, 0, 0, 0, 2);                       /* too short for an offset */
    CHECK_EQ_INT(cf_decode(B, h + 2, &p), CF_OK);
    CHECK_EQ_INT(p.body_ok, 0);
}

/* the modular checksum, with the example of the standard's annex: octets 00 .. 0e */
TEST(test_modular_checksum) {
    uint8_t f[15];
    for (int i = 0; i < 15; i++) f[i] = (uint8_t)i;
    CHECK(cf_modular(f, 15) == 0x181C2015u);
    CHECK(cf_modular(f, 0) == 0);
    uint8_t g[8] = {0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 2};       /* the carry out of 32 bits is dropped */
    CHECK(cf_modular(g, 8) == 1);
}

static size_t hex(const char *h, uint8_t *out) {
    size_t n = 0;
    for (; h[0] && h[1]; h += 2) {
        unsigned v;
        sscanf(h, "%2x", &v);
        out[n++] = (uint8_t)v;
    }
    return n;
}

/* PDUs as another implementation sent them: from the captures attached to Wireshark issue
 * 9517 (CFDP_CAP_1.pcapng, CFDP_CAP_2.pcapng, recorded 2013). Protocol version 0,
 * acknowledged mode, every PDU with a CRC. */
TEST(test_pdus_of_another_implementation) {
    cf_pdu p;
    size_t n = hex("02002e010101490207800007d458083530306b2e7478740b3530306b7265632e747874000f000c6e65775f66696c652e74787400ef9c", B);
    CHECK_EQ_INT(cf_decode(B, n, &p), CF_OK);
    CHECK_EQ_INT(p.version, 0); CHECK_EQ_INT(p.mode, 0); CHECK_EQ_INT(p.crc_ok, 1); CHECK_EQ_INT(p.total, n);
    CHECK_EQ_INT(p.src, 1); CHECK_EQ_INT(p.seq, 0x149); CHECK_EQ_INT(p.dst, 2);
    CHECK_EQ_INT(p.directive, CF_META); CHECK_EQ_INT(p.body_ok, 1); CHECK_EQ_INT(p.file_size, 513112);
    CHECK_EQ_INT(p.cksum_type, 0);
    CHECK_EQ_STR(p.src_name, "500k.txt"); CHECK_EQ_STR(p.dst_name, "500krec.txt");
    n = hex("02000c01010149020400235679030007d458e0d7", B);
    CHECK_EQ_INT(cf_decode(B, n, &p), CF_OK);
    CHECK_EQ_INT(p.directive, CF_EOF); CHECK_EQ_INT(p.crc_ok, 1); CHECK_EQ_INT(p.cond, 0);
    CHECK(p.checksum == 0x23567903u); CHECK_EQ_INT(p.file_size, 513112);
    n = hex("0a00050101014902064001e0dd", B);
    CHECK_EQ_INT(cf_decode(B, n, &p), CF_OK);
    CHECK_EQ_INT(p.directive, CF_ACK); CHECK_EQ_INT(p.direction, 1); CHECK_EQ_INT(p.crc_ok, 1); CHECK_EQ_INT(p.acked, 4);
    n = hex("0a00160101014902050a0110000c6e65775f66696c652e7478740000691c", B);
    CHECK_EQ_INT(cf_decode(B, n, &p), CF_OK);
    CHECK_EQ_INT(p.directive, CF_FIN); CHECK_EQ_INT(p.crc_ok, 1); CHECK_EQ_INT(p.cond, 0); CHECK_EQ_INT(p.file_status, 2);
    n = hex("02000c00021a010400235679030007d45813fa", B);      /* one-octet entity IDs and sequence number */
    CHECK_EQ_INT(cf_decode(B, n, &p), CF_OK);
    CHECK_EQ_INT(p.id_len, 1); CHECK_EQ_INT(p.seq_len, 1); CHECK_EQ_INT(p.src, 2); CHECK_EQ_INT(p.seq, 0x1a); CHECK_EQ_INT(p.dst, 1);
    CHECK_EQ_INT(p.directive, CF_EOF); CHECK_EQ_INT(p.crc_ok, 1); CHECK_EQ_INT(p.file_size, 513112);
    B[5] ^= 1;                                                  /* one bit changed: the CRC no longer agrees */
    CHECK_EQ_INT(cf_decode(B, n, &p), CF_OK);
    CHECK_EQ_INT(p.crc_ok, 0);
}

/* a Metadata PDU with the given names and options; returns its total length */
static size_t meta_with(const char *src, size_t sl, const char *dst, size_t dl, const uint8_t *opt, size_t ol) {
    size_t h = hdr(B, 0, 1, 0, 0, 0, 0), at = h;
    B[at++] = 7;
    B[at++] = 0;
    at = be(B, at, 4, 1000);
    B[at++] = (uint8_t)sl; memcpy(B + at, src, sl); at += sl;
    B[at++] = (uint8_t)dl; memcpy(B + at, dst, dl); at += dl;
    if (ol) memcpy(B + at, opt, ol);
    at += ol;
    be(B, 1, 2, at - h);
    return at;
}

/* options of a Metadata PDU (table 5-9, section 5.4): type, length, value */
TEST(test_metadata_options) {
    cf_pdu p;
    const uint8_t opt[] = {
        0x00, 7, 0x10, 5, 'o', 'l', 'd', '.', 'x',          /* filestore request: delete file "old.x" */
        0x02, 6, 'c', 'f', 'd', 'p', 0x00, 0x01,            /* message to user, reserved for CFDP (proxy operations) */
        0x02, 5, 'h', 'e', 'l', 'l', 'o',                   /* message to user, the user's own */
        0x04, 1, (5 << 4) | 3,                              /* fault handler override: file checksum failure -> ignore */
        0x04, 1, (4 << 4) | 1,                              /* fault handler override: filestore rejection -> cancel */
        0x05, 2, 0xAB, 0xCD};                               /* flow label */
    size_t n = meta_with("a.dat", 5, "b.dat", 5, opt, sizeof opt);
    CHECK_EQ_INT(cf_decode(B, n, &p), CF_OK);
    CHECK_EQ_INT(p.body_ok, 1); CHECK_EQ_INT(p.tlv_ok, 1); CHECK_EQ_INT(p.n_tlv, 6); CHECK_EQ_INT(p.n_tlv_bad, 0);
    CHECK_EQ_INT(p.n_filestore, 1); CHECK_EQ_INT(p.n_reserved_msg, 1);
    CHECK_EQ_INT(p.n_fault_override, 2); CHECK_EQ_INT(p.n_fault_ignore, 1);
    CHECK_EQ_INT(p.src_name_len, 5); CHECK_EQ_INT(p.dst_name_len, 5);
    n = meta_with("a.dat", 5, "b.dat", 5, NULL, 0);          /* no options at all */
    CHECK_EQ_INT(cf_decode(B, n, &p), CF_OK);
    CHECK_EQ_INT(p.tlv_ok, 1); CHECK_EQ_INT(p.n_tlv, 0);
}

/* an option that does not fit into the PDU (NASA CF issue 537: length 9, 1 octet present) */
TEST(test_options_that_do_not_fit) {
    cf_pdu p;
    const uint8_t over[] = {0x05, 9, 0xAA}, half[] = {0x02};
    size_t n = meta_with("a", 1, "b", 1, over, sizeof over);
    CHECK_EQ_INT(cf_decode(B, n, &p), CF_OK);
    CHECK_EQ_INT(p.body_ok, 1); CHECK_EQ_INT(p.tlv_ok, 0);
    n = meta_with("a", 1, "b", 1, half, sizeof half);        /* a type with no length */
    CHECK_EQ_INT(cf_decode(B, n, &p), CF_OK);
    CHECK_EQ_INT(p.tlv_ok, 0);
    const uint8_t fs[] = {0x00, 3, 0x10, 9, 'x'};            /* filestore request whose file name LV runs past the option */
    n = meta_with("a", 1, "b", 1, fs, sizeof fs);
    CHECK_EQ_INT(cf_decode(B, n, &p), CF_OK);
    CHECK_EQ_INT(p.tlv_ok, 0);
}

/* each PDU allows only some options: Metadata 00, 02, 04, 05; EOF and Finished the fault
 * location (06) and only with an error condition; Finished also filestore responses (01) */
TEST(test_options_not_allowed_for_the_pdu) {
    cf_pdu p;
    const uint8_t eid[] = {0x06, 2, 0x00, 0x15};
    size_t n = meta_with("a", 1, "b", 1, eid, sizeof eid);
    CHECK_EQ_INT(cf_decode(B, n, &p), CF_OK);
    CHECK_EQ_INT(p.tlv_ok, 1); CHECK_EQ_INT(p.n_tlv_bad, 1);
    const uint8_t unk[] = {0x33, 1, 0x00};
    n = meta_with("a", 1, "b", 1, unk, sizeof unk);
    CHECK_EQ_INT(cf_decode(B, n, &p), CF_OK);
    CHECK_EQ_INT(p.n_tlv_bad, 1);
    for (int cond = 0; cond <= 5; cond += 5) {              /* EOF, No error and File checksum failure, with a fault location */
        size_t h = hdr(B, 0, 1, 0, 0, 0, 10 + sizeof eid);
        B[h] = 4; B[h + 1] = (uint8_t)(cond << 4);
        be(B, h + 2, 4, 0); be(B, h + 6, 4, 100);
        memcpy(B + h + 10, eid, sizeof eid);
        CHECK_EQ_INT(cf_decode(B, h + 10 + sizeof eid, &p), CF_OK);
        CHECK_EQ_INT(p.body_ok, 1); CHECK_EQ_INT(p.tlv_ok, 1); CHECK_EQ_INT(p.n_tlv, 1);
        CHECK_EQ_INT(p.n_tlv_bad, cond == 0);
    }
    const uint8_t five[] = {6, 2, 0, 1, 6, 2, 0, 2, 6, 2, 0, 3, 6, 2, 0, 4, 6, 2, 0, 5};   /* five entity IDs (CF issue 537) */
    size_t h = hdr(B, 0, 1, 0, 0, 0, 10 + sizeof five);
    B[h] = 4; B[h + 1] = (uint8_t)(5 << 4);
    be(B, h + 2, 4, 0); be(B, h + 6, 4, 100);
    memcpy(B + h + 10, five, sizeof five);
    CHECK_EQ_INT(cf_decode(B, h + 10 + sizeof five, &p), CF_OK);
    CHECK_EQ_INT(p.n_tlv, 5); CHECK_EQ_INT(p.n_tlv_bad, 4);              /* one fault location, not five */
    const uint8_t resp[] = {0x01, 4, 0x10, 1, 'x', 0};                   /* Finished with a filestore response */
    h = hdr(B, 0, 0, 0, 0, 0, 2 + sizeof resp);
    B[h] = 5; B[h + 1] = 0;
    memcpy(B + h + 2, resp, sizeof resp);
    CHECK_EQ_INT(cf_decode(B, h + 2 + sizeof resp, &p), CF_OK);
    CHECK_EQ_INT(p.tlv_ok, 1); CHECK_EQ_INT(p.n_tlv, 1); CHECK_EQ_INT(p.n_tlv_bad, 0);
}

/* NASA CF issue 491: a file name whose length octet says 255 with 3 octets present */
TEST(test_name_length_beyond_the_pdu) {
    cf_pdu p;
    size_t h = hdr(B, 0, 1, 0, 0, 0, 0), at = h;
    B[at++] = 7; B[at++] = 0;
    at = be(B, at, 4, 1000);
    B[at++] = 0xFF; memcpy(B + at, "abc", 3); at += 3;
    B[at++] = 0xFF; memcpy(B + at, "def", 3); at += 3;
    be(B, 1, 2, at - h);
    CHECK_EQ_INT(cf_decode(B, at, &p), CF_OK);
    CHECK_EQ_INT(p.body_ok, 0);
}

/* what a destination name asks of the receiver's file system */
TEST(test_destination_name_facts) {
    cf_pdu p;
    struct { const char *dst; size_t n; int parent, absolute, ctrl; } c[] = {
        {"out.dat", 7, 0, 0, 0}, {"dir/out.dat", 11, 0, 0, 0}, {"../out.dat", 10, 1, 0, 0}, {"a/../../b", 9, 1, 0, 0},
        {"..", 2, 1, 0, 0}, {"a..b/c", 6, 0, 0, 0}, {"/etc/x", 6, 0, 1, 0}, {"a\\b", 3, 0, 0, 1}, {"a\0b", 3, 0, 0, 1},
        {"a\nb", 3, 0, 0, 1}, {"", 0, 0, 0, 0}};
    for (size_t i = 0; i < sizeof c / sizeof c[0]; i++) {
        size_t n = meta_with("s", 1, c[i].dst, c[i].n, NULL, 0);
        CHECK_EQ_INT(cf_decode(B, n, &p), CF_OK);
        CHECK_EQ_INT(p.body_ok, 1);
        CHECK_EQ_INT(p.dst_parent, c[i].parent); CHECK_EQ_INT(p.dst_absolute, c[i].absolute); CHECK_EQ_INT(p.name_ctrl, c[i].ctrl);
    }
    size_t n = meta_with("s\x01", 2, "ok", 2, NULL, 0);      /* a control octet in the source name counts too */
    CHECK_EQ_INT(cf_decode(B, n, &p), CF_OK);
    CHECK_EQ_INT(p.name_ctrl, 1);
}

/* NAK (table 5-10): every segment request lies inside the scope and does not run backwards */
TEST(test_nak_ranges) {
    cf_pdu p;
    struct { uint32_t s0, s1, a, b; int ok; } c[] = {
        {0, 5000, 1000, 2000, 1}, {0, 5000, 0, 5000, 1}, {0, 5000, 2000, 1000, 0}, {0, 5000, 4000, 6000, 0},
        {1000, 5000, 500, 1500, 0}, {5000, 0, 0, 0, 0}};
    for (size_t i = 0; i < sizeof c / sizeof c[0]; i++) {
        size_t h = hdr(B, 0, 0, 0, 0, 0, 1 + 16);
        B[h] = 8;
        be(B, h + 1, 4, c[i].s0); be(B, h + 5, 4, c[i].s1); be(B, h + 9, 4, c[i].a); be(B, h + 13, 4, c[i].b);
        CHECK_EQ_INT(cf_decode(B, h + 17, &p), CF_OK);
        CHECK_EQ_INT(p.body_ok, 1); CHECK_EQ_INT(p.nak_ok, c[i].ok);
    }
}

int main(void) {
    RUN(test_file_data);
    RUN(test_file_data_large_and_segment_metadata);
    RUN(test_metadata);
    RUN(test_eof_finished_ack_nak);
    RUN(test_crc);
    RUN(test_refuses_short_and_truncated);
    RUN(test_modular_checksum);
    RUN(test_pdus_of_another_implementation);
    RUN(test_metadata_options);
    RUN(test_options_that_do_not_fit);
    RUN(test_options_not_allowed_for_the_pdu);
    RUN(test_name_length_beyond_the_pdu);
    RUN(test_destination_name_facts);
    RUN(test_nak_ranges);
    return T_DONE("test_cfdp_pdu");
}
