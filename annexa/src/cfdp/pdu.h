/* CFDP protocol data units (CCSDS 727.0-B-5 section 5). Decoding only reads, and never
 * trusts a length beyond the octets it was given. Version 0 PDUs (727.0-B-4) have the
 * same layout except for the large-file flag and the checksum type, and decode too. */
#ifndef CFDP_PDU_H
#define CFDP_PDU_H
#include <stddef.h>
#include <stdint.h>

enum { CF_OK = 0, CF_SHORT = -1, CF_TRUNC = -2 };
enum { CF_EOF = 4, CF_FIN = 5, CF_ACK = 6, CF_META = 7, CF_NAK = 8, CF_PROMPT = 9, CF_KEEPALIVE = 12 };

typedef struct {
    /* fixed header (table 5-1) */
    int version, type, direction, mode, crc_flag, large, seg_ctrl, seg_meta, id_len, seq_len, data_len;
    size_t hdr_len, total;
    uint64_t src, seq, dst;
    int crc_ok;                 /* -1 no CRC, 0 wrong, 1 right */
    int directive;              /* -1 for a File Data PDU */
    int body_ok;                /* 0: the data field is too short for the fields it must hold */
    /* File Data (table 5-14) */
    uint64_t offset;
    const uint8_t *data;
    size_t len;
    /* EOF (5-6), Finished (5-7), ACK (5-8) */
    int cond, delivery_code, file_status, acked, tx_status;
    uint32_t checksum;
    uint64_t file_size;         /* EOF and Metadata */
    /* Metadata (5-9) */
    int closure, cksum_type;
    char src_name[256], dst_name[256];
    int src_name_len, dst_name_len;    /* as the LV says: a name may hold a zero octet */
    /* what the destination name asks of the receiver's file system */
    int dst_parent;             /* a ".." path component */
    int dst_absolute;           /* starts with '/' */
    int name_ctrl;              /* a control octet, a zero octet or a backslash in either name */
    /* options (TLVs, 5.4) after the fixed fields of Metadata, EOF and Finished */
    int tlv_ok;                 /* 0: an option runs past the end of the PDU, or its own fields do not fit in it */
    int n_tlv;
    int n_tlv_bad;              /* options this PDU must not carry (tables 5-6, 5-7, 5-9), or of an unknown type */
    int n_filestore;            /* filestore requests (5.4.1): create, delete, rename, ... at the receiver */
    int n_reserved_msg;         /* messages to user that start with "cfdp": proxy and directory operations (6.1) */
    int n_fault_override;       /* fault handler overrides (5.4.4) */
    int n_fault_ignore;         /* ... of them with handler code 3, "ignore error" */
    /* NAK (5-10) */
    uint64_t scope_start, scope_end;
    int n_requests;
    int nak_ok;                 /* 0: the scope or a segment request runs backwards, or a request leaves the scope */
} cf_pdu;

/* CF_OK; CF_SHORT: fewer octets than the header needs; CF_TRUNC: the PDU declares more
 * than avail (the header fields are filled). A PDU whose data field is too short for its
 * own fields decodes with body_ok = 0. */
int cf_decode(const uint8_t *b, size_t avail, cf_pdu *p);
uint16_t cf_crc16(const uint8_t *b, size_t n);      /* the CCSDS telecommand CRC (4.1.3.1) */
uint32_t cf_modular(const uint8_t *file, size_t n); /* the modular checksum (4.2.5) */
#endif
