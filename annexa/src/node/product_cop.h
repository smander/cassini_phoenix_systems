/* Copernicus product profile. A product file travels with a small envelope in front of
 * it, so the dish knows which catalogue entry to check; the product bytes are untouched,
 * so their MD5 is the one the Copernicus Data Space Ecosystem publishes.
 *   "CPR1" | u8 name_len | name | u64 content_len (big-endian) | content
 * Fields are -1 when they do not apply (not a product, or not in the catalogue). */
#ifndef PRODUCT_COP_H
#define PRODUCT_COP_H
#include <stddef.h>
#include <stdint.h>
#include "node/catalogue.h"

typedef struct {
    int64_t product;       /* 1 a product envelope; 0 none where products are expected; -1 another profile */
    int64_t envelope_ok;   /* magic, a name, and content_len equal to the bytes present */
    int64_t known;         /* the name is in the catalogue */
    int64_t size_ok;       /* content_len = bytes present = catalogue size */
    int64_t md5_ok;        /* MD5 of the bytes present = catalogue MD5 */
    int64_t content_len, present;
    char name[256];
} prod_fields;

/* strict: the node expects products only (config "product": "copernicus") */
int product_check_buf(const uint8_t *, size_t, const catalogue *, int strict, prod_fields *);
/* the same, streaming the file in chunks; -1 if it cannot be read */
int product_check_file(const char *path, const catalogue *, int strict, prod_fields *);
/* the product name in an envelope at the start of these bytes, or "" */
void product_name(const uint8_t *, size_t, char name[256]);
/* 1 if the file holds exactly these bytes (compared in chunks), 0 if not, -1 if unreadable */
int file_equals(const char *path, const uint8_t *, size_t);
#endif
