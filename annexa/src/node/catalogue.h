/* Product catalogue: what the operations centre uplinks so the dish can check delivered
 * Copernicus products. One entry per product file: its name, its Copernicus Data Space
 * Ecosystem id, its size in bytes and its MD5 (both as CDSE publishes them). */
#ifndef CATALOGUE_H
#define CATALOGUE_H
#include <stddef.h>
#include <stdint.h>
#include "util/pool.h"

typedef struct { char name[256], id[64], md5[33]; int64_t size; } cat_entry;
typedef struct catalogue catalogue;

catalogue *catalogue_load(arena *, const char *text, size_t n, char *err, size_t errlen);
const cat_entry *catalogue_find(const catalogue *, const char *name);
int catalogue_count(const catalogue *);
#endif
