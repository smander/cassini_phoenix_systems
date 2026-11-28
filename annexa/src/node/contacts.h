/* Contact plan (contacts.json): planned windows between nodes, in Unix seconds. */
#ifndef CONTACTS_H
#define CONTACTS_H
#include <stdint.h>

typedef struct { char name[16]; int from, to, rate; double start, end; } contact;
#define MAX_CONTACTS 256
typedef struct { double T0; contact c[MAX_CONTACTS]; int n; } contact_plan;

/* 0, or -1 if the file cannot be read or holds more than MAX_CONTACTS (refused, never cut) */

int contacts_load(const char *path, contact_plan *);
/* 1-based index of a contact to `to` whose window, widened by tol, holds t; a contact
 * from `prefer_from` wins when windows overlap. 0 = none. */
int contact_at(const contact_plan *, int to, double t, double tol, int prefer_from);
/* contacts to `to` (from `from`, 0 = any) that have not ended at `now` */
int contacts_more(const contact_plan *, int to, int from, double now);
#endif
