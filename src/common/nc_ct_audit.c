/* libnewciphers - audit log for NC_CT_DECLASSIFY (only compiled with NC_CT_TESTING + NC_CT_AUDIT).
 * Each call marks the region public (as in normal mode) and records the call site and the first
 * NC_CT_AUDIT_MAXBYTES bytes, so tests/ct/ct_audit.c can verify the declassification mechanically.
 *
 * The log is capped PER CALL SITE (NC_CT_AUDIT_PERSITE records per reset), not only globally: a site
 * that fires millions of times (e.g. a rejection-sampling flag) must not push the other sites of the
 * same operation out of the log. Every call is still counted per site, so the harness can report how
 * much of a site was sampled; nothing is dropped silently. */
#include "nc_ct.h"
#if defined(NC_CT_TESTING) && defined(NC_CT_AUDIT)
#include <string.h>

static nc_ct_audit_rec g_rec[NC_CT_AUDIT_MAXREC];
static size_t g_n;
static size_t g_overflow; /* records lost because the GLOBAL buffer was full (should stay 0) */
static nc_ct_audit_site g_site[NC_CT_AUDIT_MAXSITES];
static size_t g_nsite;
static size_t g_last; /* index of the most recently used site (hot path) */

static nc_ct_audit_site *site_lookup(const char *file, int line) {
    if (g_last < g_nsite && g_site[g_last].line == line && g_site[g_last].file == file) return &g_site[g_last];
    for (size_t i = 0; i < g_nsite; i++)
        if (g_site[i].line == line && (g_site[i].file == file || !strcmp(g_site[i].file, file))) {
            g_last = i;
            return &g_site[i];
        }
    if (g_nsite >= NC_CT_AUDIT_MAXSITES) return NULL;
    g_last = g_nsite;
    nc_ct_audit_site *s = &g_site[g_nsite++];
    s->file = file;
    s->line = line;
    s->total = 0;
    s->recorded = 0;
    return s;
}

void nc_ct_audit_record(const void *p, size_t n, const char *file, int line) {
    VALGRIND_MAKE_MEM_DEFINED(p, n);  /* public from here on (same as normal mode) */
    nc_ct_audit_site *s = site_lookup(file, line);
    if (!s) { g_overflow++; return; }
    s->total++;
    if (s->recorded >= NC_CT_AUDIT_PERSITE) return; /* sampled: counted in total, not stored */
    if (g_n >= NC_CT_AUDIT_MAXREC) { g_overflow++; return; }
    s->recorded++;
    nc_ct_audit_rec *r = &g_rec[g_n++];
    r->file = file;
    r->line = line;
    r->len = n;
    memset(r->bytes, 0, sizeof r->bytes);
    memcpy(r->bytes, p, n < NC_CT_AUDIT_MAXBYTES ? n : NC_CT_AUDIT_MAXBYTES);
}
size_t nc_ct_audit_count(void) { return g_n; }
const nc_ct_audit_rec *nc_ct_audit_get(size_t i) { return i < g_n ? &g_rec[i] : NULL; }
size_t nc_ct_audit_site_count(void) { return g_nsite; }
const nc_ct_audit_site *nc_ct_audit_site_get(size_t i) { return i < g_nsite ? &g_site[i] : NULL; }
size_t nc_ct_audit_overflow(void) { return g_overflow; }
void nc_ct_audit_reset(void) { g_n = 0; g_overflow = 0; g_nsite = 0; g_last = 0; }
#else
typedef int nc_ct_audit_unused; /* ISO C: no empty translation unit */
#endif
