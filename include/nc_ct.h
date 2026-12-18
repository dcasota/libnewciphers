/* libnewciphers - constant-time verification hooks (single switch point for ALL schemes).
 *
 * Every "this value is public" marking in the library - our own and the upstream ones
 * (faest_declassify, SQIsign CT_TESTING_MAKE_PUBLIC, MAYO/pqov VALGRIND_MAKE_MEM_DEFINED) - is routed
 * through NC_CT_DECLASSIFY, so the markings can be switched off or audited centrally.
 *
 *   NC_CT_SECRET(p, n)      mark n bytes at p as secret ("undefined" for memcheck)
 *   NC_CT_DECLASSIFY(p, n)  mark n bytes as public. Use ONLY for values that are public by design
 *                           (public key, signature, Fiat-Shamir challenge, rejection/restart flags whose
 *                           leakage is covered by the scheme's security argument). Every use must carry a
 *                           comment explaining why the value is public; every use is listed and reviewed in
 *                           docs/CT_DECLASSIFICATIONS.md.
 *
 * Modes (compile definitions; all require NC_CT_TESTING + Valgrind headers, Linux):
 *   NC_CT_TESTING              markings active (normal constant-time check)
 *   NC_CT_TESTING+NC_CT_STRICT markings IGNORED: memcheck shows every finding the markings would hide;
 *                              each must be explained by a reviewed marking site
 *   NC_CT_TESTING+NC_CT_AUDIT  markings active AND recorded (site, length, bytes) so the test harness
 *                              can check mechanically that a marked value really appears in the public
 *                              output, and compare its distribution across secret keys
 * Without NC_CT_TESTING every macro compiles to nothing. */
#ifndef NC_CT_H
#define NC_CT_H
#include <stddef.h>
#if defined(NC_CT_TESTING)
#include <valgrind/memcheck.h>
#define NC_CT_SECRET(p, n) VALGRIND_MAKE_MEM_UNDEFINED((p), (n))
#if defined(NC_CT_STRICT)
#define NC_CT_DECLASSIFY(p, n) ((void)(p), (void)(n))
#elif defined(NC_CT_AUDIT)
#ifdef __cplusplus
extern "C" {
#endif
void nc_ct_audit_record(const void *p, size_t n, const char *file, int line);
#ifdef __cplusplus
}
#endif
#define NC_CT_DECLASSIFY(p, n) nc_ct_audit_record((p), (n), __FILE__, __LINE__)
#else
#define NC_CT_DECLASSIFY(p, n) VALGRIND_MAKE_MEM_DEFINED((p), (n))
#endif
#else
#define NC_CT_SECRET(p, n)     ((void)(p), (void)(n))
#define NC_CT_DECLASSIFY(p, n) ((void)(p), (void)(n))
#endif

#if defined(NC_CT_TESTING) && defined(NC_CT_AUDIT)
/* Audit log access for the test harness (tests/ct/ct_check.c). */
#define NC_CT_AUDIT_MAXREC   262144 /* global record buffer per reset */
#define NC_CT_AUDIT_PERSITE  4096   /* records kept per call site per reset; further calls are counted only */
#define NC_CT_AUDIT_MAXSITES 256
#define NC_CT_AUDIT_MAXBYTES 64
typedef struct {
    const char *file;
    int line;
    size_t len;                               /* full declassified length */
    unsigned char bytes[NC_CT_AUDIT_MAXBYTES]; /* first min(len, 64) bytes */
} nc_ct_audit_rec;
typedef struct {
    const char *file;
    int line;
    size_t total;    /* calls since the last reset */
    size_t recorded; /* of which stored in the log (<= NC_CT_AUDIT_PERSITE) */
} nc_ct_audit_site;
#ifdef __cplusplus
extern "C" {
#endif
size_t nc_ct_audit_count(void);
const nc_ct_audit_rec *nc_ct_audit_get(size_t i);
size_t nc_ct_audit_site_count(void);
const nc_ct_audit_site *nc_ct_audit_site_get(size_t i);
size_t nc_ct_audit_overflow(void); /* records lost to a full global buffer / site table; must be 0 */
void nc_ct_audit_reset(void);
#ifdef __cplusplus
}
#endif
#endif
#endif
