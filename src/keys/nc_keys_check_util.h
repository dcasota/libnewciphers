/* libnewciphers - nc_keys: helpers shared by the optional per-scheme import checks (private) */
#ifndef NC_KEYS_CHECK_UTIL_H
#define NC_KEYS_CHECK_UTIL_H
#include <stddef.h>
#include <stdint.h>
#include "nc_ct.h"

/* 1 if a and b (n octets) differ, 0 if they are equal. Constant time in the contents. The
 * RESULT is made public: a key that fails a consistency check is rejected, and whether an
 * imported key is accepted is visible to everybody. */
static int nc_keys_differ(const uint8_t *a, const uint8_t *b, size_t n)
{
    uint32_t d = 0;
    unsigned char r;
    size_t i;
    for (i = 0; i < n; i++) d |= (uint32_t)(a[i] ^ b[i]);
    r = (unsigned char)((d | (0u - d)) >> 31);
    /* public: outcome of the consistency check (accept / reject of the imported key) */
    NC_CT_DECLASSIFY(&r, 1);
    return r;
}

static void nc_keys_copy(uint8_t *dst, const uint8_t *src, size_t n)
{
    size_t i;
    if (dst == NULL) return;
    for (i = 0; i < n; i++) dst[i] = src[i];
}
#endif
