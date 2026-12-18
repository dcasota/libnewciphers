#ifndef GF_H
#define GF_H

#include <stdint.h>
#include "qruov.h"

/*
 * libnewciphers: constant-time reduction mod q (replaces `x % QRUOV_q`, which a compiler
 * may emit as a variable-latency division). Barrett with m = floor(2^32 / q): for any
 * x < 2^32 the quotient estimate is floor(x/q) or floor(x/q) - 1, so one masked
 * conditional subtraction gives the exact remainder (bit-identical to `%`).
 */
#define GF_BARRETT_M ((uint64_t)(((uint64_t)1 << 32) / QRUOV_q))
static inline uint32_t gf_reduce32(uint32_t x)
{
    uint32_t t = (uint32_t)(((uint64_t)x * GF_BARRETT_M) >> 32);
    uint32_t r = x - t * (uint32_t)QRUOV_q;          /* r in [0, 2q) */
    r -= (uint32_t)QRUOV_q;
    r += (uint32_t)QRUOV_q & (0u - (r >> 31));        /* add q back if it went negative */
    return r;
}

static inline uint8_t gf_reduce(uint32_t x)
{
    return (uint8_t)gf_reduce32(x);
}

static inline uint8_t gf_add(uint8_t a, uint8_t b)
{
    return gf_reduce(a + b);
}

static inline uint8_t gf_sub(uint8_t a, uint8_t b)
{
    return gf_reduce(a + QRUOV_q - b);
}

static inline uint8_t gf_mul(uint8_t a, uint8_t b)
{
    return gf_reduce((uint32_t)a * b);
}

/*
 * libnewciphers: constant-time inversion a^(q-2) (Fermat; 0 -> 0, identical to upstream's
 * gf_inv_table, which was indexed by secret pivots). Fixed square-and-multiply chain over
 * the public exponent q-2.
 */
static inline uint8_t gf_inv(uint8_t a)
{
    uint32_t r = 1, b = a;
    for (unsigned e = (unsigned)QRUOV_q - 2u; e != 0; e >>= 1) {   /* public exponent */
        uint32_t rb = gf_reduce32(r * b);
        uint32_t m = 0u - (uint32_t)(e & 1u);
        r = (rb & m) | (r & ~m);
        b = gf_reduce32(b * b);
    }
    return (uint8_t)r;
}

/*
 * Constant-time helpers (all-ones / zero masks, no branches). The value barrier hides from the
 * optimiser that a mask is 0 or ~0, otherwise gcc may turn masked selects back into branches
 * (observed in linsys_lu_decompose's pivot search).
 */
static inline uint32_t gf_ct_barrier(uint32_t x)
{
#if defined(__GNUC__) || defined(__clang__)
    __asm__("" : "+r"(x));
    return x;
#else
    volatile uint32_t v = x;
    return v;
#endif
}

static inline uint32_t gf_ct_nonzero_mask(uint32_t x)   /* x != 0 ? ~0 : 0 (any 32-bit x) */
{
    return gf_ct_barrier(0u - ((x | (0u - x)) >> 31));
}

static inline uint32_t gf_ct_eq_mask(uint32_t a, uint32_t b)   /* a == b ? ~0 : 0, a,b < 2^31 */
{
    return ~gf_ct_nonzero_mask(a ^ b);
}

static inline uint32_t gf_ct_lt_mask(uint32_t a, uint32_t b)   /* a < b ? ~0 : 0, a,b < 2^31 */
{
    return gf_ct_barrier(0u - ((a - b) >> 31));
}

#endif // GF_H
