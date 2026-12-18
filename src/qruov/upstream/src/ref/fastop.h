#ifndef FASTOP_H
#define FASTOP_H

#include <stdint.h>
#include <stddef.h>
#include "qruov.h"
#include "gf.h"
#include "nc_ct.h"

/*
 * libnewciphers: the rejection pattern is declassified, the sampled values never are.
 * A raw byte (masked to QRUOV_q_LOG bits) equal to q is rejected; the rejection test is
 * computed branch-free and only that 1-bit flag is made public (NC_CT_DECLASSIFY) before
 * the upstream control flow / aux-pointer walk uses it. The flags are independent of the
 * accepted values: conditioned on any rejection pattern, every output coefficient is still
 * uniform in [0, q) and independent (the "only rejected samples leak" argument also used for
 * secret-seed rejection sampling in ML-DSA/FIPS 204). Output is bit-identical to upstream.
 */
static inline int fastop_rejected(const uint8_t *p)
{
    uint8_t rej = (uint8_t)(gf_ct_eq_mask(*p, QRUOV_q) & 1u);
    NC_CT_DECLASSIFY(&rej, sizeof rej);   /* public: rejection flag, see comment above */
    return rej;
}

static inline void fastop_rejection_sample(uint8_t *dst, int tau, int length)
{
    for (int i = 0; i < tau; i++) {
        dst[i] &= QRUOV_q;
    }
    const uint8_t *aux = dst + length;
    const uint8_t *aux_end = dst + tau;
    while (aux < aux_end && fastop_rejected(aux)) aux++;
    for (int i = 0; i < length; i++) {
        if (fastop_rejected(dst)) {
            if (aux < aux_end) {
                *dst = *aux++;
                while (aux < aux_end && fastop_rejected(aux)) aux++;
            } else {
                *dst = 0;
            }
        }
        dst++;
    }
}

static inline uint8_t fastop_rejection_dotprod(unsigned int length, unsigned int tau,
                                               uint8_t *src, const uint8_t *vec)
{
    uint32_t sum = 0;
    fastop_rejection_sample(src, (int)tau, (int)length);
    for (unsigned int i = 0; i < length; i++) {
        sum += (uint32_t)src[i] * vec[i];
    }
    return gf_reduce(sum);
}

static inline uint8_t fastop_dotprod(unsigned int length, const uint8_t *a, const uint8_t *b)
{
    uint32_t sum = 0;
    for (unsigned int i = 0; i < length; i++) {
        sum += (uint32_t)a[i] * b[i];
    }
    return gf_reduce(sum);
}

static inline void fastop_row_elim(uint8_t *dst, const uint8_t *pivot, uint8_t m_mul, int len)
{
    for (int t = 0; t < len; t++) {
        dst[t] = gf_reduce((uint32_t)dst[t] + (uint32_t)m_mul * pivot[t]);
    }
}

static inline void fastop_store_fq(uint8_t *dst, const uint8_t *src, size_t src_len)
{
    size_t out = 0;
    uint32_t acc = 0;
    unsigned bits = 0;
    for (size_t i = 0; i < src_len; i++) {
        acc |= (uint32_t)src[i] << bits;
        bits += QRUOV_q_LOG;
        while (bits >= 8) {
            dst[out++] = (uint8_t)acc;
            acc >>= 8;
            bits -= 8;
        }
    }
    if (bits > 0) dst[out] = (uint8_t)acc;
}

static inline void fastop_load_fq(uint8_t *dst, const uint8_t *src, size_t dst_len)
{
    size_t in = 0;
    uint32_t acc = 0;
    unsigned bits = 0;
    const uint32_t mask = (1u << QRUOV_q_LOG) - 1u;
    for (size_t i = 0; i < dst_len; i++) {
        while (bits < QRUOV_q_LOG) {
            acc |= ((uint32_t)src[in++]) << bits;
            bits += 8;
        }
        dst[i] = (uint8_t)(acc & mask);
        acc >>= QRUOV_q_LOG;
        bits -= QRUOV_q_LOG;
    }
}

#endif // FASTOP_H
