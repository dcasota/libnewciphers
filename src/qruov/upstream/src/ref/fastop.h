#ifndef FASTOP_H
#define FASTOP_H

#include <stdint.h>
#include <stddef.h>
#include "qruov.h"
#include "gf.h"
#include "nc_ct.h"

/*
 * libnewciphers: rejection sampling comes in two implementations with identical output.
 *
 * fastop_rejection_sample() (upstream's algorithm) walks the buffer with branches on the
 * rejection flags. It is only used on PUBLIC data: the public-key matrices expanded from
 * seed_pk and the message hash. The flag is still computed branch-free and declassified
 * (NC_CT_DECLASSIFY) so that the Valgrind harness, which poisons all RNG output, accepts it.
 *
 * fastop_rejection_sample_ct() is used for everything derived from a secret seed (the secret
 * key matrix Sd from seed_sk, the vinegar from seed_y, the free oil from seed_sol). Before
 * this function existed those went through the branching sampler as well, so the number and
 * the positions of the rejected bytes - a fixed function of the secret seed - were visible
 * through timing (the KEY-DEPENDENT flag at fastop.h:22 in docs/CT_EVIDENCE.md, present in
 * the default and in the spec-compat build alike). The constant-time version has no branch,
 * memory index or loop count that depends on the data; see the function for the method.
 */
static inline int fastop_rejected(const uint8_t *p)
{
    uint8_t rej = (uint8_t)(gf_ct_eq_mask(*p, QRUOV_q) & 1u);
    NC_CT_DECLASSIFY(&rej, sizeof rej);   /* public data only, see comment above */
    return rej;
}

/* Constant-time compare-exchange of two words below 2^31: afterwards *a <= *b. */
static inline void fastop_ct_minmax(uint32_t *a, uint32_t *b)
{
    uint32_t x = *a, y = *b;
    uint32_t swap = gf_ct_barrier(0u - ((y - x) >> 31));   /* y < x ? ~0 : 0 */
    uint32_t t = (x ^ y) & swap;
    *a = x ^ t;
    *b = y ^ t;
}

/*
 * Constant-time sort (ascending) of n words below 2^31: Batcher's merge exchange for
 * arbitrary n, the comparator sequence of djbsort's portable int32_sort. The sequence of
 * compared positions depends only on n.
 */
static inline void fastop_ct_sort(uint32_t *x, size_t n)
{
    size_t top, p, q, r, i;
    if (n < 2) return;
    top = 1;
    while (top < n - top) top += top;
    for (p = top; p > 0; p >>= 1) {
        for (i = 0; i < n - p; i++) {
            if (!(i & p)) fastop_ct_minmax(&x[i], &x[i + p]);
        }
        i = 0;
        for (q = top; q > p; q >>= 1) {
            for (; i < n - q; i++) {
                if (!(i & p)) {
                    uint32_t a = x[i + p];
                    for (r = q; r > p; r >>= 1) fastop_ct_minmax(&a, &x[i + r]);
                    x[i + p] = a;
                }
            }
        }
    }
}

/*
 * Constant-time rejection sampling, bit-identical to fastop_rejection_sample().
 *
 * Specification of the result: after masking every byte to QRUOV_q_LOG bits, a byte equal to
 * q is "rejected". The first `length` bytes are the output; the remaining tau - length bytes
 * are spares. The k-th rejected output byte (k = 0, 1, ...) is replaced by the k-th
 * non-rejected spare, or by 0 when the spares are exhausted. The spare area is left as it is.
 *
 * Method (three sorts of 32-bit words, word = flag << 30 | position << 8 | value):
 *  1. spares: flag = rejected. Sorting moves the accepted spares to the front, in order.
 *  2. outputs: flag = NOT rejected, value 0 for a rejected byte. Sorting moves the holes to
 *     the front, in order, so the k-th hole is word k and receives spare k (masked: only if
 *     word k is a hole and spare k was accepted).
 *  3. outputs: the flag is cleared and a sort by position restores the original order.
 * `work` must hold tau words; it is wiped before returning. Requires tau < 2^22.
 */
static inline void fastop_rejection_sample_ct(uint8_t *dst, size_t tau, size_t length, uint32_t *work)
{
    const size_t aux_n = tau - length;
    uint32_t *out = work;            /* length words */
    uint32_t *aux = work + length;   /* aux_n words */
    size_t i;
    for (i = 0; i < tau; i++) {
        dst[i] &= QRUOV_q;
    }
    for (i = 0; i < aux_n; i++) {
        uint32_t v = dst[length + i];
        uint32_t rej = gf_ct_eq_mask(v, QRUOV_q) & 1u;
        aux[i] = (rej << 30) | ((uint32_t)i << 8) | v;
    }
    fastop_ct_sort(aux, aux_n);
    for (i = 0; i < length; i++) {
        uint32_t v = dst[i];
        uint32_t rej = gf_ct_eq_mask(v, QRUOV_q);          /* ~0 when rejected */
        out[i] = ((~rej & 1u) << 30) | ((uint32_t)i << 8) | (v & ~rej);
    }
    fastop_ct_sort(out, length);
    for (i = 0; i < length; i++) {
        uint32_t w = out[i];
        uint32_t hole = 0u - (((w >> 30) & 1u) ^ 1u);      /* ~0 when word i is a hole */
        uint32_t fill = 0;
        if (i < aux_n) {                                    /* public bound */
            uint32_t a = aux[i];
            uint32_t ok = 0u - (((a >> 30) & 1u) ^ 1u);    /* ~0 when spare i was accepted */
            fill = a & 0xffu & ok;
        }
        out[i] = (w & 0x3fffffffu) | (fill & gf_ct_barrier(hole));
    }
    fastop_ct_sort(out, length);
    for (i = 0; i < length; i++) {
        dst[i] = (uint8_t)out[i];
    }
    for (i = 0; i < tau; i++) {
        volatile uint32_t *w = &work[i];
        *w = 0;
    }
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
