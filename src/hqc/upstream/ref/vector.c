/**
 * @file vector.c
 * @brief Implementation of vectors sampling and some utilities for the HQC scheme
 */

#include "vector.h"
#include <stdint.h>
#include "crypto_memset.h"
#include "ct_opaque.h"
#include "parameters.h"
#include "nc_ct.h"

static inline uint32_t is_equal(const uint32_t v1, const uint32_t v2);
static inline uint32_t is_less(const uint32_t v1, const uint32_t v2);

/**
 * @brief Constant-time comparison of two integers v1 and v2
 *
 * Returns 1 if v1 is equal to v2 and 0 otherwise
 * https://gist.github.com/sneves/10845247
 *
 * @param[in] v1
 * @param[in] v2
 */
static inline uint32_t is_equal(const uint32_t v1, const uint32_t v2) {
    return 1 ^ (((v1 - v2) | (v2 - v1)) >> 31);
}

/**
 * @brief Constant-time check that v1 is smaller than v2
 *
 * Returns 1 if v1 is smaller than v2 and 0 otherwise: v1 - v2 borrows exactly when v1 < v2, and the borrow shows in
 * bit 31 as long as both values are below 2^31.
 *
 * @param[in] v1 Value below 2^31
 * @param[in] v2 Value below 2^31
 */
static inline uint32_t is_less(const uint32_t v1, const uint32_t v2) {
    return (v1 - v2) >> 31;
}

/**
 * @brief Constant-time Barrett reduction modulo PARAM_N.
 *
 * Reduces \p x modulo PARAM_N using the precomputed value PARAM_N_MU = ⌊2^32 / PARAM_N⌋.
 *
 * @param[in] x Input value to reduce.
 * @return x mod PARAM_N in constant time.
 */
static inline uint32_t barrett_reduce(uint32_t x) {
    uint64_t q = ((uint64_t)x * PARAM_N_MU) >> 32;
    uint32_t r = x - (uint32_t)(q * PARAM_N);

    uint32_t reduce_flag = (((r - PARAM_N) >> 31) ^ 1);
    uint32_t mask = -reduce_flag;
    r -= mask & PARAM_N;
    return r;
}

/**
 * @brief Number of draws that vect_generate_random_supports1 performs beyond the minimum.
 *
 * libnewciphers: the rejection sampler needs `count * weight` accepted draws plus one more draw
 * for every rejected (>= UTILS_REJECTION_THRESHOLD) or duplicate candidate. The sampler always
 * performs `count * weight + SUPPORT1_EXTRA_DRAWS` draws. The exact distribution of the number
 * of extra draws (a sum of independent geometric variables with failure probability
 * rej + (1 - rej) * c / PARAM_N at fill level c) gives, for every HQC parameter set and for
 * count = 1 and count = 2,
 *     Pr[more than 54 extra draws] < 2^-256,
 * so 64 leaves a margin (HQC-1: 41 / 46, HQC-3: 47 / 54, HQC-5: 41 / 46 extra draws for
 * count = 1 / 2 are enough for 2^-256).
 */
#ifndef SUPPORT1_EXTRA_DRAWS /* a test build may set 0 to force the completion loop */
#define SUPPORT1_EXTRA_DRAWS 64
#endif

/**
 * @brief One draw of the rejection sampler, in constant time.
 *
 * Reads 3 bytes from the XOF and, if the candidate is accepted (below the rejection threshold
 * and not yet present in the support that is being filled), stores it in slot `*i`.
 * `*i` (number of accepted positions so far, over all supports) and `*base` (first slot of the
 * support that is being filled) are secret; every slot is touched with masks.
 * Once `*i == total` the draw changes nothing.
 */
static inline void support1_draw(shake256_xof_ctx *ctx, uint32_t *support, uint32_t weight, uint32_t total,
                                 uint32_t *i, uint32_t *base) {
    uint8_t rand_bytes[3] = {0};
    xof_get_bytes(ctx, rand_bytes, 3);
    uint32_t candidate = (uint32_t)rand_bytes[0] | ((uint32_t)rand_bytes[1] << 8) | ((uint32_t)rand_bytes[2] << 16);

    uint32_t accept = is_less(candidate, UTILS_REJECTION_THRESHOLD);
    candidate = barrett_reduce(candidate);

    /* jj hides the induction variable from the optimizer; otherwise GCC splits these loops
     * at the secret i (j < i / j == i), reintroducing a secret-dependent loop bound. */
    uint32_t found = 0;
    for (uint32_t j = 0; j < total; j++) {
        uint32_t CT_VOLATILE jj = j;
        CT_OPAQUE(jj);
        /* slot j belongs to the current support and is already filled: base <= j < i */
        found |= (is_less(jj, *base) ^ 1) & is_less(jj, *i) & is_equal(support[j], candidate);
    }
    /* no duplicate, and the sampling is not complete yet (afterwards a draw changes nothing) */
    accept &= (found ^ 1) & is_less(*i, total);

    for (uint32_t j = 0; j < total; j++) {
        uint32_t CT_VOLATILE jj = j;
        CT_OPAQUE(jj);
        uint32_t CT_VOLATILE mask = -(is_equal(jj, *i) & accept);
        CT_OPAQUE(mask);
        support[j] = (mask & candidate) | (~mask & support[j]);
    }
    *i += accept;
    /* the current support is complete: the next one starts at slot i */
    uint32_t CT_VOLATILE next = -is_equal(*i, *base + weight);
    CT_OPAQUE(next);
    *base += next & weight;

    rand_bytes[0] = rand_bytes[1] = rand_bytes[2] = 0;
}

/**
 * @brief Generates `count` random support sets with uniform and unbiased sampling.
 *
 * This function implements a rejection sampling algorithm to generate, `count` times in a row
 * from the same XOF stream, `weight` distinct indices uniformly at random from the interval
 * [0, PARAM_N). Support number c is written to support[c * weight .. (c + 1) * weight - 1].
 * The result is identical to `count` consecutive runs of the upstream sampler.
 *
 * Internally, it samples 24-bit random values and rejects any value ≥ UTILS_REJECTION_THRESHOLD,
 * where the threshold is precomputed as:
 * \f[
 * t = \left\lfloor \frac{2^{24}}{\text{PARAM\_N}} \right\rfloor \times \text{PARAM\_N}
 * \f]
 *
 * @warning The function reads more bytes from the XOF than the accepted positions need (see
 * below), so the XOF context must not be used for anything else afterwards. All supports that
 * come from one XOF stream have to be generated by a single call.
 *
 * @param[in,out] ctx     SHAKE256 XOF context used for random byte generation.
 * @param[out]    support Output array to store `count * weight` indices.
 * @param[in]     weight  Desired Hamming weight of each support.
 * @param[in]     count   Number of supports.
 */
void vect_generate_random_supports1(shake256_xof_ctx *ctx, uint32_t *support, uint16_t weight, uint32_t count) {
    /* libnewciphers: constant-time rewrite of the upstream loop with a FIXED number of draws.
     * The accepted positions and their order are those of the upstream sampler, so keys and
     * KATs are unchanged.
     *
     * Upstream branched/indexed on the secret count i of accepted positions (loop bound j < i,
     * store support[i], while i < weight), and the number of loop iterations (= number of
     * 3-byte XOF reads) depended on the secret seed. Here
     *   - every draw touches all slots with masks (support1_draw), and
     *   - the number of draws is the constant count * weight + SUPPORT1_EXTRA_DRAWS. Draws
     *     after the last accepted position change nothing; they only read XOF output that no
     *     one uses (the caller discards the XOF context).
     * The loop that follows completes the sampling if the fixed number of draws was not
     * enough. Its exit flag is the only declassified value. For an honestly generated seed it
     * is taken with probability < 2^-256 (see SUPPORT1_EXTRA_DRAWS), so in practice the timing
     * and the XOF consumption of this function are the same for every key. The loop keeps the
     * function correct (bit-identical to upstream) for every possible seed. */
    const uint32_t total = (uint32_t)weight * count;
    uint32_t i = 0;                       /* secret: number of accepted positions */
    uint32_t base = 0;                    /* secret: first slot of the support being filled */

    for (uint32_t t = 0; t < total + SUPPORT1_EXTRA_DRAWS; t++) {
        support1_draw(ctx, support, weight, total, &i, &base);
    }

    uint32_t done = is_equal(i, total);
    /* public by design: 1 except with probability < 2^-256 (see above) */
    NC_CT_DECLASSIFY(&done, sizeof done);
    while (!done) {
        support1_draw(ctx, support, weight, total, &i, &base);
        done = is_equal(i, total);
        NC_CT_DECLASSIFY(&done, sizeof done);
    }
}

/**
 * @brief Generates a random support set of distinct indices.
 *
 * This implements the **GenerateRandomSupport** algorithm from the specification.
 *
 * @param[in,out] ctx     Initialized SHAKE256 XOF context used for randomness.
 * @param[out]    support Output array of unique indices (the support set).
 * @param[in]     weight  Number of elements to generate (Hamming weight).
 */
void vect_generate_random_support2(shake256_xof_ctx *ctx, uint32_t *support, uint16_t weight) {
    uint32_t rand_u32[PARAM_OMEGA_R] = {0};

    xof_get_bytes(ctx, (uint8_t *)&rand_u32, 4 * weight);

    for (size_t i = 0; i < weight; ++i) {
        uint64_t buff = rand_u32[i];
        support[i] = i + ((buff * (PARAM_N - i)) >> 32);
    }

    for (int32_t i = (weight - 1); i-- > 0;) {
        uint32_t found = 0;

        for (size_t j = i + 1; j < weight; ++j) {
            found |= is_equal(support[j], support[i]);
        }

        uint32_t mask = -found;
        support[i] = (mask & i) ^ (~mask & support[i]);
    }
}

/**
 * @brief Sets bits in a vector based on a support set.
 *
 * Writes `weight` positions from `support` into the bit-vector `v`.
 * Each index in `support` sets a corresponding bit in `v`.
 *
 * @param[out] v       Output vector.
 * @param[in]  support Array of bit indices to set.
 * @param[in]  weight  Number of positions to set.
 */
void vect_write_support_to_vector(uint64_t *v, uint32_t *support, uint16_t weight) {
    uint32_t index_tab[PARAM_OMEGA_R] = {0};
    uint64_t bit_tab[PARAM_OMEGA_R] = {0};

    /* libnewciphers: keep this loop scalar. clang vectorizes `1 << pos` into SSE psllq with a
     * per-lane variable count, which Valgrind memcheck models with a count-dependent case split and
     * reports as secret-dependent (the hardware instruction is constant time on x86-64). The scalar
     * `shl %cl` that GCC already emits is constant time and not reported. */
#if defined(__clang__)
#pragma clang loop vectorize(disable) interleave(disable)
#endif
    for (size_t i = 0; i < weight; i++) {
        index_tab[i] = support[i] >> 6;
        int32_t pos = support[i] & 0x3f;
        bit_tab[i] = ((uint64_t)1) << pos;
    }

    uint64_t val = 0;
    for (uint32_t i = 0; i < VEC_N_SIZE_64; i++) {
        val = 0;
        for (uint32_t j = 0; j < weight; j++) {
            uint32_t tmp = i - index_tab[j];
            int val1 = 1 ^ ((tmp | -tmp) >> 31);
            uint64_t CT_VOLATILE mask = -val1;
            CT_OPAQUE(mask);
            val |= (bit_tab[j] & mask);
        }
        v[i] |= val;
    }
}

/**
 * @brief Generate a random binary vector of fixed Hamming weight.
 *
 * It samples a binary vector with exactly `weight` bits set to 1, where the
 * positions are chosen **uniformly at random** without bias.
 *
 * This sampling procedure is used **exclusively for the secret key**: the expansion of the
 * decryption key seed into **y** (key generation samples **y** and **x** together with
 * vect_sample_fixed_weight1_pair). The XOF context must not be used afterwards.
 *
 * @param[in,out] ctx     Pointer to a previously initialized SHAKE-256 XOF context.
 * @param[out]    v       Pointer to an array of ⌈PARAM_N/64⌉ 64-bit words.
 *                        On return, **v** is a bitmask with exactly `weight`
 *                        bits set to 1.
 * @param[in]     weight  Desired Hamming weight.
 */
void vect_sample_fixed_weight1(shake256_xof_ctx *ctx, uint64_t *v, uint16_t weight) {
    uint32_t support[PARAM_OMEGA_R] = {0};
    vect_generate_random_supports1(ctx, support, weight, 1);
    vect_write_support_to_vector(v, support, weight);
    memset_zero(support, sizeof support);
}

/**
 * @brief Generate two random binary vectors of fixed Hamming weight from one XOF stream.
 *
 * libnewciphers: same result as vect_sample_fixed_weight1(ctx, v1, weight) followed by
 * vect_sample_fixed_weight1(ctx, v2, weight) in the upstream code, but with a fixed number
 * of XOF reads for both vectors together (see vect_generate_random_supports1). Used by key
 * generation for **y** (v1) and **x** (v2). The XOF context must not be used afterwards.
 *
 * @param[in,out] ctx     Pointer to a previously initialized SHAKE-256 XOF context.
 * @param[out]    v1      First vector (⌈PARAM_N/64⌉ words, zero on entry).
 * @param[out]    v2      Second vector (⌈PARAM_N/64⌉ words, zero on entry).
 * @param[in]     weight  Desired Hamming weight of each vector.
 */
void vect_sample_fixed_weight1_pair(shake256_xof_ctx *ctx, uint64_t *v1, uint64_t *v2, uint16_t weight) {
    uint32_t support[2 * PARAM_OMEGA_R] = {0};
    vect_generate_random_supports1(ctx, support, weight, 2);
    vect_write_support_to_vector(v1, support, weight);
    vect_write_support_to_vector(v2, support + weight, weight);
    memset_zero(support, sizeof support);
}

/**
 * @brief Generate a random binary vector of fixed Hamming weight.
 *
 * Implementation of Algorithm 5 in https://eprint.iacr.org/2021/1631.pdf
 * This sampling procedure is used **exclusively during encryption** to generate
 * the vectors **r1**, **r2**, and **e**.
 *
 * @param[in,out] ctx     Pointer to a previously initialized SHAKE-256 XOF context.
 * @param[out]    v       Pointer to an array of ⌈PARAM_N/64⌉ 64-bit words.
 *                        On return, **v** is a mask with exactly **weight**
 *                        bits set to 1.
 * @param[in]     weight  Desired Hamming weight.
 */
void vect_sample_fixed_weight2(shake256_xof_ctx *ctx, uint64_t *v, uint16_t weight) {
    uint32_t support[PARAM_OMEGA_R] = {0};
    vect_generate_random_support2(ctx, support, weight);
    vect_write_support_to_vector(v, support, weight);
}

/**
 * @brief Generates a random vector of dimension <b>PARAM_N</b>
 *
 * This function generates a random binary vector of dimension <b>PARAM_N</b>. It generates a random
 * array of bytes using the xof, and drop the extra bits using a mask.
 *
 * @param[in] ctx Pointer to the context of the xof
 * @param[in] v Pointer to an array
 */
void vect_set_random(shake256_xof_ctx *ctx, uint64_t *v) {
    xof_get_bytes(ctx, (uint8_t *)v, VEC_N_SIZE_BYTES);
    v[VEC_N_SIZE_64 - 1] &= BITMASK(PARAM_N, 64);
}

/**
 * @brief Adds two vectors
 *
 * @param[out] o Pointer to an array that is the result
 * @param[in] v1 Pointer to an array that is the first vector
 * @param[in] v2 Pointer to an array that is the second vector
 * @param[in] size Integer that is the size of the vectors
 */
void vect_add(uint64_t *o, const uint64_t *v1, const uint64_t *v2, uint32_t size) {
    for (uint32_t i = 0; i < size; ++i) {
        o[i] = v1[i] ^ v2[i];
    }
}

/**
 * @brief Compares two vectors
 *
 * Function borrowed from liboqs:
 * https://github.com/open-quantum-safe/liboqs/commit/cce1bfde4e52c524b087b9687020d283fbde0f24
 *
 * @param[in] v1 Pointer to an array that is first vector
 * @param[in] v2 Pointer to an array that is second vector
 * @param[in] size Integer that is the size of the vectors
 * @returns 0 if the vectors are equals and 1 otherwise
 */
uint8_t vect_compare(const uint8_t *v1, const uint8_t *v2, uint32_t size) {
    uint16_t r = 0x0100;

    for (size_t i = 0; i < size; i++) {
        r |= v1[i] ^ v2[i];
    }

    return (r - 1) >> 8;
}

/**
 * Truncate the bit-array v in-place to PARAM_N1N2 bits,
 * zeroing out all bits beyond that.
 *
 * @param[in,out] v         Pointer to the uint64_t array containing the bits.
 */
void vect_truncate(uint64_t *v) {
    size_t orig_words = (PARAM_N + 63) / 64;
    size_t new_full_words = PARAM_N1N2 / 64;
    size_t remaining_bits = PARAM_N1N2 % 64;

    // Mask the last word if there's a partial word
    if (remaining_bits > 0) {
        uint64_t mask = (UINT64_C(1) << remaining_bits) - 1;
        v[new_full_words] &= mask;
        new_full_words++;  // keep that partial word
    }

    // Zero out all subsequent words up to the original length
    for (size_t i = new_full_words; i < orig_words; i++) {
        v[i] = 0;
    }
}
