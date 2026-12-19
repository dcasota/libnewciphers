/* libnewciphers - nc_aead: GHASH (SP 800-38D), portable constant-time implementations
 * (internal, header-only, every function static).
 *
 * A field element is two 64-bit words read big-endian from the block: e[0] = bytes 0..7,
 * e[1] = bytes 8..15.  GCM numbers bits from the most significant bit of byte 0 (= coefficient
 * of x^0), so in the 128-bit integer e[0] * 2^64 + e[1] the bit of weight 2^p is the coefficient
 * of x^(127 - p): the integer is the bit-reversed polynomial.
 *
 * Two multiplications:
 *  - aead_ghash_blocks_ctmul (default): carry-less 64 x 64 -> 128 multiplication built from
 *    integer multiplications "with holes", Karatsuba over the two words, then reduction.  The
 *    technique is that of BearSSL's ghash_ctmul64 (T. Pornin); the code is written for
 *    libnewciphers.  ASSUMPTION: the CPU's 64 x 64 -> 64 integer multiplication takes time
 *    independent of its operands (true for the x86-64 and ARMv8-A processors whose vendors
 *    document data-independent timing for MUL / IMUL; not true for some microcontrollers).
 *  - aead_ghash_blocks_bitwise (-DNC_AEAD_GHASH_BITWISE): 128-step masked shift-and-add, no
 *    multiplication instruction at all, about 15 times slower.  For targets where the assumption
 *    above does not hold.
 * The hardware backends reuse aead_ghash_reduce with PCLMULQDQ / PMULL products. */
#ifndef NC_AEAD_GHASH_H
#define NC_AEAD_GHASH_H

#include <stdint.h>
#include <stddef.h>

/* Optimization barrier: hides a mask's value from the optimizer.  A compiler that knows that
 * m = 0 - bit is 0 or all-ones may compile `z ^= m & v` into a branch on a bit of the hash key or
 * of the data (seen with clang 22 -O2 on the same pattern in src/accordion/nc_accordion.c). */
#if defined(__GNUC__) || defined(__clang__)
#define AEAD_CT_OPAQUE(v) __asm__("" : "+r"(v))
#else
#define AEAD_CT_OPAQUE(v) ((void)0)
#endif

static uint64_t aead_gh_ld64be(const uint8_t *p)
{
    uint64_t v = 0;
    int i;
    for (i = 0; i < 8; i++) v = (v << 8) | p[i];
    return v;
}

/* ---------------------------------------------------------------- bit by bit
 * Y <- (Y ^ X_i) * H.  SP 800-38D algorithm 1 with V starting as H: bit i of the block selects
 * V = H * x^i; R = 11100001 || 0^120. */
static void aead_ghash_blocks_bitwise(uint64_t y[2], const uint64_t h[2], const uint8_t *data, size_t nblocks)
{
    uint64_t y0 = y[0], y1 = y[1];
    size_t b;
    int i;
    for (b = 0; b < nblocks; b++, data += 16) {
        uint64_t x0 = y0 ^ aead_gh_ld64be(data), x1 = y1 ^ aead_gh_ld64be(data + 8);
        uint64_t v0 = h[0], v1 = h[1], z0 = 0, z1 = 0;
        for (i = 0; i < 128; i++) {
            uint64_t m = 0 - ((x0 >> 63) & 1u);
            uint64_t lsb = 0 - (v1 & 1u);
            AEAD_CT_OPAQUE(m);
            AEAD_CT_OPAQUE(lsb);
            z0 ^= m & v0;
            z1 ^= m & v1;
            v1 = (v1 >> 1) | (v0 << 63);
            v0 = (v0 >> 1) ^ (lsb & 0xE100000000000000ULL);
            x0 = (x0 << 1) | (x1 >> 63);
            x1 <<= 1;
        }
        y0 = z0;
        y1 = z1;
    }
    y[0] = y0;
    y[1] = y1;
}

/* ---------------------------------------------------------------- reduction
 * z[0..3] (z[0] least significant) is the 255-bit carry-less product of two reflected 128-bit
 * integers.  Because of the reflection, bit p of the product is the coefficient of x^(254 - p);
 * after a shift left by one bit, bit p is the coefficient of x^(255 - p): words 3 and 2 are then
 * the result part (x^0 .. x^127 in GCM order) and words 1 and 0 hold x^128 .. x^255, which are
 * folded with x^128 = x^7 + x^2 + x + 1.  A term x^(128 + j) at bit p of a low word goes to
 * x^j, x^(j+1), x^(j+2), x^(j+7), i.e. to bits 128 + p, 127 + p, 126 + p and 121 + p. */
static void aead_ghash_reduce(uint64_t y[2], uint64_t z0, uint64_t z1, uint64_t z2, uint64_t z3)
{
    uint64_t v3 = (z3 << 1) | (z2 >> 63);
    uint64_t v2 = (z2 << 1) | (z1 >> 63);
    uint64_t v1 = (z1 << 1) | (z0 >> 63);
    uint64_t v0 = z0 << 1;
    v2 ^= v0 ^ (v0 >> 1) ^ (v0 >> 2) ^ (v0 >> 7);
    v1 ^= (v0 << 63) ^ (v0 << 62) ^ (v0 << 57);
    v3 ^= v1 ^ (v1 >> 1) ^ (v1 >> 2) ^ (v1 >> 7);
    v2 ^= (v1 << 63) ^ (v1 << 62) ^ (v1 << 57);
    y[0] = v3;
    y[1] = v2;
}

/* ---------------------------------------------------------------- integer multiplications with holes
 * Low 64 bits of the carry-less product x * y.  Each operand is split into four words that keep
 * every fourth bit; in the integer product of two such words at most 16 terms meet in one bit
 * position, and 16 terms (a carry out of the 4-bit slot) can only occur at bit 60 or above, where
 * the carry leaves the word.  Masking the result to every fourth bit discards the carries. */
static uint64_t aead_bmul64(uint64_t x, uint64_t y)
{
    const uint64_t M0 = 0x1111111111111111ULL, M1 = 0x2222222222222222ULL;
    const uint64_t M2 = 0x4444444444444444ULL, M3 = 0x8888888888888888ULL;
    uint64_t x0 = x & M0, x1 = x & M1, x2 = x & M2, x3 = x & M3;
    uint64_t y0 = y & M0, y1 = y & M1, y2 = y & M2, y3 = y & M3;
    uint64_t z0 = (x0 * y0) ^ (x1 * y3) ^ (x2 * y2) ^ (x3 * y1);
    uint64_t z1 = (x0 * y1) ^ (x1 * y0) ^ (x2 * y3) ^ (x3 * y2);
    uint64_t z2 = (x0 * y2) ^ (x1 * y1) ^ (x2 * y0) ^ (x3 * y3);
    uint64_t z3 = (x0 * y3) ^ (x1 * y2) ^ (x2 * y1) ^ (x3 * y0);
    return (z0 & M0) | (z1 & M1) | (z2 & M2) | (z3 & M3);
}

static uint64_t aead_rev64(uint64_t x)
{
    x = ((x & 0x5555555555555555ULL) << 1) | ((x >> 1) & 0x5555555555555555ULL);
    x = ((x & 0x3333333333333333ULL) << 2) | ((x >> 2) & 0x3333333333333333ULL);
    x = ((x & 0x0F0F0F0F0F0F0F0FULL) << 4) | ((x >> 4) & 0x0F0F0F0F0F0F0F0FULL);
    x = ((x & 0x00FF00FF00FF00FFULL) << 8) | ((x >> 8) & 0x00FF00FF00FF00FFULL);
    x = ((x & 0x0000FFFF0000FFFFULL) << 16) | ((x >> 16) & 0x0000FFFF0000FFFFULL);
    return (x << 32) | (x >> 32);
}

/* Y <- (Y ^ X_i) * H.  With a = a1 2^64 + a0 and b likewise: a b = a1 b1 2^128 + ((a0 ^ a1)
 * (b0 ^ b1) ^ a0 b0 ^ a1 b1) 2^64 + a0 b0 (Karatsuba).  The high half of a 64 x 64 product is the
 * low half of the product of the bit-reversed operands, reversed and shifted right by one. */
static void aead_ghash_blocks_ctmul(uint64_t y[2], const uint64_t h[2], const uint8_t *data, size_t nblocks)
{
    const uint64_t b1 = h[0], b0 = h[1], b2 = b0 ^ b1;
    const uint64_t b1r = aead_rev64(b1), b0r = aead_rev64(b0), b2r = b0r ^ b1r;
    size_t b;
    for (b = 0; b < nblocks; b++, data += 16) {
        uint64_t a1 = y[0] ^ aead_gh_ld64be(data), a0 = y[1] ^ aead_gh_ld64be(data + 8), a2 = a0 ^ a1;
        uint64_t a1r = aead_rev64(a1), a0r = aead_rev64(a0), a2r = a0r ^ a1r;
        uint64_t l0 = aead_bmul64(a0, b0), l1 = aead_rev64(aead_bmul64(a0r, b0r)) >> 1;
        uint64_t h0 = aead_bmul64(a1, b1), h1 = aead_rev64(aead_bmul64(a1r, b1r)) >> 1;
        uint64_t m0 = aead_bmul64(a2, b2) ^ l0 ^ h0;
        uint64_t m1 = (aead_rev64(aead_bmul64(a2r, b2r)) >> 1) ^ l1 ^ h1;
        aead_ghash_reduce(y, l0, l1 ^ m0, h0 ^ m1, h1);
    }
}

#endif /* NC_AEAD_GHASH_H */
