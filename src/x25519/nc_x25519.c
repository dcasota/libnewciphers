/* libnewciphers - X25519 (RFC 7748): Montgomery ladder over GF(2^255 - 19).
 *
 * Field arithmetic: fiat-crypto (machine-verified, generated code), included unchanged from
 * fiat/curve25519_64.c (5 limbs of 51 bits, products in unsigned __int128) or, where the
 * compiler has no 128-bit integer type, from fiat/curve25519_32.c (10 limbs of 25.5 bits,
 * products in uint64_t). Every function of those files is static, so they add no symbol.
 * Define NC_X25519_FORCE_32 to select the 32-bit code on a 64-bit compiler (used by the test
 * program test_x25519_fe32).
 *
 * Written for libnewciphers: the ladder, the conditional swap, the inversion chain, the
 * all-zero check and the API below.
 *
 * Constant time (see README.md): the scalar is secret. The ladder always runs 255 steps;
 * each step uses the scalar bit only as the mask of a conditional swap; the inversion is a
 * fixed chain of 254 squarings and 11 multiplications; fiat_25519_to_bytes reduces and encodes
 * without branches. Nothing below branches on, or indexes memory with, a value derived from
 * the scalar, from the u-coordinate or from the result.
 */
#include <string.h>
#include "nc_x25519.h"

#if defined(NC_X25519_FORCE_32) || !defined(__SIZEOF_INT128__)
#include "fiat/curve25519_32.c"
typedef uint32_t fe_limb;
#define FE_LIMBS 10
#else
#include "fiat/curve25519_64.c"
typedef uint64_t fe_limb;
#define FE_LIMBS 5
#endif

/* A field element. fiat-crypto distinguishes "tight" (every limb below 2^51 resp. 2^26/2^25,
 * with a small margin) and "loose" (up to three times that) elements; in C both are the same
 * array type. The rule the code below follows, as the fiat-crypto preconditions demand:
 *   carry_mul / carry_square / carry_scmul_121666 : loose (or tight) inputs -> tight output
 *   add / sub                                      : tight inputs           -> loose output
 * so every sum or difference goes through a multiplication or squaring before it is added or
 * subtracted again. The generated functions read all inputs before they write the output, so
 * an output may alias an input. */
typedef fe_limb fe[FE_LIMBS];

/* Optimization barrier: hides a mask's value from the optimizer, which could otherwise turn
 * `t = mask & (a ^ b)` into a branch on the secret bit (seen with clang on the same pattern
 * in src/accordion/nc_accordion.c; see also src/wgcm/nc_wgcm.c). The Rust port uses
 * value_barrier_* at the same places. */
#if defined(__GNUC__) || defined(__clang__)
#define X25519_CT_OPAQUE(v) __asm__("" : "+r"(v))
#else
#define X25519_CT_OPAQUE(v) ((void)0)
#endif

/* Swap a and b if swap == 1, leave them if swap == 0; swap is secret. */
static void fe_cswap(fe a, fe b, fe_limb swap)
{
    fe_limb mask = (fe_limb)0 - swap;
    int i;
    X25519_CT_OPAQUE(mask);
    for (i = 0; i < FE_LIMBS; i++) {
        fe_limb t = mask & (a[i] ^ b[i]);
        a[i] ^= t;
        b[i] ^= t;
    }
}

/* out = a^(2^n), n >= 1 (n is a public constant). */
static void fe_sqn(fe out, const fe a, int n)
{
    int i;
    fiat_25519_carry_square(out, a);
    for (i = 1; i < n; i++) {
        fiat_25519_carry_square(out, out);
    }
}

/* out = z^(p-2) = z^(2^255 - 21): the inverse of z, and 0 for z = 0 (which is what RFC 7748
 * needs: x_2 * 0 = 0 for the low-order inputs). Fixed addition chain: 254 squarings and
 * 11 multiplications, independent of z. */
static void fe_invert(fe out, const fe z)
{
    fe z2, z9, z11, z_5_0, z_10_0, z_20_0, z_50_0, z_100_0, t;

    fiat_25519_carry_square(z2, z);          /* 2 */
    fe_sqn(t, z2, 2);                        /* 8 */
    fiat_25519_carry_mul(z9, t, z);          /* 9 */
    fiat_25519_carry_mul(z11, z9, z2);       /* 11 */
    fiat_25519_carry_square(t, z11);         /* 22 */
    fiat_25519_carry_mul(z_5_0, t, z9);      /* 2^5 - 2^0 = 31 */
    fe_sqn(t, z_5_0, 5);                     /* 2^10 - 2^5 */
    fiat_25519_carry_mul(z_10_0, t, z_5_0);  /* 2^10 - 2^0 */
    fe_sqn(t, z_10_0, 10);                   /* 2^20 - 2^10 */
    fiat_25519_carry_mul(z_20_0, t, z_10_0); /* 2^20 - 2^0 */
    fe_sqn(t, z_20_0, 20);                   /* 2^40 - 2^20 */
    fiat_25519_carry_mul(t, t, z_20_0);      /* 2^40 - 2^0 */
    fe_sqn(t, t, 10);                        /* 2^50 - 2^10 */
    fiat_25519_carry_mul(z_50_0, t, z_10_0); /* 2^50 - 2^0 */
    fe_sqn(t, z_50_0, 50);                   /* 2^100 - 2^50 */
    fiat_25519_carry_mul(z_100_0, t, z_50_0);/* 2^100 - 2^0 */
    fe_sqn(t, z_100_0, 100);                 /* 2^200 - 2^100 */
    fiat_25519_carry_mul(t, t, z_100_0);     /* 2^200 - 2^0 */
    fe_sqn(t, t, 50);                        /* 2^250 - 2^50 */
    fiat_25519_carry_mul(t, t, z_50_0);      /* 2^250 - 2^0 */
    fe_sqn(t, t, 5);                         /* 2^255 - 2^5 */
    fiat_25519_carry_mul(out, t, z11);       /* 2^255 - 21 */

    nc_memzero(z2, sizeof z2);
    nc_memzero(z9, sizeof z9);
    nc_memzero(z11, sizeof z11);
    nc_memzero(z_5_0, sizeof z_5_0);
    nc_memzero(z_10_0, sizeof z_10_0);
    nc_memzero(z_20_0, sizeof z_20_0);
    nc_memzero(z_50_0, sizeof z_50_0);
    nc_memzero(z_100_0, sizeof z_100_0);
    nc_memzero(t, sizeof t);
}

/* X25519(k, u) of RFC 7748 Sec. 5. out may alias scalar or u. */
static void x25519_ladder(uint8_t out[32], const uint8_t scalar[32], const uint8_t u[32])
{
    uint8_t e[32], ub[32];
    fe x1, x2, z2, x3, z3, a, b, c, d, aa, bb, da, cb, ee, t;
    fe_limb swap = 0;
    int pos;

    /* decodeScalar25519: clamp a copy, the caller's key stays as it is */
    memcpy(e, scalar, 32);
    e[0] &= 248;
    e[31] &= 127;
    e[31] |= 64;

    /* decodeUCoordinate: ignore bit 255. Values 2^255 - 19 .. 2^255 - 1 are valid "tight"
     * inputs of the field code and are reduced by it (RFC 7748: non-canonical values are
     * processed as if reduced modulo p). */
    memcpy(ub, u, 32);
    ub[31] &= 127;
    fiat_25519_from_bytes(x1, ub);

    memset(x2, 0, sizeof x2);
    x2[0] = 1;                  /* x_2 = 1 */
    memset(z2, 0, sizeof z2);   /* z_2 = 0 */
    memcpy(x3, x1, sizeof x3);  /* x_3 = u */
    memset(z3, 0, sizeof z3);
    z3[0] = 1;                  /* z_3 = 1 */

    /* For t = bits-1 down to 0 with bits = 255: always 255 steps (bit 254 is the forced 1) */
    for (pos = 254; pos >= 0; pos--) {
        fe_limb k_t = (fe_limb)((e[pos >> 3] >> (pos & 7)) & 1); /* index is public */
        swap ^= k_t;
        fe_cswap(x2, x3, swap);
        fe_cswap(z2, z3, swap);
        swap = k_t;

        fiat_25519_add(a, x2, z2);              /* A  = x_2 + z_2 */
        fiat_25519_sub(b, x2, z2);              /* B  = x_2 - z_2 */
        fiat_25519_add(c, x3, z3);              /* C  = x_3 + z_3 */
        fiat_25519_sub(d, x3, z3);              /* D  = x_3 - z_3 */
        fiat_25519_carry_square(aa, a);         /* AA = A^2 */
        fiat_25519_carry_square(bb, b);         /* BB = B^2 */
        fiat_25519_carry_mul(da, d, a);         /* DA = D * A */
        fiat_25519_carry_mul(cb, c, b);         /* CB = C * B */
        fiat_25519_add(t, da, cb);
        fiat_25519_carry_square(x3, t);         /* x_3 = (DA + CB)^2 */
        fiat_25519_sub(t, da, cb);
        fiat_25519_carry_square(t, t);
        fiat_25519_carry_mul(z3, x1, t);        /* z_3 = x_1 * (DA - CB)^2 */
        fiat_25519_carry_mul(x2, aa, bb);       /* x_2 = AA * BB */
        fiat_25519_sub(ee, aa, bb);             /* E  = AA - BB */
        /* z_2 = E * (AA + a24 * E) with a24 = 121665; AA = BB + E, so this is
         * E * (BB + 121666 * E), the form the fiat-crypto constant multiplication serves */
        fiat_25519_carry_scmul_121666(t, ee);
        fiat_25519_add(t, bb, t);
        fiat_25519_carry_mul(z2, ee, t);
    }
    fe_cswap(x2, x3, swap);
    fe_cswap(z2, z3, swap);

    fe_invert(z2, z2);
    fiat_25519_carry_mul(x2, x2, z2);           /* x_2 * z_2^(p-2) */
    fiat_25519_to_bytes(out, x2);               /* canonical: fully reduced mod p */

    nc_memzero(e, sizeof e);
    nc_memzero(ub, sizeof ub);
    nc_memzero(x1, sizeof x1);
    nc_memzero(x2, sizeof x2);
    nc_memzero(z2, sizeof z2);
    nc_memzero(x3, sizeof x3);
    nc_memzero(z3, sizeof z3);
    nc_memzero(a, sizeof a);
    nc_memzero(b, sizeof b);
    nc_memzero(c, sizeof c);
    nc_memzero(d, sizeof d);
    nc_memzero(aa, sizeof aa);
    nc_memzero(bb, sizeof bb);
    nc_memzero(da, sizeof da);
    nc_memzero(cb, sizeof cb);
    nc_memzero(ee, sizeof ee);
    nc_memzero(t, sizeof t);
}

/* 1 if the 32 bytes are not all zero, 0 if they are; no branch, no early exit. */
static uint32_t x25519_nonzero_bit(const uint8_t ss[32])
{
    uint32_t acc = 0;
    int i;
    for (i = 0; i < 32; i++) {
        acc |= ss[i];
    }
    /* acc is in 0..255: (0 - acc) has bit 31 set exactly when acc != 0 */
    return ((uint32_t)0 - acc) >> 31;
}

int nc_x25519_scalarmult(uint8_t out[NC_X25519_BYTES],
                         const uint8_t scalar[NC_X25519_SCALARBYTES],
                         const uint8_t u[NC_X25519_PUBLICKEYBYTES])
{
    if (out == NULL || scalar == NULL || u == NULL) {
        return NC_ERR;
    }
    x25519_ladder(out, scalar, u);
    return NC_OK;
}

int nc_x25519_public_from_private(uint8_t pk[NC_X25519_PUBLICKEYBYTES],
                                  const uint8_t sk[NC_X25519_SECRETKEYBYTES])
{
    uint8_t base[32] = {9};
    if (pk == NULL || sk == NULL) {
        return NC_ERR;
    }
    x25519_ladder(pk, sk, base);
    return NC_OK;
}

int nc_x25519_keypair(uint8_t pk[NC_X25519_PUBLICKEYBYTES], uint8_t sk[NC_X25519_SECRETKEYBYTES])
{
    if (pk == NULL || sk == NULL || pk == sk) {
        return NC_ERR;
    }
    if (nc_randombytes(sk, NC_X25519_SECRETKEYBYTES) != NC_OK) {
        nc_memzero(sk, NC_X25519_SECRETKEYBYTES);
        nc_memzero(pk, NC_X25519_PUBLICKEYBYTES);
        return NC_ERR;
    }
    return nc_x25519_public_from_private(pk, sk);
}

int nc_x25519_shared_secret_raw(uint8_t ss[NC_X25519_BYTES],
                                const uint8_t sk[NC_X25519_SECRETKEYBYTES],
                                const uint8_t peer_pk[NC_X25519_PUBLICKEYBYTES])
{
    if (ss == NULL || sk == NULL || peer_pk == NULL) {
        return NC_ERR;
    }
    x25519_ladder(ss, sk, peer_pk);
    return NC_OK;
}

int nc_x25519_shared_secret(uint8_t ss[NC_X25519_BYTES],
                            const uint8_t sk[NC_X25519_SECRETKEYBYTES],
                            const uint8_t peer_pk[NC_X25519_PUBLICKEYBYTES])
{
    uint32_t nz;
    uint8_t mask;
    int i;
    if (ss == NULL || sk == NULL || peer_pk == NULL) {
        return NC_ERR;
    }
    x25519_ladder(ss, sk, peer_pk);
    /* RFC 7748 Sec. 6.1: reject the all-zero value "without leaking extra information".
     * No branch: the output is ANDed with 0xFF (keep) or 0x00 (all-zero result: it already
     * is zero, the AND keeps it so), and the return value is computed arithmetically. The
     * only thing a caller learns is the verdict it is meant to learn. */
    nz = x25519_nonzero_bit(ss);
    mask = (uint8_t)((uint32_t)0 - nz);
    X25519_CT_OPAQUE(mask);
    for (i = 0; i < NC_X25519_BYTES; i++) {
        ss[i] &= mask;
    }
    return (int)nz - 1; /* 0 = NC_OK if not all zero, -1 = NC_ERR if all zero */
}

int nc_x25519_check_nonzero(const uint8_t ss[NC_X25519_BYTES])
{
    if (ss == NULL) {
        return NC_ERR;
    }
    return (int)x25519_nonzero_bit(ss) - 1;
}
