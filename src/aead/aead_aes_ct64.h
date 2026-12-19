/* libnewciphers - nc_aead: portable constant-time AES, 64-bit bitsliced, four blocks per pass
 * (internal, header-only, every function static).
 *
 * Code written for libnewciphers.  The design is the well-known one of BearSSL's "aes_ct64"
 * (T. Pornin): the state of up to four blocks is held as eight 64-bit words, one per bit of the
 * state bytes, and SubBytes is evaluated as a Boolean circuit on those words.  The S-box circuit
 * is the published straight-line program of J. Boyar and R. Peralta, "A new combinational logic
 * minimization technique with applications to cryptology" (SEA 2010, IACR ePrint 2009/191; 113
 * gates, 32 of them AND), with their variable names.  The
 * bit layout, ShiftRows, MixColumns and the key schedule below are this file's own and differ
 * from BearSSL's (rows are 16-bit lanes, so "next row" is a rotation of the word by 16 bits).
 *
 * Layout: word q[j] holds bit j of every state byte; the byte in block b (0..3), column c (0..3),
 * row r (0..3) - i.e. input byte 16 b + 4 c + r - sits at bit position 16 r + 4 c + b.
 *
 * Constant time: only AND / OR / XOR / NOT / shifts by constants on whole words; no table, no
 * branch or index that depends on key or data.  Encryption and decryption (decryption for key
 * unwrapping; S^-1 = Ainv o S o Ainv with the inverse affine map Ainv). */
#ifndef NC_AEAD_AES_CT64_H
#define NC_AEAD_AES_CT64_H

#include <stdint.h>
#include <string.h>
#include "nc_common.h"

typedef struct {
    uint64_t sk[15][8];     /* bitsliced round keys (the same key in all four block lanes) */
    uint8_t rk[240];        /* round keys as bytes (FIPS 197 order), used by the hardware backends */
    unsigned nr;            /* 10, 12 or 14 */
} aead_aes;

static uint32_t aead_aes_ld32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void aead_aes_st32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

/* The Boyar-Peralta circuit.  x0 is the most significant bit of the byte, s0 likewise. */
static void aead_aes_sbox(uint64_t q[8])
{
    uint64_t x0 = q[7], x1 = q[6], x2 = q[5], x3 = q[4], x4 = q[3], x5 = q[2], x6 = q[1], x7 = q[0];
    uint64_t y1, y2, y3, y4, y5, y6, y7, y8, y9, y10, y11, y12, y13, y14, y15, y16, y17, y18, y19, y20, y21;
    uint64_t z0, z1, z2, z3, z4, z5, z6, z7, z8, z9, z10, z11, z12, z13, z14, z15, z16, z17;
    uint64_t t0, t1, t2, t3, t4, t5, t6, t7, t8, t9, t10, t11, t12, t13, t14, t15, t16, t17, t18, t19;
    uint64_t t20, t21, t22, t23, t24, t25, t26, t27, t28, t29, t30, t31, t32, t33, t34, t35, t36, t37, t38, t39;
    uint64_t t40, t41, t42, t43, t44, t45, t46, t47, t48, t49, t50, t51, t52, t53, t54, t55, t56, t57, t58, t59;
    uint64_t t60, t61, t62, t63, t64, t65, t66, t67;
    uint64_t s0, s1, s2, s3, s4, s5, s6, s7;

    /* top linear transformation */
    y14 = x3 ^ x5;   y13 = x0 ^ x6;   y9 = x0 ^ x3;    y8 = x0 ^ x5;
    t0 = x1 ^ x2;    y1 = t0 ^ x7;    y4 = y1 ^ x3;    y12 = y13 ^ y14;
    y2 = y1 ^ x0;    y5 = y1 ^ x6;    y3 = y5 ^ y8;    t1 = x4 ^ y12;
    y15 = t1 ^ x5;   y20 = t1 ^ x1;   y6 = y15 ^ x7;   y10 = y15 ^ t0;
    y11 = y20 ^ y9;  y7 = x7 ^ y11;   y17 = y10 ^ y11; y19 = y10 ^ y8;
    y16 = t0 ^ y11;  y21 = y13 ^ y16; y18 = x0 ^ y16;

    /* non-linear section */
    t2 = y12 & y15;  t3 = y3 & y6;    t4 = t3 ^ t2;    t5 = y4 & x7;
    t6 = t5 ^ t2;    t7 = y13 & y16;  t8 = y5 & y1;    t9 = t8 ^ t7;
    t10 = y2 & y7;   t11 = t10 ^ t7;  t12 = y9 & y11;  t13 = y14 & y17;
    t14 = t13 ^ t12; t15 = y8 & y10;  t16 = t15 ^ t12; t17 = t4 ^ t14;
    t18 = t6 ^ t16;  t19 = t9 ^ t14;  t20 = t11 ^ t16; t21 = t17 ^ y20;
    t22 = t18 ^ y19; t23 = t19 ^ y21; t24 = t20 ^ y18;

    t25 = t21 ^ t22; t26 = t21 & t23; t27 = t24 ^ t26; t28 = t25 & t27;
    t29 = t28 ^ t22; t30 = t23 ^ t24; t31 = t22 ^ t26; t32 = t31 & t30;
    t33 = t32 ^ t24; t34 = t23 ^ t33; t35 = t27 ^ t33; t36 = t24 & t35;
    t37 = t36 ^ t34; t38 = t27 ^ t36; t39 = t29 & t38; t40 = t25 ^ t39;

    t41 = t40 ^ t37; t42 = t29 ^ t33; t43 = t29 ^ t40; t44 = t33 ^ t37;
    t45 = t42 ^ t41;
    z0 = t44 & y15;  z1 = t37 & y6;   z2 = t33 & x7;   z3 = t43 & y16;
    z4 = t40 & y1;   z5 = t29 & y7;   z6 = t42 & y11;  z7 = t45 & y17;
    z8 = t41 & y10;  z9 = t44 & y12;  z10 = t37 & y3;  z11 = t33 & y4;
    z12 = t43 & y13; z13 = t40 & y5;  z14 = t29 & y2;  z15 = t42 & y9;
    z16 = t45 & y14; z17 = t41 & y8;

    /* bottom linear transformation */
    t46 = z15 ^ z16; t47 = z10 ^ z11; t48 = z5 ^ z13;  t49 = z9 ^ z10;
    t50 = z2 ^ z12;  t51 = z2 ^ z5;   t52 = z7 ^ z8;   t53 = z0 ^ z3;
    t54 = z6 ^ z7;   t55 = z16 ^ z17; t56 = z12 ^ t48; t57 = t50 ^ t53;
    t58 = z4 ^ t46;  t59 = z3 ^ t54;  t60 = t46 ^ t57; t61 = z14 ^ t57;
    t62 = t52 ^ t58; t63 = t49 ^ t58; t64 = z4 ^ t59;  t65 = t61 ^ t62;
    t66 = z1 ^ t63;
    s0 = t59 ^ t63;  s6 = t56 ^ ~t62; s7 = t48 ^ ~t60; t67 = t64 ^ t65;
    s3 = t53 ^ t66;  s4 = t51 ^ t66;  s5 = t47 ^ t65;  s1 = t64 ^ ~s3;
    s2 = t55 ^ ~t67;

    q[7] = s0; q[6] = s1; q[5] = s2; q[4] = s3; q[3] = s4; q[2] = s5; q[1] = s6; q[0] = s7;
}

/* inverse affine map of the S-box: b_i <- b_{i+2} ^ b_{i+5} ^ b_{i+7} ^ d_i, d = 0x05 */
static void aead_aes_affine_inv(uint64_t q[8])
{
    uint64_t n[8];
    int i;
    for (i = 0; i < 8; i++) n[i] = q[(i + 2) & 7] ^ q[(i + 5) & 7] ^ q[(i + 7) & 7];
    n[0] = ~n[0];
    n[2] = ~n[2];
    for (i = 0; i < 8; i++) q[i] = n[i];
}

static void aead_aes_sbox_inv(uint64_t q[8])
{
    aead_aes_affine_inv(q);
    aead_aes_sbox(q);
    aead_aes_affine_inv(q);
}

/* 8 x 8 bit transposition inside every byte column: afterwards word j, bit 8 m + k holds what was
 * word k, bit 8 m + j.  An involution. */
#define AEAD_AES_SWAPN(cl, ch, s, x, y) do {                 \
        uint64_t a_ = (x), b_ = (y);                         \
        (x) = (a_ & (cl)) | ((b_ & (cl)) << (s));            \
        (y) = ((a_ & (ch)) >> (s)) | (b_ & (ch));            \
    } while (0)

static void aead_aes_ortho(uint64_t q[8])
{
    AEAD_AES_SWAPN(0x5555555555555555ULL, 0xAAAAAAAAAAAAAAAAULL, 1, q[0], q[1]);
    AEAD_AES_SWAPN(0x5555555555555555ULL, 0xAAAAAAAAAAAAAAAAULL, 1, q[2], q[3]);
    AEAD_AES_SWAPN(0x5555555555555555ULL, 0xAAAAAAAAAAAAAAAAULL, 1, q[4], q[5]);
    AEAD_AES_SWAPN(0x5555555555555555ULL, 0xAAAAAAAAAAAAAAAAULL, 1, q[6], q[7]);
    AEAD_AES_SWAPN(0x3333333333333333ULL, 0xCCCCCCCCCCCCCCCCULL, 2, q[0], q[2]);
    AEAD_AES_SWAPN(0x3333333333333333ULL, 0xCCCCCCCCCCCCCCCCULL, 2, q[1], q[3]);
    AEAD_AES_SWAPN(0x3333333333333333ULL, 0xCCCCCCCCCCCCCCCCULL, 2, q[4], q[6]);
    AEAD_AES_SWAPN(0x3333333333333333ULL, 0xCCCCCCCCCCCCCCCCULL, 2, q[5], q[7]);
    AEAD_AES_SWAPN(0x0F0F0F0F0F0F0F0FULL, 0xF0F0F0F0F0F0F0F0ULL, 4, q[0], q[4]);
    AEAD_AES_SWAPN(0x0F0F0F0F0F0F0F0FULL, 0xF0F0F0F0F0F0F0F0ULL, 4, q[1], q[5]);
    AEAD_AES_SWAPN(0x0F0F0F0F0F0F0F0FULL, 0xF0F0F0F0F0F0F0F0ULL, 4, q[2], q[6]);
    AEAD_AES_SWAPN(0x0F0F0F0F0F0F0F0FULL, 0xF0F0F0F0F0F0F0F0ULL, 4, q[3], q[7]);
}

/* bytes 0..3 of x to bytes 0, 2, 4, 6 */
static uint64_t aead_aes_spread(uint32_t x)
{
    uint64_t v = x;
    v = (v | (v << 16)) & 0x0000FFFF0000FFFFULL;
    v = (v | (v << 8)) & 0x00FF00FF00FF00FFULL;
    return v;
}

static uint32_t aead_aes_squeeze(uint64_t v)
{
    v &= 0x00FF00FF00FF00FFULL;
    v = (v | (v >> 8)) & 0x0000FFFF0000FFFFULL;
    v = v | (v >> 16);
    return (uint32_t)v;
}

/* 64 bytes (four blocks) -> bitsliced state.  Word 4 c0 + b receives, as byte 2 r + c1, the input
 * byte of block b, column c0 + 2 c1, row r; the transposition then gives the layout above. */
static void aead_aes_pack(uint64_t q[8], const uint8_t in[64])
{
    unsigned b, c0;
    for (b = 0; b < 4; b++)
        for (c0 = 0; c0 < 2; c0++) {
            const uint8_t *p = in + 16 * b + 4 * c0;
            q[4 * c0 + b] = aead_aes_spread(aead_aes_ld32(p)) | (aead_aes_spread(aead_aes_ld32(p + 8)) << 8);
        }
    aead_aes_ortho(q);
}

static void aead_aes_unpack(uint8_t out[64], uint64_t q[8])
{
    unsigned b, c0;
    aead_aes_ortho(q);
    for (b = 0; b < 4; b++)
        for (c0 = 0; c0 < 2; c0++) {
            uint8_t *p = out + 16 * b + 4 * c0;
            aead_aes_st32(p, aead_aes_squeeze(q[4 * c0 + b]));
            aead_aes_st32(p + 8, aead_aes_squeeze(q[4 * c0 + b] >> 8));
        }
}

/* ShiftRows: row r (bits 16 r .. 16 r + 15, column c at 4 c) takes column c + r: the 16-bit lane
 * is rotated right by 4 r. */
static void aead_aes_shiftrows(uint64_t q[8])
{
    int i;
    for (i = 0; i < 8; i++) {
        uint64_t x = q[i];
        q[i] = (x & 0x000000000000FFFFULL)
             | ((x >> 4) & 0x000000000FFF0000ULL) | ((x << 12) & 0x00000000F0000000ULL)
             | ((x >> 8) & 0x000000FF00000000ULL) | ((x << 8) & 0x0000FF0000000000ULL)
             | ((x >> 12) & 0x000F000000000000ULL) | ((x << 4) & 0xFFF0000000000000ULL);
    }
}

static void aead_aes_shiftrows_inv(uint64_t q[8])
{
    int i;
    for (i = 0; i < 8; i++) {
        uint64_t x = q[i];
        q[i] = (x & 0x000000000000FFFFULL)
             | ((x << 4) & 0x00000000FFF00000ULL) | ((x >> 12) & 0x00000000000F0000ULL)
             | ((x << 8) & 0x0000FF0000000000ULL) | ((x >> 8) & 0x000000FF00000000ULL)
             | ((x << 12) & 0xF000000000000000ULL) | ((x >> 4) & 0x0FFF000000000000ULL);
    }
}

#define AEAD_AES_ROTR(x, n) (((x) >> (n)) | ((x) << (64 - (n))))

/* MixColumns.  With a = this row, a' = next row (word rotated by 16), t = a ^ a':
 * out = 2 t ^ a' ^ (t two rows on), which is 2 a ^ 3 a' ^ a'' ^ a'''. */
static void aead_aes_mixcolumns(uint64_t q[8])
{
    uint64_t r[8], t[8];
    int i;
    for (i = 0; i < 8; i++) {
        r[i] = AEAD_AES_ROTR(q[i], 16);
        t[i] = q[i] ^ r[i];
    }
    /* multiplication by x modulo x^8 + x^4 + x^3 + x + 1 moves bit i to i + 1 and adds bit 7 to
     * bits 0, 1, 3, 4 */
    q[0] = t[7] ^ r[0] ^ AEAD_AES_ROTR(t[0], 32);
    q[1] = t[0] ^ t[7] ^ r[1] ^ AEAD_AES_ROTR(t[1], 32);
    q[2] = t[1] ^ r[2] ^ AEAD_AES_ROTR(t[2], 32);
    q[3] = t[2] ^ t[7] ^ r[3] ^ AEAD_AES_ROTR(t[3], 32);
    q[4] = t[3] ^ t[7] ^ r[4] ^ AEAD_AES_ROTR(t[4], 32);
    q[5] = t[4] ^ r[5] ^ AEAD_AES_ROTR(t[5], 32);
    q[6] = t[5] ^ r[6] ^ AEAD_AES_ROTR(t[6], 32);
    q[7] = t[6] ^ r[7] ^ AEAD_AES_ROTR(t[7], 32);
}

/* InvMixColumns = MixColumns after adding 4 (a ^ a'') to every byte:
 * {0e,0b,0d,09} = {02,03,01,01} * {05,00,04,00}. */
static void aead_aes_mixcolumns_inv(uint64_t q[8])
{
    uint64_t u[8], v[8];
    int i;
    for (i = 0; i < 8; i++) u[i] = q[i] ^ AEAD_AES_ROTR(q[i], 32);
    /* v = 2 u */
    v[0] = u[7]; v[1] = u[0] ^ u[7]; v[2] = u[1]; v[3] = u[2] ^ u[7];
    v[4] = u[3] ^ u[7]; v[5] = u[4]; v[6] = u[5]; v[7] = u[6];
    /* q ^= 2 v */
    q[0] ^= v[7]; q[1] ^= v[0] ^ v[7]; q[2] ^= v[1]; q[3] ^= v[2] ^ v[7];
    q[4] ^= v[3] ^ v[7]; q[5] ^= v[4]; q[6] ^= v[5]; q[7] ^= v[6];
    aead_aes_mixcolumns(q);
}

/* SubWord on four key bytes: a 4-lane bitslice through the same circuit */
static void aead_aes_subword(uint8_t w[4])
{
    uint64_t q[8];
    unsigned i, j;
    for (j = 0; j < 8; j++) {
        uint64_t v = 0;
        for (i = 0; i < 4; i++) v |= (uint64_t)((w[i] >> j) & 1u) << i;
        q[j] = v;
    }
    aead_aes_sbox(q);
    for (i = 0; i < 4; i++) {
        unsigned b = 0;
        for (j = 0; j < 8; j++) b |= (unsigned)((q[j] >> i) & 1u) << j;
        w[i] = (uint8_t)b;
    }
    nc_memzero(q, sizeof q);
}

/* FIPS 197 key expansion; keylen = 16, 24 or 32 (public).  The byte round keys are always
 * produced; the bitsliced ones only if bitslice != 0 (a hardware backend does not need them).
 * Returns NC_OK or NC_ERR. */
static int aead_aes_setkey(aead_aes *k, const uint8_t *key, size_t keylen, int bitslice)
{
    unsigned nk = (unsigned)(keylen / 4), total, i, j, r;
    uint8_t rcon = 1, t[4], blk[64];
    if (keylen != 16 && keylen != 24 && keylen != 32) return NC_ERR;
    k->nr = nk + 6;
    total = 4 * (k->nr + 1);
    memcpy(k->rk, key, keylen);
    for (i = nk; i < total; i++) {
        memcpy(t, k->rk + 4 * (i - 1), 4);
        if (i % nk == 0) {
            uint8_t t0 = t[0];
            t[0] = t[1]; t[1] = t[2]; t[2] = t[3]; t[3] = t0;
            aead_aes_subword(t);
            t[0] ^= rcon;
            rcon = (uint8_t)((rcon << 1) ^ (0x1b & (0u - (unsigned)(rcon >> 7))));     /* public constant */
        } else if (nk > 6 && i % nk == 4) {
            aead_aes_subword(t);
        }
        for (j = 0; j < 4; j++) k->rk[4 * i + j] = (uint8_t)(k->rk[4 * (i - nk) + j] ^ t[j]);
    }
    for (r = 0; bitslice && r <= k->nr; r++) {
        for (i = 0; i < 4; i++) memcpy(blk + 16 * i, k->rk + 16 * r, 16);
        aead_aes_pack(k->sk[r], blk);
    }
    nc_memzero(t, sizeof t);
    nc_memzero(blk, sizeof blk);
    return NC_OK;
}

static void aead_aes_addkey(uint64_t q[8], const uint64_t sk[8])
{
    int i;
    for (i = 0; i < 8; i++) q[i] ^= sk[i];
}

/* Encrypt n <= 4 blocks (ECB).  out and in may be equal. */
static void aead_aes_encrypt4(const aead_aes *k, uint8_t *out, const uint8_t *in, size_t n)
{
    uint64_t q[8];
    uint8_t buf[64];
    unsigned r;
    memset(buf, 0, sizeof buf);
    memcpy(buf, in, 16 * n);
    aead_aes_pack(q, buf);
    aead_aes_addkey(q, k->sk[0]);
    for (r = 1; r < k->nr; r++) {
        aead_aes_sbox(q);
        aead_aes_shiftrows(q);
        aead_aes_mixcolumns(q);
        aead_aes_addkey(q, k->sk[r]);
    }
    aead_aes_sbox(q);
    aead_aes_shiftrows(q);
    aead_aes_addkey(q, k->sk[k->nr]);
    aead_aes_unpack(buf, q);
    memcpy(out, buf, 16 * n);
    nc_memzero(q, sizeof q);
    nc_memzero(buf, sizeof buf);
}

/* Decrypt n <= 4 blocks (ECB).  out and in may be equal. */
static void aead_aes_decrypt4(const aead_aes *k, uint8_t *out, const uint8_t *in, size_t n)
{
    uint64_t q[8];
    uint8_t buf[64];
    unsigned r;
    memset(buf, 0, sizeof buf);
    memcpy(buf, in, 16 * n);
    aead_aes_pack(q, buf);
    aead_aes_addkey(q, k->sk[k->nr]);
    aead_aes_shiftrows_inv(q);
    aead_aes_sbox_inv(q);
    for (r = k->nr - 1; r >= 1; r--) {
        aead_aes_addkey(q, k->sk[r]);
        aead_aes_mixcolumns_inv(q);
        aead_aes_shiftrows_inv(q);
        aead_aes_sbox_inv(q);
    }
    aead_aes_addkey(q, k->sk[0]);
    aead_aes_unpack(buf, q);
    memcpy(out, buf, 16 * n);
    nc_memzero(q, sizeof q);
    nc_memzero(buf, sizeof buf);
}

#endif /* NC_AEAD_AES_CT64_H */
