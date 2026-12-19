/* libnewciphers - constant-time generic Rijndael core (internal, header-only).
 *
 * Supports block length Nb in {4, 8} 32-bit words (AES / Rijndael-256) and key
 * length Nk in {4, 6, 8} words, per "The Rijndael Block Cipher, AES Proposal",
 * document version 2 (Daemen & Rijmen, 1999): Nr = max(Nk, Nb) + 6, ShiftRow
 * offsets (C1,C2,C3) = (1,2,3) for Nb=4 and (1,3,4) for Nb=8.
 *
 * Constant time: no secret-dependent table lookups or branches.  SubBytes is
 * computed bitsliced (up to 32 bytes in parallel, one uint32_t per bit plane):
 * GF(2^8) inversion as x^254 via 13 bitsliced multiplications, followed by the
 * affine map.  The inverse S-box is the inverse affine map followed by x^254.
 * Performance is secondary.
 *
 * Every function is static: including this header defines no external
 * symbols, so it can be shared by several libnewciphers targets.
 */
#ifndef NC_RIJNDAEL_CT_IMPL_H
#define NC_RIJNDAEL_CT_IMPL_H

#include <stdint.h>
#include <string.h>

#define RJCT_MAXNB 8
#define RJCT_MAXNR 14
#define RJCT_RKBYTES ((RJCT_MAXNR + 1) * 4 * RJCT_MAXNB)

static void rjct_memzero(void *p, size_t n)
{
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--) *v++ = 0;
}

/* wipe n 32-bit words (bit planes of the S-box computation) */
static void rjct_memzero32(uint32_t *p, size_t n)
{
    volatile uint32_t *v = (volatile uint32_t *)p;
    while (n--) *v++ = 0;
}

static uint8_t rjct_xtime(uint8_t x)
{
    return (uint8_t)((x << 1) ^ (0x1b & (uint8_t)(0u - (unsigned)(x >> 7))));
}

/* ---- bitsliced S-box: plane j, lane k = bit j of byte k ---- */
static void rjct_pack(uint32_t p[8], const uint8_t *s, unsigned n)
{
    unsigned j, k;
    for (j = 0; j < 8; j++) {
        uint32_t w = 0;
        for (k = 0; k < n; k++) w |= (uint32_t)((s[k] >> j) & 1u) << k;
        p[j] = w;
    }
}

static void rjct_unpack(uint8_t *s, const uint32_t p[8], unsigned n)
{
    unsigned j, k;
    for (k = 0; k < n; k++) {
        unsigned b = 0;
        for (j = 0; j < 8; j++) b |= (unsigned)((p[j] >> k) & 1u) << j;
        s[k] = (uint8_t)b;
    }
}

/* r = a * b in GF(2^8) mod x^8 + x^4 + x^3 + x + 1 (r may alias a or b) */
static void rjct_gfmul(uint32_t r[8], const uint32_t a[8], const uint32_t b[8])
{
    uint32_t t[15];
    int i, j, k;
    for (i = 0; i < 15; i++) t[i] = 0;
    for (i = 0; i < 8; i++)
        for (j = 0; j < 8; j++) t[i + j] ^= a[i] & b[j];
    for (k = 14; k >= 8; k--) { /* x^8 = x^4 + x^3 + x + 1 */
        t[k - 4] ^= t[k];
        t[k - 5] ^= t[k];
        t[k - 7] ^= t[k];
        t[k - 8] ^= t[k];
    }
    for (i = 0; i < 8; i++) r[i] = t[i];
    rjct_memzero32(t, 15);
}

/* x <- x^254 (= x^-1, with 0 -> 0) */
static void rjct_gfinv(uint32_t x[8])
{
    uint32_t sq[8], acc[8];
    int i;
    rjct_gfmul(sq, x, x);              /* x^2 */
    memcpy(acc, sq, sizeof acc);
    for (i = 0; i < 6; i++) {          /* x^4 .. x^128 */
        rjct_gfmul(sq, sq, sq);
        rjct_gfmul(acc, acc, sq);
    }
    memcpy(x, acc, sizeof acc);
    rjct_memzero32(sq, 8);
    rjct_memzero32(acc, 8);
}

/* S-box affine map: b_i ^ b_{i+4} ^ b_{i+5} ^ b_{i+6} ^ b_{i+7} ^ c_i, c = 0x63 */
static void rjct_affine(uint32_t p[8])
{
    uint32_t q[8];
    int i;
    for (i = 0; i < 8; i++)
        q[i] = p[i] ^ p[(i + 4) & 7] ^ p[(i + 5) & 7] ^ p[(i + 6) & 7] ^ p[(i + 7) & 7];
    q[0] = ~q[0]; q[1] = ~q[1]; q[5] = ~q[5]; q[6] = ~q[6];
    memcpy(p, q, sizeof q);
    rjct_memzero32(q, 8);
}

/* inverse affine map: b_{i+2} ^ b_{i+5} ^ b_{i+7} ^ d_i, d = 0x05 */
static void rjct_affine_inv(uint32_t p[8])
{
    uint32_t q[8];
    int i;
    for (i = 0; i < 8; i++)
        q[i] = p[(i + 2) & 7] ^ p[(i + 5) & 7] ^ p[(i + 7) & 7];
    q[0] = ~q[0]; q[2] = ~q[2];
    memcpy(p, q, sizeof q);
    rjct_memzero32(q, 8);
}

/* SubBytes (inv = 0) or InvSubBytes (inv = 1) on n <= 32 bytes */
static void rjct_subbytes(uint8_t *s, unsigned n, int inv)
{
    uint32_t p[8];
    rjct_pack(p, s, n);
    if (inv) rjct_affine_inv(p);
    rjct_gfinv(p);
    if (!inv) rjct_affine(p);
    rjct_unpack(s, p, n);
    rjct_memzero32(p, 8);
}

/* ---- round functions; state = 4*nb bytes, byte (row r, column c) at 4c + r ---- */
static void rjct_shiftrows(uint8_t *s, unsigned nb, int inv)
{
    static const unsigned off4[4] = {0, 1, 2, 3}, off8[4] = {0, 1, 3, 4};
    const unsigned *off = (nb == 8) ? off8 : off4;
    uint8_t t[4 * RJCT_MAXNB];
    unsigned r, c;
    memcpy(t, s, 4 * nb);
    for (r = 1; r < 4; r++)
        for (c = 0; c < nb; c++) {
            if (!inv) s[4 * c + r] = t[4 * ((c + off[r]) % nb) + r];
            else      s[4 * ((c + off[r]) % nb) + r] = t[4 * c + r];
        }
    rjct_memzero(t, sizeof t);
}

static void rjct_mixcolumns(uint8_t *s, unsigned nb)
{
    unsigned c;
    for (c = 0; c < nb; c++) {
        uint8_t *a = s + 4 * c;
        uint8_t a0 = a[0], a1 = a[1], a2 = a[2], a3 = a[3];
        uint8_t t = (uint8_t)(a0 ^ a1 ^ a2 ^ a3);
        a[0] = (uint8_t)(a0 ^ t ^ rjct_xtime((uint8_t)(a0 ^ a1)));
        a[1] = (uint8_t)(a1 ^ t ^ rjct_xtime((uint8_t)(a1 ^ a2)));
        a[2] = (uint8_t)(a2 ^ t ^ rjct_xtime((uint8_t)(a2 ^ a3)));
        a[3] = (uint8_t)(a3 ^ t ^ rjct_xtime((uint8_t)(a3 ^ a0)));
    }
}

static void rjct_invmixcolumns(uint8_t *s, unsigned nb)
{
    unsigned c;
    for (c = 0; c < nb; c++) { /* {0e,0b,0d,09} = {02,03,01,01} * {05,00,04,00} */
        uint8_t *a = s + 4 * c;
        uint8_t u = rjct_xtime(rjct_xtime((uint8_t)(a[0] ^ a[2])));
        uint8_t v = rjct_xtime(rjct_xtime((uint8_t)(a[1] ^ a[3])));
        a[0] ^= u; a[1] ^= v; a[2] ^= u; a[3] ^= v;
    }
    rjct_mixcolumns(s, nb);
}

static void rjct_addrk(uint8_t *s, const uint8_t *rk, unsigned nb)
{
    unsigned i;
    for (i = 0; i < 4 * nb; i++) s[i] ^= rk[i];
}

/* Key expansion.  rk must hold RJCT_RKBYTES bytes.  Returns Nr, or 0 on bad sizes. */
static unsigned rjct_expand_key(uint8_t *rk, const uint8_t *key, unsigned keybytes, unsigned nb)
{
    unsigned nk = keybytes / 4, nr, total, i, j;
    uint8_t rcon = 1, t[4];
    if ((keybytes != 16 && keybytes != 24 && keybytes != 32) || (nb != 4 && nb != 8))
        return 0;
    nr = (nk > nb ? nk : nb) + 6;
    total = nb * (nr + 1);
    memcpy(rk, key, keybytes);
    for (i = nk; i < total; i++) {
        memcpy(t, rk + 4 * (i - 1), 4);
        if (i % nk == 0) {
            uint8_t t0 = t[0];
            t[0] = t[1]; t[1] = t[2]; t[2] = t[3]; t[3] = t0;
            rjct_subbytes(t, 4, 0);
            t[0] ^= rcon;
            rcon = rjct_xtime(rcon);
        } else if (nk > 6 && i % nk == 4) {
            rjct_subbytes(t, 4, 0);
        }
        for (j = 0; j < 4; j++) rk[4 * i + j] = (uint8_t)(rk[4 * (i - nk) + j] ^ t[j]);
    }
    rjct_memzero(t, sizeof t);
    return nr;
}

/* out and in may alias */
static void rjct_encrypt(const uint8_t *rk, unsigned nb, unsigned nr, uint8_t *out, const uint8_t *in)
{
    uint8_t s[4 * RJCT_MAXNB];
    unsigned r;
    memcpy(s, in, 4 * nb);
    rjct_addrk(s, rk, nb);
    for (r = 1; r < nr; r++) {
        rjct_subbytes(s, 4 * nb, 0);
        rjct_shiftrows(s, nb, 0);
        rjct_mixcolumns(s, nb);
        rjct_addrk(s, rk + 4 * nb * r, nb);
    }
    rjct_subbytes(s, 4 * nb, 0);
    rjct_shiftrows(s, nb, 0);
    rjct_addrk(s, rk + 4 * nb * nr, nb);
    memcpy(out, s, 4 * nb);
    rjct_memzero(s, sizeof s);
}

static void rjct_decrypt(const uint8_t *rk, unsigned nb, unsigned nr, uint8_t *out, const uint8_t *in)
{
    uint8_t s[4 * RJCT_MAXNB];
    unsigned r;
    memcpy(s, in, 4 * nb);
    rjct_addrk(s, rk + 4 * nb * nr, nb);
    rjct_shiftrows(s, nb, 1);
    rjct_subbytes(s, 4 * nb, 1);
    for (r = nr - 1; r >= 1; r--) {
        rjct_addrk(s, rk + 4 * nb * r, nb);
        rjct_invmixcolumns(s, nb);
        rjct_shiftrows(s, nb, 1);
        rjct_subbytes(s, 4 * nb, 1);
    }
    rjct_addrk(s, rk, nb);
    memcpy(out, s, 4 * nb);
    rjct_memzero(s, sizeof s);
}

#endif /* NC_RIJNDAEL_CT_IMPL_H */
