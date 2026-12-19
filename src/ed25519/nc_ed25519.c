/* libnewciphers - Ed25519, Ed25519ctx and Ed25519ph (RFC 8032, January 2017).
 *
 * Field arithmetic modulo 2^255 - 19: fiat-crypto (machine-verified, generated code), the same
 * unchanged files nc_x25519 uses, included from ../x25519/fiat/ (curve25519_64.c: 5 limbs of
 * 51 bits with unsigned __int128 products; curve25519_32.c: 10 limbs of 25.5 bits where the
 * compiler has no 128-bit integer type). Every function of those files is static, so they add
 * no symbol. Define NC_ED25519_FORCE_32 to select the 32-bit code on a 64-bit compiler (used
 * by the test program test_ed25519_fe32).
 *
 * Written for libnewciphers: everything below - the group law (the formulas of RFC 8032
 * Sec. 5.1.4), the fixed-window scalar multiplication, the arithmetic modulo the group order
 * L, point encoding and decoding, and the API.
 *
 * Constant time (see README.md). Secret: the seed, h = SHA-512(seed) (scalar s and prefix),
 * the nonce r, and everything computed from them before it becomes part of the signature or
 * the public key. The code that handles them
 *   - multiplies a point by a scalar with 64 fixed 4-bit windows: 4 doublings and 1 addition
 *     per window for every scalar, the table entry is selected by reading all 16 entries
 *     under a mask (ge_select); addition and doubling are the complete formulas of RFC 8032
 *     Sec. 5.1.4, which have no exceptional cases, so there is no branch on a point;
 *   - reduces a 512-bit value modulo L with 260 identical shift / subtract / masked-select
 *     steps (sc_reduce512) and computes r + k*s with a fixed schoolbook multiplication;
 *   - encodes a point with a fixed inversion chain and the branch-free fiat-crypto to_bytes.
 * Nothing in that code branches on, or indexes memory with, a secret value. It relies on the
 * 32x32->64 and 64x64->128 bit multiplication instructions being constant time, as the
 * fiat-crypto code does.
 * Verification (ed_verify_core, ge_frombytes_strict, ge_is_small_order and the comparisons
 * they use) handles public data only and is variable time.
 */
#include <string.h>
#include "nc_ed25519.h"
#include "nc_hash.h"

#if defined(NC_ED25519_FORCE_32) || !defined(__SIZEOF_INT128__)
#include "../x25519/fiat/curve25519_32.c"
typedef uint32_t fe_limb;
#define FE_LIMBS 10
#else
#include "../x25519/fiat/curve25519_64.c"
typedef uint64_t fe_limb;
#define FE_LIMBS 5
#endif

/* Optimization barrier for a mask, as in src/x25519/nc_x25519.c: keeps the optimizer from
 * turning a masked select into a branch on the secret bit. */
#if defined(__GNUC__) || defined(__clang__)
#define ED25519_CT_OPAQUE(v) __asm__("" : "+r"(v))
#else
#define ED25519_CT_OPAQUE(v) ((void)0)
#endif

/* ------------------------------------------------------------------------------------------
 * Field elements.
 *
 * fiat-crypto distinguishes "tight" elements (every limb below 2^51 resp. 2^26 / 2^25, with a
 * small margin) and "loose" ones (up to three times that); in C both are the same array type.
 * The preconditions of the generated functions, which the code below keeps:
 *   carry_mul / carry_square : loose (or tight) inputs -> tight output
 *   add / sub / opp          : tight inputs            -> loose output
 *   carry                    : loose input             -> tight output
 * The type `fe` always holds a TIGHT element when it leaves a function; loose values exist
 * only in local variables named l*, and are consumed by a multiplication, a squaring or a
 * carry. The generated functions read all inputs before they write the output, so an output
 * may alias an input.
 * ------------------------------------------------------------------------------------------ */
typedef fe_limb fe[FE_LIMBS];

static void fe_0(fe h) { memset(h, 0, sizeof(fe)); }
static void fe_1(fe h) { memset(h, 0, sizeof(fe)); h[0] = 1; }
static void fe_copy(fe h, const fe f) { memcpy(h, f, sizeof(fe)); }
static void fe_mul(fe h, const fe f, const fe g) { fiat_25519_carry_mul(h, f, g); }
static void fe_sq(fe h, const fe f) { fiat_25519_carry_square(h, f); }

/* h = f + g, f - g, -f with a tight result (the loose intermediate value lives in h itself,
 * so no secret-derived temporary is left on the stack). */
static void fe_add(fe h, const fe f, const fe g)
{
    fiat_25519_add(h, f, g);
    fiat_25519_carry(h, h);
}
static void fe_sub(fe h, const fe f, const fe g)
{
    fiat_25519_sub(h, f, g);
    fiat_25519_carry(h, h);
}
static void fe_neg(fe h, const fe f)
{
    fiat_25519_opp(h, f);
    fiat_25519_carry(h, h);
}

/* s must be below 2^255 (bit 255 clear); values 2^255 - 19 .. 2^255 - 1 are accepted by the
 * field code and reduced by it. */
static void fe_frombytes(fe h, const uint8_t s[32]) { fiat_25519_from_bytes(h, s); }
/* The canonical encoding: fully reduced modulo p, no branch. */
static void fe_tobytes(uint8_t s[32], const fe h) { fiat_25519_to_bytes(s, h); }

/* out = a^(2^n), n >= 1 (n is a public constant). */
static void fe_sqn(fe out, const fe a, int n)
{
    int i;
    fiat_25519_carry_square(out, a);
    for (i = 1; i < n; i++) {
        fiat_25519_carry_square(out, out);
    }
}

/* out = z^(2^250 - 1) and z11 = z^11: the common part of the inversion and of the square-root
 * exponentiation. Fixed chain: 249 squarings and 10 multiplications, independent of z. */
static void fe_pow_2_250_1(fe out, fe z11, const fe z)
{
    fe z2, z9, z_5_0, z_10_0, z_20_0, z_50_0, z_100_0, t;

    fe_sq(z2, z);                    /* 2 */
    fe_sqn(t, z2, 2);                /* 8 */
    fe_mul(z9, t, z);                /* 9 */
    fe_mul(z11, z9, z2);             /* 11 */
    fe_sq(t, z11);                   /* 22 */
    fe_mul(z_5_0, t, z9);            /* 2^5 - 2^0 = 31 */
    fe_sqn(t, z_5_0, 5);             /* 2^10 - 2^5 */
    fe_mul(z_10_0, t, z_5_0);        /* 2^10 - 2^0 */
    fe_sqn(t, z_10_0, 10);           /* 2^20 - 2^10 */
    fe_mul(z_20_0, t, z_10_0);       /* 2^20 - 2^0 */
    fe_sqn(t, z_20_0, 20);           /* 2^40 - 2^20 */
    fe_mul(t, t, z_20_0);            /* 2^40 - 2^0 */
    fe_sqn(t, t, 10);                /* 2^50 - 2^10 */
    fe_mul(z_50_0, t, z_10_0);       /* 2^50 - 2^0 */
    fe_sqn(t, z_50_0, 50);           /* 2^100 - 2^50 */
    fe_mul(z_100_0, t, z_50_0);      /* 2^100 - 2^0 */
    fe_sqn(t, z_100_0, 100);         /* 2^200 - 2^100 */
    fe_mul(t, t, z_100_0);           /* 2^200 - 2^0 */
    fe_sqn(t, t, 50);                /* 2^250 - 2^50 */
    fe_mul(out, t, z_50_0);          /* 2^250 - 2^0 */

    nc_memzero(z2, sizeof z2);
    nc_memzero(z9, sizeof z9);
    nc_memzero(z_5_0, sizeof z_5_0);
    nc_memzero(z_10_0, sizeof z_10_0);
    nc_memzero(z_20_0, sizeof z_20_0);
    nc_memzero(z_50_0, sizeof z_50_0);
    nc_memzero(z_100_0, sizeof z_100_0);
    nc_memzero(t, sizeof t);
}

/* out = z^(p-2) = z^(2^255 - 21): the inverse of z (0 for z = 0). */
static void fe_invert(fe out, const fe z)
{
    fe t, z11;
    fe_pow_2_250_1(t, z11, z);
    fe_sqn(t, t, 5);                 /* 2^255 - 2^5 */
    fe_mul(out, t, z11);             /* 2^255 - 21 */
    nc_memzero(t, sizeof t);
    nc_memzero(z11, sizeof z11);
}

/* out = z^((p-5)/8) = z^(2^252 - 3). */
static void fe_pow22523(fe out, const fe z)
{
    fe t, z11;
    fe_pow_2_250_1(t, z11, z);
    fe_sqn(t, t, 2);                 /* 2^252 - 2^2 */
    fe_mul(out, t, z);               /* 2^252 - 3 */
    nc_memzero(t, sizeof t);
    nc_memzero(z11, sizeof z11);
}

/* Curve constants of RFC 8032 Sec. 5.1 as canonical little-endian byte strings (converted to
 * limbs where they are used, so that one set of constants serves both field codes):
 * d = -121665/121666, 2d, sqrt(-1) = 2^((p-1)/4), and the base point B = (BX, BY). */
static const uint8_t ED_D[32] = {
    0xa3, 0x78, 0x59, 0x13, 0xca, 0x4d, 0xeb, 0x75, 0xab, 0xd8, 0x41, 0x41, 0x4d, 0x0a, 0x70, 0x00,
    0x98, 0xe8, 0x79, 0x77, 0x79, 0x40, 0xc7, 0x8c, 0x73, 0xfe, 0x6f, 0x2b, 0xee, 0x6c, 0x03, 0x52,
};
static const uint8_t ED_D2[32] = {
    0x59, 0xf1, 0xb2, 0x26, 0x94, 0x9b, 0xd6, 0xeb, 0x56, 0xb1, 0x83, 0x82, 0x9a, 0x14, 0xe0, 0x00,
    0x30, 0xd1, 0xf3, 0xee, 0xf2, 0x80, 0x8e, 0x19, 0xe7, 0xfc, 0xdf, 0x56, 0xdc, 0xd9, 0x06, 0x24,
};
static const uint8_t ED_SQRTM1[32] = {
    0xb0, 0xa0, 0x0e, 0x4a, 0x27, 0x1b, 0xee, 0xc4, 0x78, 0xe4, 0x2f, 0xad, 0x06, 0x18, 0x43, 0x2f,
    0xa7, 0xd7, 0xfb, 0x3d, 0x99, 0x00, 0x4d, 0x2b, 0x0b, 0xdf, 0xc1, 0x4f, 0x80, 0x24, 0x83, 0x2b,
};
static const uint8_t ED_BX[32] = {
    0x1a, 0xd5, 0x25, 0x8f, 0x60, 0x2d, 0x56, 0xc9, 0xb2, 0xa7, 0x25, 0x95, 0x60, 0xc7, 0x2c, 0x69,
    0x5c, 0xdc, 0xd6, 0xfd, 0x31, 0xe2, 0xa4, 0xc0, 0xfe, 0x53, 0x6e, 0xcd, 0xd3, 0x36, 0x69, 0x21,
};
static const uint8_t ED_BY[32] = {
    0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
};

/* ------------------------------------------------------------------------------------------
 * Points in extended homogeneous coordinates (X, Y, Z, T) with x = X/Z, y = Y/Z, x*y = T/Z
 * (RFC 8032 Sec. 5.1.4). The neutral element is (0, 1, 1, 0).
 * ------------------------------------------------------------------------------------------ */
typedef struct {
    fe X, Y, Z, T;
} ge;

static void ge_identity(ge *h)
{
    fe_0(h->X);
    fe_1(h->Y);
    fe_1(h->Z);
    fe_0(h->T);
}

static void ge_base(ge *h)
{
    fe_frombytes(h->X, ED_BX);
    fe_frombytes(h->Y, ED_BY);
    fe_1(h->Z);
    fe_mul(h->T, h->X, h->Y);
}

/* Working storage of ge_add and ge_double. It belongs to the caller, so that a function which
 * handles secrets wipes it once at its end instead of after every group operation. */
typedef struct {
    fe a, b, c, d, l1, l2, le, lf, lg, lh;
} ge_tmp;

/* r = p + q: the addition of RFC 8032 Sec. 5.1.4, which is complete (valid for every pair of
 * points, including p = q and the neutral element; no exceptional case, no branch). d2 = 2d.
 * r may alias p or q. */
static void ge_add(ge *r, const ge *p, const ge *q, const fe d2, ge_tmp *w)
{
    fiat_25519_sub(w->l1, p->Y, p->X);
    fiat_25519_sub(w->l2, q->Y, q->X);
    fe_mul(w->a, w->l1, w->l2);         /* A = (Y1-X1)*(Y2-X2) */
    fiat_25519_add(w->l1, p->Y, p->X);
    fiat_25519_add(w->l2, q->Y, q->X);
    fe_mul(w->b, w->l1, w->l2);         /* B = (Y1+X1)*(Y2+X2) */
    fe_mul(w->c, p->T, q->T);
    fe_mul(w->c, w->c, d2);             /* C = T1*2*d*T2 */
    fe_mul(w->d, p->Z, q->Z);
    fe_add(w->d, w->d, w->d);           /* D = Z1*2*Z2 */
    fiat_25519_sub(w->le, w->b, w->a);  /* E = B-A */
    fiat_25519_sub(w->lf, w->d, w->c);  /* F = D-C */
    fiat_25519_add(w->lg, w->d, w->c);  /* G = D+C */
    fiat_25519_add(w->lh, w->b, w->a);  /* H = B+A */
    fe_mul(r->X, w->le, w->lf);         /* X3 = E*F */
    fe_mul(r->Y, w->lg, w->lh);         /* Y3 = G*H */
    fe_mul(r->T, w->le, w->lh);         /* T3 = E*H */
    fe_mul(r->Z, w->lf, w->lg);         /* Z3 = F*G */
}

/* r = 2p: the doubling of RFC 8032 Sec. 5.1.4 (valid for every point). r may alias p.
 * In w: a = A, b = B, c = C, d = G, lh = H (tight), lg = (X1+Y1)^2. */
static void ge_double(ge *r, const ge *p, ge_tmp *w)
{
    fe_sq(w->a, p->X);                  /* A = X1^2 */
    fe_sq(w->b, p->Y);                  /* B = Y1^2 */
    fe_sq(w->c, p->Z);
    fe_add(w->c, w->c, w->c);           /* C = 2*Z1^2 */
    fe_add(w->lh, w->a, w->b);          /* H = A+B */
    fiat_25519_add(w->l1, p->X, p->Y);
    fe_sq(w->lg, w->l1);
    fiat_25519_sub(w->le, w->lh, w->lg);/* E = H-(X1+Y1)^2 */
    fe_sub(w->d, w->a, w->b);           /* G = A-B */
    fiat_25519_add(w->lf, w->c, w->d);  /* F = C+G */
    fe_mul(r->X, w->le, w->lf);         /* X3 = E*F */
    fe_mul(r->Y, w->d, w->lh);          /* Y3 = G*H */
    fe_mul(r->T, w->le, w->lh);         /* T3 = E*H */
    fe_mul(r->Z, w->lf, w->d);          /* Z3 = F*G */
}

/* h = -p. */
static void ge_neg(ge *h, const ge *p)
{
    fe_neg(h->X, p->X);
    fe_copy(h->Y, p->Y);
    fe_copy(h->Z, p->Z);
    fe_neg(h->T, p->T);
}

/* out = tab[w] for a SECRET index w in 0..15: every entry is read, the wanted one is kept
 * under a mask (fiat_25519_selectznz: a masked select behind a value barrier). No memory
 * access and no branch depends on w. */
static void ge_select(ge *out, const ge tab[16], uint32_t w)
{
    uint32_t j;
    memset(out, 0, sizeof *out);
    for (j = 0; j < 16; j++) {
        /* x = j ^ w is in 0..15: (x - 1) has bit 31 set exactly when x == 0 */
        uint32_t x = j ^ w;
        unsigned char eq = (unsigned char)(((x - 1u) >> 31) & 1u);
        fiat_25519_selectznz(out->X, eq, out->X, tab[j].X);
        fiat_25519_selectznz(out->Y, eq, out->Y, tab[j].Y);
        fiat_25519_selectznz(out->Z, eq, out->Z, tab[j].Z);
        fiat_25519_selectznz(out->T, eq, out->T, tab[j].T);
    }
}

/* r = [s]P for a 256-bit little-endian scalar s (any value; it is not reduced). s is SECRET:
 * 64 windows of 4 bits from the top, each "4 doublings, 1 addition of the selected table
 * entry" whatever the scalar is. The table holds [0]P .. [15]P. r may alias p. */
static void ge_scalarmult(ge *r, const uint8_t s[32], const ge *p)
{
    ge tab[16], acc, sel;
    ge_tmp tmp;
    fe d2;
    int i;

    fe_frombytes(d2, ED_D2);
    ge_identity(&tab[0]);
    tab[1] = *p;
    for (i = 2; i < 16; i++) {
        ge_add(&tab[i], &tab[i - 1], p, d2, &tmp);
    }
    ge_identity(&acc);
    for (i = 63; i >= 0; i--) {
        uint32_t w = (uint32_t)(s[i >> 1] >> ((i & 1) << 2)) & 15u; /* index i is public */
        ge_double(&acc, &acc, &tmp);
        ge_double(&acc, &acc, &tmp);
        ge_double(&acc, &acc, &tmp);
        ge_double(&acc, &acc, &tmp);
        ge_select(&sel, tab, w);
        ge_add(&acc, &acc, &sel, d2, &tmp);
    }
    *r = acc;

    nc_memzero(tab, sizeof tab);
    nc_memzero(&acc, sizeof acc);
    nc_memzero(&sel, sizeof sel);
    nc_memzero(&tmp, sizeof tmp);
}

/* Encoding of RFC 8032 Sec. 5.1.2: the canonical y with the low bit of x in bit 255.
 * Constant time (fixed inversion chain, branch-free to_bytes). */
static void ge_tobytes(uint8_t s[32], const ge *p)
{
    fe zinv, x, y;
    uint8_t xb[32];

    fe_invert(zinv, p->Z);
    fe_mul(x, p->X, zinv);
    fe_mul(y, p->Y, zinv);
    fe_tobytes(s, y);
    fe_tobytes(xb, x);
    s[31] = (uint8_t)(s[31] ^ ((xb[0] & 1) << 7));

    nc_memzero(zinv, sizeof zinv);
    nc_memzero(x, sizeof x);
    nc_memzero(y, sizeof y);
    nc_memzero(xb, sizeof xb);
}

/* ---- the functions below are used by verification only: PUBLIC data, VARIABLE time ---- */

/* 1 if f == g (mod p), else 0. Variable time. */
static int fe_equal_vartime(const fe f, const fe g)
{
    uint8_t a[32], b[32];
    fe_tobytes(a, f);
    fe_tobytes(b, g);
    return memcmp(a, b, 32) == 0;
}

/* Decoding of RFC 8032 Sec. 5.1.3, strictly: fails (returns -1) if the y-coordinate is not
 * below p, if no x-coordinate exists, or if x = 0 and the sign bit is 1. Variable time. */
static int ge_frombytes_strict(ge *h, const uint8_t s[32])
{
    uint8_t yb[32], chk[32];
    fe d, sqrtm1, y, y2, u, v, v3, x, t, vxx, negu, one;
    unsigned sign = (unsigned)(s[31] >> 7);

    memcpy(yb, s, 32);
    yb[31] &= 127;
    fe_frombytes(y, yb);
    fe_tobytes(chk, y);                 /* the reduced value: differs iff y >= p */
    if (memcmp(chk, yb, 32) != 0) {
        return -1;
    }
    fe_frombytes(d, ED_D);
    fe_frombytes(sqrtm1, ED_SQRTM1);
    fe_1(one);
    fe_sq(y2, y);
    fe_sub(u, y2, one);                 /* u = y^2 - 1 */
    fe_mul(v, y2, d);
    fe_add(v, v, one);                  /* v = d*y^2 + 1 */
    fe_sq(v3, v);
    fe_mul(v3, v3, v);                  /* v^3 */
    fe_mul(x, u, v3);                   /* u*v^3 */
    fe_sq(t, v3);
    fe_mul(t, t, v);                    /* v^7 */
    fe_mul(t, t, u);                    /* u*v^7 */
    fe_pow22523(t, t);                  /* (u*v^7)^((p-5)/8) */
    fe_mul(x, x, t);                    /* candidate root x = u*v^3*(u*v^7)^((p-5)/8) */
    fe_sq(vxx, x);
    fe_mul(vxx, vxx, v);                /* v*x^2 */
    fe_neg(negu, u);
    if (!fe_equal_vartime(vxx, u)) {
        if (!fe_equal_vartime(vxx, negu)) {
            return -1;                  /* not a square: no point with this y */
        }
        fe_mul(x, x, sqrtm1);
    }
    fe_tobytes(chk, x);
    if ((unsigned)(chk[0] & 1) != sign) {
        static const uint8_t zero[32] = {0};
        if (memcmp(chk, zero, 32) == 0) {
            return -1;                  /* x = 0 with sign bit 1 */
        }
        fe_neg(x, x);
    }
    fe_copy(h->X, x);
    fe_copy(h->Y, y);
    fe_1(h->Z);
    fe_mul(h->T, x, y);
    return 0;
}

/* 1 if [8]p is the neutral element (p is one of the 8 points of small order). Variable time. */
static int ge_is_small_order(const ge *p)
{
    ge q;
    ge_tmp tmp;
    fe zero;
    ge_double(&q, p, &tmp);
    ge_double(&q, &q, &tmp);
    ge_double(&q, &q, &tmp);
    fe_0(zero);
    return fe_equal_vartime(q.X, zero) && fe_equal_vartime(q.Y, q.Z);
}

/* ------------------------------------------------------------------------------------------
 * Scalars modulo L = 2^252 + 27742317777372353535851937790883648493, as 8 limbs of 32 bits,
 * little-endian.
 * ------------------------------------------------------------------------------------------ */
static const uint32_t SC_L[8] = {
    0x5cf5d3edu, 0x5812631au, 0xa2f79cd6u, 0x14def9deu, 0x00000000u, 0x00000000u, 0x00000000u, 0x10000000u,
};

static uint32_t load32_le(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void store32_le(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

/* r = in mod L for a 512-bit little-endian value. Constant time: r starts as the top 252 bits
 * of the input (a value below 2^252 < L); then, for each of the remaining 260 bits from the
 * top, r = 2r + bit, L is subtracted and the difference is kept under a mask if it did not
 * borrow. r < L < 2^253 at every step, so 2r + 1 fits the 8 limbs. */
static void sc_reduce512(uint32_t r[8], const uint8_t in[64])
{
    uint32_t t[8];
    int i, j;

    for (j = 0; j < 7; j++) {           /* r = in >> 260: bits 260 .. 511 */
        r[j] = (load32_le(in + 32 + 4 * j) >> 4) | (load32_le(in + 36 + 4 * j) << 28);
    }
    r[7] = load32_le(in + 60) >> 4;
    for (i = 259; i >= 0; i--) {
        uint32_t carry = (uint32_t)(in[i >> 3] >> (i & 7)) & 1u; /* index i is public */
        uint32_t borrow = 0, keep;
        for (j = 0; j < 8; j++) {
            uint32_t v = r[j];
            r[j] = (v << 1) | carry;
            carry = v >> 31;
        }
        for (j = 0; j < 8; j++) {
            uint64_t dd = (uint64_t)r[j] - SC_L[j] - borrow;
            t[j] = (uint32_t)dd;
            borrow = (uint32_t)(dd >> 63);
        }
        keep = (uint32_t)0 - borrow;    /* all ones: r < L, keep r; zero: take r - L */
        ED25519_CT_OPAQUE(keep);
        for (j = 0; j < 8; j++) {
            r[j] = (r[j] & keep) | (t[j] & ~keep);
        }
    }
    nc_memzero(t, sizeof t);
}

static void sc_tobytes(uint8_t s[32], const uint32_t r[8])
{
    int j;
    for (j = 0; j < 8; j++) {
        store32_le(s + 4 * j, r[j]);
    }
}

/* out = (r + k*a) mod L, with k and r reduced (8 limbs) and a any 256-bit little-endian
 * value (the pruned scalar s, which is below 2^255). Constant time: fixed 8x8 schoolbook
 * multiplication, then sc_reduce512. k*a + r < 2^253 * 2^256 + 2^253 fits 512 bits. */
static void sc_muladd(uint8_t out[32], const uint32_t k[8], const uint8_t a[32], const uint32_t r[8])
{
    uint32_t al[8], prod[16], s[8];
    uint8_t wide[64];
    uint64_t t, carry;
    int i, j;

    for (j = 0; j < 8; j++) {
        al[j] = load32_le(a + 4 * j);
    }
    memset(prod, 0, sizeof prod);
    for (i = 0; i < 8; i++) {
        carry = 0;
        for (j = 0; j < 8; j++) {
            /* (2^32-1)^2 + 2*(2^32-1) = 2^64 - 1: no overflow */
            t = (uint64_t)k[i] * al[j] + prod[i + j] + carry;
            prod[i + j] = (uint32_t)t;
            carry = t >> 32;
        }
        prod[i + 8] = (uint32_t)carry;
    }
    carry = 0;
    for (i = 0; i < 16; i++) {
        t = (uint64_t)prod[i] + (i < 8 ? r[i] : 0u) + carry; /* i is public */
        prod[i] = (uint32_t)t;
        carry = t >> 32;
    }
    for (i = 0; i < 16; i++) {
        store32_le(wide + 4 * i, prod[i]);
    }
    sc_reduce512(s, wide);
    sc_tobytes(out, s);

    nc_memzero(al, sizeof al);
    nc_memzero(prod, sizeof prod);
    nc_memzero(s, sizeof s);
    nc_memzero(wide, sizeof wide);
}

/* 1 if the 256-bit little-endian value s is below L, else 0 (S of a signature: public). */
static int sc_is_canonical(const uint8_t s[32])
{
    uint32_t borrow = 0;
    int j;
    for (j = 0; j < 8; j++) {
        uint64_t dd = (uint64_t)load32_le(s + 4 * j) - SC_L[j] - borrow;
        borrow = (uint32_t)(dd >> 63);
    }
    return (int)borrow;
}

/* ------------------------------------------------------------------------------------------
 * EdDSA
 * ------------------------------------------------------------------------------------------ */

#define ED_DOM2_MAX (32 + 2 + NC_ED25519_CTX_MAXBYTES)

/* dom2(phflag, ctx) of RFC 8032 Sec. 2: "SigEd25519 no Ed25519 collisions" || octet(phflag) ||
 * octet(ctxlen) || ctx. Returns its length. (For pure Ed25519 dom2 is empty: length 0, not
 * built by this function.) ctxlen <= 255 is checked by the callers. */
static size_t ed_dom2(uint8_t dom[ED_DOM2_MAX], int phflag, const uint8_t *ctx, size_t ctxlen)
{
    static const char PREFIX[] = "SigEd25519 no Ed25519 collisions";
    memcpy(dom, PREFIX, 32);
    dom[32] = (uint8_t)phflag;
    dom[33] = (uint8_t)ctxlen;
    if (ctxlen != 0) {
        memcpy(dom + 34, ctx, ctxlen);
    }
    return 34 + ctxlen;
}

/* out = SHA-512(p0 || p1 || p2 || p3); a part of length 0 is skipped (its pointer may be NULL). */
static int ed_hash4(uint8_t out[64], const uint8_t *p0, size_t n0, const uint8_t *p1, size_t n1,
                    const uint8_t *p2, size_t n2, const uint8_t *p3, size_t n3)
{
    nc_hash_ctx h;
    int r = nc_hash_init(&h, NC_HASH_SHA512);
    if (r == NC_OK && n0 != 0) r = nc_hash_update(&h, p0, n0);
    if (r == NC_OK && n1 != 0) r = nc_hash_update(&h, p1, n1);
    if (r == NC_OK && n2 != 0) r = nc_hash_update(&h, p2, n2);
    if (r == NC_OK && n3 != 0) r = nc_hash_update(&h, p3, n3);
    if (r == NC_OK) r = nc_hash_final(&h, out);
    nc_hash_clear(&h);
    if (r != NC_OK) {
        nc_memzero(out, 64);
        return NC_ERR;
    }
    return NC_OK;
}

/* RFC 8032 Sec. 5.1.5 / 5.1.6 step 1: h = SHA-512(seed); s = pruned h[0..31] (written to
 * scalar), prefix = h[32..63], pk = encoding of [s]B. Everything but pk is secret. */
static int ed_expand(uint8_t scalar[32], uint8_t prefix[32], uint8_t pk[32], const uint8_t seed[32])
{
    uint8_t h[64];
    ge b, a;

    if (nc_hash_sha512(h, seed, 32) != NC_OK) {
        nc_memzero(h, sizeof h);
        return NC_ERR;
    }
    h[0] &= 248;
    h[31] &= 127;
    h[31] |= 64;
    memcpy(scalar, h, 32);
    memcpy(prefix, h + 32, 32);
    ge_base(&b);
    ge_scalarmult(&a, scalar, &b);
    ge_tobytes(pk, &a);
    nc_memzero(h, sizeof h);
    nc_memzero(&a, sizeof a);
    return NC_OK;
}

/* RFC 8032 Sec. 5.1.6 with a prepared dom2 string (domlen 0: pure Ed25519) and PH(M) = m. */
static int ed_sign_core(uint8_t sig[64], const uint8_t *m, size_t mlen, const uint8_t sk[32],
                        const uint8_t *dom, size_t domlen)
{
    uint8_t scalar[32], prefix[32], pk[32], hash[64], rb[32], renc[32], sbytes[32];
    uint32_t r[8], k[8];
    ge b, rp;
    int ret = NC_ERR;

    if (ed_expand(scalar, prefix, pk, sk) != NC_OK) {
        goto done;
    }
    /* r = SHA-512(dom2 || prefix || PH(M)) mod L */
    if (ed_hash4(hash, dom, domlen, prefix, 32, m, mlen, NULL, 0) != NC_OK) {
        goto done;
    }
    sc_reduce512(r, hash);
    sc_tobytes(rb, r);
    /* R = [r]B */
    ge_base(&b);
    ge_scalarmult(&rp, rb, &b);
    ge_tobytes(renc, &rp);
    /* k = SHA-512(dom2 || R || A || PH(M)) mod L */
    if (ed_hash4(hash, dom, domlen, renc, 32, pk, 32, m, mlen) != NC_OK) {
        goto done;
    }
    sc_reduce512(k, hash);
    /* S = (r + k*s) mod L */
    sc_muladd(sbytes, k, scalar, r);
    memcpy(sig, renc, 32);              /* the message is not read after this point */
    memcpy(sig + 32, sbytes, 32);
    ret = NC_OK;
done:
    nc_memzero(scalar, sizeof scalar);
    nc_memzero(prefix, sizeof prefix);
    nc_memzero(hash, sizeof hash);
    nc_memzero(rb, sizeof rb);
    nc_memzero(r, sizeof r);
    nc_memzero(k, sizeof k);
    nc_memzero(&rp, sizeof rp);
    nc_memzero(sbytes, sizeof sbytes);
    return ret;
}

/* RFC 8032 Sec. 5.1.7 under the rules of nc_ed25519.h. Public data, variable time. */
static int ed_verify_core(const uint8_t sig[64], const uint8_t *m, size_t mlen, const uint8_t pk[32],
                          const uint8_t *dom, size_t domlen)
{
    uint8_t hash[64], kb[32], check[32];
    uint32_t k[8];
    ge a, rpt, b, sb, ka;
    ge_tmp tmp;
    fe d2;

    if (!sc_is_canonical(sig + 32)) {
        return NC_ERR;                                  /* rule 2: S >= L */
    }
    if (ge_frombytes_strict(&a, pk) != 0 || ge_is_small_order(&a)) {
        return NC_ERR;                                  /* rules 3 and 4 */
    }
    if (ge_frombytes_strict(&rpt, sig) != 0 || ge_is_small_order(&rpt)) {
        return NC_ERR;                                  /* rule 5 */
    }
    if (ed_hash4(hash, dom, domlen, sig, 32, pk, 32, m, mlen) != NC_OK) {
        return NC_ERR;
    }
    sc_reduce512(k, hash);
    sc_tobytes(kb, k);
    /* rule 6: [S]B - [k]A must encode to the bytes of R */
    fe_frombytes(d2, ED_D2);
    ge_base(&b);
    ge_scalarmult(&sb, sig + 32, &b);
    ge_neg(&a, &a);
    ge_scalarmult(&ka, kb, &a);
    ge_add(&sb, &sb, &ka, d2, &tmp);
    ge_tobytes(check, &sb);
    return memcmp(check, sig, 32) == 0 ? NC_OK : NC_ERR;
}

/* ---- API ---- */

int nc_ed25519_public_from_private(uint8_t pk[NC_ED25519_PUBLICKEYBYTES],
                                   const uint8_t sk[NC_ED25519_SECRETKEYBYTES])
{
    uint8_t scalar[32], prefix[32], out[32];
    int r;
    if (pk == NULL || sk == NULL) {
        return NC_ERR;
    }
    r = ed_expand(scalar, prefix, out, sk);
    if (r == NC_OK) {
        memcpy(pk, out, 32);
    } else {
        nc_memzero(pk, NC_ED25519_PUBLICKEYBYTES);
    }
    nc_memzero(scalar, sizeof scalar);
    nc_memzero(prefix, sizeof prefix);
    return r;
}

int nc_ed25519_keypair_derand(uint8_t pk[NC_ED25519_PUBLICKEYBYTES],
                              uint8_t sk[NC_ED25519_SECRETKEYBYTES],
                              const uint8_t seed[NC_ED25519_SEEDBYTES])
{
    if (pk == NULL || sk == NULL || seed == NULL || pk == sk || pk == seed) {
        return NC_ERR;
    }
    if (sk != seed) {
        memmove(sk, seed, NC_ED25519_SECRETKEYBYTES);
    }
    if (nc_ed25519_public_from_private(pk, sk) != NC_OK) {
        nc_memzero(sk, NC_ED25519_SECRETKEYBYTES);
        nc_memzero(pk, NC_ED25519_PUBLICKEYBYTES);
        return NC_ERR;
    }
    return NC_OK;
}

int nc_ed25519_keypair(uint8_t pk[NC_ED25519_PUBLICKEYBYTES], uint8_t sk[NC_ED25519_SECRETKEYBYTES])
{
    if (pk == NULL || sk == NULL || pk == sk) {
        return NC_ERR;
    }
    if (nc_randombytes(sk, NC_ED25519_SECRETKEYBYTES) != NC_OK) {
        nc_memzero(sk, NC_ED25519_SECRETKEYBYTES);
        nc_memzero(pk, NC_ED25519_PUBLICKEYBYTES);
        return NC_ERR;
    }
    return nc_ed25519_keypair_derand(pk, sk, sk);
}

/* phflag: -1 pure Ed25519 (no dom2), 0 Ed25519ctx, 1 Ed25519ph. */
static int ed_sign_api(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen,
                       const uint8_t *ctx, size_t ctxlen, const uint8_t *sk, int phflag)
{
    uint8_t dom[ED_DOM2_MAX], ph[64], out[64];
    size_t domlen = 0;
    int r = NC_ERR;

    if (siglen != NULL) {
        *siglen = 0;
    }
    if (sig == NULL) {
        return NC_ERR;
    }
    if (sk == NULL || (m == NULL && mlen != 0) || (ctx == NULL && ctxlen != 0) ||
        ctxlen > NC_ED25519_CTX_MAXBYTES || (phflag == 0 && ctxlen == 0)) {
        nc_memzero(sig, NC_ED25519_BYTES);
        return NC_ERR;
    }
    if (phflag >= 0) {
        domlen = ed_dom2(dom, phflag, ctx, ctxlen);
    }
    if (phflag == 1) {
        r = nc_hash_sha512(ph, m, mlen);
        if (r == NC_OK) {
            r = ed_sign_core(out, ph, sizeof ph, sk, dom, domlen);
        }
    } else {
        r = ed_sign_core(out, m, mlen, sk, dom, domlen);
    }
    if (r == NC_OK) {
        memcpy(sig, out, NC_ED25519_BYTES);
        if (siglen != NULL) {
            *siglen = NC_ED25519_BYTES;
        }
    } else {
        nc_memzero(sig, NC_ED25519_BYTES);
        r = NC_ERR;
    }
    nc_memzero(out, sizeof out);
    nc_memzero(ph, sizeof ph);
    return r;
}

static int ed_verify_api(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen,
                         const uint8_t *ctx, size_t ctxlen, const uint8_t *pk, int phflag)
{
    uint8_t dom[ED_DOM2_MAX], ph[64];
    size_t domlen = 0;

    if (sig == NULL || pk == NULL || siglen != NC_ED25519_BYTES || (m == NULL && mlen != 0) ||
        (ctx == NULL && ctxlen != 0) || ctxlen > NC_ED25519_CTX_MAXBYTES ||
        (phflag == 0 && ctxlen == 0)) {
        return NC_ERR;
    }
    if (phflag >= 0) {
        domlen = ed_dom2(dom, phflag, ctx, ctxlen);
    }
    if (phflag == 1) {
        if (nc_hash_sha512(ph, m, mlen) != NC_OK) {
            return NC_ERR;
        }
        return ed_verify_core(sig, ph, sizeof ph, pk, dom, domlen);
    }
    return ed_verify_core(sig, m, mlen, pk, dom, domlen);
}

int nc_ed25519_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk)
{
    return ed_sign_api(sig, siglen, m, mlen, NULL, 0, sk, -1);
}

int nc_ed25519_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen,
                      const uint8_t *pk)
{
    return ed_verify_api(sig, siglen, m, mlen, NULL, 0, pk, -1);
}

int nc_ed25519_sign_ctx(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen,
                        const uint8_t *ctx, size_t ctxlen, const uint8_t *sk)
{
    return ed_sign_api(sig, siglen, m, mlen, ctx, ctxlen, sk, 0);
}

int nc_ed25519_verify_ctx(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen,
                          const uint8_t *ctx, size_t ctxlen, const uint8_t *pk)
{
    return ed_verify_api(sig, siglen, m, mlen, ctx, ctxlen, pk, 0);
}

int nc_ed25519_sign_ph(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen,
                       const uint8_t *ctx, size_t ctxlen, const uint8_t *sk)
{
    return ed_sign_api(sig, siglen, m, mlen, ctx, ctxlen, sk, 1);
}

int nc_ed25519_verify_ph(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen,
                         const uint8_t *ctx, size_t ctxlen, const uint8_t *pk)
{
    return ed_verify_api(sig, siglen, m, mlen, ctx, ctxlen, pk, 1);
}
