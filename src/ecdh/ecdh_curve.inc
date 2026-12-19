/* libnewciphers - ECDH on a prime-order Weierstrass curve y^2 = x^3 - 3x + b (cofactor 1).
 *
 * Template: included once per curve by nc_ecdh_p256.c, nc_ecdh_p384.c, nc_ecdh_p521.c after
 *   - the field layer (ecdh_fe_mont.inc or ecdh_fe_solinas.inc): type fe, fe_mul, fe_sqr,
 *     fe_add, fe_sub, fe_set_one, fe_from_be, fe_to_be
 *   - EC_FN(name)      the exported name nc_ecdh_<curve>_##name
 *   - EC_FLEN          bytes of a field element = of a scalar = of a shared secret
 *   - EC_TOPMASK       mask of the first byte of a key-generation candidate
 *   - EC_P, EC_B, EC_GX, EC_GY, EC_N   domain parameters, EC_FLEN big-endian bytes each
 *
 * What is secret: the private scalar, every point computed from it, the shared secret.
 * What is public: the peer's public key, the domain parameters, the own public key.
 *
 * Constant time (see README.md):
 *   - the scalar multiplication always runs 2 * EC_FLEN windows of 4 doublings and 1 addition;
 *   - additions and doublings use the COMPLETE formulas of Renes, Costello, Batina, "Complete
 *     addition formulas for prime order elliptic curves" (EUROCRYPT 2016), Algorithm 4 (addition)
 *     and Algorithm 6 (doubling) for a = -3: they have no exceptional case, so P + P, P + (-P)
 *     and the point at infinity need no branch;
 *   - the table entry is selected by scanning all 16 entries under a mask (no secret index);
 *   - the inversion is a^(p-2) with the public exponent p - 2 (same sequence for every input);
 *   - the conversion to bytes is the constant-time full reduction of the fiat code.
 * The only values derived from secrets that are branched on are three verdict bits, each marked
 * with NC_CT_DECLASSIFY and explained where it is computed. */

typedef struct {
    fe X, Y, Z; /* homogeneous projective coordinates (x = X/Z, y = Y/Z); infinity = (0 : 1 : 0) */
} ec_point;

/* ---- byte-string helpers (constant time; big-endian numbers of EC_FLEN bytes) ---------------- */

/* 1 if a < b, else 0 */
static uint32_t ec_bytes_lt(const uint8_t a[EC_FLEN], const uint8_t b[EC_FLEN])
{
    uint32_t borrow = 0;
    size_t i;
    for (i = EC_FLEN; i-- > 0;) borrow = (((uint32_t)a[i] - (uint32_t)b[i] - borrow) >> 31) & 1u;
    return borrow;
}

/* 1 if a != 0, else 0 */
static uint32_t ec_bytes_nonzero(const uint8_t a[EC_FLEN])
{
    uint32_t acc = 0;
    size_t i;
    for (i = 0; i < EC_FLEN; i++) acc |= a[i];
    return ((acc | (0u - acc)) >> 31) & 1u;
}

/* 1 if the scalar is a valid private key (1 <= d <= n - 1), else 0 */
static uint32_t ec_scalar_valid(const uint8_t d[EC_FLEN])
{
    return ec_bytes_nonzero(d) & ec_bytes_lt(d, EC_N);
}

/* ---- group law ------------------------------------------------------------------------------- */

static void ec_set_infinity(ec_point *r)
{
    memset(r, 0, sizeof *r);
    fe_set_one(r->Y);
}

/* r = p + q for ANY two points of the curve. RCB 2016, Algorithm 4. r may be p or q. */
static void ec_add(ec_point *r, const ec_point *p, const ec_point *q, const fe b)
{
    struct { fe t0, t1, t2, t3, t4, X3, Y3, Z3; } s;
    fe_mul(s.t0, p->X, q->X);      /*  1 */
    fe_mul(s.t1, p->Y, q->Y);      /*  2 */
    fe_mul(s.t2, p->Z, q->Z);      /*  3 */
    fe_add(s.t3, p->X, p->Y);      /*  4 */
    fe_add(s.t4, q->X, q->Y);      /*  5 */
    fe_mul(s.t3, s.t3, s.t4);      /*  6 */
    fe_add(s.t4, s.t0, s.t1);      /*  7 */
    fe_sub(s.t3, s.t3, s.t4);      /*  8 */
    fe_add(s.t4, p->Y, p->Z);      /*  9 */
    fe_add(s.X3, q->Y, q->Z);      /* 10 */
    fe_mul(s.t4, s.t4, s.X3);      /* 11 */
    fe_add(s.X3, s.t1, s.t2);      /* 12 */
    fe_sub(s.t4, s.t4, s.X3);      /* 13 */
    fe_add(s.X3, p->X, p->Z);      /* 14 */
    fe_add(s.Y3, q->X, q->Z);      /* 15 */
    fe_mul(s.X3, s.X3, s.Y3);      /* 16 */
    fe_add(s.Y3, s.t0, s.t2);      /* 17 */
    fe_sub(s.Y3, s.X3, s.Y3);      /* 18 */
    fe_mul(s.Z3, b, s.t2);         /* 19 */
    fe_sub(s.X3, s.Y3, s.Z3);      /* 20 */
    fe_add(s.Z3, s.X3, s.X3);      /* 21 */
    fe_add(s.X3, s.X3, s.Z3);      /* 22 */
    fe_sub(s.Z3, s.t1, s.X3);      /* 23 */
    fe_add(s.X3, s.t1, s.X3);      /* 24 */
    fe_mul(s.Y3, b, s.Y3);         /* 25 */
    fe_add(s.t1, s.t2, s.t2);      /* 26 */
    fe_add(s.t2, s.t1, s.t2);      /* 27 */
    fe_sub(s.Y3, s.Y3, s.t2);      /* 28 */
    fe_sub(s.Y3, s.Y3, s.t0);      /* 29 */
    fe_add(s.t1, s.Y3, s.Y3);      /* 30 */
    fe_add(s.Y3, s.t1, s.Y3);      /* 31 */
    fe_add(s.t1, s.t0, s.t0);      /* 32 */
    fe_add(s.t0, s.t1, s.t0);      /* 33 */
    fe_sub(s.t0, s.t0, s.t2);      /* 34 */
    fe_mul(s.t1, s.t4, s.Y3);      /* 35 */
    fe_mul(s.t2, s.t0, s.Y3);      /* 36 */
    fe_mul(s.Y3, s.X3, s.Z3);      /* 37 */
    fe_add(s.Y3, s.Y3, s.t2);      /* 38 */
    fe_mul(s.X3, s.t3, s.X3);      /* 39 */
    fe_sub(s.X3, s.X3, s.t1);      /* 40 */
    fe_mul(s.Z3, s.t4, s.Z3);      /* 41 */
    fe_mul(s.t1, s.t3, s.t0);      /* 42 */
    fe_add(s.Z3, s.Z3, s.t1);      /* 43 */
    memcpy(r->X, s.X3, sizeof(fe));
    memcpy(r->Y, s.Y3, sizeof(fe));
    memcpy(r->Z, s.Z3, sizeof(fe));
    nc_memzero(&s, sizeof s);
}

/* r = 2p for ANY point of the curve. RCB 2016, Algorithm 6. r may be p. */
static void ec_double(ec_point *r, const ec_point *p, const fe b)
{
    struct { fe t0, t1, t2, t3, X3, Y3, Z3; } s;
    fe_sqr(s.t0, p->X);            /*  1 */
    fe_sqr(s.t1, p->Y);            /*  2 */
    fe_sqr(s.t2, p->Z);            /*  3 */
    fe_mul(s.t3, p->X, p->Y);      /*  4 */
    fe_add(s.t3, s.t3, s.t3);      /*  5 */
    fe_mul(s.Z3, p->X, p->Z);      /*  6 */
    fe_add(s.Z3, s.Z3, s.Z3);      /*  7 */
    fe_mul(s.Y3, b, s.t2);         /*  8 */
    fe_sub(s.Y3, s.Y3, s.Z3);      /*  9 */
    fe_add(s.X3, s.Y3, s.Y3);      /* 10 */
    fe_add(s.Y3, s.X3, s.Y3);      /* 11 */
    fe_sub(s.X3, s.t1, s.Y3);      /* 12 */
    fe_add(s.Y3, s.t1, s.Y3);      /* 13 */
    fe_mul(s.Y3, s.X3, s.Y3);      /* 14 */
    fe_mul(s.X3, s.X3, s.t3);      /* 15 */
    fe_add(s.t3, s.t2, s.t2);      /* 16 */
    fe_add(s.t2, s.t2, s.t3);      /* 17 */
    fe_mul(s.Z3, b, s.Z3);         /* 18 */
    fe_sub(s.Z3, s.Z3, s.t2);      /* 19 */
    fe_sub(s.Z3, s.Z3, s.t0);      /* 20 */
    fe_add(s.t3, s.Z3, s.Z3);      /* 21 */
    fe_add(s.Z3, s.Z3, s.t3);      /* 22 */
    fe_add(s.t3, s.t0, s.t0);      /* 23 */
    fe_add(s.t0, s.t3, s.t0);      /* 24 */
    fe_sub(s.t0, s.t0, s.t2);      /* 25 */
    fe_mul(s.t0, s.t0, s.Z3);      /* 26 */
    fe_add(s.Y3, s.Y3, s.t0);      /* 27 */
    fe_mul(s.t0, p->Y, p->Z);      /* 28 */
    fe_add(s.t0, s.t0, s.t0);      /* 29 */
    fe_mul(s.Z3, s.t0, s.Z3);      /* 30 */
    fe_sub(s.X3, s.X3, s.Z3);      /* 31 */
    fe_mul(s.Z3, s.t0, s.t1);      /* 32 */
    fe_add(s.Z3, s.Z3, s.Z3);      /* 33 */
    fe_add(s.Z3, s.Z3, s.Z3);      /* 34 */
    memcpy(r->X, s.X3, sizeof(fe));
    memcpy(r->Y, s.Y3, sizeof(fe));
    memcpy(r->Z, s.Z3, sizeof(fe));
    nc_memzero(&s, sizeof s);
}

/* r = table[index], index in 0..15 secret: every entry is read, the wanted one is kept by a
 * mask. The barrier keeps the compiler from turning the mask back into a branch or a load from
 * a secret address. */
static void ec_table_select(ec_point *r, const ec_point table[16], uint32_t index)
{
    const size_t nlimbs = sizeof(ec_point) / sizeof(ec_limb);
    ec_limb *out = (ec_limb *)(void *)r;
    uint32_t j;
    size_t i;
    memset(r, 0, sizeof *r);
    for (j = 0; j < 16; j++) {
        const ec_limb *in = (const ec_limb *)(const void *)&table[j];
        uint32_t diff = j ^ index;                 /* 0 only for the wanted entry */
        ec_limb mask = (ec_limb)((diff - 1u) >> 31); /* 1 if diff == 0 (diff < 16), else 0 */
        mask = (ec_limb)0 - mask;
        NC_ECDH_CT_OPAQUE(mask);
        for (i = 0; i < nlimbs; i++) out[i] |= in[i] & mask;
    }
}

/* r = k * base. k: EC_FLEN big-endian bytes, secret, ANY value (the callers pass 1..n-1).
 * base: a point of the curve. Fixed 4-bit windows, most significant first: the windows are the
 * hex digits of k, so no recoding is needed. The complete formulas make the leading zero
 * windows (r = infinity) and the table entry 0 (infinity) ordinary cases. */
static void ec_scalar_mult(ec_point *r, const uint8_t k[EC_FLEN], const ec_point *base, const fe b)
{
    ec_point table[16], sel, acc;
    size_t i;
    ec_set_infinity(&table[0]);
    table[1] = *base;
    for (i = 2; i < 16; i += 2) {
        ec_double(&table[i], &table[i / 2], b);
        ec_add(&table[i + 1], &table[i], base, b);
    }
    ec_set_infinity(&acc);
    for (i = 0; i < 2 * EC_FLEN; i++) {
        uint32_t nibble = ((uint32_t)k[i / 2] >> (4u * (1u - (uint32_t)(i & 1)))) & 15u;
        ec_double(&acc, &acc, b);
        ec_double(&acc, &acc, b);
        ec_double(&acc, &acc, b);
        ec_double(&acc, &acc, b);
        ec_table_select(&sel, table, nibble);
        ec_add(&acc, &acc, &sel, b);
    }
    *r = acc;
    nc_memzero(table, sizeof table);
    nc_memzero(&sel, sizeof sel);
    nc_memzero(&acc, sizeof acc);
}

/* r = a^(p-2) = 1/a (0 for a = 0). Square-and-multiply over the bits of the PUBLIC exponent
 * p - 2: the sequence of operations is the same for every a. */
static void fe_invert(fe r, const fe a)
{
    uint8_t e[EC_FLEN];
    fe acc;
    size_t i;
    int bit;
    memcpy(e, EC_P, EC_FLEN);
    e[EC_FLEN - 1] = (uint8_t)(e[EC_FLEN - 1] - 2); /* the last byte of p is 0xff on all three curves */
    fe_set_one(acc);
    for (i = 0; i < EC_FLEN; i++) {
        for (bit = 7; bit >= 0; bit--) {
            fe_sqr(acc, acc);
            if ((e[i] >> bit) & 1) fe_mul(acc, acc, a); /* public exponent bit */
        }
    }
    memcpy(r, acc, sizeof(fe));
    nc_memzero(acc, sizeof acc);
}

/* Affine coordinates of p as big-endian bytes (y may be NULL). Returns 1 if p is a finite point,
 * 0 if it is the point at infinity (x and y are then zero bytes). Constant time; the returned
 * flag is derived from secret data and is still secret here. */
static uint32_t ec_to_affine(uint8_t x[EC_FLEN], uint8_t y[EC_FLEN], const ec_point *p)
{
    fe zi, t;
    uint8_t zb[EC_FLEN];
    uint32_t finite;
    fe_to_be(zb, p->Z);
    finite = ec_bytes_nonzero(zb);
    fe_invert(zi, p->Z);
    fe_mul(t, p->X, zi);
    fe_to_be(x, t);
    if (y != NULL) {
        fe_mul(t, p->Y, zi);
        fe_to_be(y, t);
    }
    nc_memzero(zi, sizeof zi);
    nc_memzero(t, sizeof t);
    nc_memzero(zb, sizeof zb);
    return finite;
}

/* ---- public keys (public data: this part may take data-dependent time) ---------------------- */

/* Full public-key validation, SP 800-56A Rev. 3 Sec. 5.6.2.3.3, of 0x04 || X || Y:
 *   1. Q is not the point at infinity: infinity has no uncompressed encoding (SEC 1 encodes it
 *      as the single byte 0x00), and (X, Y) with Y^2 = X^3 - 3X + b is always a finite point;
 *   2. X and Y are integers in [0, p - 1];
 *   3. Y^2 = X^3 - 3X + b (mod p);
 *   4. n * Q = infinity: holds for EVERY point that passed step 3, because the group of the
 *      curve has prime order n (cofactor h = 1); it is therefore not computed.
 * Returns 0 and the point (Z = 1) if the key is valid, -1 otherwise. */
static int ec_decode_public(ec_point *q, const fe b, const uint8_t *pk)
{
    fe lhs, rhs, t;
    uint8_t lb[EC_FLEN], rb[EC_FLEN];
    int ok;
    if (pk[0] != 0x04) return -1;
    if (!ec_bytes_lt(pk + 1, EC_P) || !ec_bytes_lt(pk + 1 + EC_FLEN, EC_P)) return -1;
    fe_from_be(q->X, pk + 1);
    fe_from_be(q->Y, pk + 1 + EC_FLEN);
    fe_set_one(q->Z);
    fe_sqr(lhs, q->Y);          /* y^2 */
    fe_sqr(rhs, q->X);
    fe_mul(rhs, rhs, q->X);     /* x^3 */
    fe_add(t, q->X, q->X);
    fe_add(t, t, q->X);
    fe_sub(rhs, rhs, t);        /* x^3 - 3x */
    fe_add(rhs, rhs, b);        /* x^3 - 3x + b */
    fe_to_be(lb, lhs);
    fe_to_be(rb, rhs);
    ok = memcmp(lb, rb, EC_FLEN) == 0;
    return ok ? 0 : -1;
}

/* pk = 0x04 || X || Y of d * G; d must already be known to be in [1, n-1].
 * Returns 0, or -1 if the result is not a finite point (cannot happen for such a d). */
static int ec_base_mult(uint8_t *pk, const uint8_t d[EC_FLEN])
{
    ec_point g, r;
    fe b;
    uint8_t out[1 + 2 * EC_FLEN];
    uint32_t finite;
    fe_from_be(b, EC_B);
    fe_from_be(g.X, EC_GX);
    fe_from_be(g.Y, EC_GY);
    fe_set_one(g.Z);
    ec_scalar_mult(&r, d, &g, b);
    out[0] = 0x04;
    finite = ec_to_affine(out + 1, out + 1 + EC_FLEN, &r);
    /* Declassification: the public key d * G is the public output of this function. */
    NC_CT_DECLASSIFY(out, sizeof out);
    /* Declassification: "d * G is the point at infinity". For d in [1, n-1] (checked by the
     * callers) and G of prime order n this is never the case, so the flag is the constant 1 for
     * every valid key and reveals nothing; it is kept as a defence against a fault or a bug. */
    NC_CT_DECLASSIFY(&finite, sizeof finite);
    nc_memzero(&r, sizeof r);
    if (!finite) {
        nc_memzero(out, sizeof out);
        return -1;
    }
    memcpy(pk, out, sizeof out);
    return 0;
}

/* ---- API ------------------------------------------------------------------------------------- */

int EC_FN(validate_public)(const uint8_t pk[1 + 2 * EC_FLEN])
{
    ec_point q;
    fe b;
    if (pk == NULL) return NC_ERR;
    fe_from_be(b, EC_B);
    return ec_decode_public(&q, b, pk) == 0 ? NC_OK : NC_ERR;
}

int EC_FN(public_from_private)(uint8_t pk[1 + 2 * EC_FLEN], const uint8_t sk[EC_FLEN])
{
    uint8_t d[EC_FLEN];
    uint32_t valid;
    int rc;
    if (pk == NULL) return NC_ERR;
    if (sk == NULL) {
        nc_memzero(pk, 1 + 2 * EC_FLEN);
        return NC_ERR;
    }
    memcpy(d, sk, EC_FLEN); /* pk may overlap sk */
    valid = ec_scalar_valid(d);
    /* Declassification: "the private key is in [1, n-1]". The comparison itself is constant
     * time. Every key made by keypair() gives 1; a 0 says only that the caller passed a value
     * that is not a private key (0 or >= n), and the function then stops with an error. */
    NC_CT_DECLASSIFY(&valid, sizeof valid);
    rc = valid ? ec_base_mult(pk, d) : -1;
    nc_memzero(d, sizeof d);
    if (rc != 0) {
        nc_memzero(pk, 1 + 2 * EC_FLEN);
        return NC_ERR;
    }
    return NC_OK;
}

int EC_FN(keypair)(uint8_t pk[1 + 2 * EC_FLEN], uint8_t sk[EC_FLEN])
{
    uint8_t c[EC_FLEN], nm1[EC_FLEN];
    uint32_t accept, carry;
    int tries, rc = -1;
    size_t i;
    if (pk == NULL || sk == NULL) {
        if (pk != NULL) nc_memzero(pk, 1 + 2 * EC_FLEN);
        if (sk != NULL) nc_memzero(sk, EC_FLEN);
        return NC_ERR;
    }
    memcpy(nm1, EC_N, EC_FLEN);
    nm1[EC_FLEN - 1] = (uint8_t)(nm1[EC_FLEN - 1] - 1); /* n - 1 (n is odd) */
    /* FIPS 186-5 A.2.2 with A.4.2 (rejection sampling / discard method) and SP 800-56A Rev. 3
     * Sec. 5.6.1.2.2 (testing candidates): c = a string of len(n) random bits; if c > n - 2 the
     * candidate is discarded (SP 800-56A: draw again); d = c + 1. */
    for (tries = 0; tries < NC_ECDH_KEYPAIR_MAX_TRIES; tries++) {
        if (nc_randombytes(c, EC_FLEN) != NC_OK) break;
        c[0] &= EC_TOPMASK;
        accept = ec_bytes_lt(c, nm1); /* c <= n - 2 */
        /* Declassification: the rejection flag of the candidate. The comparison is constant
         * time. A rejected candidate is discarded and wiped, so "c > n - 2" describes a value
         * that is never used; for the accepted candidate the flag says "c <= n - 2", which
         * holds for every private key and is public knowledge. The candidates are independent,
         * so the number of rejections says nothing about the accepted one. */
        NC_CT_DECLASSIFY(&accept, sizeof accept);
        if (!accept) continue;
        carry = 1; /* d = c + 1 <= n - 1: no overflow */
        for (i = EC_FLEN; i-- > 0;) {
            carry += c[i];
            c[i] = (uint8_t)carry;
            carry >>= 8;
        }
        rc = ec_base_mult(pk, c);
        break;
    }
    if (rc == 0) {
        memcpy(sk, c, EC_FLEN);
    } else {
        nc_memzero(pk, 1 + 2 * EC_FLEN);
        nc_memzero(sk, EC_FLEN);
    }
    nc_memzero(c, sizeof c);
    return rc == 0 ? NC_OK : NC_ERR;
}

int EC_FN(shared_secret)(uint8_t ss[EC_FLEN], const uint8_t sk[EC_FLEN], const uint8_t peer_pk[1 + 2 * EC_FLEN])
{
    ec_point q, r;
    fe b;
    uint8_t d[EC_FLEN], x[EC_FLEN];
    uint32_t valid, finite;
    if (ss == NULL) return NC_ERR;
    if (sk == NULL || peer_pk == NULL) {
        nc_memzero(ss, EC_FLEN);
        return NC_ERR;
    }
    fe_from_be(b, EC_B);
    /* 1. full validation of the peer key (public data) - before the private key is touched */
    if (ec_decode_public(&q, b, peer_pk) != 0) {
        nc_memzero(ss, EC_FLEN);
        return NC_ERR;
    }
    /* 2. the private key must be in [1, n-1] */
    memcpy(d, sk, EC_FLEN); /* ss may overlap sk */
    valid = ec_scalar_valid(d);
    /* Declassification: "the private key is in [1, n-1]" - see public_from_private. */
    NC_CT_DECLASSIFY(&valid, sizeof valid);
    if (!valid) {
        nc_memzero(d, sizeof d);
        nc_memzero(ss, EC_FLEN);
        return NC_ERR;
    }
    /* 3. P = d * Q; z = x-coordinate of P (SP 800-56A Rev. 3 Sec. 5.7.1.2 with h = 1) */
    ec_scalar_mult(&r, d, &q, b);
    finite = ec_to_affine(x, NULL, &r);
    /* Declassification: "P is the point at infinity" (the error case of Sec. 5.7.1.2 step 2).
     * Q passed the validation, so it has prime order n, and 0 < d < n: d * Q is never the point
     * at infinity. The flag is therefore the constant 1 for all valid inputs and reveals
     * nothing; it is kept as a defence against a fault or a bug. */
    NC_CT_DECLASSIFY(&finite, sizeof finite);
    nc_memzero(&r, sizeof r);
    nc_memzero(d, sizeof d);
    if (!finite) {
        nc_memzero(x, sizeof x);
        nc_memzero(ss, EC_FLEN);
        return NC_ERR;
    }
    memcpy(ss, x, EC_FLEN);
    nc_memzero(x, sizeof x);
    return NC_OK;
}
