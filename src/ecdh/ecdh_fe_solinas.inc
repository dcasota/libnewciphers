/* libnewciphers - ECDH: field layer over the fiat-crypto unsaturated Solinas field of P-521
 * (p = 2^521 - 1; 9 limbs of 58/57 bits, or 19 limbs of 28/27 bits). Included by
 * nc_ecdh_p521.c after the fiat file and after FIAT(name), ec_limb, EC_NLIMBS, EC_FLEN.
 *
 * A field element `fe` always satisfies the "tight" bounds of the fiat code: additions and
 * subtractions are followed by a carry, so every value handed to carry_mul / carry_square /
 * to_bytes is tight (those functions would also accept the wider "loose" bounds). The
 * representation is not unique; fe_to_be reduces completely. Every fiat function computes
 * into locals before it stores its result, so an output may be the same array as an input. */

typedef ec_limb fe[EC_NLIMBS];

static void fe_mul(fe r, const fe a, const fe b) { FIAT(carry_mul)(r, a, b); }
static void fe_sqr(fe r, const fe a) { FIAT(carry_square)(r, a); }
static void fe_add(fe r, const fe a, const fe b)
{
    fe t;
    FIAT(add)(t, a, b);
    FIAT(carry)(r, t);
    nc_memzero(t, sizeof t);
}
static void fe_sub(fe r, const fe a, const fe b)
{
    fe t;
    FIAT(sub)(t, a, b);
    FIAT(carry)(r, t);
    nc_memzero(t, sizeof t);
}

/* big-endian bytes -> field element. The caller guarantees a value < p, hence < 2^521 (the
 * input bound of the fiat function: first big-endian byte <= 1). */
static void fe_from_be(fe r, const uint8_t in[EC_FLEN])
{
    uint8_t le[EC_FLEN];
    size_t i;
    for (i = 0; i < EC_FLEN; i++) le[i] = in[EC_FLEN - 1 - i];
    FIAT(from_bytes)(r, le);
    nc_memzero(le, sizeof le);
}

static void fe_set_one(fe r)
{
    size_t i;
    r[0] = 1;
    for (i = 1; i < EC_NLIMBS; i++) r[i] = 0;
}

/* field element -> canonical big-endian bytes (constant time) */
static void fe_to_be(uint8_t out[EC_FLEN], const fe a)
{
    uint8_t le[EC_FLEN];
    size_t i;
    FIAT(to_bytes)(le, a);
    for (i = 0; i < EC_FLEN; i++) out[i] = le[EC_FLEN - 1 - i];
    nc_memzero(le, sizeof le);
}
