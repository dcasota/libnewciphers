/* libnewciphers - ECDH: field layer over a fiat-crypto word-by-word Montgomery field
 * (P-256, P-384). Included by nc_ecdh_p256.c / nc_ecdh_p384.c after the fiat file and after
 *   FIAT(name)   fiat_p256_##name / fiat_p384_##name
 *   ec_limb, EC_NLIMBS, EC_FLEN
 * A field element `fe` is always in the Montgomery domain, fully reduced (the fiat contract:
 * every function expects and returns values < p in the unique saturated representation).
 * Every fiat function computes into locals before it stores its result, so an output may be
 * the same array as an input. */

typedef ec_limb fe[EC_NLIMBS];

static void fe_mul(fe r, const fe a, const fe b) { FIAT(mul)(r, a, b); }
static void fe_sqr(fe r, const fe a) { FIAT(square)(r, a); }
static void fe_add(fe r, const fe a, const fe b) { FIAT(add)(r, a, b); }
static void fe_sub(fe r, const fe a, const fe b) { FIAT(sub)(r, a, b); }
static void fe_set_one(fe r) { FIAT(set_one)(r); }

/* big-endian bytes -> field element. The caller guarantees a value < p (checked on the bytes
 * for a peer key; constants otherwise). */
static void fe_from_be(fe r, const uint8_t in[EC_FLEN])
{
    uint8_t le[EC_FLEN];
    fe t;
    size_t i;
    for (i = 0; i < EC_FLEN; i++) le[i] = in[EC_FLEN - 1 - i];
    FIAT(from_bytes)(t, le);
    FIAT(to_montgomery)(r, t);
    nc_memzero(le, sizeof le);
    nc_memzero(t, sizeof t);
}

/* field element -> canonical big-endian bytes (constant time) */
static void fe_to_be(uint8_t out[EC_FLEN], const fe a)
{
    uint8_t le[EC_FLEN];
    fe t;
    size_t i;
    FIAT(from_montgomery)(t, a);
    FIAT(to_bytes)(le, t);
    for (i = 0; i < EC_FLEN; i++) out[i] = le[EC_FLEN - 1 - i];
    nc_memzero(le, sizeof le);
    nc_memzero(t, sizeof t);
}
