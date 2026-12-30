/* libnewciphers - SLH-DSA (FIPS 205) public wrapper around slhdsa-c.
 * slhdsa-c selects the parameter set through a const slh_param_t descriptor at run time, so one
 * set of generic helpers serves all 12 parameter sets; NC_SLHDSA_DEFINE() below emits the
 * per-set nc_slhdsa_<ps>_* entry points with the fixed sizes from include/nc_slhdsa.h. */
#include <string.h>
#include "nc_slhdsa.h"
#include "nc_ct.h"
#include "slh_dsa.h"
#include "slh_prehash.h"

#define NC_SLHDSA_MAX_N 32

/* signing modes */
#define MODE_PURE 0
#define MODE_PREHASH 1
#define MODE_INTERNAL 2

/* FIPS 205 / ACVP names of the pre-hash functions as understood by hash_slh_sign() */
static const char *ph_name(nc_slhdsa_prehash ph) {
    switch (ph) {
    case NC_SLHDSA_PH_SHA2_224: return "SHA2-224";
    case NC_SLHDSA_PH_SHA2_256: return "SHA2-256";
    case NC_SLHDSA_PH_SHA2_384: return "SHA2-384";
    case NC_SLHDSA_PH_SHA2_512: return "SHA2-512";
    case NC_SLHDSA_PH_SHA2_512_224: return "SHA2-512/224";
    case NC_SLHDSA_PH_SHA2_512_256: return "SHA2-512/256";
    case NC_SLHDSA_PH_SHA3_224: return "SHA3-224";
    case NC_SLHDSA_PH_SHA3_256: return "SHA3-256";
    case NC_SLHDSA_PH_SHA3_384: return "SHA3-384";
    case NC_SLHDSA_PH_SHA3_512: return "SHA3-512";
    case NC_SLHDSA_PH_SHAKE_128: return "SHAKE-128";
    case NC_SLHDSA_PH_SHAKE_256: return "SHAKE-256";
    default: return NULL;
    }
}

/* Classical security strength in bits of each pre-hash function against collision attacks
 * (FIPS 202, Table 4; SHAKE128 / SHAKE256 with the output lengths FIPS 205 Alg. 23 fixes, 256 and
 * 512 bits: min(d/2, 128) = 128 and min(d/2, 256) = 256). FIPS 205 Sect. 10.2: the digest "needs
 * to be generated using an approved hash function or XOF ... that provides at least 8n bits of
 * classical security strength against both collision and second preimage attacks". For these 12
 * functions the second-preimage strength of Table 4 is never below the collision strength, and the
 * collision strength is 4 times the digest length in bytes, so the rule is the same as "digest at
 * least 2n bytes" (FIPS 205 footnote 18). 0 = unknown id. */
static unsigned ph_collision_bits(nc_slhdsa_prehash ph) {
    switch (ph) {
    case NC_SLHDSA_PH_SHA2_224: return 112;
    case NC_SLHDSA_PH_SHA2_256: return 128;
    case NC_SLHDSA_PH_SHA2_384: return 192;
    case NC_SLHDSA_PH_SHA2_512: return 256;
    case NC_SLHDSA_PH_SHA2_512_224: return 112;
    case NC_SLHDSA_PH_SHA2_512_256: return 128;
    case NC_SLHDSA_PH_SHA3_224: return 112;
    case NC_SLHDSA_PH_SHA3_256: return 128;
    case NC_SLHDSA_PH_SHA3_384: return 192;
    case NC_SLHDSA_PH_SHA3_512: return 256;
    case NC_SLHDSA_PH_SHAKE_128: return 128;
    case NC_SLHDSA_PH_SHAKE_256: return 256;
    default: return 0;
    }
}

/* The pre-hash name for hash_slh_sign / hash_slh_verify, or NULL if ph is unknown or weaker than
 * the parameter set (fewer than 8n bits of collision strength). Signing and verification both
 * refuse a weak pre-hash: the verifier fails closed, so a signature over a digest an attacker
 * could collide (a 112-bit digest on any set, a 128-bit one on a category 3 / 5 set) is never
 * accepted. n and ph are public. */
static const char *ph_name_for(nc_slhdsa_prehash ph, size_t n) {
    if (ph_collision_bits(ph) < 8 * n) return NULL;
    return ph_name(ph);
}

/* Valid (pointer, length) pair: a NULL pointer is only allowed with length 0. Returns a
 * non-NULL pointer usable by upstream (which may memcpy/hash 0 bytes from it). */
static const uint8_t nc_slhdsa_empty[1] = {0};
static const uint8_t *buf_or_empty(const uint8_t *p, size_t len, int *ok) {
    if (p != NULL) return p;
    if (len != 0) *ok = 0;
    return nc_slhdsa_empty;
}

/* Sizes declared in nc_slhdsa.h must match upstream (cheap run-time guard). */
static int sizes_ok(const slh_param_t *prm, size_t n, size_t sigbytes) {
    return slh_pk_sz(prm) == 2 * n && slh_sk_sz(prm) == 4 * n && slh_sig_sz(prm) == sigbytes &&
           n <= NC_SLHDSA_MAX_N;
}

static int keypair(const slh_param_t *prm, size_t n, size_t sigbytes, uint8_t *pk, uint8_t *sk) {
    if (pk == NULL || sk == NULL || !sizes_ok(prm, n, sigbytes)) return NC_ERR;
    /* slh_keygen() draws SK.seed || SK.prf || PK.seed from nc_randombytes and zeroizes sk if
     * the RNG fails */
    if (slh_keygen(sk, pk, nc_randombytes, prm) != 0) {
        nc_memzero(pk, 2 * n);
        return NC_ERR;
    }
    return NC_OK;
}

static int keypair_internal(const slh_param_t *prm, size_t n, size_t sigbytes, uint8_t *pk,
                            uint8_t *sk, const uint8_t *sk_seed, const uint8_t *sk_prf,
                            const uint8_t *pk_seed) {
    if (pk == NULL || sk == NULL || sk_seed == NULL || sk_prf == NULL || pk_seed == NULL ||
        !sizes_ok(prm, n, sigbytes))
        return NC_ERR;
    if (slh_keygen_internal(sk, pk, sk_seed, sk_prf, pk_seed, prm) != 0) {
        nc_memzero(sk, 4 * n);   /* never leave a partial key behind */
        nc_memzero(pk, 2 * n);
        return NC_ERR;
    }
    return NC_OK;
}

/* hedged: 1 = opt_rand from nc_randombytes, 0 = deterministic (opt_rand = PK.seed).
 * addrnd (MODE_INTERNAL only): caller-supplied opt_rand or NULL. */
static int sign_any(const slh_param_t *prm, size_t n, size_t sigbytes, int mode, int hedged,
                    uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen,
                    const uint8_t *ctx, size_t ctxlen, nc_slhdsa_prehash ph, const uint8_t *sk,
                    const uint8_t *addrnd) {
    uint8_t rnd[NC_SLHDSA_MAX_N];
    const uint8_t *opt_rand = NULL;
    const char *phs = NULL;
    size_t r = 0;
    int ok = 1;

    if (siglen != NULL) *siglen = 0;
    if (sig == NULL || sk == NULL || !sizes_ok(prm, n, sigbytes) ||
        ctxlen > NC_SLHDSA_MAX_CONTEXTBYTES)
        return NC_ERR;
    m = buf_or_empty(m, mlen, &ok);
    ctx = buf_or_empty(ctx, ctxlen, &ok);
    if (mode == MODE_PREHASH) {
        phs = ph_name_for(ph, n);
        if (phs == NULL) ok = 0;   /* unknown, or too weak for this parameter set */
    }
    if (!ok) {
        nc_memzero(sig, sigbytes);
        return NC_ERR;
    }
    /* sk = SK.seed || SK.prf || PK.seed || PK.root: the last 2n bytes are the public key
     * (FIPS 205 Fig. 15/16), public by design. H_msg and the tree hashes take them as input; the
     * ctgrind checker poisons the whole sk, so mark the public half as such. SK.seed / SK.prf
     * stay secret. */
    NC_CT_DECLASSIFY(sk + 2 * n, 2 * n);
    if (mode == MODE_INTERNAL) {
        opt_rand = addrnd;
    } else if (hedged) {
        if (nc_randombytes(rnd, n) != NC_OK) {   /* propagate RNG failure */
            nc_memzero(rnd, sizeof rnd);
            nc_memzero(sig, sigbytes);
            return NC_ERR;
        }
        opt_rand = rnd;
    }
    if (mode == MODE_PURE)
        r = slh_sign(sig, m, mlen, ctx, ctxlen, sk, opt_rand, prm);
    else if (mode == MODE_PREHASH)
        r = hash_slh_sign(sig, m, mlen, ctx, ctxlen, phs, sk, opt_rand, prm);
    else
        r = slh_sign_internal(sig, m, mlen, sk, opt_rand, prm);
    nc_memzero(rnd, sizeof rnd);
    if (r != sigbytes) {
        nc_memzero(sig, sigbytes);
        return NC_ERR;
    }
    if (siglen != NULL) *siglen = sigbytes;
    return NC_OK;
}

static int verify_any(const slh_param_t *prm, size_t n, size_t sigbytes, int mode,
                      const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen,
                      const uint8_t *ctx, size_t ctxlen, nc_slhdsa_prehash ph, const uint8_t *pk) {
    const char *phs = NULL;
    int ok = 1, r;

    if (sig == NULL || pk == NULL || siglen != sigbytes || !sizes_ok(prm, n, sigbytes) ||
        ctxlen > NC_SLHDSA_MAX_CONTEXTBYTES)
        return NC_ERR;
    m = buf_or_empty(m, mlen, &ok);
    ctx = buf_or_empty(ctx, ctxlen, &ok);
    if (mode == MODE_PREHASH) {
        phs = ph_name_for(ph, n);
        if (phs == NULL) ok = 0;   /* unknown, or too weak for this parameter set */
    }
    if (!ok) return NC_ERR;
    if (mode == MODE_PURE)
        r = slh_verify(m, mlen, sig, siglen, ctx, ctxlen, pk, prm);
    else if (mode == MODE_PREHASH)
        r = hash_slh_verify(m, mlen, sig, siglen, ctx, ctxlen, phs, pk, prm);
    else
        r = slh_verify_internal(m, mlen, sig, siglen, pk, prm);
    return r == 1 ? NC_OK : NC_ERR;   /* upstream: 1 = valid, 0 = invalid */
}

#define NC_SLHDSA_DEFINE(ps, PS)                                                                    \
    int nc_slhdsa_##ps##_keypair(uint8_t *pk, uint8_t *sk) {                                        \
        return keypair(&slh_dsa_##ps, NC_SLHDSA_##PS##_N, NC_SLHDSA_##PS##_BYTES, pk, sk);         \
    }                                                                                               \
    int nc_slhdsa_##ps##_keypair_internal(uint8_t *pk, uint8_t *sk, const uint8_t *sk_seed,         \
                                          const uint8_t *sk_prf, const uint8_t *pk_seed) {          \
        return keypair_internal(&slh_dsa_##ps, NC_SLHDSA_##PS##_N, NC_SLHDSA_##PS##_BYTES, pk, sk, \
                                sk_seed, sk_prf, pk_seed);                                          \
    }                                                                                               \
    int nc_slhdsa_##ps##_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen,          \
                              const uint8_t *sk) {                                                  \
        return sign_any(&slh_dsa_##ps, NC_SLHDSA_##PS##_N, NC_SLHDSA_##PS##_BYTES, MODE_PURE, 1,   \
                        sig, siglen, m, mlen, NULL, 0, NC_SLHDSA_PH_SHA2_256, sk, NULL);            \
    }                                                                                               \
    int nc_slhdsa_##ps##_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen,   \
                                const uint8_t *pk) {                                                \
        return verify_any(&slh_dsa_##ps, NC_SLHDSA_##PS##_N, NC_SLHDSA_##PS##_BYTES, MODE_PURE,    \
                          sig, siglen, m, mlen, NULL, 0, NC_SLHDSA_PH_SHA2_256, pk);                \
    }                                                                                               \
    int nc_slhdsa_##ps##_sign_ctx(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen,      \
                                  const uint8_t *ctx, size_t ctxlen, const uint8_t *sk) {           \
        return sign_any(&slh_dsa_##ps, NC_SLHDSA_##PS##_N, NC_SLHDSA_##PS##_BYTES, MODE_PURE, 1,   \
                        sig, siglen, m, mlen, ctx, ctxlen, NC_SLHDSA_PH_SHA2_256, sk, NULL);        \
    }                                                                                               \
    int nc_slhdsa_##ps##_sign_ctx_deterministic(uint8_t *sig, size_t *siglen, const uint8_t *m,     \
                                                size_t mlen, const uint8_t *ctx, size_t ctxlen,     \
                                                const uint8_t *sk) {                                \
        return sign_any(&slh_dsa_##ps, NC_SLHDSA_##PS##_N, NC_SLHDSA_##PS##_BYTES, MODE_PURE, 0,   \
                        sig, siglen, m, mlen, ctx, ctxlen, NC_SLHDSA_PH_SHA2_256, sk, NULL);        \
    }                                                                                               \
    int nc_slhdsa_##ps##_verify_ctx(const uint8_t *sig, size_t siglen, const uint8_t *m,            \
                                    size_t mlen, const uint8_t *ctx, size_t ctxlen,                 \
                                    const uint8_t *pk) {                                            \
        return verify_any(&slh_dsa_##ps, NC_SLHDSA_##PS##_N, NC_SLHDSA_##PS##_BYTES, MODE_PURE,    \
                          sig, siglen, m, mlen, ctx, ctxlen, NC_SLHDSA_PH_SHA2_256, pk);            \
    }                                                                                               \
    int nc_slhdsa_##ps##_hash_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen,     \
                                   const uint8_t *ctx, size_t ctxlen, nc_slhdsa_prehash ph,         \
                                   const uint8_t *sk) {                                             \
        return sign_any(&slh_dsa_##ps, NC_SLHDSA_##PS##_N, NC_SLHDSA_##PS##_BYTES, MODE_PREHASH,   \
                        1, sig, siglen, m, mlen, ctx, ctxlen, ph, sk, NULL);                        \
    }                                                                                               \
    int nc_slhdsa_##ps##_hash_sign_deterministic(uint8_t *sig, size_t *siglen, const uint8_t *m,    \
                                                 size_t mlen, const uint8_t *ctx, size_t ctxlen,    \
                                                 nc_slhdsa_prehash ph, const uint8_t *sk) {         \
        return sign_any(&slh_dsa_##ps, NC_SLHDSA_##PS##_N, NC_SLHDSA_##PS##_BYTES, MODE_PREHASH,   \
                        0, sig, siglen, m, mlen, ctx, ctxlen, ph, sk, NULL);                        \
    }                                                                                               \
    int nc_slhdsa_##ps##_hash_verify(const uint8_t *sig, size_t siglen, const uint8_t *m,           \
                                     size_t mlen, const uint8_t *ctx, size_t ctxlen,                \
                                     nc_slhdsa_prehash ph, const uint8_t *pk) {                     \
        return verify_any(&slh_dsa_##ps, NC_SLHDSA_##PS##_N, NC_SLHDSA_##PS##_BYTES, MODE_PREHASH, \
                          sig, siglen, m, mlen, ctx, ctxlen, ph, pk);                               \
    }                                                                                               \
    int nc_slhdsa_##ps##_sign_internal(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, \
                                       const uint8_t *sk, const uint8_t *addrnd) {                  \
        return sign_any(&slh_dsa_##ps, NC_SLHDSA_##PS##_N, NC_SLHDSA_##PS##_BYTES, MODE_INTERNAL,  \
                        0, sig, siglen, m, mlen, NULL, 0, NC_SLHDSA_PH_SHA2_256, sk, addrnd);       \
    }                                                                                               \
    int nc_slhdsa_##ps##_verify_internal(const uint8_t *sig, size_t siglen, const uint8_t *m,       \
                                         size_t mlen, const uint8_t *pk) {                          \
        return verify_any(&slh_dsa_##ps, NC_SLHDSA_##PS##_N, NC_SLHDSA_##PS##_BYTES,               \
                          MODE_INTERNAL, sig, siglen, m, mlen, NULL, 0, NC_SLHDSA_PH_SHA2_256, pk); \
    }

NC_SLHDSA_DEFINE(sha2_128s, SHA2_128S)
NC_SLHDSA_DEFINE(sha2_128f, SHA2_128F)
NC_SLHDSA_DEFINE(sha2_192s, SHA2_192S)
NC_SLHDSA_DEFINE(sha2_192f, SHA2_192F)
NC_SLHDSA_DEFINE(sha2_256s, SHA2_256S)
NC_SLHDSA_DEFINE(sha2_256f, SHA2_256F)
NC_SLHDSA_DEFINE(shake_128s, SHAKE_128S)
NC_SLHDSA_DEFINE(shake_128f, SHAKE_128F)
NC_SLHDSA_DEFINE(shake_192s, SHAKE_192S)
NC_SLHDSA_DEFINE(shake_192f, SHAKE_192F)
NC_SLHDSA_DEFINE(shake_256s, SHAKE_256S)
NC_SLHDSA_DEFINE(shake_256f, SHAKE_256F)
