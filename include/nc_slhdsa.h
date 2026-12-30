/* libnewciphers - SLH-DSA, the Stateless Hash-Based Digital Signature Standard (FIPS 205, Aug 2024).
 * Upstream: https://github.com/pq-code-package/slhdsa-c (Apache-2.0 OR ISC OR MIT), portable C.
 *
 * All 12 FIPS 205 parameter sets, prefix nc_slhdsa_<ps>_ with <ps> one of
 *   sha2_128s sha2_128f sha2_192s sha2_192f sha2_256s sha2_256f
 *   shake_128s shake_128f shake_192s shake_192f shake_256s shake_256f
 *
 * Per parameter set:
 *   keypair(pk, sk)                        FIPS 205 Alg. 21 (seeds from nc_randombytes)
 *   sign / verify                          pure SLH-DSA (Alg. 22/24) with the EMPTY context string;
 *                                          sign is hedged (opt_rand = n fresh bytes from nc_randombytes)
 *   sign_ctx / verify_ctx                  pure SLH-DSA with a context string ctx (ctxlen <= 255)
 *   sign_ctx_deterministic                 deterministic variant (opt_rand = PK.seed)
 *   hash_sign / hash_sign_deterministic /  HashSLH-DSA (pre-hash, Alg. 23/25) with the hash function
 *   hash_verify                            selected by nc_slhdsa_prehash; a pre-hash weaker than
 *                                          the set (below) is refused
 *   keypair_internal(pk, sk, sk_seed, sk_prf, pk_seed)    Alg. 18 slh_keygen_internal (n-byte seeds)
 *   sign_internal(sig, siglen, m, mlen, sk, addrnd)       Alg. 19; addrnd = n bytes, or NULL for the
 *                                                         deterministic variant
 *   verify_internal(sig, siglen, m, mlen, pk)             Alg. 20
 * The *_internal functions exist for ACVP / known-answer testing; applications must use the
 * pure (or pre-hash) interface.
 *
 * Signatures are detached and fixed-length: sign writes exactly NC_SLHDSA_<PS>_BYTES bytes and sets
 * *siglen to that value (siglen may be NULL); verify rejects any other length.
 * All functions return 0 (NC_OK) on success and non-zero on failure (bad argument, ctxlen > 255,
 * pre-hash too weak for the set, RNG failure, verification failure). On a signing failure the signature buffer is zeroed.
 * A NULL m / ctx pointer is accepted only together with length 0.
 * Input and output buffers must not overlap (sign writes the randomizer R into sig before it has
 * finished reading m). The library keeps no global state; all functions may be called
 * concurrently from several threads.
 *
 * keypair_internal is also the way to regenerate a key pair from stored seeds; the three seeds
 * must then come from an approved RBG. FIPS 205 defines no key checks beyond the lengths. */
#ifndef NC_SLHDSA_H
#define NC_SLHDSA_H
#include "nc_common.h"
#ifdef __cplusplus
extern "C" {
#endif

/* Pre-hash functions for HashSLH-DSA (FIPS 205 Sect. 10.2.2; OIDs from NIST CSOR).
 *
 * Minimum strength. FIPS 205 Sect. 10.2: the digest that is signed "needs to be generated using an
 * approved hash function or XOF ... that provides at least 8n bits of classical security strength
 * against both collision and second preimage attacks" (footnote 18: the digest must then be at
 * least 2n bytes long), and Sect. 10.2.2: "SHA-256 and SHAKE128 are only appropriate for use with
 * SLH-DSA parameter sets that are claimed to be in security category 1". hash_sign,
 * hash_sign_deterministic AND hash_verify therefore return non-zero (NC_ERR, like any other bad
 * argument; on signing the signature buffer is zeroed and no randomness is drawn) for a pre-hash
 * whose collision strength (FIPS 202 Table 4) is below 8n bits:
 *
 *   pre-hash                                  collision  128s/128f  192s/192f  256s/256f
 *                                             strength   (n = 16)   (n = 24)   (n = 32)
 *   SHA2_224, SHA2_512_224, SHA3_224          112 bits   rejected   rejected   rejected
 *   SHA2_256, SHA2_512_256, SHA3_256,
 *   SHAKE_128 (256-bit output)                128 bits   accepted   rejected   rejected
 *   SHA2_384, SHA3_384                        192 bits   accepted   accepted   rejected
 *   SHA2_512, SHA3_512, SHAKE_256 (512 bits)  256 bits   accepted   accepted   accepted
 *
 * The three 224-bit functions are thus refused on every set; their ids stay for source and ABI
 * compatibility. The verifier refuses too (fail-closed), so a signature over a digest that could
 * be collided below the strength of the key is never accepted, whoever made it. */
typedef enum {
    NC_SLHDSA_PH_SHA2_224 = 1,
    NC_SLHDSA_PH_SHA2_256,
    NC_SLHDSA_PH_SHA2_384,
    NC_SLHDSA_PH_SHA2_512,
    NC_SLHDSA_PH_SHA2_512_224,
    NC_SLHDSA_PH_SHA2_512_256,
    NC_SLHDSA_PH_SHA3_224,
    NC_SLHDSA_PH_SHA3_256,
    NC_SLHDSA_PH_SHA3_384,
    NC_SLHDSA_PH_SHA3_512,
    NC_SLHDSA_PH_SHAKE_128,   /* 256-bit output */
    NC_SLHDSA_PH_SHAKE_256    /* 512-bit output */
} nc_slhdsa_prehash;

#define NC_SLHDSA_MAX_CONTEXTBYTES 255

#define NC_SLHDSA_DECLARE(ps)                                                                        \
    int nc_slhdsa_##ps##_keypair(uint8_t *pk, uint8_t *sk);                                          \
    int nc_slhdsa_##ps##_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen,           \
                              const uint8_t *sk);                                                    \
    int nc_slhdsa_##ps##_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen,    \
                                const uint8_t *pk);                                                  \
    int nc_slhdsa_##ps##_sign_ctx(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen,       \
                                  const uint8_t *ctx, size_t ctxlen, const uint8_t *sk);             \
    int nc_slhdsa_##ps##_sign_ctx_deterministic(uint8_t *sig, size_t *siglen, const uint8_t *m,      \
                                                size_t mlen, const uint8_t *ctx, size_t ctxlen,      \
                                                const uint8_t *sk);                                  \
    int nc_slhdsa_##ps##_verify_ctx(const uint8_t *sig, size_t siglen, const uint8_t *m,             \
                                    size_t mlen, const uint8_t *ctx, size_t ctxlen,                  \
                                    const uint8_t *pk);                                              \
    int nc_slhdsa_##ps##_hash_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen,      \
                                   const uint8_t *ctx, size_t ctxlen, nc_slhdsa_prehash ph,          \
                                   const uint8_t *sk);                                               \
    int nc_slhdsa_##ps##_hash_sign_deterministic(uint8_t *sig, size_t *siglen, const uint8_t *m,     \
                                                 size_t mlen, const uint8_t *ctx, size_t ctxlen,     \
                                                 nc_slhdsa_prehash ph, const uint8_t *sk);           \
    int nc_slhdsa_##ps##_hash_verify(const uint8_t *sig, size_t siglen, const uint8_t *m,            \
                                     size_t mlen, const uint8_t *ctx, size_t ctxlen,                 \
                                     nc_slhdsa_prehash ph, const uint8_t *pk);                       \
    int nc_slhdsa_##ps##_keypair_internal(uint8_t *pk, uint8_t *sk, const uint8_t *sk_seed,          \
                                          const uint8_t *sk_prf, const uint8_t *pk_seed);            \
    int nc_slhdsa_##ps##_sign_internal(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen,  \
                                       const uint8_t *sk, const uint8_t *addrnd);                    \
    int nc_slhdsa_##ps##_verify_internal(const uint8_t *sig, size_t siglen, const uint8_t *m,        \
                                         size_t mlen, const uint8_t *pk);

/* n = security parameter in bytes (= seed / addrnd length); pk = 2n, sk = 4n */

/* SLH-DSA-SHA2-128s (category 1) */
#define NC_SLHDSA_SHA2_128S_N 16
#define NC_SLHDSA_SHA2_128S_PUBLICKEYBYTES 32
#define NC_SLHDSA_SHA2_128S_SECRETKEYBYTES 64
#define NC_SLHDSA_SHA2_128S_BYTES 7856
NC_SLHDSA_DECLARE(sha2_128s)

/* SLH-DSA-SHA2-128f (category 1) */
#define NC_SLHDSA_SHA2_128F_N 16
#define NC_SLHDSA_SHA2_128F_PUBLICKEYBYTES 32
#define NC_SLHDSA_SHA2_128F_SECRETKEYBYTES 64
#define NC_SLHDSA_SHA2_128F_BYTES 17088
NC_SLHDSA_DECLARE(sha2_128f)

/* SLH-DSA-SHA2-192s (category 3) */
#define NC_SLHDSA_SHA2_192S_N 24
#define NC_SLHDSA_SHA2_192S_PUBLICKEYBYTES 48
#define NC_SLHDSA_SHA2_192S_SECRETKEYBYTES 96
#define NC_SLHDSA_SHA2_192S_BYTES 16224
NC_SLHDSA_DECLARE(sha2_192s)

/* SLH-DSA-SHA2-192f (category 3) */
#define NC_SLHDSA_SHA2_192F_N 24
#define NC_SLHDSA_SHA2_192F_PUBLICKEYBYTES 48
#define NC_SLHDSA_SHA2_192F_SECRETKEYBYTES 96
#define NC_SLHDSA_SHA2_192F_BYTES 35664
NC_SLHDSA_DECLARE(sha2_192f)

/* SLH-DSA-SHA2-256s (category 5) */
#define NC_SLHDSA_SHA2_256S_N 32
#define NC_SLHDSA_SHA2_256S_PUBLICKEYBYTES 64
#define NC_SLHDSA_SHA2_256S_SECRETKEYBYTES 128
#define NC_SLHDSA_SHA2_256S_BYTES 29792
NC_SLHDSA_DECLARE(sha2_256s)

/* SLH-DSA-SHA2-256f (category 5) */
#define NC_SLHDSA_SHA2_256F_N 32
#define NC_SLHDSA_SHA2_256F_PUBLICKEYBYTES 64
#define NC_SLHDSA_SHA2_256F_SECRETKEYBYTES 128
#define NC_SLHDSA_SHA2_256F_BYTES 49856
NC_SLHDSA_DECLARE(sha2_256f)

/* SLH-DSA-SHAKE-128s (category 1) */
#define NC_SLHDSA_SHAKE_128S_N 16
#define NC_SLHDSA_SHAKE_128S_PUBLICKEYBYTES 32
#define NC_SLHDSA_SHAKE_128S_SECRETKEYBYTES 64
#define NC_SLHDSA_SHAKE_128S_BYTES 7856
NC_SLHDSA_DECLARE(shake_128s)

/* SLH-DSA-SHAKE-128f (category 1) */
#define NC_SLHDSA_SHAKE_128F_N 16
#define NC_SLHDSA_SHAKE_128F_PUBLICKEYBYTES 32
#define NC_SLHDSA_SHAKE_128F_SECRETKEYBYTES 64
#define NC_SLHDSA_SHAKE_128F_BYTES 17088
NC_SLHDSA_DECLARE(shake_128f)

/* SLH-DSA-SHAKE-192s (category 3) */
#define NC_SLHDSA_SHAKE_192S_N 24
#define NC_SLHDSA_SHAKE_192S_PUBLICKEYBYTES 48
#define NC_SLHDSA_SHAKE_192S_SECRETKEYBYTES 96
#define NC_SLHDSA_SHAKE_192S_BYTES 16224
NC_SLHDSA_DECLARE(shake_192s)

/* SLH-DSA-SHAKE-192f (category 3) */
#define NC_SLHDSA_SHAKE_192F_N 24
#define NC_SLHDSA_SHAKE_192F_PUBLICKEYBYTES 48
#define NC_SLHDSA_SHAKE_192F_SECRETKEYBYTES 96
#define NC_SLHDSA_SHAKE_192F_BYTES 35664
NC_SLHDSA_DECLARE(shake_192f)

/* SLH-DSA-SHAKE-256s (category 5) */
#define NC_SLHDSA_SHAKE_256S_N 32
#define NC_SLHDSA_SHAKE_256S_PUBLICKEYBYTES 64
#define NC_SLHDSA_SHAKE_256S_SECRETKEYBYTES 128
#define NC_SLHDSA_SHAKE_256S_BYTES 29792
NC_SLHDSA_DECLARE(shake_256s)

/* SLH-DSA-SHAKE-256f (category 5) */
#define NC_SLHDSA_SHAKE_256F_N 32
#define NC_SLHDSA_SHAKE_256F_PUBLICKEYBYTES 64
#define NC_SLHDSA_SHAKE_256F_SECRETKEYBYTES 128
#define NC_SLHDSA_SHAKE_256F_BYTES 49856
NC_SLHDSA_DECLARE(shake_256f)

#ifdef __cplusplus
}
#endif
#endif
