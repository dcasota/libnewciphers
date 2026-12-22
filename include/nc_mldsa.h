/* libnewciphers - ML-DSA (FIPS 204, final, August 2024), Module-Lattice-Based Digital Signatures.
 * Upstream: pq-code-package mldsa-native v2.1.0 (Apache-2.0 OR ISC OR MIT), portable C backend.
 *
 * For each parameter set <ps> in {44, 65, 87}:
 *
 *   nc_mldsa_<ps>_keypair / _sign / _verify
 *       FIPS 204 ML-DSA.KeyGen / ML-DSA.Sign / ML-DSA.Verify (Algorithms 1-3), "pure" ML-DSA
 *       with an EMPTY context string. Signing is hedged: rnd is 32 fresh bytes from
 *       nc_randombytes(). Signatures are detached and always NC_MLDSA_<PS>_BYTES long.
 *
 *   nc_mldsa_<ps>_sign_ctx / _verify_ctx
 *       Same, with a FIPS 204 context string ctx of 0..255 bytes (ctx may be NULL iff
 *       ctxlen == 0). ctxlen > 255 is an error (non-zero return, sig zeroized).
 *
 *   nc_mldsa_<ps>_keypair_internal / _sign_internal / _verify_internal
 *       ML-DSA.KeyGen_internal / ML-DSA.Sign_internal / ML-DSA.Verify_internal
 *       (Algorithms 6-8) for ACVP / known-answer testing: the key pair is derived from the
 *       32-byte seed xi, signing takes the 32-byte rnd explicitly (all-zero rnd = the FIPS 204
 *       "deterministic" variant), and the message is the already formatted M'
 *       (for pure ML-DSA M' = 0x00 || ctxlen || ctx || M). Do not use sign_internal /
 *       verify_internal for application messages: they bypass domain separation.
 *
 *   nc_mldsa_<ps>_sign_ctx_deterministic
 *       The FIPS 204 "deterministic" variant of ML-DSA.Sign (rnd = 0^32, Section 3.4): no
 *       RNG is used. Prefer the hedged default unless reproducible signatures are required.
 *
 *   nc_mldsa_<ps>_hash_sign_digest / _hash_sign_digest_deterministic / _hash_verify_digest
 *       HashML-DSA.Sign / HashML-DSA.Verify (FIPS 204 Algorithms 4 and 5, "pre-hash").
 *       The caller hashes the message with one of the 12 approved functions and passes the
 *       digest ph = PH(M) together with the function's identifier NC_MLDSA_PH_*; the
 *       library builds M' = 0x01 || ctxlen || ctx || OID(PH) || ph. phlen must be exactly the
 *       output length of the function (NC_MLDSA_PH_SHAKE_128: 32 bytes, _SHAKE_256: 64
 *       bytes), otherwise the call fails. HashML-DSA and pure ML-DSA signatures are domain
 *       separated: neither verifies as the other.
 *
 *   nc_mldsa_<ps>_compute_mu / _sign_extmu / _sign_extmu_deterministic / _verify_extmu
 *       "External mu" (FIPS 204 Section 6.2/6.3 and Algorithm 7 line 6): the message
 *       representative mu = H(H(pk, 64) || M', 64) is computed outside the signing module
 *       (compute_mu does it for pure ML-DSA with a context string and needs only the public
 *       key), and sign_extmu / verify_extmu run ML-DSA.Sign_internal / Verify_internal on
 *       that 64-byte mu. A signature made this way is an ordinary ML-DSA signature and
 *       verifies with verify_ctx (and vice versa).
 *
 *   nc_mldsa_<ps>_pk_from_sk
 *       Key-format check for an imported secret key: verifies that s1 and s2 are in range,
 *       recomputes t = A*s1 + s2 and checks the stored t0 and tr = H(pk), and writes the
 *       matching public key. Non-zero return (pk zeroized) if sk is not a consistent
 *       ML-DSA secret key. The signing functions do not run this whole check; they run the
 *       range check of s1 and s2 (next paragraph).
 *
 * Every signing function (sign, sign_ctx, sign_ctx_deterministic, sign_internal,
 * hash_sign_digest*, sign_extmu*) first checks that all coefficients of s1 and s2 in sk are in
 * [-eta, eta], and fails like every other signing error (non-zero return, all-zero signature,
 * *siglen = 0) if one is not; no random bytes are drawn in that case. The secret-key encoding
 * has room for coefficients below -eta, and a signature made with such a key can leak secret
 * information, because the rejection sampling of ML-DSA relies on that range. The check does
 * not replace pk_from_sk for an imported key: it does not look at t0 and tr.
 *
 * All functions return 0 on success and non-zero on failure (invalid signature, bad length,
 * context too long, unknown pre-hash function, RNG failure, secret key with s1 or s2 out of
 * range). On failure, sign writes an
 * all-zero signature and *siglen = 0; keypair zeroizes pk and sk (keypair_internal too, also
 * for a NULL xi; with one of pk, sk NULL the other is zeroized). Keys use the FIPS 204
 * encodings pkEncode (rho || t1) and skEncode (rho || K || tr || s1 || s2 || t0).
 *
 * keypair_internal is also the way to keep only the 32-byte seed xi as the private key
 * (FIPS 204 Section 3.6.3 allows storing the seed): regenerate (pk, sk) from it when needed.
 *
 * With the CMake option NC_MLDSA_KEYGEN_PCT=ON, keypair and keypair_internal additionally
 * run a pairwise consistency test (sign + verify with the new key, FIPS 140-3 IG 10.3.A)
 * and fail if it does not pass.
 *
 * Input and output buffers must not overlap. The library keeps no global state; all functions
 * may be called concurrently from several threads. */
#ifndef NC_MLDSA_H
#define NC_MLDSA_H
#include "nc_common.h"
#ifdef __cplusplus
extern "C" {
#endif

#define NC_MLDSA_SEEDBYTES 32         /* xi for keypair_internal */
#define NC_MLDSA_RNDBYTES 32          /* rnd for sign_internal */
#define NC_MLDSA_CTX_MAXBYTES 255     /* maximum context-string length */
#define NC_MLDSA_MUBYTES 64           /* external mu */

/* Pre-hash functions of HashML-DSA (FIPS 204 Section 5.4; OIDs 2.16.840.1.101.3.4.2.x from the
 * NIST CSOR). The values equal nc_slhdsa_prehash and mldsa-native's MLD_PREHASH_*. The
 * digest length the caller must supply is given in bytes. */
#define NC_MLDSA_PH_SHA2_224 1      /* 28 */
#define NC_MLDSA_PH_SHA2_256 2      /* 32 */
#define NC_MLDSA_PH_SHA2_384 3      /* 48 */
#define NC_MLDSA_PH_SHA2_512 4      /* 64 */
#define NC_MLDSA_PH_SHA2_512_224 5  /* 28 */
#define NC_MLDSA_PH_SHA2_512_256 6  /* 32 */
#define NC_MLDSA_PH_SHA3_224 7      /* 28 */
#define NC_MLDSA_PH_SHA3_256 8      /* 32 */
#define NC_MLDSA_PH_SHA3_384 9      /* 48 */
#define NC_MLDSA_PH_SHA3_512 10     /* 64 */
#define NC_MLDSA_PH_SHAKE_128 11    /* 32 (256-bit output) */
#define NC_MLDSA_PH_SHAKE_256 12    /* 64 (512-bit output) */

/* Deterministic signing, HashML-DSA, external mu and secret-key validation; declared once per
 * parameter set below. */
#define NC_MLDSA_DECLARE_EXT(ps)                                                                  \
    int nc_mldsa_##ps##_sign_ctx_deterministic(uint8_t *sig, size_t *siglen, const uint8_t *m,    \
                                               size_t mlen, const uint8_t *ctx, size_t ctxlen,    \
                                               const uint8_t *sk);                                \
    int nc_mldsa_##ps##_hash_sign_digest(uint8_t *sig, size_t *siglen, const uint8_t *ph,         \
                                         size_t phlen, const uint8_t *ctx, size_t ctxlen,         \
                                         int hashalg, const uint8_t *sk);                         \
    int nc_mldsa_##ps##_hash_sign_digest_deterministic(uint8_t *sig, size_t *siglen,              \
                                                       const uint8_t *ph, size_t phlen,           \
                                                       const uint8_t *ctx, size_t ctxlen,         \
                                                       int hashalg, const uint8_t *sk);           \
    int nc_mldsa_##ps##_hash_verify_digest(const uint8_t *sig, size_t siglen, const uint8_t *ph,  \
                                           size_t phlen, const uint8_t *ctx, size_t ctxlen,       \
                                           int hashalg, const uint8_t *pk);                       \
    int nc_mldsa_##ps##_compute_mu(uint8_t mu[NC_MLDSA_MUBYTES], const uint8_t *m, size_t mlen,   \
                                   const uint8_t *ctx, size_t ctxlen, const uint8_t *pk);         \
    int nc_mldsa_##ps##_sign_extmu(uint8_t *sig, size_t *siglen,                                  \
                                   const uint8_t mu[NC_MLDSA_MUBYTES], const uint8_t *sk);        \
    int nc_mldsa_##ps##_sign_extmu_deterministic(uint8_t *sig, size_t *siglen,                    \
                                                 const uint8_t mu[NC_MLDSA_MUBYTES],              \
                                                 const uint8_t *sk);                              \
    int nc_mldsa_##ps##_verify_extmu(const uint8_t *sig, size_t siglen,                           \
                                     const uint8_t mu[NC_MLDSA_MUBYTES], const uint8_t *pk);      \
    int nc_mldsa_##ps##_pk_from_sk(uint8_t *pk, const uint8_t *sk);

/* ML-DSA-44 (NIST security category 2) */
#define NC_MLDSA_44_PUBLICKEYBYTES 1312
#define NC_MLDSA_44_SECRETKEYBYTES 2560
#define NC_MLDSA_44_BYTES 2420
int nc_mldsa_44_keypair(uint8_t *pk, uint8_t *sk);
int nc_mldsa_44_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_mldsa_44_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);
int nc_mldsa_44_sign_ctx(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen,
                         const uint8_t *ctx, size_t ctxlen, const uint8_t *sk);
int nc_mldsa_44_verify_ctx(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen,
                           const uint8_t *ctx, size_t ctxlen, const uint8_t *pk);
int nc_mldsa_44_keypair_internal(uint8_t *pk, uint8_t *sk, const uint8_t xi[NC_MLDSA_SEEDBYTES]);
int nc_mldsa_44_sign_internal(uint8_t *sig, size_t *siglen, const uint8_t *mprime, size_t mprimelen,
                              const uint8_t rnd[NC_MLDSA_RNDBYTES], const uint8_t *sk);
int nc_mldsa_44_verify_internal(const uint8_t *sig, size_t siglen, const uint8_t *mprime,
                                size_t mprimelen, const uint8_t *pk);
NC_MLDSA_DECLARE_EXT(44)

/* ML-DSA-65 (NIST security category 3) */
#define NC_MLDSA_65_PUBLICKEYBYTES 1952
#define NC_MLDSA_65_SECRETKEYBYTES 4032
#define NC_MLDSA_65_BYTES 3309
int nc_mldsa_65_keypair(uint8_t *pk, uint8_t *sk);
int nc_mldsa_65_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_mldsa_65_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);
int nc_mldsa_65_sign_ctx(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen,
                         const uint8_t *ctx, size_t ctxlen, const uint8_t *sk);
int nc_mldsa_65_verify_ctx(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen,
                           const uint8_t *ctx, size_t ctxlen, const uint8_t *pk);
int nc_mldsa_65_keypair_internal(uint8_t *pk, uint8_t *sk, const uint8_t xi[NC_MLDSA_SEEDBYTES]);
int nc_mldsa_65_sign_internal(uint8_t *sig, size_t *siglen, const uint8_t *mprime, size_t mprimelen,
                              const uint8_t rnd[NC_MLDSA_RNDBYTES], const uint8_t *sk);
int nc_mldsa_65_verify_internal(const uint8_t *sig, size_t siglen, const uint8_t *mprime,
                                size_t mprimelen, const uint8_t *pk);
NC_MLDSA_DECLARE_EXT(65)

/* ML-DSA-87 (NIST security category 5) */
#define NC_MLDSA_87_PUBLICKEYBYTES 2592
#define NC_MLDSA_87_SECRETKEYBYTES 4896
#define NC_MLDSA_87_BYTES 4627
int nc_mldsa_87_keypair(uint8_t *pk, uint8_t *sk);
int nc_mldsa_87_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_mldsa_87_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);
int nc_mldsa_87_sign_ctx(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen,
                         const uint8_t *ctx, size_t ctxlen, const uint8_t *sk);
int nc_mldsa_87_verify_ctx(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen,
                           const uint8_t *ctx, size_t ctxlen, const uint8_t *pk);
int nc_mldsa_87_keypair_internal(uint8_t *pk, uint8_t *sk, const uint8_t xi[NC_MLDSA_SEEDBYTES]);
int nc_mldsa_87_sign_internal(uint8_t *sig, size_t *siglen, const uint8_t *mprime, size_t mprimelen,
                              const uint8_t rnd[NC_MLDSA_RNDBYTES], const uint8_t *sk);
int nc_mldsa_87_verify_internal(const uint8_t *sig, size_t siglen, const uint8_t *mprime,
                                size_t mprimelen, const uint8_t *pk);
NC_MLDSA_DECLARE_EXT(87)

#ifdef __cplusplus
}
#endif
#endif
