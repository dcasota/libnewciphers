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
 *       (for pure ML-DSA M' = 0x00 || ctxlen || ctx || M). Do not use these to sign
 *       application messages: they bypass domain separation.
 *
 * All functions return 0 on success and non-zero on failure (invalid signature, bad length,
 * context too long, RNG failure). On failure, sign writes an all-zero signature and
 * *siglen = 0; keypair zeroizes pk and sk. Keys use the FIPS 204 encodings pkEncode
 * (rho || t1) and skEncode (rho || K || tr || s1 || s2 || t0). */
#ifndef NC_MLDSA_H
#define NC_MLDSA_H
#include "nc_common.h"
#ifdef __cplusplus
extern "C" {
#endif

#define NC_MLDSA_SEEDBYTES 32         /* xi for keypair_internal */
#define NC_MLDSA_RNDBYTES 32          /* rnd for sign_internal */
#define NC_MLDSA_CTX_MAXBYTES 255     /* maximum context-string length */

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

#ifdef __cplusplus
}
#endif
#endif
