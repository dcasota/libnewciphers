/* libnewciphers - Ed25519 (RFC 8032, January 2017): EdDSA signatures on edwards25519
 *
 * Ed25519 is a CLASSICAL signature scheme. A quantum computer running Shor's algorithm
 * recovers the private key from the public key: do not use it alone where post-quantum
 * security is the goal (use ML-DSA or SLH-DSA, or both kinds together). It is not part of
 * CNSA 2.0.
 *
 * Implemented: Ed25519 (pure, RFC 8032 Sec. 5.1), Ed25519ctx and Ed25519ph (same section, with
 * dom2). Not implemented: Ed448, batch verification, a digest-input form of Ed25519ph, an
 * expanded-key or key-pair form of the private key.
 *
 * Field arithmetic: machine-verified code of the fiat-crypto project (the files of
 * src/x25519/fiat/, MIT / Apache-2.0 / BSD-1-Clause). Group law, scalar arithmetic modulo the
 * group order, encodings and API: libnewciphers. See src/ed25519/README.md.
 *
 * All functions return 0 (NC_OK) on success and non-zero (NC_ERR) on failure; a failed
 * verification is NC_ERR. A NULL pointer gives NC_ERR (a message or context pointer may be
 * NULL when its length is 0).
 *
 * THE PRIVATE KEY is the 32-byte seed of RFC 8032 Sec. 5.1.5 (the "private key" of the RFC
 * and the CurvePrivateKey of RFC 8410), nothing else. The signing functions derive the secret
 * scalar, the prefix AND THE PUBLIC KEY from it on every call; there is deliberately no
 * function that takes a public key next to the private key (signing with a public key that
 * does not belong to the private key reveals the private key).
 *
 * SIGNING IS DETERMINISTIC (RFC 8032): no random number is drawn. The same key and message
 * always give the same signature.
 *
 * CONSTANT TIME: key generation and signing run in constant time with respect to the seed,
 * the secret scalar, the prefix, the nonce r and every value derived from them (fixed-window
 * scalar multiplication with masked table selection, branch-free arithmetic modulo the group
 * order, branch-free encoding). The length of the message and of the context is not hidden.
 * VERIFICATION handles public data only and is VARIABLE TIME.
 *
 * VERIFICATION RULES (identical in the C, Rust and Python implementations). A signature
 * (R || S, 64 bytes) on M under the public key A is accepted iff ALL of these hold:
 *   1. the signature is exactly 64 bytes;
 *   2. S < L (the group order): a non-canonical S is rejected (RFC 8032 Sec. 5.1.7; no
 *      signature malleability);
 *   3. A decodes as RFC 8032 Sec. 5.1.3 demands: the y-coordinate is below 2^255 - 19
 *      (non-canonical encodings are rejected), a square root x exists (the point is on the
 *      curve), and the encoding is not "x = 0 with sign bit 1";
 *   4. A is not one of the 8 points of small order ([8]A is not the neutral element);
 *   5. R decodes in the same strict way and is not of small order either;
 *   6. the COFACTORLESS equation [S]B = R + [k]A holds, with k = SHA-512(dom2 || R || A ||
 *      PH(M)) mod L. It is checked by encoding [S]B - [k]A and comparing with the 32 bytes R.
 * Rules 2, 3 and 6 are RFC 8032 (which permits the cofactorless equation); rules 4 and 5 are
 * stricter than the RFC. Consequences: every signature made by nc_ed25519_sign with an honest
 * key is accepted; a signature accepted here is accepted by every verifier that implements
 * RFC 8032, cofactored or not; signatures built with small-order or specially crafted
 * mixed-order points that a cofactored verifier (the equation [8][S]B = [8]R + [8][k]A of
 * RFC 8032 and FIPS 186-5) accepts can be rejected here, so this function must not be mixed
 * with cofactored or batch verification where all parties must agree on validity
 * (consensus systems). Public keys of small order, for which one signature would verify for
 * many messages, are refused. The rule set gives the same verdicts as libsodium's default
 * crypto_sign_verify_detached on all test vectors (tests/kat/ed25519/README.md).
 */
#ifndef NC_ED25519_H
#define NC_ED25519_H
#include "nc_common.h"
#ifdef __cplusplus
extern "C" {
#endif

#define NC_ED25519_PUBLICKEYBYTES 32 /* encoded point A (RFC 8032 Sec. 5.1.2) */
#define NC_ED25519_SECRETKEYBYTES 32 /* the seed (RFC 8032 "private key") */
#define NC_ED25519_SEEDBYTES      32 /* seed argument of nc_ed25519_keypair_derand */
#define NC_ED25519_BYTES          64 /* signature R || S */
#define NC_ED25519_CTX_MAXBYTES   255 /* maximum context length (Ed25519ctx, Ed25519ph) */

/* Generate a key pair: sk = 32 bytes from nc_randombytes() (the seed), pk = its public key.
 * Returns NC_ERR if the random number generator fails (pk and sk are then zeroed) or if
 * pk == sk. */
int nc_ed25519_keypair(uint8_t pk[NC_ED25519_PUBLICKEYBYTES], uint8_t sk[NC_ED25519_SECRETKEYBYTES]);

/* The same from a given seed, without randomness: sk = seed, pk = its public key.
 * sk may be the same pointer as seed; pk must not overlap sk or seed. The seed is secret. */
int nc_ed25519_keypair_derand(uint8_t pk[NC_ED25519_PUBLICKEYBYTES],
                              uint8_t sk[NC_ED25519_SECRETKEYBYTES],
                              const uint8_t seed[NC_ED25519_SEEDBYTES]);

/* pk = the public key of the private key sk (RFC 8032 Sec. 5.1.5): h = SHA-512(sk), s = the
 * pruned first half of h, pk = encoding of [s]B. Constant time with respect to sk.
 * pk may be the same pointer as sk. */
int nc_ed25519_public_from_private(uint8_t pk[NC_ED25519_PUBLICKEYBYTES],
                                   const uint8_t sk[NC_ED25519_SECRETKEYBYTES]);

/* Ed25519 signature (RFC 8032 Sec. 5.1.6) of the message m under the private key (seed) sk.
 * Writes 64 bytes to sig and, if siglen is not NULL, 64 to *siglen. Deterministic; constant
 * time with respect to sk (the message is read twice). sig is written last and may overlap m
 * or sk. On failure (NULL argument, internal hash failure) sig is zeroed and *siglen is 0. */
int nc_ed25519_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen,
                    const uint8_t *sk);

/* Verify an Ed25519 signature under the rules listed at the top of this file. NC_OK if it is
 * valid, NC_ERR otherwise (including siglen != 64). Variable time (public data only). */
int nc_ed25519_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen,
                      const uint8_t *pk);

/* Ed25519ctx (RFC 8032 Sec. 5.1, phflag = 0): Ed25519 with a context string that both sides
 * must use. 1 <= ctxlen <= 255: an empty context is refused (RFC 8032: "SHOULD NOT be empty";
 * with it Ed25519ctx is still a different scheme from Ed25519), a longer one too.
 * An Ed25519ctx signature does not verify as Ed25519 or Ed25519ph and vice versa. */
int nc_ed25519_sign_ctx(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen,
                        const uint8_t *ctx, size_t ctxlen, const uint8_t *sk);
int nc_ed25519_verify_ctx(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen,
                          const uint8_t *ctx, size_t ctxlen, const uint8_t *pk);

/* Ed25519ph (RFC 8032 Sec. 5.1, phflag = 1): the message is hashed with SHA-512 first and the
 * 64-byte digest is signed with the context. The functions take the MESSAGE and hash it
 * themselves (so the message is read once). 0 <= ctxlen <= 255; ctx may be NULL if ctxlen is 0. */
int nc_ed25519_sign_ph(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen,
                       const uint8_t *ctx, size_t ctxlen, const uint8_t *sk);
int nc_ed25519_verify_ph(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen,
                         const uint8_t *ctx, size_t ctxlen, const uint8_t *pk);

#ifdef __cplusplus
}
#endif
#endif
