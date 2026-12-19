/* libnewciphers - X25519 (RFC 7748, January 2016): Diffie-Hellman on Curve25519
 *
 * X25519 is the CLASSICAL half of the hybrid key exchanges of this library (X-Wing,
 * X25519MLKEM768). On its own it is broken by a quantum computer (Shor's algorithm): do not
 * use it alone where post-quantum security is the goal.
 *
 * Field arithmetic: machine-verified code of the fiat-crypto project (src/x25519/fiat/,
 * MIT / Apache-2.0 / BSD-1-Clause). Montgomery ladder, inversion and API: libnewciphers.
 * Constant time: fixed 255 ladder steps, masked conditional swap, fixed addition chain for
 * the inversion, constant-time reduction and encoding. See src/x25519/README.md.
 *
 * All functions return 0 (NC_OK) on success and non-zero (NC_ERR) on failure.
 * Every buffer is exactly 32 bytes. An output buffer may be the same pointer as an input
 * buffer (in-place operation); partial overlap is not supported. A NULL pointer gives NC_ERR.
 *
 * WHICH SHARED-SECRET FUNCTION TO CALL
 *   nc_x25519_shared_secret      computes X25519(sk, peer_pk) and REJECTS the all-zero result
 *                                (RFC 7748 Sec. 6.1 check): returns NC_ERR and leaves 32 zero
 *                                bytes in ss. Use it for plain ECDH and wherever the protocol
 *                                requires the check (e.g. TLS 1.3, RFC 8446 Sec. 7.4.2).
 *   nc_x25519_shared_secret_raw  computes X25519(sk, peer_pk) and NEVER rejects: for a
 *                                low-order peer key it returns NC_OK with 32 zero bytes in ss.
 *                                Use it only where a specification defines the computation
 *                                without the check.
 *   nc_x25519_scalarmult         the function X25519(k, u) of RFC 7748 Sec. 5, same computation
 *                                as _raw (no check), with RFC parameter names.
 *   nc_x25519_check_nonzero      the RFC 7748 Sec. 6.1 check alone, in constant time.
 */
#ifndef NC_X25519_H
#define NC_X25519_H
#include "nc_common.h"
#ifdef __cplusplus
extern "C" {
#endif

#define NC_X25519_PUBLICKEYBYTES 32 /* u-coordinate, little-endian */
#define NC_X25519_SECRETKEYBYTES 32 /* 32 random bytes, stored unclamped (RFC 7748 Sec. 5) */
#define NC_X25519_BYTES          32 /* shared secret */
#define NC_X25519_SCALARBYTES    32 /* scalar argument of nc_x25519_scalarmult */

/* Generate a key pair: sk = 32 bytes from nc_randombytes(), stored exactly as drawn (the
 * clamping of RFC 7748 Sec. 5 - decodeScalar25519 - is applied inside every scalar
 * multiplication, never to the stored key); pk = X25519(sk, 9).
 * Returns NC_ERR if the random number generator fails (pk and sk are then zeroed). */
int nc_x25519_keypair(uint8_t pk[NC_X25519_PUBLICKEYBYTES], uint8_t sk[NC_X25519_SECRETKEYBYTES]);

/* pk = X25519(sk, 9): the public key of a private key (base-point multiplication).
 * sk is secret; the function runs in constant time with respect to it. */
int nc_x25519_public_from_private(uint8_t pk[NC_X25519_PUBLICKEYBYTES],
                                  const uint8_t sk[NC_X25519_SECRETKEYBYTES]);

/* ss = X25519(sk, peer_pk) WITH the all-zero check of RFC 7748 Sec. 6.1.
 * If the result is all zero (peer_pk is one of the low-order points, in any of its
 * encodings), the function returns NC_ERR and ss holds 32 zero bytes. The check, the
 * wiping and the return value are computed without a secret-dependent branch; only the
 * verdict (the return value) is revealed.
 * peer_pk is public and is accepted exactly as RFC 7748 Sec. 5 demands: bit 255 is ignored and
 * non-canonical values (2^255 - 19 .. 2^255 - 1) are reduced mod 2^255 - 19. No other
 * validation of peer_pk takes place (points on the twist are processed, as the RFC intends). */
int nc_x25519_shared_secret(uint8_t ss[NC_X25519_BYTES],
                            const uint8_t sk[NC_X25519_SECRETKEYBYTES],
                            const uint8_t peer_pk[NC_X25519_PUBLICKEYBYTES]);

/* ss = X25519(sk, peer_pk) WITHOUT the all-zero check: always NC_OK for non-NULL arguments;
 * a low-order peer_pk yields ss = 32 zero bytes. For constructions whose specification
 * defines the shared secret as the bare X25519 output. The caller is then responsible for
 * whatever the protocol says about the all-zero value (nc_x25519_check_nonzero). */
int nc_x25519_shared_secret_raw(uint8_t ss[NC_X25519_BYTES],
                                const uint8_t sk[NC_X25519_SECRETKEYBYTES],
                                const uint8_t peer_pk[NC_X25519_PUBLICKEYBYTES]);

/* out = X25519(scalar, u) as defined in RFC 7748 Sec. 5: the scalar is clamped
 * (decodeScalar25519), bit 255 of u is ignored, u is reduced mod 2^255 - 19, the result is
 * the canonical little-endian u-coordinate. No all-zero check. scalar is treated as secret,
 * u as public (the code is nevertheless free of branches and indices that depend on u). */
int nc_x25519_scalarmult(uint8_t out[NC_X25519_BYTES],
                         const uint8_t scalar[NC_X25519_SCALARBYTES],
                         const uint8_t u[NC_X25519_PUBLICKEYBYTES]);

/* The check of RFC 7748 Sec. 6.1 on its own, in constant time (OR of all bytes, no branch):
 * returns NC_OK if ss is NOT all zero, NC_ERR if ss is all zero (or NULL). */
int nc_x25519_check_nonzero(const uint8_t ss[NC_X25519_BYTES]);

#ifdef __cplusplus
}
#endif
#endif
