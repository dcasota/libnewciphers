/* libnewciphers - ECDH on the NIST curves P-256 (secp256r1), P-384 (secp384r1), P-521 (secp521r1)
 *
 * Elliptic-curve Diffie-Hellman: the ECC CDH primitive of SP 800-56A Rev. 3 Sec. 5.7.1.2 with
 * cofactor 1, with the encodings TLS 1.3 uses (RFC 8446 Sec. 4.2.8.2 and 7.4.2). This is the
 * CLASSICAL half of the hybrid key exchanges SecP256r1MLKEM768 and SecP384r1MLKEM1024. On its
 * own it is broken by a quantum computer (Shor's algorithm): do not use it alone where
 * post-quantum security is the goal.
 *
 * Encodings (all fixed length, big-endian):
 *   public key     SEC 1 uncompressed point  0x04 || X || Y      65 / 97 / 133 bytes
 *   private key    the scalar d, 1 <= d <= n-1                   32 / 48 / 66 bytes
 *   shared secret  the x-coordinate of d * Q                     32 / 48 / 66 bytes
 * The shared secret is the raw x-coordinate, as SP 800-56A and TLS define it. It is not
 * uniformly distributed: feed it to a KDF (HKDF, the TLS key schedule, a hybrid combiner).
 *
 * NOT implemented: ECDSA, compressed or hybrid point encodings (0x02 / 0x03 / 0x06 / 0x07 are
 * rejected), other curves.
 *
 * Field arithmetic: machine-verified code of the fiat-crypto project (src/ecdh/fiat/,
 * MIT / Apache-2.0 / BSD-1-Clause). Group law (complete formulas of Renes, Costello, Batina
 * 2016), scalar multiplication, validation and API: libnewciphers.
 *
 * Constant time: everything that depends on the private key or the shared secret - fixed
 * number of doublings and additions, complete formulas without exceptional cases, table
 * selection by masking, inversion with a fixed operation sequence, constant-time encoding.
 * Public-key validation works on public data and may take data-dependent time.
 * See src/ecdh/README.md.
 *
 * All functions return 0 (NC_OK) on success and non-zero (NC_ERR) on failure. Every buffer has
 * exactly the length given by the constants below: the CALLER checks the length of a key
 * received from a peer before calling (a key share of another length is invalid). An output
 * buffer may overlap an input buffer in any way (outputs are written last). A NULL pointer
 * gives NC_ERR. On every failure the output buffers are filled with zero bytes.
 */
#ifndef NC_ECDH_H
#define NC_ECDH_H
#include "nc_common.h"
#ifdef __cplusplus
extern "C" {
#endif

#define NC_ECDH_P256_PUBLICKEYBYTES 65  /* 0x04 || X || Y */
#define NC_ECDH_P256_SECRETKEYBYTES 32  /* scalar d, big-endian */
#define NC_ECDH_P256_BYTES          32  /* shared secret = field element */

#define NC_ECDH_P384_PUBLICKEYBYTES 97
#define NC_ECDH_P384_SECRETKEYBYTES 48
#define NC_ECDH_P384_BYTES          48

#define NC_ECDH_P521_PUBLICKEYBYTES 133
#define NC_ECDH_P521_SECRETKEYBYTES 66  /* 521 bits: the first byte is 0x00 or 0x01 */
#define NC_ECDH_P521_BYTES          66

/* The four functions exist once per curve: nc_ecdh_p256_*, nc_ecdh_p384_*, nc_ecdh_p521_*.
 *
 * keypair(pk, sk)
 *   New key pair. The private scalar is uniform in [1, n-1], by rejection sampling as in
 *   FIPS 186-5 A.2.2 with A.4.2 / SP 800-56A Rev. 3 Sec. 5.6.1.2.2: SECRETKEYBYTES bytes from
 *   nc_randombytes() (P-521: the 7 surplus bits of the first byte are cleared) give c; if
 *   c > n-2 a new candidate is drawn (as SP 800-56A does); d = c + 1. pk = d * G. Only the fact that a discarded
 *   candidate was rejected is revealed. Returns NC_ERR if the random number generator fails or
 *   returns 64 rejected candidates in a row (pk and sk are then zeroed).
 *
 * public_from_private(pk, sk)
 *   pk = d * G for the private key sk. Constant time in sk. Returns NC_ERR (pk zeroed) if sk is
 *   not in [1, n-1]; that verdict is the only thing revealed about such an invalid key.
 *
 * shared_secret(ss, sk, peer_pk)
 *   ss = x-coordinate of d * Q. peer_pk is FULLY VALIDATED first (see validate_public); an
 *   invalid peer key gives NC_ERR before the private key is used. Constant time in sk and in
 *   the result. Returns NC_ERR, with ss zeroed, if peer_pk is invalid, if sk is not in
 *   [1, n-1], or if the result were the point at infinity (impossible for valid inputs).
 *
 * validate_public(pk)
 *   Full public-key validation (SP 800-56A Rev. 3 Sec. 5.6.2.3.3; the checks RFC 8446
 *   Sec. 4.2.8.2 requires): first byte 0x04, X < p, Y < p, Y^2 = X^3 - 3X + b. The point at
 *   infinity has no encoding of this form, and n * Q = infinity holds for every point of these
 *   prime-order curves. Returns NC_OK if the key is valid. Public data: not constant time.
 *   shared_secret() performs the same validation itself; this function is for callers that
 *   want to reject a key early.
 */
int nc_ecdh_p256_keypair(uint8_t pk[NC_ECDH_P256_PUBLICKEYBYTES], uint8_t sk[NC_ECDH_P256_SECRETKEYBYTES]);
int nc_ecdh_p256_public_from_private(uint8_t pk[NC_ECDH_P256_PUBLICKEYBYTES],
                                     const uint8_t sk[NC_ECDH_P256_SECRETKEYBYTES]);
int nc_ecdh_p256_shared_secret(uint8_t ss[NC_ECDH_P256_BYTES], const uint8_t sk[NC_ECDH_P256_SECRETKEYBYTES],
                               const uint8_t peer_pk[NC_ECDH_P256_PUBLICKEYBYTES]);
int nc_ecdh_p256_validate_public(const uint8_t pk[NC_ECDH_P256_PUBLICKEYBYTES]);

int nc_ecdh_p384_keypair(uint8_t pk[NC_ECDH_P384_PUBLICKEYBYTES], uint8_t sk[NC_ECDH_P384_SECRETKEYBYTES]);
int nc_ecdh_p384_public_from_private(uint8_t pk[NC_ECDH_P384_PUBLICKEYBYTES],
                                     const uint8_t sk[NC_ECDH_P384_SECRETKEYBYTES]);
int nc_ecdh_p384_shared_secret(uint8_t ss[NC_ECDH_P384_BYTES], const uint8_t sk[NC_ECDH_P384_SECRETKEYBYTES],
                               const uint8_t peer_pk[NC_ECDH_P384_PUBLICKEYBYTES]);
int nc_ecdh_p384_validate_public(const uint8_t pk[NC_ECDH_P384_PUBLICKEYBYTES]);

int nc_ecdh_p521_keypair(uint8_t pk[NC_ECDH_P521_PUBLICKEYBYTES], uint8_t sk[NC_ECDH_P521_SECRETKEYBYTES]);
int nc_ecdh_p521_public_from_private(uint8_t pk[NC_ECDH_P521_PUBLICKEYBYTES],
                                     const uint8_t sk[NC_ECDH_P521_SECRETKEYBYTES]);
int nc_ecdh_p521_shared_secret(uint8_t ss[NC_ECDH_P521_BYTES], const uint8_t sk[NC_ECDH_P521_SECRETKEYBYTES],
                               const uint8_t peer_pk[NC_ECDH_P521_PUBLICKEYBYTES]);
int nc_ecdh_p521_validate_public(const uint8_t pk[NC_ECDH_P521_PUBLICKEYBYTES]);

#ifdef __cplusplus
}
#endif
#endif
