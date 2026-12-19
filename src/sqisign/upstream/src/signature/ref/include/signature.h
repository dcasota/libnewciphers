/** @file
 *
 * @brief The key generation and signature protocols
 */

#ifndef SIGNATURE_H
#define SIGNATURE_H

#include <sqisign_namespace.h>
#include <ec.h>
#include <quaternion.h>
#include <verification.h>

/** @defgroup signature SQIsign key generation and signature protocols
 * @{
 */
/** @defgroup signature_t Types for SQIsign key generation and signature protocols
 * @{
 */

/** @brief Type for the secret keys
 *
 * @typedef secret_key_t
 *
 * @struct secret_key
 *
 */
typedef struct secret_key
{
    ec_curve_t curve; /// the public curve, but with little precomputations
    quat_ideal_t secret_ideal;
    ibz_mat_2x2_t mat_BAcan_to_BA0_two; // mat_BA0_to_BAcan*BA0 = BAcan, where BAcan is the canonical basis of EA[2^e],
                                        // and BA0 the image of the basis of E0[2^e] through the secret isogeny
    ec_basis_t canonical_basis;         // the canonical basis of the public key curve
} secret_key_t;

/** @}
 */

/*************************** Functions *****************************/

void secret_key_init(secret_key_t *sk);

/**
 * @brief Key generation
 *
 * @param pk Output: will contain the public key
 * @param sk Output: will contain the secret key
 * @returns 1 if success, 0 otherwise
 */
int protocols_keygen(public_key_t *pk, secret_key_t *sk);

/**
 * @brief Signature computation
 *
 * @param sig Output: will contain the signature
 * @param sk secret key
 * @param pk public key
 * @param m message
 * @param l size
 * @returns 1 if success, 0 otherwise
 */
int protocols_sign(signature_t *sig, const public_key_t *pk, secret_key_t *sk, const unsigned char *m, size_t l);

/*************************** Encoding *****************************/

/** @defgroup encoding Encoding and decoding functions
 * @{
 */

/**
 * @brief Encodes a secret key as a byte array
 *
 * @param enc : Byte array to encode the secret key (including public key) in
 * @param sk : Secret key to encode
 * @param pk : Public key to encode
 */
void secret_key_to_bytes(unsigned char *enc, const secret_key_t *sk, const public_key_t *pk);

/**
 * @brief Decodes a secret key (and public key) from a byte array
 *
 * @param sk : Structure to decode the secret key in
 * @param pk : Structure to decode the public key in
 * @param enc : Byte array to decode
 */
void secret_key_from_bytes(secret_key_t *sk, public_key_t *pk, const unsigned char *enc);

/**
 * @brief libnewciphers: decodes a secret key and validates its structure.
 *
 * secret_key_from_bytes performs no validation at all; signing with a corrupted or malformed key then divides by
 * zero, loops forever or returns a signature that does not verify. This variant checks everything that can be
 * checked without the secret isogeny: canonical public-key encoding and valid curve coefficient; the ideal norm n
 * is an odd (BPSW probable) prime different from and below p; 0 <= x, y < n; (2x)^2 + (2y+1)^2 + p = 0 mod 4n
 * (the generator (2x + (2y+1)i + j)/2 has norm divisible by n, i.e. (x, y, n) is a left O0-ideal of norm n in the
 * inert form of quat_ideal_t); the basis-change matrix is invertible modulo 2 (odd determinant). It uses no
 * randomness. A key that passes may still not belong to the public key; sqisign_sign_signature catches that by
 * verifying the signature it produced.
 *
 * @returns 1 if the key is structurally valid, 0 otherwise
 */
int secret_key_from_bytes_checked(secret_key_t *sk, public_key_t *pk, const unsigned char *enc);

/** @}
 */

/** @}
 */

#endif
