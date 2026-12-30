/* libnewciphers - Classic McEliece KEM
 *
 * Code-based KEM (Niederreiter form of McEliece with binary Goppa codes). Specification:
 * "Classic McEliece: conservative code-based cryptography: cryptosystem specification",
 * 2022-10-23 (NIST round 4); the ISO standard of June 2026 is compatible with it
 * (classic.mceliece.org/iso.html). Backed by the portable "vec" implementation of
 * libmceliece-20260622 (public domain), the official Classic McEliece integration.
 *
 * Parameter sets: mceliece348864, 460896, 6688128, 6960119, 8192128 and their "f" variants.
 * An f variant has the same sizes, encapsulation and decapsulation; its key generation uses
 * the "semi-systematic form", which fails less often and is faster, and gives other keys for
 * the same random bytes (the f sets have their own known answers). The "pc" (plaintext
 * confirmation) variants are not included.
 *
 * Public keys are large (261,120 to 1,357,824 bytes). keypair allocates one heap buffer for
 * the matrices of the systematic form (411,648 to 2,050,048 bytes, see src/mceliece/README.md)
 * and returns non-zero if that allocation fails. Key generation is slow (src/mceliece/README.md
 * has measured times).
 *
 * keypair/encaps draw randomness from nc_randombytes(). decaps uses implicit rejection: a
 * ciphertext that does not decode yields a pseudorandom shared secret and still returns 0.
 * All functions return 0 on success and non-zero on failure (RNG failure, allocation
 * failure, or for mceliece6960119{,f} a public key or ciphertext whose padding bits are not
 * zero; such inputs are not valid encodings, and the outputs are then zero).
 */
#ifndef NC_MCELIECE_H
#define NC_MCELIECE_H
#include "nc_common.h"
#ifdef __cplusplus
extern "C" {
#endif

/* ---- mceliece348864 ---- */
#define NC_MCELIECE_348864_PUBLICKEYBYTES  261120
#define NC_MCELIECE_348864_SECRETKEYBYTES  6492
#define NC_MCELIECE_348864_CIPHERTEXTBYTES 96
#define NC_MCELIECE_348864_BYTES           32
int nc_mceliece_348864_keypair(uint8_t *pk, uint8_t *sk);
int nc_mceliece_348864_encaps(uint8_t *ct, uint8_t *ss, const uint8_t *pk);
int nc_mceliece_348864_decaps(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);

/* ---- mceliece348864f ---- */
#define NC_MCELIECE_348864F_PUBLICKEYBYTES  261120
#define NC_MCELIECE_348864F_SECRETKEYBYTES  6492
#define NC_MCELIECE_348864F_CIPHERTEXTBYTES 96
#define NC_MCELIECE_348864F_BYTES           32
int nc_mceliece_348864f_keypair(uint8_t *pk, uint8_t *sk);
int nc_mceliece_348864f_encaps(uint8_t *ct, uint8_t *ss, const uint8_t *pk);
int nc_mceliece_348864f_decaps(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);

/* ---- mceliece460896 ---- */
#define NC_MCELIECE_460896_PUBLICKEYBYTES  524160
#define NC_MCELIECE_460896_SECRETKEYBYTES  13608
#define NC_MCELIECE_460896_CIPHERTEXTBYTES 156
#define NC_MCELIECE_460896_BYTES           32
int nc_mceliece_460896_keypair(uint8_t *pk, uint8_t *sk);
int nc_mceliece_460896_encaps(uint8_t *ct, uint8_t *ss, const uint8_t *pk);
int nc_mceliece_460896_decaps(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);

/* ---- mceliece460896f ---- */
#define NC_MCELIECE_460896F_PUBLICKEYBYTES  524160
#define NC_MCELIECE_460896F_SECRETKEYBYTES  13608
#define NC_MCELIECE_460896F_CIPHERTEXTBYTES 156
#define NC_MCELIECE_460896F_BYTES           32
int nc_mceliece_460896f_keypair(uint8_t *pk, uint8_t *sk);
int nc_mceliece_460896f_encaps(uint8_t *ct, uint8_t *ss, const uint8_t *pk);
int nc_mceliece_460896f_decaps(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);

/* ---- mceliece6688128 ---- */
#define NC_MCELIECE_6688128_PUBLICKEYBYTES  1044992
#define NC_MCELIECE_6688128_SECRETKEYBYTES  13932
#define NC_MCELIECE_6688128_CIPHERTEXTBYTES 208
#define NC_MCELIECE_6688128_BYTES           32
int nc_mceliece_6688128_keypair(uint8_t *pk, uint8_t *sk);
int nc_mceliece_6688128_encaps(uint8_t *ct, uint8_t *ss, const uint8_t *pk);
int nc_mceliece_6688128_decaps(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);

/* ---- mceliece6688128f ---- */
#define NC_MCELIECE_6688128F_PUBLICKEYBYTES  1044992
#define NC_MCELIECE_6688128F_SECRETKEYBYTES  13932
#define NC_MCELIECE_6688128F_CIPHERTEXTBYTES 208
#define NC_MCELIECE_6688128F_BYTES           32
int nc_mceliece_6688128f_keypair(uint8_t *pk, uint8_t *sk);
int nc_mceliece_6688128f_encaps(uint8_t *ct, uint8_t *ss, const uint8_t *pk);
int nc_mceliece_6688128f_decaps(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);

/* ---- mceliece6960119 ---- */
#define NC_MCELIECE_6960119_PUBLICKEYBYTES  1047319
#define NC_MCELIECE_6960119_SECRETKEYBYTES  13948
#define NC_MCELIECE_6960119_CIPHERTEXTBYTES 194
#define NC_MCELIECE_6960119_BYTES           32
int nc_mceliece_6960119_keypair(uint8_t *pk, uint8_t *sk);
int nc_mceliece_6960119_encaps(uint8_t *ct, uint8_t *ss, const uint8_t *pk);
int nc_mceliece_6960119_decaps(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);

/* ---- mceliece6960119f ---- */
#define NC_MCELIECE_6960119F_PUBLICKEYBYTES  1047319
#define NC_MCELIECE_6960119F_SECRETKEYBYTES  13948
#define NC_MCELIECE_6960119F_CIPHERTEXTBYTES 194
#define NC_MCELIECE_6960119F_BYTES           32
int nc_mceliece_6960119f_keypair(uint8_t *pk, uint8_t *sk);
int nc_mceliece_6960119f_encaps(uint8_t *ct, uint8_t *ss, const uint8_t *pk);
int nc_mceliece_6960119f_decaps(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);

/* ---- mceliece8192128 ---- */
#define NC_MCELIECE_8192128_PUBLICKEYBYTES  1357824
#define NC_MCELIECE_8192128_SECRETKEYBYTES  14120
#define NC_MCELIECE_8192128_CIPHERTEXTBYTES 208
#define NC_MCELIECE_8192128_BYTES           32
int nc_mceliece_8192128_keypair(uint8_t *pk, uint8_t *sk);
int nc_mceliece_8192128_encaps(uint8_t *ct, uint8_t *ss, const uint8_t *pk);
int nc_mceliece_8192128_decaps(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);

/* ---- mceliece8192128f ---- */
#define NC_MCELIECE_8192128F_PUBLICKEYBYTES  1357824
#define NC_MCELIECE_8192128F_SECRETKEYBYTES  14120
#define NC_MCELIECE_8192128F_CIPHERTEXTBYTES 208
#define NC_MCELIECE_8192128F_BYTES           32
int nc_mceliece_8192128f_keypair(uint8_t *pk, uint8_t *sk);
int nc_mceliece_8192128f_encaps(uint8_t *ct, uint8_t *ss, const uint8_t *pk);
int nc_mceliece_8192128f_decaps(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);
#ifdef __cplusplus
}
#endif
#endif
