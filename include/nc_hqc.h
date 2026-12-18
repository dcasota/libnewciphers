/* libnewciphers - HQC (Hamming Quasi-Cyclic) KEM
 *
 * Code-based KEM selected by NIST (March 2025) for standardization (draft FIPS 207).
 * Backed by the official HQC reference implementation v5.1.1 (public domain).
 * Parameter sets: HQC-1 (NIST level 1), HQC-3 (level 3), HQC-5 (level 5).
 *
 * keypair/encaps draw randomness from nc_randombytes(). decaps uses implicit
 * rejection: an invalid ciphertext yields a pseudorandom shared secret and still
 * returns 0. All functions return 0 on success, non-zero on failure (RNG error).
 */
#ifndef NC_HQC_H
#define NC_HQC_H
#include "nc_common.h"
#ifdef __cplusplus
extern "C" {
#endif

/* ---- HQC-1 ---- */
#define NC_HQC_1_PUBLICKEYBYTES  2241
#define NC_HQC_1_SECRETKEYBYTES  32
#define NC_HQC_1_CIPHERTEXTBYTES 4433
#define NC_HQC_1_BYTES           32
int nc_hqc_1_keypair(uint8_t *pk, uint8_t *sk);
int nc_hqc_1_encaps(uint8_t *ct, uint8_t *ss, const uint8_t *pk);
int nc_hqc_1_decaps(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);

/* ---- HQC-3 ---- */
#define NC_HQC_3_PUBLICKEYBYTES  4514
#define NC_HQC_3_SECRETKEYBYTES  32
#define NC_HQC_3_CIPHERTEXTBYTES 8978
#define NC_HQC_3_BYTES           32
int nc_hqc_3_keypair(uint8_t *pk, uint8_t *sk);
int nc_hqc_3_encaps(uint8_t *ct, uint8_t *ss, const uint8_t *pk);
int nc_hqc_3_decaps(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);

/* ---- HQC-5 ---- */
#define NC_HQC_5_PUBLICKEYBYTES  7237
#define NC_HQC_5_SECRETKEYBYTES  32
#define NC_HQC_5_CIPHERTEXTBYTES 14421
#define NC_HQC_5_BYTES           32
int nc_hqc_5_keypair(uint8_t *pk, uint8_t *sk);
int nc_hqc_5_encaps(uint8_t *ct, uint8_t *ss, const uint8_t *pk);
int nc_hqc_5_decaps(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);

#ifdef __cplusplus
}
#endif
#endif
