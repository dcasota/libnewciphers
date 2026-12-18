/* libnewciphers - SQIsign (isogeny-based signatures, NIST additional signatures round 3, "nist-v3")
 *
 * Parameter sets (upstream variant names in parentheses):
 *   lvl1 (SQIsign_p324_3)   NIST level I
 *   lvl3 (SQIsign_p500_27)  NIST level III
 *   lvl5 (SQIsign_p664_17)  NIST level V
 *
 * Signatures are detached and of fixed length (_BYTES). All functions return 0 on success,
 * non-zero on failure (verification failure, bad length, RNG error).
 * Randomness comes from nc_randombytes(). Key generation and signing are slow (tens to hundreds of ms)
 * and not fully constant-time in the quaternion/big-integer layer (see src/sqisign/README.md). */
#ifndef NC_SQISIGN_H
#define NC_SQISIGN_H
#include "nc_common.h"
#ifdef __cplusplus
extern "C" {
#endif

#define NC_SQISIGN_LVL1_PUBLICKEYBYTES 83
#define NC_SQISIGN_LVL1_SECRETKEYBYTES 270
#define NC_SQISIGN_LVL1_BYTES 200

#define NC_SQISIGN_LVL3_PUBLICKEYBYTES 129
#define NC_SQISIGN_LVL3_SECRETKEYBYTES 417
#define NC_SQISIGN_LVL3_BYTES 306

#define NC_SQISIGN_LVL5_PUBLICKEYBYTES 169
#define NC_SQISIGN_LVL5_SECRETKEYBYTES 549
#define NC_SQISIGN_LVL5_BYTES 406

int nc_sqisign_lvl1_keypair(uint8_t *pk, uint8_t *sk);
int nc_sqisign_lvl1_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_sqisign_lvl1_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

int nc_sqisign_lvl3_keypair(uint8_t *pk, uint8_t *sk);
int nc_sqisign_lvl3_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_sqisign_lvl3_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

int nc_sqisign_lvl5_keypair(uint8_t *pk, uint8_t *sk);
int nc_sqisign_lvl5_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_sqisign_lvl5_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

#ifdef __cplusplus
}
#endif
#endif
