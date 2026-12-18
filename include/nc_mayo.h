/* libnewciphers - MAYO signature scheme (NIST Additional PQC Signatures, round 3).
 * Upstream: https://github.com/PQCMayo/MAYO-C (Apache-2.0). Portable "opt" C build.
 * Signatures are detached; sign() writes exactly NC_MAYO_<PS>_BYTES bytes. */
#ifndef NC_MAYO_H
#define NC_MAYO_H
#include "nc_common.h"
#ifdef __cplusplus
extern "C" {
#endif

/* MAYO-1 (NIST level 1) */
#define NC_MAYO_MAYO_1_PUBLICKEYBYTES 1456
#define NC_MAYO_MAYO_1_SECRETKEYBYTES 24
#define NC_MAYO_MAYO_1_BYTES 464
int nc_mayo_mayo_1_keypair(uint8_t *pk, uint8_t *sk);
int nc_mayo_mayo_1_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_mayo_mayo_1_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* MAYO-2 (NIST level 1) */
#define NC_MAYO_MAYO_2_PUBLICKEYBYTES 2928
#define NC_MAYO_MAYO_2_SECRETKEYBYTES 24
#define NC_MAYO_MAYO_2_BYTES 239
int nc_mayo_mayo_2_keypair(uint8_t *pk, uint8_t *sk);
int nc_mayo_mayo_2_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_mayo_mayo_2_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* MAYO-3 (NIST level 3) */
#define NC_MAYO_MAYO_3_PUBLICKEYBYTES 2986
#define NC_MAYO_MAYO_3_SECRETKEYBYTES 32
#define NC_MAYO_MAYO_3_BYTES 681
int nc_mayo_mayo_3_keypair(uint8_t *pk, uint8_t *sk);
int nc_mayo_mayo_3_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_mayo_mayo_3_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* MAYO-5 (NIST level 5) */
#define NC_MAYO_MAYO_5_PUBLICKEYBYTES 5554
#define NC_MAYO_MAYO_5_SECRETKEYBYTES 40
#define NC_MAYO_MAYO_5_BYTES 964
int nc_mayo_mayo_5_keypair(uint8_t *pk, uint8_t *sk);
int nc_mayo_mayo_5_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_mayo_mayo_5_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

#ifdef __cplusplus
}
#endif
#endif
