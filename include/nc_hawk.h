/* libnewciphers - HAWK signature scheme (lattice isomorphism problem).
 * Detached signatures. HAWK-512 = NIST level I, HAWK-1024 = NIST level V.
 * NOTE: HAWK was withdrawn by its authors from the NIST additional-signature
 * process on 2026-07-29 (new key-recovery attack); see src/hawk/README.md. */
#ifndef NC_HAWK_H
#define NC_HAWK_H
#include "nc_common.h"
#ifdef __cplusplus
extern "C" {
#endif

#define NC_HAWK_512_PUBLICKEYBYTES   1024
#define NC_HAWK_512_SECRETKEYBYTES   184
#define NC_HAWK_512_BYTES            555

#define NC_HAWK_1024_PUBLICKEYBYTES  2440
#define NC_HAWK_1024_SECRETKEYBYTES  360
#define NC_HAWK_1024_BYTES           1221

int nc_hawk_512_keypair(uint8_t *pk, uint8_t *sk);
int nc_hawk_512_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_hawk_512_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

int nc_hawk_1024_keypair(uint8_t *pk, uint8_t *sk);
int nc_hawk_1024_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_hawk_1024_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

#ifdef __cplusplus
}
#endif
#endif
