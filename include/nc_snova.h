/* libnewciphers - SNOVA signature scheme (NIST Additional Signatures, round 3, SNOVA v3.1).
 * Parameter sets (NIST security level I, public key expanded with SHAKE):
 *   SNOVA_I_K  (v,o,q,l,r,m1) = (29,3,16,4,8,5)  smallest public key
 *   SNOVA_I_B  (v,o,q,l,r,m1) = (27,4,16,4,6,5)  balanced
 *   SNOVA_I_S  (v,o,q,l,r,m1) = (27,5,16,4,4,5)  smallest signature
 * Signatures are detached and of fixed length; all functions return 0 on success. */
#ifndef NC_SNOVA_H
#define NC_SNOVA_H
#include "nc_common.h"
#ifdef __cplusplus
extern "C" {
#endif

#define NC_SNOVA_I_K_PUBLICKEYBYTES 376
#define NC_SNOVA_I_K_SECRETKEYBYTES 96
#define NC_SNOVA_I_K_BYTES 528

#define NC_SNOVA_I_B_PUBLICKEYBYTES 656
#define NC_SNOVA_I_B_SECRETKEYBYTES 96
#define NC_SNOVA_I_B_BYTES 388

#define NC_SNOVA_I_S_PUBLICKEYBYTES 1016
#define NC_SNOVA_I_S_SECRETKEYBYTES 96
#define NC_SNOVA_I_S_BYTES 272

int nc_snova_i_k_keypair(uint8_t *pk, uint8_t *sk);
int nc_snova_i_k_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_snova_i_k_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

int nc_snova_i_b_keypair(uint8_t *pk, uint8_t *sk);
int nc_snova_i_b_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_snova_i_b_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

int nc_snova_i_s_keypair(uint8_t *pk, uint8_t *sk);
int nc_snova_i_s_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_snova_i_s_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

#ifdef __cplusplus
}
#endif
#endif
