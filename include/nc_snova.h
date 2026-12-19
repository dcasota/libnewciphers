/* libnewciphers - SNOVA signature scheme (NIST Additional Signatures, round 3, SNOVA v3.1).
 * All nine parameter sets of the specification whose public key is expanded with SHAKE
 * (q = 16), (v, o, q, l, r, m1):
 *   SNOVA_I_K   (29, 3, 16, 4, 8, 5)   level 1, smallest public key
 *   SNOVA_I_B   (27, 4, 16, 4, 6, 5)   level 1, balanced
 *   SNOVA_I_S   (27, 5, 16, 4, 4, 5)   level 1, smallest signature
 *   SNOVA_III_K (38, 4, 16, 4, 8, 7)   level 3
 *   SNOVA_III_B (38, 5, 16, 4, 6, 7)   level 3
 *   SNOVA_III_S (38, 6, 16, 4, 5, 7)   level 3
 *   SNOVA_V_K   (40, 4, 16, 5, 8, 6)   level 5
 *   SNOVA_V_B   (40, 5, 16, 5, 6, 6)   level 5
 *   SNOVA_V_S   (40, 6, 16, 5, 5, 6)   level 5
 * Not included: the nine *_AES variants (same sets, public key expanded with AES-128-CTR).
 * Signatures are detached and of fixed length.
 *
 * Return value: NC_OK (0) on success; non-zero on a NULL argument, when the system random
 * generator fails, when an internal allocation fails, or when verification fails. No function
 * terminates the process or keeps global state; all functions are thread-safe.
 * Memory: the working storage (0.3 MB for level I up to about 1.5 MB for level V) is taken
 * from the heap and wiped before it is freed; stack use stays below 128 KB. */
#ifndef NC_SNOVA_H
#define NC_SNOVA_H
#include "nc_common.h"
#ifdef __cplusplus
extern "C" {
#endif

/* ---- SNOVA_I_K ---- */
#define NC_SNOVA_I_K_PUBLICKEYBYTES 376
#define NC_SNOVA_I_K_SECRETKEYBYTES 96
#define NC_SNOVA_I_K_BYTES 528
int nc_snova_i_k_keypair(uint8_t *pk, uint8_t *sk);
int nc_snova_i_k_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_snova_i_k_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* ---- SNOVA_I_B ---- */
#define NC_SNOVA_I_B_PUBLICKEYBYTES 656
#define NC_SNOVA_I_B_SECRETKEYBYTES 96
#define NC_SNOVA_I_B_BYTES 388
int nc_snova_i_b_keypair(uint8_t *pk, uint8_t *sk);
int nc_snova_i_b_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_snova_i_b_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* ---- SNOVA_I_S ---- */
#define NC_SNOVA_I_S_PUBLICKEYBYTES 1016
#define NC_SNOVA_I_S_SECRETKEYBYTES 96
#define NC_SNOVA_I_S_BYTES 272
int nc_snova_i_s_keypair(uint8_t *pk, uint8_t *sk);
int nc_snova_i_s_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_snova_i_s_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* ---- SNOVA_III_K ---- */
#define NC_SNOVA_III_K_PUBLICKEYBYTES 912
#define NC_SNOVA_III_K_SECRETKEYBYTES 96
#define NC_SNOVA_III_K_BYTES 688
int nc_snova_iii_k_keypair(uint8_t *pk, uint8_t *sk);
int nc_snova_iii_k_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_snova_iii_k_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* ---- SNOVA_III_B ---- */
#define NC_SNOVA_III_B_PUBLICKEYBYTES 1416
#define NC_SNOVA_III_B_SECRETKEYBYTES 96
#define NC_SNOVA_III_B_BYTES 532
int nc_snova_iii_b_keypair(uint8_t *pk, uint8_t *sk);
int nc_snova_iii_b_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_snova_iii_b_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* ---- SNOVA_III_S ---- */
#define NC_SNOVA_III_S_PUBLICKEYBYTES 2032
#define NC_SNOVA_III_S_SECRETKEYBYTES 96
#define NC_SNOVA_III_S_BYTES 456
int nc_snova_iii_s_keypair(uint8_t *pk, uint8_t *sk);
int nc_snova_iii_s_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_snova_iii_s_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* ---- SNOVA_V_K ---- */
#define NC_SNOVA_V_K_PUBLICKEYBYTES 1216
#define NC_SNOVA_V_K_SECRETKEYBYTES 96
#define NC_SNOVA_V_K_BYTES 896
int nc_snova_v_k_keypair(uint8_t *pk, uint8_t *sk);
int nc_snova_v_k_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_snova_v_k_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* ---- SNOVA_V_B ---- */
#define NC_SNOVA_V_B_PUBLICKEYBYTES 1891
#define NC_SNOVA_V_B_SECRETKEYBYTES 96
#define NC_SNOVA_V_B_BYTES 691
int nc_snova_v_b_keypair(uint8_t *pk, uint8_t *sk);
int nc_snova_v_b_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_snova_v_b_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* ---- SNOVA_V_S ---- */
#define NC_SNOVA_V_S_PUBLICKEYBYTES 2716
#define NC_SNOVA_V_S_SECRETKEYBYTES 96
#define NC_SNOVA_V_S_BYTES 591
int nc_snova_v_s_keypair(uint8_t *pk, uint8_t *sk);
int nc_snova_v_s_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_snova_v_s_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

#ifdef __cplusplus
}
#endif
#endif
