/* libnewciphers - QR-UOV (quotient-ring UOV) signatures, NIST additional signatures round 3.
 * Upstream: https://github.com/qruov/round3 (portable "ref" build, OpenSSL replaced by portable SHAKE/AES).
 *
 * Parameter sets (all NIST security level 1), suffix <ps> = <cat>q<q>l<L>_<prg>:
 *   1q127l3  (q=127, L=3,  v=156, m=54)   [primary L1 set, "qruov1q127L3v156m54"]
 *   1q127l10 (q=127, L=10, v=540, m=60)
 *   1q31l3   (q=31,  L=3,  v=165, m=60)
 *   1q31l10  (q=31,  L=10, v=600, m=70)
 *   1q7l10   (q=7,   L=10, v=740, m=100)
 * each with public-seed expansion by AES-128-CTR (_aes, upstream default) or SHAKE128 (_shake).
 * Signatures are detached and of fixed size (_BYTES). Secret key = 32-byte seed.
 * NOTE: signing is NOT constant time in the upstream reference code (see upstream README). */
#ifndef NC_QRUOV_H
#define NC_QRUOV_H
#include "nc_common.h"
#ifdef __cplusplus
extern "C" {
#endif

/* ---- qruov1q127L3v156m54 (aes) ---- */
#define NC_QRUOV_1Q127L3_AES_PUBLICKEYBYTES 24256
#define NC_QRUOV_1Q127L3_AES_SECRETKEYBYTES 32
#define NC_QRUOV_1Q127L3_AES_BYTES          200
int nc_qruov_1q127l3_aes_keypair(uint8_t *pk, uint8_t *sk);
int nc_qruov_1q127l3_aes_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_qruov_1q127l3_aes_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* ---- qruov1q127L3v156m54 (shake) ---- */
#define NC_QRUOV_1Q127L3_SHAKE_PUBLICKEYBYTES 24256
#define NC_QRUOV_1Q127L3_SHAKE_SECRETKEYBYTES 32
#define NC_QRUOV_1Q127L3_SHAKE_BYTES          200
int nc_qruov_1q127l3_shake_keypair(uint8_t *pk, uint8_t *sk);
int nc_qruov_1q127l3_shake_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_qruov_1q127l3_shake_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* ---- qruov1q127L10v540m60 (aes) ---- */
#define NC_QRUOV_1Q127L10_AES_PUBLICKEYBYTES 11041
#define NC_QRUOV_1Q127L10_AES_SECRETKEYBYTES 32
#define NC_QRUOV_1Q127L10_AES_BYTES          541
int nc_qruov_1q127l10_aes_keypair(uint8_t *pk, uint8_t *sk);
int nc_qruov_1q127l10_aes_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_qruov_1q127l10_aes_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* ---- qruov1q127L10v540m60 (shake) ---- */
#define NC_QRUOV_1Q127L10_SHAKE_PUBLICKEYBYTES 11041
#define NC_QRUOV_1Q127L10_SHAKE_SECRETKEYBYTES 32
#define NC_QRUOV_1Q127L10_SHAKE_BYTES          541
int nc_qruov_1q127l10_shake_keypair(uint8_t *pk, uint8_t *sk);
int nc_qruov_1q127l10_shake_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_qruov_1q127l10_shake_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* ---- qruov1q31L3v165m60 (aes) ---- */
#define NC_QRUOV_1Q31L3_AES_PUBLICKEYBYTES 23641
#define NC_QRUOV_1Q31L3_AES_SECRETKEYBYTES 32
#define NC_QRUOV_1Q31L3_AES_BYTES          157
int nc_qruov_1q31l3_aes_keypair(uint8_t *pk, uint8_t *sk);
int nc_qruov_1q31l3_aes_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_qruov_1q31l3_aes_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* ---- qruov1q31L3v165m60 (shake) ---- */
#define NC_QRUOV_1Q31L3_SHAKE_PUBLICKEYBYTES 23641
#define NC_QRUOV_1Q31L3_SHAKE_SECRETKEYBYTES 32
#define NC_QRUOV_1Q31L3_SHAKE_BYTES          157
int nc_qruov_1q31l3_shake_keypair(uint8_t *pk, uint8_t *sk);
int nc_qruov_1q31l3_shake_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_qruov_1q31l3_shake_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* ---- qruov1q31L10v600m70 (aes) ---- */
#define NC_QRUOV_1Q31L10_AES_PUBLICKEYBYTES 12266
#define NC_QRUOV_1Q31L10_AES_SECRETKEYBYTES 32
#define NC_QRUOV_1Q31L10_AES_BYTES          435
int nc_qruov_1q31l10_aes_keypair(uint8_t *pk, uint8_t *sk);
int nc_qruov_1q31l10_aes_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_qruov_1q31l10_aes_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* ---- qruov1q31L10v600m70 (shake) ---- */
#define NC_QRUOV_1Q31L10_SHAKE_PUBLICKEYBYTES 12266
#define NC_QRUOV_1Q31L10_SHAKE_SECRETKEYBYTES 32
#define NC_QRUOV_1Q31L10_SHAKE_BYTES          435
int nc_qruov_1q31l10_shake_keypair(uint8_t *pk, uint8_t *sk);
int nc_qruov_1q31l10_shake_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_qruov_1q31l10_shake_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* ---- qruov1q7L10v740m100 (aes) ---- */
#define NC_QRUOV_1Q7L10_AES_PUBLICKEYBYTES 20641
#define NC_QRUOV_1Q7L10_AES_SECRETKEYBYTES 32
#define NC_QRUOV_1Q7L10_AES_BYTES          331
int nc_qruov_1q7l10_aes_keypair(uint8_t *pk, uint8_t *sk);
int nc_qruov_1q7l10_aes_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_qruov_1q7l10_aes_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* ---- qruov1q7L10v740m100 (shake) ---- */
#define NC_QRUOV_1Q7L10_SHAKE_PUBLICKEYBYTES 20641
#define NC_QRUOV_1Q7L10_SHAKE_SECRETKEYBYTES 32
#define NC_QRUOV_1Q7L10_SHAKE_BYTES          331
int nc_qruov_1q7l10_shake_keypair(uint8_t *pk, uint8_t *sk);
int nc_qruov_1q7l10_shake_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_qruov_1q7l10_shake_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

#ifdef __cplusplus
}
#endif
#endif
