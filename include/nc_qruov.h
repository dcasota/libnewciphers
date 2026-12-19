/* libnewciphers - QR-UOV (quotient-ring UOV) signatures, NIST additional signatures round 3.
 * Upstream: https://github.com/qruov/round3 (portable "ref" build, OpenSSL replaced by portable SHAKE/AES).
 *
 * All fifteen parameter sets of the round-3 specification, suffix <ps> = <cat>q<q>l<L>_<prg>
 * (<cat> = NIST security category 1, 3 or 5):
 *   1q127l3  (q=127, L=3,  v=156,  m=54)   [primary level-1 set]
 *   1q127l10 (q=127, L=10, v=540,  m=60)     3q127l3  (v=228,  m=78)    5q127l3  (v=306,  m=105)
 *   1q31l3   (q=31,  L=3,  v=165,  m=60)     3q127l10 (v=820,  m=90)    5q127l10 (v=1040, m=110)
 *   1q31l10  (q=31,  L=10, v=600,  m=70)     3q31l3   (v=246,  m=87)    5q31l3   (v=324,  m=114)
 *   1q7l10   (q=7,   L=10, v=740,  m=100)    3q31l10  (v=890,  m=100)   5q31l10  (v=1120, m=120)
 *                                            3q7l10   (v=1100, m=140)   5q7l10   (v=1490, m=190)
 * each with public-seed expansion by AES-128-CTR (_aes, upstream default) or SHAKE128 (_shake):
 * 30 sets. Signatures are detached and of fixed size (_BYTES). Secret key = 32-byte seed.
 *
 * Signing: by default the library never signs with a rank-deficient oil system (the vinegar is
 * resampled instead; see src/qruov/README.md). Signatures are ordinary QR-UOV signatures.
 * A build with -DNC_QRUOV_SPEC_COMPAT=ON follows the specified procedure exactly.
 *
 * Return value: NC_OK (0) on success; non-zero on a NULL argument, when the system random
 * generator fails, when the internal workspace cannot be allocated, or when verification
 * fails. No function terminates the process.
 * Memory: every function allocates one workspace on the heap (wiped before it is freed);
 * stack use stays below 200 KB for the largest set. */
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

/* ---- qruov3q127L3v228m78 (aes) ---- */
#define NC_QRUOV_3Q127L3_AES_PUBLICKEYBYTES 71884
#define NC_QRUOV_3Q127L3_AES_SECRETKEYBYTES 32
#define NC_QRUOV_3Q127L3_AES_BYTES          292
int nc_qruov_3q127l3_aes_keypair(uint8_t *pk, uint8_t *sk);
int nc_qruov_3q127l3_aes_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_qruov_3q127l3_aes_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* ---- qruov3q127L3v228m78 (shake) ---- */
#define NC_QRUOV_3Q127L3_SHAKE_PUBLICKEYBYTES 71884
#define NC_QRUOV_3Q127L3_SHAKE_SECRETKEYBYTES 32
#define NC_QRUOV_3Q127L3_SHAKE_BYTES          292
int nc_qruov_3q127l3_shake_keypair(uint8_t *pk, uint8_t *sk);
int nc_qruov_3q127l3_shake_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_qruov_3q127l3_shake_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* ---- qruov3q127L10v820m90 (aes) ---- */
#define NC_QRUOV_3Q127L10_AES_PUBLICKEYBYTES 35454
#define NC_QRUOV_3Q127L10_AES_SECRETKEYBYTES 32
#define NC_QRUOV_3Q127L10_AES_BYTES          821
int nc_qruov_3q127l10_aes_keypair(uint8_t *pk, uint8_t *sk);
int nc_qruov_3q127l10_aes_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_qruov_3q127l10_aes_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* ---- qruov3q127L10v820m90 (shake) ---- */
#define NC_QRUOV_3Q127L10_SHAKE_PUBLICKEYBYTES 35454
#define NC_QRUOV_3Q127L10_SHAKE_SECRETKEYBYTES 32
#define NC_QRUOV_3Q127L10_SHAKE_BYTES          821
int nc_qruov_3q127l10_shake_keypair(uint8_t *pk, uint8_t *sk);
int nc_qruov_3q127l10_shake_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_qruov_3q127l10_shake_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* ---- qruov3q31L3v246m87 (aes) ---- */
#define NC_QRUOV_3Q31L3_AES_PUBLICKEYBYTES 70976
#define NC_QRUOV_3Q31L3_AES_SECRETKEYBYTES 32
#define NC_QRUOV_3Q31L3_AES_BYTES          233
int nc_qruov_3q31l3_aes_keypair(uint8_t *pk, uint8_t *sk);
int nc_qruov_3q31l3_aes_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_qruov_3q31l3_aes_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* ---- qruov3q31L3v246m87 (shake) ---- */
#define NC_QRUOV_3Q31L3_SHAKE_PUBLICKEYBYTES 70976
#define NC_QRUOV_3Q31L3_SHAKE_SECRETKEYBYTES 32
#define NC_QRUOV_3Q31L3_SHAKE_BYTES          233
int nc_qruov_3q31l3_shake_keypair(uint8_t *pk, uint8_t *sk);
int nc_qruov_3q31l3_shake_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_qruov_3q31l3_shake_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* ---- qruov3q31L10v890m100 (aes) ---- */
#define NC_QRUOV_3Q31L10_AES_PUBLICKEYBYTES 34391
#define NC_QRUOV_3Q31L10_AES_SECRETKEYBYTES 32
#define NC_QRUOV_3Q31L10_AES_BYTES          643
int nc_qruov_3q31l10_aes_keypair(uint8_t *pk, uint8_t *sk);
int nc_qruov_3q31l10_aes_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_qruov_3q31l10_aes_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* ---- qruov3q31L10v890m100 (shake) ---- */
#define NC_QRUOV_3Q31L10_SHAKE_PUBLICKEYBYTES 34391
#define NC_QRUOV_3Q31L10_SHAKE_SECRETKEYBYTES 32
#define NC_QRUOV_3Q31L10_SHAKE_BYTES          643
int nc_qruov_3q31l10_shake_keypair(uint8_t *pk, uint8_t *sk);
int nc_qruov_3q31l10_shake_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_qruov_3q31l10_shake_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* ---- qruov3q7L10v1100m140 (aes) ---- */
#define NC_QRUOV_3Q7L10_AES_PUBLICKEYBYTES 55141
#define NC_QRUOV_3Q7L10_AES_SECRETKEYBYTES 32
#define NC_QRUOV_3Q7L10_AES_BYTES          489
int nc_qruov_3q7l10_aes_keypair(uint8_t *pk, uint8_t *sk);
int nc_qruov_3q7l10_aes_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_qruov_3q7l10_aes_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* ---- qruov3q7L10v1100m140 (shake) ---- */
#define NC_QRUOV_3Q7L10_SHAKE_PUBLICKEYBYTES 55141
#define NC_QRUOV_3Q7L10_SHAKE_SECRETKEYBYTES 32
#define NC_QRUOV_3Q7L10_SHAKE_BYTES          489
int nc_qruov_3q7l10_shake_keypair(uint8_t *pk, uint8_t *sk);
int nc_qruov_3q7l10_shake_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_qruov_3q7l10_shake_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* ---- qruov5q127L3v306m105 (aes) ---- */
#define NC_QRUOV_5Q127L3_AES_PUBLICKEYBYTES 173660
#define NC_QRUOV_5Q127L3_AES_SECRETKEYBYTES 32
#define NC_QRUOV_5Q127L3_AES_BYTES          392
int nc_qruov_5q127l3_aes_keypair(uint8_t *pk, uint8_t *sk);
int nc_qruov_5q127l3_aes_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_qruov_5q127l3_aes_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* ---- qruov5q127L3v306m105 (shake) ---- */
#define NC_QRUOV_5Q127L3_SHAKE_PUBLICKEYBYTES 173660
#define NC_QRUOV_5Q127L3_SHAKE_SECRETKEYBYTES 32
#define NC_QRUOV_5Q127L3_SHAKE_BYTES          392
int nc_qruov_5q127l3_shake_keypair(uint8_t *pk, uint8_t *sk);
int nc_qruov_5q127l3_shake_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_qruov_5q127l3_shake_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* ---- qruov5q127L10v1040m110 (aes) ---- */
#define NC_QRUOV_5Q127L10_AES_PUBLICKEYBYTES 63541
#define NC_QRUOV_5Q127L10_AES_SECRETKEYBYTES 32
#define NC_QRUOV_5Q127L10_AES_BYTES          1039
int nc_qruov_5q127l10_aes_keypair(uint8_t *pk, uint8_t *sk);
int nc_qruov_5q127l10_aes_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_qruov_5q127l10_aes_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* ---- qruov5q127L10v1040m110 (shake) ---- */
#define NC_QRUOV_5Q127L10_SHAKE_PUBLICKEYBYTES 63541
#define NC_QRUOV_5Q127L10_SHAKE_SECRETKEYBYTES 32
#define NC_QRUOV_5Q127L10_SHAKE_BYTES          1039
int nc_qruov_5q127l10_shake_keypair(uint8_t *pk, uint8_t *sk);
int nc_qruov_5q127l10_shake_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_qruov_5q127l10_shake_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* ---- qruov5q31L3v324m114 (aes) ---- */
#define NC_QRUOV_5Q31L3_AES_PUBLICKEYBYTES 158405
#define NC_QRUOV_5Q31L3_AES_SECRETKEYBYTES 32
#define NC_QRUOV_5Q31L3_AES_BYTES          306
int nc_qruov_5q31l3_aes_keypair(uint8_t *pk, uint8_t *sk);
int nc_qruov_5q31l3_aes_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_qruov_5q31l3_aes_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* ---- qruov5q31L3v324m114 (shake) ---- */
#define NC_QRUOV_5Q31L3_SHAKE_PUBLICKEYBYTES 158405
#define NC_QRUOV_5Q31L3_SHAKE_SECRETKEYBYTES 32
#define NC_QRUOV_5Q31L3_SHAKE_BYTES          306
int nc_qruov_5q31l3_shake_keypair(uint8_t *pk, uint8_t *sk);
int nc_qruov_5q31l3_shake_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_qruov_5q31l3_shake_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* ---- qruov5q31L10v1120m120 (aes) ---- */
#define NC_QRUOV_5Q31L10_AES_PUBLICKEYBYTES 58516
#define NC_QRUOV_5Q31L10_AES_SECRETKEYBYTES 32
#define NC_QRUOV_5Q31L10_AES_BYTES          807
int nc_qruov_5q31l10_aes_keypair(uint8_t *pk, uint8_t *sk);
int nc_qruov_5q31l10_aes_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_qruov_5q31l10_aes_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* ---- qruov5q31L10v1120m120 (shake) ---- */
#define NC_QRUOV_5Q31L10_SHAKE_PUBLICKEYBYTES 58516
#define NC_QRUOV_5Q31L10_SHAKE_SECRETKEYBYTES 32
#define NC_QRUOV_5Q31L10_SHAKE_BYTES          807
int nc_qruov_5q31l10_shake_keypair(uint8_t *pk, uint8_t *sk);
int nc_qruov_5q31l10_shake_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_qruov_5q31l10_shake_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* ---- qruov5q7L10v1490m190 (aes) ---- */
#define NC_QRUOV_5Q7L10_AES_PUBLICKEYBYTES 135391
#define NC_QRUOV_5Q7L10_AES_SECRETKEYBYTES 32
#define NC_QRUOV_5Q7L10_AES_BYTES          662
int nc_qruov_5q7l10_aes_keypair(uint8_t *pk, uint8_t *sk);
int nc_qruov_5q7l10_aes_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_qruov_5q7l10_aes_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* ---- qruov5q7L10v1490m190 (shake) ---- */
#define NC_QRUOV_5Q7L10_SHAKE_PUBLICKEYBYTES 135391
#define NC_QRUOV_5Q7L10_SHAKE_SECRETKEYBYTES 32
#define NC_QRUOV_5Q7L10_SHAKE_BYTES          662
int nc_qruov_5q7l10_shake_keypair(uint8_t *pk, uint8_t *sk);
int nc_qruov_5q7l10_shake_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_qruov_5q7l10_shake_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

#ifdef __cplusplus
}
#endif
#endif
