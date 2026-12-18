/* libnewciphers - UOV (Unbalanced Oil and Vinegar) signatures, NIST additional signatures round 3.
 * Upstream: https://github.com/pqov/pqov (portable reference build).
 *
 * Parameter sets (suffix of every function / macro):
 *   ip, ip_pkc, ip_pkc_skc   uov-Ip  (n=119, m=45, GF(256)), NIST level 1  [primary]
 *   is, is_pkc, is_pkc_skc   uov-Is  (n=160, m=64, GF(16)),  NIST level 1
 * Variants: classic = expanded pk/sk; _pkc = compressed pk; _pkc_skc = compressed pk + 32-byte sk seed.
 * Signatures are detached and of fixed size (_BYTES).
 * NOTE: classic public keys are ~300-400 KB and secret keys ~280-350 KB: allocate them on the heap.
 *       Signing/verification also use some heap internally for the _pkc/_skc variants. */
#ifndef NC_UOV_H
#define NC_UOV_H
#include "nc_common.h"
#ifdef __cplusplus
extern "C" {
#endif

/* ---- uov-Ip (classic) ---- */
#define NC_UOV_IP_PUBLICKEYBYTES 321300
#define NC_UOV_IP_SECRETKEYBYTES 278087
#define NC_UOV_IP_BYTES          135
int nc_uov_ip_keypair(uint8_t *pk, uint8_t *sk);
int nc_uov_ip_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_uov_ip_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* ---- uov-Ip-pkc ---- */
#define NC_UOV_IP_PKC_PUBLICKEYBYTES 46591
#define NC_UOV_IP_PKC_SECRETKEYBYTES 278087
#define NC_UOV_IP_PKC_BYTES          135
int nc_uov_ip_pkc_keypair(uint8_t *pk, uint8_t *sk);
int nc_uov_ip_pkc_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_uov_ip_pkc_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* ---- uov-Ip-pkc-skc ---- */
#define NC_UOV_IP_PKC_SKC_PUBLICKEYBYTES 46591
#define NC_UOV_IP_PKC_SKC_SECRETKEYBYTES 32
#define NC_UOV_IP_PKC_SKC_BYTES          135
int nc_uov_ip_pkc_skc_keypair(uint8_t *pk, uint8_t *sk);
int nc_uov_ip_pkc_skc_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_uov_ip_pkc_skc_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* ---- uov-Is (classic) ---- */
#define NC_UOV_IS_PUBLICKEYBYTES 412160
#define NC_UOV_IS_SECRETKEYBYTES 348704
#define NC_UOV_IS_BYTES          96
int nc_uov_is_keypair(uint8_t *pk, uint8_t *sk);
int nc_uov_is_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_uov_is_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* ---- uov-Is-pkc ---- */
#define NC_UOV_IS_PKC_PUBLICKEYBYTES 66576
#define NC_UOV_IS_PKC_SECRETKEYBYTES 348704
#define NC_UOV_IS_PKC_BYTES          96
int nc_uov_is_pkc_keypair(uint8_t *pk, uint8_t *sk);
int nc_uov_is_pkc_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_uov_is_pkc_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* ---- uov-Is-pkc-skc ---- */
#define NC_UOV_IS_PKC_SKC_PUBLICKEYBYTES 66576
#define NC_UOV_IS_PKC_SKC_SECRETKEYBYTES 32
#define NC_UOV_IS_PKC_SKC_BYTES          96
int nc_uov_is_pkc_skc_keypair(uint8_t *pk, uint8_t *sk);
int nc_uov_is_pkc_skc_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_uov_is_pkc_skc_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

#ifdef __cplusplus
}
#endif
#endif
