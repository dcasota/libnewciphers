/* libnewciphers - UOV (Unbalanced Oil and Vinegar) signatures, NIST additional signatures round 3.
 * Upstream: https://github.com/pqov/pqov (portable reference build).
 *
 * All twelve parameter sets of the round-3 specification (suffix of every function / macro):
 *   ip,  ip_pkc,  ip_pkc_skc    uov-Ip  (n=119, m=45, GF(256)), NIST level 1  [primary]
 *   is,  is_pkc,  is_pkc_skc    uov-Is  (n=160, m=64, GF(16)),  NIST level 1
 *   iii, iii_pkc, iii_pkc_skc   uov-III (n=193, m=72, GF(256)), NIST level 3
 *   v,   v_pkc,   v_pkc_skc     uov-V   (n=259, m=96, GF(256)), NIST level 5
 * Key formats: classic = expanded pk and sk; _pkc = compressed pk (16-byte seed + P3), expanded
 * sk; _pkc_skc = compressed pk and a 32-byte secret seed. The compressed formats are the ones
 * to deploy when key size matters; they cost one key expansion per verify (_pkc) or per
 * sign/verify (_pkc_skc).
 * Signatures are detached and of fixed size (_BYTES).
 *
 * Return value: NC_OK (0) on success; non-zero on a NULL argument, when the system random
 * generator fails, when an internal allocation fails, or when verification fails. No function
 * terminates the process.
 * Memory: expanded keys are 0.3 - 3.2 MB: allocate them on the heap. The _pkc/_pkc_skc
 * functions allocate one expanded key internally (wiped before it is freed). Stack use of
 * every function stays below 64 KB. */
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

/* ---- uov-III (classic) ---- */
#define NC_UOV_III_PUBLICKEYBYTES 1347912
#define NC_UOV_III_SECRETKEYBYTES 1167440
#define NC_UOV_III_BYTES          209
int nc_uov_iii_keypair(uint8_t *pk, uint8_t *sk);
int nc_uov_iii_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_uov_iii_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* ---- uov-III-pkc ---- */
#define NC_UOV_III_PKC_PUBLICKEYBYTES 189232
#define NC_UOV_III_PKC_SECRETKEYBYTES 1167440
#define NC_UOV_III_PKC_BYTES          209
int nc_uov_iii_pkc_keypair(uint8_t *pk, uint8_t *sk);
int nc_uov_iii_pkc_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_uov_iii_pkc_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* ---- uov-III-pkc-skc ---- */
#define NC_UOV_III_PKC_SKC_PUBLICKEYBYTES 189232
#define NC_UOV_III_PKC_SKC_SECRETKEYBYTES 32
#define NC_UOV_III_PKC_SKC_BYTES          209
int nc_uov_iii_pkc_skc_keypair(uint8_t *pk, uint8_t *sk);
int nc_uov_iii_pkc_skc_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_uov_iii_pkc_skc_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* ---- uov-V (classic) ---- */
#define NC_UOV_V_PUBLICKEYBYTES 3232320
#define NC_UOV_V_SECRETKEYBYTES 2801024
#define NC_UOV_V_BYTES          275
int nc_uov_v_keypair(uint8_t *pk, uint8_t *sk);
int nc_uov_v_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_uov_v_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* ---- uov-V-pkc ---- */
#define NC_UOV_V_PKC_PUBLICKEYBYTES 446992
#define NC_UOV_V_PKC_SECRETKEYBYTES 2801024
#define NC_UOV_V_PKC_BYTES          275
int nc_uov_v_pkc_keypair(uint8_t *pk, uint8_t *sk);
int nc_uov_v_pkc_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_uov_v_pkc_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* ---- uov-V-pkc-skc ---- */
#define NC_UOV_V_PKC_SKC_PUBLICKEYBYTES 446992
#define NC_UOV_V_PKC_SKC_SECRETKEYBYTES 32
#define NC_UOV_V_PKC_SKC_BYTES          275
int nc_uov_v_pkc_skc_keypair(uint8_t *pk, uint8_t *sk);
int nc_uov_v_pkc_skc_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_uov_v_pkc_skc_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

#ifdef __cplusplus
}
#endif
#endif
