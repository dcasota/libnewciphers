/* libnewciphers - MQOM (MQ on my Mind) post-quantum signature, round-3 version (MQOM v3.0.0).
 *
 * MPC-in-the-head (VOLE-in-the-head style) signature based on the unstructured multivariate
 * quadratic (MQ) problem. Upstream: https://mqom.org , https://github.com/mqom/mqom-v3 (tag v3.0.0,
 * identical to the NIST round-3 submission package). Portable reference build (no SIMD).
 *
 * NIST security category 1 parameter sets (all six upstream L1 instances):
 *   cat1_gf16_fast_ct / cat1_gf16_fast_ot    : GF(16) base field, "fast" trade-off
 *   cat1_gf16_short_ct / cat1_gf16_short_ot  : GF(16) base field, "short" trade-off (balanced)
 *   cat1_gf2_shorter_ct / cat1_gf2_shorter_ot: GF(2) base field, "shorter" signatures
 * "_ct" = Correlated-Trees BLC variant, "_ot" = One-Tree BLC variant.
 *
 * API: detached signatures. All functions return 0 on success, non-zero on failure
 * (including signature verification failure). Signatures are fixed-size (_BYTES). */
#ifndef NC_MQOM_H
#define NC_MQOM_H
#include "nc_common.h"
#ifdef __cplusplus
extern "C" {
#endif

/* MQOM3-L1-gf16-fast-ct */
#define NC_MQOM_CAT1_GF16_FAST_CT_PUBLICKEYBYTES 64
#define NC_MQOM_CAT1_GF16_FAST_CT_SECRETKEYBYTES 96
#define NC_MQOM_CAT1_GF16_FAST_CT_BYTES 3316
int nc_mqom_cat1_gf16_fast_ct_keypair(uint8_t *pk, uint8_t *sk);
int nc_mqom_cat1_gf16_fast_ct_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_mqom_cat1_gf16_fast_ct_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* MQOM3-L1-gf16-fast-ot */
#define NC_MQOM_CAT1_GF16_FAST_OT_PUBLICKEYBYTES 64
#define NC_MQOM_CAT1_GF16_FAST_OT_SECRETKEYBYTES 96
#define NC_MQOM_CAT1_GF16_FAST_OT_BYTES 3316
int nc_mqom_cat1_gf16_fast_ot_keypair(uint8_t *pk, uint8_t *sk);
int nc_mqom_cat1_gf16_fast_ot_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_mqom_cat1_gf16_fast_ot_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* MQOM3-L1-gf16-short-ct */
#define NC_MQOM_CAT1_GF16_SHORT_CT_PUBLICKEYBYTES 64
#define NC_MQOM_CAT1_GF16_SHORT_CT_SECRETKEYBYTES 96
#define NC_MQOM_CAT1_GF16_SHORT_CT_BYTES 2932
int nc_mqom_cat1_gf16_short_ct_keypair(uint8_t *pk, uint8_t *sk);
int nc_mqom_cat1_gf16_short_ct_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_mqom_cat1_gf16_short_ct_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* MQOM3-L1-gf16-short-ot */
#define NC_MQOM_CAT1_GF16_SHORT_OT_PUBLICKEYBYTES 64
#define NC_MQOM_CAT1_GF16_SHORT_OT_SECRETKEYBYTES 96
#define NC_MQOM_CAT1_GF16_SHORT_OT_BYTES 2932
int nc_mqom_cat1_gf16_short_ot_keypair(uint8_t *pk, uint8_t *sk);
int nc_mqom_cat1_gf16_short_ot_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_mqom_cat1_gf16_short_ot_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* MQOM3-L1-gf2-shorter-ct */
#define NC_MQOM_CAT1_GF2_SHORTER_CT_PUBLICKEYBYTES 52
#define NC_MQOM_CAT1_GF2_SHORTER_CT_SECRETKEYBYTES 72
#define NC_MQOM_CAT1_GF2_SHORTER_CT_BYTES 2492
int nc_mqom_cat1_gf2_shorter_ct_keypair(uint8_t *pk, uint8_t *sk);
int nc_mqom_cat1_gf2_shorter_ct_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_mqom_cat1_gf2_shorter_ct_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* MQOM3-L1-gf2-shorter-ot */
#define NC_MQOM_CAT1_GF2_SHORTER_OT_PUBLICKEYBYTES 52
#define NC_MQOM_CAT1_GF2_SHORTER_OT_SECRETKEYBYTES 72
#define NC_MQOM_CAT1_GF2_SHORTER_OT_BYTES 2492
int nc_mqom_cat1_gf2_shorter_ot_keypair(uint8_t *pk, uint8_t *sk);
int nc_mqom_cat1_gf2_shorter_ot_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_mqom_cat1_gf2_shorter_ot_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

#ifdef __cplusplus
}
#endif
#endif
