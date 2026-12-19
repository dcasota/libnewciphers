/* libnewciphers - MQOM (MQ on my Mind) post-quantum signature, round-3 version (MQOM v3.0.0).
 *
 * MPC-in-the-head (VOLE-in-the-head style) signature based on the unstructured multivariate
 * quadratic (MQ) problem. Upstream: https://mqom.org , https://github.com/mqom/mqom-v3 (tag v3.0.0,
 * identical to the NIST round-3 submission package). Portable reference build (no SIMD).
 *
 * All 18 instances of the specification, nc_mqom_cat{1,3,5}_<variant>_*, for NIST security
 * categories 1, 3 and 5:
 *   gf16_fast_ct / gf16_fast_ot    : GF(16) base field, "fast" trade-off
 *   gf16_short_ct / gf16_short_ot  : GF(16) base field, "short" trade-off (balanced)
 *   gf2_shorter_ct / gf2_shorter_ot: GF(2) base field, "shorter" signatures
 * "_ct" = Correlated-Trees BLC variant, "_ot" = One-Tree BLC variant.
 *
 * API: detached signatures. All functions return 0 on success, non-zero on failure:
 *   keypair: RNG failure or NULL argument;
 *   sign:    RNG failure, allocation failure or NULL argument (*siglen is then 0 and the
 *            signature buffer is wiped);
 *   verify:  invalid signature, wrong signature length, allocation failure or NULL argument.
 * Signatures are fixed-size (_BYTES); verify rejects any other length without reading the buffer.
 * The functions keep no global state and may be called concurrently from several threads.
 * The deepest stack frame chain of the public functions stays far below 1 MB (large buffers
 * are heap-allocated and wiped before they are released). */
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

/* MQOM3-L3-gf16-fast-ct */
#define NC_MQOM_CAT3_GF16_FAST_CT_PUBLICKEYBYTES 96
#define NC_MQOM_CAT3_GF16_FAST_CT_SECRETKEYBYTES 144
#define NC_MQOM_CAT3_GF16_FAST_CT_BYTES 7564
int nc_mqom_cat3_gf16_fast_ct_keypair(uint8_t *pk, uint8_t *sk);
int nc_mqom_cat3_gf16_fast_ct_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_mqom_cat3_gf16_fast_ct_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* MQOM3-L3-gf16-fast-ot */
#define NC_MQOM_CAT3_GF16_FAST_OT_PUBLICKEYBYTES 96
#define NC_MQOM_CAT3_GF16_FAST_OT_SECRETKEYBYTES 144
#define NC_MQOM_CAT3_GF16_FAST_OT_BYTES 7660
int nc_mqom_cat3_gf16_fast_ot_keypair(uint8_t *pk, uint8_t *sk);
int nc_mqom_cat3_gf16_fast_ot_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_mqom_cat3_gf16_fast_ot_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* MQOM3-L3-gf16-short-ct */
#define NC_MQOM_CAT3_GF16_SHORT_CT_PUBLICKEYBYTES 96
#define NC_MQOM_CAT3_GF16_SHORT_CT_SECRETKEYBYTES 144
#define NC_MQOM_CAT3_GF16_SHORT_CT_BYTES 6556
int nc_mqom_cat3_gf16_short_ct_keypair(uint8_t *pk, uint8_t *sk);
int nc_mqom_cat3_gf16_short_ct_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_mqom_cat3_gf16_short_ct_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* MQOM3-L3-gf16-short-ot */
#define NC_MQOM_CAT3_GF16_SHORT_OT_PUBLICKEYBYTES 96
#define NC_MQOM_CAT3_GF16_SHORT_OT_SECRETKEYBYTES 144
#define NC_MQOM_CAT3_GF16_SHORT_OT_BYTES 6556
int nc_mqom_cat3_gf16_short_ot_keypair(uint8_t *pk, uint8_t *sk);
int nc_mqom_cat3_gf16_short_ot_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_mqom_cat3_gf16_short_ot_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* MQOM3-L3-gf2-shorter-ct */
#define NC_MQOM_CAT3_GF2_SHORTER_CT_PUBLICKEYBYTES 78
#define NC_MQOM_CAT3_GF2_SHORTER_CT_SECRETKEYBYTES 108
#define NC_MQOM_CAT3_GF2_SHORTER_CT_BYTES 5932
int nc_mqom_cat3_gf2_shorter_ct_keypair(uint8_t *pk, uint8_t *sk);
int nc_mqom_cat3_gf2_shorter_ct_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_mqom_cat3_gf2_shorter_ct_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* MQOM3-L3-gf2-shorter-ot */
#define NC_MQOM_CAT3_GF2_SHORTER_OT_PUBLICKEYBYTES 78
#define NC_MQOM_CAT3_GF2_SHORTER_OT_SECRETKEYBYTES 108
#define NC_MQOM_CAT3_GF2_SHORTER_OT_BYTES 5890
int nc_mqom_cat3_gf2_shorter_ot_keypair(uint8_t *pk, uint8_t *sk);
int nc_mqom_cat3_gf2_shorter_ot_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_mqom_cat3_gf2_shorter_ot_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* MQOM3-L5-gf16-fast-ct */
#define NC_MQOM_CAT5_GF16_FAST_CT_PUBLICKEYBYTES 128
#define NC_MQOM_CAT5_GF16_FAST_CT_SECRETKEYBYTES 192
#define NC_MQOM_CAT5_GF16_FAST_CT_BYTES 13540
int nc_mqom_cat5_gf16_fast_ct_keypair(uint8_t *pk, uint8_t *sk);
int nc_mqom_cat5_gf16_fast_ct_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_mqom_cat5_gf16_fast_ct_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* MQOM3-L5-gf16-fast-ot */
#define NC_MQOM_CAT5_GF16_FAST_OT_PUBLICKEYBYTES 128
#define NC_MQOM_CAT5_GF16_FAST_OT_SECRETKEYBYTES 192
#define NC_MQOM_CAT5_GF16_FAST_OT_BYTES 13380
int nc_mqom_cat5_gf16_fast_ot_keypair(uint8_t *pk, uint8_t *sk);
int nc_mqom_cat5_gf16_fast_ot_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_mqom_cat5_gf16_fast_ot_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* MQOM3-L5-gf16-short-ct */
#define NC_MQOM_CAT5_GF16_SHORT_CT_PUBLICKEYBYTES 128
#define NC_MQOM_CAT5_GF16_SHORT_CT_SECRETKEYBYTES 192
#define NC_MQOM_CAT5_GF16_SHORT_CT_BYTES 12100
int nc_mqom_cat5_gf16_short_ct_keypair(uint8_t *pk, uint8_t *sk);
int nc_mqom_cat5_gf16_short_ct_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_mqom_cat5_gf16_short_ct_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* MQOM3-L5-gf16-short-ot */
#define NC_MQOM_CAT5_GF16_SHORT_OT_PUBLICKEYBYTES 128
#define NC_MQOM_CAT5_GF16_SHORT_OT_SECRETKEYBYTES 192
#define NC_MQOM_CAT5_GF16_SHORT_OT_BYTES 11716
int nc_mqom_cat5_gf16_short_ot_keypair(uint8_t *pk, uint8_t *sk);
int nc_mqom_cat5_gf16_short_ot_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_mqom_cat5_gf16_short_ot_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* MQOM3-L5-gf2-shorter-ct */
#define NC_MQOM_CAT5_GF2_SHORTER_CT_PUBLICKEYBYTES 104
#define NC_MQOM_CAT5_GF2_SHORTER_CT_SECRETKEYBYTES 144
#define NC_MQOM_CAT5_GF2_SHORTER_CT_BYTES 10836
int nc_mqom_cat5_gf2_shorter_ct_keypair(uint8_t *pk, uint8_t *sk);
int nc_mqom_cat5_gf2_shorter_ct_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_mqom_cat5_gf2_shorter_ct_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* MQOM3-L5-gf2-shorter-ot */
#define NC_MQOM_CAT5_GF2_SHORTER_OT_PUBLICKEYBYTES 104
#define NC_MQOM_CAT5_GF2_SHORTER_OT_SECRETKEYBYTES 144
#define NC_MQOM_CAT5_GF2_SHORTER_OT_BYTES 10804
int nc_mqom_cat5_gf2_shorter_ot_keypair(uint8_t *pk, uint8_t *sk);
int nc_mqom_cat5_gf2_shorter_ot_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_mqom_cat5_gf2_shorter_ot_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

#ifdef __cplusplus
}
#endif
#endif
