/* libnewciphers - SDitH (Syndrome Decoding in the Head), round-3 "v3" (VOLEitH) signature.
 *
 * Upstream: https://github.com/sdith/sdith tag v3.0.0 (NIST Additional Signatures, round 3).
 * Portable reference implementation only (no AVX2/AES-NI backend).
 *
 * All parameter sets share one code base (parameters are selected at run time), so every
 * set of the submission is exposed:
 *   cat{1,3,5}_{short,fast}             : proof-of-work over SHAKE (primary sets)
 *   cat{1,3,5}_{short,fast}_cipherpow   : proof-of-work over the block cipher (official variant)
 *
 * Signatures are detached and of fixed length (_BYTES). All functions return 0 on success and
 * non-zero on failure:
 *   keypair: RNG or allocation failure, NULL argument;
 *   sign:    RNG or allocation failure, NULL argument, message length >= SIZE_MAX / 8, or (with
 *            negligible probability) no valid proof-of-work counter; *siglen is then 0 and no
 *            partial signature is left in sig;
 *   verify:  invalid signature, wrong signature length (rejected before sig is read),
 *            allocation failure, NULL argument, message length >= SIZE_MAX / 8.
 * m may be NULL when mlen is 0. The functions keep no global state and may be called
 * concurrently from several threads. Each call allocates one heap scratch area (a few MB for the
 * largest sets, wiped before release for keypair and sign); stack use is small (see
 * src/sdith/README.md). Little-endian targets only (checked at compile time).
 */
#ifndef NC_SDITH_H
#define NC_SDITH_H
#include "nc_common.h"
#ifdef __cplusplus
extern "C" {
#endif

/* ---- NIST category 1 ---- */
#define NC_SDITH_CAT1_SHORT_PUBLICKEYBYTES 70
#define NC_SDITH_CAT1_SHORT_SECRETKEYBYTES 147
#define NC_SDITH_CAT1_SHORT_BYTES 3721

#define NC_SDITH_CAT1_FAST_PUBLICKEYBYTES 70
#define NC_SDITH_CAT1_FAST_SECRETKEYBYTES 147
#define NC_SDITH_CAT1_FAST_BYTES 4914

#define NC_SDITH_CAT1_SHORT_CIPHERPOW_PUBLICKEYBYTES 70
#define NC_SDITH_CAT1_SHORT_CIPHERPOW_SECRETKEYBYTES 147
#define NC_SDITH_CAT1_SHORT_CIPHERPOW_BYTES 3721

#define NC_SDITH_CAT1_FAST_CIPHERPOW_PUBLICKEYBYTES 70
#define NC_SDITH_CAT1_FAST_CIPHERPOW_SECRETKEYBYTES 147
#define NC_SDITH_CAT1_FAST_CIPHERPOW_BYTES 4643

/* ---- NIST category 3 ---- */
#define NC_SDITH_CAT3_SHORT_PUBLICKEYBYTES 98
#define NC_SDITH_CAT3_SHORT_SECRETKEYBYTES 208
#define NC_SDITH_CAT3_SHORT_BYTES 8484

#define NC_SDITH_CAT3_FAST_PUBLICKEYBYTES 98
#define NC_SDITH_CAT3_FAST_SECRETKEYBYTES 208
#define NC_SDITH_CAT3_FAST_BYTES 10852

#define NC_SDITH_CAT3_SHORT_CIPHERPOW_PUBLICKEYBYTES 98
#define NC_SDITH_CAT3_SHORT_CIPHERPOW_SECRETKEYBYTES 208
#define NC_SDITH_CAT3_SHORT_CIPHERPOW_BYTES 8484

#define NC_SDITH_CAT3_FAST_CIPHERPOW_PUBLICKEYBYTES 98
#define NC_SDITH_CAT3_FAST_CIPHERPOW_SECRETKEYBYTES 208
#define NC_SDITH_CAT3_FAST_CIPHERPOW_BYTES 10452

/* ---- NIST category 5 ---- */
#define NC_SDITH_CAT5_SHORT_PUBLICKEYBYTES 132
#define NC_SDITH_CAT5_SHORT_SECRETKEYBYTES 275
#define NC_SDITH_CAT5_SHORT_BYTES 15147

#define NC_SDITH_CAT5_FAST_PUBLICKEYBYTES 132
#define NC_SDITH_CAT5_FAST_SECRETKEYBYTES 275
#define NC_SDITH_CAT5_FAST_BYTES 19144

#define NC_SDITH_CAT5_SHORT_CIPHERPOW_PUBLICKEYBYTES 132
#define NC_SDITH_CAT5_SHORT_CIPHERPOW_SECRETKEYBYTES 275
#define NC_SDITH_CAT5_SHORT_CIPHERPOW_BYTES 15147

#define NC_SDITH_CAT5_FAST_CIPHERPOW_PUBLICKEYBYTES 132
#define NC_SDITH_CAT5_FAST_CIPHERPOW_SECRETKEYBYTES 275
#define NC_SDITH_CAT5_FAST_CIPHERPOW_BYTES 19144

#define NC_SDITH_DECLARE_(ps)                                                                        \
  int nc_sdith_##ps##_keypair(uint8_t *pk, uint8_t *sk);                                             \
  int nc_sdith_##ps##_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen,             \
                           const uint8_t *sk);                                                       \
  int nc_sdith_##ps##_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen,      \
                             const uint8_t *pk);

NC_SDITH_DECLARE_(cat1_short)
NC_SDITH_DECLARE_(cat1_fast)
NC_SDITH_DECLARE_(cat1_short_cipherpow)
NC_SDITH_DECLARE_(cat1_fast_cipherpow)
NC_SDITH_DECLARE_(cat3_short)
NC_SDITH_DECLARE_(cat3_fast)
NC_SDITH_DECLARE_(cat3_short_cipherpow)
NC_SDITH_DECLARE_(cat3_fast_cipherpow)
NC_SDITH_DECLARE_(cat5_short)
NC_SDITH_DECLARE_(cat5_fast)
NC_SDITH_DECLARE_(cat5_short_cipherpow)
NC_SDITH_DECLARE_(cat5_fast_cipherpow)

#undef NC_SDITH_DECLARE_

#ifdef __cplusplus
}
#endif
#endif /* NC_SDITH_H */
