/* libnewciphers - nc_aead: PRIVATE header, not installed, not part of the public API.
 *
 * Entry points for the library's own test programs (tests/test_aead.c) and the constant-time
 * harness (tests/ct/ct_check.c, tests/ct/dudect.c).  Applications must not use them: they may
 * change or disappear without notice.  None of them weakens the library: the selector can only
 * choose between implementations of the same functions, and it refuses a hardware backend that
 * the CPU does not have. */
#ifndef NC_AEAD_INTERNAL_H
#define NC_AEAD_INTERNAL_H
#include "nc_common.h"
#ifdef __cplusplus
extern "C" {
#endif

#define NC_AEAD_BACKEND_AUTO     0   /* hardware backend if compiled in and present, else portable */
#define NC_AEAD_BACKEND_PORTABLE 1   /* always the portable constant-time code */
#define NC_AEAD_BACKEND_HW       2   /* the hardware backend (AES-NI + PCLMULQDQ / ARMv8 CE) */

/* Select the backend for all following AES-GCM and AES key wrap calls of the process (an atomic
 * integer; not meant to be changed while other threads are inside the library, although that is
 * harmless: each operation reads it once).  Returns NC_OK, or NC_ERR for an unknown value or for
 * NC_AEAD_BACKEND_HW when no hardware backend is compiled in or the CPU lacks the instructions. */
int nc_aead_internal_set_backend(int backend);
/* The backend the next call will use: NC_AEAD_BACKEND_PORTABLE or NC_AEAD_BACKEND_HW. */
int nc_aead_internal_backend(void);
/* Human-readable name of a backend ("none" if it is not available in this build). */
const char *nc_aead_internal_backend_name(int backend);

/* AES-ECB on nblocks 16-byte blocks with the named backend (PORTABLE or HW), for known-answer
 * and cross-check tests of the block cipher itself. */
int nc_aead_internal_aes_ecb(int backend, const uint8_t *key, size_t keylen, int decrypt,
                             const uint8_t *in, uint8_t *out, size_t nblocks);

/* Raw GHASH: Y_0 = 0, Y_i = (Y_{i-1} ^ X_i) * H over nblocks whole blocks, with one of the four
 * implementations, for cross-check tests. */
#define NC_AEAD_GHASH_CTMUL        0   /* integer multiplications with holes (default portable) */
#define NC_AEAD_GHASH_BITWISE_IMPL 1   /* bit by bit (portable with -DNC_AEAD_GHASH_BITWISE) */
#define NC_AEAD_GHASH_HW           2   /* PCLMULQDQ / PMULL, one block at a time (reference) */
#define NC_AEAD_GHASH_HW_AGGR      3   /* PCLMULQDQ / PMULL, eight blocks per reduction: what
                                          AES-GCM uses on the hardware backend */
int nc_aead_internal_ghash(int impl, const uint8_t h[16], const uint8_t *blocks, size_t nblocks,
                           uint8_t out[16]);

/* AES-GCM encryption (full 16-byte tag) with the hardware code as it was before the eight-block
 * GCTR and the aggregated GHASH: the reference of the differential test and of the speed
 * comparison (test_aead speed).  NC_ERR when no hardware backend is compiled in or present. */
int nc_aead_internal_gcm_hw_ref(const uint8_t *key, size_t keylen, const uint8_t *iv, size_t ivlen,
                                const uint8_t *aad, size_t aadlen, const uint8_t *pt, size_t len,
                                uint8_t *ct, uint8_t tag[16]);

#ifdef __cplusplus
}
#endif
#endif
