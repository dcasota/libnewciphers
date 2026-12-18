/* libnewciphers - Ascon (NIST SP 800-232, August 2025)
 *
 * Ascon-AEAD128, Ascon-Hash256, Ascon-XOF128, Ascon-CXOF128.
 * Backed by the ascon-c reference ("ref") implementations (CC0).
 * All functions return 0 (NC_OK) on success, non-zero on failure.
 */
#ifndef NC_ASCON_H
#define NC_ASCON_H
#include "nc_common.h"
#ifdef __cplusplus
extern "C" {
#endif

/* ---- Ascon-AEAD128 ---- */
#define NC_ASCON_AEAD128_KEYBYTES   16
#define NC_ASCON_AEAD128_NONCEBYTES 16
#define NC_ASCON_AEAD128_TAGBYTES   16

/* Encrypt m (mlen bytes) with associated data ad (adlen bytes).
 * Output c = ciphertext || tag, *clen = mlen + NC_ASCON_AEAD128_TAGBYTES.
 * c and m must not overlap. A (key, nonce) pair must never be reused. */
int nc_ascon_aead128_encrypt(uint8_t *c, size_t *clen,
                             const uint8_t *m, size_t mlen,
                             const uint8_t *ad, size_t adlen,
                             const uint8_t *npub, const uint8_t *k);

/* Decrypt and verify c = ciphertext || tag (clen >= NC_ASCON_AEAD128_TAGBYTES).
 * On success writes *mlen = clen - TAGBYTES plaintext bytes to m and returns 0.
 * On authentication failure returns non-zero and zeroes the plaintext buffer. */
int nc_ascon_aead128_decrypt(uint8_t *m, size_t *mlen,
                             const uint8_t *c, size_t clen,
                             const uint8_t *ad, size_t adlen,
                             const uint8_t *npub, const uint8_t *k);

/* ---- Ascon-Hash256 ---- */
#define NC_ASCON_HASH256_BYTES 32
int nc_ascon_hash256(uint8_t out[NC_ASCON_HASH256_BYTES], const uint8_t *in, size_t inlen);

/* ---- Ascon-XOF128 (arbitrary output length) ---- */
int nc_ascon_xof128(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen);

/* ---- Ascon-CXOF128 (customized XOF) ----
 * Customization string cs is limited to 2048 bits (256 bytes) by SP 800-232;
 * longer cs is rejected with a non-zero return. */
#define NC_ASCON_CXOF128_MAX_CUSTOMBYTES 256
int nc_ascon_cxof128(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen,
                     const uint8_t *cs, size_t cslen);

#ifdef __cplusplus
}
#endif
#endif
