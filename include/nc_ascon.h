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
 * c may be the same pointer as m (in-place operation; c then needs mlen + 16 bytes);
 * any other overlap is not supported. A (key, nonce) pair must never be reused.
 * SP 800-232 Sec. 4.3: at most 2^54 bytes may be processed under one key (R6; the call is
 * stateless, so the caller has to count), and the key must then be replaced (R7). */
int nc_ascon_aead128_encrypt(uint8_t *c, size_t *clen,
                             const uint8_t *m, size_t mlen,
                             const uint8_t *ad, size_t adlen,
                             const uint8_t *npub, const uint8_t *k);

/* Decrypt and verify c = ciphertext || tag (clen >= NC_ASCON_AEAD128_TAGBYTES).
 * On success writes *mlen = clen - TAGBYTES plaintext bytes to m and returns 0.
 * On authentication failure returns non-zero and zeroes the plaintext buffer.
 * m may be the same pointer as c (in place); any other overlap is not supported. */
int nc_ascon_aead128_decrypt(uint8_t *m, size_t *mlen,
                             const uint8_t *c, size_t clen,
                             const uint8_t *ad, size_t adlen,
                             const uint8_t *npub, const uint8_t *k);

/* ---- Ascon-AEAD128 implementation options (SP 800-232 Sec. 4.2) ----
 * Truncation (Sec. 4.2.1): the tag is the leftmost taglen bytes of the 16-byte tag.
 *   taglen must be in [NC_ASCON_AEAD128_MIN_TAGBYTES, 16] (R4: at least 32 bits; fewer than
 *   64 bits only after a careful risk analysis; the same tag length for the whole life of a
 *   key; see R5 for the number of decryption failures a caller may tolerate).
 * Nonce masking (Sec. 4.2.2): klen = 32, k = K1 || K2; the call is Ascon-AEAD128 under K1
 *   with the nonce npub XOR K2. Not for use where context commitment or related-key
 *   security matter (Sec. 4.2.2). klen = 16 is plain Ascon-AEAD128.
 * With klen = 16 and taglen = 16 these functions equal nc_ascon_aead128_encrypt/_decrypt.
 * Output c = ciphertext || tag, *clen = mlen + taglen. In place (c == m) is supported.
 * Any other klen or taglen returns non-zero. */
#define NC_ASCON_AEAD128_NM_KEYBYTES  32
#define NC_ASCON_AEAD128_MIN_TAGBYTES 4
int nc_ascon_aead128_encrypt_ex(uint8_t *c, size_t *clen,
                                const uint8_t *m, size_t mlen,
                                const uint8_t *ad, size_t adlen,
                                const uint8_t *npub, const uint8_t *k, size_t klen,
                                size_t taglen);
/* clen >= taglen. On authentication failure returns non-zero and zeroes the plaintext buffer. */
int nc_ascon_aead128_decrypt_ex(uint8_t *m, size_t *mlen,
                                const uint8_t *c, size_t clen,
                                const uint8_t *ad, size_t adlen,
                                const uint8_t *npub, const uint8_t *k, size_t klen,
                                size_t taglen);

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

/* ---- Incremental (streaming) Ascon-Hash256 / Ascon-XOF128 / Ascon-CXOF128 ----
 * For inputs that are not available as one buffer. One context type serves the three
 * functions; a context belongs to the function whose _init created it, and calling another
 * function's update/final on it returns non-zero. Sequence:
 *   hash256:  init, update* , final            (final wipes the context)
 *   xof128:   init, absorb* , squeeze+ , clear (squeeze may be called repeatedly; the
 *   cxof128:  init(cs), absorb*, squeeze+, clear  outputs concatenate to the one-shot output)
 * After the first squeeze, absorb returns non-zero. A context must be initialised before any
 * other use; an all-zero context is rejected. Contexts may be copied with plain assignment
 * (for example to hash several messages with a common prefix). */
typedef struct {
    uint64_t x[5];   /* sponge state */
    uint8_t  buf[8]; /* absorbing: partial input block */
    uint8_t  pos;    /* absorbing: bytes in buf (0..7); squeezing: bytes of x[0] already output */
    uint8_t  phase;  /* 0 = not initialised / finished, 1 = absorbing, 2 = squeezing */
    uint8_t  kind;   /* which function the context belongs to */
} nc_ascon_hash_ctx;

int nc_ascon_hash256_init(nc_ascon_hash_ctx *ctx);
int nc_ascon_hash256_update(nc_ascon_hash_ctx *ctx, const uint8_t *in, size_t inlen);
int nc_ascon_hash256_final(nc_ascon_hash_ctx *ctx, uint8_t out[NC_ASCON_HASH256_BYTES]);

int nc_ascon_xof128_init(nc_ascon_hash_ctx *ctx);
int nc_ascon_xof128_absorb(nc_ascon_hash_ctx *ctx, const uint8_t *in, size_t inlen);
int nc_ascon_xof128_squeeze(nc_ascon_hash_ctx *ctx, uint8_t *out, size_t outlen);

/* cslen > NC_ASCON_CXOF128_MAX_CUSTOMBYTES returns non-zero and leaves ctx unusable. */
int nc_ascon_cxof128_init(nc_ascon_hash_ctx *ctx, const uint8_t *cs, size_t cslen);
int nc_ascon_cxof128_absorb(nc_ascon_hash_ctx *ctx, const uint8_t *in, size_t inlen);
int nc_ascon_cxof128_squeeze(nc_ascon_hash_ctx *ctx, uint8_t *out, size_t outlen);

/* Wipe a context (any of the three kinds). The context must be initialised again before reuse. */
void nc_ascon_hash_clear(nc_ascon_hash_ctx *ctx);

#ifdef __cplusplus
}
#endif
#endif
