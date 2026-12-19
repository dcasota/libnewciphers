/* libnewciphers - HMAC and HKDF
 *
 *   HMAC  FIPS 198-1 (July 2008) / RFC 2104, over the hash functions of nc_hash.h
 *   HKDF  RFC 5869 (May 2010): extract, expand, extract-then-expand
 *         (as a two-step key derivation this is the HMAC option of NIST SP 800-56C Rev. 2)
 *
 * The hash function is chosen with an nc_hash_id. Every fixed-length hash is accepted:
 * NC_HASH_SHA224, _SHA256, _SHA384, _SHA512, _SHA512_256, _SHA3_224, _SHA3_256, _SHA3_384,
 * _SHA3_512. The XOFs (NC_HASH_SHAKE128 / _SHAKE256) and unknown identifiers are refused.
 * For HMAC with SHA-3 the block length B is the sponge rate (FIPS 202 section 7).
 *
 * Secret: the HMAC key, and for HKDF the input keying material, the pseudorandom key and the
 * output. Public: all lengths, the hash identifier; for HKDF also salt and info (the code
 * does not branch on their contents either). No function branches or indexes on secret
 * data; tags are compared in constant time. Key blocks, pads and contexts are wiped.
 *
 * All functions return 0 (NC_OK) on success and non-zero (NC_ERR) on failure (bad argument,
 * or a tag that does not verify). A pointer may be NULL only where its length is 0.
 */
#ifndef NC_KDF_H
#define NC_KDF_H
#include "nc_common.h"
#include "nc_hash.h"
#ifdef __cplusplus
extern "C" {
#endif

/* ============================== HMAC ============================== */

/* Largest tag (= largest digest) of any supported hash, for buffer sizing. The tag length of
 * a given hash is nc_hash_digest_len(id). */
#define NC_KDF_HMAC_MAX_BYTES NC_HASH_MAX_BYTES

/* One-shot HMAC: writes the full tag, nc_hash_digest_len(id) bytes, to tag.
 * The key may have any length, including 0 (a key longer than the block length is hashed
 * first, as FIPS 198-1 prescribes). The library does not enforce a minimum key length: the
 * security strength is at most 8 * keylen bits, and SP 800-131A requires at least 112 bits.
 * tag may overlap msg or key. */
int nc_kdf_hmac(nc_hash_id id, uint8_t *tag,
                const uint8_t *key, size_t keylen,
                const uint8_t *msg, size_t msglen);

/* Verify a tag in constant time; returns 0 iff tag equals the first taglen bytes of
 * HMAC(key, msg). Use this (never memcmp) to check a received tag.
 * taglen may be the full tag length or a truncation (FIPS 198-1 section 5: the leftmost
 * bytes). Accepted: min(L / 2, 16) <= taglen <= L with L = nc_hash_digest_len(id), that is at
 * least 128 bits, or 112 bits for the two 224-bit hashes. Any other taglen is an error.
 * A truncated tag of t bits is forged with probability 2^-t per attempt. */
int nc_kdf_hmac_verify(nc_hash_id id, const uint8_t *tag, size_t taglen,
                       const uint8_t *key, size_t keylen,
                       const uint8_t *msg, size_t msglen);

/* Incremental HMAC:  init, update*, then final or final_verify.
 * final and final_verify wipe the context, also when they fail. A context that is abandoned
 * before that must be wiped with nc_kdf_hmac_clear. A wiped (all-zero) context is rejected.
 * The context holds key-dependent state: treat it as secret. Fields are private. */
typedef struct {
    nc_hash_ctx inner; /* H((K0 ^ ipad) || message so far) */
    nc_hash_ctx outer; /* H((K0 ^ opad)) */
} nc_kdf_hmac_ctx;

int nc_kdf_hmac_init(nc_kdf_hmac_ctx *ctx, nc_hash_id id, const uint8_t *key, size_t keylen);
int nc_kdf_hmac_update(nc_kdf_hmac_ctx *ctx, const uint8_t *in, size_t inlen);
/* Writes nc_hash_digest_len(id) bytes. */
int nc_kdf_hmac_final(nc_kdf_hmac_ctx *ctx, uint8_t *tag);
/* Constant-time check of a (possibly truncated) tag; taglen as for nc_kdf_hmac_verify. */
int nc_kdf_hmac_final_verify(nc_kdf_hmac_ctx *ctx, const uint8_t *tag, size_t taglen);
/* Copy a keyed context (for example to authenticate many messages under one key without
 * repeating the key setup, or messages with a common prefix). dst == src is allowed. */
int nc_kdf_hmac_copy(nc_kdf_hmac_ctx *dst, const nc_kdf_hmac_ctx *src);
/* Wipe a context. NULL is ignored. */
void nc_kdf_hmac_clear(nc_kdf_hmac_ctx *ctx);

/* ============================== HKDF ============================== */

/* RFC 5869 section 2.3: the output is limited to 255 * HashLen bytes. */
#define NC_KDF_HKDF_MAX_BLOCKS 255

/* HKDF-Extract (RFC 5869 section 2.2): PRK = HMAC-Hash(salt, IKM).
 * Writes HashLen = nc_hash_digest_len(id) bytes to prk.
 * saltlen == 0 means "no salt": the RFC then uses HashLen zero bytes (which gives the same
 * PRK as an empty HMAC key). ikm may be empty. prk may overlap salt or ikm.
 * For input keying material that comes in pieces, use the incremental HMAC with the salt as
 * the key (and HashLen zero bytes for "no salt"). */
int nc_kdf_hkdf_extract(nc_hash_id id, uint8_t *prk,
                        const uint8_t *salt, size_t saltlen,
                        const uint8_t *ikm, size_t ikmlen);

/* HKDF-Expand (RFC 5869 section 2.3): writes okmlen bytes of output keying material.
 * prk must be at least HashLen bytes (normally the output of extract); a shorter prk is an
 * error. info may be empty. okmlen may be 0. okmlen > 255 * HashLen is an error and nothing
 * is written. okm must not overlap prk or info. */
int nc_kdf_hkdf_expand(nc_hash_id id, uint8_t *okm, size_t okmlen,
                       const uint8_t *prk, size_t prklen,
                       const uint8_t *info, size_t infolen);

/* HKDF = extract-then-expand (RFC 5869 section 2.1). Same rules as the two steps; the
 * intermediate PRK is wiped. okm must not overlap info; it may overlap salt and ikm. */
int nc_kdf_hkdf(nc_hash_id id, uint8_t *okm, size_t okmlen,
                const uint8_t *salt, size_t saltlen,
                const uint8_t *ikm, size_t ikmlen,
                const uint8_t *info, size_t infolen);

#ifdef __cplusplus
}
#endif
#endif
