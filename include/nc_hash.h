/* libnewciphers - hash functions and extendable-output functions
 *
 *   SHA-2  (FIPS 180-4, August 2015):  SHA-224, SHA-256, SHA-384, SHA-512, SHA-512/256
 *   SHA-3  (FIPS 202, August 2015):    SHA3-224, SHA3-256, SHA3-384, SHA3-512
 *   XOFs   (FIPS 202):                 SHAKE128, SHAKE256
 *
 * Not implemented: SHA-1, SHA-512/224, cSHAKE/KMAC/TupleHash (SP 800-185), bit-oriented input
 * (all lengths are in bytes).
 *
 * Own portable C implementation (src/hash). No table lookups or branches that depend on the
 * data, so the functions run in constant time for a given input length; the input LENGTH is
 * public. All functions return 0 (NC_OK) on success and non-zero (NC_ERR) on a bad argument,
 * except the two length lookups, which return a size.
 *
 * Other parts of the library (nc_kdf, nc_hybrid, nc_hpke, nc_keys) build on the generic layer
 * at the end of this header.
 */
#ifndef NC_HASH_H
#define NC_HASH_H
#include "nc_common.h"
#ifdef __cplusplus
extern "C" {
#endif

/* ---- Algorithm identifiers (stable values; 0 is never a valid identifier) ---- */
typedef enum {
    NC_HASH_SHA224     = 1,
    NC_HASH_SHA256     = 2,
    NC_HASH_SHA384     = 3,
    NC_HASH_SHA512     = 4,
    NC_HASH_SHA512_256 = 5,
    NC_HASH_SHA3_224   = 6,
    NC_HASH_SHA3_256   = 7,
    NC_HASH_SHA3_384   = 8,
    NC_HASH_SHA3_512   = 9,
    NC_HASH_SHAKE128   = 10,  /* XOF: no fixed digest length */
    NC_HASH_SHAKE256   = 11   /* XOF: no fixed digest length */
} nc_hash_id;

/* ---- Sizes in bytes ---- */
#define NC_HASH_SHA224_BYTES     28
#define NC_HASH_SHA256_BYTES     32
#define NC_HASH_SHA384_BYTES     48
#define NC_HASH_SHA512_BYTES     64
#define NC_HASH_SHA512_256_BYTES 32
#define NC_HASH_SHA3_224_BYTES   28
#define NC_HASH_SHA3_256_BYTES   32
#define NC_HASH_SHA3_384_BYTES   48
#define NC_HASH_SHA3_512_BYTES   64

/* Block length: the input block of the compression function (SHA-2) or the sponge rate
 * (SHA-3, SHAKE). This is the "B" of HMAC (FIPS 198-1). */
#define NC_HASH_SHA224_BLOCKBYTES     64
#define NC_HASH_SHA256_BLOCKBYTES     64
#define NC_HASH_SHA384_BLOCKBYTES     128
#define NC_HASH_SHA512_BLOCKBYTES     128
#define NC_HASH_SHA512_256_BLOCKBYTES 128
#define NC_HASH_SHA3_224_BLOCKBYTES   144
#define NC_HASH_SHA3_256_BLOCKBYTES   136
#define NC_HASH_SHA3_384_BLOCKBYTES   104
#define NC_HASH_SHA3_512_BLOCKBYTES   72
#define NC_HASH_SHAKE128_BLOCKBYTES   168
#define NC_HASH_SHAKE256_BLOCKBYTES   136

#define NC_HASH_MAX_BYTES      64   /* largest digest of any fixed-length function */
#define NC_HASH_MAX_BLOCKBYTES 168  /* largest block length of any function (SHAKE128) */

/* ---- One-shot functions ----
 * out receives the digest (the size is the array bound). in may be NULL when inlen is 0.
 * out may overlap in (the whole input is read before the first output byte is written). */
int nc_hash_sha224(uint8_t out[NC_HASH_SHA224_BYTES], const uint8_t *in, size_t inlen);
int nc_hash_sha256(uint8_t out[NC_HASH_SHA256_BYTES], const uint8_t *in, size_t inlen);
int nc_hash_sha384(uint8_t out[NC_HASH_SHA384_BYTES], const uint8_t *in, size_t inlen);
int nc_hash_sha512(uint8_t out[NC_HASH_SHA512_BYTES], const uint8_t *in, size_t inlen);
int nc_hash_sha512_256(uint8_t out[NC_HASH_SHA512_256_BYTES], const uint8_t *in, size_t inlen);
int nc_hash_sha3_224(uint8_t out[NC_HASH_SHA3_224_BYTES], const uint8_t *in, size_t inlen);
int nc_hash_sha3_256(uint8_t out[NC_HASH_SHA3_256_BYTES], const uint8_t *in, size_t inlen);
int nc_hash_sha3_384(uint8_t out[NC_HASH_SHA3_384_BYTES], const uint8_t *in, size_t inlen);
int nc_hash_sha3_512(uint8_t out[NC_HASH_SHA3_512_BYTES], const uint8_t *in, size_t inlen);

/* XOFs: any output length, including 0 (out may then be NULL). */
int nc_hash_shake128(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen);
int nc_hash_shake256(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen);

/* ---- Generic layer: calls by identifier ---- */

/* Digest length in bytes; 0 for the XOFs (no fixed length) and for an unknown identifier. */
size_t nc_hash_digest_len(nc_hash_id id);
/* Block length in bytes (see above); 0 for an unknown identifier. So an identifier is valid
 * iff nc_hash_block_len(id) != 0, and names an XOF iff in addition nc_hash_digest_len(id) == 0. */
size_t nc_hash_block_len(nc_hash_id id);

/* One-shot hash by identifier: writes nc_hash_digest_len(id) bytes to out.
 * Fails for an XOF identifier (use nc_hash_xof) and for an unknown one. */
int nc_hash_digest(nc_hash_id id, uint8_t *out, const uint8_t *in, size_t inlen);
/* One-shot XOF by identifier (NC_HASH_SHAKE128 / NC_HASH_SHAKE256 only). */
int nc_hash_xof(nc_hash_id id, uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen);

/* ---- Incremental interface (one context type for every function) ----
 *   fixed-length hash:  nc_hash_init, nc_hash_update*, nc_hash_final
 *   XOF:                nc_hash_init, nc_hash_update*, nc_hash_squeeze+, nc_hash_clear
 *
 * nc_hash_update absorbs input (for the XOFs this is "absorb"); it may be called any number of
 * times with pieces of any size, including 0. The result does not depend on how the input is
 * split.
 * nc_hash_final writes the digest (nc_hash_digest_len bytes) and wipes the context.
 * nc_hash_squeeze (XOFs only) may be called repeatedly; the outputs concatenate to the
 * one-shot output. After the first squeeze, nc_hash_update fails. A context that was
 * squeezed must be wiped by the caller with nc_hash_clear.
 * nc_hash_final on an XOF context and nc_hash_squeeze on a hash context fail.
 *
 * A context must be initialised before any other use. A wiped (all-zero) context is rejected
 * by update / final / squeeze / copy. Total input is limited to 2^125 bytes for the SHA-384 /
 * SHA-512 family and 2^61 bytes for SHA-224 / SHA-256 (FIPS 180-4 length field); unreachable
 * in practice and not checked.
 *
 * The fields are private; do not touch them. The struct holds message-dependent state:
 * if the input is secret, so is the context, until it is wiped. */
typedef struct {
    uint64_t st[25];   /* SHA-2: chaining value in st[0..7]; SHA-3 / SHAKE: Keccak state */
    uint64_t nlo;      /* SHA-2: message length in bytes, low 64 bits */
    uint64_t nhi;      /* SHA-2: message length in bytes, high 64 bits */
    uint8_t  buf[128]; /* SHA-2: partial input block */
    uint32_t pos;      /* SHA-2: bytes in buf; Keccak: position in the rate block */
    uint8_t  id;       /* nc_hash_id; 0 = not initialised / wiped */
    uint8_t  phase;    /* 1 = absorbing, 2 = squeezing */
} nc_hash_ctx;

int nc_hash_init(nc_hash_ctx *ctx, nc_hash_id id);
int nc_hash_update(nc_hash_ctx *ctx, const uint8_t *in, size_t inlen);
int nc_hash_final(nc_hash_ctx *ctx, uint8_t *out);
int nc_hash_squeeze(nc_hash_ctx *ctx, uint8_t *out, size_t outlen);

/* Copy a context (for example to hash several messages with a common prefix, or to read an
 * intermediate digest). dst needs no initialisation; dst == src is allowed. Plain struct
 * assignment is equivalent; this function additionally rejects an uninitialised src. */
int nc_hash_copy(nc_hash_ctx *dst, const nc_hash_ctx *src);

/* Wipe a context. It must be initialised again before reuse. NULL is ignored. */
void nc_hash_clear(nc_hash_ctx *ctx);

#ifdef __cplusplus
}
#endif
#endif
