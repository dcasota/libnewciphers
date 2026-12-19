/* libnewciphers - HMAC (FIPS 198-1 / RFC 2104) and HKDF (RFC 5869) over nc_hash.
 *
 * Constant time: every branch below depends only on lengths, the hash identifier and
 * return codes of calls whose failure depends on those; never on key, message or tag bytes.
 */
#include <string.h>
#include "nc_kdf.h"

/* Returns 0 if the n bytes are equal, NC_ERR otherwise, without a data-dependent branch. */
static int ct_differs(const uint8_t *a, const uint8_t *b, size_t n)
{
    uint32_t d = 0;
    size_t i;

    for (i = 0; i < n; i++) d |= (uint32_t)(a[i] ^ b[i]);
    /* d is in 0..255: (0 - d) has its top bit set iff d != 0 */
    return -(int)(((uint32_t)0 - d) >> 31);
}

/* Tag lengths accepted by the verify functions; all values are public. */
static int taglen_ok(size_t digest, size_t taglen)
{
    size_t min = digest / 2 < 16 ? digest / 2 : 16;
    return taglen >= min && taglen <= digest;
}

/* ============================== HMAC ============================== */

int nc_kdf_hmac_init(nc_kdf_hmac_ctx *ctx, nc_hash_id id, const uint8_t *key, size_t keylen)
{
    uint8_t k0[NC_HASH_MAX_BLOCKBYTES], pad[NC_HASH_MAX_BLOCKBYTES];
    const size_t block = nc_hash_block_len(id);
    const size_t digest = nc_hash_digest_len(id);
    size_t i;
    int r = NC_OK;

    if (ctx == NULL) return NC_ERR;
    memset(ctx, 0, sizeof *ctx);
    if (digest == 0 || block == 0 || (key == NULL && keylen != 0)) return NC_ERR;

    /* FIPS 198-1 section 4, steps 1-3: K0 = key, or H(key) if the key is longer than a block,
     * padded with zeros to the block length */
    memset(k0, 0, sizeof k0);
    if (keylen > block)
        r = nc_hash_digest(id, k0, key, keylen);
    else if (keylen > 0)
        memcpy(k0, key, keylen);

    if (r == NC_OK) {
        for (i = 0; i < block; i++) pad[i] = k0[i] ^ 0x36;
        r = nc_hash_init(&ctx->inner, id);
        if (r == NC_OK) r = nc_hash_update(&ctx->inner, pad, block);
    }
    if (r == NC_OK) {
        for (i = 0; i < block; i++) pad[i] = k0[i] ^ 0x5c;
        r = nc_hash_init(&ctx->outer, id);
        if (r == NC_OK) r = nc_hash_update(&ctx->outer, pad, block);
    }
    nc_memzero(k0, sizeof k0);
    nc_memzero(pad, sizeof pad);
    if (r != NC_OK) nc_memzero(ctx, sizeof *ctx);
    return r;
}

int nc_kdf_hmac_update(nc_kdf_hmac_ctx *ctx, const uint8_t *in, size_t inlen)
{
    if (ctx == NULL || ctx->outer.id == 0) return NC_ERR;
    return nc_hash_update(&ctx->inner, in, inlen);
}

/* Finishes into full[] (NC_HASH_MAX_BYTES); *digest receives the tag length. Wipes ctx. */
static int hmac_finish(nc_kdf_hmac_ctx *ctx, uint8_t *full, size_t *digest)
{
    int r;

    if (ctx == NULL) return NC_ERR;
    *digest = nc_hash_digest_len((nc_hash_id)ctx->inner.id);
    if (*digest == 0 || ctx->outer.id != ctx->inner.id) {
        nc_memzero(ctx, sizeof *ctx);
        return NC_ERR;
    }
    r = nc_hash_final(&ctx->inner, full);
    if (r == NC_OK) r = nc_hash_update(&ctx->outer, full, *digest);
    if (r == NC_OK) r = nc_hash_final(&ctx->outer, full);
    nc_memzero(ctx, sizeof *ctx);
    return r;
}

int nc_kdf_hmac_final(nc_kdf_hmac_ctx *ctx, uint8_t *tag)
{
    uint8_t full[NC_HASH_MAX_BYTES];
    size_t digest = 0;
    int r;

    if (tag == NULL) {
        nc_kdf_hmac_clear(ctx);
        return NC_ERR;
    }
    r = hmac_finish(ctx, full, &digest);
    if (r == NC_OK) memcpy(tag, full, digest);
    nc_memzero(full, sizeof full);
    return r;
}

int nc_kdf_hmac_final_verify(nc_kdf_hmac_ctx *ctx, const uint8_t *tag, size_t taglen)
{
    uint8_t full[NC_HASH_MAX_BYTES];
    size_t digest = 0;
    int r;

    if (tag == NULL) {
        nc_kdf_hmac_clear(ctx);
        return NC_ERR;
    }
    r = hmac_finish(ctx, full, &digest);
    if (r == NC_OK && !taglen_ok(digest, taglen)) r = NC_ERR;
    if (r == NC_OK) r = ct_differs(full, tag, taglen);
    nc_memzero(full, sizeof full);
    return r;
}

int nc_kdf_hmac_copy(nc_kdf_hmac_ctx *dst, const nc_kdf_hmac_ctx *src)
{
    if (dst == NULL || src == NULL) return NC_ERR;
    if (src->inner.id == 0 || src->outer.id != src->inner.id) return NC_ERR;
    if (dst != src) memcpy(dst, src, sizeof *dst);
    return NC_OK;
}

void nc_kdf_hmac_clear(nc_kdf_hmac_ctx *ctx)
{
    if (ctx != NULL) nc_memzero(ctx, sizeof *ctx);
}

int nc_kdf_hmac(nc_hash_id id, uint8_t *tag, const uint8_t *key, size_t keylen,
                const uint8_t *msg, size_t msglen)
{
    nc_kdf_hmac_ctx ctx;
    int r;

    if (tag == NULL || (msg == NULL && msglen != 0)) return NC_ERR;
    r = nc_kdf_hmac_init(&ctx, id, key, keylen);
    if (r == NC_OK) r = nc_kdf_hmac_update(&ctx, msg, msglen);
    if (r == NC_OK) r = nc_kdf_hmac_final(&ctx, tag);
    nc_kdf_hmac_clear(&ctx);
    return r;
}

int nc_kdf_hmac_verify(nc_hash_id id, const uint8_t *tag, size_t taglen,
                       const uint8_t *key, size_t keylen, const uint8_t *msg, size_t msglen)
{
    nc_kdf_hmac_ctx ctx;
    int r;

    if (tag == NULL || (msg == NULL && msglen != 0)) return NC_ERR;
    if (!taglen_ok(nc_hash_digest_len(id), taglen)) return NC_ERR;
    r = nc_kdf_hmac_init(&ctx, id, key, keylen);
    if (r == NC_OK) r = nc_kdf_hmac_update(&ctx, msg, msglen);
    if (r == NC_OK) r = nc_kdf_hmac_final_verify(&ctx, tag, taglen);
    nc_kdf_hmac_clear(&ctx);
    return r;
}

/* ============================== HKDF ============================== */

int nc_kdf_hkdf_extract(nc_hash_id id, uint8_t *prk, const uint8_t *salt, size_t saltlen,
                        const uint8_t *ikm, size_t ikmlen)
{
    static const uint8_t zeros[NC_HASH_MAX_BYTES] = {0};
    const size_t digest = nc_hash_digest_len(id);

    if (prk == NULL || digest == 0) return NC_ERR;
    if ((salt == NULL && saltlen != 0) || (ikm == NULL && ikmlen != 0)) return NC_ERR;
    /* RFC 5869 section 2.2: "if not provided, [salt] is set to a string of HashLen zeros" */
    if (saltlen == 0) {
        salt = zeros;
        saltlen = digest;
    }
    return nc_kdf_hmac(id, prk, salt, saltlen, ikm, ikmlen);
}

int nc_kdf_hkdf_expand(nc_hash_id id, uint8_t *okm, size_t okmlen, const uint8_t *prk, size_t prklen,
                       const uint8_t *info, size_t infolen)
{
    nc_kdf_hmac_ctx base, ctx;
    uint8_t t[NC_HASH_MAX_BYTES];
    const size_t digest = nc_hash_digest_len(id);
    size_t done = 0, tlen = 0;
    uint8_t counter = 0;
    int r;

    if (digest == 0 || prk == NULL || prklen < digest) return NC_ERR;
    if ((okm == NULL && okmlen != 0) || (info == NULL && infolen != 0)) return NC_ERR;
    if (okmlen > (size_t)NC_KDF_HKDF_MAX_BLOCKS * digest) return NC_ERR;

    r = nc_kdf_hmac_init(&base, id, prk, prklen);
    /* T(0) = empty; T(i) = HMAC(PRK, T(i-1) | info | i), i = 1..255 */
    while (r == NC_OK && done < okmlen) {
        size_t n = okmlen - done;
        if (n > digest) n = digest;
        counter++;
        r = nc_kdf_hmac_copy(&ctx, &base);
        if (r == NC_OK) r = nc_kdf_hmac_update(&ctx, t, tlen);
        if (r == NC_OK) r = nc_kdf_hmac_update(&ctx, info, infolen);
        if (r == NC_OK) r = nc_kdf_hmac_update(&ctx, &counter, 1);
        if (r == NC_OK) r = nc_kdf_hmac_final(&ctx, t);
        if (r == NC_OK) {
            memcpy(okm + done, t, n);
            done += n;
            tlen = digest;
        }
    }
    nc_kdf_hmac_clear(&base);
    nc_kdf_hmac_clear(&ctx);
    nc_memzero(t, sizeof t);
    if (r != NC_OK && okmlen != 0) nc_memzero(okm, okmlen);
    return r;
}

int nc_kdf_hkdf(nc_hash_id id, uint8_t *okm, size_t okmlen, const uint8_t *salt, size_t saltlen,
                const uint8_t *ikm, size_t ikmlen, const uint8_t *info, size_t infolen)
{
    uint8_t prk[NC_HASH_MAX_BYTES];
    const size_t digest = nc_hash_digest_len(id);
    int r;

    /* check the expand arguments before any work, so a refused call writes nothing */
    if (digest == 0 || (okm == NULL && okmlen != 0) || (info == NULL && infolen != 0)) return NC_ERR;
    if (okmlen > (size_t)NC_KDF_HKDF_MAX_BLOCKS * digest) return NC_ERR;
    r = nc_kdf_hkdf_extract(id, prk, salt, saltlen, ikm, ikmlen);
    if (r == NC_OK) r = nc_kdf_hkdf_expand(id, okm, okmlen, prk, digest, info, infolen);
    nc_memzero(prk, sizeof prk);
    return r;
}
