/* libnewciphers - Rijndael-256 (Nb = 8, Nk = 8, Nr = 14), constant-time. */
#include "nc_rijndael256.h"
#include "rijndael_ct_impl.h"

typedef char nc_rijndael256_rk_size_check[(sizeof(((nc_rijndael256_ctx *)0)->rk) >= 15 * 32) ? 1 : -1];

int nc_rijndael256_init(nc_rijndael256_ctx *ctx, const uint8_t *key, size_t keylen)
{
    uint8_t rk[RJCT_RKBYTES];
    if (ctx == NULL || key == NULL || keylen != NC_RIJNDAEL256_KEYBYTES) return NC_ERR;
    if (rjct_expand_key(rk, key, (unsigned)keylen, 8) != NC_RIJNDAEL256_ROUNDS) return NC_ERR;
    memcpy(ctx->rk, rk, sizeof ctx->rk);
    rjct_memzero(rk, sizeof rk);
    return NC_OK;
}

void nc_rijndael256_encrypt_block(const nc_rijndael256_ctx *ctx, uint8_t out[32], const uint8_t in[32])
{
    rjct_encrypt(ctx->rk, 8, NC_RIJNDAEL256_ROUNDS, out, in);
}

void nc_rijndael256_decrypt_block(const nc_rijndael256_ctx *ctx, uint8_t out[32], const uint8_t in[32])
{
    rjct_decrypt(ctx->rk, 8, NC_RIJNDAEL256_ROUNDS, out, in);
}

void nc_rijndael256_clear(nc_rijndael256_ctx *ctx)
{
    if (ctx) rjct_memzero(ctx->rk, sizeof ctx->rk);
}
