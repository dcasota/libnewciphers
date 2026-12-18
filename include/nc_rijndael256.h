/* libnewciphers - Rijndael-256: Rijndael with a 256-bit block and a 256-bit key,
 * as proposed by NIST for standardization (SP 800-197 pre-draft call for comments,
 * Dec 2024; NIST plans to add it to a revision of FIPS 197).
 * Parameters: Nb = 8, Nk = 8, Nr = 14, ShiftRows offsets (0,1,3,4).
 * Constant-time portable C (bitsliced, computed S-box; no secret-indexed tables). */
#ifndef NC_RIJNDAEL256_H
#define NC_RIJNDAEL256_H
#include "nc_common.h"
#ifdef __cplusplus
extern "C" {
#endif

#define NC_RIJNDAEL256_BLOCKBYTES 32
#define NC_RIJNDAEL256_KEYBYTES   32   /* only key size in NIST's proposal */
#define NC_RIJNDAEL256_ROUNDS     14

typedef struct {
    uint8_t rk[(NC_RIJNDAEL256_ROUNDS + 1) * NC_RIJNDAEL256_BLOCKBYTES]; /* expanded key */
} nc_rijndael256_ctx;

/* Expand key. keylen must be 32 (bytes); anything else returns non-zero. */
int nc_rijndael256_init(nc_rijndael256_ctx *ctx, const uint8_t *key, size_t keylen);
/* Encrypt / decrypt one 32-byte block. out and in may be the same buffer. */
void nc_rijndael256_encrypt_block(const nc_rijndael256_ctx *ctx, uint8_t out[32], const uint8_t in[32]);
void nc_rijndael256_decrypt_block(const nc_rijndael256_ctx *ctx, uint8_t out[32], const uint8_t in[32]);
/* Wipe the expanded key. */
void nc_rijndael256_clear(nc_rijndael256_ctx *ctx);

#ifdef __cplusplus
}
#endif
#endif
