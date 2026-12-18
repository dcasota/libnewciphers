/* libnewciphers - portable replacement for QR-UOV's OpenSSL-based src/prim.c.
 * Same API as upstream prim.h (compiled with NC_QRUOV_PORTABLE_PRIM):
 *   SHAKE128/SHAKE256 (FIPS 202) - straightforward Keccak-f[1600] sponge
 *   AES-128-CTR with 8-byte IV || 64-bit big-endian block counter starting at 0
 *     (identical to OpenSSL EVP_aes_128_ctr with iv = IV||0^64), using the constant-time
 *     fixsliced AES-128 from pqov (portable/aes128_4r_ffs.c, CC0/Apache-2.0).
 * Released under the Zero-Clause BSD license like the rest of QR-UOV's sources. */
#include <stdlib.h>
#include <string.h>
#include "prim.h"
#include "nc_common.h"
#include "aes128_4r_ffs.h"

/* ------------------------------------------------------------------ Keccak */
static const uint64_t keccak_rc[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
    0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL};
static const unsigned keccak_rho[25] = {
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14};

#define ROL64(a, n) ((n) ? (((a) << (n)) | ((a) >> (64 - (n)))) : (a))

static void keccak_f1600(uint64_t A[25]) {
    for (int round = 0; round < 24; round++) {
        uint64_t C[5], D[5], B[25];
        for (int x = 0; x < 5; x++) C[x] = A[x] ^ A[x + 5] ^ A[x + 10] ^ A[x + 15] ^ A[x + 20];
        for (int x = 0; x < 5; x++) D[x] = C[(x + 4) % 5] ^ ROL64(C[(x + 1) % 5], 1);
        for (int i = 0; i < 25; i++) A[i] ^= D[i % 5];
        /* rho + pi: B[y, 2x+3y] = rot(A[x,y], r[x,y]) */
        for (int x = 0; x < 5; x++)
            for (int y = 0; y < 5; y++)
                B[y + 5 * ((2 * x + 3 * y) % 5)] = ROL64(A[x + 5 * y], keccak_rho[x + 5 * y]);
        for (int y = 0; y < 5; y++)
            for (int x = 0; x < 5; x++)
                A[x + 5 * y] = B[x + 5 * y] ^ ((~B[(x + 1) % 5 + 5 * y]) & B[(x + 2) % 5 + 5 * y]);
        A[0] ^= keccak_rc[round];
    }
}

static void keccak_xor_byte(uint64_t s[25], unsigned i, uint8_t b) {
    s[i >> 3] ^= (uint64_t)b << (8 * (i & 7));
}
static uint8_t keccak_get_byte(const uint64_t s[25], unsigned i) {
    return (uint8_t)(s[i >> 3] >> (8 * (i & 7)));
}

static void sponge_reset(uint64_t s[25], unsigned *pos, int *squeezing) {
    /* (re)initialisation that also wipes a previous (possibly secret) state */
    nc_memzero(s, 25 * sizeof(uint64_t));
    *pos = 0;
    *squeezing = 0;
}

static void sponge_absorb(uint64_t s[25], unsigned *pos, unsigned rate, const uint8_t *in, size_t len) {
    while (len--) {
        keccak_xor_byte(s, (*pos)++, *in++);
        if (*pos == rate) {
            keccak_f1600(s);
            *pos = 0;
        }
    }
}

static void sponge_finalize(uint64_t s[25], unsigned *pos, unsigned rate) {
    keccak_xor_byte(s, *pos, 0x1F);
    keccak_xor_byte(s, rate - 1, 0x80);
    keccak_f1600(s);
    *pos = 0;
}

static void sponge_squeeze(uint64_t s[25], unsigned *pos, unsigned rate, uint8_t *out, size_t len) {
    while (len--) {
        if (*pos == rate) {
            keccak_f1600(s);
            *pos = 0;
        }
        *out++ = keccak_get_byte(s, (*pos)++);
    }
}

#define SHAKE128_RATE_ 168u
#define SHAKE256_RATE_ 136u

void shake256_init(shake256 *ctx) { shake256_reset(ctx); }
void shake256_reset(shake256 *ctx) { sponge_reset(ctx->s, &ctx->pos, &ctx->squeezing); }
void shake256_update(shake256 *ctx, const uint8_t *data, size_t size) {
    if (ctx->squeezing) abort(); /* API misuse, same contract as upstream */
    sponge_absorb(ctx->s, &ctx->pos, SHAKE256_RATE_, data, size);
}
void shake256_squeeze(shake256 *ctx, uint8_t *dst, size_t size) {
    if (!ctx->squeezing) {
        sponge_finalize(ctx->s, &ctx->pos, SHAKE256_RATE_);
        ctx->squeezing = 1;
    }
    sponge_squeeze(ctx->s, &ctx->pos, SHAKE256_RATE_, dst, size);
}
void shake256_digestfinal(shake256 *ctx, uint8_t *dst, size_t size) { shake256_squeeze(ctx, dst, size); }
void shake256_free(shake256 *ctx) {
    volatile uint8_t *p = (volatile uint8_t *)ctx;
    for (size_t i = 0; i < sizeof *ctx; i++) p[i] = 0;
}

void shake128_init(shake128 *ctx) { sponge_reset(ctx->s, &ctx->pos, &ctx->squeezing); }
void shake128_update(shake128 *ctx, const uint8_t *data, size_t size) {
    if (ctx->squeezing) abort();
    sponge_absorb(ctx->s, &ctx->pos, SHAKE128_RATE_, data, size);
}
void shake128_digestfinal(shake128 *ctx, uint8_t *dst, size_t size) {
    if (!ctx->squeezing) {
        sponge_finalize(ctx->s, &ctx->pos, SHAKE128_RATE_);
        ctx->squeezing = 1;
    }
    sponge_squeeze(ctx->s, &ctx->pos, SHAKE128_RATE_, dst, size);
}
void shake128_free(shake128 *ctx) {
    volatile uint8_t *p = (volatile uint8_t *)ctx;
    for (size_t i = 0; i < sizeof *ctx; i++) p[i] = 0;
}

/* ------------------------------------------------------------- AES-128-CTR */
void aes128ctr_init(aes128 *ctx, const uint8_t key[16]) {
    aes128_keyschedule_ffs_lut(ctx->rkeys, key);
}

static void ctr_block(uint8_t blk[16], const uint8_t iv[8], uint64_t ctr) {
    memcpy(blk, iv, 8);
    for (int i = 0; i < 8; i++) blk[8 + i] = (uint8_t)(ctr >> (56 - 8 * i));
}

void aes128ctr_stream(aes128 *ctx, const uint8_t iv[8], uint8_t *dst, size_t size) {
    uint8_t p0[16], p1[16], c0[16], c1[16];
    uint64_t ctr = 0;
    while (size >= 32) {
        ctr_block(p0, iv, ctr);
        ctr_block(p1, iv, ctr + 1);
        aes128_encrypt_ffs(dst, dst + 16, p0, p1, ctx->rkeys);
        ctr += 2;
        dst += 32;
        size -= 32;
    }
    if (size > 0) {
        ctr_block(p0, iv, ctr);
        ctr_block(p1, iv, ctr + 1);
        aes128_encrypt_ffs(c0, c1, p0, p1, ctx->rkeys);
        if (size <= 16) {
            memcpy(dst, c0, size);
        } else {
            memcpy(dst, c0, 16);
            memcpy(dst + 16, c1, size - 16);
        }
    }
}

void aes128ctr_free(aes128 *ctx) {
    volatile uint8_t *p = (volatile uint8_t *)ctx;
    for (size_t i = 0; i < sizeof *ctx; i++) p[i] = 0;
}
