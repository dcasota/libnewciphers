/* libnewciphers - wGCM, PROVISIONAL (not a NIST-specified construction).
 * SP 800-38D GCM generalised to the 256-bit block of Rijndael-256, with the 256-bit hash
 * selectable among named profiles (respondents' proposals to the SP 800-38D Rev. 1 second
 * pre-draft); see include/nc_wgcm.h and src/wgcm/README.md for every choice made.
 * Constant time: Rijndael-256 is the bitsliced nc_rijndael256; every GF(2^256) multiply is a
 * fixed 256-iteration shift/reduce loop driven by masks (no tables, no branches on H or data). */
#include <string.h>
#include "nc_wgcm.h"
#include "nc_rijndael256.h"
#include "nc_ct.h"

/* 256-bit field element as four 64-bit words.
 *  WGHASH profile: w[0] holds bits 0..63 of the GCM bit string (bit 0 = MSB of byte 0 =
 *                  coefficient of x^0), big-endian loads, i.e. SP 800-38D reflected order.
 *  DGGP / AVANZI:  little-endian integer, w[0] = bytes 0..7 (LE), bit i = coefficient of x^i. */
typedef struct { uint64_t w[4]; } wgcm_fe;

static wgcm_fe wgcm_load(int profile, const uint8_t b[32])
{
    wgcm_fe r;
    int i, j;
    for (i = 0; i < 4; i++) {
        uint64_t v = 0;
        if (profile == NC_WGCM_PROFILE_WGHASH)
            for (j = 0; j < 8; j++) v = (v << 8) | b[8 * i + j];
        else
            for (j = 7; j >= 0; j--) v = (v << 8) | b[8 * i + j];
        r.w[i] = v;
    }
    return r;
}

static void wgcm_store(int profile, uint8_t b[32], const wgcm_fe *a)
{
    int i, j;
    for (i = 0; i < 4; i++)
        for (j = 0; j < 8; j++)
            b[8 * i + j] = (uint8_t)(a->w[i] >> (profile == NC_WGCM_PROFILE_WGHASH ? 56 - 8 * j : 8 * j));
}

/* Optimization barrier: hides a mask's value from the optimizer.  A compiler that knows that
 * m = 0 - bit is 0 or all-ones may compile `z ^= m & y` into a branch on a bit of H or of the
 * data (seen with clang 22 -O2 on the same pattern in src/accordion/nc_accordion.c).  The Rust
 * port uses value_barrier_u64 at the same places. */
#if defined(__GNUC__) || defined(__clang__)
#define WGCM_CT_OPAQUE(v) __asm__("" : "+r"(v))
#else
#define WGCM_CT_OPAQUE(v) ((void)0)
#endif

/* WGHASH: X * Y mod f, f = x^256 + x^10 + x^5 + x^2 + 1, GCM bit order (SP 800-38D
 * Algorithm 1 with R = 1 + x^2 + x^5 + x^10 -> bits 0,2,5,10 -> 0xA420 0000 ...). */
static wgcm_fe wgcm_mul_gcm(const wgcm_fe *x, const wgcm_fe *y)
{
    wgcm_fe z = {{0, 0, 0, 0}}, v = *y;
    int i;
    for (i = 0; i < 256; i++) {
        uint64_t m = 0 - ((x->w[i >> 6] >> (63 - (i & 63))) & 1u);
        uint64_t lsb = 0 - (v.w[3] & 1u);
        WGCM_CT_OPAQUE(m);
        WGCM_CT_OPAQUE(lsb);
        z.w[0] ^= m & v.w[0]; z.w[1] ^= m & v.w[1];
        z.w[2] ^= m & v.w[2]; z.w[3] ^= m & v.w[3];
        v.w[3] = (v.w[3] >> 1) | (v.w[2] << 63);
        v.w[2] = (v.w[2] >> 1) | (v.w[1] << 63);
        v.w[1] = (v.w[1] >> 1) | (v.w[0] << 63);
        v.w[0] = (v.w[0] >> 1) ^ (lsb & 0xA420000000000000ULL);
    }
    return z;
}

/* DGGP: X * Y mod f in the plain little-endian representation (bit i = x^i).
 * Horner over the bits of X from x^255 down: Z <- Z*x mod f, then Z ^= x_i * Y. */
static wgcm_fe wgcm_mul_le(const wgcm_fe *x, const wgcm_fe *y)
{
    wgcm_fe z = {{0, 0, 0, 0}};
    int i;
    for (i = 255; i >= 0; i--) {
        uint64_t top = 0 - (z.w[3] >> 63);
        uint64_t m = 0 - ((x->w[i >> 6] >> (i & 63)) & 1u);
        WGCM_CT_OPAQUE(top);
        WGCM_CT_OPAQUE(m);
        z.w[3] = (z.w[3] << 1) | (z.w[2] >> 63);
        z.w[2] = (z.w[2] << 1) | (z.w[1] >> 63);
        z.w[1] = (z.w[1] << 1) | (z.w[0] >> 63);
        z.w[0] = (z.w[0] << 1) ^ (top & 0x425u);          /* x^256 = x^10 + x^5 + x^2 + 1 */
        z.w[0] ^= m & y->w[0]; z.w[1] ^= m & y->w[1];
        z.w[2] ^= m & y->w[2]; z.w[3] ^= m & y->w[3];
    }
    return z;
}

/* AVANZI: POLYVAL-style dot(X, Y) = X * Y * x^-256 mod p, p = x^256 + x^254 + x^251 + x^246 + 1,
 * little-endian representation.  Bit-serial Montgomery: for i = 0..255 { Z ^= x_i * Y;
 * Z <- Z * x^-1 mod p (add p if Z is odd, then shift right) }. */
#define WGCM_P_W3 ((1ULL << (254 - 192)) | (1ULL << (251 - 192)) | (1ULL << (246 - 192)))
static wgcm_fe wgcm_mul_mont(const wgcm_fe *x, const wgcm_fe *y)
{
    wgcm_fe z = {{0, 0, 0, 0}};
    int i;
    for (i = 0; i < 256; i++) {
        uint64_t m = 0 - ((x->w[i >> 6] >> (i & 63)) & 1u), odd;
        WGCM_CT_OPAQUE(m);
        z.w[0] ^= m & y->w[0]; z.w[1] ^= m & y->w[1];
        z.w[2] ^= m & y->w[2]; z.w[3] ^= m & y->w[3];
        odd = 0 - (z.w[0] & 1u);
        WGCM_CT_OPAQUE(odd);
        z.w[0] ^= odd & 1u;                               /* + p: constant term ...  */
        z.w[3] ^= odd & WGCM_P_W3;                        /* ... x^246, x^251, x^254 */
        z.w[0] = (z.w[0] >> 1) | (z.w[1] << 63);
        z.w[1] = (z.w[1] >> 1) | (z.w[2] << 63);
        z.w[2] = (z.w[2] >> 1) | (z.w[3] << 63);
        z.w[3] = (z.w[3] >> 1) | (odd & 0x8000000000000000ULL);   /* x^256 / x = x^255 */
    }
    return z;
}

typedef struct { wgcm_fe h, y; int profile; } wgcm_ghash;

static int wgcm_profile_ok(int p)
{
    return p == NC_WGCM_PROFILE_WGHASH || p == NC_WGCM_PROFILE_DGGP || p == NC_WGCM_PROFILE_AVANZI;
}

static void wgcm_ghash_init(wgcm_ghash *g, int profile, const uint8_t h[32])
{
    g->profile = profile;
    g->h = wgcm_load(profile, h);
    memset(&g->y, 0, sizeof g->y);
}

static void wgcm_ghash_block(wgcm_ghash *g, const uint8_t b[32])
{
    wgcm_fe x = wgcm_load(g->profile, b);
    int i;
    for (i = 0; i < 4; i++) x.w[i] ^= g->y.w[i];
    switch (g->profile) {               /* profile is a public parameter */
    case NC_WGCM_PROFILE_DGGP:   g->y = wgcm_mul_le(&x, &g->h); break;
    case NC_WGCM_PROFILE_AVANZI: g->y = wgcm_mul_mont(&x, &g->h); break;
    default:                     g->y = wgcm_mul_gcm(&x, &g->h); break;
    }
    nc_memzero(&x, sizeof x);
}

static void wgcm_ghash_data(wgcm_ghash *g, const uint8_t *d, size_t n) /* zero-padded */
{
    uint8_t blk[32];
    size_t i;
    for (i = 0; i + 32 <= n; i += 32) wgcm_ghash_block(g, d + i);
    if (i < n) {
        memset(blk, 0, 32);
        memcpy(blk, d + i, n - i);
        wgcm_ghash_block(g, blk);
        nc_memzero(blk, 32);
    }
}

static void wgcm_put_be(uint8_t *b, size_t nbytes, uint64_t hi, uint64_t lo)
{
    size_t i;
    for (i = 0; i < nbytes; i++) {
        size_t sh = 8 * (nbytes - 1 - i);
        b[i] = (uint8_t)(sh >= 64 ? hi >> (sh - 64) : lo >> sh);
    }
}

static void wgcm_put_le128(uint8_t *b, uint64_t hi, uint64_t lo)
{
    size_t i;
    for (i = 0; i < 16; i++) b[i] = (uint8_t)(i >= 8 ? hi >> (8 * (i - 8)) : lo >> (8 * i));
}

static uint64_t wgcm_nblocks(size_t n) { return (uint64_t)(n / 32) + ((n % 32) ? 1 : 0); }

/* Length limits (see nc_wgcm.h).  Public values only. */
static int wgcm_lengths_ok(size_t aadlen, size_t len)
{
    uint64_t cb = wgcm_nblocks(len), ab = wgcm_nblocks(aadlen);
    if (cb > NC_WGCM_MAX_PT_BLOCKS) return 0;      /* J0 uses 1, data 2 .. 2^64-1 */
    if (ab > NC_WGCM_MAX_AAD_BLOCKS) return 0;
    if (ab > UINT64_MAX - cb) return 0;            /* ab + cb + 1 <= 2^64 */
    return 1;
}

/* Common core.
 * dec == 0: in = plaintext, out = ciphertext; the hash runs over out; the full 32-byte tag
 *           value E_K(J0) ^ S is written to fulltag (tag/taglen unused).
 * dec == 1: in = ciphertext.  The hash runs over in and the first taglen bytes of
 *           E_K(J0) ^ S are compared with tag BEFORE any keystream is applied: on a mismatch
 *           the function returns WGCM_BAD_TAG and out has not been written at all, so
 *           unverified plaintext never exists in the caller's buffer.
 * Returns NC_OK, NC_ERR (invalid parameters) or WGCM_BAD_TAG. */
#define WGCM_BAD_TAG 1
static int wgcm_core(int profile, const uint8_t *key, size_t keylen, const uint8_t *iv, size_t ivlen,
                     const uint8_t *aad, size_t aadlen, const uint8_t *in, size_t len,
                     uint8_t *out, uint8_t fulltag[32], int dec, const uint8_t *tag, size_t taglen)
{
    nc_rijndael256_ctx ctx;
    wgcm_ghash g;
    uint8_t blk[32], cb[32], ks[32];
    uint64_t ctr;
    size_t i, j;
    int pass, rc = NC_OK;

    if (!wgcm_profile_ok(profile)) return NC_ERR;
    if (key == NULL || iv == NULL || (aad == NULL && aadlen) || ((in == NULL || out == NULL) && len))
        return NC_ERR;
    if (keylen != NC_WGCM_KEYBYTES || ivlen != NC_WGCM_NONCEBYTES) return NC_ERR;
    if (!wgcm_lengths_ok(aadlen, len)) return NC_ERR;
    if (nc_rijndael256_init(&ctx, key, keylen) != 0) return NC_ERR;

    memset(blk, 0, 32);
    nc_rijndael256_encrypt_block(&ctx, blk, blk);   /* H = E_K(0^256) */
    wgcm_ghash_init(&g, profile, blk);
    wgcm_ghash_data(&g, aad, aadlen);
    memcpy(cb, iv, 24);

    /* Two steps, GCTR and tag; encryption runs GCTR first, decryption the tag first. */
    for (pass = 0; pass < 2 && rc == NC_OK; pass++) {
        if (pass == dec) {
            /* GCTR from inc64(J0); J0 = IV || [1]_64 (big-endian counter in all profiles).
             * The counter cannot wrap: wgcm_lengths_ok() limits len to 2^64 - 2 blocks. */
            for (i = 0, ctr = 2; i < len; i += 32, ctr++) {
                size_t m = (len - i < 32) ? len - i : 32;
                wgcm_put_be(cb + 24, 8, 0, ctr);
                nc_rijndael256_encrypt_block(&ctx, ks, cb);
                for (j = 0; j < m; j++) out[i + j] = (uint8_t)(in[i + j] ^ ks[j]);
            }
        } else {
            /* hash over the ciphertext, then the length block (bit lengths): WGHASH
             * [len(A)]_128 || [len(C)]_128 big-endian; DGGP/AVANZI LE128(len(A)) || LE128(len(C)) */
            wgcm_ghash_data(&g, dec ? in : out, len);
            if (profile == NC_WGCM_PROFILE_WGHASH) {
                wgcm_put_be(blk, 16, (uint64_t)aadlen >> 61, (uint64_t)aadlen << 3);
                wgcm_put_be(blk + 16, 16, (uint64_t)len >> 61, (uint64_t)len << 3);
            } else {
                wgcm_put_le128(blk, (uint64_t)aadlen >> 61, (uint64_t)aadlen << 3);
                wgcm_put_le128(blk + 16, (uint64_t)len >> 61, (uint64_t)len << 3);
            }
            wgcm_ghash_block(&g, blk);

            wgcm_put_be(cb + 24, 8, 0, 1);                   /* J0 */
            nc_rijndael256_encrypt_block(&ctx, ks, cb);
            wgcm_store(profile, blk, &g.y);
            for (j = 0; j < 32; j++) fulltag[j] = (uint8_t)(ks[j] ^ blk[j]);

            if (dec) {
                /* Constant-time comparison (no early exit), reduced to one bit without
                 * branching.  Only that verdict is declassified: accept/reject is public by
                 * design (it is the return value). */
                uint8_t diff = 0;
                unsigned int ok;
                for (j = 0; j < taglen; j++) diff |= (uint8_t)(fulltag[j] ^ tag[j]);
                ok = (unsigned int)((((unsigned int)diff) - 1u) >> 8) & 1u;
                NC_CT_DECLASSIFY(&ok, sizeof ok);
                if (!ok) rc = WGCM_BAD_TAG;
            }
        }
    }

    nc_rijndael256_clear(&ctx);
    nc_memzero(&g, sizeof g);
    nc_memzero(blk, 32); nc_memzero(cb, 32); nc_memzero(ks, 32);
    return rc;
}

static int wgcm_taglen_ok(size_t t) { return t == 16 || t == 24 || t == 32; }

int nc_wgcm_encrypt_profile(int profile, const uint8_t *key, size_t keylen,
                            const uint8_t *nonce, size_t noncelen,
                            const uint8_t *aad, size_t aadlen, const uint8_t *pt, size_t len,
                            uint8_t *ct, uint8_t *tag, size_t taglen)
{
    uint8_t full[32];
    if (tag == NULL || !wgcm_taglen_ok(taglen)) return NC_ERR;
    if (wgcm_core(profile, key, keylen, nonce, noncelen, aad, aadlen, pt, len, ct, full, 0, NULL, 0) != NC_OK)
        return NC_ERR;
    memcpy(tag, full, taglen);
    nc_memzero(full, 32);
    return NC_OK;
}

int nc_wgcm_decrypt_profile(int profile, const uint8_t *key, size_t keylen,
                            const uint8_t *nonce, size_t noncelen,
                            const uint8_t *aad, size_t aadlen, const uint8_t *ct, size_t len,
                            uint8_t *pt, const uint8_t *tag, size_t taglen)
{
    uint8_t full[32];
    int rc = NC_ERR;
    if (tag != NULL && wgcm_taglen_ok(taglen) &&
        wgcm_core(profile, key, keylen, nonce, noncelen, aad, aadlen, ct, len, pt, full, 1, tag, taglen) == NC_OK)
        rc = NC_OK;
    /* documented behaviour: pt is zeroed on every failure (with pt == ct this erases the
     * rejected ciphertext) */
    if (rc != NC_OK && pt != NULL) nc_memzero(pt, len);
    nc_memzero(full, 32);
    return rc;
}

int nc_wgcm_encrypt(const uint8_t *key, size_t keylen, const uint8_t *nonce, size_t noncelen,
                    const uint8_t *aad, size_t aadlen, const uint8_t *pt, size_t len,
                    uint8_t *ct, uint8_t *tag, size_t taglen)
{
    return nc_wgcm_encrypt_profile(NC_WGCM_PROFILE_DEFAULT, key, keylen, nonce, noncelen,
                                   aad, aadlen, pt, len, ct, tag, taglen);
}

int nc_wgcm_decrypt(const uint8_t *key, size_t keylen, const uint8_t *nonce, size_t noncelen,
                    const uint8_t *aad, size_t aadlen, const uint8_t *ct, size_t len,
                    uint8_t *pt, const uint8_t *tag, size_t taglen)
{
    return nc_wgcm_decrypt_profile(NC_WGCM_PROFILE_DEFAULT, key, keylen, nonce, noncelen,
                                   aad, aadlen, ct, len, pt, tag, taglen);
}

int nc_wgcm_hash(int profile, const uint8_t h[32], const uint8_t *blocks, size_t nblocks,
                 uint8_t out[32])
{
    wgcm_ghash g;
    size_t i;
    if (!wgcm_profile_ok(profile) || h == NULL || out == NULL || (blocks == NULL && nblocks))
        return NC_ERR;
    wgcm_ghash_init(&g, profile, h);
    for (i = 0; i < nblocks; i++) wgcm_ghash_block(&g, blocks + 32 * i);
    wgcm_store(profile, out, &g.y);
    nc_memzero(&g, sizeof g);
    return NC_OK;
}

/* ---- IV generators ---- */
int nc_wgcm_ivgen_init_deterministic(nc_wgcm_ivgen *g, const uint8_t fixed[NC_WGCM_FIXEDBYTES])
{
    if (g == NULL || fixed == NULL) return NC_ERR;
    memcpy(g->fixed, fixed, NC_WGCM_FIXEDBYTES);
    g->count = 0;
    g->random = 0;
    return NC_OK;
}

int nc_wgcm_ivgen_init_random(nc_wgcm_ivgen *g)
{
    if (g == NULL) return NC_ERR;
    memset(g->fixed, 0, NC_WGCM_FIXEDBYTES);
    g->count = 0;
    g->random = 1;
    return NC_OK;
}

int nc_wgcm_ivgen_next(nc_wgcm_ivgen *g, uint8_t iv[NC_WGCM_NONCEBYTES])
{
    if (iv == NULL) return NC_ERR;
    if (g == NULL || g->count >= NC_WGCM_MAX_INVOCATIONS) {   /* per-key invocation limit */
        nc_memzero(iv, NC_WGCM_NONCEBYTES);
        return NC_ERR;
    }
    if (g->random) {
        if (nc_randombytes(iv, NC_WGCM_NONCEBYTES) != NC_OK) {
            nc_memzero(iv, NC_WGCM_NONCEBYTES);
            return NC_ERR;
        }
    } else {
        memcpy(iv, g->fixed, NC_WGCM_FIXEDBYTES);
        wgcm_put_be(iv + NC_WGCM_FIXEDBYTES, NC_WGCM_INVOCBYTES, 0, g->count);  /* 96-bit BE */
    }
    g->count++;
    return NC_OK;
}
