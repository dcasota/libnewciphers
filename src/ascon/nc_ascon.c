/* libnewciphers - Ascon public API (wraps the ascon-c ref implementations). */
#include <string.h>

#include "nc_ascon.h"
#include "nc_ct.h"

/* upstream (private) headers: permutation and word helpers, all static inline */
#include "permutations.h"
#include "word.h"

/* renamed upstream entry points (see nc_ascon_namespace.h) */
int nc_ascon_ref_aead128_encrypt(unsigned char *c, unsigned long long *clen,
                                 const unsigned char *m, unsigned long long mlen,
                                 const unsigned char *ad, unsigned long long adlen,
                                 const unsigned char *nsec, const unsigned char *npub,
                                 const unsigned char *k);
int nc_ascon_ref_aead128_decrypt(unsigned char *m, unsigned long long *mlen,
                                 unsigned char *nsec, const unsigned char *c,
                                 unsigned long long clen, const unsigned char *ad,
                                 unsigned long long adlen, const unsigned char *npub,
                                 const unsigned char *k);
int nc_ascon_ref_hash256(unsigned char *out, const unsigned char *in, unsigned long long inlen);
int nc_ascon_ref_xof128(unsigned char *out, unsigned long long outlen,
                        const unsigned char *in, unsigned long long inlen);
int nc_ascon_ref_cxof128(unsigned char *out, unsigned long long outlen,
                         const unsigned char *in, unsigned long long inlen,
                         const unsigned char *cs, unsigned long long cslen);

static const uint8_t nc_ascon_empty[1] = {0};
#define NONNULL(p) ((p) ? (p) : nc_ascon_empty)

int nc_ascon_aead128_encrypt(uint8_t *c, size_t *clen, const uint8_t *m, size_t mlen,
                             const uint8_t *ad, size_t adlen, const uint8_t *npub,
                             const uint8_t *k) {
    unsigned long long cl = 0;
    if (!c || !npub || !k || (mlen && !m) || (adlen && !ad)) return NC_ERR;
    if (mlen > SIZE_MAX - NC_ASCON_AEAD128_TAGBYTES) return NC_ERR;
    if (nc_ascon_ref_aead128_encrypt(c, &cl, NONNULL(m), mlen, NONNULL(ad), adlen, NULL, npub, k) != 0)
        return NC_ERR;
    if (clen) *clen = (size_t)cl;
    return NC_OK;
}

int nc_ascon_aead128_decrypt(uint8_t *m, size_t *mlen, const uint8_t *c, size_t clen,
                             const uint8_t *ad, size_t adlen, const uint8_t *npub,
                             const uint8_t *k) {
    unsigned long long ml = 0;
    uint8_t dummy[1];
    if (!c || !npub || !k || (adlen && !ad)) return NC_ERR;
    if (clen < NC_ASCON_AEAD128_TAGBYTES) return NC_ERR;
    if (clen > NC_ASCON_AEAD128_TAGBYTES && !m) return NC_ERR;
    int r = nc_ascon_ref_aead128_decrypt(m ? m : dummy, &ml, NULL, c, clen, NONNULL(ad), adlen, npub,
                                         k);
    /* The tag comparison inside upstream is constant time (OR-accumulated XOR, branch-free
     * mapping to 0/-1). Only its final verdict (accept/reject) is declassified: it is public by
     * design, since the caller learns it from the return value anyway. */
    NC_CT_DECLASSIFY(&r, sizeof r);
    if (r != 0) {
        if (m && clen > NC_ASCON_AEAD128_TAGBYTES) {
            volatile uint8_t *vm = m;
            size_t i;
            for (i = 0; i < clen - NC_ASCON_AEAD128_TAGBYTES; i++) vm[i] = 0;
        }
        if (mlen) *mlen = 0;
        return NC_ERR;
    }
    if (mlen) *mlen = (size_t)ml;
    return NC_OK;
}

int nc_ascon_hash256(uint8_t out[NC_ASCON_HASH256_BYTES], const uint8_t *in, size_t inlen) {
    if (!out || (inlen && !in)) return NC_ERR;
    return nc_ascon_ref_hash256(out, NONNULL(in), inlen) == 0 ? NC_OK : NC_ERR;
}

int nc_ascon_xof128(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen) {
    if ((outlen && !out) || (inlen && !in)) return NC_ERR;
    if (outlen == 0) return NC_OK;
    return nc_ascon_ref_xof128(out, outlen, NONNULL(in), inlen) == 0 ? NC_OK : NC_ERR;
}

int nc_ascon_cxof128(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen,
                     const uint8_t *cs, size_t cslen) {
    if ((outlen && !out) || (inlen && !in) || (cslen && !cs)) return NC_ERR;
    if (cslen > NC_ASCON_CXOF128_MAX_CUSTOMBYTES) return NC_ERR;
    if (outlen == 0) return NC_OK;
    return nc_ascon_ref_cxof128(out, outlen, NONNULL(in), inlen, NONNULL(cs), cslen) == 0 ? NC_OK
                                                                                        : NC_ERR;
}

/* ===================================================================================
 * Ascon-AEAD128 with the SP 800-232 Sec. 4.2 implementation options (tag truncation,
 * nonce masking).  Same algorithm as upstream/aead128/aead.c (SP 800-232 Algorithms 3
 * and 4); written here because the upstream entry points fix the tag length to 16 bytes.
 * tests/test_ascon.c checks it against the upstream code on every AEAD KAT vector.
 * =================================================================================== */
#define NC_ASCON_AEAD_RATE 16

static int nc_ascon_ex_args_ok(size_t klen, size_t taglen) {
    return (klen == NC_ASCON_AEAD128_KEYBYTES || klen == NC_ASCON_AEAD128_NM_KEYBYTES) &&
           taglen >= NC_ASCON_AEAD128_MIN_TAGBYTES && taglen <= NC_ASCON_AEAD128_TAGBYTES;
}

/* Initialization and associated data.  kw[0..1] receive the key words. */
static void nc_ascon_aead_start(ascon_state_t *s, uint64_t kw[2], const uint8_t *k, size_t klen,
                                const uint8_t *npub, const uint8_t *ad, size_t adlen) {
    kw[0] = LOADBYTES(k, 8);
    kw[1] = LOADBYTES(k + 8, 8);
    s->x[0] = ASCON_128A_IV;
    s->x[1] = kw[0];
    s->x[2] = kw[1];
    s->x[3] = LOADBYTES(npub, 8);
    s->x[4] = LOADBYTES(npub + 8, 8);
    if (klen == NC_ASCON_AEAD128_NM_KEYBYTES) { /* nonce masking: N xor K2 (Sec. 4.2.2) */
        s->x[3] ^= LOADBYTES(k + 16, 8);
        s->x[4] ^= LOADBYTES(k + 24, 8);
    }
    P12(s);
    s->x[3] ^= kw[0];
    s->x[4] ^= kw[1];
    if (adlen) {
        while (adlen >= NC_ASCON_AEAD_RATE) {
            s->x[0] ^= LOADBYTES(ad, 8);
            s->x[1] ^= LOADBYTES(ad + 8, 8);
            P8(s);
            ad += NC_ASCON_AEAD_RATE;
            adlen -= NC_ASCON_AEAD_RATE;
        }
        if (adlen >= 8) {
            s->x[0] ^= LOADBYTES(ad, 8);
            s->x[1] ^= LOADBYTES(ad + 8, (int)(adlen - 8));
            s->x[1] ^= PAD(adlen - 8);
        } else {
            s->x[0] ^= LOADBYTES(ad, (int)adlen);
            s->x[0] ^= PAD(adlen);
        }
        P8(s);
    }
    s->x[4] ^= DSEP();
}

/* Finalization: writes the full 16-byte tag. */
static void nc_ascon_aead_finish(ascon_state_t *s, const uint64_t kw[2], uint8_t t[16]) {
    s->x[2] ^= kw[0];
    s->x[3] ^= kw[1];
    P12(s);
    s->x[3] ^= kw[0];
    s->x[4] ^= kw[1];
    STOREBYTES(t, s->x[3], 8);
    STOREBYTES(t + 8, s->x[4], 8);
}

int nc_ascon_aead128_encrypt_ex(uint8_t *c, size_t *clen, const uint8_t *m, size_t mlen,
                                const uint8_t *ad, size_t adlen, const uint8_t *npub,
                                const uint8_t *k, size_t klen, size_t taglen) {
    ascon_state_t s;
    uint64_t kw[2];
    uint8_t t[16];
    size_t total = mlen;
    if (!c || !npub || !k || (mlen && !m) || (adlen && !ad)) return NC_ERR;
    if (!nc_ascon_ex_args_ok(klen, taglen)) return NC_ERR;
    if (mlen > SIZE_MAX - taglen) return NC_ERR;
    nc_ascon_aead_start(&s, kw, k, klen, npub, ad, adlen);
    while (mlen >= NC_ASCON_AEAD_RATE) {
        s.x[0] ^= LOADBYTES(m, 8);
        s.x[1] ^= LOADBYTES(m + 8, 8);
        STOREBYTES(c, s.x[0], 8);
        STOREBYTES(c + 8, s.x[1], 8);
        P8(&s);
        m += NC_ASCON_AEAD_RATE;
        c += NC_ASCON_AEAD_RATE;
        mlen -= NC_ASCON_AEAD_RATE;
    }
    if (mlen >= 8) {
        s.x[0] ^= LOADBYTES(m, 8);
        s.x[1] ^= LOADBYTES(m + 8, (int)(mlen - 8));
        STOREBYTES(c, s.x[0], 8);
        STOREBYTES(c + 8, s.x[1], (int)(mlen - 8));
        s.x[1] ^= PAD(mlen - 8);
    } else {
        s.x[0] ^= LOADBYTES(m, (int)mlen);
        STOREBYTES(c, s.x[0], (int)mlen);
        s.x[0] ^= PAD(mlen);
    }
    c += mlen;
    nc_ascon_aead_finish(&s, kw, t);
    memcpy(c, t, taglen); /* leftmost taglen bytes (Sec. 4.2.1) */
    if (clen) *clen = total + taglen;
    nc_memzero(&s, sizeof s);
    nc_memzero(kw, sizeof kw);
    nc_memzero(t, sizeof t);
    return NC_OK;
}

int nc_ascon_aead128_decrypt_ex(uint8_t *m, size_t *mlen, const uint8_t *c, size_t clen,
                                const uint8_t *ad, size_t adlen, const uint8_t *npub,
                                const uint8_t *k, size_t klen, size_t taglen) {
    ascon_state_t s;
    uint64_t kw[2];
    uint8_t t[16], *m0 = m;
    size_t len, total, i;
    unsigned int diff = 0, ok;
    if (mlen) *mlen = 0;
    if (!c || !npub || !k || (adlen && !ad)) return NC_ERR;
    if (!nc_ascon_ex_args_ok(klen, taglen)) return NC_ERR;
    if (clen < taglen) return NC_ERR;
    total = len = clen - taglen;
    if (len && !m) return NC_ERR;
    nc_ascon_aead_start(&s, kw, k, klen, npub, ad, adlen);
    while (len >= NC_ASCON_AEAD_RATE) {
        uint64_t c0 = LOADBYTES(c, 8);
        uint64_t c1 = LOADBYTES(c + 8, 8);
        STOREBYTES(m, s.x[0] ^ c0, 8);
        STOREBYTES(m + 8, s.x[1] ^ c1, 8);
        s.x[0] = c0;
        s.x[1] = c1;
        P8(&s);
        m += NC_ASCON_AEAD_RATE;
        c += NC_ASCON_AEAD_RATE;
        len -= NC_ASCON_AEAD_RATE;
    }
    if (len >= 8) {
        uint64_t c0 = LOADBYTES(c, 8);
        uint64_t c1 = LOADBYTES(c + 8, (int)(len - 8));
        STOREBYTES(m, s.x[0] ^ c0, 8);
        STOREBYTES(m + 8, s.x[1] ^ c1, (int)(len - 8));
        s.x[0] = c0;
        s.x[1] = CLEARBYTES(s.x[1], (int)(len - 8));
        s.x[1] |= c1;
        s.x[1] ^= PAD(len - 8);
    } else {
        uint64_t c0 = LOADBYTES(c, (int)len);
        STOREBYTES(m, s.x[0] ^ c0, (int)len);
        s.x[0] = CLEARBYTES(s.x[0], (int)len);
        s.x[0] |= c0;
        s.x[0] ^= PAD(len);
    }
    c += len;
    nc_ascon_aead_finish(&s, kw, t);
    /* constant-time comparison of the (possibly truncated) tag: no early exit */
    for (i = 0; i < taglen; i++) diff |= (unsigned int)(c[i] ^ t[i]);
    ok = ((diff - 1u) >> 8) & 1u;
    nc_memzero(&s, sizeof s);
    nc_memzero(kw, sizeof kw);
    nc_memzero(t, sizeof t);
    /* Only the verdict is declassified: accept/reject is public (it is the return value). */
    NC_CT_DECLASSIFY(&ok, sizeof ok);
    if (!ok) {
        if (total) nc_memzero(m0, total);
        return NC_ERR;
    }
    if (mlen) *mlen = total;
    return NC_OK;
}

/* ===================================================================================
 * Incremental Ascon-Hash256 / Ascon-XOF128 / Ascon-CXOF128 (SP 800-232 Algorithms 5-7).
 * Rate 8 bytes, 12 rounds everywhere.  The one-shot functions above stay on the upstream
 * code; tests/test_ascon.c checks both against the same KAT files.
 * =================================================================================== */
enum { NC_ASCON_KIND_HASH256 = 0x48, NC_ASCON_KIND_XOF128 = 0x58, NC_ASCON_KIND_CXOF128 = 0x43 };
enum { NC_ASCON_PHASE_ABSORB = 1, NC_ASCON_PHASE_SQUEEZE = 2 };

static void nc_ascon_sponge_init(nc_ascon_hash_ctx *ctx, uint64_t iv, uint8_t kind) {
    ascon_state_t s;
    s.x[0] = iv;
    s.x[1] = s.x[2] = s.x[3] = s.x[4] = 0;
    P12(&s);
    memcpy(ctx->x, s.x, sizeof ctx->x);
    memset(ctx->buf, 0, sizeof ctx->buf);
    ctx->pos = 0;
    ctx->phase = NC_ASCON_PHASE_ABSORB;
    ctx->kind = kind;
}

static void nc_ascon_sponge_permute(nc_ascon_hash_ctx *ctx) {
    ascon_state_t s;
    memcpy(s.x, ctx->x, sizeof s.x);
    P12(&s);
    memcpy(ctx->x, s.x, sizeof s.x);
    nc_memzero(&s, sizeof s);
}

static void nc_ascon_sponge_absorb(nc_ascon_hash_ctx *ctx, const uint8_t *in, size_t inlen) {
    if (ctx->pos) { /* complete the buffered block first */
        while (inlen && ctx->pos < ASCON_HASH_RATE) {
            ctx->buf[ctx->pos++] = *in++;
            inlen--;
        }
        if (ctx->pos < ASCON_HASH_RATE) return;
        ctx->x[0] ^= LOADBYTES(ctx->buf, 8);
        nc_ascon_sponge_permute(ctx);
        ctx->pos = 0;
    }
    while (inlen >= ASCON_HASH_RATE) {
        ctx->x[0] ^= LOADBYTES(in, 8);
        nc_ascon_sponge_permute(ctx);
        in += ASCON_HASH_RATE;
        inlen -= ASCON_HASH_RATE;
    }
    while (inlen) {
        ctx->buf[ctx->pos++] = *in++;
        inlen--;
    }
}

/* pad the buffered partial block, absorb it and switch to squeezing */
static void nc_ascon_sponge_pad(nc_ascon_hash_ctx *ctx) {
    ctx->x[0] ^= LOADBYTES(ctx->buf, ctx->pos);
    ctx->x[0] ^= PAD(ctx->pos);
    nc_ascon_sponge_permute(ctx);
    nc_memzero(ctx->buf, sizeof ctx->buf);
    ctx->pos = 0;
}

static void nc_ascon_sponge_squeeze(nc_ascon_hash_ctx *ctx, uint8_t *out, size_t outlen) {
    while (outlen) {
        size_t n;
        if (ctx->pos == ASCON_HASH_RATE) { /* current block used up */
            nc_ascon_sponge_permute(ctx);
            ctx->pos = 0;
        }
        n = (size_t)ASCON_HASH_RATE - ctx->pos;
        if (n > outlen) n = outlen;
        STOREBYTES(out, ctx->x[0] >> (8 * ctx->pos), (int)n);
        ctx->pos = (uint8_t)(ctx->pos + n);
        out += n;
        outlen -= n;
    }
}

static int nc_ascon_ctx_absorbing(const nc_ascon_hash_ctx *ctx, uint8_t kind) {
    return ctx && ctx->kind == kind && ctx->phase == NC_ASCON_PHASE_ABSORB && ctx->pos < ASCON_HASH_RATE;
}

static int nc_ascon_x_absorb(nc_ascon_hash_ctx *ctx, uint8_t kind, const uint8_t *in, size_t inlen) {
    if (!nc_ascon_ctx_absorbing(ctx, kind) || (inlen && !in)) return NC_ERR;
    if (inlen) nc_ascon_sponge_absorb(ctx, in, inlen);
    return NC_OK;
}

static int nc_ascon_x_squeeze(nc_ascon_hash_ctx *ctx, uint8_t kind, uint8_t *out, size_t outlen) {
    if (!ctx || ctx->kind != kind || (outlen && !out)) return NC_ERR;
    if (ctx->phase == NC_ASCON_PHASE_ABSORB) {
        if (ctx->pos >= ASCON_HASH_RATE) return NC_ERR;
        nc_ascon_sponge_pad(ctx);
        ctx->phase = NC_ASCON_PHASE_SQUEEZE;
    } else if (ctx->phase != NC_ASCON_PHASE_SQUEEZE || ctx->pos > ASCON_HASH_RATE) {
        return NC_ERR;
    }
    nc_ascon_sponge_squeeze(ctx, out, outlen);
    return NC_OK;
}

void nc_ascon_hash_clear(nc_ascon_hash_ctx *ctx) {
    if (ctx) nc_memzero(ctx, sizeof *ctx);
}

int nc_ascon_hash256_init(nc_ascon_hash_ctx *ctx) {
    if (!ctx) return NC_ERR;
    nc_ascon_sponge_init(ctx, ASCON_HASH_IV, NC_ASCON_KIND_HASH256);
    return NC_OK;
}

int nc_ascon_hash256_update(nc_ascon_hash_ctx *ctx, const uint8_t *in, size_t inlen) {
    return nc_ascon_x_absorb(ctx, NC_ASCON_KIND_HASH256, in, inlen);
}

int nc_ascon_hash256_final(nc_ascon_hash_ctx *ctx, uint8_t out[NC_ASCON_HASH256_BYTES]) {
    if (!nc_ascon_ctx_absorbing(ctx, NC_ASCON_KIND_HASH256) || !out) return NC_ERR;
    nc_ascon_sponge_pad(ctx);
    nc_ascon_sponge_squeeze(ctx, out, NC_ASCON_HASH256_BYTES);
    nc_ascon_hash_clear(ctx);
    return NC_OK;
}

int nc_ascon_xof128_init(nc_ascon_hash_ctx *ctx) {
    if (!ctx) return NC_ERR;
    nc_ascon_sponge_init(ctx, ASCON_XOF_IV, NC_ASCON_KIND_XOF128);
    return NC_OK;
}

int nc_ascon_xof128_absorb(nc_ascon_hash_ctx *ctx, const uint8_t *in, size_t inlen) {
    return nc_ascon_x_absorb(ctx, NC_ASCON_KIND_XOF128, in, inlen);
}

int nc_ascon_xof128_squeeze(nc_ascon_hash_ctx *ctx, uint8_t *out, size_t outlen) {
    return nc_ascon_x_squeeze(ctx, NC_ASCON_KIND_XOF128, out, outlen);
}

int nc_ascon_cxof128_init(nc_ascon_hash_ctx *ctx, const uint8_t *cs, size_t cslen) {
    if (!ctx) return NC_ERR;
    nc_ascon_hash_clear(ctx);
    if ((cslen && !cs) || cslen > NC_ASCON_CXOF128_MAX_CUSTOMBYTES) return NC_ERR;
    nc_ascon_sponge_init(ctx, ASCON_CXOF_IV, NC_ASCON_KIND_CXOF128);
    ctx->x[0] ^= (uint64_t)cslen * 8; /* customization length in bits */
    nc_ascon_sponge_permute(ctx);
    if (cslen) nc_ascon_sponge_absorb(ctx, cs, cslen);
    nc_ascon_sponge_pad(ctx);         /* the customization string has its own padding */
    return NC_OK;
}

int nc_ascon_cxof128_absorb(nc_ascon_hash_ctx *ctx, const uint8_t *in, size_t inlen) {
    return nc_ascon_x_absorb(ctx, NC_ASCON_KIND_CXOF128, in, inlen);
}

int nc_ascon_cxof128_squeeze(nc_ascon_hash_ctx *ctx, uint8_t *out, size_t outlen) {
    return nc_ascon_x_squeeze(ctx, NC_ASCON_KIND_CXOF128, out, outlen);
}
