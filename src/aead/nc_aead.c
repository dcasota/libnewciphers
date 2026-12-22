/* libnewciphers - nc_aead: AES-GCM (SP 800-38D), ChaCha20-Poly1305 (RFC 8439), AES Key Wrap
 * KW / KWP (SP 800-38F, RFC 3394, RFC 5649) and a nonce helper.  See include/nc_aead.h for the
 * interface and src/aead/README.md for sources, limits and what is not implemented.
 *
 * Constant time, portable C11, no tables indexed by secrets, no secret-dependent branches:
 *  - AES: 64-bit bitsliced, four blocks per pass, Boyar-Peralta S-box circuit (aead_aes_ct64.h).
 *  - GHASH: carry-less multiplication from integer multiplications with holes, or (with
 *    -DNC_AEAD_GHASH_BITWISE) a 128-step masked shift-and-add (aead_ghash.h).
 *  - ChaCha20: 32-bit add / rotate / xor.  Poly1305: 26-bit limbs, 32x32->64 multiplications,
 *    branch-free final reduction.
 *  - Tag and integrity comparisons accumulate differences over the whole value and are reduced
 *    to one bit without branching; only that verdict is declassified.
 *
 * Optional hardware backends (aead_hw.h, -DNC_AEAD_HWACCEL): AES-NI + PCLMULQDQ on x86-64, ARMv8
 * Cryptography Extensions on AArch64, chosen at run time when the CPU has them.  Everything that
 * depends on the backend is in the section "AES and GHASH primitives"; the mode code (GCM, KW,
 * verify-before-decrypt, wiping) is the same for every backend. */
#include <string.h>
#include "nc_aead.h"
#include "nc_ct.h"
#include "nc_aead_internal.h"
#include "nc_cpu.h"              /* nc_common, private: run-time CPU features */
#include "aead_aes_ct64.h"
#include "aead_ghash.h"
#include "aead_hw.h"

static uint32_t aead_ld32le(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void aead_st32le(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

static uint64_t aead_ld64be(const uint8_t *p)
{
    uint64_t v = 0;
    int i;
    for (i = 0; i < 8; i++) v = (v << 8) | p[i];
    return v;
}

static void aead_st64be(uint8_t *p, uint64_t v)
{
    int i;
    for (i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (56 - 8 * i));
}

static void aead_st64le(uint8_t *p, uint64_t v)
{
    int i;
    for (i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (8 * i));
}

/* 1 if the n bytes at a and b are equal, else 0.  No early exit, no branch on the data. */
static unsigned aead_ct_equal(const uint8_t *a, const uint8_t *b, size_t n)
{
    unsigned diff = 0;
    size_t i;
    for (i = 0; i < n; i++) diff |= (unsigned)(a[i] ^ b[i]);
    return ((diff - 1u) >> 8) & 1u;
}

/* ============================== AES and GHASH primitives ==============================
 * The only code that knows about backends. */

/* Backend selection.
 *   aead_forced    one small integer, read and written atomically; set only by
 *                  nc_aead_internal_set_backend() (test programs, the constant-time harness);
 *                  NC_AEAD_BACKEND_AUTO in production.  The only global state of this library.
 *   the CPU        asked from the shared detection module of nc_common (src/common/nc_cpu.h),
 *                  which caches the answer for the process, honours the environment variable
 *                  NC_CPU_DISABLE and has the test mask nc_cpu_internal_set_mask().  A feature
 *                  that is masked there is absent here: the portable code runs, and
 *                  NC_AEAD_BACKEND_HW is refused. */
#if defined(AEAD_HW)
#if !defined(__STDC_NO_ATOMICS__)
#include <stdatomic.h>
static atomic_int aead_forced;
#define AEAD_SEL_LOAD(v)     atomic_load_explicit(&(v), memory_order_relaxed)
#define AEAD_SEL_STORE(v, x) atomic_store_explicit(&(v), (x), memory_order_relaxed)
#else
static volatile int aead_forced;
#define AEAD_SEL_LOAD(v)     (v)
#define AEAD_SEL_STORE(v, x) ((v) = (x))
#endif

static int aead_hw_available(void)
{
    return nc_cpu_has(AEAD_HW_NEED);
}

static int aead_use_hw(void)
{
    if (AEAD_SEL_LOAD(aead_forced) == NC_AEAD_BACKEND_PORTABLE) return 0;
    return aead_hw_available();
}
#else
static int aead_use_hw(void) { return 0; }
#endif

int nc_aead_internal_set_backend(int backend)
{
#if defined(AEAD_HW)
    if (backend == NC_AEAD_BACKEND_HW && !aead_hw_available()) return NC_ERR;
    if (backend != NC_AEAD_BACKEND_AUTO && backend != NC_AEAD_BACKEND_PORTABLE && backend != NC_AEAD_BACKEND_HW)
        return NC_ERR;
    AEAD_SEL_STORE(aead_forced, backend);
    return NC_OK;
#else
    return (backend == NC_AEAD_BACKEND_AUTO || backend == NC_AEAD_BACKEND_PORTABLE) ? NC_OK : NC_ERR;
#endif
}

int nc_aead_internal_backend(void)
{
    return aead_use_hw() ? NC_AEAD_BACKEND_HW : NC_AEAD_BACKEND_PORTABLE;
}

const char *nc_aead_internal_backend_name(int backend)
{
#if defined(AEAD_HW)
    if (backend == NC_AEAD_BACKEND_HW) return AEAD_HW_NAME;
#endif
    if (backend == NC_AEAD_BACKEND_PORTABLE) {
#if defined(NC_AEAD_GHASH_BITWISE)
        return "portable (bitsliced AES, bit-by-bit GHASH)";
#else
        return "portable (bitsliced AES, integer-multiplication GHASH)";
#endif
    }
    return "none";
}

/* An AES key and the backend that was chosen when it was set (one choice per operation). */
typedef struct {
    aead_aes aes;
    int hw;
} aead_key;

static int aead_key_set(aead_key *k, const uint8_t *key, size_t keylen)
{
    k->hw = aead_use_hw();
    return aead_aes_setkey(&k->aes, key, keylen, !k->hw);     /* bitsliced keys only if needed */
}

static void aead_aes_enc(const aead_key *k, uint8_t out[16], const uint8_t in[16])
{
#if defined(AEAD_HW)
    if (k->hw) { aead_hw_encrypt_block(k->aes.rk, k->aes.nr, out, in); return; }
#endif
    aead_aes_encrypt4(&k->aes, out, in, 1);
}

static void aead_aes_dec(const aead_key *k, uint8_t out[16], const uint8_t in[16])
{
#if defined(AEAD_HW)
    if (k->hw) { aead_hw_decrypt_block(k->aes.rk, k->aes.nr, out, in); return; }
#endif
    aead_aes_decrypt4(&k->aes, out, in, 1);
}

typedef struct {
    aead_key key;
    uint64_t h[2];      /* hash subkey H = E_K(0^128); h[0] = bytes 0..7 big-endian */
    uint64_t y[2];      /* GHASH accumulator */
#if defined(AEAD_HW)
    /* hardware backend only: H^1 .. H^8 for the aggregated GHASH (aead_hw.h, 256 bytes), computed
     * when the first input of eight or more blocks comes (hready = 1; a function of the public
     * lengths); wiped with the rest of the state by aead_gcm_clear */
    uint8_t htab[AEAD_HW_HTAB_BYTES];
    int hready;
#endif
} aead_gcm;

static int aead_gcm_setkey(aead_gcm *g, const uint8_t *key, size_t keylen)
{
    uint8_t hb[16];
    if (aead_key_set(&g->key, key, keylen) != NC_OK) return NC_ERR;
    memset(hb, 0, 16);
    aead_aes_enc(&g->key, hb, hb);
    g->h[0] = aead_ld64be(hb);
    g->h[1] = aead_ld64be(hb + 8);
    g->y[0] = g->y[1] = 0;
#if defined(AEAD_HW)
    g->hready = 0;
#endif
    nc_memzero(hb, 16);
    return NC_OK;
}

static void aead_gcm_clear(aead_gcm *g) { nc_memzero(g, sizeof *g); }

#if defined(AEAD_HW)
/* the table of powers of H, computed on first use */
static const uint8_t *aead_gcm_htab(aead_gcm *g)
{
    if (!g->hready) {
        aead_hw_ghash_init(g->htab, g->h);
        g->hready = 1;
    }
    return g->htab;
}
#endif

static void aead_gcm_encrypt_block(const aead_gcm *g, uint8_t out[16], const uint8_t in[16])
{
    aead_aes_enc(&g->key, out, in);
}

/* GCTR with the 32-bit counter of SP 800-38D: block i (i = 0, 1, ...) is encrypted under the
 * counter block j0[0..11] || [(ctr0 + i) mod 2^32]_32.  out and in may be equal.  The counter
 * arithmetic is branch-free (J0 depends on H when the IV is not 96 bits long). */
static void aead_gcm_ctr32(const aead_gcm *g, const uint8_t j0[16], uint32_t ctr0,
                           const uint8_t *in, uint8_t *out, size_t len)
{
    uint8_t ks[64];
    size_t i = 0, j;
    uint32_t c = ctr0;
#if defined(AEAD_HW)
    if (g->key.hw) { aead_hw_ctr32(g->key.aes.rk, g->key.aes.nr, j0, ctr0, in, out, len); return; }
#endif
    while (i < len) {                         /* four blocks per pass */
        size_t m = (len - i < 64) ? len - i : 64, nb = (m + 15) / 16, b;
        /* All four counter blocks are always written (constant trip count; only nb of them are
         * encrypted and used) and the counter is advanced afterwards. With a loop that ran to
         * nb and incremented c, GCC 12 -O2 expressed the loop exit as "c != c0 + nb" on the
         * counter itself, which is derived from H when the IV is not 96 bits long: the outcome
         * depends on nb alone, but it is a jump on secret-derived operands (reported by the
         * Valgrind check, target aead_aes_gcm).
         * GCC 13 -O2 for AArch64 did the same to this loop of four: it replaced b by the
         * induction variable cb = c + b and ended the loop with "cb != c + 4". The counter
         * therefore passes an optimisation barrier in every iteration: the compiler no longer
         * knows that cs is the same value each time, cannot run the loop on it, and b, which
         * is public, stays the loop counter. The barrier emits no instruction. */
        for (b = 0; b < 4; b++) {
            uint8_t *p = ks + 16 * b;
            uint32_t cs = c, cb;
            AEAD_CT_OPAQUE(cs);
            cb = cs + (uint32_t)b;
            memcpy(p, j0, 12);
            p[12] = (uint8_t)(cb >> 24); p[13] = (uint8_t)(cb >> 16); p[14] = (uint8_t)(cb >> 8); p[15] = (uint8_t)cb;
        }
        c += (uint32_t)nb;
        aead_aes_encrypt4(&g->key.aes, ks, ks, nb);
        for (j = 0; j < m; j++) out[i + j] = (uint8_t)(in[i + j] ^ ks[j]);
        i += m;
    }
    nc_memzero(ks, sizeof ks);
}

/* Y <- (Y ^ X_i) * H for nblocks whole blocks */
static void aead_ghash_blocks(aead_gcm *g, const uint8_t *data, size_t nblocks)
{
#if defined(AEAD_HW)
    if (g->key.hw) {           /* the table for eight blocks or more, or if it is there already */
        const uint8_t *t = (nblocks >= AEAD_HW_HPOW) ? aead_gcm_htab(g) : (g->hready ? g->htab : NULL);
        aead_hw_ghash_aggr(g->y, t, g->h, data, nblocks);
        return;
    }
#endif
#if defined(NC_AEAD_GHASH_BITWISE)
    aead_ghash_blocks_bitwise(g->y, g->h, data, nblocks);
#else
    aead_ghash_blocks_ctmul(g->y, g->h, data, nblocks);
#endif
}

/* ---- test-only entry points (nc_aead_internal.h) ---- */
int nc_aead_internal_aes_ecb(int backend, const uint8_t *key, size_t keylen, int decrypt,
                             const uint8_t *in, uint8_t *out, size_t nblocks)
{
    aead_aes k;
    size_t i;
    if (key == NULL || ((in == NULL || out == NULL) && nblocks)) return NC_ERR;
    if (backend != NC_AEAD_BACKEND_PORTABLE && backend != NC_AEAD_BACKEND_HW) return NC_ERR;
#if defined(AEAD_HW)
    if (backend == NC_AEAD_BACKEND_HW && !aead_hw_available()) return NC_ERR;
#else
    if (backend == NC_AEAD_BACKEND_HW) return NC_ERR;
#endif
    if (aead_aes_setkey(&k, key, keylen, 1) != NC_OK) { nc_memzero(&k, sizeof k); return NC_ERR; }
    if (backend == NC_AEAD_BACKEND_PORTABLE) {
        for (i = 0; i < nblocks; i += 4) {
            size_t n = (nblocks - i < 4) ? nblocks - i : 4;
            if (decrypt) aead_aes_decrypt4(&k, out + 16 * i, in + 16 * i, n);
            else aead_aes_encrypt4(&k, out + 16 * i, in + 16 * i, n);
        }
    }
#if defined(AEAD_HW)
    else {
        for (i = 0; i < nblocks; i++) {
            if (decrypt) aead_hw_decrypt_block(k.rk, k.nr, out + 16 * i, in + 16 * i);
            else aead_hw_encrypt_block(k.rk, k.nr, out + 16 * i, in + 16 * i);
        }
    }
#endif
    nc_memzero(&k, sizeof k);
    return NC_OK;
}

int nc_aead_internal_ghash(int impl, const uint8_t h[16], const uint8_t *blocks, size_t nblocks,
                           uint8_t out[16])
{
    uint64_t hh[2], y[2] = {0, 0};
    if (h == NULL || out == NULL || (blocks == NULL && nblocks)) return NC_ERR;
    hh[0] = aead_ld64be(h);
    hh[1] = aead_ld64be(h + 8);
    if (impl == NC_AEAD_GHASH_CTMUL) aead_ghash_blocks_ctmul(y, hh, blocks, nblocks);
    else if (impl == NC_AEAD_GHASH_BITWISE_IMPL) aead_ghash_blocks_bitwise(y, hh, blocks, nblocks);
#if defined(AEAD_HW)
    else if (impl == NC_AEAD_GHASH_HW && aead_hw_available()) aead_hw_ghash_blocks(y, hh, blocks, nblocks);
    else if (impl == NC_AEAD_GHASH_HW_AGGR && aead_hw_available()) {
        uint8_t htab[AEAD_HW_HTAB_BYTES];
        aead_hw_ghash_init(htab, hh);  /* used from eight blocks on, as in AES-GCM */
        aead_hw_ghash_aggr(y, nblocks >= AEAD_HW_HPOW ? htab : NULL, hh, blocks, nblocks);
        nc_memzero(htab, sizeof htab);
    }
#endif
    else return NC_ERR;
    aead_st64be(out, y[0]);
    aead_st64be(out + 8, y[1]);
    nc_memzero(hh, sizeof hh);
    nc_memzero(y, sizeof y);
    return NC_OK;
}

/* AES-GCM encryption with the hardware code as it was before the aggregated GHASH: GHASH one
 * block at a time, GCTR with counter blocks built in memory.  For the differential test and the
 * speed comparison only (nc_aead_internal.h). */
#if defined(AEAD_HW)
static void aead_ghash_ref(uint64_t y[2], const uint64_t h[2], const uint8_t *d, size_t n)
{
    uint8_t blk[16];
    if (n / 16) aead_hw_ghash_blocks(y, h, d, n / 16);
    if (n % 16) {
        memset(blk, 0, 16);
        memcpy(blk, d + 16 * (n / 16), n % 16);
        aead_hw_ghash_blocks(y, h, blk, 1);
        nc_memzero(blk, 16);
    }
}
#endif

int nc_aead_internal_gcm_hw_ref(const uint8_t *key, size_t keylen, const uint8_t *iv, size_t ivlen,
                                const uint8_t *aad, size_t aadlen, const uint8_t *pt, size_t len,
                                uint8_t *ct, uint8_t tag[16])
{
#if defined(AEAD_HW)
    aead_aes k;
    uint64_t h[2], y[2] = {0, 0};
    uint8_t j0[16], blk[16];
    uint32_t ctr;
    int i;
    if (key == NULL || iv == NULL || tag == NULL || (aad == NULL && aadlen) || ((pt == NULL || ct == NULL) && len))
        return NC_ERR;
    if (!aead_hw_available() || ivlen == 0 || (uint64_t)ivlen > NC_AEAD_AES_GCM_MAX_IV_BYTES ||
        (uint64_t)len > NC_AEAD_AES_GCM_MAX_PT_BYTES || (uint64_t)aadlen > NC_AEAD_AES_GCM_MAX_AAD_BYTES)
        return NC_ERR;
    if (aead_aes_setkey(&k, key, keylen, 0) != NC_OK) { nc_memzero(&k, sizeof k); return NC_ERR; }
    memset(blk, 0, 16);
    aead_hw_encrypt_block(k.rk, k.nr, blk, blk);
    h[0] = aead_ld64be(blk);
    h[1] = aead_ld64be(blk + 8);
    if (ivlen == 12) {
        memcpy(j0, iv, 12);
        j0[12] = 0; j0[13] = 0; j0[14] = 0; j0[15] = 1;
    } else {
        aead_ghash_ref(y, h, iv, ivlen);
        aead_st64be(blk, 0);
        aead_st64be(blk + 8, (uint64_t)ivlen << 3);
        aead_hw_ghash_blocks(y, h, blk, 1);
        aead_st64be(j0, y[0]);
        aead_st64be(j0 + 8, y[1]);
        y[0] = y[1] = 0;
    }
    ctr = ((uint32_t)j0[12] << 24) | ((uint32_t)j0[13] << 16) | ((uint32_t)j0[14] << 8) | j0[15];
    aead_ghash_ref(y, h, aad, aadlen);
    aead_hw_ctr32_ref(k.rk, k.nr, j0, ctr + 1u, pt, ct, len);
    aead_ghash_ref(y, h, ct, len);
    aead_st64be(blk, (uint64_t)aadlen << 3);
    aead_st64be(blk + 8, (uint64_t)len << 3);
    aead_hw_ghash_blocks(y, h, blk, 1);
    aead_hw_encrypt_block(k.rk, k.nr, blk, j0);
    aead_st64be(tag, y[0]);
    aead_st64be(tag + 8, y[1]);
    for (i = 0; i < 16; i++) tag[i] ^= blk[i];
    nc_memzero(&k, sizeof k); nc_memzero(h, sizeof h); nc_memzero(y, sizeof y);
    nc_memzero(j0, sizeof j0); nc_memzero(blk, sizeof blk);
    return NC_OK;
#else
    (void)key; (void)keylen; (void)iv; (void)ivlen; (void)aad; (void)aadlen; (void)pt; (void)len; (void)ct; (void)tag;
    return NC_ERR;
#endif
}

/* ============================== GCM mode ============================== */
/* GHASH over n bytes, the last block zero-padded */
static void aead_ghash_data(aead_gcm *g, const uint8_t *d, size_t n)
{
    uint8_t blk[16];
    size_t full = n / 16, rem = n % 16;
    if (full) aead_ghash_blocks(g, d, full);
    if (rem) {
        memset(blk, 0, 16);
        memcpy(blk, d + 16 * full, rem);
        aead_ghash_blocks(g, blk, 1);
        nc_memzero(blk, 16);
    }
}

static void aead_ghash_lengths(aead_gcm *g, uint64_t abytes, uint64_t cbytes)
{
    uint8_t blk[16];
    aead_st64be(blk, abytes << 3);            /* the callers bound both by 2^61 - 1 bytes */
    aead_st64be(blk + 8, cbytes << 3);
    aead_ghash_blocks(g, blk, 1);
}

#define AEAD_BAD_TAG 1

/* dec == 0: in = plaintext, out = ciphertext; the 16-byte tag value E_K(J0) ^ S goes to fulltag.
 * dec == 1: in = ciphertext; S is computed over in and the first taglen bytes of E_K(J0) ^ S are
 *           compared with tag BEFORE any keystream is applied: on a mismatch the function returns
 *           AEAD_BAD_TAG and out has not been written.
 * Returns NC_OK, NC_ERR (invalid parameters) or AEAD_BAD_TAG. */
static int aead_gcm_core(const uint8_t *key, size_t keylen, const uint8_t *iv, size_t ivlen,
                         const uint8_t *aad, size_t aadlen, const uint8_t *in, size_t len,
                         uint8_t *out, uint8_t fulltag[16], int dec, const uint8_t *tag, size_t taglen)
{
    aead_gcm g;
    uint8_t j0[16], s[16], ek[16];
    uint32_t ctr;
    size_t done = 0;            /* bytes already encrypted and hashed by the hardware bulk loop */
    const uint8_t *rin = in;    /* the rest of the input and output after them */
    uint8_t *rout = out;
    int pass, rc = NC_OK, j;

    if (key == NULL || iv == NULL || (aad == NULL && aadlen) || ((in == NULL || out == NULL) && len))
        return NC_ERR;
    if (ivlen == 0 || (uint64_t)ivlen > NC_AEAD_AES_GCM_MAX_IV_BYTES) return NC_ERR;
    if ((uint64_t)len > NC_AEAD_AES_GCM_MAX_PT_BYTES) return NC_ERR;
    if ((uint64_t)aadlen > NC_AEAD_AES_GCM_MAX_AAD_BYTES) return NC_ERR;
    if (aead_gcm_setkey(&g, key, keylen) != NC_OK) { aead_gcm_clear(&g); return NC_ERR; }

    if (ivlen == 12) {                         /* J0 = IV || 0^31 || 1 */
        memcpy(j0, iv, 12);
        j0[12] = 0; j0[13] = 0; j0[14] = 0; j0[15] = 1;
    } else {                                   /* J0 = GHASH_H(IV || 0^(s+64) || [len(IV)]_64) */
        aead_ghash_data(&g, iv, ivlen);
        aead_ghash_lengths(&g, 0, (uint64_t)ivlen);
        aead_st64be(j0, g.y[0]);
        aead_st64be(j0 + 8, g.y[1]);
        g.y[0] = g.y[1] = 0;
    }
    ctr = ((uint32_t)j0[12] << 24) | ((uint32_t)j0[13] << 16) | ((uint32_t)j0[14] << 8) | j0[15];

    aead_ghash_data(&g, aad, aadlen);

#if defined(AEAD_HW)
    /* Hardware encryption: the whole 128-byte groups with GCTR and GHASH interleaved in one loop
     * (aead_hw_gcm_encrypt_bulk); the two steps below then do the remaining 0 .. 127 bytes.
     * Decryption keeps the two separate steps: the tag is verified before any plaintext is
     * written. */
    if (!dec && g.key.hw && len >= 128) {
        done = aead_hw_gcm_encrypt_bulk(g.key.aes.rk, g.key.aes.nr, aead_gcm_htab(&g), g.y, j0, ctr + 1u, in, out, len);
        if (done) { rin += done; rout += done; }
    }
#endif

    /* Two steps, GCTR and tag; encryption runs GCTR first, decryption the tag first. */
    for (pass = 0; pass < 2 && rc == NC_OK; pass++) {
        if (pass == dec) {
            /* inc32(J0) + the blocks already done, wraps mod 2^32 (done / 16 < 2^32) */
            aead_gcm_ctr32(&g, j0, ctr + 1u + (uint32_t)(done / 16), rin, rout, len - done);
        } else {
            aead_ghash_data(&g, dec ? rin : rout, len - done);
            aead_ghash_lengths(&g, (uint64_t)aadlen, (uint64_t)len);
            aead_st64be(s, g.y[0]);
            aead_st64be(s + 8, g.y[1]);
            aead_gcm_encrypt_block(&g, ek, j0);
            for (j = 0; j < 16; j++) fulltag[j] = (uint8_t)(ek[j] ^ s[j]);
            if (dec) {
                /* Constant-time comparison; only the verdict is declassified: accept/reject is
                 * public by design (it is the return value). */
                unsigned ok = aead_ct_equal(fulltag, tag, taglen);
                NC_CT_DECLASSIFY(&ok, sizeof ok);
                if (!ok) rc = AEAD_BAD_TAG;
            }
        }
    }

    aead_gcm_clear(&g);
    nc_memzero(j0, 16); nc_memzero(s, 16); nc_memzero(ek, 16);
    return rc;
}

static int aead_gcm_taglen_ok(size_t t)
{
    return t >= NC_AEAD_AES_GCM_MINTAGBYTES && t <= NC_AEAD_AES_GCM_TAGBYTES;
}

int nc_aead_aes_gcm_encrypt_iv(const uint8_t *key, size_t keylen, const uint8_t *iv, size_t ivlen,
                               const uint8_t *aad, size_t aadlen, const uint8_t *pt, size_t len,
                               uint8_t *ct, uint8_t *tag, size_t taglen)
{
    uint8_t full[16];
    if (tag == NULL || !aead_gcm_taglen_ok(taglen)) return NC_ERR;
    if (aead_gcm_core(key, keylen, iv, ivlen, aad, aadlen, pt, len, ct, full, 0, NULL, 0) != NC_OK)
        return NC_ERR;
    memcpy(tag, full, taglen);
    nc_memzero(full, 16);
    return NC_OK;
}

int nc_aead_aes_gcm_decrypt_iv(const uint8_t *key, size_t keylen, const uint8_t *iv, size_t ivlen,
                               const uint8_t *aad, size_t aadlen, const uint8_t *ct, size_t len,
                               uint8_t *pt, const uint8_t *tag, size_t taglen)
{
    uint8_t full[16];
    int rc = NC_ERR;
    if (tag != NULL && aead_gcm_taglen_ok(taglen) &&
        aead_gcm_core(key, keylen, iv, ivlen, aad, aadlen, ct, len, pt, full, 1, tag, taglen) == NC_OK)
        rc = NC_OK;
    /* pt is zeroed on every failure (with pt == ct this erases the rejected ciphertext).  A length
     * above the limit cannot belong to a real buffer on any supported host; it is not touched. */
    if (rc != NC_OK && pt != NULL && (uint64_t)len <= NC_AEAD_AES_GCM_MAX_PT_BYTES) nc_memzero(pt, len);
    nc_memzero(full, 16);
    return rc;
}

int nc_aead_aes_gcm_encrypt(const uint8_t *key, size_t keylen,
        const uint8_t nonce[NC_AEAD_AES_GCM_NONCEBYTES],
                            const uint8_t *aad, size_t aadlen, const uint8_t *pt, size_t len,
                            uint8_t *ct, uint8_t *tag, size_t taglen)
{
    return nc_aead_aes_gcm_encrypt_iv(key, keylen, nonce, NC_AEAD_AES_GCM_NONCEBYTES, aad, aadlen,
                                      pt, len, ct, tag, taglen);
}

int nc_aead_aes_gcm_decrypt(const uint8_t *key, size_t keylen,
        const uint8_t nonce[NC_AEAD_AES_GCM_NONCEBYTES],
                            const uint8_t *aad, size_t aadlen, const uint8_t *ct, size_t len,
                            uint8_t *pt, const uint8_t *tag, size_t taglen)
{
    return nc_aead_aes_gcm_decrypt_iv(key, keylen, nonce, NC_AEAD_AES_GCM_NONCEBYTES, aad, aadlen,
                                      ct, len, pt, tag, taglen);
}

int nc_aead_aes_gcm_seal(const uint8_t *key, size_t keylen,
        const uint8_t nonce[NC_AEAD_AES_GCM_NONCEBYTES],
                         const uint8_t *aad, size_t aadlen, const uint8_t *pt, size_t len,
                         uint8_t *out)
{
    if (out == NULL || (uint64_t)len > NC_AEAD_AES_GCM_MAX_PT_BYTES) return NC_ERR;
    return nc_aead_aes_gcm_encrypt(key, keylen, nonce, aad, aadlen, pt, len, out, out + len,
                                   NC_AEAD_AES_GCM_TAGBYTES);
}

int nc_aead_aes_gcm_open(const uint8_t *key, size_t keylen,
        const uint8_t nonce[NC_AEAD_AES_GCM_NONCEBYTES],
                         const uint8_t *aad, size_t aadlen, const uint8_t *in, size_t inlen,
                         uint8_t *pt)
{
    size_t len;
    if (in == NULL || inlen < NC_AEAD_AES_GCM_TAGBYTES) return NC_ERR;
    len = inlen - NC_AEAD_AES_GCM_TAGBYTES;
    if (pt == NULL && len) return NC_ERR;
    return nc_aead_aes_gcm_decrypt(key, keylen, nonce, aad, aadlen, in, len, pt, in + len,
                                   NC_AEAD_AES_GCM_TAGBYTES);
}

/* ============================== ChaCha20 (RFC 8439 section 2.3, 2.4) ============================== */
#define AEAD_ROTL32(v, n) (((v) << (n)) | ((v) >> (32 - (n))))
#define AEAD_QR(a, b, c, d)                   \
    do {                                      \
        a += b; d ^= a; d = AEAD_ROTL32(d, 16); \
        c += d; b ^= c; b = AEAD_ROTL32(b, 12); \
        a += b; d ^= a; d = AEAD_ROTL32(d, 8);  \
        c += d; b ^= c; b = AEAD_ROTL32(b, 7);  \
    } while (0)

static void aead_chacha20_init(uint32_t st[16], const uint8_t key[32], const uint8_t nonce[12], uint32_t counter)
{
    int i;
    st[0] = 0x61707865u; st[1] = 0x3320646eu; st[2] = 0x79622d32u; st[3] = 0x6b206574u;
    for (i = 0; i < 8; i++) st[4 + i] = aead_ld32le(key + 4 * i);
    st[12] = counter;
    for (i = 0; i < 3; i++) st[13 + i] = aead_ld32le(nonce + 4 * i);
}

static void aead_chacha20_block(const uint32_t st[16], uint8_t out[64])
{
    uint32_t x[16];
    int i;
    memcpy(x, st, sizeof x);
    for (i = 0; i < 10; i++) {
        AEAD_QR(x[0], x[4], x[8], x[12]);
        AEAD_QR(x[1], x[5], x[9], x[13]);
        AEAD_QR(x[2], x[6], x[10], x[14]);
        AEAD_QR(x[3], x[7], x[11], x[15]);
        AEAD_QR(x[0], x[5], x[10], x[15]);
        AEAD_QR(x[1], x[6], x[11], x[12]);
        AEAD_QR(x[2], x[7], x[8], x[13]);
        AEAD_QR(x[3], x[4], x[9], x[14]);
    }
    for (i = 0; i < 16; i++) aead_st32le(out + 4 * i, x[i] + st[i]);
    nc_memzero(x, sizeof x);
}

/* 1 if len bytes can be processed starting at block `counter` without wrapping the 32-bit
 * block counter (public values only) */
static int aead_chacha20_len_ok(uint32_t counter, size_t len)
{
    uint64_t blocks = (uint64_t)(len / 64) + ((len % 64) ? 1 : 0);
    return blocks <= 0x100000000ULL - (uint64_t)counter;
}

/* the caller has checked aead_chacha20_len_ok() */
static void aead_chacha20_stream(const uint8_t key[32], const uint8_t nonce[12], uint32_t counter,
                                 const uint8_t *in, size_t len, uint8_t *out)
{
    uint32_t st[16];
    uint8_t ks[64];
    size_t i, j;
    aead_chacha20_init(st, key, nonce, counter);
    for (i = 0; i < len; i += 64) {
        size_t m = (len - i < 64) ? len - i : 64;
        aead_chacha20_block(st, ks);
        st[12]++;
        for (j = 0; j < m; j++) out[i + j] = (uint8_t)(in[i + j] ^ ks[j]);
    }
    nc_memzero(st, sizeof st);
    nc_memzero(ks, sizeof ks);
}

int nc_aead_chacha20_xor(const uint8_t key[32], const uint8_t nonce[12], uint32_t counter,
                         const uint8_t *in, size_t len, uint8_t *out)
{
    if (key == NULL || nonce == NULL || ((in == NULL || out == NULL) && len)) return NC_ERR;
    if (!aead_chacha20_len_ok(counter, len)) return NC_ERR;
    aead_chacha20_stream(key, nonce, counter, in, len, out);
    return NC_OK;
}

/* ============================== Poly1305 (RFC 8439 section 2.5) ==============================
 * h and r in five 26-bit limbs; products are 32x32->64.  After every block h is partially
 * reduced (limbs < 2^26 + small).  Constant time: fixed sequence of operations. */
typedef struct {
    uint32_t r[5];
    uint32_t h[5];
    uint32_t pad[4];
} aead_poly1305;

static void aead_poly1305_init(aead_poly1305 *p, const uint8_t key[32])
{
    int i;
    /* r &= 0x0ffffffc0ffffffc0ffffffc0fffffff, split into 26-bit limbs */
    p->r[0] = aead_ld32le(key) & 0x3ffffffu;
    p->r[1] = (aead_ld32le(key + 3) >> 2) & 0x3ffff03u;
    p->r[2] = (aead_ld32le(key + 6) >> 4) & 0x3ffc0ffu;
    p->r[3] = (aead_ld32le(key + 9) >> 6) & 0x3f03fffu;
    p->r[4] = (aead_ld32le(key + 12) >> 8) & 0x00fffffu;
    for (i = 0; i < 5; i++) p->h[i] = 0;
    for (i = 0; i < 4; i++) p->pad[i] = aead_ld32le(key + 16 + 4 * i);
}

/* h <- (h + block) * r mod 2^130 - 5 for nblocks 16-byte blocks; hibit = 2^24 adds the 2^128
 * bit of a full block, 0 is used for a final block that already carries its 0x01 byte. */
static void aead_poly1305_blocks(aead_poly1305 *p, const uint8_t *m, size_t nblocks, uint32_t hibit)
{
    const uint32_t r0 = p->r[0], r1 = p->r[1], r2 = p->r[2], r3 = p->r[3], r4 = p->r[4];
    const uint32_t s1 = r1 * 5, s2 = r2 * 5, s3 = r3 * 5, s4 = r4 * 5;
    uint32_t h0 = p->h[0], h1 = p->h[1], h2 = p->h[2], h3 = p->h[3], h4 = p->h[4], c;
    uint64_t d0, d1, d2, d3, d4;
    for (; nblocks; nblocks--, m += 16) {
        h0 += aead_ld32le(m) & 0x3ffffffu;
        h1 += (aead_ld32le(m + 3) >> 2) & 0x3ffffffu;
        h2 += (aead_ld32le(m + 6) >> 4) & 0x3ffffffu;
        h3 += (aead_ld32le(m + 9) >> 6) & 0x3ffffffu;
        h4 += (aead_ld32le(m + 12) >> 8) | hibit;

        d0 = (uint64_t)h0 * r0 + (uint64_t)h1 * s4 + (uint64_t)h2 * s3 + (uint64_t)h3 * s2 + (uint64_t)h4 * s1;
        d1 = (uint64_t)h0 * r1 + (uint64_t)h1 * r0 + (uint64_t)h2 * s4 + (uint64_t)h3 * s3 + (uint64_t)h4 * s2;
        d2 = (uint64_t)h0 * r2 + (uint64_t)h1 * r1 + (uint64_t)h2 * r0 + (uint64_t)h3 * s4 + (uint64_t)h4 * s3;
        d3 = (uint64_t)h0 * r3 + (uint64_t)h1 * r2 + (uint64_t)h2 * r1 + (uint64_t)h3 * r0 + (uint64_t)h4 * s4;
        d4 = (uint64_t)h0 * r4 + (uint64_t)h1 * r3 + (uint64_t)h2 * r2 + (uint64_t)h3 * r1 + (uint64_t)h4 * r0;

        c = (uint32_t)(d0 >> 26); h0 = (uint32_t)d0 & 0x3ffffffu;
        d1 += c; c = (uint32_t)(d1 >> 26); h1 = (uint32_t)d1 & 0x3ffffffu;
        d2 += c; c = (uint32_t)(d2 >> 26); h2 = (uint32_t)d2 & 0x3ffffffu;
        d3 += c; c = (uint32_t)(d3 >> 26); h3 = (uint32_t)d3 & 0x3ffffffu;
        d4 += c; c = (uint32_t)(d4 >> 26); h4 = (uint32_t)d4 & 0x3ffffffu;
        h0 += c * 5; c = h0 >> 26; h0 &= 0x3ffffffu;
        h1 += c;
    }
    p->h[0] = h0; p->h[1] = h1; p->h[2] = h2; p->h[3] = h3; p->h[4] = h4;
}

/* n bytes as whole blocks, the last one zero-padded to 16 bytes and treated as a full block
 * (the pad16 of the AEAD construction, RFC 8439 section 2.8) */
static void aead_poly1305_padded(aead_poly1305 *p, const uint8_t *d, size_t n)
{
    uint8_t blk[16];
    size_t full = n / 16, rem = n % 16;
    if (full) aead_poly1305_blocks(p, d, full, 1u << 24);
    if (rem) {
        memset(blk, 0, 16);
        memcpy(blk, d + 16 * full, rem);
        aead_poly1305_blocks(p, blk, 1, 1u << 24);
        nc_memzero(blk, 16);
    }
}

/* tag = (h mod 2^130 - 5) + s mod 2^128; wipes the state */
static void aead_poly1305_finish(aead_poly1305 *p, uint8_t tag[16])
{
    uint32_t h0 = p->h[0], h1 = p->h[1], h2 = p->h[2], h3 = p->h[3], h4 = p->h[4], c;
    uint32_t g0, g1, g2, g3, g4, mask, w[4];
    uint64_t f;
    int i;

    c = h1 >> 26; h1 &= 0x3ffffffu;
    h2 += c; c = h2 >> 26; h2 &= 0x3ffffffu;
    h3 += c; c = h3 >> 26; h3 &= 0x3ffffffu;
    h4 += c; c = h4 >> 26; h4 &= 0x3ffffffu;
    h0 += c * 5; c = h0 >> 26; h0 &= 0x3ffffffu;
    h1 += c;

    /* g = h + 5 - 2^130 = h - p; if that is not negative, h >= p and the result is g */
    g0 = h0 + 5; c = g0 >> 26; g0 &= 0x3ffffffu;
    g1 = h1 + c; c = g1 >> 26; g1 &= 0x3ffffffu;
    g2 = h2 + c; c = g2 >> 26; g2 &= 0x3ffffffu;
    g3 = h3 + c; c = g3 >> 26; g3 &= 0x3ffffffu;
    g4 = h4 + c - (1u << 26);

    mask = (g4 >> 31) - 1u;                   /* all ones if h >= p, else 0 */
    AEAD_CT_OPAQUE(mask);
    h0 = (h0 & ~mask) | (g0 & mask);
    h1 = (h1 & ~mask) | (g1 & mask);
    h2 = (h2 & ~mask) | (g2 & mask);
    h3 = (h3 & ~mask) | (g3 & mask);
    h4 = (h4 & ~mask) | (g4 & mask);

    w[0] = h0 | (h1 << 26);
    w[1] = (h1 >> 6) | (h2 << 20);
    w[2] = (h2 >> 12) | (h3 << 14);
    w[3] = (h3 >> 18) | (h4 << 8);

    f = 0;
    for (i = 0; i < 4; i++) {
        f += (uint64_t)w[i] + p->pad[i];
        aead_st32le(tag + 4 * i, (uint32_t)f);
        f >>= 32;
    }
    nc_memzero(w, sizeof w);
    nc_memzero(p, sizeof *p);
}

int nc_aead_poly1305(const uint8_t key[32], const uint8_t *msg, size_t len, uint8_t tag[16])
{
    aead_poly1305 p;
    uint8_t blk[16];
    size_t full = len / 16, rem = len % 16;
    if (key == NULL || tag == NULL || (msg == NULL && len)) return NC_ERR;
    aead_poly1305_init(&p, key);
    if (full) aead_poly1305_blocks(&p, msg, full, 1u << 24);
    if (rem) {
        memset(blk, 0, 16);
        memcpy(blk, msg + 16 * full, rem);
        blk[rem] = 1;                          /* the 2^(8 rem) bit of a short final block */
        aead_poly1305_blocks(&p, blk, 1, 0);
        nc_memzero(blk, 16);
    }
    aead_poly1305_finish(&p, tag);
    return NC_OK;
}

/* ============================== AEAD_CHACHA20_POLY1305 (RFC 8439 section 2.8) ============================== */
/* tag over aad || pad16 || ct || pad16 || le64(aadlen) || le64(len) under the one-time key
 * = first 32 bytes of ChaCha20 block 0 */
static void aead_chapoly_tag(const uint8_t key[32], const uint8_t nonce[12],
                             const uint8_t *aad, size_t aadlen, const uint8_t *ct, size_t len,
                             uint8_t tag[16])
{
    uint32_t st[16];
    uint8_t blk[64];
    aead_poly1305 p;
    aead_chacha20_init(st, key, nonce, 0);
    aead_chacha20_block(st, blk);
    aead_poly1305_init(&p, blk);
    aead_poly1305_padded(&p, aad, aadlen);
    aead_poly1305_padded(&p, ct, len);
    aead_st64le(blk, (uint64_t)aadlen);
    aead_st64le(blk + 8, (uint64_t)len);
    aead_poly1305_blocks(&p, blk, 1, 1u << 24);
    aead_poly1305_finish(&p, tag);
    nc_memzero(st, sizeof st);
    nc_memzero(blk, sizeof blk);
}

static int aead_chapoly_args_ok(const uint8_t *key, const uint8_t *nonce, const uint8_t *aad, size_t aadlen,
                                const uint8_t *in, size_t len, const uint8_t *out, const uint8_t *tag)
{
    if (key == NULL || nonce == NULL || tag == NULL) return 0;
    if ((aad == NULL && aadlen) || ((in == NULL || out == NULL) && len)) return 0;
    return aead_chacha20_len_ok(1, len);       /* len <= (2^32 - 1) * 64 */
}

int nc_aead_chacha20_poly1305_encrypt(const uint8_t key[NC_AEAD_CHACHA20_POLY1305_KEYBYTES],
        const uint8_t nonce[NC_AEAD_CHACHA20_POLY1305_NONCEBYTES],
                                      const uint8_t *aad, size_t aadlen,
                                      const uint8_t *pt, size_t len, uint8_t *ct,
        uint8_t tag[NC_AEAD_CHACHA20_POLY1305_TAGBYTES])
{
    if (!aead_chapoly_args_ok(key, nonce, aad, aadlen, pt, len, ct, tag)) return NC_ERR;
    aead_chacha20_stream(key, nonce, 1, pt, len, ct);
    aead_chapoly_tag(key, nonce, aad, aadlen, ct, len, tag);
    return NC_OK;
}

int nc_aead_chacha20_poly1305_decrypt(const uint8_t key[NC_AEAD_CHACHA20_POLY1305_KEYBYTES],
        const uint8_t nonce[NC_AEAD_CHACHA20_POLY1305_NONCEBYTES],
                                      const uint8_t *aad, size_t aadlen,
                                      const uint8_t *ct, size_t len, uint8_t *pt,
        const uint8_t tag[NC_AEAD_CHACHA20_POLY1305_TAGBYTES])
{
    uint8_t full[16];
    unsigned ok;
    if (!aead_chapoly_args_ok(key, nonce, aad, aadlen, ct, len, pt, tag)) {
        if (pt != NULL && (uint64_t)len <= NC_AEAD_CHACHA20_POLY1305_MAX_PT_BYTES) nc_memzero(pt, len);
        return NC_ERR;
    }
    aead_chapoly_tag(key, nonce, aad, aadlen, ct, len, full);
    /* Constant-time comparison; only the verdict is declassified: accept/reject is public by
     * design (it is the return value). */
    ok = aead_ct_equal(full, tag, 16);
    NC_CT_DECLASSIFY(&ok, sizeof ok);
    nc_memzero(full, 16);
    if (!ok) {
        if (pt != NULL) nc_memzero(pt, len);   /* nothing was decrypted; with pt == ct this erases ct */
        return NC_ERR;
    }
    aead_chacha20_stream(key, nonce, 1, ct, len, pt);
    return NC_OK;
}

int nc_aead_chacha20_poly1305_seal(const uint8_t key[NC_AEAD_CHACHA20_POLY1305_KEYBYTES],
        const uint8_t nonce[NC_AEAD_CHACHA20_POLY1305_NONCEBYTES],
                                   const uint8_t *aad, size_t aadlen,
                                   const uint8_t *pt, size_t len, uint8_t *out)
{
    if (out == NULL || (uint64_t)len > NC_AEAD_CHACHA20_POLY1305_MAX_PT_BYTES) return NC_ERR;
    return nc_aead_chacha20_poly1305_encrypt(key, nonce, aad, aadlen, pt, len, out, out + len);
}

int nc_aead_chacha20_poly1305_open(const uint8_t key[NC_AEAD_CHACHA20_POLY1305_KEYBYTES],
        const uint8_t nonce[NC_AEAD_CHACHA20_POLY1305_NONCEBYTES],
                                   const uint8_t *aad, size_t aadlen,
                                   const uint8_t *in, size_t inlen, uint8_t *pt)
{
    size_t len;
    if (in == NULL || inlen < 16) return NC_ERR;
    len = inlen - 16;
    if (pt == NULL && len) return NC_ERR;
    return nc_aead_chacha20_poly1305_decrypt(key, nonce, aad, aadlen, in, len, pt, in + len);
}

/* ============================== AES Key Wrap (SP 800-38F section 6; RFC 3394, RFC 5649) ============================== */
/* W (SP 800-38F algorithm 1 = RFC 3394 section 2.2.1, index-based): a = A (8 bytes, in/out),
 * r = R_1 .. R_n (8 n bytes, in/out), n >= 2. */
static void aead_kw_w(const aead_key *k, uint8_t a[8], uint8_t *r, uint64_t n)
{
    uint8_t b[16];
    uint64_t i, t = 0;
    int j;
    for (j = 0; j < 6; j++)
        for (i = 0; i < n; i++) {
            memcpy(b, a, 8);
            memcpy(b + 8, r + 8 * i, 8);
            aead_aes_enc(k, b, b);
            t++;
            aead_st64be(a, aead_ld64be(b) ^ t);
            memcpy(r + 8 * i, b + 8, 8);
        }
    nc_memzero(b, 16);
}

/* W^-1 (SP 800-38F algorithm 2 = RFC 3394 section 2.2.2) */
static void aead_kw_winv(const aead_key *k, uint8_t a[8], uint8_t *r, uint64_t n)
{
    uint8_t b[16];
    uint64_t i, t = 6 * n;
    int j;
    for (j = 0; j < 6; j++)
        for (i = n; i-- > 0;) {
            aead_st64be(b, aead_ld64be(a) ^ t);
            t--;
            memcpy(b + 8, r + 8 * i, 8);
            aead_aes_dec(k, b, b);
            memcpy(a, b, 8);
            memcpy(r + 8 * i, b + 8, 8);
        }
    nc_memzero(b, 16);
}

static const uint8_t AEAD_KW_ICV1[8] = {0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6};
static const uint8_t AEAD_KWP_ICV2[4] = {0xA6, 0x59, 0x59, 0xA6};

int nc_aead_aes_kw_wrap(const uint8_t *kek, size_t keklen, const uint8_t *pt, size_t ptlen,
                        uint8_t *ct)
{
    aead_key k;
    uint8_t a[8];
    if (kek == NULL || pt == NULL || ct == NULL) return NC_ERR;
    if (ptlen < NC_AEAD_AES_KW_MIN_PT_BYTES || ptlen % 8 != 0 ||
        (uint64_t)ptlen > NC_AEAD_AES_KW_MAX_PT_BYTES || ptlen > SIZE_MAX - 8)
        return NC_ERR;
    if (aead_key_set(&k, kek, keklen) != NC_OK) { nc_memzero(&k, sizeof k); return NC_ERR; }
    memmove(ct + 8, pt, ptlen);               /* ct == pt allowed */
    memcpy(a, AEAD_KW_ICV1, 8);
    aead_kw_w(&k, a, ct + 8, (uint64_t)(ptlen / 8));
    memcpy(ct, a, 8);
    nc_memzero(&k, sizeof k);
    nc_memzero(a, 8);
    return NC_OK;
}

int nc_aead_aes_kw_unwrap(const uint8_t *kek, size_t keklen, const uint8_t *ct, size_t ctlen,
                          uint8_t *pt)
{
    aead_key k;
    uint8_t a[8];
    unsigned ok;
    size_t ptlen;
    if (kek == NULL || ct == NULL || pt == NULL) return NC_ERR;
    if (ctlen < 8) return NC_ERR;
    ptlen = ctlen - 8;
    if ((uint64_t)ptlen > NC_AEAD_AES_KW_MAX_PT_BYTES) return NC_ERR;   /* no real buffer: not touched */
    if (ctlen < NC_AEAD_AES_KW_MIN_PT_BYTES + 8 || ctlen % 8 != 0 || aead_key_set(&k, kek, keklen) != NC_OK) {
        nc_memzero(&k, sizeof k);
        nc_memzero(pt, ptlen);
        return NC_ERR;
    }
    memcpy(a, ct, 8);
    memmove(pt, ct + 8, ptlen);               /* pt == ct allowed */
    aead_kw_winv(&k, a, pt, (uint64_t)(ptlen / 8));
    /* Constant-time comparison with the initial value; only the verdict is declassified:
     * accept/reject is public by design (it is the return value). */
    ok = aead_ct_equal(a, AEAD_KW_ICV1, 8);
    NC_CT_DECLASSIFY(&ok, sizeof ok);
    nc_memzero(&k, sizeof k);
    nc_memzero(a, 8);
    if (!ok) {
        nc_memzero(pt, ptlen);
        return NC_ERR;
    }
    return NC_OK;
}

int nc_aead_aes_kwp_wrap(const uint8_t *kek, size_t keklen, const uint8_t *pt, size_t ptlen,
                         uint8_t *ct, size_t *ctlen)
{
    aead_key k;
    uint8_t a[8], b[16];
    size_t padded;
    if (ctlen != NULL) *ctlen = 0;
    if (kek == NULL || pt == NULL || ct == NULL || ctlen == NULL) return NC_ERR;
    if (ptlen == 0 || (uint64_t)ptlen > NC_AEAD_AES_KWP_MAX_PT_BYTES || ptlen > SIZE_MAX - 15) return NC_ERR;
    if (aead_key_set(&k, kek, keklen) != NC_OK) { nc_memzero(&k, sizeof k); return NC_ERR; }
    padded = (ptlen + 7) / 8 * 8;
    memcpy(a, AEAD_KWP_ICV2, 4);
    a[4] = (uint8_t)((uint64_t)ptlen >> 24); a[5] = (uint8_t)(ptlen >> 16);
    a[6] = (uint8_t)(ptlen >> 8); a[7] = (uint8_t)ptlen;
    memmove(ct + 8, pt, ptlen);               /* ct == pt allowed */
    memset(ct + 8 + ptlen, 0, padded - ptlen);
    if (padded == 8) {                        /* one block: C = E_K(AIV || P) */
        memcpy(b, a, 8);
        memcpy(b + 8, ct + 8, 8);
        aead_aes_enc(&k, b, b);
        memcpy(ct, b, 16);
        nc_memzero(b, 16);
    } else {
        aead_kw_w(&k, a, ct + 8, (uint64_t)(padded / 8));
        memcpy(ct, a, 8);
    }
    *ctlen = padded + 8;
    nc_memzero(&k, sizeof k);
    nc_memzero(a, 8);
    return NC_OK;
}

int nc_aead_aes_kwp_unwrap(const uint8_t *kek, size_t keklen, const uint8_t *ct, size_t ctlen,
                           uint8_t *pt, size_t *ptlen)
{
    aead_key k;
    uint8_t a[8], b[16];
    size_t padded, i;
    uint64_t mli, lo, hi, gt, le;
    unsigned ok, bad = 0;
    if (ptlen != NULL) *ptlen = 0;
    if (kek == NULL || ct == NULL || pt == NULL || ptlen == NULL) return NC_ERR;
    if (ctlen < 8) return NC_ERR;
    padded = ctlen - 8;
    if ((uint64_t)padded > NC_AEAD_AES_KWP_MAX_PT_BYTES + 1) return NC_ERR;   /* longer than any KWP output */
    if (ctlen < 16 || ctlen % 8 != 0 || aead_key_set(&k, kek, keklen) != NC_OK) {
        nc_memzero(&k, sizeof k);
        nc_memzero(pt, padded);
        return NC_ERR;
    }
    if (padded == 8) {                        /* one block: AIV || P = D_K(C) */
        aead_aes_dec(&k, b, ct);
        memcpy(a, b, 8);
        memcpy(pt, b + 8, 8);
        nc_memzero(b, 16);
    } else {
        memcpy(a, ct, 8);
        memmove(pt, ct + 8, padded);          /* pt == ct allowed */
        aead_kw_winv(&k, a, pt, (uint64_t)(padded / 8));
    }
    /* RFC 5649 section 4.2 / SP 800-38F algorithm 6, all three checks in constant time and
     * combined before anything is revealed: (1) MSB32(A) = A65959A6; (2) the length field MLI
     * satisfies padded - 8 < MLI <= padded; (3) the padded - MLI last bytes are zero.  MLI is
     * secret until the verdict is known, so the padding test runs over the last 8 bytes with a
     * mask "index >= MLI" instead of a loop bounded by MLI. */
    mli = ((uint64_t)a[4] << 24) | ((uint64_t)a[5] << 16) | ((uint64_t)a[6] << 8) | a[7];
    lo = (uint64_t)padded - 8;
    hi = (uint64_t)padded;
    gt = (lo - mli) >> 63;                    /* 1 if MLI > padded - 8 */
    le = 1u ^ ((hi - mli) >> 63);             /* 1 if MLI <= padded */
    for (i = 0; i < 8; i++) {
        uint64_t idx = lo + i;
        uint64_t inpad = 0 - ((mli - idx - 1) >> 63);          /* all ones if idx >= MLI */
        AEAD_CT_OPAQUE(inpad);
        bad |= (unsigned)(pt[idx] & (uint8_t)inpad);
    }
    ok = aead_ct_equal(a, AEAD_KWP_ICV2, 4) & (unsigned)gt & (unsigned)le & (((bad - 1u) >> 8) & 1u);
    /* only the verdict is declassified: accept/reject is public by design (the return value) */
    NC_CT_DECLASSIFY(&ok, sizeof ok);
    nc_memzero(&k, sizeof k);
    if (!ok) {
        nc_memzero(a, 8);
        nc_memzero(pt, padded);
        return NC_ERR;
    }
    /* accepted: the plaintext length is an output of the function and now public */
    NC_CT_DECLASSIFY(&mli, sizeof mli);
    *ptlen = (size_t)mli;
    nc_memzero(a, 8);
    return NC_OK;
}

/* ============================== nonce helper ============================== */
int nc_aead_noncegen_init_deterministic(nc_aead_noncegen *g, const uint8_t fixed[NC_AEAD_NONCE_FIXEDBYTES])
{
    if (g == NULL || fixed == NULL) return NC_ERR;
    memcpy(g->fixed, fixed, NC_AEAD_NONCE_FIXEDBYTES);
    g->count = 0;
    g->random = 0;
    return NC_OK;
}

int nc_aead_noncegen_init_random(nc_aead_noncegen *g)
{
    if (g == NULL) return NC_ERR;
    memset(g->fixed, 0, NC_AEAD_NONCE_FIXEDBYTES);
    g->count = 0;
    g->random = 1;
    return NC_OK;
}

int nc_aead_noncegen_next(nc_aead_noncegen *g, uint8_t nonce[NC_AEAD_NONCEBYTES])
{
    if (nonce == NULL) return NC_ERR;
    if (g == NULL ||
        g->count >= (g->random ? NC_AEAD_NONCE_MAX_RANDOM : NC_AEAD_NONCE_MAX_DETERMINISTIC)) {
        nc_memzero(nonce, NC_AEAD_NONCEBYTES);         /* per-key limit: refuse, never wrap */
        return NC_ERR;
    }
    if (g->random) {
        if (nc_randombytes(nonce, NC_AEAD_NONCEBYTES) != NC_OK) {
            nc_memzero(nonce, NC_AEAD_NONCEBYTES);
            return NC_ERR;                              /* a failed draw is not counted */
        }
    } else {
        memcpy(nonce, g->fixed, NC_AEAD_NONCE_FIXEDBYTES);
        aead_st64be(nonce + NC_AEAD_NONCE_FIXEDBYTES, g->count);
    }
    g->count++;
    return NC_OK;
}

int nc_aead_random_nonce(uint8_t nonce[NC_AEAD_NONCEBYTES])
{
    if (nonce == NULL) return NC_ERR;
    if (nc_randombytes(nonce, NC_AEAD_NONCEBYTES) != NC_OK) {
        nc_memzero(nonce, NC_AEAD_NONCEBYTES);
        return NC_ERR;
    }
    return NC_OK;
}
