/* libnewciphers - accordion:
 *  - HCTR2 (Crowley, Huckleberry, Biggers; ePrint 2021/1441) over AES-128/192/256, the basis
 *    NIST proposes for Acc128 in the SP 800-197A pre-draft call for comments (June 2025);
 *  - CHCTR2 (HCTR2 cascaded twice under independent keys; Y. Naito, "CHCTR Family for BBBAcc",
 *    Algorithm 2, attached to comment 6 in NIST's "Pre-draft Public Comments on SP 800-197A";
 *    Chen, Hiraga, Mouha, Naito, Sasaki, Sugawara, ASIACRYPT 2025, LNCS 16245 pp. 3-34 /
 *    ePrint 2026/085) over AES-128/256;
 *  - EXPERIMENTAL HCTR2 over Rijndael-256 (n = 256): our own generalisation, NOT NIST Acc256
 *    (every choice is listed in README.md).
 *
 * Input caps are per mode (message and tweak each): HCTR2 2^48 bits, CHCTR2 2^64 bits,
 * HCTR2-R256 limited only by size_t; see nc_accordion.h and README.
 *
 * Constant-time portable C: AES / Rijndael-256 from the shared bitsliced Rijndael core,
 * POLYVAL / POLYVAL-256 by a masked shift-and-add multiplication (no tables, no PCLMUL). */
#include "nc_accordion.h"
#include "rijndael_ct_impl.h"

/* ---------------- POLYVAL (RFC 8452) and POLYVAL-256 ----------------
 * Field element of GF(2^(64 nw)), little-endian: bit j of w[i] = coefficient of x^(64 i + j).
 * nw = 2: GF(2^128) mod x^128 + x^127 + x^126 + x^121 + 1   (POLYVAL, RFC 8452)
 * nw = 4: GF(2^256) mod x^256 + x^10 + x^5 + x^2 + 1         (POLYVAL-256, our choice)
 * dot(a, b) = a * b * x^-(64 nw); POLYVAL(H, X1..Xs): S0 = 0, Sj = dot(S(j-1) ^ Xj, H). */
typedef struct { uint64_t w[4]; } acc_fe;

typedef struct {
    unsigned nw;           /* 2 or 4 words */
    uint64_t red[4];       /* x^(64 nw) mod f */
    uint64_t xinv[4];      /* x^-(64 nw) mod f */
} acc_field;

static const acc_field ACC_GF128 = {2, {1u, 0xC200000000000000ULL, 0, 0},
                                    {1u, 0x9204000000000000ULL, 0, 0}};
static const acc_field ACC_GF256 = {4, {0x425u, 0, 0, 0},
                                    {0x5189a6f882b7a4eeULL, 0x702d4c7c879aa949ULL,
                                     0x17ed7dccd9265d23ULL, 0xe111db761b47ab19ULL}};

static acc_fe acc_fe_load(const acc_field *F, const uint8_t *b)
{
    acc_fe r = {{0, 0, 0, 0}};
    unsigned i;
    int j;
    for (i = 0; i < F->nw; i++)
        for (j = 7; j >= 0; j--) r.w[i] = (r.w[i] << 8) | b[8 * i + (unsigned)j];
    return r;
}

static void acc_fe_store(const acc_field *F, uint8_t *b, const acc_fe *a)
{
    unsigned i, j;
    for (i = 0; i < F->nw; i++)
        for (j = 0; j < 8; j++) b[8 * i + j] = (uint8_t)(a->w[i] >> (8 * j));
}

/* Optimization barrier: hides a mask's value from the optimizer. Without it, clang (verified with
 * clang 22 -O2) knows that m = 0 - bit is 0 or all-ones and compiles `r ^= m & b` into
 * `test m; je` - a branch on secret key / data bits. GCC 12/13/15 keep the masked form. */
#if defined(__GNUC__) || defined(__clang__)
#define ACC_CT_OPAQUE(v) __asm__("" : "+r"(v))
#else
#define ACC_CT_OPAQUE(v) ((void)0)
#endif

/* a * b mod f, constant time (Horner over the bits of a, MSB first) */
static acc_fe acc_fe_mul(const acc_field *F, const acc_fe *a, const acc_fe *b)
{
    acc_fe r = {{0, 0, 0, 0}};
    unsigned nw = F->nw, i, k;
    for (i = 64 * nw; i-- > 0;) {
        uint64_t m = 0 - (r.w[nw - 1] >> 63), bit;
        ACC_CT_OPAQUE(m);
        for (k = nw - 1; k > 0; k--) r.w[k] = (r.w[k] << 1) | (r.w[k - 1] >> 63);
        r.w[0] <<= 1;
        for (k = 0; k < nw; k++) r.w[k] ^= m & F->red[k];
        bit = (a->w[i >> 6] >> (i & 63)) & 1u;
        m = 0 - bit;
        ACC_CT_OPAQUE(m);
        for (k = 0; k < nw; k++) r.w[k] ^= m & b->w[k];
    }
    return r;
}

typedef struct { const acc_field *F; acc_fe h; acc_fe s; } acc_polyval; /* h = H * x^-n */

static void acc_polyval_init(acc_polyval *p, const acc_field *F, const uint8_t *key)
{
    acc_fe k = acc_fe_load(F, key), xinv;
    memcpy(xinv.w, F->xinv, sizeof xinv.w);
    p->F = F;
    p->h = acc_fe_mul(F, &k, &xinv);
    nc_memzero(&p->s, sizeof p->s);
    nc_memzero(&k, sizeof k);
}

static void acc_polyval_block(acc_polyval *p, const uint8_t *blk)
{
    acc_fe x = acc_fe_load(p->F, blk);
    unsigned k;
    for (k = 0; k < p->F->nw; k++) x.w[k] ^= p->s.w[k];
    p->s = acc_fe_mul(p->F, &x, &p->h);
    nc_memzero(&x, sizeof x);
}

/* ---------------- HCTR2 core, block size B = 16 (AES) or 32 (Rijndael-256) ---------------- */
#define ACC_MAXB 32

typedef struct {
    uint8_t rk[RJCT_RKBYTES];
    unsigned nb, nr;       /* nb = B / 4 */
} acc_bc;

static void acc_bc_enc(const acc_bc *k, uint8_t *out, const uint8_t *in) { rjct_encrypt(k->rk, k->nb, k->nr, out, in); }
static void acc_bc_dec(const acc_bc *k, uint8_t *out, const uint8_t *in) { rjct_decrypt(k->rk, k->nb, k->nr, out, in); }

/* POLYVAL over msg (n bytes), continuing from the tweak-prefixed state *p0; result in out */
static void acc_hash_msg(uint8_t *out, size_t B, const acc_polyval *p0, const uint8_t *msg, size_t n)
{
    acc_polyval p = *p0;
    uint8_t blk[ACC_MAXB];
    size_t i;
    for (i = 0; i + B <= n; i += B) acc_polyval_block(&p, msg + i);
    if (i < n) { /* pad(M || 1) */
        nc_memzero(blk, B);
        memcpy(blk, msg + i, n - i);
        blk[n - i] = 0x01;
        acc_polyval_block(&p, blk);
    }
    acc_fe_store(p.F, out, &p.s);
    nc_memzero(&p, sizeof p);
    nc_memzero(blk, sizeof blk);
}

/* XCTR: out = in ^ (E(S ^ le(1)) || E(S ^ le(2)) || ...) ; out may alias in */
static void acc_xctr(const acc_bc *k, size_t B, const uint8_t *s, uint8_t *out, const uint8_t *in, size_t n)
{
    uint8_t ctr[ACC_MAXB], ks[ACC_MAXB];
    size_t blk = 1, i, j;
    for (i = 0; i < n; i += B, blk++) {
        size_t m = (n - i < B) ? n - i : B;
        memcpy(ctr, s, B);
        for (j = 0; j < sizeof(size_t); j++) ctr[j] ^= (uint8_t)(blk >> (8 * j));
        acc_bc_enc(k, ks, ctr);
        for (j = 0; j < m; j++) out[i + j] = (uint8_t)(in[i + j] ^ ks[j]);
    }
    nc_memzero(ctr, sizeof ctr);
    nc_memzero(ks, sizeof ks);
}

/* maxbytes: per-mode cap for both message and tweak length (public values; see nc_accordion.h). */
static int acc_hctr2(const uint8_t *key, unsigned keylen, size_t B, uint64_t maxbytes,
                     const uint8_t *tweak, size_t tweaklen,
                     const uint8_t *in, uint8_t *out, size_t len, int decrypt)
{
    const acc_field *F = (B == 32) ? &ACC_GF256 : &ACC_GF128;
    acc_bc k;
    acc_polyval p0;
    uint8_t hkey[ACC_MAXB], L[ACC_MAXB], blk[ACC_MAXB], first[ACC_MAXB], mm[ACC_MAXB], uu[ACC_MAXB],
        s[ACC_MAXB], h[ACC_MAXB];
    size_t n, i;
    uint64_t lenint, lenhi;

    if (key == NULL || in == NULL || out == NULL || (tweak == NULL && tweaklen != 0) || len < B)
        return NC_ERR;
    /* per-mode caps (public lengths): inputs the security argument covers (NCSC/NSA comments) */
    if ((uint64_t)len > maxbytes || (uint64_t)tweaklen > maxbytes)
        return NC_ERR;
    k.nb = (unsigned)(B / 4);
    k.nr = rjct_expand_key(k.rk, key, keylen, k.nb);
    if (k.nr == 0) return NC_ERR;
    n = len - B;

    nc_memzero(blk, B);
    acc_bc_enc(&k, hkey, blk);          /* h = E_k(bin_n(0)) */
    blk[0] = 1;
    acc_bc_enc(&k, L, blk);             /* L = E_k(bin_n(1)) */

    /* hash prefix: bin_n(2|T| + 2 (+1 if B does not divide |N|)) || pad(T); |T| in bits,
     * bin_n little-endian. 2|T| = 16 * tweaklen needs up to 64 + 4 bits, so it is written as a
     * 128-bit little-endian integer (n >= 128 for every mode): low word = (tweaklen << 4) + c,
     * high word = tweaklen >> 60. The low 4 bits of (tweaklen << 4) are zero, so adding c <= 3
     * cannot carry into the high word. */
    acc_polyval_init(&p0, F, hkey);
    lenint = ((uint64_t)tweaklen << 4) + ((n % B) ? 3u : 2u);
    lenhi = (uint64_t)tweaklen >> 60;
    nc_memzero(blk, B);
    for (i = 0; i < 8; i++) blk[i] = (uint8_t)(lenint >> (8 * i));
    for (i = 0; i < 8; i++) blk[8 + i] = (uint8_t)(lenhi >> (8 * i));
    acc_polyval_block(&p0, blk);
    for (i = 0; i + B <= tweaklen; i += B) acc_polyval_block(&p0, tweak + i);
    if (i < tweaklen) {
        nc_memzero(blk, B);
        memcpy(blk, tweak + i, tweaklen - i);
        acc_polyval_block(&p0, blk);
    }

    memcpy(first, in, B);
    acc_hash_msg(h, B, &p0, in + B, n);
    if (!decrypt) {
        for (i = 0; i < B; i++) mm[i] = (uint8_t)(first[i] ^ h[i]);   /* MM = M ^ H(T, N) */
        acc_bc_enc(&k, uu, mm);                                       /* UU = E(MM) */
    } else {
        for (i = 0; i < B; i++) uu[i] = (uint8_t)(first[i] ^ h[i]);   /* UU = U ^ H(T, V) */
        acc_bc_dec(&k, mm, uu);                                       /* MM = D(UU) */
    }
    for (i = 0; i < B; i++) s[i] = (uint8_t)(mm[i] ^ uu[i] ^ L[i]);  /* S = MM ^ UU ^ L */
    acc_xctr(&k, B, s, out + B, in + B, n);                           /* V / N */
    acc_hash_msg(h, B, &p0, out + B, n);
    for (i = 0; i < B; i++) out[i] = (uint8_t)((decrypt ? mm[i] : uu[i]) ^ h[i]);

    nc_memzero(&k, sizeof k);
    nc_memzero(&p0, sizeof p0);
    nc_memzero(hkey, sizeof hkey); nc_memzero(L, sizeof L); nc_memzero(blk, sizeof blk);
    nc_memzero(first, sizeof first); nc_memzero(mm, sizeof mm); nc_memzero(uu, sizeof uu);
    nc_memzero(s, sizeof s); nc_memzero(h, sizeof h);
    return NC_OK;
}

#define NC_ACC_DEFINE(name, klen, B, cap)                                                          \
    int nc_accordion_##name##_encrypt(const uint8_t *key, const uint8_t *tweak, size_t tweaklen,  \
                                      const uint8_t *in, uint8_t *out, size_t len)                 \
    { return acc_hctr2(key, klen, B, cap, tweak, tweaklen, in, out, len, 0); }                     \
    int nc_accordion_##name##_decrypt(const uint8_t *key, const uint8_t *tweak, size_t tweaklen,  \
                                      const uint8_t *in, uint8_t *out, size_t len)                 \
    { return acc_hctr2(key, klen, B, cap, tweak, tweaklen, in, out, len, 1); }

NC_ACC_DEFINE(hctr2_aes128, 16, 16, NC_ACCORDION_HCTR2_MAXBYTES)
NC_ACC_DEFINE(hctr2_aes192, 24, 16, NC_ACCORDION_HCTR2_MAXBYTES)
NC_ACC_DEFINE(hctr2_aes256, 32, 16, NC_ACCORDION_HCTR2_MAXBYTES)
NC_ACC_DEFINE(hctr2_r256, 32, 32, NC_ACCORDION_HCTR2_R256_MAXBYTES)   /* EXPERIMENTAL, not NIST Acc256 */

/* ---------------- CHCTR2 (Naito, "CHCTR Family for BBBAcc", Algorithm 2) ----------------
 * Encryption: D = HCTR2[E_K1](T, M); C = HCTR2[E_K2](T, D)   (same tweak T in both layers)
 * Decryption: D = HCTR2^-1[E_K2](T, C); M = HCTR2^-1[E_K1](T, D)
 * key = K1 || K2 (each klen bytes; library key layout, the spec only names two keys). */
static int acc_chctr2(const uint8_t *key, unsigned klen, const uint8_t *tweak, size_t tweaklen,
                      const uint8_t *in, uint8_t *out, size_t len, int decrypt)
{
    const uint8_t *k1, *k2;
    if (key == NULL) return NC_ERR;
    k1 = key;
    k2 = key + klen;
    /* Both HCTR2 layers run under the CHCTR2 cap: the cap belongs to the composed mode, whose
     * 2n/3-bit (beyond-birthday) bound is what justifies inputs above the HCTR2 cap. */
    if (!decrypt) {
        if (acc_hctr2(k1, klen, 16, NC_ACCORDION_CHCTR2_MAXBYTES, tweak, tweaklen, in, out, len, 0))
            return NC_ERR;
        return acc_hctr2(k2, klen, 16, NC_ACCORDION_CHCTR2_MAXBYTES, tweak, tweaklen, out, out, len, 0);
    }
    if (acc_hctr2(k2, klen, 16, NC_ACCORDION_CHCTR2_MAXBYTES, tweak, tweaklen, in, out, len, 1))
        return NC_ERR;
    return acc_hctr2(k1, klen, 16, NC_ACCORDION_CHCTR2_MAXBYTES, tweak, tweaklen, out, out, len, 1);
}

#define NC_ACC_DEFINE_C(name, klen)                                                                \
    int nc_accordion_##name##_encrypt(const uint8_t *key, const uint8_t *tweak, size_t tweaklen,  \
                                      const uint8_t *in, uint8_t *out, size_t len)                 \
    { return acc_chctr2(key, klen, tweak, tweaklen, in, out, len, 0); }                            \
    int nc_accordion_##name##_decrypt(const uint8_t *key, const uint8_t *tweak, size_t tweaklen,  \
                                      const uint8_t *in, uint8_t *out, size_t len)                 \
    { return acc_chctr2(key, klen, tweak, tweaklen, in, out, len, 1); }

NC_ACC_DEFINE_C(chctr2_aes128, 16)
NC_ACC_DEFINE_C(chctr2_aes256, 32)
