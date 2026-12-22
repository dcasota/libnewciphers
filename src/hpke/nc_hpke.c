/* libnewciphers - nc_hpke: HPKE (RFC 9180) and, PROVISIONAL, its post-quantum extension
 * (draft-ietf-hpke-pq-05 with draft-ietf-hpke-hpke-05, draft-irtf-cfrg-hybrid-kems-12,
 * draft-irtf-cfrg-concrete-hybrid-kems-04, RFC 9861). See include/nc_hpke.h and README.md.
 *
 * Built only on the public interfaces of nc_hash, nc_kdf, nc_aead, nc_x25519, nc_ecdh and
 * nc_mlkem. No heap, no global state. Every function has a single exit that wipes its
 * secret temporaries; the only data-dependent branches are on return codes of the component
 * libraries (public verdicts) and on public values (identifiers, lengths, the mode).
 */
#include <string.h>
#include "nc_hpke.h"
#include "nc_hash.h"
#include "nc_kdf.h"
#include "nc_aead.h"
#include "nc_x25519.h"
#include "nc_ecdh.h"
#include "nc_mlkem.h"
#include "nc_ct.h"

/* ------------------------------------------------------------------ algorithm tables */

enum { K_DH = 1, K_MLKEM = 2, K_HYBRID = 3 };
enum { G_NONE = 0, G_P256, G_P384, G_X25519 };
enum { M_NONE = 0, M_512, M_768, M_1024 };

typedef struct {
    uint16_t id;
    uint16_t nsecret, nenc, npk, nsk;
    uint16_t nrandom;   /* ikmE length of the deterministic encapsulation (DHKEM: Nsk) */
    uint8_t  kind, grp, mlkem;
    uint8_t  hash;      /* DHKEM: hash of its HKDF */
    const char *label;  /* hybrid: combiner label */
    uint8_t  labellen;
} kem_desc;

static const kem_desc KEMS[] = {
    { 0x0010, 32, 65, 65, 32, 32, K_DH, G_P256, M_NONE, NC_HASH_SHA256, NULL, 0 },
    { 0x0011, 48, 97, 97, 48, 48, K_DH, G_P384, M_NONE, NC_HASH_SHA384, NULL, 0 },
    { 0x0020, 32, 32, 32, 32, 32, K_DH, G_X25519, M_NONE, NC_HASH_SHA256, NULL, 0 },
    { 0x0040, 32, 768, 800, 64, 32, K_MLKEM, G_NONE, M_512, 0, NULL, 0 },
    { 0x0041, 32, 1088, 1184, 64, 32, K_MLKEM, G_NONE, M_768, 0, NULL, 0 },
    { 0x0042, 32, 1568, 1568, 64, 32, K_MLKEM, G_NONE, M_1024, 0, NULL, 0 },
    /* draft-irtf-cfrg-concrete-hybrid-kems-04 section 4; nrandom = 32 + Nseed of the group */
    { 0x0050, 32, 1153, 1249, 32, 32 + 128, K_HYBRID, G_P256, M_768, 0, "MLKEM768-P256", 13 },
    { 0x0051, 32, 1665, 1665, 32, 32 + 48, K_HYBRID, G_P384, M_1024, 0, "MLKEM1024-P384", 14 },
    { 0x647a, 32, 1120, 1216, 32, 32 + 32, K_HYBRID, G_X25519, M_768, 0, "\\.//^\\", 6 },
};

static const kem_desc *kem_find(uint16_t id)
{
    size_t i;
    for (i = 0; i < sizeof KEMS / sizeof KEMS[0]; i++)
        if (KEMS[i].id == id) return &KEMS[i];
    return NULL;
}

/* KDF: nh, and either the HKDF hash (two-stage) or the XOF (one-stage) */
enum { X_NONE = 0, X_SHAKE128, X_SHAKE256, X_TURBO128, X_TURBO256 };
typedef struct {
    uint16_t id;
    uint8_t  nh, hash, xof;
} kdf_desc;

static const kdf_desc KDFS[] = {
    { 0x0001, 32, NC_HASH_SHA256, X_NONE },
    { 0x0002, 48, NC_HASH_SHA384, X_NONE },
    { 0x0003, 64, NC_HASH_SHA512, X_NONE },
    { 0x0010, 32, 0, X_SHAKE128 },
    { 0x0011, 64, 0, X_SHAKE256 },
    { 0x0012, 32, 0, X_TURBO128 },
    { 0x0013, 64, 0, X_TURBO256 },
};

static const kdf_desc *kdf_find(uint16_t id)
{
    size_t i;
    for (i = 0; i < sizeof KDFS / sizeof KDFS[0]; i++)
        if (KDFS[i].id == id) return &KDFS[i];
    return NULL;
}

/* AEAD key length; 0 for export-only; (size_t)-1 for an unknown identifier */
#define AEAD_UNKNOWN ((size_t)-1)
static size_t aead_nk(uint16_t id)
{
    switch (id) {
    case NC_HPKE_AEAD_AES_128_GCM: return 16;
    case NC_HPKE_AEAD_AES_256_GCM: return 32;
    case NC_HPKE_AEAD_CHACHA20_POLY1305: return 32;
    case NC_HPKE_AEAD_EXPORT_ONLY: return 0;
    default: return AEAD_UNKNOWN;
    }
}

size_t nc_hpke_kem_nsecret(uint16_t kem) { const kem_desc *k = kem_find(kem); return k ? k->nsecret : 0; }
size_t nc_hpke_kem_nenc(uint16_t kem) { const kem_desc *k = kem_find(kem); return k ? k->nenc : 0; }
size_t nc_hpke_kem_npk(uint16_t kem) { const kem_desc *k = kem_find(kem); return k ? k->npk : 0; }
size_t nc_hpke_kem_nsk(uint16_t kem) { const kem_desc *k = kem_find(kem); return k ? k->nsk : 0; }
size_t nc_hpke_kem_nrandom(uint16_t kem) { const kem_desc *k = kem_find(kem); return k ? k->nrandom : 0; }
int nc_hpke_kem_has_auth(uint16_t kem) { const kem_desc *k = kem_find(kem); return k != NULL && k->kind == K_DH; }
size_t nc_hpke_kdf_nh(uint16_t kdf) { const kdf_desc *d = kdf_find(kdf); return d ? d->nh : 0; }
int nc_hpke_kdf_is_one_stage(uint16_t kdf) { const kdf_desc *d = kdf_find(kdf); return d != NULL && d->xof != X_NONE; }
size_t nc_hpke_aead_nk(uint16_t aead) { size_t n = aead_nk(aead); return n == AEAD_UNKNOWN ? 0 : n; }
size_t nc_hpke_aead_nn(uint16_t aead) { return nc_hpke_aead_nk(aead) != 0 ? NC_HPKE_NN : 0; }
size_t nc_hpke_aead_nt(uint16_t aead) { return nc_hpke_aead_nk(aead) != 0 ? NC_HPKE_NT : 0; }

int nc_hpke_suite_is_supported(const nc_hpke_suite *s)
{
    return s != NULL && kem_find(s->kem) != NULL && kdf_find(s->kdf) != NULL
           && aead_nk(s->aead) != AEAD_UNKNOWN;
}

int nc_hpke_suite_is_provisional(const nc_hpke_suite *s)
{
    const kem_desc *k;
    const kdf_desc *d;
    if (s == NULL) return 0;
    k = kem_find(s->kem);
    d = kdf_find(s->kdf);
    return (k != NULL && k->kind != K_DH) || (d != NULL && d->xof != X_NONE);
}

/* ------------------------------------------------------------------ small helpers */

/* RFC 9180 section 7.2.1, table 4, for HKDF-SHA256 (the limits of the SHA-384/512 family are
 * beyond any size_t). The exporter_context limit is checked in nc_hpke_context_export. */
#define SHA256_MAX_PSK     ((((uint64_t)1) << 61) - 88)
#define SHA256_MAX_PSK_ID  ((((uint64_t)1) << 61) - 93)
#define SHA256_MAX_INFO    ((((uint64_t)1) << 61) - 91)
#define SHA256_MAX_EXPCTX  ((((uint64_t)1) << 61) - 120)
#define SHA256_MAX_IKM     ((((uint64_t)1) << 61) - 84)

typedef struct {
    const uint8_t *p;
    size_t n;
} piece;

static const uint8_t HPKE_V1[7] = { 'H', 'P', 'K', 'E', '-', 'v', '1' };

static void put16(uint8_t out[2], size_t v)
{
    out[0] = (uint8_t)(v >> 8);
    out[1] = (uint8_t)v;
}

static size_t kem_suite_id(uint8_t out[5], uint16_t kem)
{
    out[0] = 'K'; out[1] = 'E'; out[2] = 'M';
    put16(out + 3, kem);
    return 5;
}

static size_t hpke_suite_id(uint8_t out[10], uint16_t kem, uint16_t kdf, uint16_t aead)
{
    out[0] = 'H'; out[1] = 'P'; out[2] = 'K'; out[3] = 'E';
    put16(out + 4, kem);
    put16(out + 6, kdf);
    put16(out + 8, aead);
    return 10;
}

/* ------------------------------------------------------------------ two-stage KDF (HKDF)
 * RFC 9180 section 4:
 *   LabeledExtract(salt, label, ikm) = Extract(salt, "HPKE-v1" || suite_id || label || ikm)
 *   LabeledExpand(prk, label, info, L) =
 *       Expand(prk, I2OSP(L, 2) || "HPKE-v1" || suite_id || label || info, L)
 * Both run on the incremental HMAC of nc_kdf, so no input has to be copied together. */

static int labeled_extract(nc_hash_id h, uint8_t *prk, const uint8_t *salt, size_t saltlen,
                           const uint8_t *sid, size_t sidlen, const char *label,
                           const uint8_t *ikm, size_t ikmlen)
{
    nc_kdf_hmac_ctx c;
    int r;
    /* HKDF-Extract = HMAC(salt, ikm); "no salt" is HashLen zero bytes, which keys HMAC
     * exactly like the empty key. */
    r = nc_kdf_hmac_init(&c, h, salt, saltlen);
    if (r == 0) r = nc_kdf_hmac_update(&c, HPKE_V1, sizeof HPKE_V1);
    if (r == 0) r = nc_kdf_hmac_update(&c, sid, sidlen);
    if (r == 0) r = nc_kdf_hmac_update(&c, (const uint8_t *)label, strlen(label));
    if (r == 0) r = nc_kdf_hmac_update(&c, ikm, ikmlen);
    if (r == 0) r = nc_kdf_hmac_final(&c, prk);
    nc_kdf_hmac_clear(&c);
    return r == 0 ? 0 : NC_HPKE_ERR_FAIL;
}

static int labeled_expand(nc_hash_id h, uint8_t *out, size_t L, const uint8_t *prk,
                          const uint8_t *sid, size_t sidlen, const char *label,
                          const piece *info, size_t ninfo)
{
    nc_kdf_hmac_ctx base, c;
    uint8_t t[NC_HASH_MAX_BYTES], l2[2], ctr;
    size_t nh = nc_hash_digest_len(h), done = 0, i, take;
    unsigned block = 0;
    int r;

    if (nh == 0 || L > 255 * nh) return NC_HPKE_ERR_FAIL;
    put16(l2, L);
    r = nc_kdf_hmac_init(&base, h, prk, nh);
    while (r == 0 && done < L) {
        block++;
        ctr = (uint8_t)block;
        r = nc_kdf_hmac_copy(&c, &base);
        if (r == 0 && block > 1) r = nc_kdf_hmac_update(&c, t, nh);
        if (r == 0) r = nc_kdf_hmac_update(&c, l2, 2);
        if (r == 0) r = nc_kdf_hmac_update(&c, HPKE_V1, sizeof HPKE_V1);
        if (r == 0) r = nc_kdf_hmac_update(&c, sid, sidlen);
        if (r == 0) r = nc_kdf_hmac_update(&c, (const uint8_t *)label, strlen(label));
        for (i = 0; r == 0 && i < ninfo; i++) r = nc_kdf_hmac_update(&c, info[i].p, info[i].n);
        if (r == 0) r = nc_kdf_hmac_update(&c, &ctr, 1);
        if (r == 0) r = nc_kdf_hmac_final(&c, t);
        if (r == 0) {
            take = L - done < nh ? L - done : nh;
            memcpy(out + done, t, take);
            done += take;
        }
    }
    nc_kdf_hmac_clear(&c);
    nc_kdf_hmac_clear(&base);
    nc_memzero(t, sizeof t);
    if (r != 0) {
        nc_memzero(out, L);
        return NC_HPKE_ERR_FAIL;
    }
    return 0;
}

/* ------------------------------------------------------------------ one-stage KDF (XOF)
 * SHAKE128 / SHAKE256 come from nc_hash. TurboSHAKE128 / TurboSHAKE256 (RFC 9861) are the same
 * sponge over Keccak-p[1600, 12 rounds] - the last 12 rounds of Keccak-f[1600] - with the
 * domain-separation byte D = 0x1F; nc_hash has no reduced-round permutation, so it is here. */

static const uint64_t KECCAK_RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808AULL, 0x8000000080008000ULL,
    0x000000000000808BULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008AULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000AULL,
    0x000000008000808BULL, 0x800000000000008BULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800AULL, 0x800000008000000AULL,
    0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
};
static const uint8_t KECCAK_ROT[24] = { 1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
                                        27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44 };
static const uint8_t KECCAK_PI[24] = { 10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
                                       15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1 };

static uint64_t rotl64(uint64_t x, unsigned n) { return (x << n) | (x >> (64 - n)); }

static void keccak_p1600_12(uint64_t s[25])
{
    uint64_t bc[5], t;
    int i, j, round;
    for (round = 12; round < 24; round++) {
        for (i = 0; i < 5; i++) bc[i] = s[i] ^ s[i + 5] ^ s[i + 10] ^ s[i + 15] ^ s[i + 20];
        for (i = 0; i < 5; i++) {
            t = bc[(i + 4) % 5] ^ rotl64(bc[(i + 1) % 5], 1);
            for (j = 0; j < 25; j += 5) s[j + i] ^= t;
        }
        t = s[1];
        for (i = 0; i < 24; i++) {
            j = KECCAK_PI[i];
            bc[0] = s[j];
            s[j] = rotl64(t, KECCAK_ROT[i]);
            t = bc[0];
        }
        for (j = 0; j < 25; j += 5) {
            for (i = 0; i < 5; i++) bc[i] = s[j + i];
            for (i = 0; i < 5; i++) s[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
        }
        s[0] ^= KECCAK_RC[round];
    }
    nc_memzero(bc, sizeof bc);
    nc_memzero(&t, sizeof t);
}

typedef struct {
    int         kind;    /* X_* */
    nc_hash_ctx h;       /* SHAKE */
    uint64_t    st[25];  /* TurboSHAKE */
    size_t      pos, rate;
} xof_ctx;

static int xof_init(xof_ctx *x, int kind)
{
    memset(x, 0, sizeof *x);
    x->kind = kind;
    switch (kind) {
    case X_SHAKE128: return nc_hash_init(&x->h, NC_HASH_SHAKE128);
    case X_SHAKE256: return nc_hash_init(&x->h, NC_HASH_SHAKE256);
    case X_TURBO128: x->rate = 168; return 0;
    case X_TURBO256: x->rate = 136; return 0;
    default: return -1;
    }
}

static void turbo_xor_byte(xof_ctx *x, size_t pos, uint8_t b)
{
    x->st[pos / 8] ^= (uint64_t)b << (8 * (pos % 8));
}

static int xof_absorb(xof_ctx *x, const uint8_t *in, size_t n)
{
    size_t i;
    if (x->kind == X_SHAKE128 || x->kind == X_SHAKE256) return nc_hash_update(&x->h, in, n);
    for (i = 0; i < n; i++) {
        turbo_xor_byte(x, x->pos, in[i]);
        if (++x->pos == x->rate) {
            keccak_p1600_12(x->st);
            x->pos = 0;
        }
    }
    return 0;
}

/* Finish absorbing and write n bytes (called once per context). */
static int xof_squeeze(xof_ctx *x, uint8_t *out, size_t n)
{
    size_t i;
    if (x->kind == X_SHAKE128 || x->kind == X_SHAKE256) return nc_hash_squeeze(&x->h, out, n);
    turbo_xor_byte(x, x->pos, 0x1F);
    turbo_xor_byte(x, x->rate - 1, 0x80);
    keccak_p1600_12(x->st);
    x->pos = 0;
    for (i = 0; i < n; i++) {
        if (x->pos == x->rate) {
            keccak_p1600_12(x->st);
            x->pos = 0;
        }
        out[i] = (uint8_t)(x->st[x->pos / 8] >> (8 * (x->pos % 8)));
        x->pos++;
    }
    return 0;
}

static void xof_clear(xof_ctx *x)
{
    nc_hash_clear(&x->h);
    nc_memzero(x, sizeof *x);
}

/* draft-ietf-hpke-hpke-05 section 4.4:
 *   LabeledDerive(ikm, label, context, L) = Derive(ikm || "HPKE-v1" || suite_id ||
 *       lengthPrefixed(label) || I2OSP(L, 2) || context, L) */
static int labeled_derive(int xof, uint8_t *out, size_t L, const piece *ikm, size_t nikm,
                          const uint8_t *sid, size_t sidlen, const char *label,
                          const piece *context, size_t ncontext)
{
    xof_ctx x;
    uint8_t l2[2];
    size_t i, lablen = strlen(label);
    int r;

    if (L > NC_HPKE_ONESTAGE_MAX_INPUT) return NC_HPKE_ERR_FAIL;
    r = xof_init(&x, xof);
    for (i = 0; r == 0 && i < nikm; i++) r = xof_absorb(&x, ikm[i].p, ikm[i].n);
    if (r == 0) r = xof_absorb(&x, HPKE_V1, sizeof HPKE_V1);
    if (r == 0) r = xof_absorb(&x, sid, sidlen);
    put16(l2, lablen);
    if (r == 0) r = xof_absorb(&x, l2, 2);
    if (r == 0) r = xof_absorb(&x, (const uint8_t *)label, lablen);
    put16(l2, L);
    if (r == 0) r = xof_absorb(&x, l2, 2);
    for (i = 0; r == 0 && i < ncontext; i++) r = xof_absorb(&x, context[i].p, context[i].n);
    if (r == 0) r = xof_squeeze(&x, out, L);
    xof_clear(&x);
    if (r != 0) {
        nc_memzero(out, L);
        return NC_HPKE_ERR_FAIL;
    }
    return 0;
}

int nc_hpke_kdf_derive(uint16_t kdf, uint8_t *out, size_t outlen, const uint8_t *ikm, size_t ikmlen)
{
    const kdf_desc *d = kdf_find(kdf);
    xof_ctx x;
    int r;
    if (out == NULL && outlen != 0) return NC_HPKE_ERR_FAIL;
    if (ikm == NULL && ikmlen != 0) {
        if (out != NULL) nc_memzero(out, outlen);
        return NC_HPKE_ERR_FAIL;
    }
    if (d == NULL || d->xof == X_NONE) {
        if (out != NULL) nc_memzero(out, outlen);
        return NC_HPKE_ERR_UNSUPPORTED;
    }
    r = xof_init(&x, d->xof);
    if (r == 0) r = xof_absorb(&x, ikm, ikmlen);
    if (r == 0) r = xof_squeeze(&x, out, outlen);
    xof_clear(&x);
    if (r != 0) {
        if (out != NULL) nc_memzero(out, outlen);
        return NC_HPKE_ERR_FAIL;
    }
    return 0;
}

/* ------------------------------------------------------------------ groups */

#define MAX_NDH  48  /* P-384 */
#define MAX_GSK  48
#define MAX_GPK  97

static size_t grp_nsk(int g) { return g == G_P256 ? 32 : g == G_P384 ? 48 : 32; }
static size_t grp_npk(int g) { return g == G_P256 ? 65 : g == G_P384 ? 97 : 32; }
static size_t grp_ndh(int g) { return grp_nsk(g); }

/* pk = sk * G. Fails (pk zeroed) if sk is not a valid private key of the group; for the NIST
 * curves that is the range check 1 <= sk <= n-1 of the specifications, done in constant
 * time inside nc_ecdh, which reveals only the verdict. */
static int grp_pk(int g, uint8_t *pk, const uint8_t *sk)
{
    switch (g) {
    case G_P256: return nc_ecdh_p256_public_from_private(pk, sk);
    case G_P384: return nc_ecdh_p384_public_from_private(pk, sk);
    case G_X25519: return nc_x25519_public_from_private(pk, sk);
    default: return -1;
    }
}

/* Public-key validation of RFC 9180 section 7.1.4 (public data). */
static int grp_validate(int g, const uint8_t *pk)
{
    switch (g) {
    case G_P256: return nc_ecdh_p256_validate_public(pk);
    case G_P384: return nc_ecdh_p384_validate_public(pk);
    case G_X25519: return 0;
    default: return -1;
    }
}

/* dh = DH(sk, pk). NIST curves: pk is fully validated first and the point at infinity is
 * refused (nc_ecdh). X25519: with check_zero the all-zero result is refused (RFC 9180 section
 * 7.1.4); without it the bare function of RFC 7748 is computed, as the hybrid KEM specifies. */
static int grp_dh(int g, uint8_t *dh, const uint8_t *sk, const uint8_t *pk, int check_zero)
{
    int r;
    switch (g) {
    case G_P256: return nc_ecdh_p256_shared_secret(dh, sk, pk);
    case G_P384: return nc_ecdh_p384_shared_secret(dh, sk, pk);
    case G_X25519:
        if (!check_zero) return nc_x25519_shared_secret_raw(dh, sk, pk);
        r = nc_x25519_shared_secret(dh, sk, pk);
        /* Public: the verdict "the X25519 result is all zero" is a function of the peer's
         * public value pk alone. nc_x25519 clamps the scalar to k = 8 * m with
         * 2^251 <= m < 2^252. The result is zero exactly when [k]P is the neutral element
         * (a multiple of 8 times P lies in the subgroup of odd prime order, which does not
         * contain the point (0, 0)). The curve has order 8 * l and its twist 4 * l' with
         * primes l, l' > 2^252 > m, so neither divides k: [k]P is neutral exactly when the
         * order of P divides 8, for EVERY clamped scalar. The verdict therefore says "pk is
         * one of the low-order points" and nothing about sk. RFC 9180 section 7.1.4 requires
         * this check and an error, which the caller of nc_hpke sees in any case. The bytes
         * of dh stay secret: nc_x25519 computes the verdict and masks dh without a branch;
         * only the return code is marked here, where it is first branched on. */
        NC_CT_DECLASSIFY(&r, sizeof r);
        return r;
    default: return -1;
    }
}

/* ------------------------------------------------------------------ ML-KEM by level */

#define MAX_MLKEM_PK 1568
#define MAX_MLKEM_SK 3168

static size_t mlkem_npk(int m) { return m == M_512 ? 800 : m == M_768 ? 1184 : 1568; }
static size_t mlkem_nct(int m) { return m == M_512 ? 768 : m == M_768 ? 1088 : 1568; }
static size_t mlkem_nsk(int m) { return m == M_512 ? 1632 : m == M_768 ? 2400 : 3168; }

static int mlkem_keypair_derand(int m, uint8_t *pk, uint8_t *sk, const uint8_t *coins)
{
    switch (m) {
    case M_512: return nc_mlkem_512_keypair_derand(pk, sk, coins);
    case M_768: return nc_mlkem_768_keypair_derand(pk, sk, coins);
    case M_1024: return nc_mlkem_1024_keypair_derand(pk, sk, coins);
    default: return -1;
    }
}

static int mlkem_encaps_derand(int m, uint8_t *ct, uint8_t *ss, const uint8_t *pk, const uint8_t *coins)
{
    switch (m) {
    case M_512: return nc_mlkem_512_encaps_derand(ct, ss, pk, coins);
    case M_768: return nc_mlkem_768_encaps_derand(ct, ss, pk, coins);
    case M_1024: return nc_mlkem_1024_encaps_derand(ct, ss, pk, coins);
    default: return -1;
    }
}

static int mlkem_decaps(int m, uint8_t *ss, const uint8_t *ct, const uint8_t *sk)
{
    switch (m) {
    case M_512: return nc_mlkem_512_decaps(ss, ct, sk);
    case M_768: return nc_mlkem_768_decaps(ss, ct, sk);
    case M_1024: return nc_mlkem_1024_decaps(ss, ct, sk);
    default: return -1;
    }
}

static int mlkem_check_pk(int m, const uint8_t *pk)
{
    switch (m) {
    case M_512: return nc_mlkem_512_check_pk(pk);
    case M_768: return nc_mlkem_768_check_pk(pk);
    case M_1024: return nc_mlkem_1024_check_pk(pk);
    default: return -1;
    }
}

/* ------------------------------------------------------------------ DHKEM (RFC 9180 section 4.1) */

/* DeriveKeyPair of RFC 9180 section 7.1.3. sk: Nsk bytes, pk: Npk bytes.
 *
 * RFC 9180 section 7.1.3: "For a given KEM, the ikm parameter given to DeriveKeyPair() SHOULD
 * have length at least Nsk, and SHOULD have at least Nsk bytes of entropy." This library makes
 * the length part a requirement for the DHKEMs: ikm shorter than Nsk is NC_HPKE_ERR_FAIL (an
 * empty ikm would give a fixed key pair that anyone can compute). The entropy cannot be
 * checked. The upper limit of RFC 9180 table 4 (ikm <= 2^61 - 84 bytes for HKDF-SHA256) is
 * checked here too, before ikm is read. Every DHKEM derivation comes through here, so both
 * rules hold on every path: nc_hpke_derive_key_pair, nc_hpke_generate_key_pair (always Nsk
 * random bytes), nc_hpke_kem_encap_derand and the setup functions, whose ikmE is the ikm of
 * the ephemeral key pair. The ML-KEM and hybrid KEMs derive with SHAKE256 (draft-ietf-hpke-pq-05
 * sections 3 and 4), which has no input limit. */
static int dhkem_derive(const kem_desc *k, uint8_t *pk, uint8_t *sk, const uint8_t *ikm, size_t ikmlen)
{
    uint8_t sid[5], prk[NC_HASH_MAX_BYTES], ctr;
    piece info;
    size_t sidlen = kem_suite_id(sid, k->id);
    nc_hash_id h = (nc_hash_id)k->hash;
    unsigned counter;
    int r;

    if (ikmlen < k->nsk || (h == NC_HASH_SHA256 && (uint64_t)ikmlen > SHA256_MAX_IKM)) {
        nc_memzero(sk, k->nsk);
        nc_memzero(pk, k->npk);
        return NC_HPKE_ERR_FAIL;
    }
    r = labeled_extract(h, prk, NULL, 0, sid, sidlen, "dkp_prk", ikm, ikmlen);
    if (r == 0) {
        if (k->grp == G_X25519) {
            r = labeled_expand(h, sk, k->nsk, prk, sid, sidlen, "sk", NULL, 0);
            if (r == 0 && grp_pk(k->grp, pk, sk) != 0) r = NC_HPKE_ERR_KEY;
        } else {
            /* rejection sampling: the first candidate in [1, n-1] is the key */
            r = NC_HPKE_ERR_KEY;
            for (counter = 0; counter < 256; counter++) {
                ctr = (uint8_t)counter;
                info.p = &ctr;
                info.n = 1;
                if (labeled_expand(h, sk, k->nsk, prk, sid, sidlen, "candidate", &info, 1) != 0) {
                    r = NC_HPKE_ERR_FAIL;
                    break;
                }
                /* the bitmask of RFC 9180 section 7.1.3 is 0xFF for P-256 and P-384: nothing to clear */
                if (grp_pk(k->grp, pk, sk) == 0) {
                    r = 0;
                    break;
                }
            }
        }
    }
    nc_memzero(prk, sizeof prk);
    if (r != 0) {
        nc_memzero(sk, k->nsk);
        nc_memzero(pk, k->npk);
    }
    return r;
}

/* ExtractAndExpand(dh, kem_context) with kem_context = enc || pkRm [|| pkSm] */
static int dhkem_extract_and_expand(const kem_desc *k, uint8_t *ss, const uint8_t *dh, size_t dhlen,
                                    const uint8_t *enc, const uint8_t *pkR, const uint8_t *pkS)
{
    uint8_t sid[5], prk[NC_HASH_MAX_BYTES];
    piece ctx[3];
    size_t sidlen = kem_suite_id(sid, k->id), n = 2;
    nc_hash_id h = (nc_hash_id)k->hash;
    int r;

    ctx[0].p = enc; ctx[0].n = k->nenc;
    ctx[1].p = pkR; ctx[1].n = k->npk;
    if (pkS != NULL) {
        ctx[2].p = pkS; ctx[2].n = k->npk;
        n = 3;
    }
    r = labeled_extract(h, prk, NULL, 0, sid, sidlen, "eae_prk", dh, dhlen);
    if (r == 0) r = labeled_expand(h, ss, k->nsecret, prk, sid, sidlen, "shared_secret", ctx, n);
    nc_memzero(prk, sizeof prk);
    return r;
}

static int dhkem_encap(const kem_desc *k, uint8_t *ss, uint8_t *enc, const uint8_t *pkR,
                       const uint8_t *skS, const uint8_t *ikmE, size_t ikmElen)
{
    uint8_t skE[MAX_GSK], dh[2 * MAX_NDH], pkS[MAX_GPK];
    size_t ndh = grp_ndh(k->grp), dhlen = ndh;
    int r;

    r = dhkem_derive(k, enc, skE, ikmE, ikmElen);                    /* enc = pkE */
    if (r == 0 && grp_dh(k->grp, dh, skE, pkR, 1) != 0) r = NC_HPKE_ERR_KEY;
    if (r == 0 && skS != NULL) {
        if (grp_dh(k->grp, dh + ndh, skS, pkR, 1) != 0 || grp_pk(k->grp, pkS, skS) != 0)
            r = NC_HPKE_ERR_KEY;
        dhlen = 2 * ndh;
    }
    if (r == 0) r = dhkem_extract_and_expand(k, ss, dh, dhlen, enc, pkR, skS != NULL ? pkS : NULL);
    nc_memzero(skE, sizeof skE);
    nc_memzero(dh, sizeof dh);
    return r;
}

static int dhkem_decap(const kem_desc *k, uint8_t *ss, const uint8_t *enc, const uint8_t *skR,
                       const uint8_t *pkS)
{
    uint8_t dh[2 * MAX_NDH], pkR[MAX_GPK];
    size_t ndh = grp_ndh(k->grp), dhlen = ndh;
    int r = 0;

    if (grp_dh(k->grp, dh, skR, enc, 1) != 0) r = NC_HPKE_ERR_KEY;
    if (r == 0 && grp_pk(k->grp, pkR, skR) != 0) r = NC_HPKE_ERR_KEY;
    if (r == 0 && pkS != NULL) {
        if (grp_dh(k->grp, dh + ndh, skR, pkS, 1) != 0) r = NC_HPKE_ERR_KEY;
        dhlen = 2 * ndh;
    }
    if (r == 0) r = dhkem_extract_and_expand(k, ss, dh, dhlen, enc, pkR, pkS);
    nc_memzero(dh, sizeof dh);
    return r;
}

/* ------------------------------------------------------------------ ML-KEM as an HPKE KEM
 * draft-ietf-hpke-pq-05 section 3: the private key is the 64-byte seed d || z; the FIPS 203
 * decapsulation key is re-expanded from it for every decapsulation. */

static int mlkem_hpke_expand(const kem_desc *k, uint8_t *ek, uint8_t *dk, const uint8_t *seed)
{
    return mlkem_keypair_derand(k->mlkem, ek, dk, seed) == 0 ? 0 : NC_HPKE_ERR_KEY;
}

/* SHAKE256.LabeledDerive(ikm, "DeriveKeyPair", "", L) with suite_id = "KEM" || kem_id
 *
 * ikm shorter than Nsk (64 bytes for ML-KEM, 32 for the hybrid KEMs) is NC_HPKE_ERR_FAIL, as
 * for the DHKEMs (see dhkem_derive): the SHOULD of RFC 9180 section 7.1.3 holds for every
 * KEM, and draft-ietf-hpke-pq-05 section 4 says of the hybrid KEMs: "The input to this
 * function SHOULD be at least 32 bytes long." Its section 3 (ML-KEM) states no length; the
 * library applies Nsk there too. A hardening choice of this library, not a MUST of a draft. */
static int pq_derive_seed(const kem_desc *k, uint8_t *seed, size_t L, const uint8_t *ikm, size_t ikmlen)
{
    uint8_t sid[5];
    piece in;
    size_t sidlen = kem_suite_id(sid, k->id);
    if (ikmlen < k->nsk) {
        nc_memzero(seed, L);
        return NC_HPKE_ERR_FAIL;
    }
    in.p = ikm;
    in.n = ikmlen;
    return labeled_derive(X_SHAKE256, seed, L, &in, 1, sid, sidlen, "DeriveKeyPair", NULL, 0);
}

/* ------------------------------------------------------------------ hybrid KEMs
 * draft-irtf-cfrg-hybrid-kems-12 section 5.5 (CG framework: C2PRI combiner with a nominal
 * group), instantiated by draft-irtf-cfrg-concrete-hybrid-kems-04 section 4:
 *   ek = ek_PQ || ek_T, ct = ct_PQ || ct_T, dk = 32-byte seed
 *   ss = SHA3-256(ss_PQ || ss_T || ct_T || ek_T || label) */

static size_t hyb_group_nseed(int g) { return g == G_P256 ? 128 : g == G_P384 ? 48 : 32; }

/* RandomScalar(seed) and the matching group element. X25519: identity. P-256 / P-384:
 * rejection sampling over consecutive Nscalar-byte candidates (concrete-hybrid-kems section
 * 3.1.1); fails when the seed is used up. Only "this candidate was rejected" is revealed. */
static int hyb_random_scalar(int g, uint8_t *sk, uint8_t *pk, const uint8_t *seed)
{
    size_t nsk = grp_nsk(g), nseed = hyb_group_nseed(g), off;
    for (off = 0; off + nsk <= nseed; off += nsk) {
        memcpy(sk, seed + off, nsk);
        if (grp_pk(g, pk, sk) == 0) return 0;
    }
    nc_memzero(sk, nsk);
    nc_memzero(pk, grp_npk(g));
    return NC_HPKE_ERR_KEY;
}

/* expandDecapsKeyG: seed -> (ek_PQ, ek_T, dk_PQ, dk_T). ek receives Npk bytes (ek_PQ || ek_T).
 * dk_pq (ML-KEM decapsulation key) and dk_t may be NULL if only the public key is wanted. */
static int hyb_expand(const kem_desc *k, uint8_t *ek, uint8_t *dk_pq, uint8_t *dk_t, const uint8_t *seed)
{
    uint8_t full[64 + 128], dkbuf[MAX_MLKEM_SK], skt[MAX_GSK];
    size_t nfull = 64 + hyb_group_nseed(k->grp);
    int r = 0;

    if (nc_hash_shake256(full, nfull, seed, 32) != 0) r = NC_HPKE_ERR_FAIL;
    if (r == 0 && mlkem_keypair_derand(k->mlkem, ek, dkbuf, full) != 0) r = NC_HPKE_ERR_KEY;
    if (r == 0) r = hyb_random_scalar(k->grp, skt, ek + mlkem_npk(k->mlkem), full + 64);
    if (r == 0) {
        if (dk_pq != NULL) memcpy(dk_pq, dkbuf, mlkem_nsk(k->mlkem));
        if (dk_t != NULL) memcpy(dk_t, skt, grp_nsk(k->grp));
    } else {
        nc_memzero(ek, k->npk);
    }
    nc_memzero(full, sizeof full);
    nc_memzero(dkbuf, sizeof dkbuf);
    nc_memzero(skt, sizeof skt);
    return r;
}

static int hyb_combine(const kem_desc *k, uint8_t *ss, const uint8_t *ss_pq, const uint8_t *ss_t,
                       const uint8_t *ct_t, const uint8_t *ek_t)
{
    nc_hash_ctx h;
    int r;
    r = nc_hash_init(&h, NC_HASH_SHA3_256);
    if (r == 0) r = nc_hash_update(&h, ss_pq, 32);
    if (r == 0) r = nc_hash_update(&h, ss_t, grp_ndh(k->grp));
    if (r == 0) r = nc_hash_update(&h, ct_t, grp_npk(k->grp));
    if (r == 0) r = nc_hash_update(&h, ek_t, grp_npk(k->grp));
    if (r == 0) r = nc_hash_update(&h, (const uint8_t *)k->label, k->labellen);
    if (r == 0) r = nc_hash_final(&h, ss);
    nc_hash_clear(&h);
    return r == 0 ? 0 : NC_HPKE_ERR_FAIL;
}

/* EncapsDerand: randomness = ML-KEM m (32) || seed of the ephemeral scalar (Nseed) */
static int hyb_encap(const kem_desc *k, uint8_t *ss, uint8_t *enc, const uint8_t *pkR, const uint8_t *rnd)
{
    uint8_t ss_pq[32], ss_t[MAX_NDH], skE[MAX_GSK];
    size_t nek = mlkem_npk(k->mlkem), nct = mlkem_nct(k->mlkem);
    const uint8_t *ek_t = pkR + nek;
    uint8_t *ct_t = enc + nct;
    int r = 0;

    if (mlkem_encaps_derand(k->mlkem, enc, ss_pq, pkR, rnd) != 0) r = NC_HPKE_ERR_KEY;
    if (r == 0) r = hyb_random_scalar(k->grp, skE, ct_t, rnd + 32);
    if (r == 0 && grp_dh(k->grp, ss_t, skE, ek_t, 0) != 0) r = NC_HPKE_ERR_KEY;
    if (r == 0) r = hyb_combine(k, ss, ss_pq, ss_t, ct_t, ek_t);
    nc_memzero(ss_pq, sizeof ss_pq);
    nc_memzero(ss_t, sizeof ss_t);
    nc_memzero(skE, sizeof skE);
    return r;
}

static int hyb_decap(const kem_desc *k, uint8_t *ss, const uint8_t *enc, const uint8_t *seed)
{
    uint8_t ek[NC_HPKE_MAX_NPK], dk_pq[MAX_MLKEM_SK], dk_t[MAX_GSK], ss_pq[32], ss_t[MAX_NDH];
    size_t nek = mlkem_npk(k->mlkem), nct = mlkem_nct(k->mlkem);
    const uint8_t *ct_t = enc + nct;
    int r;

    r = hyb_expand(k, ek, dk_pq, dk_t, seed);
    if (r == 0 && mlkem_decaps(k->mlkem, ss_pq, enc, dk_pq) != 0) r = NC_HPKE_ERR_KEY;
    if (r == 0 && grp_dh(k->grp, ss_t, dk_t, ct_t, 0) != 0) r = NC_HPKE_ERR_KEY;
    if (r == 0) r = hyb_combine(k, ss, ss_pq, ss_t, ct_t, ek + nek);
    nc_memzero(dk_pq, sizeof dk_pq);
    nc_memzero(dk_t, sizeof dk_t);
    nc_memzero(ss_pq, sizeof ss_pq);
    nc_memzero(ss_t, sizeof ss_t);
    return r;
}

/* ------------------------------------------------------------------ KEM dispatch */

static int kem_public_from_private(const kem_desc *k, uint8_t *pk, const uint8_t *sk)
{
    uint8_t dk[MAX_MLKEM_SK];
    int r;
    switch (k->kind) {
    case K_DH:
        r = grp_pk(k->grp, pk, sk) == 0 ? 0 : NC_HPKE_ERR_KEY;
        break;
    case K_MLKEM:
        r = mlkem_hpke_expand(k, pk, dk, sk);
        nc_memzero(dk, sizeof dk);
        break;
    default:
        r = hyb_expand(k, pk, NULL, NULL, sk);
        break;
    }
    if (r != 0) nc_memzero(pk, k->npk);
    return r;
}

static int kem_validate_public(const kem_desc *k, const uint8_t *pk)
{
    switch (k->kind) {
    case K_DH:
        return grp_validate(k->grp, pk) == 0 ? 0 : NC_HPKE_ERR_KEY;
    case K_MLKEM:
        return mlkem_check_pk(k->mlkem, pk) == 0 ? 0 : NC_HPKE_ERR_KEY;
    default:
        if (mlkem_check_pk(k->mlkem, pk) != 0) return NC_HPKE_ERR_KEY;
        return grp_validate(k->grp, pk + mlkem_npk(k->mlkem)) == 0 ? 0 : NC_HPKE_ERR_KEY;
    }
}

int nc_hpke_public_from_private(uint16_t kem, uint8_t *pk, const uint8_t *sk, size_t sklen)
{
    const kem_desc *k = kem_find(kem);
    if (k == NULL) return NC_HPKE_ERR_UNSUPPORTED;
    if (pk == NULL) return NC_HPKE_ERR_FAIL;
    if (sk == NULL) {
        nc_memzero(pk, k->npk);
        return NC_HPKE_ERR_FAIL;
    }
    if (sklen != k->nsk) {
        nc_memzero(pk, k->npk);
        return NC_HPKE_ERR_KEY;
    }
    return kem_public_from_private(k, pk, sk);
}

int nc_hpke_deserialize_public_key(uint16_t kem, uint8_t *pk, const uint8_t *in, size_t inlen)
{
    const kem_desc *k = kem_find(kem);
    int r;
    if (k == NULL) return NC_HPKE_ERR_UNSUPPORTED;
    if (in == NULL) r = NC_HPKE_ERR_FAIL;
    else if (inlen != k->npk) r = NC_HPKE_ERR_KEY;
    else r = kem_validate_public(k, in);
    if (pk != NULL && pk != in) {
        if (r == 0) memcpy(pk, in, k->npk);
        else nc_memzero(pk, k->npk);
    }
    return r;
}

int nc_hpke_deserialize_private_key(uint16_t kem, uint8_t *sk, const uint8_t *in, size_t inlen)
{
    const kem_desc *k = kem_find(kem);
    uint8_t pk[NC_HPKE_MAX_NPK];
    int r;
    if (k == NULL) return NC_HPKE_ERR_UNSUPPORTED;
    if (in == NULL) r = NC_HPKE_ERR_FAIL;
    else if (inlen != k->nsk) r = NC_HPKE_ERR_KEY;
    else r = kem_public_from_private(k, pk, in);
    if (sk != NULL && sk != in) {
        if (r == 0) memcpy(sk, in, k->nsk);
        else nc_memzero(sk, k->nsk);
    }
    return r;
}

int nc_hpke_derive_key_pair(uint16_t kem, uint8_t *pk, uint8_t *sk, const uint8_t *ikm, size_t ikmlen)
{
    const kem_desc *k = kem_find(kem);
    int r;
    if (k == NULL) return NC_HPKE_ERR_UNSUPPORTED;
    if (pk == NULL || sk == NULL) {
        if (pk != NULL) nc_memzero(pk, k->npk);
        if (sk != NULL) nc_memzero(sk, k->nsk);
        return NC_HPKE_ERR_FAIL;
    }
    if (ikm == NULL && ikmlen != 0) r = NC_HPKE_ERR_FAIL;
    else if (k->kind == K_DH) r = dhkem_derive(k, pk, sk, ikm, ikmlen);
    else {
        r = pq_derive_seed(k, sk, k->nsk, ikm, ikmlen);
        if (r == 0) r = kem_public_from_private(k, pk, sk);
    }
    if (r != 0) {
        nc_memzero(pk, k->npk);
        nc_memzero(sk, k->nsk);
    }
    return r;
}

int nc_hpke_generate_key_pair(uint16_t kem, uint8_t *pk, uint8_t *sk)
{
    const kem_desc *k = kem_find(kem);
    uint8_t rnd[NC_HPKE_MAX_NSK];
    int r = 0;
    if (k == NULL) return NC_HPKE_ERR_UNSUPPORTED;
    if (pk == NULL || sk == NULL) {
        if (pk != NULL) nc_memzero(pk, k->npk);
        if (sk != NULL) nc_memzero(sk, k->nsk);
        return NC_HPKE_ERR_FAIL;
    }
    if (nc_randombytes(rnd, k->nsk) != 0) r = NC_HPKE_ERR_RNG;
    else if (k->kind == K_DH) r = dhkem_derive(k, pk, sk, rnd, k->nsk);
    else {
        memcpy(sk, rnd, k->nsk);
        r = kem_public_from_private(k, pk, sk);
    }
    nc_memzero(rnd, sizeof rnd);
    if (r != 0) {
        nc_memzero(pk, k->npk);
        nc_memzero(sk, k->nsk);
    }
    return r;
}

int nc_hpke_kem_encap_derand(uint16_t kem, uint8_t *shared_secret, uint8_t *enc,
                             const uint8_t *pkR, size_t pkRlen,
                             const uint8_t *skS, size_t skSlen,
                             const uint8_t *ikmE, size_t ikmElen)
{
    const kem_desc *k = kem_find(kem);
    int r;
    if (k == NULL) return NC_HPKE_ERR_UNSUPPORTED;
    if (shared_secret == NULL || enc == NULL) r = NC_HPKE_ERR_FAIL;
    else if (pkR == NULL || (ikmE == NULL && ikmElen != 0)) r = NC_HPKE_ERR_FAIL;
    else if (skS != NULL && k->kind != K_DH) r = NC_HPKE_ERR_UNSUPPORTED;
    else if (skS == NULL && skSlen != 0) r = NC_HPKE_ERR_FAIL;
    else if (pkRlen != k->npk || (skS != NULL && skSlen != k->nsk)) r = NC_HPKE_ERR_KEY;
    else if (k->kind != K_DH && ikmElen != k->nrandom) r = NC_HPKE_ERR_FAIL;
    else if (k->kind == K_DH) r = dhkem_encap(k, shared_secret, enc, pkR, skS, ikmE, ikmElen);
    else if (k->kind == K_MLKEM)
        r = mlkem_encaps_derand(k->mlkem, enc, shared_secret, pkR, ikmE) == 0 ? 0 : NC_HPKE_ERR_KEY;
    else r = hyb_encap(k, shared_secret, enc, pkR, ikmE);
    if (r != 0) {
        if (shared_secret != NULL) nc_memzero(shared_secret, k->nsecret);
        if (enc != NULL) nc_memzero(enc, k->nenc);
    }
    return r;
}

int nc_hpke_kem_decap(uint16_t kem, uint8_t *shared_secret,
                      const uint8_t *enc, size_t enclen,
                      const uint8_t *skR, size_t skRlen,
                      const uint8_t *pkS, size_t pkSlen)
{
    const kem_desc *k = kem_find(kem);
    uint8_t ek[MAX_MLKEM_PK], dk[MAX_MLKEM_SK];
    int r;
    if (k == NULL) return NC_HPKE_ERR_UNSUPPORTED;
    if (shared_secret == NULL) return NC_HPKE_ERR_FAIL;
    if (enc == NULL || skR == NULL) r = NC_HPKE_ERR_FAIL;
    else if (pkS != NULL && k->kind != K_DH) r = NC_HPKE_ERR_UNSUPPORTED;
    else if (pkS == NULL && pkSlen != 0) r = NC_HPKE_ERR_FAIL;
    else if (enclen != k->nenc || skRlen != k->nsk || (pkS != NULL && pkSlen != k->npk))
        r = NC_HPKE_ERR_KEY;
    else if (k->kind == K_DH) r = dhkem_decap(k, shared_secret, enc, skR, pkS);
    else if (k->kind == K_MLKEM) {
        r = mlkem_hpke_expand(k, ek, dk, skR);
        if (r == 0 && mlkem_decaps(k->mlkem, shared_secret, enc, dk) != 0) r = NC_HPKE_ERR_KEY;
        nc_memzero(dk, sizeof dk);
    } else r = hyb_decap(k, shared_secret, enc, skR);
    if (r != 0) nc_memzero(shared_secret, k->nsecret);
    return r;
}

/* ------------------------------------------------------------------ key schedule */

static int mode_has_psk(int mode) { return mode == NC_HPKE_MODE_PSK || mode == NC_HPKE_MODE_AUTH_PSK; }
static int mode_has_auth(int mode) { return mode == NC_HPKE_MODE_AUTH || mode == NC_HPKE_MODE_AUTH_PSK; }

/* VerifyPSKInputs plus the length limits. All inputs here are public except the PSK bytes,
 * which are not looked at. */
static int check_schedule_inputs(const kdf_desc *d, int mode, const uint8_t *info, size_t infolen,
                                 const uint8_t *psk, size_t psklen,
                                 const uint8_t *psk_id, size_t psk_idlen)
{
    if (mode < NC_HPKE_MODE_BASE || mode > NC_HPKE_MODE_AUTH_PSK) return NC_HPKE_ERR_FAIL;
    if ((info == NULL && infolen != 0) || (psk == NULL && psklen != 0)
        || (psk_id == NULL && psk_idlen != 0)) return NC_HPKE_ERR_FAIL;
    if ((psklen != 0) != (psk_idlen != 0)) return NC_HPKE_ERR_FAIL;   /* inconsistent PSK inputs */
    if (psklen != 0 && !mode_has_psk(mode)) return NC_HPKE_ERR_FAIL;  /* PSK given but not needed */
    if (psklen == 0 && mode_has_psk(mode)) return NC_HPKE_ERR_FAIL;   /* PSK missing */
    if (psklen != 0 && psklen < NC_HPKE_MIN_PSKBYTES) return NC_HPKE_ERR_FAIL;
    if (d->xof != X_NONE) {
        if (psklen > NC_HPKE_ONESTAGE_MAX_INPUT || psk_idlen > NC_HPKE_ONESTAGE_MAX_INPUT
            || infolen > NC_HPKE_ONESTAGE_MAX_INPUT) return NC_HPKE_ERR_FAIL;
    } else if (d->hash == NC_HASH_SHA256) {
        if ((uint64_t)psklen > SHA256_MAX_PSK || (uint64_t)psk_idlen > SHA256_MAX_PSK_ID
            || (uint64_t)infolen > SHA256_MAX_INFO) return NC_HPKE_ERR_FAIL;
    }
    return 0;
}

int nc_hpke_key_schedule(nc_hpke_ctx *ctx, const nc_hpke_suite *suite, int role, int mode,
                         const uint8_t *shared_secret, size_t shared_secretlen,
                         const uint8_t *info, size_t infolen,
                         const uint8_t *psk, size_t psklen,
                         const uint8_t *psk_id, size_t psk_idlen,
                         nc_hpke_kat_trace *trace)
{
    const kem_desc *k;
    const kdf_desc *d;
    uint8_t sid[10], ksc[1 + 2 * NC_HPKE_MAX_NH], secret[NC_HPKE_MAX_NK + NC_HPKE_NN + NC_HPKE_MAX_NH];
    uint8_t modeb, lpsk[2], lss[2], lid[2], linfo[2];
    piece p[4], q[5];
    size_t sidlen, nk, nn, nh, ksclen;
    int r;

    if (trace != NULL) nc_memzero(trace, sizeof *trace);
    if (ctx == NULL) return NC_HPKE_ERR_FAIL;
    nc_memzero(ctx, sizeof *ctx);
    if (suite == NULL || shared_secret == NULL) return NC_HPKE_ERR_FAIL;
    k = kem_find(suite->kem);
    d = kdf_find(suite->kdf);
    nk = aead_nk(suite->aead);
    if (k == NULL || d == NULL || nk == AEAD_UNKNOWN) return NC_HPKE_ERR_UNSUPPORTED;
    if (role != NC_HPKE_ROLE_SENDER && role != NC_HPKE_ROLE_RECEIVER) return NC_HPKE_ERR_FAIL;
    if (shared_secretlen != k->nsecret) return NC_HPKE_ERR_FAIL;
    r = check_schedule_inputs(d, mode, info, infolen, psk, psklen, psk_id, psk_idlen);
    if (r != 0) return r;
    if (mode_has_auth(mode) && k->kind != K_DH) return NC_HPKE_ERR_UNSUPPORTED;

    nn = nk != 0 ? NC_HPKE_NN : 0;
    nh = d->nh;
    sidlen = hpke_suite_id(sid, suite->kem, suite->kdf, suite->aead);
    modeb = (uint8_t)mode;

    if (d->xof == X_NONE) {
        /* CombineSecrets_TwoStage = the key schedule of RFC 9180 section 5.1 */
        nc_hash_id h = (nc_hash_id)d->hash;
        ksc[0] = modeb;
        ksclen = 1 + 2 * nh;
        r = labeled_extract(h, ksc + 1, NULL, 0, sid, sidlen, "psk_id_hash", psk_id, psk_idlen);
        if (r == 0) r = labeled_extract(h, ksc + 1 + nh, NULL, 0, sid, sidlen, "info_hash", info, infolen);
        if (r == 0) r = labeled_extract(h, secret, shared_secret, shared_secretlen, sid, sidlen,
                                        "secret", psk, psklen);
        p[0].p = ksc;
        p[0].n = ksclen;
        if (r == 0 && nk != 0) r = labeled_expand(h, ctx->key, nk, secret, sid, sidlen, "key", p, 1);
        if (r == 0 && nn != 0)
            r = labeled_expand(h, ctx->base_nonce, nn, secret, sid, sidlen, "base_nonce", p, 1);
        if (r == 0) r = labeled_expand(h, ctx->exporter_secret, nh, secret, sid, sidlen, "exp", p, 1);
        if (r == 0 && trace != NULL) {
            memcpy(trace->key_schedule_context, ksc, ksclen);
            trace->key_schedule_context_len = ksclen;
            memcpy(trace->secret, secret, nh);
            trace->secret_len = nh;
        }
    } else {
        /* CombineSecrets_OneStage (draft-ietf-hpke-hpke-05 section 5.1):
         *   secrets = lengthPrefixed(psk) || lengthPrefixed(shared_secret)
         *   context = mode || lengthPrefixed(psk_id) || lengthPrefixed(info)
         *   key || base_nonce || exporter_secret = LabeledDerive(secrets, "secret", context, Nk+Nn+Nh) */
        put16(lpsk, psklen);
        put16(lss, shared_secretlen);
        put16(lid, psk_idlen);
        put16(linfo, infolen);
        p[0].p = lpsk; p[0].n = 2;
        p[1].p = psk; p[1].n = psklen;
        p[2].p = lss; p[2].n = 2;
        p[3].p = shared_secret; p[3].n = shared_secretlen;
        q[0].p = &modeb; q[0].n = 1;
        q[1].p = lid; q[1].n = 2;
        q[2].p = psk_id; q[2].n = psk_idlen;
        q[3].p = linfo; q[3].n = 2;
        q[4].p = info; q[4].n = infolen;
        r = labeled_derive(d->xof, secret, nk + nn + nh, p, 4, sid, sidlen, "secret", q, 5);
        if (r == 0) {
            memcpy(ctx->key, secret, nk);
            memcpy(ctx->base_nonce, secret + nk, nn);
            memcpy(ctx->exporter_secret, secret + nk + nn, nh);
        }
    }
    nc_memzero(secret, sizeof secret);
    nc_memzero(ksc, sizeof ksc);
    if (r != 0) {
        nc_memzero(ctx, sizeof *ctx);
        if (trace != NULL) nc_memzero(trace, sizeof *trace);
        return r;
    }
    ctx->seq = 0;
    ctx->kem = suite->kem;
    ctx->kdf = suite->kdf;
    ctx->aead = suite->aead;
    ctx->role = (uint8_t)role;
    return 0;
}

/* ------------------------------------------------------------------ setup */

static int setup_sender(nc_hpke_ctx *ctx, uint8_t *enc, const nc_hpke_suite *suite, int mode,
                        const uint8_t *pkR, size_t pkRlen,
                        const uint8_t *info, size_t infolen,
                        const uint8_t *psk, size_t psklen,
                        const uint8_t *psk_id, size_t psk_idlen,
                        const uint8_t *skS, size_t skSlen,
                        const uint8_t *ikmE, size_t ikmElen, int derand)
{
    const kem_desc *k = suite != NULL ? kem_find(suite->kem) : NULL;
    const kdf_desc *d = suite != NULL ? kdf_find(suite->kdf) : NULL;
    uint8_t ss[NC_HPKE_MAX_NSECRET], rnd[NC_HPKE_MAX_IKME];
    int r;

    if (ctx != NULL) nc_memzero(ctx, sizeof *ctx);
    /* enc has Nenc bytes as soon as the KEM is known, also when the KDF or AEAD is not */
    if (k != NULL && enc != NULL) nc_memzero(enc, k->nenc);
    if (k == NULL || d == NULL || aead_nk(suite->aead) == AEAD_UNKNOWN)
        return suite == NULL ? NC_HPKE_ERR_FAIL : NC_HPKE_ERR_UNSUPPORTED;
    if (ctx == NULL || enc == NULL || pkR == NULL) return NC_HPKE_ERR_FAIL;
    r = check_schedule_inputs(d, mode, info, infolen, psk, psklen, psk_id, psk_idlen);
    if (r != 0) return r;
    if (mode_has_auth(mode)) {
        if (k->kind != K_DH) return NC_HPKE_ERR_UNSUPPORTED;
        if (skS == NULL) return NC_HPKE_ERR_FAIL;
    } else if (skS != NULL || skSlen != 0) {
        return NC_HPKE_ERR_FAIL;
    }
    if (derand) {
        if (ikmE == NULL && ikmElen != 0) return NC_HPKE_ERR_FAIL;
    } else {
        /* validate the recipient key before randomness is drawn */
        if (pkRlen != k->npk || kem_validate_public(k, pkR) != 0) return NC_HPKE_ERR_KEY;
        if (nc_randombytes(rnd, k->nrandom) != 0) {
            nc_memzero(rnd, sizeof rnd);
            return NC_HPKE_ERR_RNG;
        }
        ikmE = rnd;
        ikmElen = k->nrandom;
    }
    r = nc_hpke_kem_encap_derand(suite->kem, ss, enc, pkR, pkRlen, skS, skSlen, ikmE, ikmElen);
    if (r == 0)
        r = nc_hpke_key_schedule(ctx, suite, NC_HPKE_ROLE_SENDER, mode, ss, k->nsecret,
                                 info, infolen, psk, psklen, psk_id, psk_idlen, NULL);
    nc_memzero(ss, sizeof ss);
    nc_memzero(rnd, sizeof rnd);
    if (r != 0) {
        nc_memzero(ctx, sizeof *ctx);
        nc_memzero(enc, k->nenc);
    }
    return r;
}

int nc_hpke_setup_sender(nc_hpke_ctx *ctx, uint8_t *enc, const nc_hpke_suite *suite, int mode,
                         const uint8_t *pkR, size_t pkRlen,
                         const uint8_t *info, size_t infolen,
                         const uint8_t *psk, size_t psklen,
                         const uint8_t *psk_id, size_t psk_idlen,
                         const uint8_t *skS, size_t skSlen)
{
    return setup_sender(ctx, enc, suite, mode, pkR, pkRlen, info, infolen, psk, psklen,
                        psk_id, psk_idlen, skS, skSlen, NULL, 0, 0);
}

int nc_hpke_setup_sender_derand(nc_hpke_ctx *ctx, uint8_t *enc, const nc_hpke_suite *suite,
                                int mode,
                                const uint8_t *pkR, size_t pkRlen,
                                const uint8_t *info, size_t infolen,
                                const uint8_t *psk, size_t psklen,
                                const uint8_t *psk_id, size_t psk_idlen,
                                const uint8_t *skS, size_t skSlen,
                                const uint8_t *ikmE, size_t ikmElen)
{
    return setup_sender(ctx, enc, suite, mode, pkR, pkRlen, info, infolen, psk, psklen,
                        psk_id, psk_idlen, skS, skSlen, ikmE, ikmElen, 1);
}

int nc_hpke_setup_receiver(nc_hpke_ctx *ctx, const nc_hpke_suite *suite, int mode,
                           const uint8_t *enc, size_t enclen,
                           const uint8_t *skR, size_t skRlen,
                           const uint8_t *info, size_t infolen,
                           const uint8_t *psk, size_t psklen,
                           const uint8_t *psk_id, size_t psk_idlen,
                           const uint8_t *pkS, size_t pkSlen)
{
    const kem_desc *k = suite != NULL ? kem_find(suite->kem) : NULL;
    const kdf_desc *d = suite != NULL ? kdf_find(suite->kdf) : NULL;
    uint8_t ss[NC_HPKE_MAX_NSECRET];
    int r;

    if (ctx != NULL) nc_memzero(ctx, sizeof *ctx);
    if (k == NULL || d == NULL || aead_nk(suite->aead) == AEAD_UNKNOWN)
        return suite == NULL ? NC_HPKE_ERR_FAIL : NC_HPKE_ERR_UNSUPPORTED;
    if (ctx == NULL || enc == NULL || skR == NULL) return NC_HPKE_ERR_FAIL;
    r = check_schedule_inputs(d, mode, info, infolen, psk, psklen, psk_id, psk_idlen);
    if (r != 0) return r;
    if (mode_has_auth(mode)) {
        if (k->kind != K_DH) return NC_HPKE_ERR_UNSUPPORTED;
        if (pkS == NULL) return NC_HPKE_ERR_FAIL;
    } else if (pkS != NULL || pkSlen != 0) {
        return NC_HPKE_ERR_FAIL;
    }
    r = nc_hpke_kem_decap(suite->kem, ss, enc, enclen, skR, skRlen, pkS, pkSlen);
    if (r == 0)
        r = nc_hpke_key_schedule(ctx, suite, NC_HPKE_ROLE_RECEIVER, mode, ss, k->nsecret,
                                 info, infolen, psk, psklen, psk_id, psk_idlen, NULL);
    nc_memzero(ss, sizeof ss);
    if (r != 0) nc_memzero(ctx, sizeof *ctx);
    return r;
}

/* ------------------------------------------------------------------ context */

/* ComputeNonce: base_nonce XOR I2OSP(seq, Nn) */
static void compute_nonce(uint8_t nonce[NC_HPKE_NN], const nc_hpke_ctx *ctx)
{
    int i;
    memcpy(nonce, ctx->base_nonce, NC_HPKE_NN);
    for (i = 0; i < 8; i++) nonce[NC_HPKE_NN - 1 - i] ^= (uint8_t)(ctx->seq >> (8 * i));
}

int nc_hpke_context_seal(nc_hpke_ctx *ctx, const uint8_t *aad, size_t aadlen,
                         const uint8_t *pt, size_t ptlen, uint8_t *ct)
{
    uint8_t nonce[NC_HPKE_NN];
    size_t nk;
    int r;

    /* ct has ptlen + NC_HPKE_NT bytes. That length is unknown only when ct is NULL or ptlen +
     * NC_HPKE_NT does not fit a size_t; then nothing is wiped. In every other failure ct is. */
    if (ct == NULL || ptlen > SIZE_MAX - NC_HPKE_NT) return NC_HPKE_ERR_FAIL;
    if (ctx == NULL || (aad == NULL && aadlen != 0) || (pt == NULL && ptlen != 0)) r = NC_HPKE_ERR_FAIL;
    else if (ctx->role != NC_HPKE_ROLE_SENDER) r = NC_HPKE_ERR_FAIL;
    else if (ctx->aead == NC_HPKE_AEAD_EXPORT_ONLY) r = NC_HPKE_ERR_UNSUPPORTED;
    else if (ctx->seq == UINT64_MAX) r = NC_HPKE_ERR_LIMIT;
    else {
        nk = aead_nk(ctx->aead);
        compute_nonce(nonce, ctx);
        if (ctx->aead == NC_HPKE_AEAD_CHACHA20_POLY1305)
            r = nc_aead_chacha20_poly1305_seal(ctx->key, nonce, aad, aadlen, pt, ptlen, ct);
        else
            r = nc_aead_aes_gcm_seal(ctx->key, nk, nonce, aad, aadlen, pt, ptlen, ct);
        nc_memzero(nonce, sizeof nonce);
        if (r == 0) {
            ctx->seq++;   /* only now: a failed call does not consume a nonce, a good one always does */
            return 0;
        }
        r = NC_HPKE_ERR_FAIL;
    }
    nc_memzero(ct, ptlen + NC_HPKE_NT);
    return r;
}

int nc_hpke_context_open(nc_hpke_ctx *ctx, const uint8_t *aad, size_t aadlen,
                         const uint8_t *ct, size_t ctlen, uint8_t *pt)
{
    uint8_t nonce[NC_HPKE_NN];
    size_t nk, ptlen = ctlen >= NC_HPKE_NT ? ctlen - NC_HPKE_NT : 0;
    int r;

    if (ctx == NULL || ct == NULL || (pt == NULL && ptlen != 0) || (aad == NULL && aadlen != 0))
        r = NC_HPKE_ERR_FAIL;
    else if (ctx->role != NC_HPKE_ROLE_RECEIVER) r = NC_HPKE_ERR_FAIL;
    else if (ctx->aead == NC_HPKE_AEAD_EXPORT_ONLY) r = NC_HPKE_ERR_UNSUPPORTED;
    else if (ctx->seq == UINT64_MAX) r = NC_HPKE_ERR_LIMIT;
    else if (ctlen < NC_HPKE_NT) r = NC_HPKE_ERR_OPEN;
    else {
        nk = aead_nk(ctx->aead);
        compute_nonce(nonce, ctx);
        /* nc_aead verifies the tag before it decrypts and zeroes pt on failure */
        if (ctx->aead == NC_HPKE_AEAD_CHACHA20_POLY1305)
            r = nc_aead_chacha20_poly1305_open(ctx->key, nonce, aad, aadlen, ct, ctlen, pt);
        else
            r = nc_aead_aes_gcm_open(ctx->key, nk, nonce, aad, aadlen, ct, ctlen, pt);
        nc_memzero(nonce, sizeof nonce);
        if (r == 0) {
            ctx->seq++;
            return 0;
        }
        r = NC_HPKE_ERR_OPEN;
    }
    if (pt != NULL && ptlen != 0) nc_memzero(pt, ptlen);
    return r;
}

int nc_hpke_context_export(const nc_hpke_ctx *ctx, uint8_t *out, size_t outlen,
                           const uint8_t *exporter_context, size_t exporter_contextlen)
{
    const kdf_desc *d;
    uint8_t sid[10];
    piece p, q;
    size_t sidlen;
    int r;

    if (out == NULL && outlen != 0) return NC_HPKE_ERR_FAIL;
    if (ctx == NULL || (exporter_context == NULL && exporter_contextlen != 0)) r = NC_HPKE_ERR_FAIL;
    else if ((ctx->role != NC_HPKE_ROLE_SENDER && ctx->role != NC_HPKE_ROLE_RECEIVER)
             || (d = kdf_find(ctx->kdf)) == NULL) r = NC_HPKE_ERR_FAIL;
    else {
        sidlen = hpke_suite_id(sid, ctx->kem, ctx->kdf, ctx->aead);
        q.p = exporter_context;
        q.n = exporter_contextlen;
        if (d->xof == X_NONE) {
            if (outlen > 255 * (size_t)d->nh
                || (d->hash == NC_HASH_SHA256 && (uint64_t)exporter_contextlen > SHA256_MAX_EXPCTX))
                r = NC_HPKE_ERR_FAIL;
            else
                r = labeled_expand((nc_hash_id)d->hash, out, outlen, ctx->exporter_secret,
                                   sid, sidlen, "sec", &q, 1);
        } else {
            p.p = ctx->exporter_secret;
            p.n = d->nh;
            r = labeled_derive(d->xof, out, outlen <= NC_HPKE_ONESTAGE_MAX_INPUT ? outlen : 0,
                               &p, 1, sid, sidlen, "sec", &q, 1);
            if (outlen > NC_HPKE_ONESTAGE_MAX_INPUT) r = NC_HPKE_ERR_FAIL;
        }
    }
    if (r != 0 && out != NULL) nc_memzero(out, outlen);
    return r;
}

void nc_hpke_context_clear(nc_hpke_ctx *ctx)
{
    if (ctx != NULL) nc_memzero(ctx, sizeof *ctx);
}

/* ------------------------------------------------------------------ single-shot */

static int seal_any(const nc_hpke_suite *suite, int mode, uint8_t *enc, uint8_t *ct,
                    const uint8_t *pkR, size_t pkRlen, const uint8_t *info, size_t infolen,
                    const uint8_t *aad, size_t aadlen, const uint8_t *pt, size_t ptlen,
                    const uint8_t *psk, size_t psklen, const uint8_t *psk_id, size_t psk_idlen,
                    const uint8_t *skS, size_t skSlen)
{
    nc_hpke_ctx ctx;
    size_t nenc = suite != NULL ? nc_hpke_kem_nenc(suite->kem) : 0;
    int r;

    if (ct == NULL || enc == NULL || (pt == NULL && ptlen != 0) || ptlen > SIZE_MAX - NC_HPKE_NT)
        r = NC_HPKE_ERR_FAIL;
    else if (suite != NULL && suite->aead == NC_HPKE_AEAD_EXPORT_ONLY) r = NC_HPKE_ERR_UNSUPPORTED;
    else {
        r = nc_hpke_setup_sender(&ctx, enc, suite, mode, pkR, pkRlen, info, infolen,
                                 psk, psklen, psk_id, psk_idlen, skS, skSlen);
        if (r == 0) r = nc_hpke_context_seal(&ctx, aad, aadlen, pt, ptlen, ct);
        nc_hpke_context_clear(&ctx);
        if (r == 0) return 0;
    }
    if (enc != NULL) nc_memzero(enc, nenc);
    if (ct != NULL && (pt != NULL || ptlen == 0) && ptlen <= SIZE_MAX - NC_HPKE_NT)
        nc_memzero(ct, ptlen + NC_HPKE_NT);
    return r;
}

static int open_any(const nc_hpke_suite *suite, int mode, uint8_t *pt,
                    const uint8_t *enc, size_t enclen, const uint8_t *skR, size_t skRlen,
                    const uint8_t *info, size_t infolen, const uint8_t *aad, size_t aadlen,
                    const uint8_t *ct, size_t ctlen,
                    const uint8_t *psk, size_t psklen, const uint8_t *psk_id, size_t psk_idlen,
                    const uint8_t *pkS, size_t pkSlen)
{
    nc_hpke_ctx ctx;
    size_t ptlen = ctlen >= NC_HPKE_NT ? ctlen - NC_HPKE_NT : 0;
    int r;

    if (pt == NULL && ptlen != 0) return NC_HPKE_ERR_FAIL;
    if (ct == NULL) r = NC_HPKE_ERR_FAIL;
    else if (suite != NULL && suite->aead == NC_HPKE_AEAD_EXPORT_ONLY) r = NC_HPKE_ERR_UNSUPPORTED;
    else {
        r = nc_hpke_setup_receiver(&ctx, suite, mode, enc, enclen, skR, skRlen, info, infolen,
                                   psk, psklen, psk_id, psk_idlen, pkS, pkSlen);
        if (r == 0) r = nc_hpke_context_open(&ctx, aad, aadlen, ct, ctlen, pt);
        nc_hpke_context_clear(&ctx);
        if (r == 0) return 0;
    }
    if (pt != NULL && ptlen != 0) nc_memzero(pt, ptlen);
    return r;
}

int nc_hpke_seal(const nc_hpke_suite *suite, uint8_t *enc, uint8_t *ct,
                 const uint8_t *pkR, size_t pkRlen, const uint8_t *info, size_t infolen,
                 const uint8_t *aad, size_t aadlen, const uint8_t *pt, size_t ptlen)
{
    return seal_any(suite, NC_HPKE_MODE_BASE, enc, ct, pkR, pkRlen, info, infolen, aad, aadlen,
                    pt, ptlen, NULL, 0, NULL, 0, NULL, 0);
}

int nc_hpke_open(const nc_hpke_suite *suite, uint8_t *pt,
                 const uint8_t *enc, size_t enclen, const uint8_t *skR, size_t skRlen,
                 const uint8_t *info, size_t infolen, const uint8_t *aad, size_t aadlen,
                 const uint8_t *ct, size_t ctlen)
{
    return open_any(suite, NC_HPKE_MODE_BASE, pt, enc, enclen, skR, skRlen, info, infolen,
                    aad, aadlen, ct, ctlen, NULL, 0, NULL, 0, NULL, 0);
}

int nc_hpke_seal_psk(const nc_hpke_suite *suite, uint8_t *enc, uint8_t *ct,
                     const uint8_t *pkR, size_t pkRlen, const uint8_t *info, size_t infolen,
                     const uint8_t *aad, size_t aadlen, const uint8_t *pt, size_t ptlen,
                     const uint8_t *psk, size_t psklen, const uint8_t *psk_id, size_t psk_idlen)
{
    return seal_any(suite, NC_HPKE_MODE_PSK, enc, ct, pkR, pkRlen, info, infolen, aad, aadlen,
                    pt, ptlen, psk, psklen, psk_id, psk_idlen, NULL, 0);
}

int nc_hpke_open_psk(const nc_hpke_suite *suite, uint8_t *pt,
                     const uint8_t *enc, size_t enclen, const uint8_t *skR, size_t skRlen,
                     const uint8_t *info, size_t infolen, const uint8_t *aad, size_t aadlen,
                     const uint8_t *ct, size_t ctlen,
                     const uint8_t *psk, size_t psklen, const uint8_t *psk_id, size_t psk_idlen)
{
    return open_any(suite, NC_HPKE_MODE_PSK, pt, enc, enclen, skR, skRlen, info, infolen,
                    aad, aadlen, ct, ctlen, psk, psklen, psk_id, psk_idlen, NULL, 0);
}

int nc_hpke_seal_auth(const nc_hpke_suite *suite, uint8_t *enc, uint8_t *ct,
                      const uint8_t *pkR, size_t pkRlen, const uint8_t *info, size_t infolen,
                      const uint8_t *aad, size_t aadlen, const uint8_t *pt, size_t ptlen,
                      const uint8_t *skS, size_t skSlen)
{
    return seal_any(suite, NC_HPKE_MODE_AUTH, enc, ct, pkR, pkRlen, info, infolen, aad, aadlen,
                    pt, ptlen, NULL, 0, NULL, 0, skS, skSlen);
}

int nc_hpke_open_auth(const nc_hpke_suite *suite, uint8_t *pt,
                      const uint8_t *enc, size_t enclen, const uint8_t *skR, size_t skRlen,
                      const uint8_t *info, size_t infolen, const uint8_t *aad, size_t aadlen,
                      const uint8_t *ct, size_t ctlen, const uint8_t *pkS, size_t pkSlen)
{
    return open_any(suite, NC_HPKE_MODE_AUTH, pt, enc, enclen, skR, skRlen, info, infolen,
                    aad, aadlen, ct, ctlen, NULL, 0, NULL, 0, pkS, pkSlen);
}

int nc_hpke_seal_auth_psk(const nc_hpke_suite *suite, uint8_t *enc, uint8_t *ct,
                          const uint8_t *pkR, size_t pkRlen, const uint8_t *info, size_t infolen,
                          const uint8_t *aad, size_t aadlen, const uint8_t *pt, size_t ptlen,
                          const uint8_t *psk, size_t psklen, const uint8_t *psk_id, size_t psk_idlen,
                          const uint8_t *skS, size_t skSlen)
{
    return seal_any(suite, NC_HPKE_MODE_AUTH_PSK, enc, ct, pkR, pkRlen, info, infolen, aad, aadlen,
                    pt, ptlen, psk, psklen, psk_id, psk_idlen, skS, skSlen);
}

int nc_hpke_open_auth_psk(const nc_hpke_suite *suite, uint8_t *pt,
                          const uint8_t *enc, size_t enclen, const uint8_t *skR, size_t skRlen,
                          const uint8_t *info, size_t infolen, const uint8_t *aad, size_t aadlen,
                          const uint8_t *ct, size_t ctlen,
                          const uint8_t *psk, size_t psklen, const uint8_t *psk_id, size_t psk_idlen,
                          const uint8_t *pkS, size_t pkSlen)
{
    return open_any(suite, NC_HPKE_MODE_AUTH_PSK, pt, enc, enclen, skR, skRlen, info, infolen,
                    aad, aadlen, ct, ctlen, psk, psklen, psk_id, psk_idlen, pkS, pkSlen);
}
