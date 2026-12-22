/* libnewciphers - ML-DSA (FIPS 204) tests:
 *   1. round trips (keypair / sign / verify, with and without context) + tamper rejection,
 *      context-length limit, RNG-failure propagation; the same for the deterministic variant,
 *      HashML-DSA (all 12 pre-hash identifiers), external mu and pk_from_sk;
 *   2. NIST ACVP vectors (trimmed subset of ACVP-Server ML-DSA-keyGen/sigGen/sigVer-FIPS204,
 *      see tests/kat/mldsa/): keyGen from xi (+ pk_from_sk), sigGen deterministic + hedged for
 *      the internal (M'), external/pure (context), external/preHash (HashML-DSA, all 12 hash
 *      functions) and externalMu interfaces, sigVer including negative cases for all of them;
 *   3. Project Wycheproof (github.com/C2SP/wycheproof testvectors_v1/mldsa_*.json, converted to
 *      tests/kat/mldsa/wycheproof_*.txt, 9 files with 1138 tests): key pair from the seed,
 *      deterministic and hedged signing, external mu, verification with invalid signatures,
 *      hint encodings and context strings. 1111 tests are run; the 27 whose seed or key has a
 *      wrong length are counted as not applicable, because the C API has no length arguments
 *      for them (the Python tests run them, the Rust tests all but the seeds).
 *   4. both builds of the library (nc_mldsa_internal.h): where the native build (x86-64 AVX2,
 *      AArch64 Neon) is selected, everything above runs once on the automatic selection and once
 *      with the native build's CPU features masked (portable C), and a differential test feeds
 *      the same inputs to both builds and compares every output byte.
 * The vector files are opened by fixed basename from the working directory (CTest sets it to
 * tests/kat/mldsa); no path is taken from the command line.
 * `test_mldsa cpu-env` puts NC_CPU_DISABLE=avx2,asimd into its own environment before the first
 * call into the library: the automatic selection must then be the portable build. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(_WIN32)
#include <windows.h>
#endif
#include "nc_mldsa.h"
#include "nc_mldsa_internal.h"   /* private: which build runs (and nc_cpu.h, the feature mask) */

typedef struct {
    const char *name, *id;
    size_t pklen, sklen, siglen;
    int (*keypair)(uint8_t *, uint8_t *);
    int (*sign)(uint8_t *, size_t *, const uint8_t *, size_t, const uint8_t *);
    int (*verify)(const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *);
    int (*sign_ctx)(uint8_t *, size_t *, const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *);
    int (*verify_ctx)(const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *);
    int (*keypair_internal)(uint8_t *, uint8_t *, const uint8_t *);
    int (*sign_internal)(uint8_t *, size_t *, const uint8_t *, size_t, const uint8_t *, const uint8_t *);
    int (*verify_internal)(const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *);
    int (*sign_ctx_det)(uint8_t *, size_t *, const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *);
    int (*hash_sign)(uint8_t *, size_t *, const uint8_t *, size_t, const uint8_t *, size_t, int, const uint8_t *);
    int (*hash_sign_det)(uint8_t *, size_t *, const uint8_t *, size_t, const uint8_t *, size_t, int, const uint8_t *);
    int (*hash_verify)(const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *, size_t, int, const uint8_t *);
    int (*compute_mu)(uint8_t *, const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *);
    int (*sign_extmu)(uint8_t *, size_t *, const uint8_t *, const uint8_t *);
    int (*sign_extmu_det)(uint8_t *, size_t *, const uint8_t *, const uint8_t *);
    int (*verify_extmu)(const uint8_t *, size_t, const uint8_t *, const uint8_t *);
    int (*pk_from_sk)(uint8_t *, const uint8_t *);
} ps_t;

#define PS(n) { "ML-DSA-" #n, #n, NC_MLDSA_##n##_PUBLICKEYBYTES, NC_MLDSA_##n##_SECRETKEYBYTES, \
    NC_MLDSA_##n##_BYTES, nc_mldsa_##n##_keypair, nc_mldsa_##n##_sign, nc_mldsa_##n##_verify,   \
    nc_mldsa_##n##_sign_ctx, nc_mldsa_##n##_verify_ctx, nc_mldsa_##n##_keypair_internal,        \
    nc_mldsa_##n##_sign_internal, nc_mldsa_##n##_verify_internal,                               \
    nc_mldsa_##n##_sign_ctx_deterministic, nc_mldsa_##n##_hash_sign_digest,                     \
    nc_mldsa_##n##_hash_sign_digest_deterministic, nc_mldsa_##n##_hash_verify_digest,           \
    nc_mldsa_##n##_compute_mu, nc_mldsa_##n##_sign_extmu,                                       \
    nc_mldsa_##n##_sign_extmu_deterministic, nc_mldsa_##n##_verify_extmu,                       \
    nc_mldsa_##n##_pk_from_sk }
static const ps_t sets[] = { PS(44), PS(65), PS(87) };
#define NSETS (sizeof sets / sizeof sets[0])

/* largest sizes over all parameter sets */
#define MAX_PK NC_MLDSA_87_PUBLICKEYBYTES
#define MAX_SK NC_MLDSA_87_SECRETKEYBYTES
#define MAX_SIG NC_MLDSA_87_BYTES
#define MAX_MSG ((size_t)16384)                       /* ACVP messages are at most 8192 bytes */
#define MAX_MPRIME (2 + NC_MLDSA_CTX_MAXBYTES + MAX_MSG)

/* ---------- test RNG hooks ---------- */
static uint8_t fixed_rnd[NC_MLDSA_RNDBYTES];
static int fixed_rng(uint8_t *buf, size_t n) {       /* returns the vector's rnd exactly once per sign */
    if (n != sizeof fixed_rnd) return NC_ERR;
    memcpy(buf, fixed_rnd, sizeof fixed_rnd);
    return NC_OK;
}
static int failing_rng(uint8_t *buf, size_t n) {
    (void)buf; (void)n;
    return NC_ERR;
}

static int all_zero(const uint8_t *p, size_t n) {
    uint8_t acc = 0;
    for (size_t i = 0; i < n; i++) acc |= p[i];
    return acc == 0;
}

/* ---------- round trips ---------- */
static int roundtrip(const ps_t *p) {
    uint8_t *pk = malloc(p->pklen), *sk = malloc(p->sklen), *sig = malloc(p->siglen);
    uint8_t msg[64], ctx[NC_MLDSA_CTX_MAXBYTES + 1];
    int fails = 0;
    if (!pk || !sk || !sig) {
        free(pk); free(sk); free(sig);
        printf("%s round-trip: out of memory\n", p->name);
        return 1;
    }
    for (size_t i = 0; i < sizeof ctx; i++) ctx[i] = (uint8_t)(i * 7 + 1);
    for (int i = 0; i < 4; i++) {
        size_t siglen = 0, mlen = (size_t)(i * 21) % sizeof msg, ctxlen = (size_t)i * 85; /* 0..255 */
        if (nc_randombytes(msg, sizeof msg) != NC_OK) { fails++; continue; }
        if (p->keypair(pk, sk) != 0) { fails++; continue; }
        /* empty-context API */
        if (p->sign(sig, &siglen, msg, mlen, sk) != 0 || siglen != p->siglen) { fails++; continue; }
        if (p->verify(sig, siglen, msg, mlen, pk) != 0) fails++;
        if (p->verify_ctx(sig, siglen, msg, mlen, NULL, 0, pk) != 0) fails++;
        if (p->verify_ctx(sig, siglen, msg, mlen, ctx, 1, pk) == 0) fails++;      /* other ctx */
        if (mlen > 0) {
            msg[mlen - 1] ^= 1;
            if (p->verify(sig, siglen, msg, mlen, pk) == 0) fails++;
            msg[mlen - 1] ^= 1;
        }
        if (p->verify(sig, siglen, msg, mlen + 1, pk) == 0) fails++;              /* longer msg */
        sig[i * 97 % p->siglen] ^= 0x04;
        if (p->verify(sig, siglen, msg, mlen, pk) == 0) fails++;
        sig[i * 97 % p->siglen] ^= 0x04;
        sig[p->siglen - 1] ^= 0x80;                                                 /* hint area */
        if (p->verify(sig, siglen, msg, mlen, pk) == 0) fails++;
        sig[p->siglen - 1] ^= 0x80;
        if (p->verify(sig, siglen - 1, msg, mlen, pk) == 0) fails++;
        if (p->verify(sig, siglen + 1, msg, mlen, pk) == 0) fails++;
        pk[5] ^= 1;
        if (p->verify(sig, siglen, msg, mlen, pk) == 0) fails++;
        pk[5] ^= 1;
        /* context API */
        if (p->sign_ctx(sig, &siglen, msg, mlen, ctx, ctxlen, sk) != 0 || siglen != p->siglen) {
            fails++; continue;
        }
        if (p->verify_ctx(sig, siglen, msg, mlen, ctx, ctxlen, pk) != 0) fails++;
        if (ctxlen > 0) {
            if (p->verify(sig, siglen, msg, mlen, pk) == 0) fails++;                /* ctx dropped */
            ctx[0] ^= 1;
            if (p->verify_ctx(sig, siglen, msg, mlen, ctx, ctxlen, pk) == 0) fails++;
            ctx[0] ^= 1;
            if (p->verify_ctx(sig, siglen, msg, mlen, ctx, ctxlen - 1, pk) == 0) fails++;
        }
    }
    /* hedged signing: two signatures of the same message differ, both verify */
    {
        uint8_t *sig2 = malloc(p->siglen);
        size_t l1 = 0, l2 = 0;
        if (!sig2 || p->sign(sig, &l1, msg, 10, sk) != 0 || p->sign(sig2, &l2, msg, 10, sk) != 0 ||
            memcmp(sig, sig2, p->siglen) == 0 || p->verify(sig2, l2, msg, 10, pk) != 0)
            fails++;
        free(sig2);
    }
    /* context longer than 255 bytes: error, zeroized output, siglen 0 */
    {
        size_t siglen = 1;
        memset(sig, 0xAA, p->siglen);
        if (p->sign_ctx(sig, &siglen, msg, 8, ctx, sizeof ctx, sk) == 0 || siglen != 0 ||
            !all_zero(sig, p->siglen))
            fails++;
        if (p->sign(sig, &siglen, msg, 8, sk) != 0 ||
            p->verify_ctx(sig, siglen, msg, 8, ctx, sizeof ctx, pk) == 0)
            fails++;
    }
    /* RNG failure is propagated (and outputs are wiped) */
    {
        size_t siglen = 1;
        nc_randombytes_set_hook(failing_rng);
        memset(sig, 0xAA, p->siglen);
        if (p->sign(sig, &siglen, msg, 8, sk) == 0 || siglen != 0 || !all_zero(sig, p->siglen)) fails++;
        memset(pk, 0xAA, p->pklen); memset(sk, 0xAA, p->sklen);
        if (p->keypair(pk, sk) == 0 || !all_zero(pk, p->pklen) || !all_zero(sk, p->sklen)) fails++;
        nc_randombytes_set_hook(NULL);
    }
    /* a NULL argument of keypair / keypair_internal: error, and every non-NULL output is zeroed
     * (header: "keypair zeroizes pk and sk"); no key is left in a buffer the caller passed */
    {
        uint8_t xi[NC_MLDSA_SEEDBYTES];
        memset(xi, 0x5C, sizeof xi);
        memset(pk, 0xAA, p->pklen); memset(sk, 0xAA, p->sklen);
        if (p->keypair_internal(pk, sk, NULL) == 0 || !all_zero(pk, p->pklen) || !all_zero(sk, p->sklen))
            fails++;
        memset(sk, 0xAA, p->sklen);
        if (p->keypair_internal(NULL, sk, xi) == 0 || !all_zero(sk, p->sklen)) fails++;
        memset(pk, 0xAA, p->pklen);
        if (p->keypair_internal(pk, NULL, xi) == 0 || !all_zero(pk, p->pklen)) fails++;
        memset(sk, 0xAA, p->sklen);
        if (p->keypair(NULL, sk) == 0 || !all_zero(sk, p->sklen)) fails++;
        memset(pk, 0xAA, p->pklen);
        if (p->keypair(pk, NULL) == 0 || !all_zero(pk, p->pklen)) fails++;
        if (p->keypair_internal(NULL, NULL, NULL) == 0 || p->keypair(NULL, NULL) == 0) fails++;
    }
    free(pk); free(sk); free(sig);
    printf("%s round-trip/tamper/ctx/rng-failure/null-output: %s\n", p->name, fails ? "FAIL" : "ok");
    return fails;
}

/* ---------- HashML-DSA pre-hash functions ---------- */
static const struct { const char *name; int id; size_t len; } ph_tab[] = {
    {"SHA2-224", NC_MLDSA_PH_SHA2_224, 28},         {"SHA2-256", NC_MLDSA_PH_SHA2_256, 32},
    {"SHA2-384", NC_MLDSA_PH_SHA2_384, 48},         {"SHA2-512", NC_MLDSA_PH_SHA2_512, 64},
    {"SHA2-512/224", NC_MLDSA_PH_SHA2_512_224, 28}, {"SHA2-512/256", NC_MLDSA_PH_SHA2_512_256, 32},
    {"SHA3-224", NC_MLDSA_PH_SHA3_224, 28},         {"SHA3-256", NC_MLDSA_PH_SHA3_256, 32},
    {"SHA3-384", NC_MLDSA_PH_SHA3_384, 48},         {"SHA3-512", NC_MLDSA_PH_SHA3_512, 64},
    {"SHAKE-128", NC_MLDSA_PH_SHAKE_128, 32},       {"SHAKE-256", NC_MLDSA_PH_SHAKE_256, 64},
};
#define NPH (sizeof ph_tab / sizeof ph_tab[0])
static unsigned ph_seen;   /* bit i: ph_tab[i] occurred in a bit-exact sigGen vector */

/* ---------- deterministic variant, HashML-DSA, external mu, pk_from_sk ---------- */
static int roundtrip_ext(const ps_t *p) {
    uint8_t *pk = malloc(p->pklen), *pk2 = malloc(p->pklen), *sk = malloc(p->sklen);
    uint8_t *sig = malloc(p->siglen), *sig2 = malloc(p->siglen);
    uint8_t msg[48], ctx[NC_MLDSA_CTX_MAXBYTES + 1], ph[64], mu[NC_MLDSA_MUBYTES], mu2[NC_MLDSA_MUBYTES];
    size_t siglen = 0, l2 = 0;
    int fails = 0;
    if (!pk || !pk2 || !sk || !sig || !sig2) {
        free(pk); free(pk2); free(sk); free(sig); free(sig2);
        printf("%s ext round-trip: out of memory\n", p->name);
        return 1;
    }
    for (size_t i = 0; i < sizeof ctx; i++) ctx[i] = (uint8_t)(i * 11 + 3);
    if (nc_randombytes(msg, sizeof msg) != NC_OK || nc_randombytes(ph, sizeof ph) != NC_OK ||
        p->keypair(pk, sk) != 0) {
        fails++;
        goto out;
    }

    /* deterministic pure ML-DSA: reproducible, verifies, differs from hedged, = rnd 0^32 */
    if (p->sign_ctx_det(sig, &siglen, msg, sizeof msg, ctx, 20, sk) != 0 || siglen != p->siglen) fails++;
    if (p->sign_ctx_det(sig2, &l2, msg, sizeof msg, ctx, 20, sk) != 0 || memcmp(sig, sig2, p->siglen) != 0) fails++;
    if (p->verify_ctx(sig, siglen, msg, sizeof msg, ctx, 20, pk) != 0) fails++;
    if (p->sign_ctx(sig2, &l2, msg, sizeof msg, ctx, 20, sk) != 0 || memcmp(sig, sig2, p->siglen) == 0) fails++;
    if (p->sign_ctx_det(sig, &siglen, NULL, 0, NULL, 0, sk) != 0 || p->verify(sig, siglen, NULL, 0, pk) != 0) fails++;
    siglen = 1; memset(sig, 0xAA, p->siglen);
    if (p->sign_ctx_det(sig, &siglen, msg, 8, ctx, sizeof ctx, sk) == 0 || siglen != 0 || !all_zero(sig, p->siglen)) fails++;

    /* HashML-DSA with every pre-hash identifier (the digest is opaque to the library) */
    for (size_t i = 0; i < NPH; i++) {
        int id = ph_tab[i].id;
        size_t phlen = ph_tab[i].len, ctxlen = (i * 51) % 256;
        if (p->hash_sign(sig, &siglen, ph, phlen, ctx, ctxlen, id, sk) != 0 || siglen != p->siglen) { fails++; continue; }
        if (p->hash_verify(sig, siglen, ph, phlen, ctx, ctxlen, id, pk) != 0) fails++;
        /* another hash function of the same length, a pure signature, the internal interface */
        if (p->hash_verify(sig, siglen, ph, phlen, ctx, ctxlen, ph_tab[(i + 6) % NPH].id, pk) == 0 &&
            ph_tab[(i + 6) % NPH].len == phlen) fails++;
        if (p->verify_ctx(sig, siglen, ph, phlen, ctx, ctxlen, pk) == 0) fails++;
        if (p->verify_internal(sig, siglen, ph, phlen, pk) == 0) fails++;
        ph[0] ^= 1;
        if (p->hash_verify(sig, siglen, ph, phlen, ctx, ctxlen, id, pk) == 0) fails++;
        ph[0] ^= 1;
        if (ctxlen > 0 && p->hash_verify(sig, siglen, ph, phlen, ctx, ctxlen - 1, id, pk) == 0) fails++;
        if (p->hash_verify(sig, siglen - 1, ph, phlen, ctx, ctxlen, id, pk) == 0) fails++;
        /* wrong digest length for this function: error on both sides, signature wiped */
        if (p->hash_verify(sig, siglen, ph, phlen - 1, ctx, ctxlen, id, pk) == 0) fails++;
        l2 = 1; memset(sig2, 0xAA, p->siglen);
        if (p->hash_sign(sig2, &l2, ph, phlen - 1, ctx, ctxlen, id, sk) == 0 || l2 != 0 || !all_zero(sig2, p->siglen)) fails++;
        if (p->hash_sign_det(sig2, &l2, ph, phlen + 1 > sizeof ph ? phlen - 2 : phlen + 1, ctx, ctxlen, id, sk) == 0 || l2 != 0) fails++;
        /* deterministic variant */
        if (p->hash_sign_det(sig, &siglen, ph, phlen, ctx, ctxlen, id, sk) != 0 ||
            p->hash_sign_det(sig2, &l2, ph, phlen, ctx, ctxlen, id, sk) != 0 ||
            memcmp(sig, sig2, p->siglen) != 0 || p->hash_verify(sig, siglen, ph, phlen, ctx, ctxlen, id, pk) != 0)
            fails++;
    }
    /* unknown pre-hash identifiers (0 = "none", 13, negative), context too long */
    {
        static const int bad[] = {0, 13, -1, 255};
        for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
            l2 = 1; memset(sig2, 0xAA, p->siglen);
            if (p->hash_sign(sig2, &l2, ph, 32, NULL, 0, bad[i], sk) == 0 || l2 != 0 || !all_zero(sig2, p->siglen)) fails++;
            if (p->hash_verify(sig, siglen, ph, 32, NULL, 0, bad[i], pk) == 0) fails++;
        }
        if (p->hash_sign(sig2, &l2, ph, 32, ctx, sizeof ctx, NC_MLDSA_PH_SHA2_256, sk) == 0 || l2 != 0) fails++;
        if (p->hash_verify(sig, siglen, ph, 32, ctx, sizeof ctx, NC_MLDSA_PH_SHA2_256, pk) == 0) fails++;
    }

    /* external mu: compute_mu + sign_extmu is an ordinary pure signature and vice versa */
    if (p->compute_mu(mu, msg, sizeof msg, ctx, 33, pk) != 0) fails++;
    if (p->sign_extmu(sig, &siglen, mu, sk) != 0 || siglen != p->siglen) fails++;
    if (p->verify_extmu(sig, siglen, mu, pk) != 0) fails++;
    if (p->verify_ctx(sig, siglen, msg, sizeof msg, ctx, 33, pk) != 0) fails++;
    if (p->verify_ctx(sig, siglen, msg, sizeof msg, ctx, 32, pk) == 0) fails++;
    mu[63] ^= 0x80;
    if (p->verify_extmu(sig, siglen, mu, pk) == 0) fails++;
    mu[63] ^= 0x80;
    if (p->verify_extmu(sig, siglen + 1, mu, pk) == 0) fails++;
    if (p->sign_ctx(sig, &siglen, msg, sizeof msg, ctx, 33, sk) != 0 || p->verify_extmu(sig, siglen, mu, pk) != 0) fails++;
    if (p->sign_extmu_det(sig, &siglen, mu, sk) != 0 || p->sign_ctx_det(sig2, &l2, msg, sizeof msg, ctx, 33, sk) != 0 ||
        memcmp(sig, sig2, p->siglen) != 0)
        fails++;
    if (p->compute_mu(mu2, msg, sizeof msg, ctx, 32, pk) != 0 || memcmp(mu, mu2, sizeof mu) == 0) fails++;
    if (p->compute_mu(mu2, msg, sizeof msg, ctx, sizeof ctx, pk) == 0 || !all_zero(mu2, sizeof mu2)) fails++;

    /* pk_from_sk: recovers pk; rejects an out-of-range s1 coefficient, a modified t0, tr, rho */
    memset(pk2, 0xAA, p->pklen);
    if (p->pk_from_sk(pk2, sk) != 0 || memcmp(pk, pk2, p->pklen) != 0) fails++;
    {
        static const size_t off_rho = 3, off_tr = 64 + 17, off_s1 = 128;
        const size_t pos[] = {off_rho, off_tr, p->sklen - 5};
        for (size_t i = 0; i < 3; i++) {
            sk[pos[i]] ^= 0x10;
            memset(pk2, 0xAA, p->pklen);
            if (p->pk_from_sk(pk2, sk) == 0 || !all_zero(pk2, p->pklen)) fails++;
            sk[pos[i]] ^= 0x10;
        }
        {   /* all-ones in the first packed s1 coefficients: eta - 7 or eta - 15 is out of range */
            uint8_t save = sk[off_s1];
            sk[off_s1] = 0xFF;
            if (p->pk_from_sk(pk2, sk) == 0 || !all_zero(pk2, p->pklen)) fails++;
            sk[off_s1] = save;
        }
        if (p->pk_from_sk(pk2, sk) != 0 || memcmp(pk, pk2, p->pklen) != 0) fails++;
    }

    /* Signing refuses a secret key with an s1 or s2 coefficient out of [-eta, eta]: a stored
     * value above 2*eta. Tried at the first and last coefficient of s1 and of s2, with the
     * smallest invalid value and the largest value the encoding can hold, through every
     * signing function. The largest valid value 2*eta (coefficient -eta) and 0 (coefficient
     * eta) are accepted. The check is the range of s1 and s2 only: a modified t0 is not its
     * business (pk_from_sk above rejects that). */
    {
        const unsigned eta = p->sklen == NC_MLDSA_65_SECRETKEYBYTES ? 4 : 2;
        const size_t k = (p->pklen - 32) / 320, ncoef = (p->sklen - 128 - k * 416) * 8 / (eta == 2 ? 3 : 4);
        const size_t l256 = ncoef - k * 256;
        const size_t idx[] = {0, l256 - 1, l256, ncoef - 1};
        const unsigned val[] = {2 * eta + 1, eta == 2 ? 7u : 15u, 2 * eta, 0};
        uint8_t *bad = malloc(p->sklen);
        if (bad == NULL) { fails++; goto out; }
        for (size_t a = 0; a < sizeof idx / sizeof idx[0]; a++)
            for (size_t b = 0; b < sizeof val / sizeof val[0]; b++) {
                const unsigned bits = eta == 2 ? 3 : 4, mask = (1u << bits) - 1;
                const size_t bit = idx[a] * bits;
                unsigned w;
                int valid = val[b] <= 2 * eta;
                memcpy(bad, sk, p->sklen);
                w = (unsigned)bad[128 + bit / 8] | ((unsigned)bad[128 + bit / 8 + (bit % 8 + bits > 8)] << 8);
                w = (w & ~(mask << (bit % 8))) | (val[b] << (bit % 8));
                bad[128 + bit / 8] = (uint8_t)w;
                if (bit % 8 + bits > 8) bad[128 + bit / 8 + 1] = (uint8_t)(w >> 8);
                for (int f = 0; f < 8; f++) {
                    int r;
                    siglen = 1; memset(sig, 0xAA, p->siglen);
                    switch (f) {
                    case 0: r = p->sign(sig, &siglen, msg, sizeof msg, bad); break;
                    case 1: r = p->sign_ctx(sig, &siglen, msg, sizeof msg, ctx, 3, bad); break;
                    case 2: r = p->sign_ctx_det(sig, &siglen, msg, sizeof msg, ctx, 3, bad); break;
                    case 3: r = p->sign_internal(sig, &siglen, msg, sizeof msg, mu, bad); break; /* any 32 bytes as rnd */
                    case 4: r = p->sign_extmu(sig, &siglen, mu, bad); break;
                    case 5: r = p->sign_extmu_det(sig, &siglen, mu, bad); break;
                    case 6: r = p->hash_sign(sig, &siglen, ph, 32, NULL, 0, NC_MLDSA_PH_SHA2_256, bad); break;
                    default: r = p->hash_sign_det(sig, &siglen, ph, 32, NULL, 0, NC_MLDSA_PH_SHA2_256, bad); break;
                    }
                    if (valid ? (r != 0 || siglen != p->siglen) : (r == 0 || siglen != 0 || !all_zero(sig, p->siglen))) {
                        printf("  %s: sk coefficient %u stored as %u, signing function %d: wrong result\n", p->name,
                               (unsigned)idx[a], val[b], f);
                        fails++;
                    }
                }
            }
        memcpy(bad, sk, p->sklen);
        bad[p->sklen - 5] ^= 0x10;
        if (p->sign_ctx_det(sig, &siglen, msg, sizeof msg, NULL, 0, bad) != 0 || siglen != p->siglen) fails++;
        nc_memzero(bad, p->sklen);
        free(bad);
    }

    /* RNG failure in the hedged HashML-DSA / external-mu functions; deterministic ones need no RNG */
    nc_randombytes_set_hook(failing_rng);
    siglen = 1; memset(sig, 0xAA, p->siglen);
    if (p->hash_sign(sig, &siglen, ph, 32, NULL, 0, NC_MLDSA_PH_SHA2_256, sk) == 0 || siglen != 0 || !all_zero(sig, p->siglen)) fails++;
    siglen = 1; memset(sig, 0xAA, p->siglen);
    if (p->sign_extmu(sig, &siglen, mu, sk) == 0 || siglen != 0 || !all_zero(sig, p->siglen)) fails++;
    if (p->sign_ctx_det(sig, &siglen, msg, 8, NULL, 0, sk) != 0 || p->verify(sig, siglen, msg, 8, pk) != 0) fails++;
    if (p->hash_sign_det(sig, &siglen, ph, 32, NULL, 0, NC_MLDSA_PH_SHA2_256, sk) != 0 ||
        p->hash_verify(sig, siglen, ph, 32, NULL, 0, NC_MLDSA_PH_SHA2_256, pk) != 0) fails++;
    if (p->sign_extmu_det(sig, &siglen, mu, sk) != 0 || p->verify_extmu(sig, siglen, mu, pk) != 0) fails++;
    nc_randombytes_set_hook(NULL);
out:
    free(pk); free(pk2); free(sk); free(sig); free(sig2);
    printf("%s deterministic/HashML-DSA/external-mu/pk_from_sk: %s\n", p->name, fails ? "FAIL" : "ok");
    return fails;
}

/* ---------- ACVP vector files ---------- */
static signed char hex_tab[256];
static void hex_tab_init(void) {
    static const char lo[] = "0123456789abcdef", up[] = "0123456789ABCDEF";
    for (size_t i = 0; i < sizeof hex_tab; i++) hex_tab[i] = -1;
    for (size_t i = 0; i < 16; i++) {
        hex_tab[(unsigned char)lo[i]] = (signed char)i;
        hex_tab[(unsigned char)up[i]] = (signed char)i;
    }
}

/* Decode the hex string s (terminated by NUL / CR / LF) into out[0..cap). The string length is
 * validated (even, at most 2*cap, only hex digits) before anything is written.
 * Returns the decoded length, or (size_t)-1 on any error. */
static size_t unhex(uint8_t *out, size_t cap, const char *s) {
    size_t len = strcspn(s, "\r\n");
    if (len % 2 != 0 || len / 2 > cap) return (size_t)-1;
    for (size_t i = 0; i < len; i++)
        if (hex_tab[(unsigned char)s[i]] < 0) return (size_t)-1;
    for (size_t i = 0; i < len / 2; i++)
        out[i] = (uint8_t)(hex_tab[(unsigned char)s[2 * i]] << 4 | hex_tab[(unsigned char)s[2 * i + 1]]);
    return len / 2;
}

typedef struct {
    char ps[8], iface[16], hash[16];
    unsigned long tcid;
    int det, pass, have_rnd, have_ctx;
    uint8_t ph[64], mu[NC_MLDSA_MUBYTES];
    size_t phlen, mulen;
    uint8_t seed[NC_MLDSA_SEEDBYTES], rnd[NC_MLDSA_RNDBYTES], ctx[NC_MLDSA_CTX_MAXBYTES];
    size_t seedlen, rndlen, ctxlen, msglen, pklen, sklen, siglen;
    uint8_t msg[MAX_MSG], pk[MAX_PK], sk[MAX_SK], sig[MAX_SIG];
} vec_t;

static void vec_reset(vec_t *v) {
    memset(v->ps, 0, sizeof v->ps); memset(v->iface, 0, sizeof v->iface);
    memset(v->hash, 0, sizeof v->hash); v->phlen = v->mulen = 0;
    v->tcid = 0; v->det = -1; v->pass = -1; v->have_rnd = 0; v->have_ctx = 0;
    v->seedlen = v->rndlen = v->ctxlen = v->msglen = v->pklen = v->sklen = v->siglen = 0;
}

/* copy a short token value (bounded) */
static int copy_token(char *dst, size_t cap, const char *s) {
    size_t len = strcspn(s, "\r\n");
    if (len == 0 || len >= cap) return -1;
    memcpy(dst, s, len);
    dst[len] = '\0';
    return 0;
}

static int parse_ulong(const char *s, unsigned long max, unsigned long *out) {
    char *end = NULL;
    unsigned long v = strtoul(s, &end, 10);
    if (end == s || v > max) return -1;
    *out = v;
    return 0;
}

/* Parse one "key = value" line into v. Returns 0 on success, -1 on a malformed field. */
static int parse_field(vec_t *v, const char *line) {
    unsigned long u = 0;
    size_t r;
#define FIELD(k) (!strncmp(line, k " = ", sizeof(k " = ") - 1) ? (line + sizeof(k " = ") - 1) : NULL)
    const char *val;
    if ((val = FIELD("ps")) != NULL) return copy_token(v->ps, sizeof v->ps, val);
    if ((val = FIELD("iface")) != NULL) return copy_token(v->iface, sizeof v->iface, val);
    if ((val = FIELD("hash")) != NULL) return copy_token(v->hash, sizeof v->hash, val);
    if ((val = FIELD("tcId")) != NULL) return parse_ulong(val, 1000000UL, &v->tcid);
    if ((val = FIELD("det")) != NULL) { if (parse_ulong(val, 1, &u)) return -1; v->det = (int)u; return 0; }
    if ((val = FIELD("pass")) != NULL) { if (parse_ulong(val, 1, &u)) return -1; v->pass = (int)u; return 0; }
    if ((val = FIELD("reason")) != NULL) return 0;
    if ((val = FIELD("seed")) != NULL) { r = unhex(v->seed, sizeof v->seed, val); v->seedlen = r; }
    else if ((val = FIELD("rnd")) != NULL) { r = unhex(v->rnd, sizeof v->rnd, val); v->rndlen = r; v->have_rnd = 1; }
    else if ((val = FIELD("ctx")) != NULL) { r = unhex(v->ctx, sizeof v->ctx, val); v->ctxlen = r; v->have_ctx = 1; }
    else if ((val = FIELD("ph")) != NULL) { r = unhex(v->ph, sizeof v->ph, val); v->phlen = r; }
    else if ((val = FIELD("mu")) != NULL) { r = unhex(v->mu, sizeof v->mu, val); v->mulen = r; }
    else if ((val = FIELD("msg")) != NULL) { r = unhex(v->msg, sizeof v->msg, val); v->msglen = r; }
    else if ((val = FIELD("pk")) != NULL) { r = unhex(v->pk, sizeof v->pk, val); v->pklen = r; }
    else if ((val = FIELD("sk")) != NULL) { r = unhex(v->sk, sizeof v->sk, val); v->sklen = r; }
    else if ((val = FIELD("sig")) != NULL) { r = unhex(v->sig, sizeof v->sig, val); v->siglen = r; }
    else return -1;
#undef FIELD
    return r == (size_t)-1 ? -1 : 0;
}

static const ps_t *find_ps(const char *id) {
    for (size_t i = 0; i < NSETS; i++)
        if (!strcmp(sets[i].id, id)) return &sets[i];
    return NULL;
}

/* M' = 0x00 || ctxlen || ctx || M (FIPS 204 Algorithm 2 line 10); lengths were validated by the
 * parser (ctxlen <= 255, msglen <= MAX_MSG), so the result fits MAX_MPRIME. */
static size_t format_mprime(uint8_t *out, const vec_t *v) {
    out[0] = 0;
    out[1] = (uint8_t)v->ctxlen;
    memcpy(out + 2, v->ctx, v->ctxlen);
    memcpy(out + 2 + v->ctxlen, v->msg, v->msglen);
    return 2 + v->ctxlen + v->msglen;
}

enum { OP_KEYGEN, OP_SIGGEN, OP_SIGVER };

static int find_ph(const char *name, size_t *idx) {
    for (size_t i = 0; i < NPH; i++)
        if (!strcmp(ph_tab[i].name, name)) { *idx = i; return 0; }
    return -1;
}

/* preHash (HashML-DSA) and externalMu vectors; returns 0 if the vector passes. sigGen vectors
 * carry no pk: it is recovered from sk with pk_from_sk (which also validates the ACVP key). */
static int run_vector_ext(int op, const ps_t *p, const vec_t *v, uint8_t *pk, uint8_t *sig) {
    int prehash = !strcmp(v->iface, "prehash"), r, id = 0;
    size_t siglen = 0, hi = 0;
    if (v->siglen != p->siglen) return 1;
    if (prehash) {
        if (!v->have_ctx || find_ph(v->hash, &hi) != 0 || v->phlen != ph_tab[hi].len) return 1;
        id = ph_tab[hi].id;
    } else if (v->mulen != NC_MLDSA_MUBYTES || v->have_ctx) {
        return 1;
    }
    if (op == OP_SIGVER) {
        if (v->pass < 0 || v->pklen != p->pklen) return 1;
        r = prehash ? p->hash_verify(v->sig, v->siglen, v->ph, v->phlen, v->ctx, v->ctxlen, id, v->pk)
                    : p->verify_extmu(v->sig, v->siglen, v->mu, v->pk);
        return (r == 0) != (v->pass == 1);
    }
    if (op != OP_SIGGEN || v->sklen != p->sklen || v->det < 0 || (v->det == 0) != v->have_rnd ||
        (v->have_rnd && v->rndlen != NC_MLDSA_RNDBYTES))
        return 1;
    if (p->pk_from_sk(pk, v->sk) != 0) return 1;
    if (v->det) {
        /* deterministic API: must not touch the RNG */
        nc_randombytes_set_hook(failing_rng);
        r = prehash ? p->hash_sign_det(sig, &siglen, v->ph, v->phlen, v->ctx, v->ctxlen, id, v->sk)
                    : p->sign_extmu_det(sig, &siglen, v->mu, v->sk);
        nc_randombytes_set_hook(NULL);
    } else {
        /* hedged API with the vector's rnd delivered through nc_randombytes() */
        memcpy(fixed_rnd, v->rnd, sizeof fixed_rnd);
        nc_randombytes_set_hook(fixed_rng);
        r = prehash ? p->hash_sign(sig, &siglen, v->ph, v->phlen, v->ctx, v->ctxlen, id, v->sk)
                    : p->sign_extmu(sig, &siglen, v->mu, v->sk);
        nc_randombytes_set_hook(NULL);
    }
    if (r != 0 || siglen != p->siglen || memcmp(sig, v->sig, p->siglen) != 0) return 1;
    r = prehash ? p->hash_verify(sig, siglen, v->ph, v->phlen, v->ctx, v->ctxlen, id, pk)
                : p->verify_extmu(sig, siglen, v->mu, pk);
    if (r != 0) return 1;
    if (prehash) ph_seen |= 1u << hi;
    return 0;
}

/* returns 0 if the vector passes */
static int run_vector(int op, const vec_t *v, uint8_t *pk, uint8_t *sk, uint8_t *sig, uint8_t *mprime) {
    const ps_t *p = find_ps(v->ps);
    size_t siglen = 0, mplen;
    int ext, r;
    if (p == NULL) return 1;
    if (op == OP_KEYGEN) {
        if (v->seedlen != NC_MLDSA_SEEDBYTES || v->pklen != p->pklen || v->sklen != p->sklen) return 1;
        if (p->keypair_internal(pk, sk, v->seed) != 0) return 1;
        if (memcmp(pk, v->pk, p->pklen) != 0 || memcmp(sk, v->sk, p->sklen) != 0) return 1;
        /* the ACVP secret key passes the key-format check and yields the ACVP public key */
        memset(pk, 0, p->pklen);
        return p->pk_from_sk(pk, v->sk) != 0 || memcmp(pk, v->pk, p->pklen) != 0;
    }
    if (!strcmp(v->iface, "prehash") || !strcmp(v->iface, "extmu"))
        return run_vector_ext(op, p, v, pk, sig);
    ext = !strcmp(v->iface, "external");
    if (!ext && strcmp(v->iface, "internal") != 0) return 1;
    if (ext != v->have_ctx || v->pklen != p->pklen || v->siglen != p->siglen) return 1;
    if (op == OP_SIGVER) {
        if (v->pass < 0) return 1;
        r = ext ? p->verify_ctx(v->sig, v->siglen, v->msg, v->msglen, v->ctx, v->ctxlen, v->pk)
                : p->verify_internal(v->sig, v->siglen, v->msg, v->msglen, v->pk);
        return (r == 0) != (v->pass == 1);
    }
    /* sigGen: rnd = 0^32 for the deterministic variant (FIPS 204 Algorithm 2 line 7) */
    if (v->sklen != p->sklen || v->det < 0 || (v->det == 0) != v->have_rnd ||
        (v->have_rnd && v->rndlen != NC_MLDSA_RNDBYTES))
        return 1;
    if (v->det) memset(fixed_rnd, 0, sizeof fixed_rnd);
    else memcpy(fixed_rnd, v->rnd, sizeof fixed_rnd);
    if (ext) {
        /* public hedged API with the vector's rnd delivered through nc_randombytes() */
        nc_randombytes_set_hook(fixed_rng);
        r = p->sign_ctx(sig, &siglen, v->msg, v->msglen, v->ctx, v->ctxlen, v->sk);
        nc_randombytes_set_hook(NULL);
        if (r != 0 || siglen != p->siglen || memcmp(sig, v->sig, p->siglen) != 0) return 1;
        if (v->ctxlen == 0) {                         /* empty context: the plain API too */
            nc_randombytes_set_hook(fixed_rng);
            r = p->sign(sig, &siglen, v->msg, v->msglen, v->sk);
            nc_randombytes_set_hook(NULL);
            if (r != 0 || memcmp(sig, v->sig, p->siglen) != 0) return 1;
            if (p->verify(sig, siglen, v->msg, v->msglen, v->pk) != 0) return 1;
        }
        if (p->verify_ctx(sig, siglen, v->msg, v->msglen, v->ctx, v->ctxlen, v->pk) != 0) return 1;
        /* same result through the internal interface on M' */
        mplen = format_mprime(mprime, v);
        if (p->sign_internal(sig, &siglen, mprime, mplen, fixed_rnd, v->sk) != 0 ||
            memcmp(sig, v->sig, p->siglen) != 0 || p->verify_internal(sig, siglen, mprime, mplen, v->pk) != 0)
            return 1;
        if (v->det) {
            /* the deterministic API (no RNG: a failing RNG must not matter), and external mu */
            uint8_t mu[NC_MLDSA_MUBYTES];
            nc_randombytes_set_hook(failing_rng);
            r = p->sign_ctx_det(sig, &siglen, v->msg, v->msglen, v->ctx, v->ctxlen, v->sk);
            nc_randombytes_set_hook(NULL);
            if (r != 0 || siglen != p->siglen || memcmp(sig, v->sig, p->siglen) != 0) return 1;
            if (p->compute_mu(mu, v->msg, v->msglen, v->ctx, v->ctxlen, v->pk) != 0 ||
                p->sign_extmu_det(sig, &siglen, mu, v->sk) != 0 || memcmp(sig, v->sig, p->siglen) != 0 ||
                p->verify_extmu(v->sig, v->siglen, mu, v->pk) != 0)
                return 1;
        }
        return 0;
    }
    if (p->sign_internal(sig, &siglen, v->msg, v->msglen, fixed_rnd, v->sk) != 0 || siglen != p->siglen ||
        memcmp(sig, v->sig, p->siglen) != 0)
        return 1;
    return p->verify_internal(sig, siglen, v->msg, v->msglen, v->pk) != 0;
}

#define LINECAP ((size_t)1 << 16)

static int acvp_file(const char *fname, int op, int *nvec) {
    FILE *f = fopen(fname, "r");
    char *line = malloc(LINECAP);
    vec_t *v = malloc(sizeof *v);
    uint8_t *pk = malloc(MAX_PK), *sk = malloc(MAX_SK), *sig = malloc(MAX_SIG), *mprime = malloc(MAX_MPRIME);
    int fails = 0, n = 0, pos = 0, neg = 0;
    if (!f || !line || !v || !pk || !sk || !sig || !mprime) {
        printf("ACVP %s: cannot open / out of memory\n", fname);
        fails++;
        goto out;
    }
    vec_reset(v);
    while (fgets(line, (int)LINECAP, f) != NULL) {
        if (strchr(line, '\n') == NULL && !feof(f)) { fails++; printf("  %s: line too long\n", fname); break; }
        if (line[0] == '#' || line[0] == '\n' || line[0] == '\r') continue;
        if (!strncmp(line, "end", 3)) {
            if (run_vector(op, v, pk, sk, sig, mprime) != 0) {
                fails++;
                printf("  %s: ML-DSA-%s tcId %lu FAILED\n", fname, v->ps, v->tcid);
            }
            n++;
            if (op == OP_SIGVER) { if (v->pass == 1) pos++; else neg++; }
            vec_reset(v);
            continue;
        }
        if (parse_field(v, line) != 0) { fails++; printf("  %s: malformed field\n", fname); break; }
    }
out:
    if (f) fclose(f);
    free(line); free(v); free(pk); free(sk); free(sig); free(mprime);
    if (n == 0) fails++;
    if (op == OP_SIGVER)
        printf("ACVP %s: %d vectors (%d valid, %d invalid): %s\n", fname, n, pos, neg, fails ? "FAIL" : "ok");
    else
        printf("ACVP %s: %d vectors: %s\n", fname, n, fails ? "FAIL" : "ok");
    *nvec += n;
    return fails;
}

/* ======================= Project Wycheproof =======================
 * Record files written by tools/wycheproof/convert_mlkem_mldsa.py (format: that script and
 * tests/kat/mldsa/README.md). Every test of a file is either run or counted as not applicable
 * for one of the reasons in wy_na_text; the two counts must add up to numberOfTests of the
 * file, and both must equal the numbers in wy_files, so a changed file or a changed reader
 * fails the test instead of skipping vectors.
 *
 * Signing follows doc/mldsa.md of Wycheproof: a test without "rnd" is signed with the
 * deterministic variant (under an RNG hook that fails, so no random byte can be used), a test
 * with "rnd" with the hedged functions and that value delivered through nc_randombytes(); the
 * signature must equal "sig" and is verified. "mu" is checked with compute_mu and signed again
 * through the external-mu functions; a test that has only "mu" (flag Internal) uses these alone.
 *
 * The two tests per sign_noseed file with the flag InvalidPrivateKey (s1 or s2 out of range)
 * expect signing to fail. Every signing function checks the range of s1 and s2 before it does
 * anything else (src/mldsa/nc_mldsa.c), so the test requires each of them to fail with a
 * zeroized output and without drawing random bytes, and pk_from_sk to reject the key too. */
#define WY_CTX_CAP 512 /* the files contain contexts of 256 bytes, which must be refused */
#define WY_SLACK 16    /* room for keys and signatures that are a byte too long */
typedef struct {
    size_t len;
    int have;
} wy_len;

typedef struct {
    /* group */
    wy_len seed_l, sk_l, pk_l;
    uint8_t seed[64], sk[MAX_SK + WY_SLACK], pk[MAX_PK + WY_SLACK];
    int key_state; /* 0 not derived yet, 1 usable (gpk / gsk hold the pair), -1 not usable */
    uint8_t gpk[MAX_PK], gsk[MAX_SK];
    /* test */
    long tcid;
    int valid; /* 1 valid, 0 invalid, -1 not given */
    long flags; /* bit mask, -1 not given */
    wy_len msg_l, ctx_l, mu_l, rnd_l, sig_l;
    uint8_t msg[MAX_MSG], ctx[WY_CTX_CAP], mu[NC_MLDSA_MUBYTES], rnd[NC_MLDSA_RNDBYTES], sig[MAX_SIG + WY_SLACK];
    /* work space */
    uint8_t out[MAX_SIG], mprime[MAX_MPRIME], zero_sig[MAX_SIG];
} wy_state;

static int wy_hex(uint8_t *out, size_t cap, wy_len *l, const char *s) {
    size_t n;
    if (l->have) return -1;
    n = unhex(out, cap, s);
    if (n == (size_t)-1) return -1;
    l->len = n;
    l->have = 1;
    return 0;
}

/* value of a "key = value" line if the line has this key, else NULL */
static const char *wy_value(const char *line, const char *key) {
    size_t n = strlen(key);
    return strncmp(line, key, n) == 0 && strncmp(line + n, " = ", 3) == 0 ? line + n + 3 : NULL;
}

/* decimal number of at most 6 digits, -1 if the text is anything else */
static long wy_num(const char *s) {
    long v = 0;
    size_t n = strlen(s);
    if (n == 0 || n > 6) return -1;
    for (size_t i = 0; i < n; i++) {
        if (s[i] < '0' || s[i] > '9') return -1;
        v = v * 10 + (s[i] - '0');
    }
    return v;
}

/* every flag of the nine files; a test with a flag that is not listed here fails */
static const char *const wy_flag_names[] = {
    "ValidSignature", "ManySteps", "BoundaryCondition", "Internal", "Randomized", "InvalidContext",
    "IncorrectPrivateKeyLength", "InvalidPrivateKey", "IncorrectPublicKeyLength",
    "IncorrectSignatureLength", "ModifiedSignature", "InvalidHintsEncoding", "InfinityNormViolation",
    "InvalidSignature", "ZeroPublicKey", "MissingReduction"};
#define WY_NFLAGS (sizeof wy_flag_names / sizeof wy_flag_names[0])
enum {
    WF_INTERNAL = 1 << 3, WF_RANDOMIZED = 1 << 4, WF_CONTEXT = 1 << 5, WF_SK_LEN = 1 << 6,
    WF_SK_INVALID = 1 << 7, WF_PK_LEN = 1 << 8, WF_SIG_LEN = 1 << 9
};

/* "A,B" -> bit mask, -1 for an unknown flag */
static long wy_flags(const char *s) {
    long mask = 0;
    while (*s != '\0') {
        size_t n = strcspn(s, ","), i;
        for (i = 0; i < WY_NFLAGS; i++)
            if (strlen(wy_flag_names[i]) == n && memcmp(wy_flag_names[i], s, n) == 0) break;
        if (i == WY_NFLAGS) return -1;
        mask |= 1L << i;
        s += n;
        if (*s == ',') {
            s++;
            if (*s == '\0') return -1;
        }
    }
    return mask;
}

enum { WK_SIGN_SEED, WK_SIGN_NOSEED, WK_VERIFY };
/* Why a test cannot be run through the C API. The functions take keys and the seed as
 * pointers to buffers of the fixed size of the parameter set; there is no length argument,
 * so a key or seed of another length cannot be expressed. (Signatures and context strings do
 * have a length argument: those tests are run.) The Python port takes bytes and runs all of
 * these tests, the Rust port all but the seeds, which are fixed-size arrays there too. */
enum { WN_SEED_LEN, WN_SK_LEN, WN_PK_LEN, WN_N };
static const char *const wy_na_text[WN_N] = {"seed of a wrong length", "secret key of a wrong length",
                                            "public key of a wrong length"};
/* How the tests that were run divide up; printed, and compared with wy_files. */
enum { WC_SIGN_MSG, WC_SIGN_MU, WC_SIGN_RND, WC_BAD_CTX, WC_BAD_SK, WC_VALID, WC_BAD_SIG, WC_BAD_SIGLEN, WC_N };
static const char *const wy_cat_text[WC_N] = {
    "signed msg", "signed mu only", "signed msg with rnd", "context too long", "secret key rejected",
    "valid", "invalid signature", "signature of a wrong length"};

typedef struct {
    const char *part, *type;
    int kind;
    struct {
        unsigned total, cat[WC_N], na[WN_N];
    } expect[3]; /* ML-DSA-44 / 65 / 87 */
} wy_file_t;
static const wy_file_t wy_files[] = {
    {"sign_seed", "MlDsaSign", WK_SIGN_SEED,
     {{86, {73, 8, 1, 1, 0, 0, 0, 0}, {3, 0, 0}},
      {105, {83, 17, 1, 1, 0, 0, 0, 0}, {3, 0, 0}},
      {96, {74, 17, 1, 1, 0, 0, 0, 0}, {3, 0, 0}}}},
    {"sign_noseed", "MlDsaSign", WK_SIGN_NOSEED,
     {{73, {60, 7, 1, 1, 2, 0, 0, 0}, {0, 2, 0}},
      {78, {62, 10, 1, 1, 2, 0, 0, 0}, {0, 2, 0}},
      {69, {53, 10, 1, 1, 2, 0, 0, 0}, {0, 2, 0}}}},
    {"verify", "MlDsaVerify", WK_VERIFY,
     {{180, {0, 0, 0, 5, 0, 77, 91, 3}, {0, 0, 4}},
      {210, {0, 0, 0, 5, 0, 79, 119, 3}, {0, 0, 4}},
      {241, {0, 0, 0, 5, 0, 71, 158, 3}, {0, 0, 4}}}},
};

static int wy_rng_calls;
static int wy_counting_rng(uint8_t *buf, size_t n) {
    wy_rng_calls++;
    memset(buf, 0, n);
    return NC_OK;
}

static int wy_fails; /* failures of the file being read */
#define WFAIL(what) (wy_fails++, printf("  %s tcId %ld: %s\n", file, s->tcid, what))
#define WREQ(cond, what) do { if (!(cond)) WFAIL(what); } while (0)

/* The key pair of the current group for the tests that sign: from the seed, or the given
 * secret key with the public key that pk_from_sk derives from it. 1 if usable. */
static int wy_group_key(const ps_t *p, int kind, wy_state *s, const char *file) {
    if (s->key_state != 0) return s->key_state == 1;
    s->key_state = -1;
    if (kind == WK_SIGN_SEED) {
        if (p->keypair_internal(s->gpk, s->gsk, s->seed) != 0) { WFAIL("keypair_internal failed"); return 0; }
        if (p->pk_from_sk(s->out, s->gsk) != 0 || memcmp(s->out, s->gpk, p->pklen) != 0) {
            WFAIL("pk_from_sk does not return the public key of the seed");
            return 0;
        }
    } else {
        memcpy(s->gsk, s->sk, p->sklen);
        if (p->pk_from_sk(s->gpk, s->gsk) != 0) { WFAIL("pk_from_sk rejected the secret key"); return 0; }
    }
    if (s->pk_l.len != p->pklen || memcmp(s->gpk, s->pk, p->pklen) != 0) {
        WFAIL("public key mismatch");
        return 0;
    }
    s->key_state = 1;
    return 1;
}

/* One test of a sign file whose group has a key of the right length. Returns the WC_* path. */
static int wy_sign(const ps_t *p, int kind, wy_state *s, const char *file) {
    size_t siglen = 1, mplen = 0;
    int r;
    if (kind == WK_SIGN_NOSEED && (s->flags & WF_SK_INVALID)) {
        /* s1 or s2 out of range: see the text above */
        WREQ(s->valid == 0 && s->sig_l.len == 0 && s->msg_l.have, "unexpected fields");
        memset(s->out, 0xAA, p->pklen);
        WREQ(p->pk_from_sk(s->out, s->sk) != 0, "pk_from_sk accepted an invalid secret key");
        WREQ(all_zero(s->out, p->pklen), "pk_from_sk left output after a failure");
        /* every signing function must refuse the key: error, siglen 0, zeroized output, and
         * no random byte drawn (the key is checked first; the hook counts the requests) */
        {
            static const uint8_t ph[32] = {0};
            uint8_t mu[NC_MLDSA_MUBYTES];
            memset(mu, 0x5A, sizeof mu);
            memset(fixed_rnd, 0, sizeof fixed_rnd);
            for (int f = 0; f < 9; f++) {
                siglen = 1;
                memset(s->out, 0xAA, p->siglen);
                wy_rng_calls = 0;
                nc_randombytes_set_hook(wy_counting_rng);
                switch (f) {
                case 0: r = p->sign(s->out, &siglen, s->msg, s->msg_l.len, s->sk); break;
                case 1: r = p->sign_ctx(s->out, &siglen, s->msg, s->msg_l.len, s->ctx, s->ctx_l.len, s->sk); break;
                case 2: r = p->sign_ctx_det(s->out, &siglen, s->msg, s->msg_l.len, s->ctx, s->ctx_l.len, s->sk); break;
                case 3: r = p->sign_internal(s->out, &siglen, s->msg, s->msg_l.len, fixed_rnd, s->sk); break;
                case 4: r = p->sign_extmu(s->out, &siglen, mu, s->sk); break;
                case 5: r = p->sign_extmu_det(s->out, &siglen, mu, s->sk); break;
                case 6: r = p->hash_sign(s->out, &siglen, ph, sizeof ph, NULL, 0, NC_MLDSA_PH_SHA2_256, s->sk); break;
                case 7: r = p->hash_sign_det(s->out, &siglen, ph, sizeof ph, NULL, 0, NC_MLDSA_PH_SHA2_256, s->sk); break;
                default: r = p->hash_sign(s->out, &siglen, ph, sizeof ph, s->ctx, s->ctx_l.len, NC_MLDSA_PH_SHAKE_128, s->sk); break;
                }
                nc_randombytes_set_hook(NULL);
                WREQ(r != 0 && siglen == 0 && all_zero(s->out, p->siglen),
                     "a signing function accepted a secret key with s1 or s2 out of range");
                WREQ(wy_rng_calls == 0, "a signing function drew random bytes before it refused the key");
            }
        }
        return WC_BAD_SK;
    }
    if (!wy_group_key(p, kind, s, file)) return s->msg_l.have ? WC_SIGN_MSG : WC_SIGN_MU;
    if (s->valid == 0) {
        /* the only invalid test of a group with a usable key: a context of 256 bytes */
        uint8_t mu[NC_MLDSA_MUBYTES];
        WREQ(s->flags == WF_CONTEXT && s->ctx_l.len > NC_MLDSA_CTX_MAXBYTES && s->msg_l.have &&
             s->sig_l.have && s->sig_l.len == 0 && !s->mu_l.have && !s->rnd_l.have, "unexpected fields");
        if (s->ctx_l.len <= NC_MLDSA_CTX_MAXBYTES) return WC_BAD_CTX;
        memset(s->out, 0xAA, p->siglen);
        nc_randombytes_set_hook(failing_rng);
        r = p->sign_ctx_det(s->out, &siglen, s->msg, s->msg_l.len, s->ctx, s->ctx_l.len, s->gsk);
        nc_randombytes_set_hook(NULL);
        WREQ(r != 0 && siglen == 0 && all_zero(s->out, p->siglen), "sign_ctx_deterministic accepted a long context");
        siglen = 1;
        memset(s->out, 0xAA, p->siglen);
        r = p->sign_ctx(s->out, &siglen, s->msg, s->msg_l.len, s->ctx, s->ctx_l.len, s->gsk);
        WREQ(r != 0 && siglen == 0 && all_zero(s->out, p->siglen), "sign_ctx accepted a long context");
        WREQ(p->compute_mu(mu, s->msg, s->msg_l.len, s->ctx, s->ctx_l.len, s->gpk) != 0,
             "compute_mu accepted a long context");
        WREQ(p->verify_ctx(s->zero_sig, p->siglen, s->msg, s->msg_l.len, s->ctx, s->ctx_l.len, s->gpk) != 0,
             "verify_ctx accepted a long context");
        return WC_BAD_CTX;
    }
    WREQ(s->mu_l.len == NC_MLDSA_MUBYTES && s->sig_l.len == p->siglen && (!s->rnd_l.have || s->rnd_l.len == NC_MLDSA_RNDBYTES) &&
         s->ctx_l.len <= NC_MLDSA_CTX_MAXBYTES && (s->msg_l.have || !s->ctx_l.have), "unexpected fields");
    WREQ(((s->flags & WF_INTERNAL) != 0) == (s->msg_l.have == 0) &&
         ((s->flags & WF_RANDOMIZED) != 0) == (s->rnd_l.have != 0), "flags do not match the fields");
    if (s->mu_l.len != NC_MLDSA_MUBYTES || s->sig_l.len != p->siglen || s->ctx_l.len > NC_MLDSA_CTX_MAXBYTES ||
        (s->rnd_l.have && s->rnd_l.len != NC_MLDSA_RNDBYTES))
        return s->msg_l.have ? WC_SIGN_MSG : WC_SIGN_MU;
    if (s->rnd_l.have) memcpy(fixed_rnd, s->rnd, sizeof fixed_rnd);
    else memset(fixed_rnd, 0, sizeof fixed_rnd);
    if (s->msg_l.have) {
        uint8_t mu[NC_MLDSA_MUBYTES];
        /* M' = 0x00 || ctxlen || ctx || M */
        s->mprime[0] = 0;
        s->mprime[1] = (uint8_t)s->ctx_l.len;
        memcpy(s->mprime + 2, s->ctx, s->ctx_l.len);
        memcpy(s->mprime + 2 + s->ctx_l.len, s->msg, s->msg_l.len);
        mplen = 2 + s->ctx_l.len + s->msg_l.len;
        if (s->rnd_l.have) {
            nc_randombytes_set_hook(fixed_rng);
            r = p->sign_ctx(s->out, &siglen, s->msg, s->msg_l.len, s->ctx, s->ctx_l.len, s->gsk);
        } else {
            nc_randombytes_set_hook(failing_rng);
            r = p->sign_ctx_det(s->out, &siglen, s->msg, s->msg_l.len, s->ctx, s->ctx_l.len, s->gsk);
        }
        nc_randombytes_set_hook(NULL);
        WREQ(r == 0 && siglen == p->siglen && memcmp(s->out, s->sig, p->siglen) == 0, "signature mismatch");
        r = p->sign_internal(s->out, &siglen, s->mprime, mplen, fixed_rnd, s->gsk);
        WREQ(r == 0 && siglen == p->siglen && memcmp(s->out, s->sig, p->siglen) == 0,
             "signature mismatch (sign_internal)");
        WREQ(p->verify_ctx(s->sig, s->sig_l.len, s->msg, s->msg_l.len, s->ctx, s->ctx_l.len, s->gpk) == 0,
             "verify_ctx rejected the signature");
        WREQ(p->verify_internal(s->sig, s->sig_l.len, s->mprime, mplen, s->gpk) == 0,
             "verify_internal rejected the signature");
        if (s->ctx_l.len == 0)
            WREQ(p->verify(s->sig, s->sig_l.len, s->msg, s->msg_l.len, s->gpk) == 0, "verify rejected the signature");
        WREQ(p->compute_mu(mu, s->msg, s->msg_l.len, s->ctx, s->ctx_l.len, s->gpk) == 0 &&
             memcmp(mu, s->mu, sizeof mu) == 0, "mu mismatch");
    }
    /* external mu */
    if (s->rnd_l.have) {
        nc_randombytes_set_hook(fixed_rng);
        r = p->sign_extmu(s->out, &siglen, s->mu, s->gsk);
    } else {
        nc_randombytes_set_hook(failing_rng);
        r = p->sign_extmu_det(s->out, &siglen, s->mu, s->gsk);
    }
    nc_randombytes_set_hook(NULL);
    WREQ(r == 0 && siglen == p->siglen && memcmp(s->out, s->sig, p->siglen) == 0, "signature mismatch (external mu)");
    WREQ(p->verify_extmu(s->sig, s->sig_l.len, s->mu, s->gpk) == 0, "verify_extmu rejected the signature");
    return !s->msg_l.have ? WC_SIGN_MU : s->rnd_l.have ? WC_SIGN_RND : WC_SIGN_MSG;
}

/* One test of a verify file whose public key has the right length. Returns the WC_* path. */
static int wy_verify(const ps_t *p, wy_state *s, const char *file) {
    int r, r0;
    WREQ(s->msg_l.have && s->sig_l.have && !s->mu_l.have && !s->rnd_l.have, "unexpected fields");
    r = p->verify_ctx(s->sig, s->sig_l.len, s->msg, s->msg_l.len, s->ctx, s->ctx_l.len, s->pk);
    r0 = p->verify(s->sig, s->sig_l.len, s->msg, s->msg_l.len, s->pk);
    if (s->valid == 1) {
        WREQ(r == 0, "a valid signature was rejected");
        WREQ((r0 == 0) == (s->ctx_l.len == 0), "verify (empty context) disagrees with verify_ctx");
        return WC_VALID;
    }
    WREQ(r != 0, "an invalid signature was accepted");
    if (s->ctx_l.len == 0) WREQ(r0 != 0, "an invalid signature was accepted by verify");
    if (s->ctx_l.len > NC_MLDSA_CTX_MAXBYTES) {
        WREQ(s->flags == WF_CONTEXT, "unexpected flags");
        return WC_BAD_CTX;
    }
    if (s->sig_l.len != p->siglen) {
        WREQ(s->flags == WF_SIG_LEN, "unexpected flags");
        return WC_BAD_SIGLEN;
    }
    return WC_BAD_SIG;
}

/* Runs one file; returns the number of failures. */
static int wycheproof_file(const ps_t *p, size_t pi, const wy_file_t *wf, wy_state *s, char *line,
                           unsigned *run_total, unsigned *na_total) {
    static uint8_t seen[1024]; /* test ids of one file */
    char file[80];
    unsigned number_of_tests = 0, groups_declared = 0, groups = 0, tests_declared = 0, records = 0;
    unsigned run = 0, cat[WC_N] = {0}, na[WN_N] = {0}, na_sum = 0, lineno = 0;
    int in_test = 0, group_type_ok = 0, have_algorithm = 0, k, first = 1;
    const char *v;
    FILE *f;

    wy_fails = 0;
    snprintf(file, sizeof file, "wycheproof_mldsa_%s_%s_test.txt", p->id, wf->part);
    f = fopen(file, "r");
    if (f == NULL) { printf("Wycheproof %s: cannot open\n", file); return 1; }
    memset(seen, 0, sizeof seen);
    memset(s, 0, sizeof *s);
    s->tcid = -1;
#define WSTOP(what) { wy_fails++; printf("  %s line %u: %s\n", file, lineno, what); break; }
    while (fgets(line, (int)LINECAP, f) != NULL) {
        size_t len = strlen(line);
        lineno++;
        if (len > 0 && line[len - 1] == '\n') line[--len] = '\0';
        else if (!feof(f)) WSTOP("line too long")
        if (len == 0 || line[0] == '#') continue;
        if (strcmp(line, "end") == 0) {
            int wrong_len = -1;
            if (!in_test || !group_type_ok || s->valid < 0 || s->flags < 0) WSTOP("incomplete test or group")
            if (wf->kind == WK_SIGN_SEED && s->seed_l.len != NC_MLDSA_SEEDBYTES) wrong_len = WN_SEED_LEN;
            if (wf->kind == WK_SIGN_NOSEED && s->sk_l.len != p->sklen) wrong_len = WN_SK_LEN;
            if (wf->kind == WK_VERIFY && s->pk_l.len != p->pklen) wrong_len = WN_PK_LEN;
            if (wrong_len >= 0) {
                /* not applicable; it must be one of the tests that the file marks as such */
                WREQ(s->valid == 0 && s->flags == (wrong_len == WN_PK_LEN ? WF_PK_LEN : WF_SK_LEN),
                     "a key of a wrong length in a test that is not marked so");
                na[wrong_len]++;
                na_sum++;
            } else {
                cat[wf->kind == WK_VERIFY ? wy_verify(p, s, file) : wy_sign(p, wf->kind, s, file)]++;
                run++;
            }
            records++;
            in_test = 0;
        } else if ((v = wy_value(line, "tcId")) != NULL) {
            long id = wy_num(v);
            if (in_test || groups == 0 || id < 0 || id >= (long)sizeof seen || seen[id])
                WSTOP("unexpected, repeated or too large tcId")
            s->tcid = id;
            s->valid = -1;
            s->flags = -1;
            memset(&s->msg_l, 0, sizeof s->msg_l); memset(&s->ctx_l, 0, sizeof s->ctx_l);
            memset(&s->mu_l, 0, sizeof s->mu_l); memset(&s->rnd_l, 0, sizeof s->rnd_l);
            memset(&s->sig_l, 0, sizeof s->sig_l);
            seen[id] = 1;
            in_test = 1;
        } else if (in_test) {
            int bad;
            if (wy_value(line, "comment") != NULL) bad = 0;
            else if ((v = wy_value(line, "flags")) != NULL) bad = s->flags >= 0 || (s->flags = wy_flags(v)) < 0;
            else if ((v = wy_value(line, "result")) != NULL)
                bad = s->valid >= 0 || (s->valid = strcmp(v, "valid") == 0 ? 1 : strcmp(v, "invalid") == 0 ? 0 : -1) < 0;
            else if ((v = wy_value(line, "msg")) != NULL) bad = wy_hex(s->msg, sizeof s->msg, &s->msg_l, v);
            else if ((v = wy_value(line, "ctx")) != NULL) bad = wy_hex(s->ctx, sizeof s->ctx, &s->ctx_l, v);
            else if ((v = wy_value(line, "mu")) != NULL) bad = wy_hex(s->mu, sizeof s->mu, &s->mu_l, v);
            else if ((v = wy_value(line, "rnd")) != NULL) bad = wy_hex(s->rnd, sizeof s->rnd, &s->rnd_l, v);
            else if ((v = wy_value(line, "sig")) != NULL) bad = wy_hex(s->sig, sizeof s->sig, &s->sig_l, v);
            else bad = 1;
            if (bad) WSTOP("malformed or unknown test field")
        } else if ((v = wy_value(line, "group")) != NULL) {
            if (wy_num(v) != (long)groups + 1) WSTOP("group number")
            groups++;
            group_type_ok = 0;
            s->key_state = 0;
            memset(&s->seed_l, 0, sizeof s->seed_l); memset(&s->sk_l, 0, sizeof s->sk_l);
            memset(&s->pk_l, 0, sizeof s->pk_l);
        } else if (groups > 0) {
            int bad = 0;
            if ((v = wy_value(line, "type")) != NULL) group_type_ok = strcmp(v, wf->type) == 0;
            else if ((v = wy_value(line, "tests")) != NULL && wy_num(v) > 0) tests_declared += (unsigned)wy_num(v);
            else if ((v = wy_value(line, "privateSeed")) != NULL)
                bad = wf->kind != WK_SIGN_SEED || wy_hex(s->seed, sizeof s->seed, &s->seed_l, v);
            else if ((v = wy_value(line, "privateKey")) != NULL)
                bad = wf->kind != WK_SIGN_NOSEED || wy_hex(s->sk, sizeof s->sk, &s->sk_l, v);
            else if ((v = wy_value(line, "publicKey")) != NULL) bad = wy_hex(s->pk, sizeof s->pk, &s->pk_l, v);
            else bad = wy_value(line, "source") == NULL;
            if (bad) WSTOP("malformed or unknown group field")
        } else if ((v = wy_value(line, "algorithm")) != NULL) {
            have_algorithm = strcmp(v, p->name) == 0;
        } else if ((v = wy_value(line, "numberOfTests")) != NULL && wy_num(v) > 0) {
            number_of_tests = (unsigned)wy_num(v);
        } else if ((v = wy_value(line, "groups")) != NULL && wy_num(v) > 0) {
            groups_declared = (unsigned)wy_num(v);
        } else if (wy_value(line, "schema") == NULL && wy_value(line, "note") == NULL) {
            WSTOP("unknown line")
        }
    }
#undef WSTOP
    if (ferror(f) || !feof(f) || in_test) { wy_fails++; printf("  %s: not read to the end\n", file); }
    fclose(f);
    if (!have_algorithm || groups != groups_declared || records != tests_declared) {
        wy_fails++;
        printf("  %s: header, group count or test count per group\n", file);
    }
    /* the accounting: run + not applicable = tests in the file = the number expected here */
    if (records != number_of_tests || run + na_sum != number_of_tests || number_of_tests != wf->expect[pi].total) {
        wy_fails++;
        printf("  %s: %u tests in the file, %u run + %u not applicable, numberOfTests %u, expected %u\n", file,
               records, run, na_sum, number_of_tests, wf->expect[pi].total);
    }
    for (k = 0; k < WC_N; k++)
        if (cat[k] != wf->expect[pi].cat[k]) {
            wy_fails++;
            printf("  %s: %u tests '%s', expected %u\n", file, cat[k], wy_cat_text[k], wf->expect[pi].cat[k]);
        }
    for (k = 0; k < WN_N; k++)
        if (na[k] != wf->expect[pi].na[k]) {
            wy_fails++;
            printf("  %s: %u tests not applicable (%s), expected %u\n", file, na[k], wy_na_text[k],
                   wf->expect[pi].na[k]);
        }
    printf("Wycheproof %s: %u tests, %u run (", file, records, run);
    for (k = 0; k < WC_N; k++)
        if (cat[k] > 0) {
            printf("%s%u %s", first ? "" : ", ", cat[k], wy_cat_text[k]);
            first = 0;
        }
    printf("), %u not applicable", na_sum);
    for (k = 0; k < WN_N; k++)
        if (na[k] > 0) printf(" (%s)", wy_na_text[k]);
    printf(": %s\n", wy_fails ? "FAIL" : "ok");
    *run_total += run;
    *na_total += na_sum;
    return wy_fails;
}

static int wycheproof(void) {
    wy_state *s = malloc(sizeof *s);
    char *line = malloc(LINECAP);
    unsigned run = 0, na = 0;
    int fails = 0;
    if (s == NULL || line == NULL) {
        free(s); free(line);
        printf("Wycheproof: out of memory\n");
        return 1;
    }
    for (size_t i = 0; i < NSETS; i++)
        for (size_t j = 0; j < sizeof wy_files / sizeof wy_files[0]; j++)
            fails += wycheproof_file(&sets[i], i, &wy_files[j], s, line, &run, &na);
    free(s); free(line);
    printf("Wycheproof: %u tests run, %u not applicable to the C API, %u in the 9 files\n", run, na, run + na);
    if (run != 1111 || na != 27) { printf("expected 1111 Wycheproof tests run and 27 not applicable\n"); fails++; }
    return fails;
}

/* Everything above, on whichever build the CPU feature mask currently selects. */
static int suite(void) {
    int fails = 0, nvec = 0;
    ph_seen = 0;
    for (size_t i = 0; i < NSETS; i++) fails += roundtrip(&sets[i]);
    for (size_t i = 0; i < NSETS; i++) fails += roundtrip_ext(&sets[i]);
    fails += acvp_file("mldsa_keygen.txt", OP_KEYGEN, &nvec);
    fails += acvp_file("mldsa_siggen.txt", OP_SIGGEN, &nvec);
    fails += acvp_file("mldsa_sigver.txt", OP_SIGVER, &nvec);
    fails += acvp_file("mldsa_siggen_ext.txt", OP_SIGGEN, &nvec);
    fails += acvp_file("mldsa_sigver_ext.txt", OP_SIGVER, &nvec);
    if (ph_seen != (1u << NPH) - 1) {
        printf("HashML-DSA: not every pre-hash function occurred in a sigGen vector (mask %03x)\n", ph_seen);
        fails++;
    }
    if (nvec != 84 + 66 + 78) { printf("unexpected number of ACVP vectors\n"); fails++; }
    printf("%d ACVP vectors\n", nvec);
    fails += wycheproof();
    return fails;
}

/* ---------- the two builds: same inputs, same outputs ---------- */

/* Deterministic test data (not a cryptographic generator; only the inputs of the comparison). */
static uint64_t dt_state = 0x243f6a8885a308d3ULL;
static void dt_fill(uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; i++) {
        dt_state ^= dt_state << 13; dt_state ^= dt_state >> 7; dt_state ^= dt_state << 17;
        p[i] = (uint8_t)(dt_state >> 32);
    }
}

/* Select a build: 1 = native (the automatic selection, test mask removed), 0 = portable (the
 * native build's features masked). Returns 0 if the selection is not the one asked for. */
static int use_build(int native) {
    nc_cpu_internal_set_mask(native ? 0 : nc_mldsa_internal_native_need());
    return nc_mldsa_internal_native_selected() == native;
}

/* Message lengths around the SHAKE256 rate (136 bytes) and its multiples, empty, and long. */
static const size_t diff_mlen[] = {0, 1, 135, 136, 137, 271, 272, 273, 1000, 4096};
#define DIFF_ROUNDS (sizeof diff_mlen / sizeof diff_mlen[0])

/* For each parameter set and DIFF_ROUNDS random inputs: key generation from a seed, every signing
 * function (deterministic, hedged with a fixed rnd, HashML-DSA, external mu, internal on M'),
 * pk_from_sk, and verification of the signatures of each build by the other build, of a
 * modified signature and with a modified public key. Every output of the native build must
 * equal the one of the portable build byte for byte, and both must accept / reject alike. */
static int differential(const ps_t *p) {
    enum { B = 2 };
    uint8_t *pk[B], *sk[B], *sig[B][5], *pk2[B];
    uint8_t xi[NC_MLDSA_SEEDBYTES], ctx[NC_MLDSA_CTX_MAXBYTES], ph[64], mu[NC_MLDSA_MUBYTES];
    uint8_t *msg = malloc(4096 + 2 + NC_MLDSA_CTX_MAXBYTES);
    int fails = 0, oom = (msg == NULL);
    for (int b = 0; b < B; b++) {
        pk[b] = malloc(p->pklen); sk[b] = malloc(p->sklen); pk2[b] = malloc(p->pklen);
        oom |= !pk[b] || !sk[b] || !pk2[b];
        for (int s = 0; s < 5; s++) { sig[b][s] = malloc(p->siglen); oom |= !sig[b][s]; }
    }
    if (oom) { fails++; printf("%s differential: out of memory\n", p->name); goto out; }
    for (size_t r = 0; r < DIFF_ROUNDS && !fails; r++) {
        size_t mlen = diff_mlen[r], ctxlen = (r * 37) % (NC_MLDSA_CTX_MAXBYTES + 1), l = 0;
        int hi = (int)(r % NPH), acc[B][6];
        dt_fill(xi, sizeof xi); dt_fill(msg, mlen); dt_fill(ctx, ctxlen); dt_fill(ph, sizeof ph);
        dt_fill(fixed_rnd, sizeof fixed_rnd);
        for (int b = 0; b < B; b++) {
            if (!use_build(b)) { fails++; printf("%s differential: build %d not selectable\n", p->name, b); break; }
            int e = 0;
            e |= p->keypair_internal(pk[b], sk[b], xi);
            e |= p->sign_ctx_det(sig[b][0], &l, msg, mlen, ctx, ctxlen, sk[b]);
            nc_randombytes_set_hook(fixed_rng);
            e |= p->sign_ctx(sig[b][1], &l, msg, mlen, ctx, ctxlen, sk[b]);
            e |= p->hash_sign(sig[b][2], &l, ph, ph_tab[hi].len, ctx, ctxlen, ph_tab[hi].id, sk[b]);
            nc_randombytes_set_hook(NULL);
            e |= p->compute_mu(mu, msg, mlen, ctx, ctxlen, pk[b]);
            e |= p->sign_extmu_det(sig[b][3], &l, mu, sk[b]);
            e |= p->sign_internal(sig[b][4], &l, msg, mlen, fixed_rnd, sk[b]);
            e |= p->pk_from_sk(pk2[b], sk[b]);
            if (e) { fails++; printf("%s differential round %zu: an operation failed on build %d\n", p->name, r, b); }
        }
        if (fails) break;
        if (memcmp(pk[0], pk[1], p->pklen) || memcmp(sk[0], sk[1], p->sklen) || memcmp(pk2[0], pk2[1], p->pklen) ||
            memcmp(pk[0], pk2[0], p->pklen))
            { fails++; printf("%s differential round %zu: keys differ\n", p->name, r); }
        for (int s = 0; s < 5; s++)
            if (memcmp(sig[0][s], sig[1][s], p->siglen))
                { fails++; printf("%s differential round %zu: signature %d differs\n", p->name, r, s); }
        /* each build verifies the other build's signatures, a modified one and a modified key */
        for (int b = 0; b < B; b++) {
            const uint8_t *other = sig[1 - b][0];
            use_build(b);
            acc[b][0] = p->verify_ctx(other, p->siglen, msg, mlen, ctx, ctxlen, pk[1 - b]) == 0;
            acc[b][1] = p->hash_verify(sig[1 - b][2], p->siglen, ph, ph_tab[hi].len, ctx, ctxlen, ph_tab[hi].id, pk[1 - b]) == 0;
            acc[b][2] = p->verify_extmu(sig[1 - b][3], p->siglen, mu, pk[1 - b]) == 0;
            acc[b][3] = p->verify_internal(sig[1 - b][4], p->siglen, msg, mlen, pk[1 - b]) == 0;
            sig[1 - b][1][(r * 131) % p->siglen] ^= 0x01;
            acc[b][4] = p->verify_ctx(sig[1 - b][1], p->siglen, msg, mlen, ctx, ctxlen, pk[1 - b]) == 0;
            sig[1 - b][1][(r * 131) % p->siglen] ^= 0x01;
            pk[1 - b][p->pklen - 1 - r] ^= 0x40;
            acc[b][5] = p->verify_ctx(sig[1 - b][1], p->siglen, msg, mlen, ctx, ctxlen, pk[1 - b]) == 0;
            pk[1 - b][p->pklen - 1 - r] ^= 0x40;
            if (!acc[b][0] || !acc[b][1] || !acc[b][2] || !acc[b][3] || acc[b][4] || acc[b][5])
                { fails++; printf("%s differential round %zu: verification on build %d wrong\n", p->name, r, b); }
        }
    }
out:
    nc_cpu_internal_set_mask(0);
    for (int b = 0; b < B; b++) {
        free(pk[b]); free(sk[b]); free(pk2[b]);
        for (int s = 0; s < 5; s++) free(sig[b][s]);
    }
    free(msg);
    printf("%s differential native vs portable (%u inputs, 5 signing functions, keys, cross-verify): %s\n",
           p->name, (unsigned)DIFF_ROUNDS, fails ? "FAIL" : "ok");
    return fails;
}

int main(int argc, char **argv) {
    int fails = 0, cpu_env = argc > 1 && !strcmp(argv[1], "cpu-env");
    char cpu[256];
    if (cpu_env) {                  /* before the first call into the library */
#if defined(_WIN32)
        if (SetEnvironmentVariableA("NC_CPU_DISABLE", "avx2,asimd") == 0) { printf("cannot set NC_CPU_DISABLE\n"); return 1; }
#else
        if (setenv("NC_CPU_DISABLE", "avx2,asimd", 1) != 0) { printf("cannot set NC_CPU_DISABLE\n"); return 1; }
#endif
    }
    hex_tab_init();
    nc_cpu_features(cpu, sizeof cpu);
    printf("cpu features in use: %s\n", cpu[0] ? cpu : "(none)");
    printf("native build: %s; automatic selection: %s\n",
           nc_mldsa_internal_native_built() ? "present" : "not present", nc_mldsa_internal_backend_name());
#if defined(NC_MLDSA_TEST_EXPECT_NATIVE) && \
    ((defined(__x86_64__) && !defined(__ILP32__)) || (defined(__aarch64__) && defined(__AARCH64EL__)))
    /* NC_MLDSA_NATIVE is ON and the compiler is GCC or clang: on these two architectures the
     * native build must be in the library (a build-system error would otherwise pass unseen). */
    if (!nc_mldsa_internal_native_built()) { printf("FAIL: the native build is missing\n"); fails++; }
#endif
    if (cpu_env) {
        if (nc_cpu_internal_env_mode() == 1 && nc_mldsa_internal_native_selected()) {
            printf("FAIL: NC_CPU_DISABLE=avx2,asimd, but the native build is selected\n");
            fails++;
        }
        fails += suite();
    } else if (nc_mldsa_internal_native_selected()) {
        uint32_t need = nc_mldsa_internal_native_need();
        printf("==== run 1: automatic selection (%s)\n", nc_mldsa_internal_backend_name());
        fails += suite();
        if (nc_cpu_internal_set_mask(need) != 0) { printf("FAIL: a CPU test mask was already set\n"); fails++; }
        printf("==== run 2: native features masked (%s)\n", nc_mldsa_internal_backend_name());
        if (nc_mldsa_internal_native_selected()) { printf("FAIL: masking did not select the portable build\n"); fails++; }
        else fails += suite();
        nc_cpu_internal_set_mask(0);
        printf("==== differential test\n");
        for (size_t i = 0; i < NSETS; i++) fails += differential(&sets[i]);
        if (!nc_mldsa_internal_native_selected()) { printf("FAIL: the native build is not selected after the mask was removed\n"); fails++; }
    } else {
        printf("==== one run: %s (the native build is %s)\n", nc_mldsa_internal_backend_name(),
               nc_mldsa_internal_native_built() ? "not usable on this CPU or masked" : "not in this library");
        fails += suite();
    }
    printf(fails ? "FAILED\n" : "ALL OK\n");
    return fails ? 1 : 0;
}
