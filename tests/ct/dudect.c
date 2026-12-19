/* Statistical constant-time test of the *native* build ("dudect", Reparaz/Balasch/Verbauwhede,
 * DATE 2017). Complements tests/ct/ct_check.c (Valgrind, Linux): this one measures the actual
 * binary produced by the production compiler (e.g. MinGW-w64 gcc on Windows).
 *
 * For each target, operations are timed (rdtsc) with either
 *   class 0: one fixed secret (key / secret key)            or
 *   class 1: a fresh random secret drawn from a pool,
 * classes interleaved at random. Welch's t-test compares the two timing distributions, on the raw
 * data and after cropping at several upper percentiles (removes interrupt/scheduler outliers).
 *   max|t| < 4.5   no evidence of a leak at this sample size
 *   max|t| > 10    strong evidence of a secret-dependent timing difference
 * Statistical tests cannot prove absence of leaks; run on a quiet machine with many samples.
 *
 * Usage: ct_dudect [target|all|list] [quick|normal|thorough|extreme]
 *        sample levels: 5000 / 20000 / 100000 / 1000000 (default: normal)
 */
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(_MSC_VER)
#include <intrin.h>
#else
#include <x86intrin.h>
#endif
#include "nc_common.h"
#include "nc_mlkem.h"
#include "nc_mldsa.h"
#include "nc_slhdsa.h"
#include "nc_ascon.h"
#include "nc_hqc.h"
#include "nc_faest.h"
#include "nc_mayo.h"
#include "nc_uov.h"
#include "nc_qruov.h"
#include "nc_snova.h"
#include "nc_mqom.h"
#include "nc_sdith.h"
#include "nc_sqisign.h"
#include "nc_rijndael256.h"
#include "nc_accordion.h"
#include "nc_wgcm.h"

#define POOL 16 /* random secrets for class 1 */

/* ------------------------------------------------------------------ statistics */
#define NCROP 6
static const double CROP_PCT[NCROP] = {1.0, 0.99, 0.95, 0.90, 0.75, 0.50};
typedef struct { double n[2], mean[2], m2[2]; } welch_t;
static void welch_push(welch_t *w, int c, double x) {
    w->n[c] += 1.0;
    double d = x - w->mean[c];
    w->mean[c] += d / w->n[c];
    w->m2[c] += d * (x - w->mean[c]);
}
static double welch_value(const welch_t *w) {
    if (w->n[0] < 2 || w->n[1] < 2) return 0.0;
    double v0 = w->m2[0] / (w->n[0] - 1), v1 = w->m2[1] / (w->n[1] - 1);
    double den = sqrt(v0 / w->n[0] + v1 / w->n[1]);
    return den > 0 ? (w->mean[0] - w->mean[1]) / den : 0.0;
}
static int cmp_u64(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

/* ------------------------------------------------------------------ helpers */
static uint64_t xs = 0x9e3779b97f4a7c15ULL;
static uint64_t rnd64(void) { xs ^= xs << 13; xs ^= xs >> 7; xs ^= xs << 17; return xs; }
static void rnd_fill(uint8_t *b, size_t n) { for (size_t i = 0; i < n; i++) b[i] = (uint8_t)rnd64(); }
/* Deterministic RNG for the library during measurement: identical cost in both classes. */
static int det_rng(uint8_t *b, size_t n) { rnd_fill(b, n); return NC_OK; }

static inline uint64_t cycles(void) {
    unsigned aux;
    _mm_lfence();
    uint64_t t = __rdtscp(&aux);
    _mm_lfence();
    return t;
}

/* A target prepares POOL+1 secrets (index 0 = the fixed one). Before every measurement, prep(i)
 * copies secret i into ONE fixed working buffer (outside the timed region); op() then works only
 * on that buffer. Both classes therefore touch identical addresses with an identically warm cache,
 * and only the secret's VALUE differs. (Without this, class 0 reuses one cache-hot key while class 1
 * cycles through 16 keys, and cache misses on different addresses show up as a false "leak".) */
typedef struct {
    const char *name;
    int (*setup)(void);
    void (*prep)(int i);
    void (*op)(void);
    int slow; /* divide default sample count */
} target_t;

static const uint8_t MSG[32] = "dudect fixed public message....";

/* ---- symmetric targets: secret = key (and plaintext) ---- */
static uint8_t skey[POOL + 1][32], spt[POOL + 1][128], sout[160], stag[32];
static uint8_t wkey[32], wpt[128]; /* working copies used by the timed operation */
static int sym_setup(void) {
    for (int i = 0; i <= POOL; i++) { rnd_fill(skey[i], 32); rnd_fill(spt[i], 128); }
    return 0;
}
static void prep_sym(int i) { memcpy(wkey, skey[i], sizeof wkey); memcpy(wpt, spt[i], sizeof wpt); }
static void op_r256(void) {
    nc_rijndael256_ctx c;
    nc_rijndael256_init(&c, wkey, 32);
    nc_rijndael256_encrypt_block(&c, sout, wpt);
    nc_rijndael256_clear(&c);
}
static void op_hctr2(void) { nc_accordion_hctr2_aes256_encrypt(wkey, MSG, 16, wpt, sout, 100); }
static void op_wgcm(void) {
    static const uint8_t n[24] = {1};
    nc_wgcm_encrypt(wkey, 32, n, 24, MSG, 16, wpt, 100, sout, stag, 32);
}
static void op_ascon(void) {
    static const uint8_t n[16] = {2};
    size_t cl;
    nc_ascon_aead128_encrypt(sout, &cl, wpt, 100, MSG, 16, n, wkey);
}

/* ---- AEAD decryption: secret = key. Every key i has its own valid ciphertext and tag (made in
 * setup from the same plaintext), copied to the working buffers by prep(); the timed operation is
 * a successful decryption. wGCM: tag check before the keystream; Ascon: the _ex entry point with
 * nonce masking (32-byte key) and an 8-byte tag. Ciphertext and tag are public values that vary
 * with the key, so a public-data effect would show up here as well (none is expected: both
 * decryptions are straight-line code). */
static uint8_t dkey[POOL + 1][32], dct[POOL + 1][100 + 32], dtag[POOL + 1][32];
static uint8_t wdkey[32], wdct[100 + 32], wdtag[32], dout[128];
static const uint8_t DNONCE[24] = {3};
static int dec_setup_wgcm(void) {
    uint8_t pt[100];
    rnd_fill(pt, sizeof pt);
    for (int i = 0; i <= POOL; i++) {
        rnd_fill(dkey[i], 32);
        if (nc_wgcm_encrypt(dkey[i], 32, DNONCE, 24, MSG, 16, pt, 100, dct[i], dtag[i], 32)) return -1;
    }
    return 0;
}
static int dec_setup_ascon_ex(void) {
    uint8_t pt[100];
    size_t cl;
    rnd_fill(pt, sizeof pt);
    for (int i = 0; i <= POOL; i++) {
        rnd_fill(dkey[i], 32);
        if (nc_ascon_aead128_encrypt_ex(dct[i], &cl, pt, 100, MSG, 16, DNONCE, dkey[i], 32, 8)) return -1;
    }
    return 0;
}
static void prep_dec(int i) {
    memcpy(wdkey, dkey[i], sizeof wdkey); memcpy(wdct, dct[i], sizeof wdct); memcpy(wdtag, dtag[i], sizeof wdtag);
}
static void op_wgcm_dec(void) { nc_wgcm_decrypt(wdkey, 32, DNONCE, 24, MSG, 16, wdct, 100, dout, wdtag, 32); }
static void op_ascon_ex_dec(void) {
    size_t ml;
    nc_ascon_aead128_decrypt_ex(dout, &ml, wdct, 108, MSG, 16, DNONCE, wdkey, 32, 8);
}
static void op_ascon_ex_enc(void) {
    size_t cl;
    nc_ascon_aead128_encrypt_ex(sout, &cl, wpt, 100, MSG, 16, DNONCE, wkey, 32, 8);
}

/* ---- signature targets: secret = secret key, timed operation = sign ---- */
typedef int (*kp_fn)(uint8_t *, uint8_t *);
typedef int (*sg_fn)(uint8_t *, size_t *, const uint8_t *, size_t, const uint8_t *);
static uint8_t *sig_sk[POOL + 1], *sig_pk, *sig_buf, *sig_wsk;
static size_t sig_skb;
static sg_fn cur_sign;
static int sig_setup_generic(kp_fn kp, sg_fn sg, size_t pkb, size_t skb, size_t sigb) {
    cur_sign = sg;
    sig_skb = skb;
    free(sig_wsk);
    sig_wsk = malloc(skb);
    if (!sig_wsk) return -1;
    free(sig_pk); free(sig_buf);
    sig_pk = malloc(pkb); sig_buf = malloc(sigb);
    if (!sig_pk || !sig_buf) return -1;
    for (int i = 0; i <= POOL; i++) {
        free(sig_sk[i]);
        sig_sk[i] = malloc(skb);
        if (!sig_sk[i] || kp(sig_pk, sig_sk[i]) != 0) return -1;
    }
    return 0;
}
static void prep_sign(int i) { memcpy(sig_wsk, sig_sk[i], sig_skb); }
static void op_sign(void) { size_t l; cur_sign(sig_buf, &l, MSG, sizeof MSG, sig_wsk); }

#define SIG_TARGET(nm, pfx, PFX, slowness)                                                         \
    static int setup_##pfx(void) {                                                                 \
        return sig_setup_generic(pfx##_keypair, pfx##_sign, PFX##_PUBLICKEYBYTES,                  \
                                 PFX##_SECRETKEYBYTES, PFX##_BYTES);                               \
    }
SIG_TARGET("mldsa_65", nc_mldsa_65, NC_MLDSA_65, 1)
SIG_TARGET("slhdsa_sha2_128f", nc_slhdsa_sha2_128f, NC_SLHDSA_SHA2_128F, 1)
SIG_TARGET("mayo_1", nc_mayo_mayo_1, NC_MAYO_MAYO_1, 1)
SIG_TARGET("snova_i_k", nc_snova_i_k, NC_SNOVA_I_K, 1)
SIG_TARGET("uov_ip", nc_uov_ip, NC_UOV_IP, 1)
SIG_TARGET("qruov", nc_qruov_1q127l3_aes, NC_QRUOV_1Q127L3_AES, 1)
SIG_TARGET("faest_128f", nc_faest_128f, NC_FAEST_128F, 1)
SIG_TARGET("mqom", nc_mqom_cat1_gf16_fast_ct, NC_MQOM_CAT1_GF16_FAST_CT, 1)
SIG_TARGET("sdith", nc_sdith_cat1_fast, NC_SDITH_CAT1_FAST, 1)
SIG_TARGET("sqisign", nc_sqisign_lvl1, NC_SQISIGN_LVL1, 1)
SIG_TARGET("qruov_q7", nc_qruov_1q7l10_aes, NC_QRUOV_1Q7L10_AES, 1)

/* ML-DSA-65 signing entry points added later (HashML-DSA with a caller-supplied digest, external
 * mu, deterministic with context). Same key pool as mldsa_65_sign. */
static void op_mldsa_hsign(void) {
    size_t l;
    nc_mldsa_65_hash_sign_digest(sig_buf, &l, MSG, 32, MSG, 4, NC_MLDSA_PH_SHA2_256, sig_wsk);
}
static void op_mldsa_extmu(void) {
    static const uint8_t mu[NC_MLDSA_MUBYTES] = {7};
    size_t l;
    nc_mldsa_65_sign_extmu(sig_buf, &l, mu, sig_wsk);
}
/* Deterministic signing: the number of rejection rounds is a fixed function of (key, message).
 * A fresh public message per call (counter) makes both classes sample that distribution; with one
 * fixed message class 0 would repeat a single signature and the test would report the (public,
 * accepted by FIPS 204) round count of that one signature as a difference. */
static uint64_t mldsa_det_ctr;
static void op_mldsa_ctxdet(void) {
    size_t l;
    uint8_t m[8];
    mldsa_det_ctr++;
    memcpy(m, &mldsa_det_ctr, sizeof m);
    nc_mldsa_65_sign_ctx_deterministic(sig_buf, &l, m, sizeof m, MSG, 4, sig_wsk);
}

/* ---- HQC-1 key generation: secret = the randomness. The library RNG hook replays a working
 * buffer that prep() fills with seed i, so class 0 always generates the same key pair and
 * class 1 one of POOL others. Exercises the fixed-draw-count sampler (vector.c) for x and y. */
static uint8_t kg_seed[POOL + 1][256], kg_wseed[256], kg_pk[NC_HQC_1_PUBLICKEYBYTES], kg_sk[NC_HQC_1_SECRETKEYBYTES];
static size_t kg_pos;
static int replay_rng(uint8_t *b, size_t n) {
    for (size_t i = 0; i < n; i++) b[i] = kg_wseed[kg_pos++ % sizeof kg_wseed];
    return NC_OK;
}
static int setup_hqc_keygen(void) {
    for (int i = 0; i <= POOL; i++) rnd_fill(kg_seed[i], sizeof kg_seed[i]);
    nc_randombytes_set_hook(replay_rng);
    return 0;
}
static void prep_hqc_keygen(int i) { memcpy(kg_wseed, kg_seed[i], sizeof kg_wseed); kg_pos = 0; }
static void op_hqc_keygen(void) { nc_hqc_1_keypair(kg_pk, kg_sk); }

/* ---- KEM target: secret = secret key, timed operation = decaps of a fixed public ciphertext ---- */
static uint8_t *hqc_sk[POOL + 1], *hqc_pk, *hqc_ct, hqc_ss[NC_HQC_1_BYTES];
static int setup_hqc(void) {
    hqc_pk = malloc(NC_HQC_1_PUBLICKEYBYTES);
    hqc_ct = malloc(NC_HQC_1_CIPHERTEXTBYTES);
    if (!hqc_pk || !hqc_ct) return -1;
    for (int i = 0; i <= POOL; i++) {
        hqc_sk[i] = malloc(NC_HQC_1_SECRETKEYBYTES);
        if (!hqc_sk[i] || nc_hqc_1_keypair(hqc_pk, hqc_sk[i]) != 0) return -1;
    }
    /* ciphertext encapsulated to key 0; for the other keys decaps hits the implicit-reject path,
     * which must also take the same time (this is exactly the Guo et al. 2022 attack surface). */
    nc_hqc_1_keypair(hqc_pk, hqc_sk[0]);
    return nc_hqc_1_encaps(hqc_ct, hqc_ss, hqc_pk);
}
static uint8_t hqc_wsk[NC_HQC_1_SECRETKEYBYTES];
static void prep_hqc(int i) { memcpy(hqc_wsk, hqc_sk[i], sizeof hqc_wsk); }
static void op_hqc(void) { nc_hqc_1_decaps(hqc_ss, hqc_ct, hqc_wsk); }

/* ---- ML-KEM-768 decaps: secret = secret key; for keys 1..POOL the ciphertext is "foreign", so
 * decaps takes the implicit-rejection path - which must take the same time (FIPS 203 Alg. 18). */
static uint8_t *mlkem_sk[POOL + 1], *mlkem_pk, *mlkem_ct, mlkem_ss[NC_MLKEM_768_BYTES];
static int setup_mlkem(void) {
    mlkem_pk = malloc(NC_MLKEM_768_PUBLICKEYBYTES);
    mlkem_ct = malloc(NC_MLKEM_768_CIPHERTEXTBYTES);
    if (!mlkem_pk || !mlkem_ct) return -1;
    for (int i = 0; i <= POOL; i++) {
        mlkem_sk[i] = malloc(NC_MLKEM_768_SECRETKEYBYTES);
        if (!mlkem_sk[i] || nc_mlkem_768_keypair(mlkem_pk, mlkem_sk[i]) != 0) return -1;
    }
    nc_mlkem_768_keypair(mlkem_pk, mlkem_sk[0]);
    return nc_mlkem_768_encaps(mlkem_ct, mlkem_ss, mlkem_pk);
}
static uint8_t mlkem_wsk[NC_MLKEM_768_SECRETKEYBYTES];
static void prep_mlkem(int i) { memcpy(mlkem_wsk, mlkem_sk[i], sizeof mlkem_wsk); }
static void op_mlkem(void) { nc_mlkem_768_decaps(mlkem_ss, mlkem_ct, mlkem_wsk); }

/* (a) only the KEY differs: every key i has its own VALID ciphertext ct_i (success path always). */
static uint8_t *mlv_sk[POOL + 1], *mlv_ct[POOL + 1], mlv_wct[NC_MLKEM_768_CIPHERTEXTBYTES];
static int setup_mlkem_valid(void) {
    uint8_t pk[NC_MLKEM_768_PUBLICKEYBYTES];
    for (int i = 0; i <= POOL; i++) {
        mlv_sk[i] = malloc(NC_MLKEM_768_SECRETKEYBYTES);
        mlv_ct[i] = malloc(NC_MLKEM_768_CIPHERTEXTBYTES);
        if (!mlv_sk[i] || !mlv_ct[i] || nc_mlkem_768_keypair(pk, mlv_sk[i]) != 0 ||
            nc_mlkem_768_encaps(mlv_ct[i], mlkem_ss, pk) != 0) return -1;
    }
    return 0;
}
static void prep_mlkem_valid(int i) {
    memcpy(mlkem_wsk, mlv_sk[i], sizeof mlkem_wsk);
    memcpy(mlv_wct, mlv_ct[i], sizeof mlv_wct);
}
static void op_mlkem_valid(void) { nc_mlkem_768_decaps(mlkem_ss, mlv_wct, mlkem_wsk); }

/* (b) only the PATH differs: one fixed key; class 0 = its valid ciphertext (success),
 * class 1 = the same ciphertext with one random byte flipped (implicit rejection, FIPS 203 Alg. 18). */
static uint8_t mlr_sk[NC_MLKEM_768_SECRETKEYBYTES], mlr_ct[POOL + 1][NC_MLKEM_768_CIPHERTEXTBYTES];
static int setup_mlkem_reject(void) {
    uint8_t pk[NC_MLKEM_768_PUBLICKEYBYTES];
    if (nc_mlkem_768_keypair(pk, mlr_sk) != 0 || nc_mlkem_768_encaps(mlr_ct[0], mlkem_ss, pk) != 0) return -1;
    for (int i = 1; i <= POOL; i++) {
        memcpy(mlr_ct[i], mlr_ct[0], NC_MLKEM_768_CIPHERTEXTBYTES);
        mlr_ct[i][rnd64() % NC_MLKEM_768_CIPHERTEXTBYTES] ^= (uint8_t)(1u << (rnd64() % 8));
    }
    return 0;
}
/* (c) only the SECRET differs: one fixed decapsulation key dk = s || ek || H(ek) || z and one fixed
 * ciphertext; class 1 replaces only the secret polynomial vector s (first 384*k = 1152 bytes, 12-bit
 * coefficients) by uniformly random valid values (< q = 3329). ek (and thus rho, the matrix A and its
 * rejection sampling), H(ek), z and the ciphertext are identical in both classes. */
static uint8_t mls_sk[POOL + 1][NC_MLKEM_768_SECRETKEYBYTES], mls_ct[NC_MLKEM_768_CIPHERTEXTBYTES];
static void mlkem_random_s(uint8_t *s_enc) {
    for (size_t j = 0; j < 1152; j += 3) {          /* 2 coefficients per 3 bytes */
        uint32_t a, b;
        do { a = (uint32_t)(rnd64() & 0xFFF); } while (a >= 3329);
        do { b = (uint32_t)(rnd64() & 0xFFF); } while (b >= 3329);
        s_enc[j] = (uint8_t)a;
        s_enc[j + 1] = (uint8_t)((a >> 8) | (b << 4));
        s_enc[j + 2] = (uint8_t)(b >> 4);
    }
}
static int setup_mlkem_secret(void) {
    uint8_t pk[NC_MLKEM_768_PUBLICKEYBYTES];
    if (nc_mlkem_768_keypair(pk, mls_sk[0]) != 0 || nc_mlkem_768_encaps(mls_ct, mlkem_ss, pk) != 0) return -1;
    for (int i = 1; i <= POOL; i++) {
        memcpy(mls_sk[i], mls_sk[0], NC_MLKEM_768_SECRETKEYBYTES);
        mlkem_random_s(mls_sk[i]);
    }
    return 0;
}
static void prep_mlkem_secret(int i) {
    memcpy(mlkem_wsk, mls_sk[i], sizeof mlkem_wsk);
    memcpy(mlv_wct, mls_ct, sizeof mlv_wct);
}
static void prep_mlkem_reject(int i) {
    memcpy(mlkem_wsk, mlr_sk, sizeof mlkem_wsk);
    memcpy(mlv_wct, mlr_ct[i], sizeof mlv_wct);
}

static const target_t TARGETS[] = {
    {"rijndael256", sym_setup, prep_sym, op_r256, 1},
    {"hctr2_aes256", sym_setup, prep_sym, op_hctr2, 1},
    {"wgcm", sym_setup, prep_sym, op_wgcm, 1},
    {"ascon_aead128", sym_setup, prep_sym, op_ascon, 1},
    {"mlkem_768_decaps", setup_mlkem, prep_mlkem, op_mlkem, 2},
    {"mlkem_768_decaps_valid", setup_mlkem_valid, prep_mlkem_valid, op_mlkem_valid, 2},
    {"mlkem_768_decaps_reject", setup_mlkem_reject, prep_mlkem_reject, op_mlkem_valid, 2},
    {"mlkem_768_decaps_secret", setup_mlkem_secret, prep_mlkem_secret, op_mlkem_valid, 2},
    {"mldsa_65_sign", setup_nc_mldsa_65, prep_sign, op_sign, 10},
    {"slhdsa_sha2_128f_sign", setup_nc_slhdsa_sha2_128f, prep_sign, op_sign, 200},
    {"hqc_1_decaps", setup_hqc, prep_hqc, op_hqc, 10},
    {"mayo_1_sign", setup_nc_mayo_mayo_1, prep_sign, op_sign, 10},
    {"snova_i_k_sign", setup_nc_snova_i_k, prep_sign, op_sign, 10},
    {"uov_ip_sign", setup_nc_uov_ip, prep_sign, op_sign, 20},
    {"qruov_sign", setup_nc_qruov_1q127l3_aes, prep_sign, op_sign, 50},
    {"faest_128f_sign", setup_nc_faest_128f, prep_sign, op_sign, 50},
    {"mqom_sign", setup_nc_mqom_cat1_gf16_fast_ct, prep_sign, op_sign, 50},
    {"sdith_sign", setup_nc_sdith_cat1_fast, prep_sign, op_sign, 50},
    {"sqisign_sign", setup_nc_sqisign_lvl1, prep_sign, op_sign, 400},
    /* targets added for the code changed by the production-readiness audit */
    {"wgcm_decrypt", dec_setup_wgcm, prep_dec, op_wgcm_dec, 1},
    {"ascon_aead128_ex_enc", sym_setup, prep_sym, op_ascon_ex_enc, 1},
    {"ascon_aead128_ex_dec", dec_setup_ascon_ex, prep_dec, op_ascon_ex_dec, 1},
    {"hqc_1_keygen", setup_hqc_keygen, prep_hqc_keygen, op_hqc_keygen, 10},
    {"qruov_q7_sign", setup_nc_qruov_1q7l10_aes, prep_sign, op_sign, 50},
    {"mldsa_65_hash_sign_digest", setup_nc_mldsa_65, prep_sign, op_mldsa_hsign, 10},
    {"mldsa_65_sign_extmu", setup_nc_mldsa_65, prep_sign, op_mldsa_extmu, 10},
    {"mldsa_65_sign_ctx_det", setup_nc_mldsa_65, prep_sign, op_mldsa_ctxdet, 10},
};

/* Sample-count presets: the command line only selects one of these compile-time constants, so
 * no externally supplied number ever reaches a size computation. Largest buffer:
 * 1e6 * 8 bytes = 8 MB, far below SIZE_MAX on every supported target. */
static const size_t SAMPLE_LEVELS[] = {5000, 20000, 100000, 1000000};
static const char *const LEVEL_NAMES[] = {"quick", "normal", "thorough", "extreme"};
#define NLEVELS (sizeof SAMPLE_LEVELS / sizeof *SAMPLE_LEVELS)

static double run_target(const target_t *t, size_t samples) {
    nc_randombytes_set_hook(det_rng);
    if (t->setup() != 0) { printf("%-18s setup failed\n", t->name); return -1; }
    size_t n = samples / (size_t)t->slow;
    if (n < 200) n = 200;
    if (n > SAMPLE_LEVELS[NLEVELS - 1]) return -1;
    uint64_t *dt = calloc(n, sizeof(uint64_t));
    uint8_t *cls = calloc(n, 1);
    uint64_t *sorted = calloc(n, sizeof(uint64_t));
    if (!dt || !cls || !sorted) { free(dt); free(cls); free(sorted); return -1; }
    for (size_t k = 0; k < 50 && k < n; k++) { t->prep(0); t->op(); } /* warm-up */
    for (size_t k = 0; k < n; k++) {
        cls[k] = (uint8_t)(rnd64() & 1);
        int idx = cls[k] ? 1 + (int)(rnd64() % POOL) : 0;
        t->prep(idx);                     /* not timed: same buffer for both classes */
        uint64_t a = cycles();
        t->op();
        dt[k] = cycles() - a;
    }
    memcpy(sorted, dt, n * sizeof(uint64_t));
    qsort(sorted, n, sizeof(uint64_t), cmp_u64);
    double maxt = 0;
    for (int c = 0; c < NCROP; c++) {
        uint64_t thr = sorted[(size_t)((double)(n - 1) * CROP_PCT[c])];
        welch_t w;
        memset(&w, 0, sizeof w);
        for (size_t k = 0; k < n; k++)
            if (dt[k] <= thr) welch_push(&w, cls[k], (double)dt[k]);
        double tv = fabs(welch_value(&w));
        if (tv > maxt) maxt = tv;
    }
    printf("%-18s n=%-7zu median=%-10llu max|t|=%7.2f  %s\n", t->name, n,
           (unsigned long long)sorted[n / 2], maxt,
           maxt > 10 ? "LEAK (strong evidence)" : maxt > 4.5 ? "suspicious - rerun with more samples"
                                                           : "no evidence of leak");
    fflush(stdout);
    free(dt); free(cls); free(sorted);
    nc_randombytes_set_hook(NULL);
    return maxt;
}

int main(int argc, char **argv) {
    const char *which = argc > 1 ? argv[1] : "all";
    size_t samples = SAMPLE_LEVELS[1];
    if (argc > 2) {
        size_t lv = NLEVELS;
        for (size_t i = 0; i < NLEVELS; i++)
            if (!strcmp(argv[2], LEVEL_NAMES[i])) lv = i;
        if (lv == NLEVELS) { fprintf(stderr, "level must be quick|normal|thorough|extreme\n"); return 2; }
        samples = SAMPLE_LEVELS[lv];
    }
    size_t nt = sizeof TARGETS / sizeof *TARGETS;
    if (!strcmp(which, "list")) { for (size_t i = 0; i < nt; i++) puts(TARGETS[i].name); return 0; }
    int worst = 0, found = 0;
    for (size_t i = 0; i < nt; i++) {
        if (strcmp(which, "all") && strcmp(which, TARGETS[i].name)) continue;
        found = 1;
        double t = run_target(&TARGETS[i], samples);
        if (t < 0) worst = 2;
        else if (t > 10 && worst < 1) worst = 1;
    }
    if (!found) { fprintf(stderr, "unknown target\n"); return 2; }
    return worst;
}
