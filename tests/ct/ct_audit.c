/* Mechanical audit of every "this value is public" marking (NC_CT_DECLASSIFY and the upstream hooks
 * routed through it). Built with NC_CT_TESTING + NC_CT_AUDIT; runs natively (Valgrind not needed).
 *
 * For every declassification call site it reports:
 *   1. CONTAINMENT: does the declassified byte string literally occur in the public output of that
 *      operation (keygen: public key; sign: public key || signature || message; KEM: pk || ct)?
 *      Values >= 8 bytes found there are mechanically verified public (category P).
 *   2. KEY INDEPENDENCE: for values that are NOT in the output (restart flags, ranks, rejection
 *      counters, challenge-derived data), the distribution of the declassified value is compared
 *      between class A (one fixed secret key, fresh signing randomness each time) and class B (a fresh
 *      random secret key each time) with a two-sample chi-square test. A secret-key-dependent
 *      distribution would show up as a large statistic (z > 4). Values that are (almost) all distinct
 *      (hash-like, e.g. Fiat-Shamir challenges) cannot be tested this way and are reported as
 *      "unique values - covered by review" (category F).
 * Statistical evidence, not proof; complements Valgrind strict mode, dudect and the manual review
 * (docs/ct_review/).
 *
 * Usage: ct_audit [target|all|list] [iterations-level: quick|normal|thorough] */
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "nc_common.h"
#include "nc_ct.h"
#include "nc_mlkem.h"
#include "nc_mldsa.h"
#include "nc_slhdsa.h"
#include "nc_hqc.h"
#include "nc_frodokem.h"
#include "nc_mceliece.h"
#include "nc_faest.h"
#include "nc_mayo.h"
#include "nc_uov.h"
#include "nc_qruov.h"
#include "nc_snova.h"
#include "nc_mqom.h"
#include "nc_sdith.h"
#include "nc_sqisign.h"
#include "nc_ascon.h"
#include "nc_wgcm.h"

#if !defined(NC_CT_AUDIT)
#error "ct_audit must be built with -DNC_CT_MODE=audit (NC_CT_TESTING + NC_CT_AUDIT)"
#endif

/* ------------------------------------------------------------------ deterministic RNG */
static unsigned long long xs = 0x2545F4914F6CDD1DULL;
static int det_rng(uint8_t *b, size_t n) {
    for (size_t i = 0; i < n; i++) { xs ^= xs << 13; xs ^= xs >> 7; xs ^= xs << 17; b[i] = (uint8_t)xs; }
    return NC_OK;
}

/* ------------------------------------------------------------------ per-site statistics */
#define MAXSITES 512
#define MAXVALS 4096
typedef struct {
    const char *file; int line; const char *phase;
    size_t n, contained, minlen, maxlen;
    size_t nv; unsigned long long val[MAXVALS]; size_t cnt[2][MAXVALS]; size_t overflow;
    /* per-operation fingerprint of the value sequence at this site, class A (fixed key) */
    unsigned long long op_fp, first_fp; size_t a_ops, a_ops_same;
    /* class B (random keys): operations whose sequence equals the fixed key's */
    size_t b_ops, b_ops_same;
    /* all calls at this site (the log keeps at most NC_CT_AUDIT_PERSITE per operation) */
    size_t calls[2], ops[2], unrecorded;
} site_t;
static site_t sites[MAXSITES];
static size_t nsites;

static size_t lost_records; /* log overflow in the current target */
static size_t lost_total;   /* ... in all targets: any non-zero value makes the run fail */

static site_t *site_for(const char *file, int line, const char *phase) {
    for (size_t i = 0; i < nsites; i++)
        if (sites[i].line == line && !strcmp(sites[i].file, file) && !strcmp(sites[i].phase, phase))
            return &sites[i];
    if (nsites >= MAXSITES) return NULL;
    site_t *s = &sites[nsites++];
    memset(s, 0, sizeof *s);
    s->file = file; s->line = line; s->phase = phase; s->minlen = (size_t)-1;
    s->op_fp = 1469598103934665603ULL; /* FNV-1a basis: a site first seen mid-operation must start
                                          from the same value as the per-operation reset */
    return s;
}

static int contains(const uint8_t *hay, size_t hn, const uint8_t *needle, size_t nn) {
    if (nn == 0 || nn > hn) return 0;
    for (size_t i = 0; i + nn <= hn; i++)
        if (hay[i] == needle[0] && memcmp(hay + i, needle, nn) == 0) return 1;
    return 0;
}

/* Fold the audit log of one operation into the site table. cls = 0 (fixed key) / 1 (random key). */
static void collect(const char *phase, int cls, const uint8_t *pub, size_t publen) {
    size_t n = nc_ct_audit_count();
    for (size_t i = 0; i < nsites; i++) sites[i].op_fp = 1469598103934665603ULL; /* FNV-1a basis */
    for (size_t i = 0; i < n; i++) {
        const nc_ct_audit_rec *r = nc_ct_audit_get(i);
        site_t *s = site_for(r->file, r->line, phase);
        if (!s) { lost_records++; continue; }
        s->n++;
        if (r->len < s->minlen) s->minlen = r->len;
        if (r->len > s->maxlen) s->maxlen = r->len;
        size_t k = r->len < NC_CT_AUDIT_MAXBYTES ? r->len : NC_CT_AUDIT_MAXBYTES;
        if (r->len >= 8 && contains(pub, publen, r->bytes, k)) s->contained++;
        unsigned long long v = 0;
        for (size_t j = 0; j < 8 && j < k; j++) v |= (unsigned long long)r->bytes[j] << (8 * j);
        for (size_t j = 0; j < k; j++) { s->op_fp ^= r->bytes[j]; s->op_fp *= 1099511628211ULL; }
        size_t j;
        for (j = 0; j < s->nv; j++) if (s->val[j] == v) break;
        if (j == s->nv) {
            if (s->nv == MAXVALS) { s->overflow++; continue; }
            s->val[s->nv++] = v;
        }
        s->cnt[cls][j]++;
    }
    /* class A: is the value sequence identical in every operation with the fixed key? */
    if (cls == 0)
        for (size_t i = 0; i < nsites; i++) {
            site_t *s = &sites[i];
            if (strcmp(s->phase, phase) || s->op_fp == 1469598103934665603ULL) continue;
            if (s->a_ops == 0) s->first_fp = s->op_fp;
            s->a_ops++;
            if (s->op_fp == s->first_fp) s->a_ops_same++;
        }
    /* class B: does a random key ever produce the fixed key's sequence? (needs a class-A reference) */
    if (cls == 1)
        for (size_t i = 0; i < nsites; i++) {
            site_t *s = &sites[i];
            if (strcmp(s->phase, phase) || s->op_fp == 1469598103934665603ULL || s->a_ops == 0) continue;
            s->b_ops++;
            if (s->op_fp == s->first_fp) s->b_ops_same++;
        }
    /* call counts per site, including the calls beyond the per-site log cap */
    for (size_t i = 0; i < nc_ct_audit_site_count(); i++) {
        const nc_ct_audit_site *a = nc_ct_audit_site_get(i);
        site_t *s = site_for(a->file, a->line, phase);
        if (!s) { lost_records += a->total; continue; }
        s->calls[cls] += a->total;
        s->ops[cls]++;
        s->unrecorded += a->total - a->recorded;
    }
    lost_records += nc_ct_audit_overflow();
    nc_ct_audit_reset();
}

/* Two-sample chi-square on the value histograms, Wilson-Hilferty normal approximation -> z. */
static double chi2_z(const site_t *s, int *df_out) {
    double n0 = 0, n1 = 0;
    for (size_t j = 0; j < s->nv; j++) { n0 += s->cnt[0][j]; n1 += s->cnt[1][j]; }
    if (n0 == 0 || n1 == 0) { *df_out = 0; return 0; }
    /* pool rare values (expected < 5) into one bin */
    double chi = 0, r0 = 0, r1 = 0; int bins = 0;
    for (size_t j = 0; j < s->nv; j++) {
        double t = s->cnt[0][j] + s->cnt[1][j];
        if (t * n0 / (n0 + n1) < 5 || t * n1 / (n0 + n1) < 5) { r0 += s->cnt[0][j]; r1 += s->cnt[1][j]; continue; }
        double e0 = t * n0 / (n0 + n1), e1 = t * n1 / (n0 + n1);
        chi += (s->cnt[0][j] - e0) * (s->cnt[0][j] - e0) / e0 + (s->cnt[1][j] - e1) * (s->cnt[1][j] - e1) / e1;
        bins++;
    }
    if (r0 + r1 > 0) {
        double t = r0 + r1, e0 = t * n0 / (n0 + n1), e1 = t * n1 / (n0 + n1);
        if (e0 >= 5 && e1 >= 5) {
            chi += (r0 - e0) * (r0 - e0) / e0 + (r1 - e1) * (r1 - e1) / e1;
            bins++;
        }
    }
    int df = bins - 1;
    *df_out = df;
    if (df < 1) return 0;
    double k = df, z = (pow(chi / k, 1.0 / 3) - (1 - 2 / (9 * k))) / sqrt(2 / (9 * k));
    return z;
}

/* ------------------------------------------------------------------ targets */
typedef int (*kp_fn)(uint8_t *, uint8_t *);
typedef int (*sg_fn)(uint8_t *, size_t *, const uint8_t *, size_t, const uint8_t *);
typedef struct { const char *name; kp_fn kp; sg_fn sg; size_t pk, sk, sig; int iters; } sigt;

/* ML-DSA-65 signing entry points added after the first audit, in the common sign signature.
 * The message varies per call (counter) so that the deterministic variant does not repeat one
 * signature: with a fixed key and a fixed message its rejection flags would be constant. */
static unsigned long long mldsa_ctr;
static int mldsa65_hsign(uint8_t *sig, size_t *sl, const uint8_t *m, size_t mlen, const uint8_t *sk) {
    uint8_t ph[32] = {0};
    memcpy(ph, m, mlen < sizeof ph ? mlen : sizeof ph);
    return nc_mldsa_65_hash_sign_digest(sig, sl, ph, sizeof ph, (const uint8_t *)"a", 1, NC_MLDSA_PH_SHA2_256, sk);
}
static int mldsa65_extmu(uint8_t *sig, size_t *sl, const uint8_t *m, size_t mlen, const uint8_t *sk) {
    uint8_t mu[NC_MLDSA_MUBYTES] = {0};
    memcpy(mu, m, mlen < sizeof mu ? mlen : sizeof mu);
    return nc_mldsa_65_sign_extmu(sig, sl, mu, sk);
}
static int mldsa65_ctxdet(uint8_t *sig, size_t *sl, const uint8_t *m, size_t mlen, const uint8_t *sk) {
    uint8_t ctx[8];
    mldsa_ctr++;
    memcpy(ctx, &mldsa_ctr, sizeof ctx);
    return nc_mldsa_65_sign_ctx_deterministic(sig, sl, m, mlen, ctx, sizeof ctx, sk);
}
#define SIG(nm, pfx, PFX, it) { nm, pfx##_keypair, pfx##_sign, PFX##_PUBLICKEYBYTES, PFX##_SECRETKEYBYTES, PFX##_BYTES, it }
static const sigt SIGS[] = {
    SIG("mldsa_44", nc_mldsa_44, NC_MLDSA_44, 150),
    SIG("mldsa_65", nc_mldsa_65, NC_MLDSA_65, 150),
    SIG("mldsa_87", nc_mldsa_87, NC_MLDSA_87, 100),
    SIG("slhdsa_sha2_128f", nc_slhdsa_sha2_128f, NC_SLHDSA_SHA2_128F, 20),
    SIG("slhdsa_shake_128f", nc_slhdsa_shake_128f, NC_SLHDSA_SHAKE_128F, 20),
    SIG("faest_128s", nc_faest_128s, NC_FAEST_128S, 40),
    SIG("faest_128f", nc_faest_128f, NC_FAEST_128F, 60),
    SIG("faest_em_128s", nc_faest_em_128s, NC_FAEST_EM_128S, 40),
    SIG("mayo_1", nc_mayo_mayo_1, NC_MAYO_MAYO_1, 400),
    SIG("mayo_2", nc_mayo_mayo_2, NC_MAYO_MAYO_2, 400),
    SIG("uov_ip", nc_uov_ip, NC_UOV_IP, 60),
    SIG("uov_is", nc_uov_is, NC_UOV_IS, 60),
    SIG("uov_ip_pkc_skc", nc_uov_ip_pkc_skc, NC_UOV_IP_PKC_SKC, 40),
    SIG("qruov_1q127l3_aes", nc_qruov_1q127l3_aes, NC_QRUOV_1Q127L3_AES, 60),
    SIG("qruov_1q31l3_shake", nc_qruov_1q31l3_shake, NC_QRUOV_1Q31L3_SHAKE, 60),
    SIG("qruov_1q7l10_aes", nc_qruov_1q7l10_aes, NC_QRUOV_1Q7L10_AES, 60),
    SIG("snova_i_k", nc_snova_i_k, NC_SNOVA_I_K, 300),
    SIG("snova_i_s", nc_snova_i_s, NC_SNOVA_I_S, 300),
    SIG("mqom_gf16_fast_ct", nc_mqom_cat1_gf16_fast_ct, NC_MQOM_CAT1_GF16_FAST_CT, 60),
    SIG("mqom_gf2_shorter_ct", nc_mqom_cat1_gf2_shorter_ct, NC_MQOM_CAT1_GF2_SHORTER_CT, 30),
    SIG("sdith_cat1_short", nc_sdith_cat1_short, NC_SDITH_CAT1_SHORT, 30),
    SIG("sdith_cat1_fast", nc_sdith_cat1_fast, NC_SDITH_CAT1_FAST, 60),
    SIG("sqisign_lvl1", nc_sqisign_lvl1, NC_SQISIGN_LVL1, 30),
    /* parameter sets added with the level 3 / level 5 integration (one or two per scheme) */
    SIG("mayo_5", nc_mayo_mayo_5, NC_MAYO_MAYO_5, 100),
    SIG("uov_iii", nc_uov_iii, NC_UOV_III, 20),
    SIG("uov_v", nc_uov_v, NC_UOV_V, 10),
    SIG("qruov_3q127l3_shake", nc_qruov_3q127l3_shake, NC_QRUOV_3Q127L3_SHAKE, 20),
    SIG("qruov_5q7l10_aes", nc_qruov_5q7l10_aes, NC_QRUOV_5Q7L10_AES, 10),
    SIG("snova_iii_k", nc_snova_iii_k, NC_SNOVA_III_K, 60),
    SIG("snova_v_k", nc_snova_v_k, NC_SNOVA_V_K, 30),
    SIG("mqom_cat3_gf16_fast_ct", nc_mqom_cat3_gf16_fast_ct, NC_MQOM_CAT3_GF16_FAST_CT, 20),
    SIG("mqom_cat5_gf16_fast_ct", nc_mqom_cat5_gf16_fast_ct, NC_MQOM_CAT5_GF16_FAST_CT, 10),
    /* ML-DSA-65 through the additional signing entry points (wrappers below) */
    { "mldsa_65_hash_sign_digest", nc_mldsa_65_keypair, mldsa65_hsign, NC_MLDSA_65_PUBLICKEYBYTES,
      NC_MLDSA_65_SECRETKEYBYTES, NC_MLDSA_65_BYTES, 100 },
    { "mldsa_65_sign_extmu", nc_mldsa_65_keypair, mldsa65_extmu, NC_MLDSA_65_PUBLICKEYBYTES,
      NC_MLDSA_65_SECRETKEYBYTES, NC_MLDSA_65_BYTES, 100 },
    { "mldsa_65_sign_ctx_deterministic", nc_mldsa_65_keypair, mldsa65_ctxdet, NC_MLDSA_65_PUBLICKEYBYTES,
      NC_MLDSA_65_SECRETKEYBYTES, NC_MLDSA_65_BYTES, 100 },
};

static const uint8_t MSG[] = "ct_audit message";
static int level_mult = 1;

static void report(const char *target) {
    printf("== %s: %zu declassification site(s)\n", target, nsites);
    for (size_t i = 0; i < nsites; i++) {
        const site_t *s = &sites[i];
        const char *f = strrchr(s->file, '/');
        f = f ? f + 1 : s->file;
        int df = 0;
        double z = 0;
        char verdict[400];
        if (s->maxlen >= 8 && s->contained == s->n) {
            snprintf(verdict, sizeof verdict, "P: in public output (%zu/%zu)", s->contained, s->n);
        } else if ((s->nv + s->overflow) * 10 >= s->n * 9 && s->n >= 10) {
            snprintf(verdict, sizeof verdict, "F: %zu/%zu values distinct (hash-like) - covered by review",
                     s->nv + s->overflow, s->n);
        } else if (s->a_ops >= 3 && s->a_ops_same == s->a_ops && s->nv > 1 && s->b_ops >= 3 && s->b_ops_same == 0) {
            snprintf(verdict, sizeof verdict,
                     "D: determined by the key (identical sequence in all %zu fixed-key ops, different in all %zu"
                     " random-key ops) - covered by review", s->a_ops, s->b_ops);
        } else if (s->a_ops >= 3 && s->a_ops_same == s->a_ops && s->nv > 1 && s->b_ops >= 3 && s->b_ops_same == s->b_ops) {
            snprintf(verdict, sizeof verdict,
                     "C: constant sequence (identical in all %zu fixed-key and %zu random-key ops)", s->a_ops, s->b_ops);
        } else {
            z = chi2_z(s, &df);
            snprintf(verdict, sizeof verdict, "R: %zu distinct values, key-independence chi2 df=%d z=%.2f -> %s",
                     s->nv, df, z, df < 1 ? "single value / too few samples" : z > 4 ? "KEY-DEPENDENT?" : "no evidence of key dependence");
        }
        if (s->maxlen >= 8 && s->contained > 0 && s->contained < s->n)
            snprintf(verdict + strlen(verdict), sizeof verdict - strlen(verdict), " [partly in output %zu/%zu]", s->contained, s->n);
        if (s->unrecorded > 0)
            snprintf(verdict + strlen(verdict), sizeof verdict - strlen(verdict),
                     " [SAMPLED: first %d calls per op logged, %zu of %zu calls not logged; calls/op fixed key %.1f, random keys %.1f]",
                     NC_CT_AUDIT_PERSITE, s->unrecorded, s->calls[0] + s->calls[1],
                     s->ops[0] ? (double)s->calls[0] / (double)s->ops[0] : 0.0,
                     s->ops[1] ? (double)s->calls[1] / (double)s->ops[1] : 0.0);
        printf("   %-6s %s:%d len=%zu..%zu n=%zu  %s\n", s->phase, f, s->line, s->minlen, s->maxlen, s->n, verdict);
    }
    if (lost_records)
        printf("   ERROR: %zu record(s) lost (log or site table full) - results for %s are incomplete\n", lost_records, target);
    lost_total += lost_records;
    lost_records = 0;
}

static int run_sig(const sigt *t) {
    uint8_t *pk = malloc(t->pk), *sk = malloc(t->sk), *fsk = malloc(t->sk), *fpk = malloc(t->pk);
    size_t publen = t->pk + t->sig + sizeof MSG;
    uint8_t *pub = malloc(publen);
    if (!pk || !sk || !fsk || !fpk || !pub) return 2;
    nsites = 0;
    nc_ct_audit_reset();
    nc_randombytes_set_hook(det_rng);
    /* the fixed key of class A */
    if (t->kp(fpk, fsk)) return 2;
    collect("keygen", 0, fpk, t->pk);
    int iters = t->iters * level_mult;
    for (int it = 0; it < iters; it++) {
        for (int cls = 0; cls < 2; cls++) {
            const uint8_t *usk = fsk, *upk = fpk;
            if (cls == 1) {
                if (t->kp(pk, sk)) return 2;
                collect("keygen", 1, pk, t->pk);
                usk = sk; upk = pk;
            }
            size_t siglen = 0;
            memcpy(pub, upk, t->pk);
            if (t->sg(pub + t->pk, &siglen, MSG, sizeof MSG, usk)) return 2;
            memcpy(pub + t->pk + siglen, MSG, sizeof MSG);
            collect("sign", cls, pub, t->pk + siglen + sizeof MSG);
        }
    }
    nc_randombytes_set_hook(NULL);
    report(t->name);
    free(pk); free(sk); free(fsk); free(fpk); free(pub);
    return 0;
}

typedef struct {
    const char *name;
    int (*kp)(uint8_t *, uint8_t *);
    int (*enc)(uint8_t *, uint8_t *, const uint8_t *);
    int (*dec)(uint8_t *, const uint8_t *, const uint8_t *);
    size_t pk, sk, ct;
    int iters; /* iterations per level step; 0 = 40 */
} kemt;
static const kemt HQCS[] = {
    {"hqc_1", nc_hqc_1_keypair, nc_hqc_1_encaps, nc_hqc_1_decaps,
     NC_HQC_1_PUBLICKEYBYTES, NC_HQC_1_SECRETKEYBYTES, NC_HQC_1_CIPHERTEXTBYTES},
    {"hqc_3", nc_hqc_3_keypair, nc_hqc_3_encaps, nc_hqc_3_decaps,
     NC_HQC_3_PUBLICKEYBYTES, NC_HQC_3_SECRETKEYBYTES, NC_HQC_3_CIPHERTEXTBYTES},
    {"hqc_5", nc_hqc_5_keypair, nc_hqc_5_encaps, nc_hqc_5_decaps,
     NC_HQC_5_PUBLICKEYBYTES, NC_HQC_5_SECRETKEYBYTES, NC_HQC_5_CIPHERTEXTBYTES},
};
/* FrodoKEM: the one declassification (seed_A in key generation, upstream kem.c) must be part of
 * the public key. Run by run_hqc() below, which collects pk and pk || ct. The 640 sets only:
 * the site and its argument are the same code for every size. */
static const kemt FRODOS[] = {
    {"frodokem_640_aes", nc_frodokem_640_aes_keypair, nc_frodokem_640_aes_encaps, nc_frodokem_640_aes_decaps,
     NC_FRODOKEM_640_AES_PUBLICKEYBYTES, NC_FRODOKEM_640_AES_SECRETKEYBYTES, NC_FRODOKEM_640_AES_CIPHERTEXTBYTES},
    {"frodokem_640_shake", nc_frodokem_640_shake_keypair, nc_frodokem_640_shake_encaps, nc_frodokem_640_shake_decaps,
     NC_FRODOKEM_640_SHAKE_PUBLICKEYBYTES, NC_FRODOKEM_640_SHAKE_SECRETKEYBYTES, NC_FRODOKEM_640_SHAKE_CIPHERTEXTBYTES},
};

/* Classic McEliece: key generation takes 0.1 s to seconds, so 4 iterations per level step (12 key
 * pairs of each class at "normal") instead of 40. The declassified values are the outcomes of
 * the rejection steps of key generation and the count of usable error positions in encaps. */
#define MCE(set, SET)                                                                    \
    {"mceliece" #set, nc_mceliece_##set##_keypair, nc_mceliece_##set##_encaps,          \
     nc_mceliece_##set##_decaps, NC_MCELIECE_##SET##_PUBLICKEYBYTES,                    \
     NC_MCELIECE_##SET##_SECRETKEYBYTES, NC_MCELIECE_##SET##_CIPHERTEXTBYTES, 4}
static const kemt MCELIECES[] = {
    MCE(348864, 348864),   MCE(348864f, 348864F),   MCE(460896, 460896),   MCE(460896f, 460896F),
    MCE(6688128, 6688128), MCE(6688128f, 6688128F), MCE(6960119, 6960119), MCE(6960119f, 6960119F),
    MCE(8192128, 8192128), MCE(8192128f, 8192128F),
};
#undef MCE

static int run_hqc(const kemt *k) {
    uint8_t *fpk = malloc(k->pk), *fsk = malloc(k->sk), *pk = malloc(k->pk), *sk = malloc(k->sk);
    uint8_t *pub = malloc(k->pk + k->ct), ss[64];
    if (!fpk || !fsk || !pk || !sk || !pub) return 2;
    nsites = 0;
    nc_ct_audit_reset();
    nc_randombytes_set_hook(det_rng);
    if (k->kp(fpk, fsk)) return 2;
    collect("keygen", 0, fpk, k->pk);
    for (int it = 0; it < (k->iters ? k->iters : 40) * level_mult; it++)
        for (int cls = 0; cls < 2; cls++) {
            const uint8_t *usk = fsk, *upk = fpk;
            if (cls == 1) {
                if (k->kp(pk, sk)) return 2;
                collect("keygen", 1, pk, k->pk);
                usk = sk; upk = pk;
            }
            memcpy(pub, upk, k->pk);
            if (k->enc(pub + k->pk, ss, upk)) return 2;
            collect("encaps", cls, pub, k->pk + k->ct);
            if (k->dec(ss, pub + k->pk, usk)) return 2;
            collect("decaps", cls, pub, k->pk + k->ct);
        }
    nc_randombytes_set_hook(NULL);
    report(k->name);
    free(fpk); free(fsk); free(pk); free(sk); free(pub);
    return 0;
}

/* ML-DSA-65 pk_from_sk: the key-validity bit and the recomputed public key. */
static int run_mldsa_pk_from_sk(void) {
    static uint8_t fpk[NC_MLDSA_65_PUBLICKEYBYTES], fsk[NC_MLDSA_65_SECRETKEYBYTES],
        pk[NC_MLDSA_65_PUBLICKEYBYTES], sk[NC_MLDSA_65_SECRETKEYBYTES], out[NC_MLDSA_65_PUBLICKEYBYTES];
    nsites = 0;
    nc_randombytes_set_hook(det_rng);
    if (nc_mldsa_65_keypair(fpk, fsk)) return 2;
    nc_ct_audit_reset();
    for (int it = 0; it < 50 * level_mult; it++)
        for (int cls = 0; cls < 2; cls++) {
            const uint8_t *usk = fsk, *upk = fpk;
            if (cls == 1) {
                if (nc_mldsa_65_keypair(pk, sk)) return 2;
                nc_ct_audit_reset();
                usk = sk; upk = pk;
            }
            if (nc_mldsa_65_pk_from_sk(out, usk) || memcmp(out, upk, sizeof out)) return 2;
            collect("pk_from_sk", cls, out, sizeof out);
        }
    nc_randombytes_set_hook(NULL);
    report("mldsa_65_pk_from_sk");
    return 0;
}

/* FAEST-128f validate_keypair: the two verdict bits (malformed OWF key; pk does not belong to
 * sk). Three cases per key class: a valid pair, the right sk with a pk whose last byte is
 * changed, and an sk whose OWF key violates the key-generation rule (sk = OWF input (16 bytes)
 * || OWF key; the rule is "bit 0 AND bit 1 of the key = 0"). Each verdict must be the same
 * single value in both key classes for each case. */
static int run_faest_validate(void) {
    uint8_t fpk[NC_FAEST_128F_PUBLICKEYBYTES], fsk[NC_FAEST_128F_SECRETKEYBYTES];
    uint8_t pk[NC_FAEST_128F_PUBLICKEYBYTES], sk[NC_FAEST_128F_SECRETKEYBYTES], t[NC_FAEST_128F_SECRETKEYBYTES];
    nsites = 0;
    nc_randombytes_set_hook(det_rng);
    if (nc_faest_128f_keypair(fpk, fsk)) return 2;
    nc_ct_audit_reset();
    for (int it = 0; it < 100 * level_mult; it++)
        for (int cls = 0; cls < 2; cls++) {
            uint8_t *usk = fsk, *upk = fpk;
            int r1, r2, r3;
            if (cls == 1) {
                if (nc_faest_128f_keypair(pk, sk)) return 2;
                nc_ct_audit_reset();
                usk = sk; upk = pk;
            }
            r1 = nc_faest_128f_validate_keypair(upk, usk);
            collect("valid", cls, upk, sizeof pk);
            upk[sizeof pk - 1] ^= 1;
            r2 = nc_faest_128f_validate_keypair(upk, usk);
            collect("mismatch", cls, upk, sizeof pk);
            upk[sizeof pk - 1] ^= 1;
            memcpy(t, usk, sizeof t);
            t[16] |= 3;
            r3 = nc_faest_128f_validate_keypair(upk, t);
            collect("malformed", cls, upk, sizeof pk);
            if (r1 != 0 || r2 == 0 || r3 == 0) return 2;
        }
    nc_randombytes_set_hook(NULL);
    report("faest_128f_validate_keypair");
    return 0;
}

/* AEAD tag verdicts (Ascon-AEAD128 both entry points, wGCM): the only markings are the 1-bit
 * accept/reject results. Per key class: decrypt of a valid ciphertext ("accept") and of the same
 * ciphertext with one tag bit flipped ("reject"). The verdict must be the same single value in
 * both key classes for each phase. */
static int run_aead(const char *name) {
    uint8_t fkey[32], key[32], nonce[24], ad[16], pt[100], buf[100 + 32], out[100], tag[32];
    size_t l;
    int wg = !strcmp(name, "wgcm"), ex = !strcmp(name, "ascon_aead128_ex");
    size_t kl = wg || ex ? 32 : 16, tl = wg ? 32 : ex ? 8 : 16;
    nsites = 0;
    nc_ct_audit_reset();
    det_rng(fkey, sizeof fkey);
    for (int it = 0; it < 200 * level_mult; it++)
        for (int cls = 0; cls < 2; cls++) {
            const uint8_t *k = fkey;
            int r1, r2;
            if (cls == 1) { det_rng(key, sizeof key); k = key; }
            det_rng(nonce, sizeof nonce); det_rng(ad, sizeof ad); det_rng(pt, sizeof pt);
            if (wg) {
                if (nc_wgcm_encrypt(k, kl, nonce, 24, ad, sizeof ad, pt, sizeof pt, buf, tag, tl)) return 2;
                nc_ct_audit_reset();
                r1 = nc_wgcm_decrypt(k, kl, nonce, 24, ad, sizeof ad, buf, sizeof pt, out, tag, tl);
                collect("accept", cls, buf, sizeof pt);
                tag[5] ^= 0x10;
                r2 = nc_wgcm_decrypt(k, kl, nonce, 24, ad, sizeof ad, buf, sizeof pt, out, tag, tl);
                collect("reject", cls, buf, sizeof pt);
            } else if (ex) {
                if (nc_ascon_aead128_encrypt_ex(buf, &l, pt, sizeof pt, ad, sizeof ad, nonce, k, kl, tl)) return 2;
                nc_ct_audit_reset();
                r1 = nc_ascon_aead128_decrypt_ex(out, &l, buf, sizeof pt + tl, ad, sizeof ad, nonce, k, kl, tl);
                collect("accept", cls, buf, sizeof pt + tl);
                buf[sizeof pt + 2] ^= 0x10;
                r2 = nc_ascon_aead128_decrypt_ex(out, &l, buf, sizeof pt + tl, ad, sizeof ad, nonce, k, kl, tl);
                collect("reject", cls, buf, sizeof pt + tl);
            } else {
                if (nc_ascon_aead128_encrypt(buf, &l, pt, sizeof pt, ad, sizeof ad, nonce, k)) return 2;
                nc_ct_audit_reset();
                r1 = nc_ascon_aead128_decrypt(out, &l, buf, sizeof pt + tl, ad, sizeof ad, nonce, k);
                collect("accept", cls, buf, sizeof pt + tl);
                buf[sizeof pt + 2] ^= 0x10;
                r2 = nc_ascon_aead128_decrypt(out, &l, buf, sizeof pt + tl, ad, sizeof ad, nonce, k);
                collect("reject", cls, buf, sizeof pt + tl);
            }
            if (r1 != 0 || r2 == 0) return 2;
        }
    report(name);
    return 0;
}

int main(int argc, char **argv) {
    static const char *const AEADS[] = {"ascon_aead128", "ascon_aead128_ex", "wgcm"};
    const char *which = argc > 1 ? argv[1] : "all";
    if (argc > 2) {
        if (!strcmp(argv[2], "quick")) level_mult = 1;
        else if (!strcmp(argv[2], "normal")) level_mult = 3;
        else if (!strcmp(argv[2], "thorough")) level_mult = 10;
        else { fprintf(stderr, "level must be quick|normal|thorough\n"); return 2; }
    }
    size_t ns = sizeof SIGS / sizeof *SIGS;
    if (!strcmp(which, "list")) {
        for (size_t i = 0; i < ns; i++) puts(SIGS[i].name);
        puts("mldsa_65_pk_from_sk");
        puts("faest_128f_validate_keypair");
        for (size_t i = 0; i < sizeof HQCS / sizeof *HQCS; i++) puts(HQCS[i].name);
        for (size_t i = 0; i < sizeof FRODOS / sizeof *FRODOS; i++) puts(FRODOS[i].name);
        for (size_t i = 0; i < sizeof MCELIECES / sizeof *MCELIECES; i++) puts(MCELIECES[i].name);
        for (size_t i = 0; i < sizeof AEADS / sizeof *AEADS; i++) puts(AEADS[i]);
        return 0;
    }
    int rc = 0, found = 0;
    for (size_t i = 0; i < ns; i++)
        if (!strcmp(which, "all") || !strcmp(which, SIGS[i].name)) { found = 1; rc |= run_sig(&SIGS[i]); fflush(stdout); }
    if (!strcmp(which, "all") || !strcmp(which, "mldsa_65_pk_from_sk")) { found = 1; rc |= run_mldsa_pk_from_sk(); fflush(stdout); }
    if (!strcmp(which, "all") || !strcmp(which, "faest_128f_validate_keypair")) { found = 1; rc |= run_faest_validate(); fflush(stdout); }
    for (size_t i = 0; i < sizeof HQCS / sizeof *HQCS; i++)
        if (!strcmp(which, "all") || !strcmp(which, HQCS[i].name)) { found = 1; rc |= run_hqc(&HQCS[i]); fflush(stdout); }
    for (size_t i = 0; i < sizeof FRODOS / sizeof *FRODOS; i++)
        if (!strcmp(which, "all") || !strcmp(which, FRODOS[i].name)) { found = 1; rc |= run_hqc(&FRODOS[i]); fflush(stdout); }
    for (size_t i = 0; i < sizeof MCELIECES / sizeof *MCELIECES; i++)
        if (!strcmp(which, "all") || !strcmp(which, MCELIECES[i].name)) { found = 1; rc |= run_hqc(&MCELIECES[i]); fflush(stdout); }
    for (size_t i = 0; i < sizeof AEADS / sizeof *AEADS; i++)
        if (!strcmp(which, "all") || !strcmp(which, AEADS[i])) { found = 1; rc |= run_aead(AEADS[i]); fflush(stdout); }
    if (!found) { fprintf(stderr, "unknown target\n"); return 2; }
    if (lost_total) rc |= 1;
    return rc;
}
