/* Constant-time checker ("ctgrind" technique, Langley 2010 / TIMECOP).
 *
 * Every byte produced by the RNG and every secret key is marked *undefined* for Valgrind's
 * memcheck. memcheck then reports each
 *   - "Conditional jump or move depends on uninitialised value(s)"  -> secret-dependent branch
 *   - "Use of uninitialised value of size N"                         -> secret-dependent address
 *                                                                       (table lookup / indexing)
 * Variable-latency instructions (div/mod on secrets) are NOT flagged by memcheck; they are
 * covered by the static scan in tools/ct_scan.py.
 * Values that are public by design (public key, signature, ciphertext, KEM ciphertext) are
 * declassified with VALGRIND_MAKE_MEM_DEFINED right after the call that produced them.
 *
 * Usage (Linux):  valgrind --error-exitcode=1 --track-origins=yes ./ct_check <target>
 *                 ./ct_check list      prints all targets
 *
 * Target groups:
 *   <scheme>_<set>        keygen + sign + verify (signatures), keygen + encaps + decaps (KEMs),
 *                         encrypt + decrypt (symmetric)
 *   mldsa<nn>_ext         ML-DSA functions beyond keypair/sign: sign_ctx_deterministic,
 *                         hash_sign_digest(_deterministic), sign_extmu(_deterministic), pk_from_sk
 *   faest_128f_ext        FAEST sign_with_randomness (secret rho) and validate_keypair
 *   ascon_aead128_ex      Ascon-AEAD128 options: nonce masking (32-byte key) and truncated tag
 *   ascon_hash_inc        incremental Ascon-Hash256 / XOF128 / CXOF128 on secret input
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "nc_common.h"
#include "nc_ascon.h"
#include "nc_hqc.h"
#include "nc_mlkem.h"
#include "nc_mldsa.h"
#include "nc_slhdsa.h"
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

#define SECRET(p, n) VALGRIND_MAKE_MEM_UNDEFINED((p), (n))
#define PUBLIC(p, n) VALGRIND_MAKE_MEM_DEFINED((p), (n))

/* Deterministic (non-cryptographic) RNG whose output is poisoned as secret. */
static uint64_t rng_state = 0x0123456789abcdefULL;
static int poisoned_rng(uint8_t *buf, size_t n) {
    for (size_t i = 0; i < n; i++) {
        rng_state ^= rng_state << 13; rng_state ^= rng_state >> 7; rng_state ^= rng_state << 17;
        buf[i] = (uint8_t)rng_state;
    }
    SECRET(buf, n);
    return NC_OK;
}

static const uint8_t MSG[] = "constant-time check message";

typedef int (*kp_fn)(uint8_t *, uint8_t *);
typedef int (*sg_fn)(uint8_t *, size_t *, const uint8_t *, size_t, const uint8_t *);
typedef int (*vf_fn)(const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *);

static int run_sig(kp_fn kp, sg_fn sg, vf_fn vf, size_t pkb, size_t skb, size_t sgb, int phase) {
    uint8_t *pk = malloc(pkb), *sk = malloc(skb), *sig = malloc(sgb);
    size_t siglen = 0;
    int r, ret = 2;
    if (!pk || !sk || !sig) { fprintf(stderr, "out of memory\n"); goto out; }
    if (phase != 2) fprintf(stderr, "[ct] keypair\n");
    r = kp(pk, sk);
    PUBLIC(pk, pkb);
    PUBLIC(&r, sizeof r);
    if (r) { fprintf(stderr, "keypair failed\n"); goto out; }
    if (phase == 2) {   /* signing only: re-poison sk so keygen findings don't repeat */
        SECRET(sk, skb);
    }
    if (phase != 1) {
        fprintf(stderr, "[ct] sign\n");
        r = sg(sig, &siglen, MSG, sizeof MSG, sk);
        PUBLIC(sig, sgb); PUBLIC(&siglen, sizeof siglen); PUBLIC(&r, sizeof r);
        if (r) { fprintf(stderr, "sign failed\n"); goto out; }
        r = vf(sig, siglen, MSG, sizeof MSG, pk);      /* all public: must be clean anyway */
        if (r) { fprintf(stderr, "verify failed\n"); goto out; }
    }
    ret = 0;
out:
    free(pk); free(sk); free(sig);
    return ret;
}

#define SIG(name, pfx, PFX) \
    { name, pfx##_keypair, pfx##_sign, pfx##_verify, PFX##_PUBLICKEYBYTES, PFX##_SECRETKEYBYTES, PFX##_BYTES }

static const struct sigt {
    const char *name; kp_fn kp; sg_fn sg; vf_fn vf; size_t pk, sk, sig;
} SIGS[] = {
    SIG("faest_128s", nc_faest_128s, NC_FAEST_128S),
    SIG("faest_128f", nc_faest_128f, NC_FAEST_128F),
    SIG("faest_em_128s", nc_faest_em_128s, NC_FAEST_EM_128S),
    SIG("mayo_1", nc_mayo_mayo_1, NC_MAYO_MAYO_1),
    SIG("mayo_2", nc_mayo_mayo_2, NC_MAYO_MAYO_2),
    SIG("mayo_5", nc_mayo_mayo_5, NC_MAYO_MAYO_5),              /* largest set: heap-allocated expanded keys */
    SIG("uov_ip", nc_uov_ip, NC_UOV_IP),
    SIG("uov_is", nc_uov_is, NC_UOV_IS),
    SIG("uov_ip_pkc_skc", nc_uov_ip_pkc_skc, NC_UOV_IP_PKC_SKC),
    SIG("uov_iii", nc_uov_iii, NC_UOV_III),                     /* level 3, GF(256) */
    SIG("uov_v", nc_uov_v, NC_UOV_V),                           /* level 5, GF(256), largest keys */
    SIG("qruov_1q127l3_aes", nc_qruov_1q127l3_aes, NC_QRUOV_1Q127L3_AES),
    SIG("qruov_1q31l3_shake", nc_qruov_1q31l3_shake, NC_QRUOV_1Q31L3_SHAKE),
    SIG("qruov_1q7l10_aes", nc_qruov_1q7l10_aes, NC_QRUOV_1Q7L10_AES),
    SIG("qruov_3q127l3_shake", nc_qruov_3q127l3_shake, NC_QRUOV_3Q127L3_SHAKE),   /* level 3 */
    SIG("qruov_5q7l10_aes", nc_qruov_5q7l10_aes, NC_QRUOV_5Q7L10_AES),            /* level 5, q = 7: highest
                                                                                     rejection rate (1/8) */
    SIG("snova_i_k", nc_snova_i_k, NC_SNOVA_I_K),
    SIG("snova_i_s", nc_snova_i_s, NC_SNOVA_I_S),
    SIG("snova_iii_k", nc_snova_iii_k, NC_SNOVA_III_K),         /* level 3 */
    SIG("snova_v_k", nc_snova_v_k, NC_SNOVA_V_K),               /* level 5, heap work arrays */
    SIG("mqom_gf16_fast_ct", nc_mqom_cat1_gf16_fast_ct, NC_MQOM_CAT1_GF16_FAST_CT),
    SIG("mqom_gf2_shorter_ct", nc_mqom_cat1_gf2_shorter_ct, NC_MQOM_CAT1_GF2_SHORTER_CT),
    /* cat 3 / cat 5 use Rijndael-256 instead of AES-128 for the seed/commitment PRGs */
    SIG("mqom_cat3_gf16_fast_ct", nc_mqom_cat3_gf16_fast_ct, NC_MQOM_CAT3_GF16_FAST_CT),
    SIG("mqom_cat5_gf16_fast_ct", nc_mqom_cat5_gf16_fast_ct, NC_MQOM_CAT5_GF16_FAST_CT),
    SIG("sdith_cat1_short", nc_sdith_cat1_short, NC_SDITH_CAT1_SHORT),
    SIG("sdith_cat1_fast", nc_sdith_cat1_fast, NC_SDITH_CAT1_FAST),
    SIG("sqisign_lvl1", nc_sqisign_lvl1, NC_SQISIGN_LVL1),
    SIG("mldsa44", nc_mldsa_44, NC_MLDSA_44),
    SIG("mldsa65", nc_mldsa_65, NC_MLDSA_65),
    SIG("mldsa87", nc_mldsa_87, NC_MLDSA_87),
    SIG("slhdsa_sha2_128f", nc_slhdsa_sha2_128f, NC_SLHDSA_SHA2_128F),
    SIG("slhdsa_shake_128f", nc_slhdsa_shake_128f, NC_SLHDSA_SHAKE_128F),
};

/* ML-KEM (FIPS 203): keygen, encaps, decaps of the valid ciphertext and decaps of a modified
 * ciphertext (implicit-rejection path). dk = dk_PKE || ek || H(ek) || z: only dk_PKE and z
 * are secret; the embedded ek || H(ek) is the public key and its hash, so the harness marks
 * that slice public exactly like pk itself. */
static const struct kemt {
    const char *name;
    int (*kp)(uint8_t *, uint8_t *);
    int (*enc)(uint8_t *, uint8_t *, const uint8_t *);
    int (*dec)(uint8_t *, const uint8_t *, const uint8_t *);
    size_t pk, sk, ct;
} MLKEMS[] = {
    {"mlkem512", nc_mlkem_512_keypair, nc_mlkem_512_encaps, nc_mlkem_512_decaps,
     NC_MLKEM_512_PUBLICKEYBYTES, NC_MLKEM_512_SECRETKEYBYTES, NC_MLKEM_512_CIPHERTEXTBYTES},
    {"mlkem768", nc_mlkem_768_keypair, nc_mlkem_768_encaps, nc_mlkem_768_decaps,
     NC_MLKEM_768_PUBLICKEYBYTES, NC_MLKEM_768_SECRETKEYBYTES, NC_MLKEM_768_CIPHERTEXTBYTES},
    {"mlkem1024", nc_mlkem_1024_keypair, nc_mlkem_1024_encaps, nc_mlkem_1024_decaps,
     NC_MLKEM_1024_PUBLICKEYBYTES, NC_MLKEM_1024_SECRETKEYBYTES, NC_MLKEM_1024_CIPHERTEXTBYTES},
};

static int run_mlkem(const struct kemt *k) {
    uint8_t *pk = malloc(k->pk), *sk = malloc(k->sk), *ct = malloc(k->ct), ss1[32], ss2[32], ss3[32];
    int r = 2, r1, r2;
    if (!pk || !sk || !ct) goto out;
    fprintf(stderr, "[ct] keypair\n");
    r = k->kp(pk, sk);
    PUBLIC(pk, k->pk); PUBLIC(&r, sizeof r);
    if (r) { r = 2; goto out; }
    PUBLIC(sk + k->sk - 64 - k->pk, k->pk + 32);   /* ek || H(ek) inside dk */
    fprintf(stderr, "[ct] encaps\n");
    r = k->enc(ct, ss1, pk);
    PUBLIC(ct, k->ct); PUBLIC(&r, sizeof r);
    if (r) { r = 2; goto out; }
    fprintf(stderr, "[ct] decaps\n");
    r1 = k->dec(ss2, ct, sk);
    fprintf(stderr, "[ct] decaps (modified ciphertext, implicit rejection)\n");
    ct[k->ct / 2] ^= 0x01;
    r2 = k->dec(ss3, ct, sk);
    PUBLIC(&r1, sizeof r1); PUBLIC(&r2, sizeof r2);
    r = (r1 == 0 && r2 == 0) ? 0 : 2;
out:
    free(pk); free(sk); free(ct);
    return r;
}

/* HQC: keygen, encaps, decaps of the valid ciphertext and decaps of a modified ciphertext
 * (implicit rejection). The secret key is the 32-byte seed; everything is re-expanded from it
 * in decaps (fixed-draw-count sampler in upstream/ref/vector.c). */
static const struct kemt HQCS[] = {
    {"hqc_1", nc_hqc_1_keypair, nc_hqc_1_encaps, nc_hqc_1_decaps,
     NC_HQC_1_PUBLICKEYBYTES, NC_HQC_1_SECRETKEYBYTES, NC_HQC_1_CIPHERTEXTBYTES},
    {"hqc_3", nc_hqc_3_keypair, nc_hqc_3_encaps, nc_hqc_3_decaps,
     NC_HQC_3_PUBLICKEYBYTES, NC_HQC_3_SECRETKEYBYTES, NC_HQC_3_CIPHERTEXTBYTES},
    {"hqc_5", nc_hqc_5_keypair, nc_hqc_5_encaps, nc_hqc_5_decaps,
     NC_HQC_5_PUBLICKEYBYTES, NC_HQC_5_SECRETKEYBYTES, NC_HQC_5_CIPHERTEXTBYTES},
};

static int run_hqc(const struct kemt *k) {
    uint8_t *pk = malloc(k->pk), *sk = malloc(k->sk);
    uint8_t *ct = malloc(k->ct), ss1[64], ss2[64], ss3[64];
    int r = 2, r2;
    if (!pk || !sk || !ct) goto out;
    fprintf(stderr, "[ct] keypair\n");
    r = k->kp(pk, sk);
    PUBLIC(&r, sizeof r);
    if (r) { r = 2; goto out; }
    PUBLIC(pk, k->pk);
    fprintf(stderr, "[ct] encaps\n");
    r = k->enc(ct, ss1, pk);
    PUBLIC(ct, k->ct); PUBLIC(&r, sizeof r);
    if (r) { r = 2; goto out; }
    fprintf(stderr, "[ct] decaps\n");
    r = k->dec(ss2, ct, sk);
    fprintf(stderr, "[ct] decaps (modified ciphertext, implicit rejection)\n");
    ct[k->ct / 2] ^= 0x01;
    r2 = k->dec(ss3, ct, sk);
    PUBLIC(&r, sizeof r); PUBLIC(&r2, sizeof r2);
    r = (r == 0 && r2 == 0) ? 0 : 2;
out:
    free(pk); free(sk); free(ct);
    return r;
}

/* ML-DSA functions beyond keypair/sign (FIPS 204 deterministic variant, HashML-DSA with a
 * caller-supplied digest, external mu, public key from secret key). Secret: the whole sk and all
 * RNG output. Public: message, context string, digest, mu (a hash of public data), signatures,
 * the recomputed public key and every return value. */
#define MLDSAX(nn)                                                                                 \
    { "mldsa" #nn "_ext", nc_mldsa_##nn##_keypair, nc_mldsa_##nn##_sign_ctx_deterministic,         \
      nc_mldsa_##nn##_verify_ctx, nc_mldsa_##nn##_hash_sign_digest,                                \
      nc_mldsa_##nn##_hash_sign_digest_deterministic, nc_mldsa_##nn##_hash_verify_digest,          \
      nc_mldsa_##nn##_compute_mu, nc_mldsa_##nn##_sign_extmu,                                      \
      nc_mldsa_##nn##_sign_extmu_deterministic, nc_mldsa_##nn##_verify_extmu,                      \
      nc_mldsa_##nn##_pk_from_sk, NC_MLDSA_##nn##_PUBLICKEYBYTES, NC_MLDSA_##nn##_SECRETKEYBYTES,  \
      NC_MLDSA_##nn##_BYTES }
static const struct mldsax {
    const char *name;
    kp_fn kp;
    int (*sign_ctx_det)(uint8_t *, size_t *, const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *);
    int (*verify_ctx)(const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *);
    int (*hsign)(uint8_t *, size_t *, const uint8_t *, size_t, const uint8_t *, size_t, int, const uint8_t *);
    int (*hsign_det)(uint8_t *, size_t *, const uint8_t *, size_t, const uint8_t *, size_t, int, const uint8_t *);
    int (*hverify)(const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *, size_t, int, const uint8_t *);
    int (*compute_mu)(uint8_t *, const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *);
    int (*sign_mu)(uint8_t *, size_t *, const uint8_t *, const uint8_t *);
    int (*sign_mu_det)(uint8_t *, size_t *, const uint8_t *, const uint8_t *);
    int (*verify_mu)(const uint8_t *, size_t, const uint8_t *, const uint8_t *);
    int (*pk_from_sk)(uint8_t *, const uint8_t *);
    size_t pk, sk, sig;
} MLDSAXS[] = { MLDSAX(44), MLDSAX(65), MLDSAX(87) };

static int run_mldsa_ext(const struct mldsax *x) {
    static const uint8_t CTX[] = "ct-ctx";
    uint8_t *pk = malloc(x->pk), *pk2 = malloc(x->pk), *sk = malloc(x->sk), *sig = malloc(x->sig);
    uint8_t ph[32], mu[NC_MLDSA_MUBYTES];
    size_t sl = 0;
    int r, ret = 2;
    if (!pk || !pk2 || !sk || !sig) goto out;
    memset(ph, 0x5a, sizeof ph);                    /* public digest of a public message */
    r = x->kp(pk, sk);
    PUBLIC(pk, x->pk); PUBLIC(&r, sizeof r);
    if (r) goto out;
    SECRET(sk, x->sk);                              /* keygen findings (none expected) are not repeated */
#define STEP(label, call, check)                                                  \
    fprintf(stderr, "[ct] %s\n", label);                                          \
    r = call;                                                                     \
    PUBLIC(sig, x->sig); PUBLIC(&sl, sizeof sl); PUBLIC(&r, sizeof r);            \
    if (r) { fprintf(stderr, "%s failed\n", label); goto out; }                   \
    if (check) { fprintf(stderr, "%s: verification failed\n", label); goto out; }
    STEP("sign_ctx_deterministic", x->sign_ctx_det(sig, &sl, MSG, sizeof MSG, CTX, sizeof CTX - 1, sk),
         x->verify_ctx(sig, sl, MSG, sizeof MSG, CTX, sizeof CTX - 1, pk))
    STEP("hash_sign_digest", x->hsign(sig, &sl, ph, sizeof ph, CTX, sizeof CTX - 1, NC_MLDSA_PH_SHA2_256, sk),
         x->hverify(sig, sl, ph, sizeof ph, CTX, sizeof CTX - 1, NC_MLDSA_PH_SHA2_256, pk))
    STEP("hash_sign_digest_deterministic",
         x->hsign_det(sig, &sl, ph, sizeof ph, CTX, sizeof CTX - 1, NC_MLDSA_PH_SHA2_256, sk),
         x->hverify(sig, sl, ph, sizeof ph, CTX, sizeof CTX - 1, NC_MLDSA_PH_SHA2_256, pk))
    if (x->compute_mu(mu, MSG, sizeof MSG, CTX, sizeof CTX - 1, pk)) goto out;      /* public data only */
    STEP("sign_extmu", x->sign_mu(sig, &sl, mu, sk), x->verify_mu(sig, sl, mu, pk))
    STEP("sign_extmu_deterministic", x->sign_mu_det(sig, &sl, mu, sk), x->verify_mu(sig, sl, mu, pk))
#undef STEP
    fprintf(stderr, "[ct] pk_from_sk\n");
    /* sk = rho || K || tr || s1 || s2 || t0 (FIPS 204 Alg. 24). rho is the public matrix seed and
     * the first 32 bytes of pk. The signing functions declassify it themselves after unpacking
     * (upstream sign.c); pk_from_sk does not, and expands the public matrix A from it by
     * rejection sampling (poly.c mld_rej_uniform), so the harness marks that slice public here,
     * like ek || H(ek) inside the ML-KEM decapsulation key. Nothing else of sk is marked. */
    PUBLIC(sk, 32);
    r = x->pk_from_sk(pk2, sk);
    PUBLIC(&r, sizeof r); PUBLIC(pk2, x->pk);
    if (r || memcmp(pk, pk2, x->pk)) { fprintf(stderr, "pk_from_sk failed\n"); goto out; }
    ret = 0;
out:
    free(pk); free(pk2); free(sk); free(sig);
    return ret;
}

/* FAEST: signing with caller-supplied randomness rho (secret-grade input, marked secret) and
 * the key-pair validation (its 0/1 result is the public return value). */
static int run_faest_ext(void) {
    uint8_t pk[NC_FAEST_128F_PUBLICKEYBYTES], sk[NC_FAEST_128F_SECRETKEYBYTES], rho[16];
    uint8_t *sig = malloc(NC_FAEST_128F_BYTES);
    size_t sl = 0;
    int r, ret = 2;
    if (!sig) return 2;
    r = nc_faest_128f_keypair(pk, sk);
    PUBLIC(pk, sizeof pk); PUBLIC(&r, sizeof r);
    if (r) goto out;
    SECRET(sk, sizeof sk);
    poisoned_rng(rho, sizeof rho);
    fprintf(stderr, "[ct] sign_with_randomness\n");
    r = nc_faest_128f_sign_with_randomness(sig, &sl, MSG, sizeof MSG, sk, rho, sizeof rho);
    PUBLIC(sig, NC_FAEST_128F_BYTES); PUBLIC(&sl, sizeof sl); PUBLIC(&r, sizeof r);
    if (r || nc_faest_128f_verify(sig, sl, MSG, sizeof MSG, pk)) { fprintf(stderr, "sign failed\n"); goto out; }
    fprintf(stderr, "[ct] sign_with_randomness (rholen = 0, deterministic)\n");
    r = nc_faest_128f_sign_with_randomness(sig, &sl, MSG, sizeof MSG, sk, NULL, 0);
    PUBLIC(sig, NC_FAEST_128F_BYTES); PUBLIC(&sl, sizeof sl); PUBLIC(&r, sizeof r);
    if (r || nc_faest_128f_verify(sig, sl, MSG, sizeof MSG, pk)) { fprintf(stderr, "sign failed\n"); goto out; }
    fprintf(stderr, "[ct] validate_keypair\n");
    r = nc_faest_128f_validate_keypair(pk, sk);
    PUBLIC(&r, sizeof r);
    if (r) { fprintf(stderr, "validate_keypair failed\n"); goto out; }
    fprintf(stderr, "[ct] validate_keypair (public key that does not belong to sk)\n");
    pk[sizeof pk - 1] ^= 1;
    r = nc_faest_128f_validate_keypair(pk, sk);
    PUBLIC(&r, sizeof r);
    if (!r) { fprintf(stderr, "validate_keypair accepted a wrong public key\n"); goto out; }
    ret = 0;
out:
    free(sig);
    return ret;
}

static int run_symmetric(const char *t) {
    uint8_t key[32], nonce[24], buf[256], out[256 + 32], tag[32];
    size_t olen;
    memset(nonce, 1, sizeof nonce); memset(buf, 2, sizeof buf);
    poisoned_rng(key, sizeof key);              /* key secret */
    SECRET(buf, sizeof buf);                    /* plaintext secret too */
    if (!strcmp(t, "ascon_aead128")) {
        nc_ascon_aead128_encrypt(out, &olen, buf, 100, nonce, 7, nonce, key);
        PUBLIC(out, sizeof out);
        return nc_ascon_aead128_decrypt(buf, &olen, out, 116, nonce, 7, nonce, key) ? 2 : 0;
    }
    if (!strcmp(t, "ascon_hash256")) { nc_ascon_hash256(out, buf, 100); return 0; }
    /* SP 800-232 Sec. 4.2 options: nonce masking (k = K1 || K2, both secret) and a truncated
     * tag; encrypt, decrypt (accept), decrypt with a forged tag (reject + wipe), for the
     * 32-byte and the 16-byte key and for a short and a block-aligned message. */
    if (!strcmp(t, "ascon_aead128_ex")) {
        uint8_t k2[NC_ASCON_AEAD128_NM_KEYBYTES];
        static const size_t KL[2] = {NC_ASCON_AEAD128_NM_KEYBYTES, 16}, TL[2] = {8, 16}, ML[2] = {100, 32};
        poisoned_rng(k2, sizeof k2);
        for (int v = 0; v < 2; v++) {
            int r1, r2;
            SECRET(buf, sizeof buf);
            if (nc_ascon_aead128_encrypt_ex(out, &olen, buf, ML[v], nonce, 7, nonce, k2, KL[v], TL[v])) return 2;
            PUBLIC(out, sizeof out);
            r1 = nc_ascon_aead128_decrypt_ex(buf, &olen, out, ML[v] + TL[v], nonce, 7, nonce, k2, KL[v], TL[v]);
            out[ML[v] + 1] ^= 4;
            r2 = nc_ascon_aead128_decrypt_ex(buf, &olen, out, ML[v] + TL[v], nonce, 7, nonce, k2, KL[v], TL[v]);
            if (r1 != 0 || r2 == 0) return 2;
        }
        return 0;
    }
    /* incremental hash / XOF / CXOF and the one-shot XOF / CXOF: the input is secret (e.g. a key
     * being hashed), the customization string and all lengths are public */
    if (!strcmp(t, "ascon_hash_inc")) {
        nc_ascon_hash_ctx h;
        int r = 0;
        r |= nc_ascon_hash256_init(&h);
        r |= nc_ascon_hash256_update(&h, buf, 3);
        r |= nc_ascon_hash256_update(&h, buf + 3, 61);
        r |= nc_ascon_hash256_update(&h, buf + 64, 36);
        r |= nc_ascon_hash256_final(&h, out);
        r |= nc_ascon_xof128_init(&h);
        r |= nc_ascon_xof128_absorb(&h, buf, 5);
        r |= nc_ascon_xof128_absorb(&h, buf + 5, 95);
        r |= nc_ascon_xof128_squeeze(&h, out, 7);
        r |= nc_ascon_xof128_squeeze(&h, out + 7, 70);
        r |= nc_ascon_cxof128_init(&h, nonce, 9);
        r |= nc_ascon_cxof128_absorb(&h, buf, 100);
        r |= nc_ascon_cxof128_squeeze(&h, out, 64);
        nc_ascon_hash_clear(&h);
        r |= nc_ascon_xof128(out, 50, buf, 100);
        r |= nc_ascon_cxof128(out, 50, buf, 100, nonce, 9);
        return r ? 2 : 0;
    }
    if (!strcmp(t, "rijndael256")) {
        nc_rijndael256_ctx c;
        nc_rijndael256_init(&c, key, 32);
        nc_rijndael256_encrypt_block(&c, out, buf);
        nc_rijndael256_decrypt_block(&c, out, buf);
        nc_rijndael256_clear(&c);
        return 0;
    }
    if (!strcmp(t, "hctr2_aes256")) {
        nc_accordion_hctr2_aes256_encrypt(key, nonce, 8, buf, out, 100);
        PUBLIC(out, 100);
        return nc_accordion_hctr2_aes256_decrypt(key, nonce, 8, out, buf, 100) ? 2 : 0;
    }
    /* accordion extensions: secret key(s) and plaintext, public tweak/length; 100 bytes =
     * non-multiple of both block sizes (partial-block padding path) */
    if (!strcmp(t, "chctr2_aes128") || !strcmp(t, "chctr2_aes256") || !strcmp(t, "hctr2_r256")) {
        uint8_t k2[64];
        int r;
        poisoned_rng(k2, sizeof k2);
        if (!strcmp(t, "hctr2_r256")) {
            nc_accordion_hctr2_r256_encrypt(k2, nonce, 8, buf, out, 100);
            PUBLIC(out, 100);
            r = nc_accordion_hctr2_r256_decrypt(k2, nonce, 8, out, buf, 100);
        } else if (!strcmp(t, "chctr2_aes128")) {
            nc_accordion_chctr2_aes128_encrypt(k2, nonce, 8, buf, out, 100);
            PUBLIC(out, 100);
            r = nc_accordion_chctr2_aes128_decrypt(k2, nonce, 8, out, buf, 100);
        } else {
            nc_accordion_chctr2_aes256_encrypt(k2, nonce, 8, buf, out, 100);
            PUBLIC(out, 100);
            r = nc_accordion_chctr2_aes256_decrypt(k2, nonce, 8, out, buf, 100);
        }
        return r ? 2 : 0;
    }
    if (!strcmp(t, "wgcm")) {
        nc_wgcm_encrypt(key, 32, nonce, 24, nonce, 5, buf, 100, out, tag, 32);
        PUBLIC(out, 100); PUBLIC(tag, 32);
        return nc_wgcm_decrypt(key, 32, nonce, 24, nonce, 5, out, 100, buf, tag, 32) ? 2 : 0;
    }
    /* wgcm per-profile targets: encrypt, decrypt (accept), decrypt with forged tag (reject),
     * and the raw profile hash with a secret key H and secret blocks. */
    if (!strncmp(t, "wgcm_", 5)) {
        int prof = !strcmp(t, "wgcm_wghash") ? NC_WGCM_PROFILE_WGHASH :
                   !strcmp(t, "wgcm_dggp")   ? NC_WGCM_PROFILE_DGGP :
                   !strcmp(t, "wgcm_avanzi") ? NC_WGCM_PROFILE_AVANZI : -1;
        uint8_t h[32], hout[32], aad[37];
        int r1, r2;
        if (prof < 0) return -1;
        /* 37 bytes of public associated data in a buffer of its own. (Until 2026-12-19 this passed
         * the 24-byte nonce array with length 37, i.e. read 13 bytes of whatever followed it on the
         * stack; when that was a buffer the decryption writes, the tag check failed and the target
         * returned 2 - seen with clang, not with GCC. A harness bug, not a library one.) */
        memset(aad, 3, sizeof aad);
        nc_wgcm_encrypt_profile(prof, key, 32, nonce, 24, aad, sizeof aad, buf, 100, out, tag, 24);
        PUBLIC(out, 100); PUBLIC(tag, 24);
        r1 = nc_wgcm_decrypt_profile(prof, key, 32, nonce, 24, aad, sizeof aad, out, 100, buf, tag, 24);
        tag[3] ^= 1;
        r2 = nc_wgcm_decrypt_profile(prof, key, 32, nonce, 24, aad, sizeof aad, out, 100, buf, tag, 24);
        poisoned_rng(h, sizeof h);
        nc_wgcm_hash(prof, h, buf, 3, hout);
        return (r1 == 0 && r2 != 0) ? 0 : 2;
    }
    return -1;
}

int main(int argc, char **argv) {
    static const char *SYM[] = {"ascon_aead128", "ascon_aead128_ex", "ascon_hash256", "ascon_hash_inc",
                                "rijndael256", "hctr2_aes256",
                                "chctr2_aes128", "chctr2_aes256", "hctr2_r256", "wgcm",
                                "wgcm_wghash", "wgcm_dggp", "wgcm_avanzi"};
    if (argc < 2 || !strcmp(argv[1], "list")) {
        for (size_t i = 0; i < sizeof SIGS / sizeof *SIGS; i++) printf("%s\n", SIGS[i].name);
        for (size_t i = 0; i < sizeof MLDSAXS / sizeof *MLDSAXS; i++) printf("%s\n", MLDSAXS[i].name);
        printf("faest_128f_ext\n");
        for (size_t i = 0; i < sizeof HQCS / sizeof *HQCS; i++) printf("%s\n", HQCS[i].name);
        for (size_t i = 0; i < sizeof MLKEMS / sizeof *MLKEMS; i++) printf("%s\n", MLKEMS[i].name);
        for (size_t i = 0; i < sizeof SYM / sizeof *SYM; i++) printf("%s\n", SYM[i]);
        return 0;
    }
    int phase = argc > 2 ? atoi(argv[2]) : 0;   /* 0 = keygen+sign, 1 = keygen only, 2 = sign only */
    nc_randombytes_set_hook(poisoned_rng);
    for (size_t i = 0; i < sizeof HQCS / sizeof *HQCS; i++)
        if (!strcmp(argv[1], HQCS[i].name)) return run_hqc(&HQCS[i]);
    for (size_t i = 0; i < sizeof MLDSAXS / sizeof *MLDSAXS; i++)
        if (!strcmp(argv[1], MLDSAXS[i].name)) return run_mldsa_ext(&MLDSAXS[i]);
    if (!strcmp(argv[1], "faest_128f_ext")) return run_faest_ext();
    for (size_t i = 0; i < sizeof MLKEMS / sizeof *MLKEMS; i++)
        if (!strcmp(argv[1], MLKEMS[i].name)) return run_mlkem(&MLKEMS[i]);
    for (size_t i = 0; i < sizeof SIGS / sizeof *SIGS; i++)
        if (!strcmp(argv[1], SIGS[i].name))
            return run_sig(SIGS[i].kp, SIGS[i].sg, SIGS[i].vf, SIGS[i].pk, SIGS[i].sk, SIGS[i].sig, phase);
    int r = run_symmetric(argv[1]);
    if (r < 0) fprintf(stderr, "unknown target %s\n", argv[1]);
    return r < 0 ? 2 : r;
}
