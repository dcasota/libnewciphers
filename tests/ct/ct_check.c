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
    SIG("uov_ip", nc_uov_ip, NC_UOV_IP),
    SIG("uov_is", nc_uov_is, NC_UOV_IS),
    SIG("uov_ip_pkc_skc", nc_uov_ip_pkc_skc, NC_UOV_IP_PKC_SKC),
    SIG("qruov_1q127l3_aes", nc_qruov_1q127l3_aes, NC_QRUOV_1Q127L3_AES),
    SIG("qruov_1q31l3_shake", nc_qruov_1q31l3_shake, NC_QRUOV_1Q31L3_SHAKE),
    SIG("qruov_1q7l10_aes", nc_qruov_1q7l10_aes, NC_QRUOV_1Q7L10_AES),
    SIG("snova_i_k", nc_snova_i_k, NC_SNOVA_I_K),
    SIG("snova_i_s", nc_snova_i_s, NC_SNOVA_I_S),
    SIG("mqom_gf16_fast_ct", nc_mqom_cat1_gf16_fast_ct, NC_MQOM_CAT1_GF16_FAST_CT),
    SIG("mqom_gf2_shorter_ct", nc_mqom_cat1_gf2_shorter_ct, NC_MQOM_CAT1_GF2_SHORTER_CT),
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

static int run_hqc(void) {
    uint8_t *pk = malloc(NC_HQC_1_PUBLICKEYBYTES), *sk = malloc(NC_HQC_1_SECRETKEYBYTES);
    uint8_t *ct = malloc(NC_HQC_1_CIPHERTEXTBYTES), ss1[NC_HQC_1_BYTES], ss2[NC_HQC_1_BYTES];
    int r = 2;
    if (!pk || !sk || !ct) goto out;
    fprintf(stderr, "[ct] keypair\n");
    if (nc_hqc_1_keypair(pk, sk)) goto out;
    PUBLIC(pk, NC_HQC_1_PUBLICKEYBYTES);
    fprintf(stderr, "[ct] encaps\n");
    r = nc_hqc_1_encaps(ct, ss1, pk);
    PUBLIC(ct, NC_HQC_1_CIPHERTEXTBYTES); PUBLIC(&r, sizeof r);
    if (r) { r = 2; goto out; }
    fprintf(stderr, "[ct] decaps\n");
    r = nc_hqc_1_decaps(ss2, ct, sk);
    PUBLIC(&r, sizeof r);
    r = r ? 2 : 0;
out:
    free(pk); free(sk); free(ct);
    return r;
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
    if (!strcmp(t, "rijndael256")) {
        nc_rijndael256_ctx c;
        nc_rijndael256_init(&c, key, 32);
        nc_rijndael256_encrypt_block(&c, out, buf);
        nc_rijndael256_decrypt_block(&c, out, buf);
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
        uint8_t h[32], hout[32];
        int r1, r2;
        if (prof < 0) return -1;
        nc_wgcm_encrypt_profile(prof, key, 32, nonce, 24, nonce, 37, buf, 100, out, tag, 24);
        PUBLIC(out, 100); PUBLIC(tag, 24);
        r1 = nc_wgcm_decrypt_profile(prof, key, 32, nonce, 24, nonce, 37, out, 100, buf, tag, 24);
        tag[3] ^= 1;
        r2 = nc_wgcm_decrypt_profile(prof, key, 32, nonce, 24, nonce, 37, out, 100, buf, tag, 24);
        poisoned_rng(h, sizeof h);
        nc_wgcm_hash(prof, h, buf, 3, hout);
        return (r1 == 0 && r2 != 0) ? 0 : 2;
    }
    return -1;
}

int main(int argc, char **argv) {
    static const char *SYM[] = {"ascon_aead128", "ascon_hash256", "rijndael256", "hctr2_aes256",
                                "chctr2_aes128", "chctr2_aes256", "hctr2_r256", "wgcm",
                                "wgcm_wghash", "wgcm_dggp", "wgcm_avanzi"};
    if (argc < 2 || !strcmp(argv[1], "list")) {
        for (size_t i = 0; i < sizeof SIGS / sizeof *SIGS; i++) printf("%s\n", SIGS[i].name);
        printf("hqc_1\n");
        for (size_t i = 0; i < sizeof MLKEMS / sizeof *MLKEMS; i++) printf("%s\n", MLKEMS[i].name);
        for (size_t i = 0; i < sizeof SYM / sizeof *SYM; i++) printf("%s\n", SYM[i]);
        return 0;
    }
    int phase = argc > 2 ? atoi(argv[2]) : 0;   /* 0 = keygen+sign, 1 = keygen only, 2 = sign only */
    nc_randombytes_set_hook(poisoned_rng);
    if (!strcmp(argv[1], "hqc_1")) return run_hqc();
    for (size_t i = 0; i < sizeof MLKEMS / sizeof *MLKEMS; i++)
        if (!strcmp(argv[1], MLKEMS[i].name)) return run_mlkem(&MLKEMS[i]);
    for (size_t i = 0; i < sizeof SIGS / sizeof *SIGS; i++)
        if (!strcmp(argv[1], SIGS[i].name))
            return run_sig(SIGS[i].kp, SIGS[i].sg, SIGS[i].vf, SIGS[i].pk, SIGS[i].sk, SIGS[i].sig, phase);
    int r = run_symmetric(argv[1]);
    if (r < 0) fprintf(stderr, "unknown target %s\n", argv[1]);
    return r < 0 ? 2 : r;
}
