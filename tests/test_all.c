/* Links every scheme into one executable (proves there are no symbol clashes)
 * and runs one keygen/sign/verify (or KEM / AEAD) round trip per scheme. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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

static int failures = 0;
static int failing_rng(uint8_t *b, size_t n) { (void)b; (void)n; return NC_ERR; }

#define SIG_TEST(label, pfx, PFX)                                                   \
    do {                                                                            \
        uint8_t *pk = malloc(PFX##_PUBLICKEYBYTES), *sk = malloc(PFX##_SECRETKEYBYTES); \
        uint8_t *sig = malloc(PFX##_BYTES);                                         \
        const uint8_t msg[] = "libnewciphers all-in-one test";                     \
        size_t siglen = 0;                                                          \
        int ok = pk && sk && sig && pfx##_keypair(pk, sk) == 0 &&                   \
                 pfx##_sign(sig, &siglen, msg, sizeof msg, sk) == 0 &&              \
                 pfx##_verify(sig, siglen, msg, sizeof msg, pk) == 0;               \
        if (ok) { sig[0] ^= 1; ok = pfx##_verify(sig, siglen, msg, sizeof msg, pk) != 0; } \
        printf("%-22s %s (pk %u B, sig %u B)\n", label, ok ? "OK  " : "FAIL",       \
               (unsigned)PFX##_PUBLICKEYBYTES, (unsigned)siglen);                  \
        failures += !ok;                                                            \
        free(pk); free(sk); free(sig);                                              \
    } while (0)

int main(void) {
    /* Ascon-AEAD128 */
    {
        uint8_t k[16] = {1}, n[16] = {2}, m[40] = "ascon", c[40 + 16], d[40];
        size_t clen = 0, dlen = 0;
        int ok = nc_ascon_aead128_encrypt(c, &clen, m, sizeof m, NULL, 0, n, k) == 0 &&
                 nc_ascon_aead128_decrypt(d, &dlen, c, clen, NULL, 0, n, k) == 0 &&
                 dlen == sizeof m && memcmp(d, m, sizeof m) == 0;
        printf("%-22s %s\n", "Ascon-AEAD128", ok ? "OK  " : "FAIL");
        failures += !ok;
    }
    /* HQC-1 KEM */
    {
        uint8_t *pk = malloc(NC_HQC_1_PUBLICKEYBYTES), *sk = malloc(NC_HQC_1_SECRETKEYBYTES);
        uint8_t *ct = malloc(NC_HQC_1_CIPHERTEXTBYTES), ss1[NC_HQC_1_BYTES], ss2[NC_HQC_1_BYTES];
        int ok = nc_hqc_1_keypair(pk, sk) == 0 && nc_hqc_1_encaps(ct, ss1, pk) == 0 &&
                 nc_hqc_1_decaps(ss2, ct, sk) == 0 && memcmp(ss1, ss2, sizeof ss1) == 0;
        printf("%-22s %s\n", "HQC-1", ok ? "OK  " : "FAIL");
        failures += !ok;
        free(pk); free(sk); free(ct);
    }
    /* ML-KEM-768 (FIPS 203) */
    {
        uint8_t pk[NC_MLKEM_768_PUBLICKEYBYTES], sk[NC_MLKEM_768_SECRETKEYBYTES];
        uint8_t ct[NC_MLKEM_768_CIPHERTEXTBYTES], ss1[NC_MLKEM_768_BYTES], ss2[NC_MLKEM_768_BYTES];
        int ok = nc_mlkem_768_keypair(pk, sk) == 0 && nc_mlkem_768_encaps(ct, ss1, pk) == 0 &&
                 nc_mlkem_768_decaps(ss2, ct, sk) == 0 && memcmp(ss1, ss2, sizeof ss1) == 0;
        printf("%-22s %s\n", "ML-KEM-768", ok ? "OK  " : "FAIL");
        failures += !ok;
    }
    SIG_TEST("ML-DSA-65", nc_mldsa_65, NC_MLDSA_65);
    SIG_TEST("SLH-DSA-SHA2-128f", nc_slhdsa_sha2_128f, NC_SLHDSA_SHA2_128F);
    SIG_TEST("SLH-DSA-SHAKE-128f", nc_slhdsa_shake_128f, NC_SLHDSA_SHAKE_128F);
    SIG_TEST("FAEST-128s", nc_faest_128s, NC_FAEST_128S);
    SIG_TEST("MAYO-1", nc_mayo_mayo_1, NC_MAYO_MAYO_1);
    SIG_TEST("UOV-Ip", nc_uov_ip, NC_UOV_IP);
    SIG_TEST("QR-UOV 1q127L3", nc_qruov_1q127l3_aes, NC_QRUOV_1Q127L3_AES);
    SIG_TEST("SNOVA I_K", nc_snova_i_k, NC_SNOVA_I_K);
    SIG_TEST("MQOM cat1 gf16 fast", nc_mqom_cat1_gf16_fast_ct, NC_MQOM_CAT1_GF16_FAST_CT);
    SIG_TEST("SDitH cat1 short", nc_sdith_cat1_short, NC_SDITH_CAT1_SHORT);
    SIG_TEST("SQIsign lvl1", nc_sqisign_lvl1, NC_SQISIGN_LVL1);
    /* Rijndael-256 block round trip */
    {
        nc_rijndael256_ctx ctx;
        uint8_t k[32] = {7}, p[32] = {9}, c[32], d[32];
        int ok = nc_rijndael256_init(&ctx, k, 32) == 0;
        nc_rijndael256_encrypt_block(&ctx, c, p);
        nc_rijndael256_decrypt_block(&ctx, d, c);
        ok = ok && memcmp(p, d, 32) == 0 && memcmp(p, c, 32) != 0;
        nc_rijndael256_clear(&ctx);
        printf("%-22s %s\n", "Rijndael-256", ok ? "OK  " : "FAIL");
        failures += !ok;
    }
    /* HCTR2-AES256 (accordion baseline) */
    {
        uint8_t k[32] = {3}, tw[8] = {1}, p[100], c[100], d[100];
        memset(p, 0x5a, sizeof p);
        int ok = nc_accordion_hctr2_aes256_encrypt(k, tw, sizeof tw, p, c, sizeof p) == 0 &&
                 nc_accordion_hctr2_aes256_decrypt(k, tw, sizeof tw, c, d, sizeof p) == 0 &&
                 memcmp(p, d, sizeof p) == 0;
        printf("%-22s %s\n", "HCTR2-AES256", ok ? "OK  " : "FAIL");
        failures += !ok;
    }
    /* wGCM (provisional construction) */
    {
        uint8_t k[32] = {4}, n[24] = {5}, a[5] = "aad", p[70], c[70], d[70], tag[32];
        memset(p, 0x33, sizeof p);
        int ok = nc_wgcm_encrypt(k, 32, n, 24, a, sizeof a, p, sizeof p, c, tag, 32) == 0 &&
                 nc_wgcm_decrypt(k, 32, n, 24, a, sizeof a, c, sizeof p, d, tag, 32) == 0 &&
                 memcmp(p, d, sizeof p) == 0;
        tag[0] ^= 1;
        ok = ok && nc_wgcm_decrypt(k, 32, n, 24, a, sizeof a, c, sizeof p, d, tag, 32) != 0;
        printf("%-22s %s\n", "wGCM (provisional)", ok ? "OK  " : "FAIL");
        failures += !ok;
    }
    /* A failing RNG must make every key generation and every encapsulation fail: no scheme may
     * carry on with an unfilled or constant seed (FAEST upstream used to ignore the error). */
#define RNG_FAIL_KEYPAIR(label, pfx, PFX)                                           \
    do {                                                                            \
        uint8_t *pk = calloc(1, PFX##_PUBLICKEYBYTES), *sk = calloc(1, PFX##_SECRETKEYBYTES); \
        nc_randombytes_set_hook(failing_rng);                                       \
        int ok = pk && sk && pfx##_keypair(pk, sk) != 0;                            \
        nc_randombytes_set_hook(NULL);                                              \
        if (!ok) printf("%-22s FAIL (keypair ignores an RNG failure)\n", label);    \
        rng_fail_failures += !ok;                                                   \
        free(pk); free(sk);                                                         \
    } while (0)
#define RNG_FAIL_ENCAPS(label, pfx, PFX)                                            \
    do {                                                                            \
        uint8_t *pk = malloc(PFX##_PUBLICKEYBYTES), *sk = malloc(PFX##_SECRETKEYBYTES); \
        uint8_t *ct = malloc(PFX##_CIPHERTEXTBYTES), ss[PFX##_BYTES];               \
        int ok = pk && sk && ct && pfx##_keypair(pk, sk) == 0;                      \
        nc_randombytes_set_hook(failing_rng);                                       \
        ok = ok && pfx##_encaps(ct, ss, pk) != 0;                                   \
        nc_randombytes_set_hook(NULL);                                              \
        if (!ok) printf("%-22s FAIL (encaps ignores an RNG failure)\n", label);     \
        rng_fail_failures += !ok;                                                   \
        free(pk); free(sk); free(ct);                                               \
    } while (0)
    {
        int rng_fail_failures = 0;
        RNG_FAIL_KEYPAIR("ML-KEM-768", nc_mlkem_768, NC_MLKEM_768);
        RNG_FAIL_ENCAPS("ML-KEM-768", nc_mlkem_768, NC_MLKEM_768);
        RNG_FAIL_KEYPAIR("HQC-1", nc_hqc_1, NC_HQC_1);
        RNG_FAIL_ENCAPS("HQC-1", nc_hqc_1, NC_HQC_1);
        RNG_FAIL_KEYPAIR("ML-DSA-65", nc_mldsa_65, NC_MLDSA_65);
        RNG_FAIL_KEYPAIR("SLH-DSA-SHA2-128f", nc_slhdsa_sha2_128f, NC_SLHDSA_SHA2_128F);
        RNG_FAIL_KEYPAIR("SLH-DSA-SHAKE-128f", nc_slhdsa_shake_128f, NC_SLHDSA_SHAKE_128F);
        RNG_FAIL_KEYPAIR("FAEST-128s", nc_faest_128s, NC_FAEST_128S);
        RNG_FAIL_KEYPAIR("MAYO-1", nc_mayo_mayo_1, NC_MAYO_MAYO_1);
        RNG_FAIL_KEYPAIR("UOV-Ip", nc_uov_ip, NC_UOV_IP);
        RNG_FAIL_KEYPAIR("QR-UOV 1q127L3", nc_qruov_1q127l3_aes, NC_QRUOV_1Q127L3_AES);
        RNG_FAIL_KEYPAIR("SNOVA I_K", nc_snova_i_k, NC_SNOVA_I_K);
        RNG_FAIL_KEYPAIR("MQOM cat1 gf16 fast", nc_mqom_cat1_gf16_fast_ct, NC_MQOM_CAT1_GF16_FAST_CT);
        RNG_FAIL_KEYPAIR("SDitH cat1 short", nc_sdith_cat1_short, NC_SDITH_CAT1_SHORT);
        RNG_FAIL_KEYPAIR("SQIsign lvl1", nc_sqisign_lvl1, NC_SQISIGN_LVL1);
        printf("%-22s %s\n", "RNG failure propagates", rng_fail_failures ? "FAIL" : "OK  ");
        failures += rng_fail_failures;
    }
    printf("%s\n", failures ? "SOME SCHEMES FAILED" : "ALL OK");
    return failures != 0;
}
