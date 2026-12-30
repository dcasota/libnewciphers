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
#include "nc_rijndael256.h"
#include "nc_accordion.h"
#include "nc_wgcm.h"
#include "nc_hash.h"
#include "nc_kdf.h"
#include "nc_aead.h"
#include "nc_x25519.h"
#include "nc_ecdh.h"
#include "nc_hybrid.h"
#include "nc_hpke.h"
#include "nc_keys.h"
#include "nc_lms.h"

static int failures = 0;
static int failing_rng(uint8_t *b, size_t n) { (void)b; (void)n; return NC_ERR; }

/* hex text (even length, lower case) -> bytes; 1 on success */
static int hex_in(uint8_t *out, const char *h)
{
    size_t i;
    for (i = 0; h[2 * i]; i++) {
        int v = 0, j;
        for (j = 0; j < 2; j++) {
            char c = h[2 * i + (size_t)j];
            v = v * 16 + (c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -256);
        }
        if (v < 0) return 0;
        out[i] = (uint8_t)v;
    }
    return 1;
}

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

/* Two-party key agreement: both sides must arrive at the same secret. */
#define DH_TEST(label, pfx, PFX)                                                    \
    do {                                                                            \
        uint8_t pka[PFX##_PUBLICKEYBYTES], ska[PFX##_SECRETKEYBYTES];               \
        uint8_t pkb[PFX##_PUBLICKEYBYTES], skb[PFX##_SECRETKEYBYTES];               \
        uint8_t ssa[PFX##_BYTES], ssb[PFX##_BYTES];                                 \
        int ok = pfx##_keypair(pka, ska) == 0 && pfx##_keypair(pkb, skb) == 0 &&    \
                 pfx##_shared_secret(ssa, ska, pkb) == 0 &&                         \
                 pfx##_shared_secret(ssb, skb, pka) == 0 &&                         \
                 memcmp(ssa, ssb, sizeof ssa) == 0 && memcmp(pka, pkb, sizeof pka) != 0; \
        printf("%-22s %s\n", label, ok ? "OK  " : "FAIL");                          \
        failures += !ok;                                                            \
    } while (0)

/* KEM-shaped round trip (hybrid KEM / TLS hybrid groups); a modified ciphertext must not
 * give the same secret. */
#define KEM_TEST(label, pfx, PFX)                                                   \
    do {                                                                            \
        uint8_t *pk = malloc(PFX##_PUBLICKEYBYTES), *sk = malloc(PFX##_SECRETKEYBYTES); \
        uint8_t *ct = malloc(PFX##_CIPHERTEXTBYTES), ss1[PFX##_BYTES], ss2[PFX##_BYTES]; \
        int ok = pk && sk && ct && pfx##_keypair(pk, sk) == 0 &&                    \
                 pfx##_encaps(ct, ss1, pk) == 0 && pfx##_decaps(ss2, ct, sk) == 0 && \
                 memcmp(ss1, ss2, sizeof ss1) == 0;                                 \
        if (ok) {                                                                   \
            ct[0] ^= 1;                                                             \
            ok = pfx##_decaps(ss2, ct, sk) != 0 || memcmp(ss1, ss2, sizeof ss1) != 0; \
        }                                                                           \
        printf("%-22s %s\n", label, ok ? "OK  " : "FAIL");                          \
        failures += !ok;                                                            \
        free(pk); free(sk); free(ct);                                               \
    } while (0)

/* HPKE Base mode: single-shot seal / open; a modified ciphertext must be refused. */
static int hpke_roundtrip(uint16_t kem, uint16_t kdf, uint16_t aead)
{
    nc_hpke_suite suite;
    uint8_t *pk = malloc(NC_HPKE_MAX_NPK), *enc = malloc(NC_HPKE_MAX_NENC);
    uint8_t sk[NC_HPKE_MAX_NSK], ct[40 + NC_HPKE_NT], back[40];
    static const uint8_t pt[40] = "libnewciphers all-in-one HPKE test";
    static const uint8_t info[4] = {'i', 'n', 'f', 'o'}, aad[3] = {'a', 'a', 'd'};
    size_t npk = nc_hpke_kem_npk(kem), nsk = nc_hpke_kem_nsk(kem), nenc = nc_hpke_kem_nenc(kem);
    int ok;
    suite.kem = kem;
    suite.kdf = kdf;
    suite.aead = aead;
    ok = pk && enc && nc_hpke_suite_is_supported(&suite) == 1 &&
         nc_hpke_generate_key_pair(kem, pk, sk) == 0 &&
         nc_hpke_seal(&suite, enc, ct, pk, npk, info, sizeof info, aad, sizeof aad, pt, sizeof pt) == 0 &&
         nc_hpke_open(&suite, back, enc, nenc, sk, nsk, info, sizeof info, aad, sizeof aad, ct, sizeof ct) == 0 &&
         memcmp(back, pt, sizeof pt) == 0;
    if (ok) {
        ct[0] ^= 1;
        ok = nc_hpke_open(&suite, back, enc, nenc, sk, nsk, info, sizeof info, aad, sizeof aad, ct, sizeof ct) != 0;
    }
    free(pk); free(enc);
    return ok;
}

/* nc_keys: an ML-KEM-768 private key through PKCS#8 and PEM and back, its public key through
 * SubjectPublicKeyInfo, then the PKCS#8 structure through the envelope layer: wrapped to an
 * HPKE recipient (default suite), unwrapped, re-wrapped under an AES-256-KWP key-encryption
 * key and unwrapped again. With rng_must_fail the wrapped-to-HPKE steps are repeated with a
 * failing random generator and have to report an error. Returns 1 if everything is as expected. */
static int keys_roundtrip(int rng_must_fail)
{
    static const nc_keys_suite SUITE = NC_KEYS_SUITE_DEFAULT;
    uint8_t *pk = malloc(NC_MLKEM_768_PUBLICKEYBYTES), *sk = malloc(NC_MLKEM_768_SECRETKEYBYTES);
    uint8_t *rpk = malloc(NC_HPKE_MAX_NPK), rsk[NC_HPKE_MAX_NSK], kek[NC_KEYS_WRAP_KEKBYTES];
    uint8_t *der = NULL, *der2 = NULL, *spki = NULL, *w1 = NULL, *w2 = NULL, *key = NULL;
    char *pem = NULL;
    const uint8_t *p = NULL;
    size_t derlen = 0, der2len = 0, pemlen = 0, spkilen = 0, plen = 0, n1 = 0, n2 = 0, kl = 0, cap;
    nc_keys_private prv, got;
    nc_keys_wrap_to to_hpke, to_kek;
    nc_keys_unwrap_with with_sk, with_kek;
    nc_keys_wrap_meta meta;
    nc_keys_wrapped_info info;
    nc_keys_alg alg = NC_KEYS_ALG_NONE;
    int ok;

    ok = pk && sk && rpk && nc_mlkem_768_keypair(pk, sk) == 0;
    /* PKCS#8 (expandedKey form, with the public key) -> PEM -> DER -> fields */
    memset(&prv, 0, sizeof prv);
    prv.alg = NC_KEYS_ALG_MLKEM_768;
    prv.form = NC_KEYS_FORM_EXPANDED;
    prv.key = sk;
    prv.key_len = NC_MLKEM_768_SECRETKEYBYTES;
    prv.pub = pk;
    prv.pub_len = NC_MLKEM_768_PUBLICKEYBYTES;
    if (ok) {
        derlen = nc_keys_pkcs8_len(&prv);
        pemlen = nc_keys_pem_len(NC_KEYS_PEM_PRIVATE, derlen);
        der = malloc(derlen + 1);
        der2 = malloc(derlen + 1);
        pem = malloc(pemlen + 1);
        ok = derlen != 0 && pemlen != 0 && der && der2 && pem;
    }
    ok = ok && nc_keys_pkcs8_encode(&prv, der, derlen, &derlen) == 0 &&
         nc_keys_pem_encode(NC_KEYS_PEM_PRIVATE, der, derlen, pem, pemlen + 1, &pemlen) == 0 &&
         nc_keys_pem_decode(NC_KEYS_PEM_PRIVATE, pem, pemlen, der2, derlen, &der2len) == 0 &&
         der2len == derlen && memcmp(der, der2, derlen) == 0 &&
         nc_keys_pkcs8_decode(der2, der2len, &got) == 0 &&
         got.alg == NC_KEYS_ALG_MLKEM_768 && got.form == NC_KEYS_FORM_EXPANDED &&
         got.key_len == NC_MLKEM_768_SECRETKEYBYTES && memcmp(got.key, sk, got.key_len) == 0 &&
         got.pub_len == NC_MLKEM_768_PUBLICKEYBYTES && memcmp(got.pub, pk, got.pub_len) == 0;
    /* scheme import (libnc_keys_mlkem): the decoded key gives back the same key pair */
    if (ok) {
        uint8_t *ipk = malloc(NC_MLKEM_768_PUBLICKEYBYTES), *isk = malloc(NC_MLKEM_768_SECRETKEYBYTES);
        ok = ipk && isk && nc_keys_mlkem_import(&got, ipk, isk) == 0 &&
             memcmp(ipk, pk, NC_MLKEM_768_PUBLICKEYBYTES) == 0 &&
             memcmp(isk, sk, NC_MLKEM_768_SECRETKEYBYTES) == 0;
        free(ipk);
        free(isk);
    }
    /* SubjectPublicKeyInfo */
    if (ok) {
        spkilen = nc_keys_spki_len(NC_KEYS_ALG_MLKEM_768);
        spki = malloc(spkilen + 1);
        ok = spkilen != 0 && spki &&
             nc_keys_spki_encode(NC_KEYS_ALG_MLKEM_768, pk, NC_MLKEM_768_PUBLICKEYBYTES, spki, spkilen, &spkilen) == 0 &&
             nc_keys_spki_decode(spki, spkilen, &alg, &p, &plen) == 0 && alg == NC_KEYS_ALG_MLKEM_768 &&
             plen == NC_MLKEM_768_PUBLICKEYBYTES && memcmp(p, pk, plen) == 0;
    }
    /* envelope: wrap to an HPKE recipient, unwrap, re-wrap under a KEK, unwrap */
    ok = ok && nc_hpke_generate_key_pair(SUITE.kem, rpk, rsk) == 0 && nc_randombytes(kek, sizeof kek) == 0;
    memset(&to_hpke, 0, sizeof to_hpke);
    to_hpke.method = NC_KEYS_WRAP_HPKE_BASE;
    to_hpke.suite = SUITE;
    to_hpke.pk = rpk;
    to_hpke.pk_len = nc_hpke_kem_npk(SUITE.kem);
    memset(&to_kek, 0, sizeof to_kek);
    to_kek.method = NC_KEYS_WRAP_KWP;
    to_kek.kek = kek;
    memset(&with_sk, 0, sizeof with_sk);
    with_sk.sk = rsk;
    with_sk.sk_len = nc_hpke_kem_nsk(SUITE.kem);
    memset(&with_kek, 0, sizeof with_kek);
    with_kek.kek = kek;
    memset(&meta, 0, sizeof meta);
    meta.key_alg = NC_KEYS_ALG_MLKEM_768;
    meta.key_form = NC_KEYS_KEYFORM_PKCS8;
    meta.key_id = (const uint8_t *)"id";
    meta.key_id_len = 2;
    if (ok) {
        cap = nc_keys_wrapped_len(&to_hpke, meta.key_id_len, derlen);
        w1 = malloc(cap + 1);
        key = malloc(derlen + 64);
        ok = cap != 0 && w1 && key;
        if (ok && rng_must_fail) {
            nc_randombytes_set_hook(failing_rng);
            ok = nc_keys_wrap(&to_hpke, &meta, der, derlen, w1, cap, &n1) != 0;
            nc_randombytes_set_hook(NULL);
        }
        ok = ok && nc_keys_wrap(&to_hpke, &meta, der, derlen, w1, cap, &n1) == 0 && n1 != 0 && n1 <= cap &&
             nc_keys_unwrap(&with_sk, w1, n1, key, derlen + 64, &kl, &info) == 0 &&
             kl == derlen && memcmp(key, der, derlen) == 0 &&
             info.method == NC_KEYS_WRAP_HPKE_BASE && info.key_form == NC_KEYS_KEYFORM_PKCS8 &&
             info.key_alg == (unsigned)NC_KEYS_ALG_MLKEM_768;
    }
    if (ok) {
        cap = nc_keys_rewrap_bufsize(&to_kek, w1, n1);
        w2 = malloc(cap + 1);
        ok = cap != 0 && w2 &&
             nc_keys_rewrap(&with_sk, &to_kek, w1, n1, w2, cap, &n2) == 0 && n2 != 0 && n2 <= cap;
        kl = 0;
        ok = ok && nc_keys_unwrap(&with_kek, w2, n2, key, derlen + 64, &kl, &info) == 0 &&
             kl == derlen && memcmp(key, der, derlen) == 0 && info.method == NC_KEYS_WRAP_KWP;
    }
    if (ok && rng_must_fail) {
        /* KWP -> HPKE draws randomness for the new encapsulation */
        uint8_t *w3;
        size_t n3 = 0;
        cap = nc_keys_rewrap_bufsize(&to_hpke, w2, n2);
        w3 = malloc(cap + 1);
        ok = cap != 0 && w3 != NULL;
        nc_randombytes_set_hook(failing_rng);
        ok = ok && nc_keys_rewrap(&with_kek, &to_hpke, w2, n2, w3, cap, &n3) != 0;
        nc_randombytes_set_hook(NULL);
        free(w3);
    }
    if (ok) {
        /* a modified container must be refused */
        w2[n2 - 1] ^= 1;
        ok = nc_keys_unwrap(&with_kek, w2, n2, key, derlen + 64, &kl, NULL) != 0;
    }
    free(pk); free(sk); free(rpk); free(der); free(der2); free(pem); free(spki);
    free(w1); free(w2); free(key);
    return ok;
}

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
    /* FrodoKEM-640-AES KEM */
    {
        uint8_t *pk = malloc(NC_FRODOKEM_640_AES_PUBLICKEYBYTES), *sk = malloc(NC_FRODOKEM_640_AES_SECRETKEYBYTES);
        uint8_t *ct = malloc(NC_FRODOKEM_640_AES_CIPHERTEXTBYTES);
        uint8_t ss1[NC_FRODOKEM_640_AES_BYTES], ss2[NC_FRODOKEM_640_AES_BYTES];
        int ok = pk && sk && ct && nc_frodokem_640_aes_keypair(pk, sk) == 0 &&
                 nc_frodokem_640_aes_encaps(ct, ss1, pk) == 0 && nc_frodokem_640_aes_decaps(ss2, ct, sk) == 0 &&
                 memcmp(ss1, ss2, sizeof ss1) == 0;
        printf("%-22s %s\n", "FrodoKEM-640-AES", ok ? "OK  " : "FAIL");
        failures += !ok;
        free(pk); free(sk); free(ct);
    }
    /* Classic McEliece mceliece348864f (the fastest key generation of the ten sets) */
    {
        uint8_t *pk = malloc(NC_MCELIECE_348864F_PUBLICKEYBYTES), *sk = malloc(NC_MCELIECE_348864F_SECRETKEYBYTES);
        uint8_t ct[NC_MCELIECE_348864F_CIPHERTEXTBYTES], ss1[NC_MCELIECE_348864F_BYTES], ss2[NC_MCELIECE_348864F_BYTES];
        int ok = pk && sk && nc_mceliece_348864f_keypair(pk, sk) == 0 && nc_mceliece_348864f_encaps(ct, ss1, pk) == 0 &&
                 nc_mceliece_348864f_decaps(ss2, ct, sk) == 0 && memcmp(ss1, ss2, sizeof ss1) == 0;
        printf("%-22s %s\n", "mceliece348864f", ok ? "OK  " : "FAIL");
        failures += !ok;
        free(pk); free(sk);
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
    /* nc_hash: SHA-256 and SHA3-256 of "abc" (FIPS 180-4 / FIPS 202 examples) */
    {
        static const uint8_t SHA256_ABC[32] = {
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
            0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad};
        static const uint8_t SHA3_256_ABC[32] = {
            0x3a, 0x98, 0x5d, 0xa7, 0x4f, 0xe2, 0x25, 0xb2, 0x04, 0x5c, 0x17, 0x2d, 0x6b, 0xd3, 0x90, 0xbd,
            0x85, 0x5f, 0x08, 0x6e, 0x3e, 0x9d, 0x52, 0x5b, 0x46, 0xbf, 0xe2, 0x45, 0x11, 0x43, 0x15, 0x32};
        uint8_t d[NC_HASH_MAX_BYTES];
        int ok = nc_hash_sha256(d, (const uint8_t *)"abc", 3) == 0 && memcmp(d, SHA256_ABC, 32) == 0 &&
                 nc_hash_digest(NC_HASH_SHA3_256, d, (const uint8_t *)"abc", 3) == 0 &&
                 memcmp(d, SHA3_256_ABC, 32) == 0;
        printf("%-22s %s\n", "SHA-256 / SHA3-256", ok ? "OK  " : "FAIL");
        failures += !ok;
    }
    /* nc_lms: HSS verification, draft-fluhrer-lms-more-parm-sets-19 test case 1
     * (LMS_SHA256_M24_H5 / LMOTS_SHA256_N24_W8; tests/kat/lms) */
    {
        static const char PK[] =
            "000000010000000a00000008202122232425262728292a2b2c2d2e2f2c571450aed99cfb4f4ac285da14882796618314508b"
            "12d2";
        static const char MSG[] =
            "54657374206d65737361676520666f72205348413235362d3139320a";
        static const char SIG[] =
            "0000000000000005000000080b5040a18c1b5cabcbc85b047402ec6294a30dd8da8fc3dae13b9f0875f09361dc77fcc4481e"
            "a463c073716249719193614b835b4694c059f12d3aedd34f3db93f3580fb88743b8b3d0648c0537b7a50e433d7ea9d6672ff"
            "fc5f42770feab4f98eb3f3b23fd2061e4d0b38f832860ae76673ad1a1a52a9005dcf1bfb56fe16ff723627612f9a48f790f3"
            "c47a67f870b81e919d99919c8db48168838cece0abfb683da48b9209868be8ec10c63d8bf80d36498dfc205dc45d0dd87057"
            "2d6d8f1d90177cf5137b8bbf7bcb67a46f86f26cfa5a44cbcaa4e18da099a98b0b3f96d5ac8ac375d8da2a7c248004ba11d7"
            "ac775b9218359cddab4cf8ccc6d54cb7e1b35a36ddc9265c087063d2fc6742a7177876476a324b03295bfed99f2eaf1f3897"
            "0583c1b2b616aad0f31cd7a4b1bb0a51e477e94a01bbb4d6f8866e2528a159df3d6ce244d2b6518d1f0212285a3c2d4a9270"
            "54a1e1620b5b02aab0c8c10ed48ae518ea73cba81fcfff88bff461dac51e7ab4ca75f47a6259d24820b9995792d139f61ae2"
            "a8186ae4e3c9bfe0af2cc717f424f41aa67f03faedb0665115f2067a46843a4cbbd297d5e83bc1aafc18d1d03b3d894e8595"
            "a6526073f02ab0f08b99fd9eb208b59ff6317e5545e6f9ad5f9c183abd043d5acd6eb2dd4da3f02dbc3167b468720a4b8b92"
            "ddfe7960998bb7a0ecf2a26a37598299413f7b2aecd39a30cec527b4d9710c4473639022451f50d01c0457125da0fa4429c0"
            "7dad859c846cbbd93ab5b91b01bc770b089cfede6f651e86dd7c15989c8b5321dea9ca608c71fd862323072b827cee7a7e28"
            "e4e2b999647233c3456944bb7aef9187c96b3f5b79fb98bc76c3574dd06f0e95685e5b3aef3a54c4155fe3ad817749629c30"
            "adbe897c4f4454c86c490000000ae9ca10eaa811b22ae07fb195e3590a334ea64209942fbae338d19f152182c807d3c40b18"
            "9d3fcbea942f44682439b191332d33ae0b761a2a8f984b56b2ac2fd4ab08223a69ed1f7719c7aa7e9eee96504b0e60c6bb5c"
            "942d695f0493eb25f80a5871cffd131d0e04ffe5065bc7875e82d34b40b69dd9f3c1";
        uint8_t pk[sizeof PK / 2], msg[sizeof MSG / 2], sig[sizeof SIG / 2];
        int ok = hex_in(pk, PK) && hex_in(msg, MSG) && hex_in(sig, SIG) &&
                 nc_lms_hss_verify(sig, sizeof sig, msg, sizeof msg, pk, sizeof pk) == 0 &&
                 nc_lms_verify(sig + 4, sizeof sig - 4, msg, sizeof msg, pk + 4, sizeof pk - 4) == 0;
        msg[0] ^= 1;
        ok = ok && nc_lms_hss_verify(sig, sizeof sig, msg, sizeof msg, pk, sizeof pk) != 0;
        printf("%-22s %s\n", "LMS / HSS verify", ok ? "OK  " : "FAIL");
        failures += !ok;
    }
    /* nc_kdf: HKDF-SHA256, RFC 5869 appendix A.1 (test case 1) */
    {
        static const uint8_t OKM[42] = {
            0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a, 0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36,
            0x2f, 0x2a, 0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c, 0x5d, 0xb0, 0x2d, 0x56,
            0xec, 0xc4, 0xc5, 0xbf, 0x34, 0x00, 0x72, 0x08, 0xd5, 0xb8, 0x87, 0x18, 0x58, 0x65};
        uint8_t ikm[22], salt[13], info[10], okm[42];
        int i, ok;
        memset(ikm, 0x0b, sizeof ikm);
        for (i = 0; i < 13; i++) salt[i] = (uint8_t)i;
        for (i = 0; i < 10; i++) info[i] = (uint8_t)(0xf0 + i);
        ok = nc_kdf_hkdf(NC_HASH_SHA256, okm, sizeof okm, salt, sizeof salt, ikm, sizeof ikm,
                         info, sizeof info) == 0 && memcmp(okm, OKM, sizeof okm) == 0;
        printf("%-22s %s\n", "HKDF-SHA256 (RFC 5869)", ok ? "OK  " : "FAIL");
        failures += !ok;
    }
    /* nc_aead: AES-256-GCM and ChaCha20-Poly1305, seal / open, modified ciphertext refused */
    {
        uint8_t k[32] = {6}, n[12] = {7}, a[4] = "aad", p[50], c[50 + 16], d[50];
        int ok;
        memset(p, 0x42, sizeof p);
        ok = nc_aead_aes_gcm_seal(k, sizeof k, n, a, sizeof a, p, sizeof p, c) == 0 &&
             nc_aead_aes_gcm_open(k, sizeof k, n, a, sizeof a, c, sizeof c, d) == 0 &&
             memcmp(p, d, sizeof p) == 0;
        c[3] ^= 1;
        ok = ok && nc_aead_aes_gcm_open(k, sizeof k, n, a, sizeof a, c, sizeof c, d) != 0;
        printf("%-22s %s\n", "AES-256-GCM", ok ? "OK  " : "FAIL");
        failures += !ok;
        ok = nc_aead_chacha20_poly1305_seal(k, n, a, sizeof a, p, sizeof p, c) == 0 &&
             nc_aead_chacha20_poly1305_open(k, n, a, sizeof a, c, sizeof c, d) == 0 &&
             memcmp(p, d, sizeof p) == 0;
        c[3] ^= 1;
        ok = ok && nc_aead_chacha20_poly1305_open(k, n, a, sizeof a, c, sizeof c, d) != 0;
        printf("%-22s %s\n", "ChaCha20-Poly1305", ok ? "OK  " : "FAIL");
        failures += !ok;
    }
    DH_TEST("X25519", nc_x25519, NC_X25519);
    DH_TEST("ECDH P-256", nc_ecdh_p256, NC_ECDH_P256);
    DH_TEST("ECDH P-384", nc_ecdh_p384, NC_ECDH_P384);
    KEM_TEST("X-Wing", nc_hybrid_xwing, NC_HYBRID_XWING);
    KEM_TEST("X25519MLKEM768", nc_hybrid_x25519mlkem768, NC_HYBRID_X25519MLKEM768);
    KEM_TEST("SecP256r1MLKEM768", nc_hybrid_secp256r1mlkem768, NC_HYBRID_SECP256R1MLKEM768);
    KEM_TEST("SecP384r1MLKEM1024", nc_hybrid_secp384r1mlkem1024, NC_HYBRID_SECP384R1MLKEM1024);
    /* nc_hpke: one RFC 9180 suite and one post-quantum suite (provisional drafts) */
    {
        int ok = hpke_roundtrip(NC_HPKE_KEM_DHKEM_X25519_HKDF_SHA256, NC_HPKE_KDF_HKDF_SHA256,
                                NC_HPKE_AEAD_CHACHA20_POLY1305);
        printf("%-22s %s\n", "HPKE X25519 (RFC 9180)", ok ? "OK  " : "FAIL");
        failures += !ok;
        ok = hpke_roundtrip(NC_HPKE_KEM_MLKEM_768, NC_HPKE_KDF_SHAKE256, NC_HPKE_AEAD_AES_256_GCM);
        printf("%-22s %s\n", "HPKE ML-KEM-768", ok ? "OK  " : "FAIL");
        failures += !ok;
    }
    /* nc_keys + nc_keys_envelope */
    {
        int ok = keys_roundtrip(0);
        printf("%-22s %s\n", "Keys PKCS#8/PEM/wrap", ok ? "OK  " : "FAIL");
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
        RNG_FAIL_KEYPAIR("FrodoKEM-640-AES", nc_frodokem_640_aes, NC_FRODOKEM_640_AES);
        RNG_FAIL_ENCAPS("FrodoKEM-640-AES", nc_frodokem_640_aes, NC_FRODOKEM_640_AES);
        RNG_FAIL_KEYPAIR("mceliece348864f", nc_mceliece_348864f, NC_MCELIECE_348864F);
        RNG_FAIL_ENCAPS("mceliece348864f", nc_mceliece_348864f, NC_MCELIECE_348864F);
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
        RNG_FAIL_KEYPAIR("X25519", nc_x25519, NC_X25519);
        RNG_FAIL_KEYPAIR("ECDH P-256", nc_ecdh_p256, NC_ECDH_P256);
        RNG_FAIL_KEYPAIR("ECDH P-384", nc_ecdh_p384, NC_ECDH_P384);
        RNG_FAIL_KEYPAIR("X-Wing", nc_hybrid_xwing, NC_HYBRID_XWING);
        RNG_FAIL_ENCAPS("X-Wing", nc_hybrid_xwing, NC_HYBRID_XWING);
        RNG_FAIL_KEYPAIR("X25519MLKEM768", nc_hybrid_x25519mlkem768, NC_HYBRID_X25519MLKEM768);
        RNG_FAIL_ENCAPS("X25519MLKEM768", nc_hybrid_x25519mlkem768, NC_HYBRID_X25519MLKEM768);
        RNG_FAIL_KEYPAIR("SecP256r1MLKEM768", nc_hybrid_secp256r1mlkem768, NC_HYBRID_SECP256R1MLKEM768);
        RNG_FAIL_ENCAPS("SecP256r1MLKEM768", nc_hybrid_secp256r1mlkem768, NC_HYBRID_SECP256R1MLKEM768);
        RNG_FAIL_KEYPAIR("SecP384r1MLKEM1024", nc_hybrid_secp384r1mlkem1024, NC_HYBRID_SECP384R1MLKEM1024);
        RNG_FAIL_ENCAPS("SecP384r1MLKEM1024", nc_hybrid_secp384r1mlkem1024, NC_HYBRID_SECP384R1MLKEM1024);
        /* nc_aead: random nonces */
        {
            nc_aead_noncegen g;
            uint8_t nonce[NC_AEAD_NONCEBYTES];
            int ok = nc_aead_noncegen_init_random(&g) == 0;
            nc_randombytes_set_hook(failing_rng);
            ok = ok && nc_aead_random_nonce(nonce) != 0 && nc_aead_noncegen_next(&g, nonce) != 0;
            nc_randombytes_set_hook(NULL);
            ok = ok && nc_aead_noncegen_next(&g, nonce) == 0;
            if (!ok) printf("%-22s FAIL (nonce generation ignores an RNG failure)\n", "AEAD nonce");
            rng_fail_failures += !ok;
        }
        /* nc_hpke: key generation and the encapsulation of the sender, classical and post-quantum */
        {
            static const nc_hpke_suite S[2] = {
                {NC_HPKE_KEM_DHKEM_X25519_HKDF_SHA256, NC_HPKE_KDF_HKDF_SHA256, NC_HPKE_AEAD_CHACHA20_POLY1305},
                {NC_HPKE_KEM_MLKEM_768, NC_HPKE_KDF_SHAKE256, NC_HPKE_AEAD_AES_256_GCM}};
            uint8_t *pk = malloc(NC_HPKE_MAX_NPK), *enc = malloc(NC_HPKE_MAX_NENC);
            uint8_t sk[NC_HPKE_MAX_NSK], pt[8] = {1}, ct[8 + NC_HPKE_NT];
            nc_hpke_ctx ctx;
            int i;
            for (i = 0; i < 2; i++) {
                size_t npk = nc_hpke_kem_npk(S[i].kem);
                int ok = pk && enc;
                nc_randombytes_set_hook(failing_rng);
                ok = ok && nc_hpke_generate_key_pair(S[i].kem, pk, sk) != 0;
                nc_randombytes_set_hook(NULL);
                ok = ok && nc_hpke_generate_key_pair(S[i].kem, pk, sk) == 0;
                nc_randombytes_set_hook(failing_rng);
                ok = ok && nc_hpke_seal(&S[i], enc, ct, pk, npk, NULL, 0, NULL, 0, pt, sizeof pt) != 0 &&
                     nc_hpke_setup_sender(&ctx, enc, &S[i], NC_HPKE_MODE_BASE, pk, npk, NULL, 0,
                                          NULL, 0, NULL, 0, NULL, 0) != 0;
                nc_randombytes_set_hook(NULL);
                if (!ok) printf("%-22s FAIL (ignores an RNG failure)\n", i ? "HPKE ML-KEM-768" : "HPKE X25519");
                rng_fail_failures += !ok;
            }
            free(pk); free(enc);
        }
        /* nc_keys_envelope: wrapping to an HPKE recipient (directly and by re-wrapping) */
        {
            int ok = keys_roundtrip(1);
            if (!ok) printf("%-22s FAIL (wrap / rewrap ignores an RNG failure)\n", "Keys envelope");
            rng_fail_failures += !ok;
        }
        printf("%-22s %s\n", "RNG failure propagates", rng_fail_failures ? "FAIL" : "OK  ");
        failures += rng_fail_failures;
    }
    printf("%s\n", failures ? "SOME SCHEMES FAILED" : "ALL OK");
    return failures != 0;
}
