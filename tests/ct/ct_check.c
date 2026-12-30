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
 *                         hash_sign_digest(_deterministic), sign_extmu(_deterministic), sign_ctx,
 *                         sign_internal, pk_from_sk. With mldsa<nn> (sign) these are all
 *                         signing functions, each of which starts with the range check of s1, s2
 *                         (mldsa<nn> and mldsa<nn>_ext force the portable build of mldsa-native;
 *                         mldsa<nn>_native and mldsa<nn>_ext_native run the native build, x86-64
 *                         AVX2 / AArch64 Neon assembly, where it is selected; see mldsa_select)
 *   faest_128f_ext        FAEST sign_with_randomness (secret rho) and validate_keypair
 *   faest_<..>_portable,  a FAEST target with the implementation forced instead of selected by
 *   _sse2, _avx2            the library (which selects by the processor: on x86-64 with VAES
 *                         and AVX2 the plain targets run VAES, the AVX2 helpers and the AVX2
 *                         field arithmetic). _portable: upstream's C AES, C helpers, u64
 *                         fields - what a processor without any extension runs. _sse2: AES-NI,
 *                         SSE2 helpers, SSE2 fields. _avx2: AES-NI with AVX2, AVX2 helpers,
 *                         AVX2 fields (no VAES). Exit code 2 if the build or the processor does
 *                         not have the implementation. Any faest_ target takes a suffix.
 *   ascon_aead128_ex      Ascon-AEAD128 options: nonce masking (32-byte key) and truncated tag
 *   ascon_hash_inc        incremental Ascon-Hash256 / XOF128 / CXOF128 on secret input
 *   mceliece348864, ..., mceliece8192128f
 *                         Classic McEliece keygen + encaps + decaps + decaps of a modified
 *                         ciphertext, every parameter set (the ten of include/nc_mceliece.h)
 *   mlkem512, mlkem768, mlkem1024
 *                         ML-KEM keygen + encaps + decaps + decaps of a modified ciphertext on the
 *                         PORTABLE build of nc_mlkem (the native build's CPU features are masked)
 *   mlkem512_native, mlkem768_native, mlkem1024_native
 *                         the same on the NATIVE build (x86_64 AVX2 / AArch64 Neon assembly of
 *                         mlkem-native); exit code 2 if this machine cannot run it. Every other
 *                         target that uses ML-KEM (hybrid_*, hpke_mlkem*, hpke_xwing, keys,
 *                         keys_env) runs the build the library selects automatically: the native
 *                         one where the CPU has it. NC_CPU_DISABLE=avx2,asimd selects the
 *                         portable build for all of them.
 *   aead_aes_gcm          nc_aead AES-GCM encrypt / decrypt (accept and reject), three key sizes,
 *                         96-bit nonce and GHASH-derived J0, truncated tag, combined form
 *   aead_chacha20_poly1305  nc_aead ChaCha20-Poly1305 encrypt / decrypt (accept and reject), raw
 *                         ChaCha20 and Poly1305
 *   aead_aes_kw           nc_aead AES key wrap KW and KWP: wrap, unwrap (accept and reject)
 *                         (the nc_aead AES targets force the portable backend; aead_aes_gcm_hw and
 *                         aead_aes_kw_hw run the hardware backend where there is one;
 *                         aead_aes_gcm_hw also on a 300-byte message with 200 bytes of AAD)
 *   frodokem_<n>_<aes|shake>  FrodoKEM keygen + encaps + decaps + decaps of a modified ciphertext;
 *                         the public parts of the secret key (pk, H(pk)) are public
 *   x25519                X25519 keypair, public_from_private, shared_secret (accept and reject),
 *                         shared_secret_raw, scalarmult, check_nonzero; private keys secret
 *   ecdh_p256, ecdh_p384  nc_ecdh keypair (with a rejected candidate),
 *                         public_from_private, shared_secret (accept and reject); private keys
 *                         and shared secrets secret, peer keys and verdicts public
 *   hybrid_xwing, hybrid_x25519mlkem768, hybrid_secp256r1mlkem768, hybrid_secp384r1mlkem1024
 *                         nc_hybrid keypair / encaps / decaps (valid, modified ML-KEM part,
 *                         rejected ECDH part), the derandomised functions with secret coins;
 *                         private keys, coins and secrets secret, peer values and verdicts public
 *   hash                  nc_hash: every hash and XOF, one-shot and incremental, on secret input
 *   kdf_hmac              nc_kdf HMAC for every hash: secret key (short, block-sized, longer than
 *                         a block) and secret message; verify with a right and a wrong tag
 *   kdf_hkdf              nc_kdf HKDF extract / expand / one call: secret IKM and PRK
 *                         (these three force the portable SHA-224 / SHA-256 compression)
 *   hash_hw, kdf_hmac_hw, kdf_hkdf_hw
 *                         the same on the hardware SHA-224 / SHA-256 compression of nc_hash
 *                         (SHA-NI / ARMv8 SHA-256 instructions); exit code 2 if this machine
 *                         cannot run it
 *   slhdsa_sha2_128f      SLH-DSA-SHA2-128f keygen + sign + verify on the portable SHA-256
 *                         compression of slhdsa-c (the hardware features are masked)
 *   slhdsa_sha2_128f_hw   the same on the hardware compression of nc_hash, which slhdsa-c's
 *                         SHA-256 calls where the processor has it; exit code 2 if this machine
 *                         cannot run it
 *   hpke_x25519, hpke_p256, hpke_mlkem_768, hpke_xwing, hpke_mlkem1024_p384
 *                         nc_hpke with DHKEM(X25519), DHKEM(P-256), ML-KEM-768, MLKEM768-X25519
 *                         (X-Wing) and MLKEM1024-P384 (the KEM of the default suite of nc_keys):
 *                         key generation, sender setup + seal, receiver setup + open (accept and
 *                         reject), export, PSK mode, Auth mode for the DHKEMs; private keys, PSK,
 *                         encapsulation randomness, plaintext and exported values secret; public
 *                         keys, enc, info, aad, ciphertext and verdicts public
 *   keys                  nc_keys: PKCS#8 encode / decode, PEM encode / decode and the raw container
 *                         for ML-KEM, ML-DSA (seed, expanded, both), SLH-DSA and X25519
 *                         private keys; key octets secret, structure, lengths and PEM layout public
 *   keys_env              nc_keys key management: wrap / unwrap / re-wrap of a secret key under a
 *                         KEK (AES-256-KWP) and to HPKE recipients (the default suite
 *                         MLKEM1024-P384, X-Wing, ML-KEM-1024, P-384, X25519; Base and PSK),
 *                         rejected containers, key hierarchy; container public
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "nc_common.h"
#include "nc_ascon.h"
#include "nc_hqc.h"
#include "nc_frodokem.h"
#include "nc_mceliece.h"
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
#include "nc_keys.h"
#include "nc_aead.h"
#include "nc_x25519.h"
#include "nc_ecdh.h"
#include "nc_hybrid.h"
#include "nc_hash.h"
#include "nc_kdf.h"
#include "nc_hpke.h"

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
    SIG("faest_em_128f", nc_faest_em_128f, NC_FAEST_EM_128F),
    SIG("faest_192f", nc_faest_192f, NC_FAEST_192F),
    SIG("faest_256f", nc_faest_256f, NC_FAEST_256F),
    SIG("faest_em_192f", nc_faest_em_192f, NC_FAEST_EM_192F),
    SIG("faest_em_256f", nc_faest_em_256f, NC_FAEST_EM_256F),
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
 * that slice public exactly like pk itself.
 *
 * Build: nc_mlkem chooses per operation between its portable build and its native build
 * (src/mlkem/nc_mlkem_internal.h) by the CPU feature set of nc_common. "mlkem<n>" removes the
 * native build's features with the test mask, "mlkem<n>_native" requires the native build. The
 * three functions are private test entry points of the library (src/common/nc_cpu.h,
 * src/mlkem/nc_mlkem_internal.h), declared here because those headers are not on this program's
 * include path. memcheck has to model the AVX2 / Neon instructions of the native build; Valgrind
 * implements AVX2, BMI2 and POPCNT on amd64 and Advanced SIMD on arm64. */
uint32_t nc_cpu_internal_set_mask(uint32_t disable);
uint32_t nc_mlkem_internal_native_need(void);
int nc_mlkem_internal_native_selected(void);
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

static int run_mlkem(const struct kemt *k, int native) {
    uint8_t *pk = malloc(k->pk), *sk = malloc(k->sk), *ct = malloc(k->ct), ss1[32], ss2[32], ss3[32];
    int r = 2, r1, r2;
    if (!pk || !sk || !ct) goto out;
    if (native) {
        if (!nc_mlkem_internal_native_selected()) {
            fprintf(stderr, "no nc_mlkem native build on this machine (or it is switched off)\n");
            goto out;
        }
    } else {
        nc_cpu_internal_set_mask(nc_mlkem_internal_native_need());
        if (nc_mlkem_internal_native_selected()) goto out;
    }
    fprintf(stderr, "[ct] nc_mlkem build: %s\n", native ? "native" : "portable");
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

/* FrodoKEM (standard, salted): keygen, encaps, decaps of the valid ciphertext and decaps of a
 * modified ciphertext (implicit rejection). Secret: all RNG output and the secret key except its
 * public parts. The secret key is s || pk || S || pkh: pk (seed_A || b) and pkh = H(pk) are
 * public. seed_A is declassified inside keygen (upstream kem.c, marked libnewciphers): A is
 * generated from it by a table-based AES-128 or by SHAKE128. */
#define FRODO_KEMT(lbl, P, p)                                                                     \
    {lbl, nc_frodokem_##p##_keypair, nc_frodokem_##p##_encaps, nc_frodokem_##p##_decaps,          \
     NC_FRODOKEM_##P##_PUBLICKEYBYTES, NC_FRODOKEM_##P##_SECRETKEYBYTES,                         \
     NC_FRODOKEM_##P##_CIPHERTEXTBYTES}
static const struct kemt FRODOS[] = {
    FRODO_KEMT("frodokem_640_aes", 640_AES, 640_aes),
    FRODO_KEMT("frodokem_640_shake", 640_SHAKE, 640_shake),
    FRODO_KEMT("frodokem_976_aes", 976_AES, 976_aes),
    FRODO_KEMT("frodokem_976_shake", 976_SHAKE, 976_shake),
    FRODO_KEMT("frodokem_1344_aes", 1344_AES, 1344_aes),
    FRODO_KEMT("frodokem_1344_shake", 1344_SHAKE, 1344_shake),
};

static int run_frodo(const struct kemt *k) {
    uint8_t *pk = malloc(k->pk), *sk = malloc(k->sk);
    uint8_t *ct = malloc(k->ct), ss1[32], ss2[32], ss3[32];
    /* shared secret length: sk = s || pk || S || pkh with |s| = |pkh| = |ss| and |S| = (|sk| -
     * |pk| - 2 |ss|), S being 2 * n * 8 bytes */
    size_t ssl = k->sk == NC_FRODOKEM_640_AES_SECRETKEYBYTES ? 16 : k->sk == NC_FRODOKEM_976_AES_SECRETKEYBYTES ? 24 : 32;
    int r = 2, r2;
    if (!pk || !sk || !ct) goto out;
    fprintf(stderr, "[ct] keypair\n");
    r = k->kp(pk, sk);
    PUBLIC(&r, sizeof r);
    if (r) { r = 2; goto out; }
    PUBLIC(pk, k->pk);
    PUBLIC(sk + ssl, k->pk);                 /* pk inside sk */
    PUBLIC(sk + k->sk - ssl, ssl);           /* pkh = H(pk) */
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
/* Classic McEliece, every parameter set: keygen, encaps, decaps of the valid ciphertext and
 * decaps of a modified ciphertext (implicit rejection), the same steps as HQC (run_hqc). Secret:
 * all RNG output and the whole secret key; public: pk, ct and the return values. The public
 * outcomes inside key generation and encapsulation (a rejected Goppa polynomial, a matrix
 * without systematic form, a repeated permutation value, the count of usable error positions)
 * are declassified by upstream's crypto_declassify (NC_CT_DECLASSIFY, src/mceliece/shim,
 * docs/CT_DECLASSIFICATIONS.md); decaps has no declassification. */
#define MCE(set, SET)                                                                    \
    {"mceliece" #set, nc_mceliece_##set##_keypair, nc_mceliece_##set##_encaps,          \
     nc_mceliece_##set##_decaps, NC_MCELIECE_##SET##_PUBLICKEYBYTES,                    \
     NC_MCELIECE_##SET##_SECRETKEYBYTES, NC_MCELIECE_##SET##_CIPHERTEXTBYTES}
static const struct kemt MCELIECES[] = {
    MCE(348864, 348864),   MCE(348864f, 348864F),   MCE(460896, 460896),   MCE(460896f, 460896F),
    MCE(6688128, 6688128), MCE(6688128f, 6688128F), MCE(6960119, 6960119), MCE(6960119f, 6960119F),
    MCE(8192128, 8192128), MCE(8192128f, 8192128F),
};
#undef MCE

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
      NC_MLDSA_##nn##_BYTES, nc_mldsa_##nn##_sign_ctx, nc_mldsa_##nn##_sign_internal,              \
      nc_mldsa_##nn##_verify_internal }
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
    int (*sign_ctx)(uint8_t *, size_t *, const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *);
    int (*sign_internal)(uint8_t *, size_t *, const uint8_t *, size_t, const uint8_t *, const uint8_t *);
    int (*verify_internal)(const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *);
} MLDSAXS[] = { MLDSAX(44), MLDSAX(65), MLDSAX(87) };

static int run_mldsa_ext(const struct mldsax *x) {
    static const uint8_t CTX[] = "ct-ctx";
    uint8_t *pk = malloc(x->pk), *pk2 = malloc(x->pk), *sk = malloc(x->sk), *sig = malloc(x->sig);
    uint8_t ph[32], mu[NC_MLDSA_MUBYTES], rnd[NC_MLDSA_RNDBYTES];
    size_t sl = 0;
    int r, ret = 2;
    if (!pk || !pk2 || !sk || !sig) goto out;
    memset(rnd, 0x3c, sizeof rnd);
    SECRET(rnd, sizeof rnd);                        /* rnd of sign_internal: secret, as when hedged */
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
    STEP("sign_ctx", x->sign_ctx(sig, &sl, MSG, sizeof MSG, CTX, sizeof CTX - 1, sk),
         x->verify_ctx(sig, sl, MSG, sizeof MSG, CTX, sizeof CTX - 1, pk))
    STEP("sign_internal", x->sign_internal(sig, &sl, MSG, sizeof MSG, rnd, sk),   /* MSG as a public M' */
         x->verify_internal(sig, sl, MSG, sizeof MSG, pk))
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

/* FAEST: implementation forced by a suffix of the target name. The selectors are the library's
 * private test entry points (src/faest/nc_faest_internal.h, declared here because that header
 * is not on this program's include path; the numbers are the constants of that header).
 * Returns 0 and cuts the suffix off, or 2 if the implementation is not available. Every run
 * prints what it uses, so that a log says which code a "clean" refers to. */
int nc_faest_internal_set_fields(int backend);
int nc_faest_internal_set_isa(int level);
const char *nc_faest_internal_fields_name(void);
const char *nc_faest_internal_aes_name(void);
const char *nc_faest_internal_simd_name(void);
static int faest_select(char *t) {
    static const struct { const char *suffix; int isa, fields; } IMPL[] = {
        {"_portable", 1 /* NC_FAEST_ISA_PORTABLE */, 1 /* NC_FAEST_FIELDS_U64 */},
        {"_sse2", 3 /* NC_FAEST_ISA_X86_AESNI */, 2 /* NC_FAEST_FIELDS_SSE2 */},
        {"_avx2", 4 /* NC_FAEST_ISA_X86_AVX2 */, 3 /* NC_FAEST_FIELDS_AVX2 */},
    };
    size_t n = strlen(t);
    for (size_t i = 0; i < sizeof IMPL / sizeof *IMPL; i++) {
        size_t m = strlen(IMPL[i].suffix);
        if (n > m && !strcmp(t + n - m, IMPL[i].suffix)) {
            if (nc_faest_internal_set_isa(IMPL[i].isa) || nc_faest_internal_set_fields(IMPL[i].fields)) {
                fprintf(stderr, "FAEST implementation %s is not in this build or not supported by this processor\n",
                        IMPL[i].suffix + 1);
                return 2;
            }
            t[n - m] = 0;
            break;
        }
    }
    fprintf(stderr, "[ct] FAEST implementation: fields=%s aes=%s simd=%s\n", nc_faest_internal_fields_name(),
            nc_faest_internal_aes_name(), nc_faest_internal_simd_name());
    return 0;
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

/* X25519 (RFC 7748), target "x25519". Secret: the private keys (RNG output) and the shared
 * secrets. Public: the public keys (own and peer) and the verdict of the all-zero check, i.e.
 * the return value of nc_x25519_shared_secret / nc_x25519_check_nonzero (RFC 7748 Sec. 6.1: the
 * protocol aborts on it). Steps: keypair, public_from_private, shared_secret with a valid peer
 * key (accepted), shared_secret_raw, scalarmult, check_nonzero on the secret result, and
 * shared_secret with a low-order peer key (rejected; the wiped output is all zero by contract
 * and therefore public). */
static int run_x25519(void) {
    uint8_t pk[NC_X25519_PUBLICKEYBYTES], sk[NC_X25519_SECRETKEYBYTES];
    uint8_t pk2[NC_X25519_PUBLICKEYBYTES], sk2[NC_X25519_SECRETKEYBYTES];
    uint8_t t[NC_X25519_BYTES], ss1[NC_X25519_BYTES], ss2[NC_X25519_BYTES];
    uint8_t low[NC_X25519_PUBLICKEYBYTES] = {1};     /* u = 1: a point of order 4 */
    int r;
    fprintf(stderr, "[ct] x25519 keypair\n");
    r = nc_x25519_keypair(pk, sk);                    /* sk stays secret (poisoned RNG output) */
    PUBLIC(pk, sizeof pk); PUBLIC(&r, sizeof r);
    if (r) { fprintf(stderr, "keypair failed\n"); return 2; }
    r = nc_x25519_keypair(pk2, sk2);
    PUBLIC(pk2, sizeof pk2); PUBLIC(&r, sizeof r);
    if (r) { fprintf(stderr, "keypair failed\n"); return 2; }
    fprintf(stderr, "[ct] x25519 public_from_private\n");
    r = nc_x25519_public_from_private(t, sk);
    PUBLIC(t, sizeof t); PUBLIC(&r, sizeof r);
    if (r || memcmp(t, pk, sizeof t)) { fprintf(stderr, "public_from_private failed\n"); return 2; }
    fprintf(stderr, "[ct] x25519 shared_secret (valid peer key)\n");
    r = nc_x25519_shared_secret(ss1, sk, pk2);
    PUBLIC(&r, sizeof r);                             /* the verdict is public */
    if (r) { fprintf(stderr, "shared_secret failed\n"); return 2; }
    r = nc_x25519_shared_secret(ss2, sk2, pk);
    PUBLIC(&r, sizeof r);
    if (r) { fprintf(stderr, "shared_secret failed\n"); return 2; }
    fprintf(stderr, "[ct] x25519 shared_secret_raw, scalarmult\n");
    r = nc_x25519_shared_secret_raw(t, sk, pk2);
    r |= nc_x25519_scalarmult(t, sk, pk2);
    PUBLIC(&r, sizeof r);
    if (r) { fprintf(stderr, "shared_secret_raw / scalarmult failed\n"); return 2; }
    fprintf(stderr, "[ct] x25519 check_nonzero (secret input)\n");
    r = nc_x25519_check_nonzero(ss1);
    PUBLIC(&r, sizeof r);                             /* the verdict is public */
    if (r) { fprintf(stderr, "check_nonzero failed\n"); return 2; }
    fprintf(stderr, "[ct] x25519 shared_secret (low-order peer key: rejected)\n");
    r = nc_x25519_shared_secret(t, sk, low);
    PUBLIC(&r, sizeof r); PUBLIC(t, sizeof t);        /* verdict; output wiped to zero by contract */
    if (!r) { fprintf(stderr, "shared_secret accepted a low-order point\n"); return 2; }
    for (size_t i = 0; i < sizeof t; i++)
        if (t[i]) { fprintf(stderr, "output not wiped\n"); return 2; }
    PUBLIC(ss1, sizeof ss1); PUBLIC(ss2, sizeof ss2); /* end of the secret-handling part */
    if (memcmp(ss1, ss2, sizeof ss1)) { fprintf(stderr, "shared secrets differ\n"); return 2; }
    return 0;
}

/* nc_aead, targets "aead_aes_gcm", "aead_chacha20_poly1305", "aead_aes_kw".
 * Secret: the key (key-encryption key) and the plaintext (key data to wrap). Public: nonce / IV,
 * associated data, every length, the ciphertext and the tag once they are output, and the
 * accept / reject verdict of decryption and unwrapping (declassified inside the library: it is
 * the return value). Each AEAD target runs encrypt, decrypt of the valid ciphertext (accept) and
 * decrypt with a forged tag (reject; the wiped output is all zero by contract and therefore
 * public); AES-GCM for the three key sizes, a 96-bit nonce, a 13-byte IV (GHASH-derived J0, which
 * depends on the secret H) and a truncated tag. The key wrap target runs KW and KWP wrap, unwrap
 * (accept) and unwrap of a modified ciphertext (reject); for KWP the padding and length checks
 * work on secret decrypted data. Returns -1 for a target name that is not one of these.
 *
 * Backend: nc_aead picks AES-NI + PCLMULQDQ (or ARMv8 CE) at run time when the CPU has it. The
 * three targets above FORCE THE PORTABLE CODE (bitsliced AES, integer-multiplication GHASH), which
 * is the code this check is about. "aead_aes_gcm_hw" and "aead_aes_kw_hw" run the same steps on
 * the hardware backend (they fail with exit code 2 if there is none; memcheck must then model the
 * AES and carry-less-multiply instructions, so treat a finding there with that in mind). The
 * selector is the library's private test entry point (src/aead/nc_aead_internal.h, declared here
 * because that header is not on this program's include path): 1 = portable, 2 = hardware. */
int nc_aead_internal_set_backend(int backend);
static int run_aead(const char *t) {
    uint8_t key[32], nonce[13], aad[37], buf[100], ct[120], out[120], tag[16];
    size_t i, wl = 0, ul = 0;
    int r, r1, r2;
    int hw = 0;
    if (!strcmp(t, "aead_aes_gcm_hw") || !strcmp(t, "aead_aes_kw_hw")) {
        if (nc_aead_internal_set_backend(2)) { fprintf(stderr, "no nc_aead hardware backend\n"); return 2; }
        hw = 1;
        t = !strcmp(t, "aead_aes_gcm_hw") ? "aead_aes_gcm" : "aead_aes_kw";
    } else if (nc_aead_internal_set_backend(1)) {
        return 2;
    }
    memset(nonce, 1, sizeof nonce); memset(aad, 3, sizeof aad); memset(buf, 2, sizeof buf);
    poisoned_rng(key, sizeof key);              /* key secret */
    SECRET(buf, sizeof buf);                    /* plaintext secret too */
    if (!strcmp(t, "aead_aes_gcm")) {
        static const size_t KL[4] = {16, 24, 32, 32}, IL[4] = {12, 12, 12, 13}, TL[4] = {16, 12, 16, 14};
        for (int v = 0; v < 4; v++) {
            fprintf(stderr, "[ct] aes-gcm key %u iv %u tag %u\n", (unsigned)KL[v], (unsigned)IL[v], (unsigned)TL[v]);
            r = nc_aead_aes_gcm_encrypt_iv(key, KL[v], nonce, IL[v], aad, sizeof aad, buf, 100, ct, tag, TL[v]);
            PUBLIC(ct, 100); PUBLIC(tag, TL[v]); PUBLIC(&r, sizeof r);
            if (r) return 2;
            r1 = nc_aead_aes_gcm_decrypt_iv(key, KL[v], nonce, IL[v], aad, sizeof aad, ct, 100, out, tag, TL[v]);
            tag[3] ^= 1;
            r2 = nc_aead_aes_gcm_decrypt_iv(key, KL[v], nonce, IL[v], aad, sizeof aad, ct, 100, out, tag, TL[v]);
            PUBLIC(out, 100);                   /* rejected: wiped to zero by contract */
            if (r1 != 0 || r2 == 0) { fprintf(stderr, "aes-gcm verdict wrong\n"); return 2; }
            for (i = 0; i < 100; i++) if (out[i]) { fprintf(stderr, "output not wiped\n"); return 2; }
        }
        /* combined form */
        if (nc_aead_aes_gcm_seal(key, 32, nonce, aad, sizeof aad, buf, 100, ct)) return 2;
        PUBLIC(ct, 116);
        if (nc_aead_aes_gcm_open(key, 32, nonce, aad, sizeof aad, ct, 116, out)) return 2;
        if (hw) {
            /* Hardware backend only: a message and AAD of eight blocks and more, so that the
             * table of powers of H, the aggregated GHASH, the interleaved encryption loop and
             * the eight-block GCTR of decryption run, each with a partial last group (300 =
             * 2 x 128 + 44 bytes, AAD 200 = 12.5 blocks). The plain target keeps its steps. */
            static uint8_t lpt[300], lct[300], lout[300], laad[200];
            memset(lpt, 2, sizeof lpt); memset(laad, 3, sizeof laad);
            SECRET(lpt, sizeof lpt);
            for (int v = 0; v < 2; v++) {
                size_t il = v ? 13 : 12;
                fprintf(stderr, "[ct] aes-gcm hw long: key 32 iv %u, 300 bytes, aad 200\n", (unsigned)il);
                r = nc_aead_aes_gcm_encrypt_iv(key, 32, nonce, il, laad, sizeof laad, lpt, sizeof lpt, lct, tag, 16);
                PUBLIC(lct, sizeof lct); PUBLIC(tag, 16); PUBLIC(&r, sizeof r);
                if (r) return 2;
                r1 = nc_aead_aes_gcm_decrypt_iv(key, 32, nonce, il, laad, sizeof laad, lct, sizeof lct, lout, tag, 16);
                tag[0] ^= 1;
                r2 = nc_aead_aes_gcm_decrypt_iv(key, 32, nonce, il, laad, sizeof laad, lct, sizeof lct, lout, tag, 16);
                PUBLIC(lout, sizeof lout);          /* rejected: wiped to zero by contract */
                if (r1 != 0 || r2 == 0) { fprintf(stderr, "aes-gcm hw long: verdict wrong\n"); return 2; }
            }
        }
        return 0;
    }
    if (!strcmp(t, "aead_chacha20_poly1305")) {
        uint8_t otk[32], mac[16];
        r = nc_aead_chacha20_poly1305_encrypt(key, nonce, aad, sizeof aad, buf, 100, ct, tag);
        PUBLIC(ct, 100); PUBLIC(tag, 16); PUBLIC(&r, sizeof r);
        if (r) return 2;
        r1 = nc_aead_chacha20_poly1305_decrypt(key, nonce, aad, sizeof aad, ct, 100, out, tag);
        tag[3] ^= 1;
        r2 = nc_aead_chacha20_poly1305_decrypt(key, nonce, aad, sizeof aad, ct, 100, out, tag);
        PUBLIC(out, 100);                       /* rejected: wiped to zero by contract */
        if (r1 != 0 || r2 == 0) { fprintf(stderr, "chacha20-poly1305 verdict wrong\n"); return 2; }
        for (i = 0; i < 100; i++) if (out[i]) { fprintf(stderr, "output not wiped\n"); return 2; }
        if (nc_aead_chacha20_poly1305_seal(key, nonce, aad, sizeof aad, buf, 100, ct)) return 2;
        PUBLIC(ct, 116);
        if (nc_aead_chacha20_poly1305_open(key, nonce, aad, sizeof aad, ct, 116, out)) return 2;
        /* the raw primitives: secret key and data; secret one-time key and message */
        if (nc_aead_chacha20_xor(key, nonce, 7, buf, 100, out)) return 2;
        poisoned_rng(otk, sizeof otk);
        return nc_aead_poly1305(otk, buf, 100, mac) ? 2 : 0;
    }
    if (!strcmp(t, "aead_aes_kw")) {
        static const size_t KL[3] = {16, 24, 32}, PL[3] = {1, 13, 40};   /* KWP: 1 block, 2 and 5 semiblocks */
        for (int v = 0; v < 3; v++) {
            fprintf(stderr, "[ct] aes-kw / kwp key %u\n", (unsigned)KL[v]);
            if (nc_aead_aes_kw_wrap(key, KL[v], buf, 40, ct)) return 2;
            PUBLIC(ct, 48);
            r1 = nc_aead_aes_kw_unwrap(key, KL[v], ct, 48, out);
            ct[20] ^= 1;
            r2 = nc_aead_aes_kw_unwrap(key, KL[v], ct, 48, out);
            PUBLIC(out, 40);                    /* rejected: wiped to zero by contract */
            if (r1 != 0 || r2 == 0) { fprintf(stderr, "aes-kw verdict wrong\n"); return 2; }
            if (nc_aead_aes_kwp_wrap(key, KL[v], buf, PL[v], ct, &wl)) return 2;
            PUBLIC(ct, wl);
            r1 = nc_aead_aes_kwp_unwrap(key, KL[v], ct, wl, out, &ul);
            if (r1 != 0 || ul != PL[v]) { fprintf(stderr, "aes-kwp unwrap failed\n"); return 2; }
            ct[5] ^= 1;
            r2 = nc_aead_aes_kwp_unwrap(key, KL[v], ct, wl, out, &ul);
            PUBLIC(out, wl - 8);                /* rejected: wiped to zero by contract */
            if (r2 == 0 || ul != 0) { fprintf(stderr, "aes-kwp verdict wrong\n"); return 2; }
            for (i = 0; i < wl - 8; i++) if (out[i]) { fprintf(stderr, "output not wiped\n"); return 2; }
        }
        return 0;
    }
    return -1;
}

/* nc_hash and nc_kdf, targets "hash", "kdf_hmac", "kdf_hkdf".
 * Secret: the hashed message; the HMAC key and message; the HKDF input keying material, the
 * pseudorandom key and the output. Public: every length, the hash identifier, HKDF salt and
 * info, and the verdict of a tag verification (the return value of nc_kdf_hmac_verify /
 * nc_kdf_hmac_final_verify; a MAC is useless if the verifier may not act on it). The verdict is
 * declassified here, in the harness, not in the library: the library computes it without a
 * branch and only returns it. Returns -1 for a target name that is not one of the three.
 *
 * SHA-224 / SHA-256 compression: nc_hash chooses per call between the portable code and the
 * hardware compression (SHA-NI on x86-64, the ARMv8 SHA-256 instructions on AArch64) by the CPU
 * feature set of nc_common. "hash", "kdf_hmac" and "kdf_hkdf" remove the hardware features with
 * the test mask (the portable code, the same code as before the hardware compression existed);
 * "hash_hw", "kdf_hmac_hw" and "kdf_hkdf_hw" run the same steps on the hardware compression and
 * end with exit code 2 if this machine cannot run it (memcheck must then model SHA256RNDS2 /
 * SHA256H; a target that uses SHA-256 elsewhere - hpke_*, keys, hybrid_* - runs whatever the
 * library selects). The two functions are private test entry points of the library
 * (src/hash/nc_hash_internal.h), declared here because that header is not on this program's
 * include path. */
uint32_t nc_hash_internal_sha256_hw_need(void);
int nc_hash_internal_sha256_hw_selected(void);
static int run_hashkdf(const char *t) {
    char base[16];
    size_t tl = strlen(t);
    if (tl > 3 && tl < sizeof base && !strcmp(t + tl - 3, "_hw")) {
        memcpy(base, t, tl - 3);
        base[tl - 3] = '\0';
        if (strcmp(base, "hash") && strcmp(base, "kdf_hmac") && strcmp(base, "kdf_hkdf")) return -1;
        if (!nc_hash_internal_sha256_hw_selected()) {
            fprintf(stderr, "no nc_hash hardware SHA-256 compression on this machine (or it is switched off)\n");
            return 2;
        }
        t = base;
        fprintf(stderr, "[ct] nc_hash SHA-256 compression: hardware\n");
    } else {
        nc_cpu_internal_set_mask(nc_hash_internal_sha256_hw_need());
        if (nc_hash_internal_sha256_hw_selected()) return 2;
        fprintf(stderr, "[ct] nc_hash SHA-256 compression: portable\n");
    }
    static const nc_hash_id IDS[9] = {NC_HASH_SHA224, NC_HASH_SHA256, NC_HASH_SHA384, NC_HASH_SHA512,
                                      NC_HASH_SHA512_256, NC_HASH_SHA3_224, NC_HASH_SHA3_256,
                                      NC_HASH_SHA3_384, NC_HASH_SHA3_512};
    static uint8_t sec[400], out[600], okm[255 * 64];
    uint8_t salt[40], info[40], tag[NC_KDF_HMAC_MAX_BYTES], prk[NC_HASH_MAX_BYTES];
    int r = 0, v;
    memset(salt, 3, sizeof salt); memset(info, 4, sizeof info);
    poisoned_rng(sec, sizeof sec);                       /* message / key / IKM: secret */
    if (!strcmp(t, "hash")) {
        static const size_t LEN[] = {0, 1, 55, 56, 63, 64, 65, 111, 112, 127, 128, 129, 135, 136, 137, 300};
        nc_hash_ctx c, d;
        for (size_t a = 0; a < 9; a++) {
            for (size_t l = 0; l < sizeof LEN / sizeof *LEN; l++) {
                r |= nc_hash_digest(IDS[a], out, sec, LEN[l]);
                r |= nc_hash_init(&c, IDS[a]);
                r |= nc_hash_update(&c, sec, LEN[l] / 3);
                r |= nc_hash_copy(&d, &c);
                r |= nc_hash_update(&c, sec + LEN[l] / 3, LEN[l] - LEN[l] / 3);
                r |= nc_hash_final(&c, out);
                r |= nc_hash_final(&d, out);
            }
        }
        r |= nc_hash_sha224(out, sec, 100); r |= nc_hash_sha256(out, sec, 100);
        r |= nc_hash_sha384(out, sec, 100); r |= nc_hash_sha512(out, sec, 100);
        r |= nc_hash_sha512_256(out, sec, 100);
        r |= nc_hash_sha3_224(out, sec, 100); r |= nc_hash_sha3_256(out, sec, 100);
        r |= nc_hash_sha3_384(out, sec, 100); r |= nc_hash_sha3_512(out, sec, 100);
        for (size_t l = 0; l < sizeof LEN / sizeof *LEN; l++) {
            r |= nc_hash_shake128(out, 400, sec, LEN[l]);
            r |= nc_hash_shake256(out, 400, sec, LEN[l]);
            r |= nc_hash_init(&c, l % 2 ? NC_HASH_SHAKE128 : NC_HASH_SHAKE256);
            r |= nc_hash_update(&c, sec, LEN[l] / 2);
            r |= nc_hash_update(&c, sec + LEN[l] / 2, LEN[l] - LEN[l] / 2);
            r |= nc_hash_squeeze(&c, out, 7);
            r |= nc_hash_copy(&d, &c);
            r |= nc_hash_squeeze(&c, out + 7, 500);
            r |= nc_hash_squeeze(&d, out + 7, 200);
            nc_hash_clear(&c);
            nc_hash_clear(&d);
        }
        return r ? 2 : 0;
    }
    if (!strcmp(t, "kdf_hmac")) {
        nc_kdf_hmac_ctx c, d;
        for (size_t a = 0; a < 9; a++) {
            const size_t L = nc_hash_digest_len(IDS[a]), B = nc_hash_block_len(IDS[a]);
            const size_t KL[] = {0, 16, L, B - 1, B, B + 1, 2 * B + 3};  /* incl. the hashed-key path */
            for (size_t k = 0; k < sizeof KL / sizeof *KL; k++) {
                const uint8_t *key = sec, *msg = sec + 300;          /* both secret */
                fprintf(stderr, "[ct] hmac id %d keylen %u\n", (int)IDS[a], (unsigned)KL[k]);
                r |= nc_kdf_hmac(IDS[a], tag, key, KL[k], msg, 100);
                r |= nc_kdf_hmac(IDS[a], tag, key, KL[k], msg, 0);
                r |= nc_kdf_hmac_init(&c, IDS[a], key, KL[k]);
                r |= nc_kdf_hmac_update(&c, msg, 33);
                r |= nc_kdf_hmac_copy(&d, &c);
                r |= nc_kdf_hmac_update(&c, msg + 33, 67);
                r |= nc_kdf_hmac_final(&c, tag);                     /* tag of msg[0..100): stays secret */
                /* right tag, full and truncated: must verify */
                v = nc_kdf_hmac_verify(IDS[a], tag, L, key, KL[k], msg, 100);
                PUBLIC(&v, sizeof v);                                /* the verdict is public */
                if (v) return 2;
                v = nc_kdf_hmac_verify(IDS[a], tag, L / 2 < 16 ? L / 2 : 16, key, KL[k], msg, 100);
                PUBLIC(&v, sizeof v);
                if (v) return 2;
                /* the tag of another message (secret, wrong): must be rejected */
                r |= nc_kdf_hmac_update(&d, msg + 33, 67);
                out[0] = 0;
                r |= nc_kdf_hmac(IDS[a], out, key, KL[k], msg, 99);
                v = nc_kdf_hmac_final_verify(&d, out, L);
                PUBLIC(&v, sizeof v);
                if (!v) return 2;
                /* a public (attacker-chosen) wrong tag against the secret right one */
                memset(out, 0x5a, L);
                v = nc_kdf_hmac_verify(IDS[a], out, L, key, KL[k], msg, 100);
                PUBLIC(&v, sizeof v);
                if (!v) return 2;
            }
        }
        return r ? 2 : 0;
    }
    if (!strcmp(t, "kdf_hkdf")) {
        for (size_t a = 0; a < 9; a++) {
            const size_t L = nc_hash_digest_len(IDS[a]);
            const size_t OL[] = {0, 1, L - 1, L, L + 1, 3 * L + 5, 255 * L};
            fprintf(stderr, "[ct] hkdf id %d\n", (int)IDS[a]);
            r |= nc_kdf_hkdf_extract(IDS[a], prk, salt, sizeof salt, sec, 48);   /* prk: secret */
            r |= nc_kdf_hkdf_extract(IDS[a], prk, NULL, 0, sec, 48);             /* no salt */
            r |= nc_kdf_hkdf_extract(IDS[a], prk, sec + 100, 32, sec, 48);       /* secret salt (HPKE, TLS) */
            for (size_t o = 0; o < sizeof OL / sizeof *OL; o++) {
                r |= nc_kdf_hkdf_expand(IDS[a], okm, OL[o], prk, L, info, sizeof info);
                r |= nc_kdf_hkdf_expand(IDS[a], okm, OL[o], prk, L, NULL, 0);
                r |= nc_kdf_hkdf(IDS[a], okm, OL[o], salt, sizeof salt, sec, 200, info, sizeof info);
            }
            r |= nc_kdf_hkdf(IDS[a], okm, 64, NULL, 0, sec, 32, NULL, 0);
            r |= nc_kdf_hkdf_expand(IDS[a], okm, 64, sec, 2 * L + 9, info, 7);   /* long secret PRK */
        }
        return r ? 2 : 0;
    }
    return -1;
}

/* nc_ecdh (ECDH on P-256 / P-384), targets "ecdh_p256", "ecdh_p384".
 * Secret: the private scalars (RNG output, including candidates that key generation rejects)
 * and the shared secrets. Public: the public keys (own and peer), the verdict of the
 * public-key validation, and the three verdict bits the library declassifies itself
 * (rejection flag of a key-generation candidate, "private key in [1, n-1]", "result is not the
 * point at infinity"; see src/ecdh/README.md). Steps: keypair whose first candidate is all 0xff
 * (secret, rejected) followed by an accepted one; a second keypair; public_from_private;
 * shared_secret on both sides (accepted); shared_secret with a peer key that is not on the curve
 * (rejected before the private key is used; output wiped, hence public); public_from_private and
 * shared_secret with the secret scalar 0 (rejected; only the verdict is revealed). */
typedef struct {
    const char *name;
    size_t flen, pklen;
    int (*keypair)(uint8_t *, uint8_t *);
    int (*public_from_private)(uint8_t *, const uint8_t *);
    int (*shared_secret)(uint8_t *, const uint8_t *, const uint8_t *);
} ecdh_ct_t;
static const ecdh_ct_t ECDHS[] = {
    {"ecdh_p256", NC_ECDH_P256_BYTES, NC_ECDH_P256_PUBLICKEYBYTES, nc_ecdh_p256_keypair,
     nc_ecdh_p256_public_from_private, nc_ecdh_p256_shared_secret},
    {"ecdh_p384", NC_ECDH_P384_BYTES, NC_ECDH_P384_PUBLICKEYBYTES, nc_ecdh_p384_keypair,
     nc_ecdh_p384_public_from_private, nc_ecdh_p384_shared_secret},
};
static int ecdh_ff_first = 0;
/* poisoned RNG whose first output is all 0xff: a secret candidate that keypair must reject */
static int ecdh_rejecting_rng(uint8_t *buf, size_t n) {
    if (ecdh_ff_first) {
        ecdh_ff_first = 0;
        memset(buf, 0xff, n);
        SECRET(buf, n);
        return NC_OK;
    }
    return poisoned_rng(buf, n);
}
static int run_ecdh(const ecdh_ct_t *e) {
    /* sized for the largest curve, P-384 */
    uint8_t pk[NC_ECDH_P384_PUBLICKEYBYTES], sk[NC_ECDH_P384_SECRETKEYBYTES];
    uint8_t pk2[NC_ECDH_P384_PUBLICKEYBYTES], sk2[NC_ECDH_P384_SECRETKEYBYTES];
    uint8_t t[NC_ECDH_P384_PUBLICKEYBYTES], ss1[NC_ECDH_P384_BYTES], ss2[NC_ECDH_P384_BYTES];
    uint8_t bad[NC_ECDH_P384_PUBLICKEYBYTES], zero[NC_ECDH_P384_SECRETKEYBYTES];
    int r;
    fprintf(stderr, "[ct] %s keypair (first candidate rejected)\n", e->name);
    ecdh_ff_first = 1;
    nc_randombytes_set_hook(ecdh_rejecting_rng);
    r = e->keypair(pk, sk);                           /* sk stays secret (poisoned RNG output) */
    nc_randombytes_set_hook(poisoned_rng);
    PUBLIC(pk, e->pklen); PUBLIC(&r, sizeof r);
    if (r || ecdh_ff_first) { fprintf(stderr, "keypair failed\n"); return 2; }
    r = e->keypair(pk2, sk2);
    PUBLIC(pk2, e->pklen); PUBLIC(&r, sizeof r);
    if (r) { fprintf(stderr, "keypair failed\n"); return 2; }
    fprintf(stderr, "[ct] %s public_from_private\n", e->name);
    r = e->public_from_private(t, sk);
    PUBLIC(t, e->pklen); PUBLIC(&r, sizeof r);
    if (r || memcmp(t, pk, e->pklen)) { fprintf(stderr, "public_from_private failed\n"); return 2; }
    fprintf(stderr, "[ct] %s shared_secret (valid peer key)\n", e->name);
    r = e->shared_secret(ss1, sk, pk2);
    PUBLIC(&r, sizeof r);                             /* the verdict is public */
    if (r) { fprintf(stderr, "shared_secret failed\n"); return 2; }
    r = e->shared_secret(ss2, sk2, pk);
    PUBLIC(&r, sizeof r);
    if (r) { fprintf(stderr, "shared_secret failed\n"); return 2; }
    fprintf(stderr, "[ct] %s shared_secret (peer key not on the curve: rejected)\n", e->name);
    memcpy(bad, pk2, e->pklen);
    bad[e->pklen - 1] ^= 1;                           /* public data */
    r = e->shared_secret(t, sk, bad);
    PUBLIC(&r, sizeof r); PUBLIC(t, e->flen);         /* verdict; output wiped to zero by contract */
    if (!r) { fprintf(stderr, "shared_secret accepted an invalid point\n"); return 2; }
    for (size_t i = 0; i < e->flen; i++)
        if (t[i]) { fprintf(stderr, "output not wiped\n"); return 2; }
    fprintf(stderr, "[ct] %s secret scalar 0 (rejected)\n", e->name);
    memset(zero, 0, sizeof zero);
    SECRET(zero, sizeof zero);
    r = e->public_from_private(t, zero);
    PUBLIC(&r, sizeof r);
    if (!r) { fprintf(stderr, "public_from_private accepted 0\n"); return 2; }
    r = e->shared_secret(t, zero, pk2);
    PUBLIC(&r, sizeof r);
    if (!r) { fprintf(stderr, "shared_secret accepted 0\n"); return 2; }
    PUBLIC(ss1, e->flen); PUBLIC(ss2, e->flen);       /* end of the secret-handling part */
    if (memcmp(ss1, ss2, e->flen)) { fprintf(stderr, "shared secrets differ\n"); return 2; }
    return 0;
}

/* nc_hybrid (X-Wing and the TLS 1.3 groups of RFC 10024), targets "hybrid_xwing",
 * "hybrid_x25519mlkem768", "hybrid_secp256r1mlkem768", "hybrid_secp384r1mlkem1024".
 * Secret: all RNG output (seeds, ML-KEM coins, ECDH private keys), the decapsulation key or
 * private state, the coins of the derandomised functions, both component secrets and the
 * combined secret. Public: encapsulation key / client share, ciphertext / server share (the
 * peer's values), every return value (the verdicts "peer value rejected", "RNG failed",
 * "private state invalid"), and an output buffer that was wiped after a failure.
 * Steps: keypair, encaps, decaps (valid); decaps with a modified ML-KEM part (implicit
 * rejection: no error); decaps with a rejected ECDH part (X25519 groups: a low-order point,
 * whose all-zero result is computed from the secret key - for X-Wing it is not an error, for
 * X25519MLKEM768 it is; P groups: a point not on the curve, rejected before any secret is
 * used); keypair_derand and encaps_derand with secret coins; encaps to an encapsulation key
 * that fails the FIPS 203 Sec. 7.2 check; for X-Wing also derive_keypair on secret input. */
typedef struct {
    const char *name;
    size_t pk, sk, ct, ss, kcoins, ecoins;
    size_t kem_ct_off, ec_ct_off, ec_pk; /* parts of the ciphertext / server share */
    size_t kem_pk_off;                   /* ML-KEM encapsulation key inside pk */
    int low_order_is_error;              /* -1: P curve (invalid point), 0: X-Wing, 1: X25519 group */
    int (*keypair)(uint8_t *, uint8_t *);
    int (*keypair_derand)(uint8_t *, uint8_t *, const uint8_t *);
    int (*encaps)(uint8_t *, uint8_t *, const uint8_t *);
    int (*encaps_derand)(uint8_t *, uint8_t *, const uint8_t *, const uint8_t *);
    int (*decaps)(uint8_t *, const uint8_t *, const uint8_t *);
} hybrid_ct_t;
#define HYB(nm, fn, FN, kco, eco, ecpk, kpo, low) \
    {nm, NC_HYBRID_##FN##_PUBLICKEYBYTES, NC_HYBRID_##FN##_SECRETKEYBYTES, NC_HYBRID_##FN##_CIPHERTEXTBYTES, \
     NC_HYBRID_##FN##_BYTES, NC_HYBRID_##FN##_KEYPAIR_SEEDBYTES, NC_HYBRID_##FN##_ENCAPS_SEEDBYTES, \
     kco, eco, ecpk, kpo, low, nc_hybrid_##fn##_keypair, nc_hybrid_##fn##_keypair_derand, \
     nc_hybrid_##fn##_encaps, nc_hybrid_##fn##_encaps_derand, nc_hybrid_##fn##_decaps}
static const hybrid_ct_t HYBRIDS[] = {
    HYB("hybrid_xwing", xwing, XWING, 0, 1088, 32, 0, 0),
    HYB("hybrid_x25519mlkem768", x25519mlkem768, X25519MLKEM768, 0, 1088, 32, 0, 1),
    HYB("hybrid_secp256r1mlkem768", secp256r1mlkem768, SECP256R1MLKEM768, 65, 0, 65, 65, -1),
    HYB("hybrid_secp384r1mlkem1024", secp384r1mlkem1024, SECP384R1MLKEM1024, 97, 0, 97, 97, -1),
};
static int run_hybrid(const hybrid_ct_t *h) {
    uint8_t *pk = malloc(h->pk), *sk = malloc(h->sk), *ct = malloc(h->ct), *ct2 = malloc(h->ct);
    uint8_t *pk2 = malloc(h->pk), *sk2 = malloc(h->sk);
    uint8_t ss1[80], ss2[80], ss3[80], coins[112];
    int r, ret = 2;
    if (!pk || !sk || !ct || !ct2 || !pk2 || !sk2) { fprintf(stderr, "out of memory\n"); goto out; }
    fprintf(stderr, "[ct] %s keypair\n", h->name);
    r = h->keypair(pk, sk);                          /* sk stays secret */
    PUBLIC(pk, h->pk); PUBLIC(&r, sizeof r);
    if (r) { fprintf(stderr, "keypair failed\n"); goto out; }
    fprintf(stderr, "[ct] %s encaps\n", h->name);
    r = h->encaps(ct, ss1, pk);
    PUBLIC(ct, h->ct); PUBLIC(&r, sizeof r);
    if (r) { fprintf(stderr, "encaps failed\n"); goto out; }
    fprintf(stderr, "[ct] %s decaps\n", h->name);
    r = h->decaps(ss2, ct, sk);
    PUBLIC(&r, sizeof r);
    if (r) { fprintf(stderr, "decaps failed\n"); goto out; }
    fprintf(stderr, "[ct] %s decaps (modified ML-KEM part, implicit rejection)\n", h->name);
    memcpy(ct2, ct, h->ct);
    ct2[h->kem_ct_off + 100] ^= 0x01;
    r = h->decaps(ss3, ct2, sk);
    PUBLIC(&r, sizeof r);
    if (r) { fprintf(stderr, "decaps of a modified ciphertext failed\n"); goto out; }
    fprintf(stderr, "[ct] %s decaps (low-order X25519 point / invalid curve point)\n", h->name);
    memcpy(ct2, ct, h->ct);
    if (h->low_order_is_error < 0) ct2[h->ec_ct_off + h->ec_pk - 1] ^= 0x01;   /* not on the curve */
    else { memset(ct2 + h->ec_ct_off, 0, 32); ct2[h->ec_ct_off] = 1; }         /* u = 1: order 4 */
    r = h->decaps(ss3, ct2, sk);
    PUBLIC(&r, sizeof r);                            /* the verdict is public */
    if (h->low_order_is_error == 0) {
        if (r) { fprintf(stderr, "X-Wing must not reject a low-order point\n"); goto out; }
    } else {
        if (r != NC_HYBRID_ERR_PEER) { fprintf(stderr, "invalid ECDH part not rejected\n"); goto out; }
        PUBLIC(ss3, h->ss);                          /* wiped to zero by contract */
        for (size_t i = 0; i < h->ss; i++)
            if (ss3[i]) { fprintf(stderr, "output not wiped\n"); goto out; }
    }
    fprintf(stderr, "[ct] %s keypair_derand, encaps_derand (secret coins)\n", h->name);
    poisoned_rng(coins, h->kcoins);
    if (h->low_order_is_error < 0) coins[64] &= 0x7f;   /* scalar below the group order */
    r = h->keypair_derand(pk2, sk2, coins);
    PUBLIC(pk2, h->pk); PUBLIC(&r, sizeof r);
    if (r) { fprintf(stderr, "keypair_derand failed\n"); goto out; }
    poisoned_rng(coins, h->ecoins);
    if (h->low_order_is_error < 0) coins[32] &= 0x7f;
    r = h->encaps_derand(ct2, ss3, pk2, coins);
    PUBLIC(ct2, h->ct); PUBLIC(&r, sizeof r);
    if (r) { fprintf(stderr, "encaps_derand failed\n"); goto out; }
    r = h->decaps(ss3, ct2, sk2);
    PUBLIC(&r, sizeof r);
    if (r) { fprintf(stderr, "decaps failed\n"); goto out; }
    if (h->low_order_is_error == 0) {
        fprintf(stderr, "[ct] %s derive_keypair (secret input keying material)\n", h->name);
        poisoned_rng(coins, 48);
        r = nc_hybrid_xwing_derive_keypair(pk2, sk2, coins, 48);
        PUBLIC(pk2, h->pk); PUBLIC(&r, sizeof r);
        if (r) { fprintf(stderr, "derive_keypair failed\n"); goto out; }
    }
    fprintf(stderr, "[ct] %s encaps (encapsulation key fails the FIPS 203 check)\n", h->name);
    memcpy(pk2, pk, h->pk);
    pk2[h->kem_pk_off] = 0xff; pk2[h->kem_pk_off + 1] |= 0x0f;   /* coefficient >= q; public data */
    r = h->encaps(ct2, ss3, pk2);
    PUBLIC(&r, sizeof r);
    if (r != NC_HYBRID_ERR_PEER) { fprintf(stderr, "invalid encapsulation key not rejected\n"); goto out; }
    PUBLIC(ss1, h->ss); PUBLIC(ss2, h->ss);          /* end of the secret-handling part */
    if (memcmp(ss1, ss2, h->ss)) { fprintf(stderr, "shared secrets differ\n"); goto out; }
    ret = 0;
out:
    free(pk); free(sk); free(ct); free(ct2); free(pk2); free(sk2);
    return ret;
}

/* ---- nc_keys: PKCS#8 / PEM / raw container with secret key bytes ----
 * Secret: the octets of the seed and of the private key. Public: the algorithm, the form, all
 * lengths and therefore every tag and length octet of the DER structure, the layout of the
 * PEM text (which characters are base64 characters, line ends, padding) and whether an input
 * is accepted.
 * A base64 character can hold bits of a (public) length octet next to key bits; memcheck
 * tracks the arithmetic that maps such a character only approximately, so after a PEM decode
 * the structure octets of the result carry "undefined" bits although they are public. The
 * harness therefore re-marks the decoded DER by position: everything outside the key ranges
 * (known from the encoding step) is public, the key ranges stay secret. */
static int run_keys_form(nc_keys_alg alg, int form, int with_pub) {
    static uint8_t seed[64], key[8192], pub[4096], der[16384], der2[16384], raw[8192 + 16];
    static char pem[24000];
    const nc_keys_alg_info *a = nc_keys_alg_get(alg);
    nc_keys_private k, d, d2;
    const uint8_t *rk;
    nc_keys_alg ralg;
    size_t n = 0, n2 = 0, plen = 0, rlen = 0;
    int r, rpriv;

    fprintf(stderr, "[ct] keys %s form %d%s\n", a->name, form, with_pub ? " +publicKey" : "");
    memset(&k, 0, sizeof k);
    k.alg = alg;
    k.form = form;
    poisoned_rng(seed, sizeof seed);
    poisoned_rng(key, a->sk_len);
    memset(pub, 0x5a, a->pk_len);
    if (form == NC_KEYS_FORM_SEED || form == NC_KEYS_FORM_BOTH) { k.seed = seed; k.seed_len = a->seed_len; }
    if (form != NC_KEYS_FORM_SEED) { k.key = key; k.key_len = a->sk_len; }
    if (with_pub) { k.pub = pub; k.pub_len = a->pk_len; }

    r = nc_keys_pkcs8_encode(&k, der, sizeof der, &n);
    if (r) { fprintf(stderr, "pkcs8_encode failed\n"); return 2; }
    r = nc_keys_pkcs8_decode(der, n, &d);
    if (r || d.form != form) { fprintf(stderr, "pkcs8_decode failed\n"); return 2; }
    r = nc_keys_pem_encode(NC_KEYS_PEM_PRIVATE, der, n, pem, sizeof pem, &plen);
    if (r) { fprintf(stderr, "pem_encode failed\n"); return 2; }
    r = nc_keys_pem_decode(NC_KEYS_PEM_PRIVATE, pem, plen, der2, sizeof der2, &n2);
    if (r || n2 != n) { fprintf(stderr, "pem_decode failed\n"); return 2; }
    /* structure octets are public (see above), key ranges stay secret */
    PUBLIC(der2, n2);
    if (d.seed) SECRET(der2 + (d.seed - der), d.seed_len);
    if (d.key) SECRET(der2 + (d.key - der), d.key_len);
    r = nc_keys_pkcs8_decode(der2, n2, &d2);
    if (r || d2.form != form || d2.key_len != d.key_len || d2.seed_len != d.seed_len) {
        fprintf(stderr, "pkcs8_decode after PEM failed\n");
        return 2;
    }
    r = nc_keys_pkcs8_encode(&d2, der, sizeof der, &n);
    if (r || n != n2) { fprintf(stderr, "re-encode failed\n"); return 2; }
    /* rejected inputs: wrong label, truncated text, output too small (wipes the output) */
    if (nc_keys_pem_decode(NC_KEYS_PEM_PUBLIC, pem, plen, der2, sizeof der2, &n2) == 0 ||
        nc_keys_pem_decode(NC_KEYS_PEM_PRIVATE, pem, plen - 3, der2, sizeof der2, &n2) == 0 ||
        nc_keys_pem_decode(NC_KEYS_PEM_PRIVATE, pem, plen, der2, n - 1, &n2) == 0 ||
        nc_keys_pkcs8_encode(&k, der2, n - 1, &n2) == 0) {
        fprintf(stderr, "invalid input accepted\n");
        return 2;
    }
    /* raw container (the library's own format) with the same secret key */
    if (k.key) {
        r = nc_keys_raw_encode(alg, 1, key, a->sk_len, raw, sizeof raw, &rlen);
        if (r == 0) r = nc_keys_raw_decode(raw, rlen, &ralg, &rpriv, &rk, &n2);
        if (r || ralg != alg || !rpriv || n2 != a->sk_len) { fprintf(stderr, "raw container failed\n"); return 2; }
    }
    PUBLIC(seed, sizeof seed); PUBLIC(key, sizeof key); PUBLIC(der, sizeof der);   /* end of the secret part */
    PUBLIC(der2, sizeof der2); PUBLIC(pem, sizeof pem); PUBLIC(raw, sizeof raw);
    return 0;
}

static int run_keys(void) {
    static const nc_keys_alg CHOICE[] = {NC_KEYS_ALG_MLKEM_512, NC_KEYS_ALG_MLKEM_768, NC_KEYS_ALG_MLKEM_1024,
                                         NC_KEYS_ALG_MLDSA_44, NC_KEYS_ALG_MLDSA_65, NC_KEYS_ALG_MLDSA_87};
    static const nc_keys_alg RAWS[] = {NC_KEYS_ALG_SLHDSA_SHA2_128S, NC_KEYS_ALG_SLHDSA_SHAKE_192F,
                                       NC_KEYS_ALG_SLHDSA_SHA2_256S, NC_KEYS_ALG_X25519};
    int r = 0;
    for (size_t i = 0; i < sizeof CHOICE / sizeof *CHOICE && !r; i++)
        for (int form = NC_KEYS_FORM_SEED; form <= NC_KEYS_FORM_BOTH && !r; form++)
            for (int wp = 0; wp < 2 && !r; wp++) r = run_keys_form(CHOICE[i], form, wp);
    for (size_t i = 0; i < sizeof RAWS / sizeof *RAWS && !r; i++)
        for (int wp = 0; wp < 2 && !r; wp++) r = run_keys_form(RAWS[i], NC_KEYS_FORM_RAW, wp);
    return r;
}

/* nc_hpke, targets "hpke_x25519", "hpke_p256", "hpke_mlkem_768", "hpke_xwing",
 * "hpke_mlkem1024_p384".
 * Secret: the private keys and the encapsulation randomness (poisoned RNG output), the PSK, the
 * plaintext, the exported values, and everything derived inside (shared secret, key, base
 * nonce, exporter secret: the context). Public: the suite, public keys, enc, info, psk_id, aad,
 * the ciphertext once output, the sequence number and every return code (in particular the
 * verdict of open). Steps: GenerateKeyPair; PSK-mode sender setup + two seals; receiver setup +
 * two opens; an open of a modified ciphertext (rejected, plaintext wiped); export on both
 * sides; for the DHKEMs the same once in Auth mode (static sender key secret). The KDF is
 * HKDF-SHA256 for the first pass and SHAKE256 (one-stage) for the Auth / second pass. */
static int run_hpke(uint16_t kem, uint16_t aead) {
    static uint8_t pk[NC_HPKE_MAX_NPK], pkS[NC_HPKE_MAX_NPK], enc[NC_HPKE_MAX_NENC];
    uint8_t sk[NC_HPKE_MAX_NSK], skS[NC_HPKE_MAX_NSK], psk[32], pt[48], ct[48 + NC_HPKE_NT], back[48];
    uint8_t ex1[32], ex2[32];
    static const uint8_t info[] = "ct_check info", aad[] = "ct_check aad", psk_id[] = "psk id";
    size_t npk = nc_hpke_kem_npk(kem), nsk = nc_hpke_kem_nsk(kem), nenc = nc_hpke_kem_nenc(kem);
    nc_hpke_suite su = {kem, NC_HPKE_KDF_HKDF_SHA256, aead};
    nc_hpke_ctx cs, cr;
    int r, pass, auth = nc_hpke_kem_has_auth(kem);
    fprintf(stderr, "[ct] hpke %04x generate_key_pair\n", kem);
    r = nc_hpke_generate_key_pair(kem, pk, sk);             /* sk stays secret */
    PUBLIC(pk, npk); PUBLIC(&r, sizeof r);
    if (r) { fprintf(stderr, "generate_key_pair failed\n"); return 2; }
    r = nc_hpke_generate_key_pair(kem, pkS, skS);
    PUBLIC(pkS, npk); PUBLIC(&r, sizeof r);
    if (r) { fprintf(stderr, "generate_key_pair failed\n"); return 2; }
    poisoned_rng(psk, sizeof psk);
    poisoned_rng(pt, sizeof pt);
    for (pass = 0; pass < 2; pass++) {
        int mode = pass == 0 ? NC_HPKE_MODE_PSK : (auth ? NC_HPKE_MODE_AUTH_PSK : NC_HPKE_MODE_PSK);
        const uint8_t *s_sk = mode == NC_HPKE_MODE_AUTH_PSK ? skS : NULL, *s_pk = mode == NC_HPKE_MODE_AUTH_PSK ? pkS : NULL;
        size_t s_sklen = s_sk ? nsk : 0, s_pklen = s_pk ? npk : 0;
        if (pass == 1) su.kdf = NC_HPKE_KDF_SHAKE256;
        fprintf(stderr, "[ct] hpke %04x kdf %04x mode %d: setup_sender, seal\n", kem, su.kdf, mode);
        r = nc_hpke_setup_sender(&cs, enc, &su, mode, pk, npk, info, sizeof info, psk, sizeof psk,
                                 psk_id, sizeof psk_id, s_sk, s_sklen);
        PUBLIC(enc, nenc); PUBLIC(&r, sizeof r);
        PUBLIC(&cs.seq, sizeof cs.seq); PUBLIC(&cs.role, sizeof cs.role);
        if (r) { fprintf(stderr, "setup_sender failed\n"); return 2; }
        fprintf(stderr, "[ct] hpke %04x: setup_receiver\n", kem);
        r = nc_hpke_setup_receiver(&cr, &su, mode, enc, nenc, sk, nsk, info, sizeof info, psk, sizeof psk,
                                   psk_id, sizeof psk_id, s_pk, s_pklen);
        PUBLIC(&r, sizeof r);
        if (r) { fprintf(stderr, "setup_receiver failed\n"); return 2; }
        for (int i = 0; i < 2; i++) {
            r = nc_hpke_context_seal(&cs, aad, sizeof aad, pt, sizeof pt, ct);
            PUBLIC(ct, sizeof ct); PUBLIC(&r, sizeof r);
            if (r) { fprintf(stderr, "seal failed\n"); return 2; }
            fprintf(stderr, "[ct] hpke %04x: open (message %d)\n", kem, i);
            r = nc_hpke_context_open(&cr, aad, sizeof aad, ct, sizeof ct, back);
            PUBLIC(&r, sizeof r);                           /* the verdict is public */
            if (r) { fprintf(stderr, "open failed\n"); return 2; }
        }
        fprintf(stderr, "[ct] hpke %04x: open (modified ciphertext: rejected)\n", kem);
        r = nc_hpke_context_seal(&cs, aad, sizeof aad, pt, sizeof pt, ct);
        PUBLIC(ct, sizeof ct); PUBLIC(&r, sizeof r);
        if (r) { fprintf(stderr, "seal failed\n"); return 2; }
        ct[5] ^= 1;
        r = nc_hpke_context_open(&cr, aad, sizeof aad, ct, sizeof ct, back);
        PUBLIC(&r, sizeof r); PUBLIC(back, sizeof back);    /* verdict; output wiped to zero by contract */
        if (r != NC_HPKE_ERR_OPEN) { fprintf(stderr, "modified ciphertext accepted\n"); return 2; }
        for (size_t i = 0; i < sizeof back; i++)
            if (back[i]) { fprintf(stderr, "plaintext not wiped\n"); return 2; }
        ct[5] ^= 1;
        r = nc_hpke_context_open(&cr, aad, sizeof aad, ct, sizeof ct, back);
        PUBLIC(&r, sizeof r);
        if (r) { fprintf(stderr, "open after a rejected message failed\n"); return 2; }
        fprintf(stderr, "[ct] hpke %04x: export\n", kem);
        r = nc_hpke_context_export(&cs, ex1, sizeof ex1, aad, sizeof aad);
        r |= nc_hpke_context_export(&cr, ex2, sizeof ex2, aad, sizeof aad);
        PUBLIC(&r, sizeof r);
        if (r) { fprintf(stderr, "export failed\n"); return 2; }
        PUBLIC(ex1, sizeof ex1); PUBLIC(ex2, sizeof ex2); PUBLIC(back, sizeof back);   /* end of this pass */
        {
            uint8_t ptpub[sizeof pt];
            memcpy(ptpub, pt, sizeof pt);
            PUBLIC(ptpub, sizeof ptpub);
            if (memcmp(ex1, ex2, sizeof ex1) || memcmp(back, ptpub, sizeof ptpub)) {
                fprintf(stderr, "sender and receiver disagree\n");
                return 2;
            }
        }
        nc_hpke_context_clear(&cs);
        nc_hpke_context_clear(&cr);
    }
    fprintf(stderr, "[ct] hpke %04x: single-shot seal / open (base mode)\n", kem);
    r = nc_hpke_seal(&su, enc, ct, pk, npk, info, sizeof info, aad, sizeof aad, pt, sizeof pt);
    PUBLIC(enc, nenc); PUBLIC(ct, sizeof ct); PUBLIC(&r, sizeof r);
    if (r) { fprintf(stderr, "seal failed\n"); return 2; }
    r = nc_hpke_open(&su, back, enc, nenc, sk, nsk, info, sizeof info, aad, sizeof aad, ct, sizeof ct);
    PUBLIC(&r, sizeof r);
    if (r) { fprintf(stderr, "open failed\n"); return 2; }
    return 0;
}


/* ---- nc_keys, key management layer: wrap / unwrap / re-wrap and key hierarchy ----
 * Secret: the wrapped key, the KEK, the HPKE private key, the PSK, the master key and the
 * derived subkey. Public: the container (header, enc, ciphertext), the recipient public key,
 * all lengths and identifiers, and every accept / reject verdict.
 * The wrapped key is an opaque (symmetric) key here: all of its octets are secret. For a
 * PKCS#8 or raw-container payload the tag and length octets are public by design and are read
 * after authentication; the encoding of such keys is covered by the target "keys". */
static int run_keys_env_suite(const nc_keys_suite *suite, int psk_mode) {
    static uint8_t pk[NC_HPKE_MAX_NPK], sk[NC_HPKE_MAX_NSK], c1[4096], c2[4096], out[8192];
    uint8_t kek[32], key[48], psk[32], back[160];
    nc_keys_wrap_to to, to_kek;
    nc_keys_unwrap_with with, with_kek;
    nc_keys_wrap_meta meta;
    size_t n1 = 0, n2 = 0, kl = 0, need;
    int r;

    fprintf(stderr, "[ct] keys_env %s%04x/%04x/%04x%s\n", suite ? "HPKE " : "KWP ", suite ? suite->kem : 0,
            suite ? suite->kdf : 0, suite ? suite->aead : 0, psk_mode ? " PSK" : "");
    poisoned_rng(kek, sizeof kek);
    poisoned_rng(key, sizeof key);
    poisoned_rng(psk, sizeof psk);
    memset(&meta, 0, sizeof meta);
    meta.key_form = NC_KEYS_KEYFORM_OPAQUE;
    meta.key_id = (const uint8_t *)"key-1";
    meta.key_id_len = 5;
    memset(&to_kek, 0, sizeof to_kek);
    to_kek.method = NC_KEYS_WRAP_KWP;
    to_kek.kek = kek;
    to_kek.kek_id = (const uint8_t *)"kek";
    to_kek.kek_id_len = 3;
    memset(&with_kek, 0, sizeof with_kek);
    with_kek.kek = kek;
    to = to_kek;
    with = with_kek;
    if (suite != NULL) {
        r = nc_hpke_generate_key_pair(suite->kem, pk, sk);          /* sk stays secret */
        PUBLIC(pk, sizeof pk); PUBLIC(&r, sizeof r);
        if (r) { fprintf(stderr, "generate_key_pair failed\n"); return 2; }
        memset(&to, 0, sizeof to);
        to.method = psk_mode ? NC_KEYS_WRAP_HPKE_PSK : NC_KEYS_WRAP_HPKE_BASE;
        to.suite = *suite;
        to.pk = pk; to.pk_len = nc_hpke_kem_npk(suite->kem);
        memset(&with, 0, sizeof with);
        with.sk = sk; with.sk_len = nc_hpke_kem_nsk(suite->kem);
        if (psk_mode) {
            to.psk = psk; to.psk_len = 32; to.psk_id = (const uint8_t *)"psk"; to.psk_id_len = 3;
            with.psk = psk; with.psk_len = 32; with.psk_id = (const uint8_t *)"psk"; with.psk_id_len = 3;
        }
    }
    /* wrap, unwrap */
    r = nc_keys_wrap(&to, &meta, key, sizeof key, c1, sizeof c1, &n1);
    PUBLIC(&r, sizeof r); PUBLIC(c1, sizeof c1);                    /* the container is public */
    if (r) { fprintf(stderr, "wrap failed\n"); return 2; }
    r = nc_keys_unwrap(&with, c1, n1, back, sizeof back, &kl, NULL);
    PUBLIC(&r, sizeof r); PUBLIC(&kl, sizeof kl);
    if (r || kl != sizeof key) { fprintf(stderr, "unwrap failed\n"); return 2; }
    /* re-wrap to the KEK and from there back to the first destination */
    need = nc_keys_rewrap_bufsize(&to_kek, c1, n1);
    r = nc_keys_rewrap(&with, &to_kek, c1, n1, out, need, &n2);
    PUBLIC(&r, sizeof r); PUBLIC(out, sizeof out);
    if (r || n2 == 0 || n2 > sizeof c2) { fprintf(stderr, "rewrap to KEK failed\n"); return 2; }
    memcpy(c2, out, n2);
    need = nc_keys_rewrap_bufsize(&to, c2, n2);
    r = nc_keys_rewrap(&with_kek, &to, c2, n2, out, need, &n1);
    PUBLIC(&r, sizeof r); PUBLIC(out, sizeof out);
    if (r) { fprintf(stderr, "rewrap from KEK failed\n"); return 2; }
    r = nc_keys_unwrap(&with, out, n1, back, sizeof back, &kl, NULL);
    PUBLIC(&r, sizeof r); PUBLIC(&kl, sizeof kl);
    if (r || kl != sizeof key) { fprintf(stderr, "unwrap after rewrap failed\n"); return 2; }
    /* rejected containers: modified header, modified ciphertext, wrong kind of key */
    c1[24] ^= 1;
    r = nc_keys_unwrap(&with, c1, n1, back, sizeof back, &kl, NULL);
    PUBLIC(&r, sizeof r); PUBLIC(back, sizeof back);                /* rejected: wiped by contract */
    if (r != NC_KEYS_ERR_AUTH) { fprintf(stderr, "modified header accepted\n"); return 2; }
    c1[24] ^= 1; c1[n1 - 1] ^= 1;
    r = nc_keys_unwrap(&with, c1, n1, back, sizeof back, &kl, NULL);
    PUBLIC(&r, sizeof r); PUBLIC(back, sizeof back);
    if (r != NC_KEYS_ERR_AUTH) { fprintf(stderr, "modified ciphertext accepted\n"); return 2; }
    r = nc_keys_rewrap(&with, &to_kek, c1, n1, out, sizeof out, &n2);
    PUBLIC(&r, sizeof r); PUBLIC(out, sizeof out);
    if (r != NC_KEYS_ERR_AUTH) { fprintf(stderr, "rewrap of a modified container accepted\n"); return 2; }
    PUBLIC(kek, sizeof kek); PUBLIC(key, sizeof key); PUBLIC(psk, sizeof psk); PUBLIC(sk, sizeof sk);
    return 0;
}

static int run_keys_env(void) {
    /* NC_KEYS_SUITE_CLASSICAL_X25519: the verdict of the X25519 all-zero check, on which
     * nc_hpke branches, is marked public in nc_hpke.c (grp_dh); see the targets "hpke_x25519". */
    /* The default suite by its own name (MLKEM1024-P384) and X-Wing, the former default, by
     * its own name: both stay measured whatever NC_KEYS_SUITE_DEFAULT names. */
    static const nc_keys_suite SUITES[] = {NC_KEYS_SUITE_MLKEM1024_P384, NC_KEYS_SUITE_XWING, NC_KEYS_SUITE_MLKEM1024,
                                           NC_KEYS_SUITE_CLASSICAL_P384, NC_KEYS_SUITE_CLASSICAL_X25519};
    static const nc_keys_suite DEF = NC_KEYS_SUITE_DEFAULT;
    static const int HASHES[] = {NC_KEYS_DERIVE_SHA256, NC_KEYS_DERIVE_SHA384, NC_KEYS_DERIVE_SHA512};
    uint8_t master[48], sub[96];
    int r = run_keys_env_suite(NULL, 0), def_seen = 0;
    for (size_t i = 0; i < sizeof SUITES / sizeof *SUITES; i++)
        def_seen |= SUITES[i].kem == DEF.kem && SUITES[i].kdf == DEF.kdf && SUITES[i].aead == DEF.aead;
    if (!def_seen) { fprintf(stderr, "the default suite is not in the list of keys_env\n"); return 2; }
    for (size_t i = 0; i < sizeof SUITES / sizeof *SUITES && !r; i++)
        for (int p = 0; p < 2 && !r; p++) r = run_keys_env_suite(&SUITES[i], p);
    if (r) return r;
    fprintf(stderr, "[ct] keys_env derive\n");
    poisoned_rng(master, sizeof master);
    for (size_t i = 0; i < 3; i++) {
        r = nc_keys_derive(HASHES[i], master, sizeof master, (const uint8_t *)"purpose", 7,
                           (const uint8_t *)"id", 2, 5, sub, sizeof sub);
        PUBLIC(&r, sizeof r);
        if (r) { fprintf(stderr, "derive failed\n"); return 2; }
    }
    r = nc_keys_derive(0, master, 31, (const uint8_t *)"purpose", 7, NULL, 0, 0, sub, 32); /* refused: wiped */
    PUBLIC(&r, sizeof r); PUBLIC(sub, sizeof sub); PUBLIC(master, sizeof master);
    return r == NC_KEYS_ERR_LENGTH ? 0 : 2;
}

/* ML-DSA: libnc_mldsa contains the portable build of mldsa-native and, on x86-64 and AArch64, a
 * native build with upstream's AVX2 / Neon assembly, chosen per operation by the CPU features
 * (src/mldsa/nc_mldsa_internal.h). The targets mldsa44/65/87 and mldsa<nn>_ext FORCE THE PORTABLE
 * BUILD: the native build's features are removed with the CPU test mask of nc_common. The same
 * targets with the suffix _native run the native build; they fail with exit code 2 where it is
 * not selected (not in the library, processor without the features, or NC_CPU_DISABLE). Every
 * other target that contains ML-DSA (keys, keys_env) runs the automatic selection; run it with
 * NC_CPU_DISABLE=avx2,asimd for the portable build. Declared here because the private headers
 * are not on this program's include path. */
uint32_t nc_cpu_internal_set_mask(uint32_t disable);
int nc_mldsa_internal_native_selected(void);
uint32_t nc_mldsa_internal_native_need(void);
const char *nc_mldsa_internal_backend_name(void);
static const char *mldsa_select(const char *t, char *buf, size_t buflen) {
    static const char SUFFIX[] = "_native";
    size_t n = strlen(t), sl = sizeof SUFFIX - 1;
    if (strncmp(t, "mldsa", 5) != 0) return t;
    if (n > sl && !strcmp(t + n - sl, SUFFIX)) {
        if (n - sl >= buflen) return NULL;
        if (!nc_mldsa_internal_native_selected()) {
            fprintf(stderr, "no native ML-DSA build selected on this machine (%s)\n", nc_mldsa_internal_backend_name());
            return NULL;
        }
        memcpy(buf, t, n - sl);
        buf[n - sl] = '\0';
        t = buf;
    } else {
        nc_cpu_internal_set_mask(nc_mldsa_internal_native_need());
    }
    fprintf(stderr, "[ct] ML-DSA build: %s\n", nc_mldsa_internal_backend_name());
    return t;
}

/* SLH-DSA SHA2 sets: slhdsa-c's SHA-256 (src/slhdsa/upstream/sha2_256.c) runs the hardware
 * compression of nc_hash where nc_hash selects it, and its own portable code otherwise. A
 * slhdsa_sha2_* target without a suffix removes the hardware features with the test mask (the
 * portable code, the code of the earlier evidence); "_hw" keeps them and ends with exit code 2 if
 * the hardware compression is not selected here (under memcheck on x86-64: Valgrind does not
 * report SHA-NI). Writes the name of the SIGS entry to buf; returns nonzero for exit code 2. */
static int slhdsa_select(const char *t, char *buf, size_t buflen) {
    size_t n = strlen(t);
    if (n >= buflen) return 1;
    memcpy(buf, t, n + 1);
    if (n > 3 && !strcmp(t + n - 3, "_hw")) {
        buf[n - 3] = '\0';
        if (!nc_hash_internal_sha256_hw_selected()) {
            fprintf(stderr, "no nc_hash hardware SHA-256 compression on this machine (or it is switched off)\n");
            return 1;
        }
        fprintf(stderr, "[ct] nc_hash SHA-256 compression: hardware (slhdsa-c's SHA-256)\n");
    } else {
        nc_cpu_internal_set_mask(nc_hash_internal_sha256_hw_need());
        if (nc_hash_internal_sha256_hw_selected()) {
            fprintf(stderr, "the test mask did not select the portable SHA-256 compression\n");
            return 1;
        }
        fprintf(stderr, "[ct] nc_hash SHA-256 compression: portable (slhdsa-c's own)\n");
    }
    return 0;
}

/* The targets built on ML-KEM or ML-DSA (hybrid_*, hpke_mlkem_768, hpke_xwing,
 * hpke_mlkem1024_p384, keys, keys_env) run whatever build the library selects. They print it, in
 * the lines of the mlkem / mldsa targets (and the SHA-256 compression of nc_hash, which they all
 * use), so that a log says which code a "clean" refers to
 * (NC_CPU_DISABLE changes the selection, and so does the CPU that Valgrind presents). */
static void report_builds(int with_mldsa) {
    fprintf(stderr, "[ct] nc_mlkem build: %s (selected by the library)\n",
            nc_mlkem_internal_native_selected() ? "native" : "portable");
    if (with_mldsa)
        fprintf(stderr, "[ct] ML-DSA build: %s (selected by the library)\n", nc_mldsa_internal_backend_name());
    fprintf(stderr, "[ct] nc_hash SHA-256 compression: %s (selected by the library)\n",
            nc_hash_internal_sha256_hw_selected() ? "hardware" : "portable");
}

int main(int argc, char **argv) {
    static const char *SYM[] = {"ascon_aead128", "ascon_aead128_ex", "ascon_hash256", "ascon_hash_inc",
                                "rijndael256", "hctr2_aes256",
                                "chctr2_aes128", "chctr2_aes256", "hctr2_r256", "wgcm",
                                "wgcm_wghash", "wgcm_dggp", "wgcm_avanzi"};
    if (argc < 2 || !strcmp(argv[1], "list")) {
        for (size_t i = 0; i < sizeof SIGS / sizeof *SIGS; i++) printf("%s\n", SIGS[i].name);
        for (size_t i = 0; i < sizeof MLDSAXS / sizeof *MLDSAXS; i++) printf("%s\n", MLDSAXS[i].name);
        printf("mldsa44_native\nmldsa65_native\nmldsa87_native\n");
        for (size_t i = 0; i < sizeof MLDSAXS / sizeof *MLDSAXS; i++) printf("%s_native\n", MLDSAXS[i].name);
        printf("faest_128f_ext\n");
        printf("faest_128f_portable\nfaest_128f_sse2\nfaest_128f_avx2\n");
        printf("faest_128f_ext_portable\nfaest_em_128f_portable\nfaest_256f_portable\nfaest_em_256f_portable\n");
        printf("faest_256f_sse2\nfaest_em_256f_sse2\nfaest_256f_avx2\nfaest_em_256f_avx2\n");
        printf("faest_192f_portable\nfaest_192f_sse2\nfaest_192f_avx2\n");
        printf("keys\n");
        printf("keys_env\n");
        printf("aead_aes_gcm\naead_chacha20_poly1305\naead_aes_kw\naead_aes_gcm_hw\naead_aes_kw_hw\n");
        printf("x25519\n");
        printf("hpke_x25519\nhpke_p256\nhpke_mlkem_768\nhpke_xwing\nhpke_mlkem1024_p384\n");
        for (size_t i = 0; i < sizeof ECDHS / sizeof *ECDHS; i++) printf("%s\n", ECDHS[i].name);
        for (size_t i = 0; i < sizeof HYBRIDS / sizeof *HYBRIDS; i++) printf("%s\n", HYBRIDS[i].name);
        printf("hash\nkdf_hmac\nkdf_hkdf\nhash_hw\nkdf_hmac_hw\nkdf_hkdf_hw\n");
        printf("slhdsa_sha2_128f_hw\n");
        for (size_t i = 0; i < sizeof HQCS / sizeof *HQCS; i++) printf("%s\n", HQCS[i].name);
        for (size_t i = 0; i < sizeof FRODOS / sizeof *FRODOS; i++) printf("%s\n", FRODOS[i].name);
        for (size_t i = 0; i < sizeof MCELIECES / sizeof *MCELIECES; i++) printf("%s\n", MCELIECES[i].name);
        for (size_t i = 0; i < sizeof MLKEMS / sizeof *MLKEMS; i++) printf("%s\n", MLKEMS[i].name);
        for (size_t i = 0; i < sizeof MLKEMS / sizeof *MLKEMS; i++) printf("%s_native\n", MLKEMS[i].name);
        for (size_t i = 0; i < sizeof SYM / sizeof *SYM; i++) printf("%s\n", SYM[i]);
        return 0;
    }
    int phase = argc > 2 ? atoi(argv[2]) : 0;   /* 0 = keygen+sign, 1 = keygen only, 2 = sign only */
    char mldsa_name[32], slhdsa_name[32];
    argv[1] = (char *)mldsa_select(argv[1], mldsa_name, sizeof mldsa_name);
    if (argv[1] == NULL) return 2;
    nc_randombytes_set_hook(poisoned_rng);
    if (!strncmp(argv[1], "faest_", 6) && faest_select(argv[1])) return 2;
    for (size_t i = 0; i < sizeof HQCS / sizeof *HQCS; i++)
        if (!strcmp(argv[1], HQCS[i].name)) return run_hqc(&HQCS[i]);
    for (size_t i = 0; i < sizeof FRODOS / sizeof *FRODOS; i++)
        if (!strcmp(argv[1], FRODOS[i].name)) return run_frodo(&FRODOS[i]);
    for (size_t i = 0; i < sizeof MCELIECES / sizeof *MCELIECES; i++)
        if (!strcmp(argv[1], MCELIECES[i].name)) return run_hqc(&MCELIECES[i]);
    for (size_t i = 0; i < sizeof MLDSAXS / sizeof *MLDSAXS; i++)
        if (!strcmp(argv[1], MLDSAXS[i].name)) return run_mldsa_ext(&MLDSAXS[i]);
    if (!strcmp(argv[1], "faest_128f_ext")) return run_faest_ext();
    if (!strcmp(argv[1], "keys")) { report_builds(1); return run_keys(); }
    if (!strcmp(argv[1], "keys_env")) { report_builds(1); return run_keys_env(); }
    if (!strncmp(argv[1], "aead_", 5)) {
        int ae = run_aead(argv[1]);
        if (ae >= 0) return ae;
    }
    if (!strcmp(argv[1], "x25519")) return run_x25519();
    if (!strcmp(argv[1], "hpke_x25519")) return run_hpke(NC_HPKE_KEM_DHKEM_X25519_HKDF_SHA256, NC_HPKE_AEAD_CHACHA20_POLY1305);
    if (!strcmp(argv[1], "hpke_p256")) return run_hpke(NC_HPKE_KEM_DHKEM_P256_HKDF_SHA256, NC_HPKE_AEAD_AES_128_GCM);
    if (!strcmp(argv[1], "hpke_mlkem_768")) { report_builds(0); return run_hpke(NC_HPKE_KEM_MLKEM_768, NC_HPKE_AEAD_AES_256_GCM); }
    if (!strcmp(argv[1], "hpke_xwing")) { report_builds(0); return run_hpke(NC_HPKE_KEM_MLKEM768_X25519, NC_HPKE_AEAD_CHACHA20_POLY1305); }
    if (!strcmp(argv[1], "hpke_mlkem1024_p384")) { report_builds(0); return run_hpke(NC_HPKE_KEM_MLKEM1024_P384, NC_HPKE_AEAD_AES_256_GCM); }
    for (size_t i = 0; i < sizeof ECDHS / sizeof *ECDHS; i++)
        if (!strcmp(argv[1], ECDHS[i].name)) return run_ecdh(&ECDHS[i]);
    for (size_t i = 0; i < sizeof HYBRIDS / sizeof *HYBRIDS; i++)
        if (!strcmp(argv[1], HYBRIDS[i].name)) { report_builds(0); return run_hybrid(&HYBRIDS[i]); }
    if (!strncmp(argv[1], "hash", 4) || !strncmp(argv[1], "kdf_", 4)) {
        int hk = run_hashkdf(argv[1]);
        if (hk >= 0) return hk;
    }
    for (size_t i = 0; i < sizeof MLKEMS / sizeof *MLKEMS; i++) {
        size_t n = strlen(MLKEMS[i].name);
        if (!strcmp(argv[1], MLKEMS[i].name)) return run_mlkem(&MLKEMS[i], 0);
        if (!strncmp(argv[1], MLKEMS[i].name, n) && !strcmp(argv[1] + n, "_native")) return run_mlkem(&MLKEMS[i], 1);
    }
    if (!strncmp(argv[1], "slhdsa_sha2_", 12) && slhdsa_select(argv[1], slhdsa_name, sizeof slhdsa_name)) return 2;
    if (!strncmp(argv[1], "slhdsa_sha2_", 12)) argv[1] = slhdsa_name;
    for (size_t i = 0; i < sizeof SIGS / sizeof *SIGS; i++)
        if (!strcmp(argv[1], SIGS[i].name))
            return run_sig(SIGS[i].kp, SIGS[i].sg, SIGS[i].vf, SIGS[i].pk, SIGS[i].sk, SIGS[i].sig, phase);
    int r = run_symmetric(argv[1]);
    if (r < 0) fprintf(stderr, "unknown target %s\n", argv[1]);
    return r < 0 ? 2 : r;
}
