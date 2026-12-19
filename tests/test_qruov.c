/* libnewciphers - QR-UOV tests.
 *
 * Two programs are built from this file:
 *   test_qruov       links the default (leak-free signing) library. Per parameter set: round
 *                    trip with tamper checks (5x for level 1), RNG-failure / NULL / length
 *                    handling, a round trip with tamper checks on a 256 KB thread stack (all
 *                    levels), and a bit-exact key-generation check
 *                    against the official vectors (signatures of this mode are valid QR-UOV
 *                    signatures but differ from the official ones for some vectors by design).
 *   test_qruov_spec  links the specification-exact library (NC_QRUOV_SPEC_COMPAT) and
 *                    reproduces the official known answers: the complete PQCsignKAT_32.rsp
 *                    (100 vectors) is regenerated in memory with the NIST AES-256 CTR_DRBG and
 *                    its SHA-256 is compared with upstream's test/KAT_SHA256SUMS.txt
 *                    (upstream "make check-kat"; copy in tests/kat/qruov/).
 *
 * Runtime: the 100-vector run is done for the ten level-1 sets by default. For the twenty
 * level-3 and level-5 sets (several times slower with the reference code) the default run
 * checks the first vector against tests/kat/qruov/nc_qruov_first_vectors.h (SHA-256 of pk,
 * sk and sm of the first NC_QRUOV_FIRST vectors); `test_qruov_spec --full` runs all 100 vectors of
 * every set against the official digests and re-checks that table in the same run.
 * `test_qruov_spec --emit-first-vectors` regenerates the table. `--set <text>` restricts a run
 * to the parameter sets whose name contains <text> (e.g. `--full --set 5q7l10_aes`). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "nc_qruov.h"
#include "kat/qruov/nc_test_kat.h"

typedef int (*kp_fn)(uint8_t *, uint8_t *);
typedef int (*sg_fn)(uint8_t *, size_t *, const uint8_t *, size_t, const uint8_t *);
typedef int (*vf_fn)(const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *);

typedef struct {
    const char *name;
    const char *algname; /* CRYPTO_ALGNAME as printed in the .rsp header */
    int cat;             /* NIST security category 1 / 3 / 5 */
    size_t pklen, sklen, siglen;
    kp_fn keypair; sg_fn sign; vf_fn verify;
    const char *kat_sha256;
} qruov_ps;

#define PS(n, N, alg, cat, h) { #n, alg, cat, NC_QRUOV_##N##_PUBLICKEYBYTES, NC_QRUOV_##N##_SECRETKEYBYTES, \
                                NC_QRUOV_##N##_BYTES, nc_qruov_##n##_keypair, nc_qruov_##n##_sign, \
                                nc_qruov_##n##_verify, h }

static const qruov_ps g_ps[] = {
    PS(1q127l3_aes, 1Q127L3_AES, "qruov1q127l3v156m54aes", 1,
       "2d69778303e1763e4a1239e0c7195a30668af29ce486e710db558e8e9e48abf5"),
    PS(1q127l3_shake, 1Q127L3_SHAKE, "qruov1q127l3v156m54shake", 1,
       "8693020c6779e6df97859e815c4d9ecf4d1c4f592281e485fee320e65c754d44"),
    PS(1q127l10_aes, 1Q127L10_AES, "qruov1q127l10v540m60aes", 1,
       "07bca9b0cf01d56bcb19cb569685c30959bdd56fc22602d8b01309fe818b4d42"),
    PS(1q127l10_shake, 1Q127L10_SHAKE, "qruov1q127l10v540m60shake", 1,
       "5ab2eea0faec018302280004870457b26eaefacf425f01f679b79dcffbb298ce"),
    PS(1q31l3_aes, 1Q31L3_AES, "qruov1q31l3v165m60aes", 1,
       "cf535cee6280139f2e2fe5eaf95a2c98d0c7d9760b37800baac462585349db6e"),
    PS(1q31l3_shake, 1Q31L3_SHAKE, "qruov1q31l3v165m60shake", 1,
       "b060bfa8b2b94e4e5f2962eb8fed183676a3175e5a5927b32420abb40fe1c4d4"),
    PS(1q31l10_aes, 1Q31L10_AES, "qruov1q31l10v600m70aes", 1,
       "f6827e730fe4900ffbeb63ddb3af5e6b0ec1ddffa66b62f2dc3106bc78c70818"),
    PS(1q31l10_shake, 1Q31L10_SHAKE, "qruov1q31l10v600m70shake", 1,
       "5e35593537c0cdc29ede3c5519480ed8116265574754aa180ea904974f0333d9"),
    PS(1q7l10_aes, 1Q7L10_AES, "qruov1q7l10v740m100aes", 1,
       "18a70156d0a2f863a68e665ea79aa34032123ff1ac2a44c620e7da447031ed3c"),
    PS(1q7l10_shake, 1Q7L10_SHAKE, "qruov1q7l10v740m100shake", 1,
       "7c91fa3eab59a7f06501303be16d85609746d740a34b8d486a30a25f9b7032d1"),
    PS(3q127l3_aes, 3Q127L3_AES, "qruov3q127l3v228m78aes", 3,
       "88239ecd547b28e2ded3e848274ad99c565eb3b6b3ebc5b3c7942265dec3576c"),
    PS(3q127l3_shake, 3Q127L3_SHAKE, "qruov3q127l3v228m78shake", 3,
       "03895bacc36d9abf6c18be59f2c690e0e9f6b40bff0cf54793782e466f1f72c8"),
    PS(3q127l10_aes, 3Q127L10_AES, "qruov3q127l10v820m90aes", 3,
       "acf7d4fcd2ed5a14d3bf7b22dc4c49e526480c0952252d3289e94ddc1e72e5e8"),
    PS(3q127l10_shake, 3Q127L10_SHAKE, "qruov3q127l10v820m90shake", 3,
       "bfb1fe25db7d0a09060a2b652e1f6b3584988fbc4f5cdf138c62234d7e4fd39d"),
    PS(3q31l3_aes, 3Q31L3_AES, "qruov3q31l3v246m87aes", 3,
       "766d426c5d3af587f1f816686168ec0216031456ad76fc688227783a76c644df"),
    PS(3q31l3_shake, 3Q31L3_SHAKE, "qruov3q31l3v246m87shake", 3,
       "8afa8ed45ae9dbd12a50f4128d0719fa57b8d7f103a7c6a8d497f45992566097"),
    PS(3q31l10_aes, 3Q31L10_AES, "qruov3q31l10v890m100aes", 3,
       "245baf47639db4a2de2251b97a3bbde2093a757fd29e1b9de1eff7e80713e30a"),
    PS(3q31l10_shake, 3Q31L10_SHAKE, "qruov3q31l10v890m100shake", 3,
       "44cd1424c3569a7c10f4246fda82d117d40d3f2e91456c08228389ae51ca3008"),
    PS(3q7l10_aes, 3Q7L10_AES, "qruov3q7l10v1100m140aes", 3,
       "6142a8484eb781e94bcbcc11769f9ea6c2be8c006e48025e7a7e57ecbcf567e0"),
    PS(3q7l10_shake, 3Q7L10_SHAKE, "qruov3q7l10v1100m140shake", 3,
       "376a88f197637ef1f8e3023ba6aa02a9056b879c2669d39d2e228cde1192e3c7"),
    PS(5q127l3_aes, 5Q127L3_AES, "qruov5q127l3v306m105aes", 5,
       "c8331d7de0909c3d0f2492598c1d4ff8d11cb57bc6fa0e087bc4bb600bec4a95"),
    PS(5q127l3_shake, 5Q127L3_SHAKE, "qruov5q127l3v306m105shake", 5,
       "3fe70b052cc1b0eb8bb5e3c84bf21050913eb2e452a5150d99ccacffab0b4e5a"),
    PS(5q127l10_aes, 5Q127L10_AES, "qruov5q127l10v1040m110aes", 5,
       "5cdc6f9a4bbe9e4ce5206959a33581056e8799086749a33408fa867d5bd787b5"),
    PS(5q127l10_shake, 5Q127L10_SHAKE, "qruov5q127l10v1040m110shake", 5,
       "6f01434e2670e98a902ff57c49ffc0b3069f2a040bf1f4581c554195d2b24cb7"),
    PS(5q31l3_aes, 5Q31L3_AES, "qruov5q31l3v324m114aes", 5,
       "ece8b0c32cad4ab83dc147faea7ed3bcf66777c6d2fc95457d8dd88527c2121a"),
    PS(5q31l3_shake, 5Q31L3_SHAKE, "qruov5q31l3v324m114shake", 5,
       "f64bb7abc4211b958a6bc9b1f0b89398b448f9e5c7c89d35c08ed0bf73e5fa3f"),
    PS(5q31l10_aes, 5Q31L10_AES, "qruov5q31l10v1120m120aes", 5,
       "d8d3e02c5384ce0733ef98068e73fdc9ea31bb027a2aeb8bf2ba672ebadef549"),
    PS(5q31l10_shake, 5Q31L10_SHAKE, "qruov5q31l10v1120m120shake", 5,
       "f50381fac7f21f912b5de565eeb5d92ede2789a280320589c9307b578fbe2ef9"),
    PS(5q7l10_aes, 5Q7L10_AES, "qruov5q7l10v1490m190aes", 5,
       "0b077afbd36dd3611a61d86c2c728689f5684bda46245c01d7dd9c898eeebfe3"),
    PS(5q7l10_shake, 5Q7L10_SHAKE, "qruov5q7l10v1490m190shake", 5,
       "ac1b5af5e192df618b020a1e4769285d4919182075a233cae3c8b1de92322c68"),
};

/* Per-vector digests of the first NC_QRUOV_FIRST official vectors of every set. */
#define NC_QRUOV_FIRST 3
#define NC_QRUOV_FIRST_DEFAULT 1   /* vectors of a level-3 / level-5 set in the default run */
typedef struct { const char *set; int count; const char *pk, *sk, *sm; } qruov_first_vec;
#define FV(set, count, pk, sk, sm) { set, count, pk, sk, sm },
static const qruov_first_vec g_first[] = {
#include "kat/qruov/nc_qruov_first_vectors.h"
    { NULL, 0, NULL, NULL, NULL }
};
#undef FV
static int g_emit_first = 0;

static void sha256_hex(const uint8_t *p, size_t n, char hex[65]) {
    kat_sha256 h;
    uint8_t d[32];
    kat_sha256_init(&h);
    kat_sha256_update(&h, p, n);
    kat_sha256_final(&h, d);
    kat_hex_digest(d, hex);
}

/* Compares pk / sk (and sm unless NULL) with the table; returns the number of mismatches. */
static int first_vector(const char *set, int count, const uint8_t *pk, size_t pklen, const uint8_t *sk,
                        size_t sklen, const uint8_t *sm, size_t smlen) {
    char hpk[65], hsk[65], hsm[65] = "";
    const qruov_first_vec *f;
    sha256_hex(pk, pklen, hpk);
    sha256_hex(sk, sklen, hsk);
    if (sm != NULL) sha256_hex(sm, smlen, hsm);
    if (g_emit_first) {
        printf("FV(\"%s\", %d,\n   \"%s\",\n   \"%s\",\n   \"%s\")\n", set, count, hpk, hsk, hsm);
        return 0;
    }
    for (f = g_first; f->set != NULL; f++) {
        if (strcmp(f->set, set) == 0 && f->count == count) {
            if (strcmp(f->pk, hpk) != 0 || strcmp(f->sk, hsk) != 0 || (sm != NULL && strcmp(f->sm, hsm) != 0)) {
                printf("  first-vector digest mismatch (%s count %d)\n", set, count);
                return 1;
            }
            return 0;
        }
    }
    printf("  no first-vector entry for %s count %d\n", set, count);
    return 1;
}

static int roundtrip(const qruov_ps *p, int iters) {
    uint8_t *pk = malloc(p->pklen), *sk = malloc(p->sklen), *sig = malloc(p->siglen);
    uint8_t msg[64];
    int it, fails = 0;
    if (!pk || !sk || !sig) { printf("  malloc failed\n"); free(pk); free(sk); free(sig); return 1; }
    for (it = 0; it < iters; it++) {
        size_t sl = 0, mlen = (size_t)(it * 13) % sizeof msg;
        nc_randombytes(msg, sizeof msg);
        if (p->keypair(pk, sk) != 0) { printf("  keypair failed\n"); fails++; break; }
        if (p->sign(sig, &sl, msg, mlen, sk) != 0 || sl != p->siglen) { printf("  sign failed\n"); fails++; break; }
        if (p->verify(sig, sl, msg, mlen, pk) != 0) { printf("  verify failed\n"); fails++; }
        msg[0] ^= 1;
        if (p->verify(sig, sl, msg, mlen > 0 ? mlen : 1, pk) == 0) { printf("  tampered msg accepted\n"); fails++; }
        msg[0] ^= 1;
        sig[(size_t)it * 7 % p->siglen] ^= 0x01;
        if (p->verify(sig, sl, msg, mlen, pk) == 0) { printf("  tampered sig accepted\n"); fails++; }
        sig[(size_t)it * 7 % p->siglen] ^= 0x01;
        if (p->verify(sig, sl - 1, msg, mlen, pk) == 0) { printf("  short sig accepted\n"); fails++; }
        pk[0] ^= 0x01; /* public seed byte: a single P3 coefficient change can legitimately go unnoticed */
        if (p->verify(sig, sl, msg, mlen, pk) == 0) { printf("  tampered pk accepted\n"); fails++; }
        pk[0] ^= 0x01;
    }
    free(pk); free(sk); free(sig);
    return fails;
}

/* The system RNG failing must surface as an error return from keypair and sign (never an
 * abort), at whichever of the RNG calls it happens; NULL arguments are rejected; a failed
 * sign reports siglen 0; wrong signature lengths and non-canonical encodings are rejected. */
static int g_rng_calls_left;
static int failing_rng(uint8_t *buf, size_t n) {
    if (g_rng_calls_left <= 0) return NC_ERR;
    g_rng_calls_left--;
    return kat_randombytes(buf, n);
}

static int error_paths(const qruov_ps *p) {
    uint8_t *pk = malloc(p->pklen), *sk = malloc(p->sklen), *sig = malloc(p->siglen + 1);
    uint8_t msg[8] = { 1, 2, 3, 4, 5, 6, 7, 8 }, entropy[48];
    size_t sl = 99;
    int fails = 0, k;
    if (!pk || !sk || !sig) { printf("  malloc failed\n"); free(pk); free(sk); free(sig); return 1; }
    memset(entropy, 0x42, sizeof entropy);
    kat_randombytes_init(entropy);
    nc_randombytes_set_hook(failing_rng);
    g_rng_calls_left = 0;
    if (p->keypair(pk, sk) == 0) { printf("  keypair succeeded without RNG\n"); fails++; }
    nc_randombytes_set_hook(NULL);
    if (p->keypair(pk, sk) != 0) { printf("  keypair failed\n"); fails++; }
    for (k = 0; k < 3; k++) {   /* sign draws three seeds: fail at the first, second, third */
        nc_randombytes_set_hook(failing_rng);
        g_rng_calls_left = k;
        sl = 99;
        if (p->sign(sig, &sl, msg, sizeof msg, sk) == 0 || sl != 0) { printf("  sign succeeded with RNG failing at call %d\n", k); fails++; }
        nc_randombytes_set_hook(NULL);
    }
    if (p->keypair(NULL, sk) == 0 || p->keypair(pk, NULL) == 0) { printf("  keypair accepted NULL\n"); fails++; }
    sl = 99;
    if (p->sign(NULL, &sl, msg, sizeof msg, sk) == 0 || sl != 0) { printf("  sign accepted NULL sig\n"); fails++; }
    if (p->sign(sig, &sl, msg, sizeof msg, NULL) == 0) { printf("  sign accepted NULL sk\n"); fails++; }
    if (p->sign(sig, &sl, NULL, 1, sk) == 0) { printf("  sign accepted NULL msg\n"); fails++; }
    if (p->sign(sig, NULL, NULL, 0, sk) != 0) { printf("  sign with NULL siglen / empty msg failed\n"); fails++; }
    if (p->verify(sig, p->siglen, NULL, 0, pk) != 0) { printf("  empty-message signature rejected\n"); fails++; }
    if (p->verify(NULL, p->siglen, msg, 1, pk) == 0 || p->verify(sig, p->siglen, msg, 1, NULL) == 0 ||
        p->verify(sig, p->siglen, NULL, 1, pk) == 0) { printf("  verify accepted NULL\n"); fails++; }
    if (p->verify(sig, p->siglen + 1, NULL, 0, pk) == 0 || p->verify(sig, 0, NULL, 0, pk) == 0) {
        printf("  wrong-length signature accepted\n"); fails++;
    }
    /* all-ones coefficient bytes: every coefficient equals 2^k - 1 = q, which is not a field
     * element; the decoder must reject it */
    memset(sig + 16, 0xff, p->siglen - 16);
    if (p->verify(sig, p->siglen, NULL, 0, pk) == 0) { printf("  out-of-range coefficients accepted\n"); fails++; }
    free(pk); free(sk); free(sig);
    return fails;
}

/* Round trip on a thread with a deliberately small stack (256 KB; the Windows default is
 * 1 MB): proves that the large matrices are not on the stack of the public call path. */
typedef struct { const qruov_ps *p; int fails; } small_stack_arg;
#ifdef _WIN32
#include <windows.h>
static DWORD WINAPI small_stack_thread(LPVOID a) {
    small_stack_arg *x = (small_stack_arg *)a;
    x->fails = roundtrip(x->p, 1);
    return 0;
}
static int small_stack(const qruov_ps *p) {
    small_stack_arg a = { p, 1 };
    HANDLE h = CreateThread(NULL, 256 * 1024, small_stack_thread, &a, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    if (h == NULL) { printf("  CreateThread failed\n"); return 1; }
    WaitForSingleObject(h, INFINITE);
    CloseHandle(h);
    return a.fails;
}
#else
#include <pthread.h>
static void *small_stack_thread(void *a) {
    small_stack_arg *x = (small_stack_arg *)a;
    x->fails = roundtrip(x->p, 1);
    return NULL;
}
static int small_stack(const qruov_ps *p) {
    small_stack_arg a = { p, 1 };
    pthread_attr_t at;
    pthread_t th;
    if (pthread_attr_init(&at) != 0 || pthread_attr_setstacksize(&at, 256 * 1024) != 0 ||
        pthread_create(&th, &at, small_stack_thread, &a) != 0) { printf("  pthread_create failed\n"); return 1; }
    pthread_join(th, NULL);
    pthread_attr_destroy(&at);
    return a.fails;
}
#endif

/* Known-answer run over the first nvec official vectors (nvec = 100: whole file, compared
 * with the official digest). keygen_only: the library signs in leak-free mode, so only pk and
 * sk are compared bit-exactly and the signature is just verified. */
static int kat(const qruov_ps *p, int nvec, int keygen_only) {
    enum { NVEC = 100 };
    static uint8_t seeds[NVEC][48];
    static uint8_t msgs[NVEC][3300];
    uint8_t entropy[48], digest[32];
    char hex[65];
    kat_sha256 h;
    int i, fails = 0;
    uint8_t *pk = malloc(p->pklen), *sk = malloc(p->sklen), *sm = malloc(3300 + p->siglen);
    if (!pk || !sk || !sm) { printf("  malloc failed\n"); free(pk); free(sk); free(sm); return 1; }

    for (i = 0; i < 48; i++) entropy[i] = (uint8_t)i;
    kat_randombytes_init(entropy);
    for (i = 0; i < NVEC; i++) {
        kat_randombytes(seeds[i], 48);
        kat_randombytes(msgs[i], (size_t)(33 * (i + 1)));
    }

    nc_randombytes_set_hook(kat_randombytes);
    kat_sha256_init(&h);
    kat_hprintf(&h, "# %s\n\n", p->algname);
    for (i = 0; i < nvec; i++) {
        size_t mlen = (size_t)(33 * (i + 1)), sl = 0;
        kat_hprintf(&h, "count = %d\n", i);
        kat_hbstr(&h, "seed = ", seeds[i], 48);
        kat_randombytes_init(seeds[i]);
        kat_hprintf(&h, "mlen = %llu\n", (unsigned long long)mlen);
        kat_hbstr(&h, "msg = ", msgs[i], mlen);
        if (p->keypair(pk, sk) != 0) { printf("  KAT keypair failed\n"); fails++; break; }
        kat_hbstr(&h, "pk = ", pk, p->pklen);
        kat_hbstr(&h, "sk = ", sk, p->sklen);
        /* upstream crypto_sign(): sm = sig || m */
        if (p->sign(sm, &sl, msgs[i], mlen, sk) != 0) { printf("  KAT sign failed\n"); fails++; break; }
        memcpy(sm + sl, msgs[i], mlen);
        kat_hprintf(&h, "smlen = %llu\n", (unsigned long long)(mlen + sl));
        kat_hbstr(&h, "sm = ", sm, mlen + sl);
        kat_hprintf(&h, "\n");
        if (p->verify(sm, sl, msgs[i], mlen, pk) != 0) { printf("  KAT verify failed\n"); fails++; break; }
        if (i < NC_QRUOV_FIRST) {
            fails += first_vector(p->name, i, pk, p->pklen, sk, p->sklen, keygen_only ? NULL : sm, mlen + sl);
        }
    }
    nc_randombytes_set_hook(NULL);
    kat_sha256_final(&h, digest);
    kat_hex_digest(digest, hex);
    if (!g_emit_first && !fails) {
        if (keygen_only) {
            printf("  KAT keygen: first %d official vectors, pk and sk bit-exact; leak-free signatures verify\n", nvec);
        } else if (nvec == NVEC) {
            if (strcmp(hex, p->kat_sha256) != 0) {
                printf("  KAT sha256 mismatch: got %s\n                      want %s\n", hex, p->kat_sha256);
                fails++;
            } else {
                printf("  KAT: 100/100 vectors, rsp sha256 %s OK\n", hex);
            }
        } else {
            printf("  KAT: first %d of 100 official vectors bit-exact (pk, sk, sm); --full runs all\n", nvec);
        }
    }
    free(pk); free(sk); free(sm);
    return fails;
}

int main(int argc, char **argv) {
    size_t i;
    int fails = 0, a;
    int do_kat = 1, full = 0, kat_only = 0;
    const char *only = NULL;   /* --set <text>: only the parameter sets whose name contains <text> */
    for (a = 1; a < argc; a++) {
        if (strcmp(argv[a], "--no-kat") == 0) do_kat = 0;
        else if (strcmp(argv[a], "--kat-only") == 0) kat_only = 1;
        else if (strcmp(argv[a], "--set") == 0 && a + 1 < argc) only = argv[++a];
        else if (strcmp(argv[a], "--full") == 0) full = 1;
        else if (strcmp(argv[a], "--emit-first-vectors") == 0) g_emit_first = 1;
        else { printf("unknown argument %s\n", argv[a]); return 2; }
    }
#ifdef NC_QRUOV_TEST_LEAKFREE
    if (g_emit_first || full) { printf("--emit-first-vectors / --full need the spec-exact build (test_qruov_spec)\n"); return 2; }
#endif
    if (g_emit_first) {
        printf("/* libnewciphers - QR-UOV: SHA-256 of pk, sk and sm (= sig || msg) of the first %d vectors of\n"
               " * each official PQCsignKAT_32.rsp. Generated by test_qruov_spec --emit-first-vectors;\n"
               " * test_qruov_spec re-checks the table in the run that reproduces the official whole-file\n"
               " * digests (always for level 1, with --full for levels 3 and 5). */\n", NC_QRUOV_FIRST);
        for (i = 0; i < sizeof g_ps / sizeof g_ps[0]; i++) fails += kat(&g_ps[i], NC_QRUOV_FIRST, 0);
        return fails ? 1 : 0;
    }
    for (i = 0; i < sizeof g_ps / sizeof g_ps[0]; i++) {
        const qruov_ps *p = &g_ps[i];
        int f;
        if (only != NULL && strstr(p->name, only) == NULL) continue;
        printf("qruov %s: pk=%zu sk=%zu sig=%zu\n", p->name, p->pklen, p->sklen, p->siglen);
        if (!kat_only) {
            if (p->cat == 1) {   /* levels 3 and 5: the small-stack run below is the round trip */
                f = roundtrip(p, 5);
                printf("  round-trip/tamper: %s\n", f ? "FAIL" : "OK");
                fails += f;
            }
            f = error_paths(p);
            printf("  RNG failure / NULL / length / range handling: %s\n", f ? "FAIL" : "OK");
            fails += f;
            f = small_stack(p);
            printf("  round-trip/tamper on a 256 KB thread stack: %s\n", f ? "FAIL" : "OK");
            fails += f;
        }
#ifdef NC_QRUOV_TEST_LEAKFREE
        if (do_kat) fails += kat(p, p->cat == 1 ? NC_QRUOV_FIRST : NC_QRUOV_FIRST_DEFAULT, 1);
#else
        if (do_kat) fails += kat(p, (p->cat == 1 || full) ? 100 : NC_QRUOV_FIRST_DEFAULT, 0);
#endif
        fflush(stdout);
    }
    printf("%s\n", fails ? "QRUOV TESTS FAILED" : "ALL QRUOV TESTS PASSED");
    return fails ? 1 : 0;
}
