/* libnewciphers - UOV tests: round-trip + tamper checks, and full KAT reproduction.
 * KAT: the complete PQCsignKAT_*.rsp (100 vectors) is regenerated in memory with the NIST
 * AES-256 CTR_DRBG and its SHA-256 is compared to upstream pqov's SHA256SUMS (upstream's own
 * KAT check mechanism, see check-vector.sh / run_pqcgenkat.sh). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "nc_uov.h"
#include "kat/uov/nc_test_kat.h"

/* Per-vector digests of the first NC_UOV_FIRST vectors of every official KAT file
 * (SHA-256 of pk, sk and sm). They are checked below in the same run that reproduces the
 * official whole-file digest, so the table is tied to upstream's SHA256SUMS. The slower ports
 * (Python) use the table for a bit-exact check of the large sets without running all 100
 * vectors. Regenerate with: test_uov --emit-first-vectors > tests/kat/uov/nc_uov_first_vectors.h */
#define NC_UOV_FIRST 3
typedef struct { const char *set; int count; const char *pk, *sk, *sm; } uov_first_vec;
#define FV(set, count, pk, sk, sm) { set, count, pk, sk, sm },
static const uov_first_vec g_first[] = {
#include "kat/uov/nc_uov_first_vectors.h"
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

/* returns the number of mismatches (0 or 1) */
static int first_vector(const char *set, int count, const uint8_t *pk, size_t pklen, const uint8_t *sk,
                        size_t sklen, const uint8_t *sm, size_t smlen) {
    char hpk[65], hsk[65], hsm[65];
    const uov_first_vec *f;
    sha256_hex(pk, pklen, hpk);
    sha256_hex(sk, sklen, hsk);
    sha256_hex(sm, smlen, hsm);
    if (g_emit_first) {
        printf("FV(\"%s\", %d,\n   \"%s\",\n   \"%s\",\n   \"%s\")\n", set, count, hpk, hsk, hsm);
        return 0;
    }
    for (f = g_first; f->set != NULL; f++) {
        if (strcmp(f->set, set) == 0 && f->count == count) {
            if (strcmp(f->pk, hpk) != 0 || strcmp(f->sk, hsk) != 0 || strcmp(f->sm, hsm) != 0) {
                printf("  first-vector digest mismatch (%s count %d)\n", set, count);
                return 1;
            }
            return 0;
        }
    }
    printf("  no first-vector entry for %s count %d\n", set, count);
    return 1;
}

typedef int (*kp_fn)(uint8_t *, uint8_t *);
typedef int (*sg_fn)(uint8_t *, size_t *, const uint8_t *, size_t, const uint8_t *);
typedef int (*vf_fn)(const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *);

typedef struct {
    const char *name;
    const char *algname; /* CRYPTO_ALGNAME as printed in the .rsp header */
    size_t pklen, sklen, siglen;
    kp_fn keypair; sg_fn sign; vf_fn verify;
    const char *kat_sha256; /* upstream SHA256SUMS */
} uov_ps;

#define PS(n, N, alg, h) { #n, alg, NC_UOV_##N##_PUBLICKEYBYTES, NC_UOV_##N##_SECRETKEYBYTES, NC_UOV_##N##_BYTES, \
                           nc_uov_##n##_keypair, nc_uov_##n##_sign, nc_uov_##n##_verify, h }

static const uov_ps g_ps[] = {
    PS(ip,         IP,         "OV(256,119,45)-classic", "0ff65c2284215009dfecf873128d6dafa35d4b73d1873da27c9eb87a36a478dd"),
    PS(ip_pkc,     IP_PKC,     "OV(256,119,45)-pkc",     "cf1de4ef6b4ec3476b36889b355423fa1dc01f18853d239fea5925028153f592"),
    PS(ip_pkc_skc, IP_PKC_SKC, "OV(256,119,45)-pkc-skc", "8249d5c417e8b7fc906102244f1339f0e8a95a875777e08272d8b648c6204a98"),
    PS(is,         IS,         "OV(16,160,64)-classic",  "009a5a002c1e385055e596cb1d2a5100718770378255a15fa08884f6cb84e00d"),
    PS(is_pkc,     IS_PKC,     "OV(16,160,64)-pkc",      "5a8219aaed55759825e86b78991fcb25d09985aaa9ffbb0001b2e6e0c9c5a944"),
    PS(is_pkc_skc, IS_PKC_SKC, "OV(16,160,64)-pkc-skc",  "461679a78490f47c7b5b91024868828274946a798d55d52718166ab882155ed4"),
    PS(iii,         III,         "OV(256,193,72)-classic", "908facfe4f24e549693cbb67507c14a07fab8f0f8cf5d654998a19d27567eecc"),
    PS(iii_pkc,     III_PKC,     "OV(256,193,72)-pkc",     "a03105ede4ed28ab5fea8d477768066022da2a5fc81341b1b300c791ef7ac288"),
    PS(iii_pkc_skc, III_PKC_SKC, "OV(256,193,72)-pkc-skc", "17db0e5c11722f22707cb1af77b8883007ff7f20beb309f4ebb294cffb3d4839"),
    PS(v,           V,           "OV(256,259,96)-classic", "5bb6ce23a48242e941ed39a28df90d600f5c7b8a00f4150eba04a778d6f2eda9"),
    PS(v_pkc,       V_PKC,       "OV(256,259,96)-pkc",     "7f15d71bafdf154dbd2fe2daacf1307179d905434a21f58009e5dc4deb17bdcd"),
    PS(v_pkc_skc,   V_PKC_SKC,   "OV(256,259,96)-pkc-skc", "0c363914e0f78e50b55fec7bba373a6a37de40be3094a987ad31186d20a9beac"),
};

static int roundtrip(const uov_ps *p, int iters) {
    uint8_t *pk = malloc(p->pklen), *sk = malloc(p->sklen), *sig = malloc(p->siglen);
    uint8_t msg[64];
    int it, fails = 0;
    if (!pk || !sk || !sig) { printf("  malloc failed\n"); return 1; }
    for (it = 0; it < iters; it++) {
        size_t sl = 0, mlen = (size_t)(it * 13) % sizeof msg;
        nc_randombytes(msg, sizeof msg);
        if (p->keypair(pk, sk) != 0) { printf("  keypair failed\n"); fails++; break; }
        if (p->sign(sig, &sl, msg, mlen, sk) != 0 || sl != p->siglen) { printf("  sign failed\n"); fails++; break; }
        if (p->verify(sig, sl, msg, mlen, pk) != 0) { printf("  verify failed\n"); fails++; }
        msg[0] ^= 1;
        if (p->verify(sig, sl, msg, mlen > 0 ? mlen : 1, pk) == 0) { printf("  tampered msg accepted\n"); fails++; }
        msg[0] ^= 1;
        sig[it % p->siglen] ^= 0x10;
        if (p->verify(sig, sl, msg, mlen, pk) == 0) { printf("  tampered sig accepted\n"); fails++; }
        sig[it % p->siglen] ^= 0x10;
        if (p->verify(sig, sl - 1, msg, mlen, pk) == 0) { printf("  short sig accepted\n"); fails++; }
    }
    free(pk); free(sk); free(sig);
    return fails;
}

/* The system RNG failing must surface as an error return from keypair and sign (never an
 * abort), NULL arguments must be rejected, and a failed sign must report siglen 0. */
static int g_rng_calls_left;
static int failing_rng(uint8_t *buf, size_t n) {
    if (g_rng_calls_left <= 0) return NC_ERR;
    g_rng_calls_left--;
    memset(buf, 0x5a, n);
    return NC_OK;
}

static int error_paths(const uov_ps *p) {
    uint8_t *pk = malloc(p->pklen), *sk = malloc(p->sklen), *sig = malloc(p->siglen);
    uint8_t msg[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    size_t sl = 99;
    int fails = 0;
    if (!pk || !sk || !sig) { printf("  malloc failed\n"); free(pk); free(sk); free(sig); return 1; }
    if (p->keypair(pk, sk) != 0) { printf("  keypair failed\n"); fails++; }
    nc_randombytes_set_hook(failing_rng);
    g_rng_calls_left = 0;
    if (p->keypair(pk, sk) == 0) { printf("  keypair succeeded without RNG\n"); fails++; }
    nc_randombytes_set_hook(NULL);
    if (p->keypair(pk, sk) != 0) { printf("  keypair failed\n"); fails++; }
    nc_randombytes_set_hook(failing_rng);
    g_rng_calls_left = 0;
    if (p->sign(sig, &sl, msg, sizeof msg, sk) == 0 || sl != 0) { printf("  sign succeeded without RNG\n"); fails++; }
    nc_randombytes_set_hook(NULL);
    if (p->keypair(NULL, sk) == 0 || p->keypair(pk, NULL) == 0) { printf("  keypair accepted NULL\n"); fails++; }
    if (p->keypair(pk, sk) != 0) { printf("  keypair failed\n"); fails++; }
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
    free(pk); free(sk); free(sig);
    return fails;
}

/* Run the round trip on a thread with a deliberately small stack (256 KB; the Windows
 * default is 1 MB): proves that no expanded key lives on the stack of the public call path. */
#ifdef _WIN32
#include <windows.h>
typedef struct { const uov_ps *p; int fails; } small_stack_arg;
static DWORD WINAPI small_stack_thread(LPVOID a) {
    small_stack_arg *x = (small_stack_arg *)a;
    x->fails = roundtrip(x->p, 1);
    return 0;
}
static int small_stack(const uov_ps *p) {
    small_stack_arg a = { p, 1 };
    HANDLE h = CreateThread(NULL, 256 * 1024, small_stack_thread, &a, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    if (h == NULL) { printf("  CreateThread failed\n"); return 1; }
    WaitForSingleObject(h, INFINITE);
    CloseHandle(h);
    return a.fails;
}
#else
#include <pthread.h>
typedef struct { const uov_ps *p; int fails; } small_stack_arg;
static void *small_stack_thread(void *a) {
    small_stack_arg *x = (small_stack_arg *)a;
    x->fails = roundtrip(x->p, 1);
    return NULL;
}
static int small_stack(const uov_ps *p) {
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

static int kat(const uov_ps *p) {
    enum { NVEC = 100 };
    static uint8_t seeds[NVEC][48];
    static uint8_t msgs[NVEC][3300];
    uint8_t entropy[48], digest[32];
    char hex[65];
    kat_sha256 h;
    int i, fails = 0;
    uint8_t *pk = malloc(p->pklen), *sk = malloc(p->sklen), *sm = malloc(3300 + p->siglen);
    if (!pk || !sk || !sm) { printf("  malloc failed\n"); return 1; }

    /* The .req generation pass */
    for (i = 0; i < 48; i++) entropy[i] = (uint8_t)i;
    kat_randombytes_init(entropy);
    for (i = 0; i < NVEC; i++) {
        kat_randombytes(seeds[i], 48);
        kat_randombytes(msgs[i], (size_t)(33 * (i + 1)));
    }

    nc_randombytes_set_hook(kat_randombytes);
    kat_sha256_init(&h);
    kat_hprintf(&h, "# %s\n\n", p->algname);
    for (i = 0; i < NVEC; i++) {
        size_t mlen = (size_t)(33 * (i + 1)), sl = 0;
        if (g_emit_first && i >= NC_UOV_FIRST) break;
        kat_hprintf(&h, "count = %d\n", i);
        kat_hbstr(&h, "seed = ", seeds[i], 48);
        kat_randombytes_init(seeds[i]);
        kat_hprintf(&h, "mlen = %llu\n", (unsigned long long)mlen);
        kat_hbstr(&h, "msg = ", msgs[i], mlen);
        if (p->keypair(pk, sk) != 0) { printf("  KAT keypair failed\n"); fails++; break; }
        kat_hbstr(&h, "pk = ", pk, p->pklen);
        kat_hbstr(&h, "sk = ", sk, p->sklen);
        /* crypto_sign(): sm = m || sig */
        memcpy(sm, msgs[i], mlen);
        if (p->sign(sm + mlen, &sl, msgs[i], mlen, sk) != 0) { printf("  KAT sign failed\n"); fails++; break; }
        kat_hprintf(&h, "smlen = %llu\n", (unsigned long long)(mlen + sl));
        kat_hbstr(&h, "sm = ", sm, mlen + sl);
        if (i < NC_UOV_FIRST) fails += first_vector(p->name, i, pk, p->pklen, sk, p->sklen, sm, mlen + sl);
        kat_hprintf(&h, "\n");
        if (p->verify(sm + mlen, sl, msgs[i], mlen, pk) != 0) { printf("  KAT verify failed\n"); fails++; break; }
    }
    nc_randombytes_set_hook(NULL);
    kat_sha256_final(&h, digest);
    kat_hex_digest(digest, hex);
    if (!fails && !g_emit_first && strcmp(hex, p->kat_sha256) != 0) {
        printf("  KAT sha256 mismatch: got %s\n                      want %s\n", hex, p->kat_sha256);
        fails++;
    }
    if (!fails && !g_emit_first) printf("  KAT: 100/100 vectors, rsp sha256 %s OK\n", hex);
    free(pk); free(sk); free(sm);
    return fails;
}

int main(int argc, char **argv) {
    size_t i;
    int fails = 0;
    int do_kat = !(argc > 1 && strcmp(argv[1], "--no-kat") == 0);
    if (argc > 1 && strcmp(argv[1], "--emit-first-vectors") == 0) {
        g_emit_first = 1;
        printf("/* libnewciphers - UOV: SHA-256 of pk, sk and sm (= msg || sig) of the first %d vectors of\n"
               " * each official PQCsignKAT file. Generated by test_uov --emit-first-vectors from a run whose\n"
               " * whole-file digests match upstream's SHA256SUMS; test_uov re-checks both on every run. */\n",
               NC_UOV_FIRST);
        for (i = 0; i < sizeof g_ps / sizeof g_ps[0]; i++) fails += kat(&g_ps[i]);
        return fails ? 1 : 0;
    }
    for (i = 0; i < sizeof g_ps / sizeof g_ps[0]; i++) {
        int f;
        printf("uov %s: pk=%zu sk=%zu sig=%zu\n", g_ps[i].name, g_ps[i].pklen, g_ps[i].sklen, g_ps[i].siglen);
        f = roundtrip(&g_ps[i], 5);
        printf("  round-trip/tamper: %s\n", f ? "FAIL" : "OK");
        fails += f;
        f = error_paths(&g_ps[i]);
        printf("  RNG failure / NULL / length handling: %s\n", f ? "FAIL" : "OK");
        fails += f;
        f = small_stack(&g_ps[i]);
        printf("  round-trip on a 256 KB thread stack: %s\n", f ? "FAIL" : "OK");
        fails += f;
        if (do_kat) fails += kat(&g_ps[i]);
        fflush(stdout);
    }
    printf("%s\n", fails ? "UOV TESTS FAILED" : "ALL UOV TESTS PASSED");
    return fails ? 1 : 0;
}
