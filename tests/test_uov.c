/* libnewciphers - UOV tests: round-trip + tamper checks, and full KAT reproduction.
 * KAT: the complete PQCsignKAT_*.rsp (100 vectors) is regenerated in memory with the NIST
 * AES-256 CTR_DRBG and its SHA-256 is compared to upstream pqov's SHA256SUMS (upstream's own
 * KAT check mechanism, see check-vector.sh / run_pqcgenkat.sh). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "nc_uov.h"
#include "kat/uov/nc_test_kat.h"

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
        kat_hprintf(&h, "\n");
        if (p->verify(sm + mlen, sl, msgs[i], mlen, pk) != 0) { printf("  KAT verify failed\n"); fails++; break; }
    }
    nc_randombytes_set_hook(NULL);
    kat_sha256_final(&h, digest);
    kat_hex_digest(digest, hex);
    if (!fails && strcmp(hex, p->kat_sha256) != 0) {
        printf("  KAT sha256 mismatch: got %s\n                      want %s\n", hex, p->kat_sha256);
        fails++;
    }
    if (!fails) printf("  KAT: 100/100 vectors, rsp sha256 %s OK\n", hex);
    free(pk); free(sk); free(sm);
    return fails;
}

int main(int argc, char **argv) {
    size_t i;
    int fails = 0;
    int do_kat = !(argc > 1 && strcmp(argv[1], "--no-kat") == 0);
    for (i = 0; i < sizeof g_ps / sizeof g_ps[0]; i++) {
        int f;
        printf("uov %s: pk=%zu sk=%zu sig=%zu\n", g_ps[i].name, g_ps[i].pklen, g_ps[i].sklen, g_ps[i].siglen);
        f = roundtrip(&g_ps[i], 5);
        printf("  round-trip/tamper: %s\n", f ? "FAIL" : "OK");
        fails += f;
        if (do_kat) fails += kat(&g_ps[i]);
        fflush(stdout);
    }
    printf("%s\n", fails ? "UOV TESTS FAILED" : "ALL UOV TESTS PASSED");
    return fails ? 1 : 0;
}
