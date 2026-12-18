/* libnewciphers - QR-UOV tests: round-trip + tamper checks, and full KAT reproduction.
 * KAT: the complete PQCsignKAT_32.rsp (100 vectors) is regenerated in memory with the NIST
 * AES-256 CTR_DRBG and its SHA-256 is compared to upstream's test/KAT_SHA256SUMS.txt
 * (upstream "make check-kat" mechanism; copy in tests/kat/qruov/). */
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
    size_t pklen, sklen, siglen;
    kp_fn keypair; sg_fn sign; vf_fn verify;
    const char *kat_sha256;
} qruov_ps;

#define PS(n, N, alg, h) { #n, alg, NC_QRUOV_##N##_PUBLICKEYBYTES, NC_QRUOV_##N##_SECRETKEYBYTES, NC_QRUOV_##N##_BYTES, \
                           nc_qruov_##n##_keypair, nc_qruov_##n##_sign, nc_qruov_##n##_verify, h }

static const qruov_ps g_ps[] = {
    PS(1q127l3_aes,    1Q127L3_AES,    "qruov1q127l3v156m54aes",    "2d69778303e1763e4a1239e0c7195a30668af29ce486e710db558e8e9e48abf5"),
    PS(1q127l3_shake,  1Q127L3_SHAKE,  "qruov1q127l3v156m54shake",  "8693020c6779e6df97859e815c4d9ecf4d1c4f592281e485fee320e65c754d44"),
    PS(1q127l10_aes,   1Q127L10_AES,   "qruov1q127l10v540m60aes",   "07bca9b0cf01d56bcb19cb569685c30959bdd56fc22602d8b01309fe818b4d42"),
    PS(1q127l10_shake, 1Q127L10_SHAKE, "qruov1q127l10v540m60shake", "5ab2eea0faec018302280004870457b26eaefacf425f01f679b79dcffbb298ce"),
    PS(1q31l3_aes,     1Q31L3_AES,     "qruov1q31l3v165m60aes",     "cf535cee6280139f2e2fe5eaf95a2c98d0c7d9760b37800baac462585349db6e"),
    PS(1q31l3_shake,   1Q31L3_SHAKE,   "qruov1q31l3v165m60shake",   "b060bfa8b2b94e4e5f2962eb8fed183676a3175e5a5927b32420abb40fe1c4d4"),
    PS(1q31l10_aes,    1Q31L10_AES,    "qruov1q31l10v600m70aes",    "f6827e730fe4900ffbeb63ddb3af5e6b0ec1ddffa66b62f2dc3106bc78c70818"),
    PS(1q31l10_shake,  1Q31L10_SHAKE,  "qruov1q31l10v600m70shake",  "5e35593537c0cdc29ede3c5519480ed8116265574754aa180ea904974f0333d9"),
    PS(1q7l10_aes,     1Q7L10_AES,     "qruov1q7l10v740m100aes",    "18a70156d0a2f863a68e665ea79aa34032123ff1ac2a44c620e7da447031ed3c"),
    PS(1q7l10_shake,   1Q7L10_SHAKE,   "qruov1q7l10v740m100shake",  "7c91fa3eab59a7f06501303be16d85609746d740a34b8d486a30a25f9b7032d1"),
};

static int roundtrip(const qruov_ps *p, int iters) {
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

static int kat(const qruov_ps *p) {
    enum { NVEC = 100 };
    static uint8_t seeds[NVEC][48];
    static uint8_t msgs[NVEC][3300];
    uint8_t entropy[48], digest[32];
    char hex[65];
    kat_sha256 h;
    int i, fails = 0;
    uint8_t *pk = malloc(p->pklen), *sk = malloc(p->sklen), *sm = malloc(3300 + p->siglen);
    if (!pk || !sk || !sm) { printf("  malloc failed\n"); return 1; }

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
        /* upstream crypto_sign(): sm = sig || m */
        if (p->sign(sm, &sl, msgs[i], mlen, sk) != 0) { printf("  KAT sign failed\n"); fails++; break; }
        memcpy(sm + sl, msgs[i], mlen);
        kat_hprintf(&h, "smlen = %llu\n", (unsigned long long)(mlen + sl));
        kat_hbstr(&h, "sm = ", sm, mlen + sl);
        kat_hprintf(&h, "\n");
        if (p->verify(sm, sl, msgs[i], mlen, pk) != 0) { printf("  KAT verify failed\n"); fails++; break; }
        if (i == 0) {
            uint8_t d0[32]; char hx0[65]; kat_sha256 t;
            kat_sha256_init(&t); kat_sha256_update(&t, pk, p->pklen); kat_sha256_final(&t, d0);
            kat_hex_digest(d0, hx0);
            printf("  count=0 sha256(pk)=%.16s... sig[0..7]=%02X%02X%02X%02X%02X%02X%02X%02X\n", hx0,
                   sm[0], sm[1], sm[2], sm[3], sm[4], sm[5], sm[6], sm[7]);
        }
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
        printf("qruov %s: pk=%zu sk=%zu sig=%zu\n", g_ps[i].name, g_ps[i].pklen, g_ps[i].sklen, g_ps[i].siglen);
        f = roundtrip(&g_ps[i], 5);
        printf("  round-trip/tamper: %s\n", f ? "FAIL" : "OK");
        fails += f;
        if (do_kat) fails += kat(&g_ps[i]);
        fflush(stdout);
    }
    printf("%s\n", fails ? "QRUOV TESTS FAILED" : "ALL QRUOV TESTS PASSED");
    return fails ? 1 : 0;
}
