/* libnewciphers - MAYO tests: round-trip, tamper rejection, error paths, small stack, and the
 * official known answers: the first 3 vectors of every set field by field (trimmed .rsp files)
 * and all 100 vectors through the SHA-256 of the regenerated .rsp file. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "nc_mayo.h"

/* upstream NIST AES-256 CTR_DRBG (randombytes_ctrdrbg.c, test-only, namespaced) */
void nc_mayo_kat_randombytes_init(unsigned char *entropy_input, unsigned char *personalization_string,
                                  int security_strength);
int nc_mayo_kat_randombytes(unsigned char *x, size_t xlen);
static int kat_rng(uint8_t *buf, size_t n) { return nc_mayo_kat_randombytes(buf, n); }

typedef struct {
    const char *name, *katfile;
    size_t pklen, sklen, siglen;
    int (*keypair)(uint8_t *, uint8_t *);
    int (*sign)(uint8_t *, size_t *, const uint8_t *, size_t, const uint8_t *);
    int (*verify)(const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *);
    const char *kat_sha256; /* SHA-256 of upstream's complete KAT file (tests/kat/mayo/SHA256SUMS) */
} ps_t;

#define PS(n, N, f, h) { "MAYO-" #n, f, NC_MAYO_MAYO_##N##_PUBLICKEYBYTES, NC_MAYO_MAYO_##N##_SECRETKEYBYTES, \
    NC_MAYO_MAYO_##N##_BYTES, nc_mayo_mayo_##n##_keypair, nc_mayo_mayo_##n##_sign, nc_mayo_mayo_##n##_verify, h }
static const ps_t sets[] = {
    PS(1, 1, "PQCsignKAT_24_MAYO_1.rsp", "4b25af7e1aadcf28831abe0627170b39cf45f603ced5a52ba2e0655d7e638497"),
    PS(2, 2, "PQCsignKAT_24_MAYO_2.rsp", "a4776e43ec93464a190d719ac9328873c034b9f4489c8835b169a59354367a9e"),
    PS(3, 3, "PQCsignKAT_32_MAYO_3.rsp", "aa4b05c9f6b974ec3ad0f73bcbd4785c170786ed9f04d5ff02c38847344ff584"),
    PS(5, 5, "PQCsignKAT_40_MAYO_5.rsp", "7ab823a8282c2ff56a65e46c686707b74c239223f6dad9d2f023568cfb603a51"),
};

static int roundtrip(const ps_t *p) {
    uint8_t *pk = malloc(p->pklen), *sk = malloc(p->sklen), *sig = malloc(p->siglen);
    uint8_t msg[64];
    int fails = 0;
    if (!pk || !sk || !sig) {
        free(pk); free(sk); free(sig);
        printf("%s round-trip: out of memory\n", p->name);
        return 1;
    }
    for (int i = 0; i < 5; i++) {
        size_t siglen = 0;
        nc_randombytes(msg, sizeof msg);
        size_t mlen = (size_t)(i * 13) % sizeof msg;
        if (p->keypair(pk, sk) != 0) { fails++; continue; }
        if (p->sign(sig, &siglen, msg, mlen, sk) != 0 || siglen != p->siglen) { fails++; continue; }
        if (p->verify(sig, siglen, msg, mlen, pk) != 0) fails++;
        if (mlen > 0) {
            msg[0] ^= 1;
            if (p->verify(sig, siglen, msg, mlen, pk) == 0) fails++;
            msg[0] ^= 1;
        }
        sig[siglen / 2] ^= 0x10;
        if (p->verify(sig, siglen, msg, mlen, pk) == 0) fails++;
        sig[siglen / 2] ^= 0x10;
        if (p->verify(sig, siglen - 1, msg, mlen, pk) == 0) fails++;
    }
    free(pk); free(sk); free(sig);
    printf("%s round-trip: %s\n", p->name, fails ? "FAIL" : "ok");
    return fails;
}

static signed char mayo_hex_tab[256];
static void mayo_hex_tab_init(void) {
    static const char digits[] = "0123456789abcdef", udigits[] = "0123456789ABCDEF";
    size_t i;
    for (i = 0; i < sizeof mayo_hex_tab; i++) mayo_hex_tab[i] = -1;
    for (i = 0; i < 16; i++) {
        mayo_hex_tab[(unsigned char)digits[i]] = (signed char)i;
        mayo_hex_tab[(unsigned char)udigits[i]] = (signed char)i;
    }
}
/* table lookup: no arithmetic on file-derived characters */
static int mayo_hexval(int c) { return mayo_hex_tab[(unsigned char)c]; }

/* returns number of bytes decoded (at most cap) */
static size_t unhex(uint8_t *out, size_t cap, const char *s) {
    size_t n = 0;
    while (n < cap && mayo_hexval(s[0]) >= 0 && mayo_hexval(s[1]) >= 0) {
        out[n++] = (uint8_t)(mayo_hexval(s[0]) << 4 | mayo_hexval(s[1]));
        s += 2;
    }
    return n;
}

/* decimal field in [0, max]; returns 0 on success */
static int parse_size(const char *s, size_t max, size_t *out) {
    char *end = NULL;
    unsigned long v = strtoul(s, &end, 10);
    if (end == s || v > max) return -1;
    *out = (size_t)v;
    return 0;
}

#define KAT_LINECAP ((size_t)1 << 16)
#define KAT_MAX_MLEN ((size_t)4096)   /* NIST KAT messages are at most 3300 bytes */

/* KAT files are opened by fixed basename (sets[].katfile) from the working directory that
 * CTest sets to tests/kat/mayo; no path is taken from the command line. */
static int kat(const ps_t *p) {
    FILE *f = fopen(p->katfile, "r");
    if (!f) { printf("%s KAT: cannot open %s\n", p->name, p->katfile); return 1; }
    char *line = malloc(KAT_LINECAP);
    uint8_t seed[48], *pk = malloc(p->pklen), *sk = malloc(p->sklen), *sig = malloc(p->siglen);
    uint8_t *msg = malloc(KAT_MAX_MLEN), *buf = malloc(KAT_LINECAP);
    size_t mlen = 0, siglen = 0, count = 0;
    int fails = 0, done = 0, have_msg = 0;
    if (!line || !pk || !sk || !sig || !msg || !buf) {
        printf("%s KAT: out of memory\n", p->name);
        fails++;
        goto out;
    }
    while (fgets(line, (int)KAT_LINECAP, f) != NULL) {
        if (!strncmp(line, "count = ", 8)) {
            if (parse_size(&line[8], 100000, &count) != 0) { fails++; break; }
            have_msg = 0;
        } else if (!strncmp(line, "seed = ", 7)) {
            if (unhex(seed, sizeof seed, &line[7]) != sizeof seed) { fails++; break; }
            nc_mayo_kat_randombytes_init(seed, NULL, 256);
        } else if (!strncmp(line, "mlen = ", 7)) {
            if (parse_size(&line[7], KAT_MAX_MLEN, &mlen) != 0) { fails++; break; }
        } else if (!strncmp(line, "msg = ", 6)) {
            /* msglen is the decoded byte count (bounded by KAT_MAX_MLEN), checked against mlen */
            size_t msglen = unhex(msg, KAT_MAX_MLEN, &line[6]);
            if (msglen != mlen) { fails++; break; }
            mlen = msglen;
            if (p->keypair(pk, sk) != 0) fails++;
            if (p->sign(sig, &siglen, msg, mlen, sk) != 0 || siglen != p->siglen) fails++;
            have_msg = 1;
        } else if (!have_msg) {
            continue;
        } else if (!strncmp(line, "pk = ", 5)) {
            if (unhex(buf, KAT_LINECAP, &line[5]) != p->pklen || memcmp(buf, pk, p->pklen)) {
                fails++; printf("  count %zu pk mismatch\n", count);
            }
        } else if (!strncmp(line, "sk = ", 5)) {
            if (unhex(buf, KAT_LINECAP, &line[5]) != p->sklen || memcmp(buf, sk, p->sklen)) {
                fails++; printf("  count %zu sk mismatch\n", count);
            }
        } else if (!strncmp(line, "sm = ", 5)) {
            /* sm = sig || msg: decode and compare the two parts separately (no length
             * arithmetic on file data); the sig part is checked first so smsg is in bounds, and
             * the message part must decode to exactly mlen bytes (cap mlen+1 catches extra hex) */
            const char *smsg = &line[5 + 2 * p->siglen];
            if (siglen != p->siglen ||
                unhex(buf, p->siglen, &line[5]) != p->siglen || memcmp(buf, sig, p->siglen) != 0 ||
                unhex(buf, KAT_MAX_MLEN + 1, smsg) != mlen || memcmp(buf, msg, mlen) != 0) {
                fails++; printf("  count %zu sm mismatch\n", count);
            }
            if (p->verify(sig, siglen, msg, mlen, pk) != 0) fails++;
            done++;
        }
    }
out:
    fclose(f);
    free(line); free(msg); free(pk); free(sk); free(sig); free(buf);
    if (done == 0) fails++;
    printf("%s KAT (%d vectors): %s\n", p->name, done, fails ? "FAIL" : "ok");
    return fails;
}

/* ---------------------------------------------------------------- SHA-256 (test only) */
typedef struct { uint32_t h[8]; uint8_t buf[64]; size_t n; uint64_t total; } tsha256;
static uint32_t tror(uint32_t x, int r) { return (x >> r) | (x << (32 - r)); }
static void tsha256_block(tsha256 *c, const uint8_t *p) {
    static const uint32_t k[64] = {
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98,
        0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
        0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8,
        0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
        0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819,
        0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
        0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2};
    uint32_t w[64], a[8];
    for (int i = 0; i < 16; i++)
        w[i] = ((uint32_t)p[4 * i] << 24) | ((uint32_t)p[4 * i + 1] << 16) | ((uint32_t)p[4 * i + 2] << 8) | p[4 * i + 3];
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = tror(w[i - 15], 7) ^ tror(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = tror(w[i - 2], 17) ^ tror(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    memcpy(a, c->h, sizeof a);
    for (int i = 0; i < 64; i++) {
        uint32_t t1 = a[7] + (tror(a[4], 6) ^ tror(a[4], 11) ^ tror(a[4], 25)) + ((a[4] & a[5]) ^ (~a[4] & a[6])) + k[i] + w[i];
        uint32_t t2 = (tror(a[0], 2) ^ tror(a[0], 13) ^ tror(a[0], 22)) + ((a[0] & a[1]) ^ (a[0] & a[2]) ^ (a[1] & a[2]));
        memmove(a + 1, a, 7 * sizeof a[0]);
        a[4] += t1;
        a[0] = t1 + t2;
    }
    for (int i = 0; i < 8; i++) c->h[i] += a[i];
}
static void tsha256_init(tsha256 *c) {
    static const uint32_t iv[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    memcpy(c->h, iv, sizeof iv);
    c->n = 0;
    c->total = 0;
}
static void tsha256_update(tsha256 *c, const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    c->total += len;
    for (size_t i = 0; i < len; i++) {
        c->buf[c->n++] = p[i];
        if (c->n == 64) { tsha256_block(c, c->buf); c->n = 0; }
    }
}
static void tsha256_hex(tsha256 *c, char hex[65]) {
    static const char hx[] = "0123456789abcdef";
    uint64_t bits = c->total * 8;
    uint8_t pad = 0x80, z = 0, lb[8];
    tsha256_update(c, &pad, 1);
    while (c->n != 56) tsha256_update(c, &z, 1);
    for (int i = 0; i < 8; i++) lb[i] = (uint8_t)(bits >> (56 - 8 * i));
    tsha256_update(c, lb, 8);
    for (int i = 0; i < 32; i++) {
        uint8_t b = (uint8_t)(c->h[i / 4] >> (24 - 8 * (i % 4)));
        hex[2 * i] = hx[b >> 4];
        hex[2 * i + 1] = hx[b & 15];
    }
    hex[64] = 0;
}
static void tsha256_field(tsha256 *c, const char *label, const uint8_t *a, size_t n) {
    static const char hx[] = "0123456789ABCDEF";
    tsha256_update(c, label, strlen(label));
    if (n == 0) tsha256_update(c, "00", 2);
    for (size_t i = 0; i < n; i++) {
        char two[2] = {hx[a[i] >> 4], hx[a[i] & 15]};
        tsha256_update(c, two, 2);
    }
    tsha256_update(c, "\n", 1);
}
static void tsha256_num(tsha256 *c, const char *fmt, unsigned long long v) {
    char line[64];
    int n = snprintf(line, sizeof line, fmt, v);
    if (n > 0) tsha256_update(c, line, (size_t)n);
}

/* Full official KAT: the complete PQCsignKAT_<n>_MAYO_<x>.rsp (100 vectors) is regenerated in
 * memory in the format of the NIST PQCgenKAT_sign tool and its SHA-256 is compared with the
 * SHA-256 of upstream's KAT/<file> at the vendored commit (tests/kat/mayo/SHA256SUMS; upstream
 * publishes the files, the digests were computed from them). The trimmed files in
 * tests/kat/mayo/ are the first three vectors of the same files. Must run with the KAT hook
 * installed. */
static int kat_full(const ps_t *p) {
    enum { NVEC = 100 };
    static uint8_t seeds[NVEC][48], msgs[NVEC][3300];
    unsigned char entropy[48];
    char hex[65];
    tsha256 h;
    int fails = 0;
    uint8_t *pk = malloc(p->pklen), *sk = malloc(p->sklen), *sm = malloc(3300 + p->siglen);
    if (!pk || !sk || !sm) { free(pk); free(sk); free(sm); printf("%s full KAT: out of memory\n", p->name); return 1; }
    for (int i = 0; i < 48; i++) entropy[i] = (unsigned char)i;
    nc_mayo_kat_randombytes_init(entropy, NULL, 256);
    for (int i = 0; i < NVEC; i++) {
        nc_mayo_kat_randombytes(seeds[i], 48);
        nc_mayo_kat_randombytes(msgs[i], (size_t)(33 * (i + 1)));
    }
    tsha256_init(&h);
    tsha256_update(&h, "# ", 2);
    tsha256_update(&h, p->name, strlen(p->name));
    tsha256_update(&h, "\n\n", 2);
    for (int i = 0; i < NVEC; i++) {
        size_t mlen = (size_t)(33 * (i + 1)), siglen = 0;
        tsha256_num(&h, "count = %llu\n", (unsigned long long)i);
        tsha256_field(&h, "seed = ", seeds[i], 48);
        tsha256_num(&h, "mlen = %llu\n", (unsigned long long)mlen);
        tsha256_field(&h, "msg = ", msgs[i], mlen);
        nc_mayo_kat_randombytes_init(seeds[i], NULL, 256);
        if (p->keypair(pk, sk) != 0) { fails++; break; }
        tsha256_field(&h, "pk = ", pk, p->pklen);
        tsha256_field(&h, "sk = ", sk, p->sklen);
        /* upstream crypto_sign(): sm = sig || m */
        if (p->sign(sm, &siglen, msgs[i], mlen, sk) != 0 || siglen != p->siglen) { fails++; break; }
        memcpy(sm + siglen, msgs[i], mlen);
        tsha256_num(&h, "smlen = %llu\n", (unsigned long long)(mlen + siglen));
        tsha256_field(&h, "sm = ", sm, mlen + siglen);
        tsha256_update(&h, "\n", 1);
        if (p->verify(sm, siglen, msgs[i], mlen, pk) != 0) { fails++; break; }
    }
    tsha256_hex(&h, hex);
    if (!fails && strcmp(hex, p->kat_sha256) != 0) {
        printf("  %s full KAT sha256 mismatch: got %s, want %s\n", p->name, hex, p->kat_sha256);
        fails++;
    }
    free(pk); free(sk); free(sm);
    printf("%s full KAT (100 vectors, rsp sha256 %s): %s\n", p->name, hex, fails ? "FAIL" : "ok");
    return fails;
}

/* The system RNG failing must surface as an error return (never an abort or a key made from
 * unfilled memory); NULL arguments are rejected; a failed sign reports siglen 0. */
static int g_rng_calls_left;
static int failing_rng(uint8_t *buf, size_t n) {
    if (g_rng_calls_left <= 0) return NC_ERR;
    g_rng_calls_left--;
    memset(buf, 0x5a, n);
    return NC_OK;
}

static int error_paths(const ps_t *p) {
    uint8_t *pk = malloc(p->pklen), *sk = malloc(p->sklen), *sig = malloc(p->siglen);
    uint8_t msg[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    size_t sl = 99;
    int fails = 0;
    if (!pk || !sk || !sig) { free(pk); free(sk); free(sig); return 1; }
    if (p->keypair(pk, sk) != 0) fails++;
    nc_randombytes_set_hook(failing_rng);
    g_rng_calls_left = 0;
    if (p->keypair(pk, sk) == 0) { printf("  keypair succeeded without RNG\n"); fails++; }
    nc_randombytes_set_hook(NULL);
    if (p->keypair(pk, sk) != 0) fails++;
    nc_randombytes_set_hook(failing_rng);
    g_rng_calls_left = 0;
    if (p->sign(sig, &sl, msg, sizeof msg, sk) == 0 || sl != 0) { printf("  sign succeeded without RNG\n"); fails++; }
    nc_randombytes_set_hook(NULL);
    if (p->keypair(NULL, sk) == 0 || p->keypair(pk, NULL) == 0) { printf("  keypair accepted NULL\n"); fails++; }
    if (p->keypair(pk, sk) != 0) fails++;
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
    printf("%s RNG failure / NULL / length handling: %s\n", p->name, fails ? "FAIL" : "ok");
    return fails;
}

/* Round trip on a thread with a deliberately small stack (512 KB; the Windows default is
 * 1 MB). Upstream MAYO-C keeps the expanded keys in automatic arrays (0.85 MB for MAYO-5, on
 * top of 0.3 MB of working storage: more than a 1 MB stack holds); the vendored copy takes
 * them from the heap, which this test proves. The working storage of MAYO-5 that stays on
 * the stack is 0.32 MB (verify) / 0.29 MB (sign), so 256 KB would not be enough. */
#define SMALL_STACK (512 * 1024)
typedef struct { const ps_t *p; int fails; } small_stack_arg;
#ifdef _WIN32
#include <windows.h>
static DWORD WINAPI small_stack_thread(LPVOID a) {
    small_stack_arg *x = (small_stack_arg *)a;
    x->fails = roundtrip(x->p);
    return 0;
}
static int small_stack(const ps_t *p) {
    small_stack_arg a = {p, 1};
    HANDLE h = CreateThread(NULL, SMALL_STACK, small_stack_thread, &a, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    if (h == NULL) { printf("  CreateThread failed\n"); return 1; }
    WaitForSingleObject(h, INFINITE);
    CloseHandle(h);
    return a.fails;
}
#else
#include <pthread.h>
static void *small_stack_thread(void *a) {
    small_stack_arg *x = (small_stack_arg *)a;
    x->fails = roundtrip(x->p);
    return NULL;
}
static int small_stack(const ps_t *p) {
    small_stack_arg a = {p, 1};
    pthread_attr_t at;
    pthread_t th;
    if (pthread_attr_init(&at) != 0 || pthread_attr_setstacksize(&at, SMALL_STACK) != 0 ||
        pthread_create(&th, &at, small_stack_thread, &a) != 0) { printf("  pthread_create failed\n"); return 1; }
    pthread_join(th, NULL);
    pthread_attr_destroy(&at);
    return a.fails;
}
#endif

int main(void) {
    int fails = 0;
    setvbuf(stdout, NULL, _IONBF, 0);   /* keep the log if a test crashes */
    mayo_hex_tab_init();
    for (size_t i = 0; i < sizeof sets / sizeof sets[0]; i++) fails += roundtrip(&sets[i]);
    for (size_t i = 0; i < sizeof sets / sizeof sets[0]; i++) fails += error_paths(&sets[i]);
    for (size_t i = 0; i < sizeof sets / sizeof sets[0]; i++) {
        int f = small_stack(&sets[i]);
        printf("%s round-trip on a %d KB thread stack: %s\n", sets[i].name, SMALL_STACK / 1024, f ? "FAIL" : "ok");
        fails += f;
    }
    nc_randombytes_set_hook(kat_rng);
    for (size_t i = 0; i < sizeof sets / sizeof sets[0]; i++) fails += kat(&sets[i]);
    for (size_t i = 0; i < sizeof sets / sizeof sets[0]; i++) fails += kat_full(&sets[i]);
    nc_randombytes_set_hook(NULL);
    printf(fails ? "FAILED\n" : "ALL OK\n");
    return fails ? 1 : 0;
}
