/* libnewciphers - MAYO tests: round-trip, tamper rejection, upstream KAT (first 3 vectors per set). */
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
} ps_t;

#define PS(n, N, f) { "MAYO-" #n, f, NC_MAYO_MAYO_##N##_PUBLICKEYBYTES, NC_MAYO_MAYO_##N##_SECRETKEYBYTES, \
    NC_MAYO_MAYO_##N##_BYTES, nc_mayo_mayo_##n##_keypair, nc_mayo_mayo_##n##_sign, nc_mayo_mayo_##n##_verify }
static const ps_t sets[] = {
    PS(1, 1, "PQCsignKAT_24_MAYO_1.rsp"),
    PS(2, 2, "PQCsignKAT_24_MAYO_2.rsp"),
    PS(3, 3, "PQCsignKAT_32_MAYO_3.rsp"),
    PS(5, 5, "PQCsignKAT_40_MAYO_5.rsp"),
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

int main(void) {
    int fails = 0;
    mayo_hex_tab_init();
    for (size_t i = 0; i < sizeof sets / sizeof sets[0]; i++) fails += roundtrip(&sets[i]);
    nc_randombytes_set_hook(kat_rng);
    for (size_t i = 0; i < sizeof sets / sizeof sets[0]; i++) fails += kat(&sets[i]);
    nc_randombytes_set_hook(NULL);
    printf(fails ? "FAILED\n" : "ALL OK\n");
    return fails ? 1 : 0;
}
