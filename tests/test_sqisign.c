/* libnewciphers - SQIsign tests: round-trip, tamper rejection, and NIST KAT reproduction
 * (first vectors of upstream PQCsignKAT_*.rsp, trimmed copies in tests/kat/sqisign/). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "nc_sqisign.h"

/* upstream NIST AES-256 CTR_DRBG (src/common/ref/randombytes_ctrdrbg.c), renamed at compile time */
int nc_sqisign_kat_randombytes(unsigned char *x, unsigned long long xlen);
void nc_sqisign_kat_randombytes_init(unsigned char *entropy_input, unsigned char *personalization_string,
                                     int security_strength);

#define MAXPK 169
#define MAXSK 549
#define MAXSIG 406
#define MAXMSG 3300

typedef struct {
    const char *name;
    const char *katfile;
    size_t pklen, sklen, siglen;
    int (*keypair)(uint8_t *, uint8_t *);
    int (*sign)(uint8_t *, size_t *, const uint8_t *, size_t, const uint8_t *);
    int (*verify)(const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *);
    int roundtrips;
} ps_t;

static const ps_t PS[] = {
    { "lvl1", "PQCsignKAT_270_SQIsign_p324_3.rsp", NC_SQISIGN_LVL1_PUBLICKEYBYTES, NC_SQISIGN_LVL1_SECRETKEYBYTES,
      NC_SQISIGN_LVL1_BYTES, nc_sqisign_lvl1_keypair, nc_sqisign_lvl1_sign, nc_sqisign_lvl1_verify, 3 },
    { "lvl3", "PQCsignKAT_417_SQIsign_p500_27.rsp", NC_SQISIGN_LVL3_PUBLICKEYBYTES, NC_SQISIGN_LVL3_SECRETKEYBYTES,
      NC_SQISIGN_LVL3_BYTES, nc_sqisign_lvl3_keypair, nc_sqisign_lvl3_sign, nc_sqisign_lvl3_verify, 1 },
    { "lvl5", "PQCsignKAT_549_SQIsign_p664_17.rsp", NC_SQISIGN_LVL5_PUBLICKEYBYTES, NC_SQISIGN_LVL5_SECRETKEYBYTES,
      NC_SQISIGN_LVL5_BYTES, nc_sqisign_lvl5_keypair, nc_sqisign_lvl5_sign, nc_sqisign_lvl5_verify, 1 },
};

static int kat_hook(uint8_t *buf, size_t n)
{
    return nc_sqisign_kat_randombytes(buf, (unsigned long long)n);
}

static int failures = 0;
#define CHECK(cond, ...)                                                                                     \
    do {                                                                                                     \
        if (!(cond)) {                                                                                       \
            printf("FAIL: " __VA_ARGS__);                                                                    \
            printf("\n");                                                                                    \
            failures++;                                                                                      \
        }                                                                                                    \
    } while (0)

static int roundtrip(const ps_t *p)
{
    uint8_t pk[MAXPK], sk[MAXSK], sig[MAXSIG], msg[64];
    size_t siglen = 0;
    for (int i = 0; i < p->roundtrips; i++) {
        clock_t t0 = clock();
        for (size_t j = 0; j < sizeof msg; j++)
            msg[j] = (uint8_t)(i * 31 + j);
        CHECK(p->keypair(pk, sk) == 0, "%s keypair", p->name);
        CHECK(p->sign(sig, &siglen, msg, sizeof msg, sk) == 0, "%s sign", p->name);
        CHECK(siglen == p->siglen, "%s siglen %zu", p->name, siglen);
        CHECK(p->verify(sig, siglen, msg, sizeof msg, pk) == 0, "%s verify", p->name);
        msg[5] ^= 1;
        CHECK(p->verify(sig, siglen, msg, sizeof msg, pk) != 0, "%s tampered msg accepted", p->name);
        msg[5] ^= 1;
        sig[siglen / 2] ^= 0x10;
        CHECK(p->verify(sig, siglen, msg, sizeof msg, pk) != 0, "%s tampered sig accepted", p->name);
        sig[siglen / 2] ^= 0x10;
        CHECK(p->verify(sig, siglen - 1, msg, sizeof msg, pk) != 0, "%s short sig accepted", p->name);
        /* empty message */
        CHECK(p->sign(sig, &siglen, msg, 0, sk) == 0, "%s sign empty", p->name);
        CHECK(p->verify(sig, siglen, msg, 0, pk) == 0, "%s verify empty", p->name);
        nc_memzero(sk, sizeof sk);
        printf("  %s round-trip %d ok (%.0f ms)\n", p->name, i, 1000.0 * (double)(clock() - t0) / CLOCKS_PER_SEC);
    }
    return 0;
}

/* --- minimal .rsp parsing --- */
static int find_marker(FILE *f, const char *marker)
{
    size_t len = strlen(marker), pos = 0;
    int c;
    while ((c = fgetc(f)) != EOF) {
        if ((char)c == marker[pos]) {
            if (++pos == len)
                return 1;
        } else {
            pos = ((char)c == marker[0]) ? 1 : 0;
        }
    }
    return 0;
}

/* Reads one hex digit from f; returns its value 0..15 (table lookup, no arithmetic on file data), or -1 on
 * EOF / out-of-range / non-hex input. */
static int read_hexdigit(FILE *f)
{
    static const char LO[] = "0123456789abcdef", UP[] = "0123456789ABCDEF";
    int c = fgetc(f);
    if (c < 0 || c > 127)
        return -1;
    for (int i = 0; i < 16; i++)
        if (c == LO[i] || c == UP[i])
            return i;
    return -1;
}

/* Reads exactly n bytes (2n hex digits) after marker into out[0..cap). */
static int read_hex(FILE *f, uint8_t *out, size_t cap, size_t n, const char *marker)
{
    if (n > cap || !find_marker(f, marker))
        return 0;
    for (size_t i = 0; i < n; i++) {
        int h = read_hexdigit(f);
        int l = read_hexdigit(f);
        if (h < 0 || l < 0)
            return 0;
        out[i] = (uint8_t)((unsigned)h << 4 | (unsigned)l);
    }
    return 1;
}

/* Reads a decimal length after marker into *out, accepting only values in [0, max]. */
static int read_len(FILE *f, const char *marker, size_t max, size_t *out)
{
    char buf[16];
    size_t k = 0;
    int c;
    if (!find_marker(f, marker))
        return 0;
    while ((c = fgetc(f)) != EOF && c != '\n' && c != '\r') {
        if (k + 1 >= sizeof buf)
            return 0;
        buf[k++] = (char)c;
    }
    buf[k] = '\0';
    if (k == 0)
        return 0;
    char *end = NULL;
    unsigned long v = strtoul(buf, &end, 10);
    if (end == NULL || *end != '\0' || v > (unsigned long)max)
        return 0;
    *out = (size_t)v;
    return 1;
}

/* KAT files are opened by their fixed basenames relative to the working directory: ctest runs the test
 * inside tests/kat/sqisign (Windows fopen cannot take the UTF-8 absolute path). No path comes from argv. */
static void kat(const ps_t *p, int nvec)
{
    FILE *f = fopen(p->katfile, "r");
    CHECK(f != NULL, "cannot open %s (run from tests/kat/sqisign)", p->katfile);
    if (!f)
        return;
    static uint8_t seed[48], msg[MAXMSG], pk[MAXPK], sk[MAXSK], pk_rsp[MAXPK], sk_rsp[MAXSK], sig[MAXSIG],
        sm_rsp[MAXMSG + MAXSIG];
    int done = 0;
    for (int v = 0; v < nvec; v++) {
        size_t count = 0, mlen = 0, smlen = 0, siglen = 0;
        if (!read_len(f, "count = ", (size_t)nvec, &count) || count != (size_t)v) {
            CHECK(0, "%s KAT parse count %d", p->name, v);
            break;
        }
        if (!read_hex(f, seed, sizeof seed, sizeof seed, "seed = ") || !read_len(f, "mlen = ", MAXMSG, &mlen) ||
            !read_hex(f, msg, sizeof msg, mlen, "msg = ") ||
            !read_hex(f, pk_rsp, sizeof pk_rsp, p->pklen, "pk = ") ||
            !read_hex(f, sk_rsp, sizeof sk_rsp, p->sklen, "sk = ") ||
            !read_len(f, "smlen = ", sizeof sm_rsp, &smlen) || smlen < p->siglen ||
            smlen - p->siglen != mlen || !read_hex(f, sm_rsp, sizeof sm_rsp, smlen, "sm = ")) {
            CHECK(0, "%s KAT parse vector %d", p->name, v);
            break;
        }
        nc_sqisign_kat_randombytes_init(seed, NULL, 256);
        nc_randombytes_set_hook(kat_hook);
        int r1 = p->keypair(pk, sk);
        int r2 = p->sign(sig, &siglen, msg, mlen, sk);
        nc_randombytes_set_hook(NULL);
        CHECK(r1 == 0 && r2 == 0, "%s KAT %d keypair/sign failed", p->name, v);
        CHECK(memcmp(pk, pk_rsp, p->pklen) == 0, "%s KAT %d pk mismatch", p->name, v);
        CHECK(memcmp(sk, sk_rsp, p->sklen) == 0, "%s KAT %d sk mismatch", p->name, v);
        /* sm = sig || msg (NIST crypto_sign layout) */
        CHECK(siglen == p->siglen && memcmp(sig, sm_rsp, p->siglen) == 0, "%s KAT %d sig mismatch", p->name, v);
        CHECK(memcmp(sm_rsp + p->siglen, msg, mlen) == 0, "%s KAT %d sm msg part mismatch", p->name, v);
        CHECK(p->verify(sm_rsp, p->siglen, msg, mlen, pk_rsp) == 0, "%s KAT %d verify of rsp sig failed",
              p->name, v);
        done++;
    }
    nc_memzero(sk, sizeof sk);
    fclose(f);
    printf("  %s KAT: %d vectors checked\n", p->name, done);
}

int main(void)
{
    for (size_t i = 0; i < sizeof PS / sizeof PS[0]; i++) {
        printf("SQIsign %s (pk %zu, sk %zu, sig %zu)\n", PS[i].name, PS[i].pklen, PS[i].sklen, PS[i].siglen);
        roundtrip(&PS[i]);
        kat(&PS[i], 3);
    }
    if (failures) {
        printf("sqisign: %d FAILURES\n", failures);
        return 1;
    }
    printf("sqisign: all tests passed\n");
    return 0;
}
