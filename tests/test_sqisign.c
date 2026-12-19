/* libnewciphers - SQIsign tests: round-trip, tamper rejection, malformed keys / signatures, RNG failure and NIST
 * KAT reproduction (upstream PQCsignKAT_*.rsp, complete 100-vector copies in tests/kat/sqisign/).
 * Default run: 100 / 50 / 30 KAT vectors for lvl1 / lvl3 / lvl5; NC_FULL_KAT=1 runs all 100 for every level. */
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
    size_t fp_bytes;   /* FP_ENCODED_BYTES: sk = pk || norm || x || y (fp_bytes each) || 4 matrix entries */
    size_t resp_bytes; /* RESPONSE_BYTES: sig = A (2 fp) || 4 matrix entries || challenge || 2 hints */
    int resp_top_bit;  /* RESPONSE_BITS + HD_EXTRA_TORSION - 1: top bit of a canonical response-matrix entry */
    int kat_default;   /* KAT vectors in the default run */
} ps_t;

static const ps_t PS[] = {
    { "lvl1", "PQCsignKAT_270_SQIsign_p324_3.rsp", NC_SQISIGN_LVL1_PUBLICKEYBYTES, NC_SQISIGN_LVL1_SECRETKEYBYTES,
      NC_SQISIGN_LVL1_BYTES, nc_sqisign_lvl1_keypair, nc_sqisign_lvl1_sign, nc_sqisign_lvl1_verify, 3, 41, 25, 197, 100 },
    { "lvl3", "PQCsignKAT_417_SQIsign_p500_27.rsp", NC_SQISIGN_LVL3_PUBLICKEYBYTES, NC_SQISIGN_LVL3_SECRETKEYBYTES,
      NC_SQISIGN_LVL3_BYTES, nc_sqisign_lvl3_keypair, nc_sqisign_lvl3_sign, nc_sqisign_lvl3_verify, 1, 64, 38, 303, 50 },
    { "lvl5", "PQCsignKAT_549_SQIsign_p664_17.rsp", NC_SQISIGN_LVL5_PUBLICKEYBYTES, NC_SQISIGN_LVL5_SECRETKEYBYTES,
      NC_SQISIGN_LVL5_BYTES, nc_sqisign_lvl5_keypair, nc_sqisign_lvl5_sign, nc_sqisign_lvl5_verify, 1, 84, 51, 401, 30 },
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

static int fail_hook(uint8_t *buf, size_t n)
{
    (void)buf;
    (void)n;
    return -1;
}

static int all_zero(const uint8_t *b, size_t n)
{
    uint8_t acc = 0;
    for (size_t i = 0; i < n; i++)
        acc |= b[i];
    return acc == 0;
}

/* Malformed inputs. Verification parses attacker-controlled data: every malformed public key or signature must
 * be rejected (and the call must return). Signing with a malformed or inconsistent secret key must return an
 * error and no signature; a failing randomness source must fail key generation and signing. */
static void negative(const ps_t *p)
{
    uint8_t pk[MAXPK], sk[MAXSK], sig[MAXSIG], t_pk[MAXPK], t_sk[MAXSK], t_sig[MAXSIG], msg[33];
    size_t siglen = 0, sl2;
    int n_checks = 0;
    for (size_t j = 0; j < sizeof msg; j++)
        msg[j] = (uint8_t)(7 * j + 1);
    CHECK(p->keypair(pk, sk) == 0, "%s neg keypair", p->name);
    CHECK(p->sign(sig, &siglen, msg, sizeof msg, sk) == 0 && siglen == p->siglen, "%s neg sign", p->name);
    CHECK(p->verify(sig, siglen, msg, sizeof msg, pk) == 0, "%s neg verify", p->name);
    CHECK(memcmp(sk, pk, p->pklen) == 0, "%s sk does not start with pk", p->name);

    /* --- signature: one flipped bit in every byte. The only flips the specification's verification can accept
     * are in the top HD_EXTRA_TORSION = 2 bits (RESPONSE_BITS and RESPONSE_BITS + 1) of a response-matrix entry:
     * they add a point of order <= 4 to a basis point, which the isogeny kernel [4]<...> does not see (README
     * "Verification strictness"). Both sit in the last byte of an entry; bit 2 of that byte is flipped instead
     * (a real change of the entry at lvl1/lvl3, a value above the bound at lvl5). */
    const size_t mat0 = 2 * p->fp_bytes, mat1 = mat0 + 4 * p->resp_bytes;
    for (size_t i = 0; i < p->siglen; i++) {
        unsigned bit = (unsigned)(i % 8);
        if (i >= mat0 && i < mat1 && (i - mat0) % p->resp_bytes == (size_t)(p->resp_top_bit / 8))
            bit = 2;
        memcpy(t_sig, sig, p->siglen);
        t_sig[i] ^= (uint8_t)(1u << bit);
        CHECK(p->verify(t_sig, siglen, msg, sizeof msg, pk) != 0, "%s sig byte %zu bit %u flip accepted", p->name, i,
              bit);
        n_checks++;
    }
    /* --- public key: one flipped bit in every byte (including the hint) */
    for (size_t i = 0; i < p->pklen; i++) {
        memcpy(t_pk, pk, p->pklen);
        t_pk[i] ^= (uint8_t)(1u << (i % 8));
        CHECK(p->verify(sig, siglen, msg, sizeof msg, t_pk) != 0, "%s pk byte %zu flip accepted", p->name, i);
        n_checks++;
    }
    /* --- every value of the three hint bytes: only the original one verifies */
    for (int h = 0; h < 3; h++) {
        memcpy(t_sig, sig, p->siglen);
        memcpy(t_pk, pk, p->pklen);
        uint8_t *b = h == 0 ? &t_sig[p->siglen - 2] : h == 1 ? &t_sig[p->siglen - 1] : &t_pk[p->pklen - 1];
        const uint8_t orig = *b;
        for (int v = 0; v < 256; v += (p->pklen > 100 ? 5 : 1)) { /* every value at lvl1, every 5th above */
            *b = (uint8_t)v;
            int r = p->verify(t_sig, siglen, msg, sizeof msg, t_pk);
            CHECK((r == 0) == ((uint8_t)v == orig), "%s hint %d value %d: verify returned %d", p->name, h, v, r);
            n_checks++;
        }
    }
    /* --- degenerate and non-canonical encodings */
    static const uint8_t fill[] = { 0x00, 0xff, 0x01, 0x80 };
    for (size_t k = 0; k < sizeof fill; k++) {
        memset(t_sig, fill[k], p->siglen);
        memset(t_pk, fill[k], p->pklen);
        CHECK(p->verify(t_sig, siglen, msg, sizeof msg, pk) != 0, "%s sig filled %02x accepted", p->name, fill[k]);
        CHECK(p->verify(sig, siglen, msg, sizeof msg, t_pk) != 0, "%s pk filled %02x accepted", p->name, fill[k]);
        CHECK(p->verify(t_sig, siglen, msg, sizeof msg, t_pk) != 0, "%s sig+pk filled %02x accepted", p->name,
              fill[k]);
        n_checks += 3;
    }
    for (int part = 0; part < 4; part++) {
        /* a field coordinate >= p (0xff..ff) in pk.A.re, pk.A.im, sig.A.re, sig.A.im: non-canonical */
        memcpy(t_sig, sig, p->siglen);
        memcpy(t_pk, pk, p->pklen);
        memset((part < 2 ? t_pk : t_sig) + (size_t)(part & 1) * p->fp_bytes, 0xff, p->fp_bytes);
        CHECK(p->verify(t_sig, siglen, msg, sizeof msg, t_pk) != 0, "%s non-canonical coordinate %d accepted", p->name,
              part);
        n_checks++;
    }
    for (int v = 0; v < 6; v++) {
        /* special curve coefficients A = 0, 2, -2 (the last two are singular) in the pk and in the signature */
        uint8_t *dst = v < 3 ? t_pk : t_sig;
        memcpy(t_sig, sig, p->siglen);
        memcpy(t_pk, pk, p->pklen);
        memset(dst, 0, 2 * p->fp_bytes);
        if (v % 3 == 1)
            dst[0] = 2;
        if (v % 3 == 2) { /* p - 2: p = c * 2^e - 1 has all-ones low bytes, so p - 2 ends in 0xfd */
            memset(dst, 0xff, p->fp_bytes - 1);
            dst[0] = 0xfd;
            dst[p->fp_bytes - 1] = p->fp_bytes == 41 ? 0x2f : p->fp_bytes == 64 ? 0x01 : 0x10;
            dst[p->fp_bytes - 2] = p->fp_bytes == 64 ? 0xaf : 0xff;
        }
        CHECK(p->verify(t_sig, siglen, msg, sizeof msg, t_pk) != 0, "%s special coefficient case %d accepted",
              p->name, v);
        n_checks++;
    }
    /* wrong lengths */
    CHECK(p->verify(sig, 0, msg, sizeof msg, pk) != 0, "%s empty sig accepted", p->name);
    CHECK(p->verify(sig, siglen + 1, msg, sizeof msg, pk) != 0, "%s long sig accepted", p->name);

    /* --- malformed secret keys: signing must fail cleanly (no crash, no hang, no signature) */
    static const uint8_t skfill[] = { 0x00, 0xff, 0x55 };
    for (size_t k = 0; k < sizeof skfill; k++) {
        memset(t_sk, skfill[k], p->sklen);
        memset(t_sig, 0xa5, p->siglen);
        sl2 = 99;
        CHECK(p->sign(t_sig, &sl2, msg, sizeof msg, t_sk) != 0 && sl2 == 0, "%s sign with sk filled %02x succeeded",
              p->name, skfill[k]);
        n_checks++;
    }
    {
        /* one corrupted byte in each field: pk.A, pk hint, norm, x, y, each matrix entry.
         * Corruptions the structural validation cannot see (a wrong but canonical pk part, a matrix that is
         * still invertible) are caught because the signature is verified before it is returned. Only low bits
         * of the matrix entries are flipped: the matrix acts on (1, challenge) modulo 2^CHALLENGE_BITS, so a
         * flipped top bit is invisible whenever the challenge is even and signing then legitimately succeeds. */
        const size_t o_n = p->pklen, o_x = o_n + p->fp_bytes, o_y = o_x + p->fp_bytes, o_m = o_y + p->fp_bytes;
        const size_t mb = (p->sklen - o_m) / 4;
        const size_t offs[] = { 3, p->fp_bytes + 3, p->pklen - 1, o_n, o_n + 7, o_x + 1, o_x + 9, o_y, o_y + 11,
                                o_m, o_m + mb, o_m + mb, o_m + 2 * mb + 1, o_m + 3 * mb };
        for (size_t k = 0; k < sizeof offs / sizeof offs[0]; k++) {
            memcpy(t_sk, sk, p->sklen);
            t_sk[offs[k]] ^= (uint8_t)(1u << (k % 8));
            sl2 = 99;
            int r = p->sign(t_sig, &sl2, msg, sizeof msg, t_sk);
            CHECK(r != 0 && sl2 == 0, "%s sign with sk byte %zu corrupted returned %d", p->name, offs[k], r);
            n_checks++;
        }
        /* the untouched key still signs and the signature verifies */
        CHECK(p->sign(t_sig, &sl2, msg, sizeof msg, sk) == 0 && p->verify(t_sig, sl2, msg, sizeof msg, pk) == 0,
              "%s sign after negative tests", p->name);
    }
    /* --- failing randomness source */
    nc_randombytes_set_hook(fail_hook);
    memset(t_pk, 0xa5, p->pklen);
    memset(t_sk, 0xa5, p->sklen);
    CHECK(p->keypair(t_pk, t_sk) != 0, "%s keypair succeeded without randomness", p->name);
    CHECK(all_zero(t_pk, p->pklen) && all_zero(t_sk, p->sklen), "%s failed keypair left output", p->name);
    sl2 = 99;
    CHECK(p->sign(t_sig, &sl2, msg, sizeof msg, sk) != 0 && sl2 == 0, "%s sign succeeded without randomness",
          p->name);
    nc_randombytes_set_hook(NULL);
    n_checks += 3;

    nc_memzero(sk, sizeof sk);
    nc_memzero(t_sk, sizeof t_sk);
    printf("  %s malformed-input checks: %d\n", p->name, n_checks);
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
        negative(&PS[i]);
        const char *full = getenv("NC_FULL_KAT");
        kat(&PS[i], (full != NULL && full[0] == '1') ? 100 : PS[i].kat_default);
    }
    if (failures) {
        printf("sqisign: %d FAILURES\n", failures);
        return 1;
    }
    printf("sqisign: all tests passed\n");
    return 0;
}
