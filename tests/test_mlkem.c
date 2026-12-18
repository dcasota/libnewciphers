/* libnewciphers - ML-KEM (FIPS 203) tests
 *  1. NIST ACVP vectors (usnistgov/ACVP-Server gen-val/json-files ML-KEM-keyGen-FIPS203 and
 *     ML-KEM-encapDecap-FIPS203, converted to the line format of tests/kat/mlkem/acvp_mlkem.txt,
 *     opened relative to the cwd):
 *       keygen   KeyGen_internal(d, z) -> ek, dk
 *       encaps   Encaps_internal(ek, m) -> c, K
 *       decaps   Decaps(dk, c) -> K, incl. implicit rejection for modified ciphertexts
 *       dkcheck  FIPS 203 7.3 hash check (decaps must reject an invalid dk)
 *       ekcheck  FIPS 203 7.2 modulus check (encaps must reject an invalid ek)
 *  2. random round trips, tampered ciphertext / keys, RNG failure propagation.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "nc_mlkem.h"

static int g_fail = 0;
#define CHECK(c, ...)                                            \
    do {                                                         \
        if (!(c)) {                                              \
            fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__); \
            fprintf(stderr, __VA_ARGS__);                        \
            fprintf(stderr, "\n");                               \
            g_fail++;                                            \
        }                                                        \
    } while (0)

typedef struct {
    const char *name, *tag; /* tag = parameter-set token in the vector file */
    size_t pklen, sklen, ctlen, sslen;
    int (*keypair)(uint8_t *, uint8_t *);
    int (*keypair_derand)(uint8_t *, uint8_t *, const uint8_t *);
    int (*encaps)(uint8_t *, uint8_t *, const uint8_t *);
    int (*encaps_derand)(uint8_t *, uint8_t *, const uint8_t *, const uint8_t *);
    int (*decaps)(uint8_t *, const uint8_t *, const uint8_t *);
    int (*check_pk)(const uint8_t *);
    int (*check_sk)(const uint8_t *);
} ps_t;

#define PS_ENTRY(N)                                                                          \
    {"ML-KEM-" #N, #N, NC_MLKEM_##N##_PUBLICKEYBYTES, NC_MLKEM_##N##_SECRETKEYBYTES,         \
     NC_MLKEM_##N##_CIPHERTEXTBYTES, NC_MLKEM_##N##_BYTES, nc_mlkem_##N##_keypair,           \
     nc_mlkem_##N##_keypair_derand, nc_mlkem_##N##_encaps, nc_mlkem_##N##_encaps_derand,     \
     nc_mlkem_##N##_decaps, nc_mlkem_##N##_check_pk, nc_mlkem_##N##_check_sk}

static const ps_t sets[] = {PS_ENTRY(512), PS_ENTRY(768), PS_ENTRY(1024)};
#define NSETS (sizeof sets / sizeof sets[0])

#define MAXPK NC_MLKEM_1024_PUBLICKEYBYTES
#define MAXSK NC_MLKEM_1024_SECRETKEYBYTES
#define MAXCT NC_MLKEM_1024_CIPHERTEXTBYTES
#define SSB 32

/* ======================= vector file parsing ======================= */
static signed char hex_tab[256];
static void hex_tab_init(void) {
    static const char digits[] = "0123456789abcdef", udigits[] = "0123456789ABCDEF";
    size_t i;
    for (i = 0; i < sizeof hex_tab; i++) hex_tab[i] = -1;
    for (i = 0; i < 16; i++) {
        hex_tab[(unsigned char)digits[i]] = (signed char)i;
        hex_tab[(unsigned char)udigits[i]] = (signed char)i;
    }
}

typedef struct {
    const char *p;
    size_t len;
} tok_t;

/* Decode a hex token that must encode exactly n bytes into out (capacity cap).
 * All lengths are validated before any byte is written. */
static int hex_decode(uint8_t *out, size_t cap, const tok_t *t, size_t n) {
    size_t i;
    if (out == NULL || t == NULL || n > cap || n > (size_t)-1 / 2 || t->len != 2 * n) return -1;
    for (i = 0; i < n; i++) {
        int hi = hex_tab[(unsigned char)t->p[2 * i]];
        int lo = hex_tab[(unsigned char)t->p[2 * i + 1]];
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

static int tok_eq(const tok_t *t, const char *s) {
    size_t n = strlen(s);
    return t->len == n && memcmp(t->p, s, n) == 0;
}

/* "0" or "1" -> 0/1, else -1 */
static int tok_bool(const tok_t *t) {
    if (tok_eq(t, "0")) return 0;
    if (tok_eq(t, "1")) return 1;
    return -1;
}

/* decimal test-case id, at most 6 digits */
static long tok_id(const tok_t *t) {
    long v = 0;
    size_t i;
    if (t->len == 0 || t->len > 6) return -1;
    for (i = 0; i < t->len; i++) {
        char ch = t->p[i];
        if (ch < '0' || ch > '9') return -1;
        v = v * 10 + (long)(ch - '0');
    }
    return v;
}

#define MAXTOK 8
/* split a NUL-terminated line at single spaces; returns token count or -1 if too many */
static int tokenize(const char *line, size_t linelen, tok_t *tok) {
    size_t i = 0, start = 0;
    int n = 0;
    while (i <= linelen) {
        if (i == linelen || line[i] == ' ') {
            if (n >= MAXTOK) return -1;
            tok[n].p = line + start;
            tok[n].len = i - start;
            n++;
            start = i + 1;
        }
        i++;
    }
    return n;
}

static uint8_t v_pk[MAXPK], v_sk[MAXSK], v_ct[MAXCT], v_ss[SSB], v_seed[64];
static uint8_t o_pk[MAXPK], o_sk[MAXSK], o_ct[MAXCT], o_ss[SSB];

enum { C_KEYGEN, C_ENCAPS, C_DECAPS_OK, C_DECAPS_REJ, C_DKCHECK, C_EKCHECK, C_N };
static const char *const cname[C_N] = {"keygen", "encaps", "decaps(valid)", "decaps(modified ct)",
                                       "dkcheck", "ekcheck"};

#define LINE_MAX_LEN 16384
static void acvp(void) {
    static char line[LINE_MAX_LEN];
    static unsigned counts[3][C_N];
    tok_t tok[MAXTOK];
    unsigned lineno = 0, total = 0;
    size_t i;
    int k;
    FILE *f = fopen("acvp_mlkem.txt", "r");
    CHECK(f != NULL, "cannot open acvp_mlkem.txt");
    if (f == NULL) return;
    while (fgets(line, sizeof line, f) != NULL) {
        size_t len = strlen(line);
        const ps_t *p = NULL;
        size_t pi = 0;
        int nt, expect = -1;
        long tc;
        lineno++;
        if (len > 0 && line[len - 1] == '\n') line[--len] = '\0';
        else if (!feof(f)) { CHECK(0, "line %u too long", lineno); break; }
        if (len > 0 && line[len - 1] == '\r') line[--len] = '\0';
        if (len == 0 || line[0] == '#') continue;
        nt = tokenize(line, len, tok);
        if (nt < 4) { CHECK(0, "line %u: malformed", lineno); continue; }
        for (i = 0; i < NSETS; i++)
            if (tok_eq(&tok[1], sets[i].tag)) { p = &sets[i]; pi = i; }
        tc = tok_id(&tok[2]);
        if (p == NULL || tc < 0) { CHECK(0, "line %u: bad parameter set / tcId", lineno); continue; }

        if (tok_eq(&tok[0], "keygen") && nt == 7) {
            int ok = hex_decode(v_seed, sizeof v_seed, &tok[3], 32) == 0 &&
                     hex_decode(v_seed + 32, sizeof v_seed - 32, &tok[4], 32) == 0 &&
                     hex_decode(v_pk, sizeof v_pk, &tok[5], p->pklen) == 0 &&
                     hex_decode(v_sk, sizeof v_sk, &tok[6], p->sklen) == 0;
            CHECK(ok, "line %u: bad keygen record", lineno);
            if (!ok) continue;
            CHECK(p->keypair_derand(o_pk, o_sk, v_seed) == 0, "%s keygen tc %ld rc", p->name, tc);
            CHECK(memcmp(o_pk, v_pk, p->pklen) == 0, "%s keygen tc %ld ek mismatch", p->name, tc);
            CHECK(memcmp(o_sk, v_sk, p->sklen) == 0, "%s keygen tc %ld dk mismatch", p->name, tc);
            counts[pi][C_KEYGEN]++;
        } else if (tok_eq(&tok[0], "encaps") && nt == 7) {
            int ok = hex_decode(v_pk, sizeof v_pk, &tok[3], p->pklen) == 0 &&
                     hex_decode(v_seed, sizeof v_seed, &tok[4], 32) == 0 &&
                     hex_decode(v_ct, sizeof v_ct, &tok[5], p->ctlen) == 0 &&
                     hex_decode(v_ss, sizeof v_ss, &tok[6], p->sslen) == 0;
            CHECK(ok, "line %u: bad encaps record", lineno);
            if (!ok) continue;
            CHECK(p->encaps_derand(o_ct, o_ss, v_pk, v_seed) == 0, "%s encaps tc %ld rc", p->name, tc);
            CHECK(memcmp(o_ct, v_ct, p->ctlen) == 0, "%s encaps tc %ld c mismatch", p->name, tc);
            CHECK(memcmp(o_ss, v_ss, p->sslen) == 0, "%s encaps tc %ld K mismatch", p->name, tc);
            counts[pi][C_ENCAPS]++;
        } else if (tok_eq(&tok[0], "decaps") && nt == 7) {
            int ok = (expect = tok_bool(&tok[3])) >= 0 &&
                     hex_decode(v_sk, sizeof v_sk, &tok[4], p->sklen) == 0 &&
                     hex_decode(v_ct, sizeof v_ct, &tok[5], p->ctlen) == 0 &&
                     hex_decode(v_ss, sizeof v_ss, &tok[6], p->sslen) == 0;
            CHECK(ok, "line %u: bad decaps record", lineno);
            if (!ok) continue;
            /* both valid and modified ciphertexts must return 0; a modified one yields the
             * implicit-rejection key K' = J(z || c) given in the vector */
            CHECK(p->decaps(o_ss, v_ct, v_sk) == 0, "%s decaps tc %ld rc", p->name, tc);
            CHECK(memcmp(o_ss, v_ss, p->sslen) == 0, "%s decaps tc %ld K mismatch", p->name, tc);
            counts[pi][expect ? C_DECAPS_OK : C_DECAPS_REJ]++;
        } else if (tok_eq(&tok[0], "dkcheck") && nt == 5) {
            int ok = (expect = tok_bool(&tok[3])) >= 0 &&
                     hex_decode(v_sk, sizeof v_sk, &tok[4], p->sklen) == 0;
            CHECK(ok, "line %u: bad dkcheck record", lineno);
            if (!ok) continue;
            memset(v_ct, 0x5a, p->ctlen);
            k = p->decaps(o_ss, v_ct, v_sk);
            if (expect) {
                CHECK(p->check_sk(v_sk) == 0 && k == 0, "%s dkcheck tc %ld valid key rejected", p->name, tc);
            } else {
                CHECK(p->check_sk(v_sk) == NC_MLKEM_ERR_INVALID_SK && k == NC_MLKEM_ERR_INVALID_SK,
                      "%s dkcheck tc %ld invalid key accepted (rc %d)", p->name, tc, k);
            }
            counts[pi][C_DKCHECK]++;
        } else if (tok_eq(&tok[0], "ekcheck") && nt == 5) {
            int ok = (expect = tok_bool(&tok[3])) >= 0 &&
                     hex_decode(v_pk, sizeof v_pk, &tok[4], p->pklen) == 0;
            CHECK(ok, "line %u: bad ekcheck record", lineno);
            if (!ok) continue;
            memset(v_seed, 0x33, 32);
            k = p->encaps_derand(o_ct, o_ss, v_pk, v_seed);
            if (expect) {
                CHECK(p->check_pk(v_pk) == 0 && k == 0, "%s ekcheck tc %ld valid key rejected", p->name, tc);
            } else {
                CHECK(p->check_pk(v_pk) == NC_MLKEM_ERR_INVALID_PK && k == NC_MLKEM_ERR_INVALID_PK,
                      "%s ekcheck tc %ld invalid key accepted (rc %d)", p->name, tc, k);
            }
            counts[pi][C_EKCHECK]++;
        } else {
            CHECK(0, "line %u: unknown record", lineno);
            continue;
        }
        total++;
    }
    fclose(f);
    for (i = 0; i < NSETS; i++) {
        printf("%s ACVP:", sets[i].name);
        for (k = 0; k < C_N; k++) printf(" %s=%u", cname[k], counts[i][k]);
        printf("\n");
        /* every category must be exercised for every parameter set */
        for (k = 0; k < C_N; k++) CHECK(counts[i][k] > 0, "%s: no %s vectors", sets[i].name, cname[k]);
    }
    printf("ACVP: %u vectors\n", total);
    CHECK(total == 240, "expected 240 ACVP vectors, got %u", total);
}

/* ======================= RNG hooks ======================= */
static uint8_t fixed_bytes[64];
static int fixed_rng(uint8_t *buf, size_t n) {
    if (n > sizeof fixed_bytes) return -1;
    memcpy(buf, fixed_bytes, n);
    return 0;
}
static int failing_rng(uint8_t *buf, size_t n) {
    memset(buf, 0xA5, n);
    return -1;
}

static int all_zero(const uint8_t *a, size_t n) {
    uint8_t acc = 0;
    size_t i;
    for (i = 0; i < n; i++) acc |= a[i];
    return acc == 0;
}

static uint8_t pk[MAXPK], sk[MAXSK], ct[MAXCT], ss[SSB], ss2[SSB], pk2[MAXPK], sk2[MAXSK], ct2[MAXCT];

static void roundtrip(const ps_t *p, int iters) {
    int i;
    for (i = 0; i < iters; i++) {
        CHECK(p->keypair(pk, sk) == 0, "%s keypair", p->name);
        CHECK(p->check_pk(pk) == 0 && p->check_sk(sk) == 0, "%s fresh key fails input checks", p->name);
        CHECK(memcmp(sk + p->sklen - 32 - 32 - p->pklen, pk, p->pklen) == 0, "%s dk does not embed ek", p->name);
        CHECK(p->encaps(ct, ss, pk) == 0, "%s encaps", p->name);
        CHECK(p->decaps(ss2, ct, sk) == 0, "%s decaps", p->name);
        CHECK(memcmp(ss, ss2, p->sslen) == 0, "%s round-trip shared secret mismatch", p->name);

        /* tampered ciphertext -> implicit rejection: rc 0, different (pseudorandom) key */
        ct[(size_t)(i * 997) % p->ctlen] ^= 0x04;
        CHECK(p->decaps(ss2, ct, sk) == 0, "%s decaps(tampered) rc", p->name);
        CHECK(memcmp(ss, ss2, p->sslen) != 0, "%s tampered ciphertext gave same ss", p->name);
        ct[(size_t)(i * 997) % p->ctlen] ^= 0x04;

        /* tampered dk_PKE (hash check still passes) -> different key */
        memcpy(sk2, sk, p->sklen);
        sk2[(size_t)i % 64] ^= 0x01;
        CHECK(p->decaps(ss2, ct, sk2) == 0, "%s decaps(wrong dk_PKE) rc", p->name);
        CHECK(memcmp(ss, ss2, p->sslen) != 0, "%s wrong dk_PKE gave same ss", p->name);

        /* tampered ek copy inside dk -> 7.3 hash check fails */
        memcpy(sk2, sk, p->sklen);
        sk2[p->sklen - 64 - p->pklen + (size_t)i] ^= 0x10;
        CHECK(p->decaps(ss2, ct, sk2) == NC_MLKEM_ERR_INVALID_SK, "%s decaps accepted dk with bad ek copy", p->name);
        /* tampered H(ek) inside dk -> 7.3 hash check fails */
        memcpy(sk2, sk, p->sklen);
        sk2[p->sklen - 64 + (size_t)i] ^= 0x80;
        CHECK(p->decaps(ss2, ct, sk2) == NC_MLKEM_ERR_INVALID_SK, "%s decaps accepted dk with bad H(ek)", p->name);
        /* tampered z -> valid ciphertext still decapsulates correctly (z only used on reject) */
        memcpy(sk2, sk, p->sklen);
        sk2[p->sklen - 1] ^= 0x01;
        CHECK(p->decaps(ss2, ct, sk2) == 0 && memcmp(ss, ss2, p->sslen) == 0, "%s z change broke valid decaps", p->name);

        /* ek with a coefficient >= q (0xFFF) -> 7.2 modulus check fails */
        memcpy(pk2, pk, p->pklen);
        pk2[3 * (size_t)i] = 0xFF;
        pk2[3 * (size_t)i + 1] |= 0x0F;
        CHECK(p->encaps(ct2, ss2, pk2) == NC_MLKEM_ERR_INVALID_PK, "%s encaps accepted ek with coeff >= q", p->name);
        CHECK(p->check_pk(pk2) == NC_MLKEM_ERR_INVALID_PK, "%s check_pk accepted ek with coeff >= q", p->name);
        /* coefficient q-1 = 0xD00 is still valid */
        memcpy(pk2, pk, p->pklen);
        pk2[0] = 0x00;
        pk2[1] = (uint8_t)((pk2[1] & 0xF0) | 0x0D);
        CHECK(p->check_pk(pk2) == 0, "%s check_pk rejected coeff q-1", p->name);
    }

    /* randomized keypair/encaps consume exactly d||z / m from nc_randombytes() */
    for (i = 0; i < 64; i++) fixed_bytes[i] = (uint8_t)(3 * i + 1);
    nc_randombytes_set_hook(fixed_rng);
    CHECK(p->keypair(pk, sk) == 0, "%s keypair(fixed rng)", p->name);
    CHECK(p->encaps(ct, ss, pk) == 0, "%s encaps(fixed rng)", p->name);
    nc_randombytes_set_hook(NULL);
    CHECK(p->keypair_derand(pk2, sk2, fixed_bytes) == 0, "%s keypair_derand", p->name);
    CHECK(memcmp(pk, pk2, p->pklen) == 0 && memcmp(sk, sk2, p->sklen) == 0, "%s keypair != keypair_derand", p->name);
    CHECK(p->encaps_derand(ct2, ss2, pk, fixed_bytes) == 0, "%s encaps_derand", p->name);
    CHECK(memcmp(ct, ct2, p->ctlen) == 0 && memcmp(ss, ss2, p->sslen) == 0, "%s encaps != encaps_derand", p->name);

    /* RNG failure must be reported; keypair outputs are wiped */
    memset(pk2, 0x77, p->pklen);
    memset(sk2, 0x77, p->sklen);
    nc_randombytes_set_hook(failing_rng);
    CHECK(p->keypair(pk2, sk2) == NC_MLKEM_ERR_RNG_FAIL, "%s keypair ignored RNG failure", p->name);
    CHECK(p->encaps(ct2, ss2, pk) == NC_MLKEM_ERR_RNG_FAIL, "%s encaps ignored RNG failure", p->name);
    nc_randombytes_set_hook(NULL);
    CHECK(pk2[0] == 0x77 || all_zero(pk2, p->pklen), "%s keypair left partial pk", p->name);
    printf("%s: %d round trips + tamper/RNG-failure checks done\n", p->name, iters);
}

int main(void) {
    size_t i;
    hex_tab_init();
    for (i = 0; i < NSETS; i++) roundtrip(&sets[i], 10);
    acvp();
    if (g_fail) {
        printf("mlkem: %d FAILURES\n", g_fail);
        return 1;
    }
    printf("mlkem: all tests passed\n");
    return 0;
}
