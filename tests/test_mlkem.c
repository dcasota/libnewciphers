/* libnewciphers - ML-KEM (FIPS 203) tests
 *  1. NIST ACVP vectors (usnistgov/ACVP-Server gen-val/json-files ML-KEM-keyGen-FIPS203 and
 *     ML-KEM-encapDecap-FIPS203, converted to the line format of tests/kat/mlkem/acvp_mlkem.txt,
 *     opened relative to the cwd):
 *       keygen   KeyGen_internal(d, z) -> ek, dk
 *       encaps   Encaps_internal(ek, m) -> c, K
 *       decaps   Decaps(dk, c) -> K, incl. implicit rejection for modified ciphertexts
 *       dkcheck  FIPS 203 7.3 hash check (decaps must reject an invalid dk)
 *       ekcheck  FIPS 203 7.2 modulus check (encaps must reject an invalid ek)
 *  2. Project Wycheproof (github.com/C2SP/wycheproof testvectors_v1/mlkem_*.json, converted to
 *     tests/kat/mlkem/wycheproof_*.txt, 12 files with 1725 tests): key generation from the
 *     seed, encapsulation with a given m, decapsulation, encapsulation keys that fail the
 *     modulus check, decapsulation keys that fail the hash check. 1533 tests are run; the 192
 *     whose key, seed or ciphertext has a wrong length are counted as not applicable, because
 *     the C API has no length arguments (the Rust and Python tests run them).
 *  3. random round trips, tampered ciphertext / keys, RNG failure propagation.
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

/* ======================= Project Wycheproof =======================
 * Record files written by tools/wycheproof/convert_mlkem_mldsa.py (format: that script and
 * tests/kat/mlkem/README.md). Every test of a file is either run or counted as not
 * applicable for one of the reasons in na_text; the two counts must add up to numberOfTests
 * of the file, and both must equal the numbers in wy_files, so a changed file or a changed
 * reader fails the test instead of skipping vectors. */
#define WY_CAP 4096 /* largest value in the files: a 3169-byte decapsulation key */
typedef struct {
    uint8_t b[WY_CAP];
    size_t len;
    int have;
} wy_bytes;

static int wy_hex(wy_bytes *o, const char *s) {
    size_t n = strlen(s), i;
    if (o->have || n % 2 != 0 || n / 2 > sizeof o->b) return -1;
    for (i = 0; i < n / 2; i++) {
        int hi = hex_tab[(unsigned char)s[2 * i]], lo = hex_tab[(unsigned char)s[2 * i + 1]];
        if (hi < 0 || lo < 0) return -1;
        o->b[i] = (uint8_t)((hi << 4) | lo);
    }
    o->len = n / 2;
    o->have = 1;
    return 0;
}

/* value of a "key = value" line if the line has this key, else NULL */
static const char *wy_value(const char *line, const char *key) {
    size_t n = strlen(key);
    return strncmp(line, key, n) == 0 && strncmp(line + n, " = ", 3) == 0 ? line + n + 3 : NULL;
}

/* decimal number of at most 6 digits, -1 if the text is anything else */
static long wy_num(const char *s) {
    tok_t t;
    t.p = s;
    t.len = strlen(s);
    return tok_id(&t);
}

/* every flag of the twelve files; a test with a flag that is not listed here fails */
static const char *const wy_flag_names[] = {"ModulusOverflow", "Strcmp", "MalleableCiphertext",
                                            "IncorrectCiphertextLength",
                                            "IncorrectDecapsulationKeyLength", "InvalidDecapsulationKey"};
#define WY_NFLAGS (sizeof wy_flag_names / sizeof wy_flag_names[0])
enum { WF_MODULUS = 1, WF_STRCMP = 2, WF_MALLEABLE = 4, WF_CT_LEN = 8, WF_DK_LEN = 16, WF_DK_INVALID = 32 };

/* "A,B" -> bit mask, -1 for an unknown flag */
static int wy_flags(const char *s) {
    int mask = 0;
    while (*s != '\0') {
        size_t n = strcspn(s, ","), i;
        for (i = 0; i < WY_NFLAGS; i++)
            if (strlen(wy_flag_names[i]) == n && memcmp(wy_flag_names[i], s, n) == 0) break;
        if (i == WY_NFLAGS) return -1;
        mask |= 1 << i;
        s += n;
        if (*s == ',') {
            s++;
            if (*s == '\0') return -1;
        }
    }
    return mask;
}

enum { WK_KEYGEN, WK_ENCAPS, WK_DECAPS, WK_SEMI };
/* Why a test cannot be run through the C API. The functions take keys, seeds and ciphertexts
 * as pointers to buffers of the fixed size of the parameter set; there is no length argument,
 * so an input of another length cannot be expressed (include/nc_mlkem.h: the FIPS 203 type
 * checks, that is the lengths, are the caller's responsibility). The Rust and Python ports
 * take slices / bytes and run these tests. */
enum { NA_EK_LEN, NA_SEED_LEN, NA_DK_LEN, NA_CT_LEN, NA_N };
static const char *const na_text[NA_N] = {
    "encapsulation key of a wrong length", "seed of a wrong length",
    "decapsulation key of a wrong length", "ciphertext of a wrong length"};

typedef struct {
    const char *part; /* file name between the parameter set and "test.txt" */
    const char *type; /* "type" of every group */
    int kind;
    unsigned total[3];  /* numberOfTests for ML-KEM-512 / 768 / 1024 */
    unsigned na[NA_N];  /* tests that are not applicable, per reason (the same for all sets) */
} wy_file_t;
static const wy_file_t wy_files[] = {
    {"keygen_seed_", "MLKEMKeyGen", WK_KEYGEN, {100, 100, 100}, {0, 0, 0, 0}},
    {"encaps_", "MLKEMEncapsTest", WK_ENCAPS, {261, 265, 269}, {20, 0, 0, 0}},
    {"", "MLKEMTest", WK_DECAPS, {200, 201, 202}, {0, 20, 0, 20}},
    {"semi_expanded_decaps_", "MLKEMDecapsValidationTest", WK_SEMI, {9, 9, 9}, {0, 0, 2, 2}},
};

typedef struct {
    long tcid;
    int valid; /* 1 valid, 0 invalid, -1 not given */
    int flags; /* bit mask, -1 not given */
    wy_bytes seed, ek, dk, m, c, K;
} wy_test;

#define WCHECK(cond, what) CHECK(cond, "%s tcId %ld: %s", file, t->tcid, what)

/* Runs one test. Returns -1 if it was run (failures are reported through CHECK), or the
 * NA_* reason why it is not applicable. */
static int wy_run(const ps_t *p, int kind, const wy_test *t, const char *file) {
    static const uint8_t marker = 0xA5;
    int rc;
    switch (kind) {
    case WK_KEYGEN: /* ML-KEM.KeyGen_internal(d, z) */
        WCHECK(t->valid == 1 && t->seed.len == 64 && t->ek.len == p->pklen && t->dk.len == p->sklen &&
               !t->m.have && !t->c.have && !t->K.have, "unexpected fields");
        if (t->seed.len != 64 || t->ek.len != p->pklen || t->dk.len != p->sklen) return -1;
        WCHECK(p->keypair_derand(o_pk, o_sk, t->seed.b) == 0, "keypair_derand failed");
        WCHECK(memcmp(o_pk, t->ek.b, p->pklen) == 0, "ek mismatch");
        WCHECK(memcmp(o_sk, t->dk.b, p->sklen) == 0, "dk mismatch");
        WCHECK(p->check_pk(o_pk) == 0 && p->check_sk(o_sk) == 0, "generated key fails the input checks");
        return -1;
    case WK_ENCAPS: /* ML-KEM.Encaps_internal(ek, m) and the checks on ek */
        WCHECK(t->ek.have && t->m.len == 32 && t->c.have && t->K.have && !t->seed.have && !t->dk.have,
               "unexpected fields");
        if (t->m.len != 32) return -1;
        if (t->valid == 1) {
            WCHECK(t->ek.len == p->pklen && t->c.len == p->ctlen && t->K.len == p->sslen, "unexpected lengths");
            if (t->ek.len != p->pklen || t->c.len != p->ctlen || t->K.len != p->sslen) return -1;
            WCHECK(p->check_pk(t->ek.b) == 0, "check_pk rejected a valid key");
            WCHECK(p->encaps_derand(o_ct, o_ss, t->ek.b, t->m.b) == 0, "encaps_derand failed");
            WCHECK(memcmp(o_ct, t->c.b, p->ctlen) == 0, "c mismatch");
            WCHECK(memcmp(o_ss, t->K.b, p->sslen) == 0, "K mismatch");
            return -1;
        }
        WCHECK(t->c.len == 0 && t->K.len == 0, "invalid test with an expected output");
        if (t->ek.len != p->pklen) return NA_EK_LEN;
        /* a coefficient is not reduced: the FIPS 203 7.2 modulus check must fail, in the
         * check function and in both encapsulation functions, which then write nothing */
        memset(o_ct, marker, p->ctlen);
        memset(o_ss, marker, p->sslen);
        WCHECK(p->check_pk(t->ek.b) == NC_MLKEM_ERR_INVALID_PK, "check_pk accepted an invalid key");
        rc = p->encaps_derand(o_ct, o_ss, t->ek.b, t->m.b);
        WCHECK(rc == NC_MLKEM_ERR_INVALID_PK, "encaps_derand accepted an invalid key");
        rc = p->encaps(o_ct, o_ss, t->ek.b);
        WCHECK(rc == NC_MLKEM_ERR_INVALID_PK, "encaps accepted an invalid key");
        for (rc = 0; rc < (int)p->ctlen; rc++)
            if (o_ct[rc] != marker) break;
        WCHECK(rc == (int)p->ctlen && o_ss[0] == marker && o_ss[p->sslen - 1] == marker,
               "a failed encapsulation wrote output");
        return -1;
    case WK_DECAPS: /* key pair from the seed, then ML-KEM.Decaps */
        WCHECK(t->seed.have && t->c.have && t->K.have && !t->dk.have && !t->m.have, "unexpected fields");
        if (t->valid != 1) {
            WCHECK(t->K.len == 0, "invalid test with an expected output");
            if (t->seed.len != 64) {
                WCHECK(t->c.len == p->ctlen, "two wrong lengths in one test");
                return NA_SEED_LEN;
            }
            WCHECK(t->c.len != p->ctlen, "invalid for an unknown reason");
            return NA_CT_LEN;
        }
        WCHECK(t->seed.len == 64 && t->ek.len == p->pklen && t->c.len == p->ctlen && t->K.len == p->sslen,
               "unexpected lengths");
        if (t->seed.len != 64 || t->ek.len != p->pklen || t->c.len != p->ctlen || t->K.len != p->sslen) return -1;
        WCHECK(p->keypair_derand(o_pk, o_sk, t->seed.b) == 0, "keypair_derand failed");
        WCHECK(memcmp(o_pk, t->ek.b, p->pklen) == 0, "ek mismatch");
        /* also for a modified ciphertext: the expected K is then the implicit-rejection key */
        WCHECK(p->decaps(o_ss, t->c.b, o_sk) == 0, "decaps failed");
        WCHECK(memcmp(o_ss, t->K.b, p->sslen) == 0, "K mismatch");
        return -1;
    default: /* WK_SEMI: ML-KEM.Decaps with a given decapsulation key and the checks on it */
        WCHECK(t->dk.have && t->c.have && t->ek.len == p->pklen && !t->seed.have && !t->m.have,
               "unexpected fields");
        if (t->valid != 1) {
            WCHECK(!t->K.have, "invalid test with an expected output");
            if (t->dk.len != p->sklen) {
                WCHECK(t->flags == WF_DK_LEN && t->c.len == p->ctlen, "unexpected flags");
                return NA_DK_LEN;
            }
            if (t->c.len != p->ctlen) {
                WCHECK(t->flags == WF_CT_LEN, "unexpected flags");
                return NA_CT_LEN;
            }
            /* H(ek) does not match the embedded ek: the FIPS 203 7.3 hash check must fail */
            WCHECK(t->flags == WF_DK_INVALID, "unexpected flags");
            memset(o_ss, marker, p->sslen);
            WCHECK(p->check_sk(t->dk.b) == NC_MLKEM_ERR_INVALID_SK, "check_sk accepted an invalid key");
            WCHECK(p->decaps(o_ss, t->c.b, t->dk.b) == NC_MLKEM_ERR_INVALID_SK, "decaps accepted an invalid key");
            return -1;
        }
        WCHECK(t->dk.len == p->sklen && t->c.len == p->ctlen && t->K.len == p->sslen, "unexpected lengths");
        if (t->dk.len != p->sklen || t->c.len != p->ctlen || t->K.len != p->sslen || t->ek.len != p->pklen) return -1;
        WCHECK(p->check_sk(t->dk.b) == 0, "check_sk rejected a valid key");
        WCHECK(memcmp(t->dk.b + p->sklen - 64 - p->pklen, t->ek.b, p->pklen) == 0, "dk does not embed ek");
        WCHECK(p->decaps(o_ss, t->c.b, t->dk.b) == 0, "decaps failed");
        WCHECK(memcmp(o_ss, t->K.b, p->sslen) == 0, "K mismatch");
        return -1;
    }
}

static void wy_test_reset(wy_test *t) {
    t->tcid = -1;
    t->valid = -1;
    t->flags = -1;
    t->seed.have = t->ek.have = t->dk.have = t->m.have = t->c.have = t->K.have = 0;
    t->seed.len = t->ek.len = t->dk.len = t->m.len = t->c.len = t->K.len = 0;
}

/* Runs one file. Adds the tests run and not applicable to *run_total / *na_total. */
static void wycheproof_file(const ps_t *p, size_t pi, const wy_file_t *wf, unsigned *run_total,
                            unsigned *na_total) {
    static char line[LINE_MAX_LEN];
    static wy_test t;
    static uint8_t seen[1024]; /* test ids of one file */
    char file[80];
    unsigned lineno = 0, number_of_tests = 0, groups_declared = 0, groups = 0, tests_declared = 0;
    unsigned records = 0, run = 0, valid = 0, na[NA_N] = {0}, na_sum = 0;
    int in_test = 0, group_type_ok = 0, group_ps_ok = 0, have_algorithm = 0, before = g_fail, k;
    const char *v;
    FILE *f;

    snprintf(file, sizeof file, "wycheproof_mlkem_%s_%stest.txt", p->tag, wf->part);
    f = fopen(file, "r");
    CHECK(f != NULL, "cannot open %s", file);
    if (f == NULL) return;
    memset(seen, 0, sizeof seen);
    while (fgets(line, sizeof line, f) != NULL) {
        size_t len = strlen(line);
        lineno++;
        if (len > 0 && line[len - 1] == '\n') line[--len] = '\0';
        else if (!feof(f)) { CHECK(0, "%s line %u: too long", file, lineno); break; }
        if (len == 0 || line[0] == '#') continue;
        if (strcmp(line, "end") == 0) {
            if (!in_test || !group_type_ok || !group_ps_ok || t.valid < 0 || t.flags < 0) {
                CHECK(0, "%s line %u: incomplete test or group", file, lineno);
                break;
            }
            k = wy_run(p, wf->kind, &t, file);
            if (k < 0) { run++; valid += t.valid == 1; }
            else { na[k]++; na_sum++; }
            records++;
            in_test = 0;
        } else if ((v = wy_value(line, "tcId")) != NULL) {
            long id = wy_num(v);
            if (in_test || groups == 0 || id < 0 || id >= (long)sizeof seen || seen[id]) {
                CHECK(0, "%s line %u: unexpected, repeated or too large tcId", file, lineno);
                break;
            }
            wy_test_reset(&t);
            t.tcid = id;
            seen[id] = 1;
            in_test = 1;
        } else if (in_test) {
            int bad;
            if ((v = wy_value(line, "comment")) != NULL) bad = 0;
            else if ((v = wy_value(line, "flags")) != NULL) bad = t.flags >= 0 || (t.flags = wy_flags(v)) < 0;
            else if ((v = wy_value(line, "result")) != NULL)
                bad = t.valid >= 0 || (t.valid = strcmp(v, "valid") == 0 ? 1 : strcmp(v, "invalid") == 0 ? 0 : -1) < 0;
            else if ((v = wy_value(line, "seed")) != NULL) bad = wy_hex(&t.seed, v);
            else if ((v = wy_value(line, "ek")) != NULL) bad = wy_hex(&t.ek, v);
            else if ((v = wy_value(line, "dk")) != NULL) bad = wy_hex(&t.dk, v);
            else if ((v = wy_value(line, "m")) != NULL) bad = wy_hex(&t.m, v);
            else if ((v = wy_value(line, "c")) != NULL) bad = wy_hex(&t.c, v);
            else if ((v = wy_value(line, "K")) != NULL) bad = wy_hex(&t.K, v);
            else bad = 1;
            if (bad) { CHECK(0, "%s line %u: malformed or unknown test field", file, lineno); break; }
        } else if ((v = wy_value(line, "group")) != NULL) {
            if (wy_num(v) != (long)groups + 1) { CHECK(0, "%s line %u: group number", file, lineno); break; }
            groups++;
            group_type_ok = group_ps_ok = 0;
        } else if (groups > 0) {
            if ((v = wy_value(line, "type")) != NULL) group_type_ok = strcmp(v, wf->type) == 0;
            else if ((v = wy_value(line, "parameterSet")) != NULL) group_ps_ok = strcmp(v, p->name) == 0;
            else if ((v = wy_value(line, "tests")) != NULL && wy_num(v) > 0) tests_declared += (unsigned)wy_num(v);
            else if (wy_value(line, "source") == NULL) { CHECK(0, "%s line %u: unknown group field", file, lineno); break; }
        } else if ((v = wy_value(line, "algorithm")) != NULL) {
            have_algorithm = strcmp(v, "ML-KEM") == 0;
        } else if ((v = wy_value(line, "numberOfTests")) != NULL && wy_num(v) > 0) {
            number_of_tests = (unsigned)wy_num(v);
        } else if ((v = wy_value(line, "groups")) != NULL && wy_num(v) > 0) {
            groups_declared = (unsigned)wy_num(v);
        } else if (wy_value(line, "schema") == NULL && wy_value(line, "note") == NULL) {
            CHECK(0, "%s line %u: unknown line", file, lineno);
            break;
        }
    }
    CHECK(!ferror(f) && feof(f), "%s: not read to the end", file);
    fclose(f);
    CHECK(!in_test, "%s: the last test has no 'end'", file);
    CHECK(have_algorithm && groups == groups_declared && records == tests_declared,
          "%s: header, group count or test count per group", file);
    /* the accounting: run + not applicable = tests in the file = the number expected here */
    CHECK(records == number_of_tests && run + na_sum == number_of_tests && number_of_tests == wf->total[pi],
          "%s: %u tests in the file, %u run + %u not applicable, numberOfTests %u, expected %u", file, records, run,
          na_sum, number_of_tests, wf->total[pi]);
    for (k = 0; k < NA_N; k++)
        CHECK(na[k] == wf->na[k], "%s: %u tests not applicable (%s), expected %u", file, na[k], na_text[k], wf->na[k]);
    printf("Wycheproof %s: %u tests, %u run (%u valid, %u invalid), %u not applicable", file, records, run, valid,
           run - valid, na_sum);
    {
        int first = 1;
        for (k = 0; k < NA_N; k++)
            if (na[k] > 0) {
                printf("%s%u %s", first ? " (" : ", ", na[k], na_text[k]);
                first = 0;
            }
        printf("%s: %s\n", first ? "" : ")", g_fail == before ? "ok" : "FAIL");
    }
    *run_total += run;
    *na_total += na_sum;
}

static void wycheproof(void) {
    unsigned run = 0, na = 0;
    size_t i, j;
    for (i = 0; i < NSETS; i++)
        for (j = 0; j < sizeof wy_files / sizeof wy_files[0]; j++) wycheproof_file(&sets[i], i, &wy_files[j], &run, &na);
    printf("Wycheproof: %u tests run, %u not applicable to the C API, %u in the 12 files\n", run, na, run + na);
    CHECK(run == 1533 && na == 192, "expected 1533 tests run and 192 not applicable, got %u and %u", run, na);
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
    wycheproof();
    if (g_fail) {
        printf("mlkem: %d FAILURES\n", g_fail);
        return 1;
    }
    printf("mlkem: all tests passed\n");
    return 0;
}
