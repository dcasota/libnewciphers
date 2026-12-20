/* libnewciphers - ML-KEM (FIPS 203) tests
 *
 *   test_mlkem            everything below, on every build of the library this machine can run
 *   test_mlkem cpu-env    puts NC_CPU_DISABLE=avx2,asimd into its own environment before the first
 *                         call into the library: the variable must select the portable build,
 *                         and everything must pass there
 *   test_mlkem bench      running times of key generation, encapsulation and decapsulation on
 *                         both builds (no time limit is checked)
 *
 * The library contains up to two builds of mlkem-native (src/mlkem/nc_mlkem_internal.h): the
 * portable C code and, on x86_64 and AArch64, the native build with upstream's assembly. Parts 1 to
 * 3 run once per build: first as the automatic selection chooses, then with the CPU features
 * of the native build removed by the test mask (src/common/nc_cpu.h), which selects the portable
 * build. Part 5 compares the two builds with each other. The program prints which builds ran.
 *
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
 *  4. the selection: the test mask and NC_CPU_DISABLE select the portable build; on AArch64
 *     (Advanced SIMD is part of every supported system) the native build must be selected.
 *  5. differential test of the two builds: pseudo-random seeds, messages, ciphertexts and keys
 *     (valid, modified, invalid) through both, every output byte and return code compared.
 *  6. the machine code of every assembly kernel of the native build, as it is in this program,
 *     against the bytes upstream's HOL Light proofs are about (tests/kat/mlkem/
 *     hol_light_kernels.txt, written by src/mlkem/hol_light_kernels.py). The proofs cover those
 *     bytes; this shows that the assembler of this build produced them (upstream SOUNDNESS.md,
 *     "Reassembly risk").
 *  7. windows-x86_64 only: the Microsoft x64 calling convention. The x86_64 kernels follow the
 *     System V convention (they may change xmm6-xmm15, rsi, rdi); upstream declares them with
 *     __attribute__((sysv_abi)) so that the compiler saves those registers around each call.
 *     Every public function is called through tests/test_mlkem_winabi.S with known values in
 *     rbx, rbp, rsi, rdi, r12-r15 and xmm6-xmm15, on each build, and every one of them must
 *     come back unchanged; a deliberately non-conforming function shows that the check sees a
 *     violation.
 */
#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE 1 /* setenv(), clock_gettime() */
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#if defined(_WIN32)
#include <windows.h>
#elif defined(__APPLE__)
#include <sys/types.h>
#include <sys/sysctl.h>
#endif
#if (defined(__GNUC__) || defined(__clang__)) && defined(__x86_64__)
#include <cpuid.h>
#endif

#include "nc_mlkem.h"
#include "nc_cpu.h"            /* private (nc_common): CPU features and their test mask */
#include "nc_mlkem_internal.h" /* private: which builds the library has */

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
    unsigned counts[3][C_N];
    tok_t tok[MAXTOK];
    unsigned lineno = 0, total = 0;
    size_t i;
    int k;
    FILE *f = fopen("acvp_mlkem.txt", "r");
    memset(counts, 0, sizeof counts);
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

/* ======================= 6. the proved machine code ======================= */
#if defined(NC_MLKEM_NATIVE)
/* The kernels are assembly functions; only their addresses are used here (the declared type is
 * not theirs, so they are never called through these declarations). */
#define NC_KERNELS(X)                                                                            \
    X(ntt_avx2_asm) X(invntt_avx2_asm) X(nttunpack_avx2_asm) X(nttfrombytes_avx2_asm)            \
    X(ntttobytes_avx2_asm) X(reduce_avx2_asm) X(tomont_avx2_asm) X(rej_uniform_avx2_asm)         \
    X(poly_mulcache_compute_avx2_asm) X(polyvec_basemul_acc_montgomery_cached_k2_avx2_asm)       \
    X(polyvec_basemul_acc_montgomery_cached_k3_avx2_asm)                                         \
    X(polyvec_basemul_acc_montgomery_cached_k4_avx2_asm) X(poly_compress_d4_avx2_asm)            \
    X(poly_compress_d5_avx2_asm) X(poly_compress_d10_avx2_asm) X(poly_compress_d11_avx2_asm)     \
    X(poly_decompress_d4_avx2_asm) X(poly_decompress_d5_avx2_asm)                                \
    X(poly_decompress_d10_avx2_asm) X(poly_decompress_d11_avx2_asm) X(keccak_f1600_x4_avx2_asm)
#define NC_KERNELS_A64(X)                                                                        \
    X(ntt_aarch64_asm) X(intt_aarch64_asm) X(poly_reduce_aarch64_asm) X(poly_tomont_aarch64_asm) \
    X(poly_mulcache_compute_aarch64_asm) X(polyvec_basemul_acc_montgomery_cached_k2_aarch64_asm) \
    X(polyvec_basemul_acc_montgomery_cached_k3_aarch64_asm)                                      \
    X(polyvec_basemul_acc_montgomery_cached_k4_aarch64_asm) X(poly_tobytes_aarch64_asm)          \
    X(poly_frombytes_aarch64_asm) X(rej_uniform_aarch64_asm) X(poly_compress_d4_aarch64_asm)     \
    X(poly_compress_d5_aarch64_asm) X(poly_compress_d10_aarch64_asm)                             \
    X(poly_compress_d11_aarch64_asm) X(poly_decompress_d4_aarch64_asm)                           \
    X(poly_decompress_d5_aarch64_asm) X(poly_decompress_d10_aarch64_asm)                         \
    X(poly_decompress_d11_aarch64_asm) X(keccak_f1600_x1_scalar_aarch64_asm)                     \
    X(keccak_f1600_x4_v8a_scalar_hybrid_aarch64_asm)
#if defined(NC_MLKEM_NATIVE_X86_64)
#define KERNEL_ARCH "x86_64"
#define KERNEL_LIST NC_KERNELS
#else
#define KERNEL_ARCH "aarch64"
#define KERNEL_LIST NC_KERNELS_A64
#endif
#define KERNEL_DECL(n) extern void nc_mlkem_native_##n(void);
KERNEL_LIST(KERNEL_DECL)
#define KERNEL_ENTRY(n) {#n, nc_mlkem_native_##n},
static const struct {
    const char *name;
    void (*fn)(void);
} kernels[] = {KERNEL_LIST(KERNEL_ENTRY)};
#define NKERNELS (sizeof kernels / sizeof kernels[0])

/* 1 if the n bytes at code are exactly want; stops at the first difference, so it never reads
 * past a kernel that is shorter than expected by more than one byte. */
static int code_equal(const unsigned char *code, const uint8_t *want, size_t n) {
    size_t i;
    for (i = 0; i < n; i++)
        if (code[i] != want[i]) return 0;
    return 1;
}

static void proved_code(void) {
    static char line[12000];
    static uint8_t want[5000];
    static const uint8_t endbr64[4] = {0xf3, 0x0f, 0x1e, 0xfa};
    unsigned seen[NKERNELS], with_endbr = 0, same = 0, lines = 0;
    size_t i;
    FILE *f = fopen("hol_light_kernels.txt", "r");
    memset(seen, 0, sizeof seen);
    CHECK(f != NULL, "cannot open hol_light_kernels.txt");
    if (f == NULL) return;
    while (fgets(line, sizeof line, f) != NULL) {
        char name[96], arch[16];
        unsigned long len;
        int off = 0;
        tok_t hex;
        size_t l = strlen(line);
        if (l > 0 && line[l - 1] == '\n') line[--l] = '\0';
        else if (!feof(f)) { CHECK(0, "hol_light_kernels.txt: line too long"); break; }
        if (l > 0 && line[l - 1] == '\r') line[--l] = '\0';
        if (l == 0 || line[0] == '#') continue;
        if (sscanf(line, "%95s %15s %lu %n", name, arch, &len, &off) != 3 || off <= 0 || len < 8 ||
            len > sizeof want) {
            CHECK(0, "hol_light_kernels.txt: malformed line");
            continue;
        }
        if (strcmp(arch, KERNEL_ARCH) != 0) continue;
        lines++;
        hex.p = line + off;
        hex.len = l - (size_t)off;
        if (hex_decode(want, sizeof want, &hex, len) != 0) {
            CHECK(0, "hol_light_kernels.txt: %s: bad hex", name);
            continue;
        }
        for (i = 0; i < NKERNELS && strcmp(kernels[i].name, name) != 0; i++) { }
        if (i == NKERNELS) {
            CHECK(0, "hol_light_kernels.txt: %s is not a kernel of this build", name);
            continue;
        }
        seen[i]++;
        {
            const unsigned char *code = (const unsigned char *)(uintptr_t)kernels[i].fn;
            int ok;
#if defined(NC_MLKEM_NATIVE_X86_64)
            /* Built with CET (-fcf-protection): the code begins with ENDBR64 as in the proof;
             * otherwise it is the proof's code without those 4 bytes. */
            if (code_equal(code, endbr64, 4)) {
                ok = code_equal(code, want, len);
                with_endbr++;
            } else {
                ok = code_equal(code, want + 4, len - 4);
            }
#else
            (void)endbr64;
            ok = code_equal(code, want, len);
#endif
            CHECK(ok, "nc_mlkem_native_%s: the machine code in this program is NOT the proved code", name);
            if (ok) same++;
        }
    }
    fclose(f);
    for (i = 0; i < NKERNELS; i++) CHECK(seen[i] == 1, "hol_light_kernels.txt: %s listed %u times", kernels[i].name, seen[i]);
    printf("proved machine code (%s): %u of %u kernels identical to the bytes of the HOL Light proofs"
           " (%u with ENDBR64, %u without)\n", KERNEL_ARCH, same, (unsigned)NKERNELS, with_endbr, same - with_endbr);
    CHECK(lines == NKERNELS && same == NKERNELS, "proved machine code: %u lines, %u identical", lines, same);
}
#endif /* NC_MLKEM_NATIVE */

/* ======================= the two builds ======================= */

/* Parts 1, 2 and 3 on the build the dispatcher selects now. */
static void suite(const char *build) {
    size_t i;
    int before = g_fail;
    printf("==== %s build\n", build);
    for (i = 0; i < NSETS; i++) roundtrip(&sets[i], 10);
    acvp();
    wycheproof();
    printf("==== %s build: %s\n", build, g_fail == before ? "passed" : "FAILED");
}

/* Deterministic test data (xorshift64*); test code only, not a cryptographic generator. */
static uint64_t prng_state = 0x6a09e667f3bcc909ull;
static void prng(uint8_t *out, size_t n) {
    size_t i;
    for (i = 0; i < n; i++) {
        prng_state ^= prng_state >> 12;
        prng_state ^= prng_state << 25;
        prng_state ^= prng_state >> 27;
        out[i] = (uint8_t)((prng_state * 0x2545f4914f6cdd1dull) >> 56);
    }
}

/* One run's results, for the comparison of the two builds. `pad` puts every byte array at an odd
 * address: the API takes byte buffers of any alignment, and the kernels must not assume one. */
typedef struct {
    int rc[9];
    uint8_t pad;
    uint8_t pk[MAXPK], sk[MAXSK], ct[MAXCT], ss[5][SSB];
} dres_t;

/* The same inputs through the build the dispatcher selects now. */
static void diff_run(const ps_t *p, const uint8_t seed[64], const uint8_t m[32], const uint8_t *rnd_ct,
                     const uint8_t *rnd_pk, dres_t *r) {
    static uint8_t ct2[MAXCT], sk2[MAXSK];
    memset(r, 0, sizeof *r);
    r->rc[0] = p->keypair_derand(r->pk, r->sk, seed);
    r->rc[1] = p->encaps_derand(r->ct, r->ss[0], r->pk, m);
    r->rc[2] = p->decaps(r->ss[1], r->ct, r->sk);                  /* valid ciphertext */
    memcpy(ct2, r->ct, p->ctlen);
    ct2[(size_t)seed[0] * 7 % p->ctlen] ^= (uint8_t)(1u << (seed[1] & 7));
    r->rc[3] = p->decaps(r->ss[2], ct2, r->sk);                    /* modified: implicit rejection */
    r->rc[4] = p->decaps(r->ss[3], rnd_ct, r->sk);                 /* unrelated ciphertext */
    r->rc[5] = p->check_pk(rnd_pk);
    r->rc[6] = p->encaps_derand(ct2, r->ss[4], rnd_pk, m);
    if (r->rc[6] != 0) memset(r->ss[4], 0, SSB);                   /* not defined after a failure */
    memcpy(sk2, r->sk, p->sklen);
    sk2[p->sklen - 64 + (size_t)(seed[2] & 31)] ^= 1;              /* H(ek) inside dk */
    r->rc[7] = p->check_sk(sk2);
    r->rc[8] = p->check_sk(r->sk);
}

/* Part 5. Called with the native build selected; `need` are its CPU features. */
static void differential(uint32_t need) {
    static dres_t a, b;
    static uint8_t last_pk[MAXPK];
    uint8_t seed[64], m[32], rnd_ct[MAXCT], rnd_pk[MAXPK];
    size_t i;
    int it, before = g_fail, valid_pk = 0;
    const int iters = 50;
    for (i = 0; i < NSETS; i++) {
        const ps_t *p = &sets[i];
        for (it = 0; it < iters; it++) {
            uint32_t prev;
            prng(seed, sizeof seed);
            prng(m, sizeof m);
            prng(rnd_ct, p->ctlen);
            prng(rnd_pk, p->pklen);
            if (it % 5 == 1) memcpy(rnd_pk, last_pk, p->pklen); /* now and then the valid key of the last run */
            CHECK(nc_mlkem_internal_native_selected(), "differential: native build not selected");
            diff_run(p, seed, m, rnd_ct, rnd_pk, &a);
            prev = nc_cpu_internal_set_mask(need);
            CHECK(!nc_mlkem_internal_native_selected(), "differential: the mask did not select the portable build");
            diff_run(p, seed, m, rnd_ct, rnd_pk, &b);
            nc_cpu_internal_set_mask(prev);
            CHECK(memcmp(a.rc, b.rc, sizeof a.rc) == 0, "%s differential %d: return codes differ", p->name, it);
            CHECK(a.rc[0] == 0 && a.rc[1] == 0 && a.rc[2] == 0 && a.rc[3] == 0 && a.rc[4] == 0 &&
                      a.rc[7] == NC_MLKEM_ERR_INVALID_SK && a.rc[8] == 0,
                  "%s differential %d: unexpected return codes", p->name, it);
            CHECK(a.rc[5] == a.rc[6], "%s differential %d: check_pk and encaps disagree", p->name, it);
            if (a.rc[5] == 0) valid_pk++;
            CHECK(memcmp(a.pk, b.pk, p->pklen) == 0, "%s differential %d: ek differs", p->name, it);
            CHECK(memcmp(a.sk, b.sk, p->sklen) == 0, "%s differential %d: dk differs", p->name, it);
            CHECK(memcmp(a.ct, b.ct, p->ctlen) == 0, "%s differential %d: c differs", p->name, it);
            CHECK(memcmp(a.ss, b.ss, sizeof a.ss) == 0, "%s differential %d: a shared secret differs", p->name, it);
            CHECK(memcmp(a.ss[0], a.ss[1], SSB) == 0 && memcmp(a.ss[0], a.ss[2], SSB) != 0,
                  "%s differential %d: round trip or implicit rejection wrong", p->name, it);
            memcpy(last_pk, a.pk, p->pklen);
        }
    }
    printf("differential test: %d inputs per parameter set through both builds (%d with a valid other ek), "
           "outputs %s\n", iters, valid_pk, g_fail == before ? "identical" : "DIFFERENT");
}

/* ======================= 7. Microsoft x64 calling convention ======================= */
#if defined(_WIN32) && defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
#define NC_TEST_WINABI 1
struct nc_winabi_call {
    void *fn;
    uint64_t a[4];
    int ret;
};
uint64_t nc_test_winabi_call(struct nc_winabi_call *c); /* tests/test_mlkem_winabi.S */
int nc_test_winabi_clobber(void);

/* fn(a0, a1, a2, a3) through the helper; returns the mask of registers that were not preserved */
static uint64_t winabi(void *fn, const void *a0, const void *a1, const void *a2, const void *a3, int *ret) {
    struct nc_winabi_call c;
    uint64_t m;
    c.fn = fn;
    c.a[0] = (uint64_t)(uintptr_t)a0;
    c.a[1] = (uint64_t)(uintptr_t)a1;
    c.a[2] = (uint64_t)(uintptr_t)a2;
    c.a[3] = (uint64_t)(uintptr_t)a3;
    c.ret = -1000;
    m = nc_test_winabi_call(&c);
    *ret = c.ret;
    return m;
}
#define WFN(f) ((void *)(uintptr_t)(f))

/* Every public function of every parameter set on the build the dispatcher selects now. */
static void winabi_build(const char *build) {
    static uint8_t wpk[MAXPK], wsk[MAXSK], wct[MAXCT], wss[SSB], wss2[SSB], seed[64];
    size_t i;
    unsigned calls = 0;
    uint64_t bad = 0;
    int r;
    for (i = 0; i < NSETS; i++) {
        const ps_t *p = &sets[i];
        prng(seed, sizeof seed);
        bad |= winabi(WFN(p->keypair_derand), wpk, wsk, seed, NULL, &r);
        CHECK(r == 0, "winabi %s keypair_derand", p->name);
        bad |= winabi(WFN(p->encaps_derand), wct, wss, wpk, seed + 32, &r);
        CHECK(r == 0, "winabi %s encaps_derand", p->name);
        bad |= winabi(WFN(p->decaps), wss2, wct, wsk, NULL, &r);
        CHECK(r == 0 && memcmp(wss, wss2, SSB) == 0, "winabi %s decaps", p->name);
        wct[3] ^= 1;
        bad |= winabi(WFN(p->decaps), wss2, wct, wsk, NULL, &r);
        CHECK(r == 0 && memcmp(wss, wss2, SSB) != 0, "winabi %s decaps (modified)", p->name);
        bad |= winabi(WFN(p->check_pk), wpk, NULL, NULL, NULL, &r);
        CHECK(r == 0, "winabi %s check_pk", p->name);
        bad |= winabi(WFN(p->check_sk), wsk, NULL, NULL, NULL, &r);
        CHECK(r == 0, "winabi %s check_sk", p->name);
        bad |= winabi(WFN(p->keypair), wpk, wsk, NULL, NULL, &r);
        CHECK(r == 0, "winabi %s keypair", p->name);
        bad |= winabi(WFN(p->encaps), wct, wss, wpk, NULL, &r);
        CHECK(r == 0, "winabi %s encaps", p->name);
        calls += 8;
    }
    CHECK(bad == 0, "Microsoft x64 convention violated on the %s build: register mask 0x%llx", build,
          (unsigned long long)bad);
    printf("windows-x86_64 calling convention, %s build: %u calls, rbx rbp rsi rdi r12-r15 xmm6-xmm15 %s\n",
           build, calls, bad == 0 ? "preserved" : "NOT preserved");
}

static void winabi_test(uint32_t need, int selected) {
    int r;
    uint64_t m = winabi(WFN(nc_test_winabi_clobber), NULL, NULL, NULL, NULL, &r);
    const uint64_t expect = (1u << 2) | (1u << 3) | (1u << 4) | (1u << 8) | (1u << 17);
    CHECK(m == expect && r == 0, "winabi negative control: mask 0x%llx, expected 0x%llx", (unsigned long long)m,
          (unsigned long long)expect);
    printf("windows-x86_64 calling convention, negative control: violation %s (mask 0x%llx)\n",
           m == expect ? "detected" : "NOT detected", (unsigned long long)m);
    if (selected) {
        uint32_t prev;
        winabi_build(nc_mlkem_internal_native_name());
        prev = nc_cpu_internal_set_mask(need);
        winabi_build("portable");
        nc_cpu_internal_set_mask(prev);
    } else {
        winabi_build("portable");
    }
}
#endif /* windows-x86_64 */

/* ======================= running times ======================= */

static double now_s(void) {
#if defined(_WIN32)
    LARGE_INTEGER f, c;
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&c);
    return (double)c.QuadPart / (double)f.QuadPart;
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
#endif
}

/* What the processor calls itself, for the record (best effort, test code only). */
static void print_cpu_model(void) {
    char name[256] = "";
#if (defined(__GNUC__) || defined(__clang__)) && defined(__x86_64__)
    unsigned r[12], i;
    if (__get_cpuid_max(0x80000000u, NULL) >= 0x80000004u) {
        for (i = 0; i < 3; i++) __cpuid(0x80000002u + i, r[4 * i], r[4 * i + 1], r[4 * i + 2], r[4 * i + 3]);
        memcpy(name, r, 48);
        name[48] = '\0';
    }
#elif defined(__APPLE__)
    size_t n = sizeof name - 1;
    if (sysctlbyname("machdep.cpu.brand_string", name, &n, NULL, 0) != 0) name[0] = '\0';
#elif defined(__linux__)
    /* AArch64 Linux has no model name; implementer, variant, part and revision identify the core. */
    FILE *f = fopen("/proc/cpuinfo", "r");
    char line[256];
    size_t len = 0;
    if (f != NULL) {
        while (fgets(line, sizeof line, f) != NULL && len < sizeof name - 80) {
            if (!strncmp(line, "CPU implementer", 15) || !strncmp(line, "CPU part", 8) ||
                !strncmp(line, "CPU variant", 11) || !strncmp(line, "CPU revision", 12)) {
                char *nl = strchr(line, '\n');
                int w;
                if (nl != NULL) *nl = '\0';
                w = snprintf(name + len, sizeof name - len, "%s%s", len ? "; " : "", line);
                if (w > 0) len += (size_t)w;
            }
            if (!strncmp(line, "CPU revision", 12)) break; /* the first processor is enough */
        }
        fclose(f);
    }
#elif defined(_WIN32)
    DWORD n = GetEnvironmentVariableA("PROCESSOR_IDENTIFIER", name, (DWORD)sizeof name);
    if (n == 0 || n >= sizeof name) name[0] = '\0';
#endif
    printf("processor: %s\n", name[0] ? name : "(not known to this program)");
}

/* Seconds per call: the median of 15 batches of at least 10 ms each. */
#define BENCH_BATCHES 15
static int cmp_double(const void *x, const void *y) {
    double a = *(const double *)x, b = *(const double *)y;
    return (a > b) - (a < b);
}
enum { OP_KEYGEN, OP_ENCAPS, OP_DECAPS, OP_N };
static const char *const op_name[OP_N] = {"keygen", "encaps", "decaps"};
static int bench_call(const ps_t *p, int op, uint8_t *bpk, uint8_t *bsk, uint8_t *bct, uint8_t *bss,
                      const uint8_t *seed) {
    if (op == OP_KEYGEN) return p->keypair_derand(bpk, bsk, seed);
    if (op == OP_ENCAPS) return p->encaps_derand(bct, bss, bpk, seed);
    return p->decaps(bss, bct, bsk);
}
static double bench_op(const ps_t *p, int op) {
    static uint8_t bpk[MAXPK], bsk[MAXSK], bct[MAXCT], bss[SSB], seed[64];
    double t[BENCH_BATCHES], t0, dt;
    long n = 1, k;
    int b, rc = 0;
    prng(seed, sizeof seed);
    rc |= p->keypair_derand(bpk, bsk, seed);
    rc |= p->encaps_derand(bct, bss, bpk, seed + 32);
    for (;;) { /* calibration: n calls take at least 10 ms */
        t0 = now_s();
        for (k = 0; k < n; k++) rc |= bench_call(p, op, bpk, bsk, bct, bss, seed);
        dt = now_s() - t0;
        if (dt >= 0.01 || n >= (1L << 24)) break;
        n *= 2;
    }
    for (b = 0; b < BENCH_BATCHES; b++) {
        t0 = now_s();
        for (k = 0; k < n; k++) rc |= bench_call(p, op, bpk, bsk, bct, bss, seed);
        t[b] = (now_s() - t0) / (double)n;
    }
    CHECK(rc == 0, "%s %s failed in the benchmark", p->name, op_name[op]);
    qsort(t, BENCH_BATCHES, sizeof t[0], cmp_double);
    return t[BENCH_BATCHES / 2];
}

static void bench(int have_native, uint32_t need) {
    double us[2][NSETS][OP_N];
    size_t i;
    int op, path;
    print_cpu_model();
    printf("method: keypair_derand, encaps_derand, decaps; wall-clock time per call, median of %d batches "
           "of at least 10 ms each\n", BENCH_BATCHES);
    for (path = have_native ? 0 : 1; path < 2; path++) {
        uint32_t prev = path == 1 ? nc_cpu_internal_set_mask(need) : 0;
        CHECK(nc_mlkem_internal_native_selected() == (path == 0), "bench: wrong build selected");
        for (i = 0; i < NSETS; i++)
            for (op = 0; op < OP_N; op++) us[path][i][op] = bench_op(&sets[i], op) * 1e6;
        if (path == 1) nc_cpu_internal_set_mask(prev);
    }
    printf("%-12s %-7s %12s %12s %9s\n", "set", "op", "native us", "portable us", "speed-up");
    for (i = 0; i < NSETS; i++)
        for (op = 0; op < OP_N; op++) {
            if (have_native)
                printf("%-12s %-7s %12.2f %12.2f %8.2fx\n", sets[i].name, op_name[op], us[0][i][op], us[1][i][op],
                       us[1][i][op] / us[0][i][op]);
            else
                printf("%-12s %-7s %12s %12.2f %9s\n", sets[i].name, op_name[op], "-", us[1][i][op], "-");
        }
}

/* ======================= main ======================= */

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "";
    int cpu_env = !strcmp(mode, "cpu-env"), selected;
    uint32_t need;
    char cpu[256];
    if (cpu_env) { /* before the first call into the library: the variable is read once */
#if defined(_WIN32)
        CHECK(SetEnvironmentVariableA("NC_CPU_DISABLE", "avx2,asimd") != 0, "cannot set NC_CPU_DISABLE");
#else
        CHECK(setenv("NC_CPU_DISABLE", "avx2,asimd", 1) == 0, "cannot set NC_CPU_DISABLE");
#endif
    } else if (*mode != '\0' && strcmp(mode, "bench") != 0) {
        fprintf(stderr, "usage: test_mlkem [cpu-env | bench]\n");
        return 2;
    }
    hex_tab_init();
    need = nc_mlkem_internal_native_need();
    selected = nc_mlkem_internal_native_selected();
    nc_cpu_features(cpu, sizeof cpu);
    printf("cpu features in use: %s\n", cpu[0] ? cpu : "(none)");
    printf("native build: %s; %s\n", nc_mlkem_internal_native_name(),
           !nc_mlkem_internal_native_built() ? "not part of this library"
           : selected                         ? "selected (the CPU has every feature it needs)"
                                              : "NOT selected (a feature it needs is missing or switched off)");

    if (!strcmp(mode, "bench")) {
        bench(selected, need);
        return g_fail ? 1 : 0;
    }

    /* 4. the selection */
    CHECK(nc_mlkem_internal_native_built() == (need != 0), "native build and its features disagree");
    if (need != 0) {
        uint32_t prev = nc_cpu_internal_set_mask(need);
        CHECK(!nc_mlkem_internal_native_selected(), "the test mask did not select the portable build");
        nc_cpu_internal_set_mask(prev);
        CHECK(nc_mlkem_internal_native_selected() == selected, "the selection did not come back");
    }
    if (cpu_env && nc_cpu_internal_env_mode() == 1)
        CHECK(!selected, "NC_CPU_DISABLE=avx2,asimd did not select the portable build");
    if (!cpu_env && nc_mlkem_internal_native_built() && !strcmp(nc_mlkem_internal_native_name(), "AArch64 Neon") &&
        getenv("NC_CPU_DISABLE") == NULL)
        CHECK(selected, "AArch64: the native build is not selected although Advanced SIMD is mandatory");

#if defined(NC_MLKEM_NATIVE)
    /* 6. needs no particular CPU: only the bytes are read */
    proved_code();
#endif

#if defined(NC_TEST_WINABI)
    winabi_test(need, selected);
#endif

    /* 1. to 3. on every build this machine can run, 5. between them */
    if (selected) {
        uint32_t prev;
        suite(nc_mlkem_internal_native_name());
        prev = nc_cpu_internal_set_mask(need);
        suite("portable (native features masked)");
        nc_cpu_internal_set_mask(prev);
        differential(need);
    } else {
        suite(cpu_env ? "portable (NC_CPU_DISABLE)" : "portable");
        printf("native build: NOT TESTED in this run\n");
    }

    if (g_fail) {
        printf("mlkem: %d FAILURES\n", g_fail);
        return 1;
    }
    printf("mlkem: all tests passed\n");
    return 0;
}
