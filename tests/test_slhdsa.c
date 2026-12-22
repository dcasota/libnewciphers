/* libnewciphers - SLH-DSA (FIPS 205) tests:
 *   1. round trips for all 12 parameter sets (pure / context / deterministic / pre-hash /
 *      internal), tampered message, signature, length and context must fail; argument checks;
 *      RNG failure propagation. For the six "s" sets (slow signing) the random round trip of
 *      the context / deterministic / pre-hash / internal interfaces is left out to keep the
 *      run time down: those interfaces are instead checked bit-exactly for every "s" set by
 *      the ACVP sigGen vectors below (hedged and deterministic).
 *   2. NIST ACVP vectors (ACVP-Server v1.1.0.44, trimmed, the .txt files in tests/kat/slhdsa):
 *      keyGen (all 12 sets), sigGen (deterministic + hedged; pure, pre-hash and internal interface;
 *      all 12 sets; slhdsa_siggen_ext.txt adds all 12 pre-hash functions and every interface for
 *      the 192s / 256s sets), sigVer (valid and negative cases, all 12 sets).
 * Vector files are opened by fixed basename from the working directory that CTest sets to
 * tests/kat/slhdsa; no path is taken from the command line. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "nc_slhdsa.h"

/* Library-internal SHA-256 of slhdsa-c (namespaced; not part of the public API). Used only to
 * compare produced signatures with the SHA-256 digests stored in slhdsa_siggen.txt. */
void nc_slhdsa_sha2_256(uint8_t *md, const void *m, size_t m_sz);

typedef int (*kp_fn)(uint8_t *, uint8_t *);
typedef int (*kpi_fn)(uint8_t *, uint8_t *, const uint8_t *, const uint8_t *, const uint8_t *);
typedef int (*sg_fn)(uint8_t *, size_t *, const uint8_t *, size_t, const uint8_t *);
typedef int (*vf_fn)(const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *);
typedef int (*sgc_fn)(uint8_t *, size_t *, const uint8_t *, size_t, const uint8_t *, size_t,
                      const uint8_t *);
typedef int (*vfc_fn)(const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *, size_t,
                      const uint8_t *);
typedef int (*sgh_fn)(uint8_t *, size_t *, const uint8_t *, size_t, const uint8_t *, size_t,
                      nc_slhdsa_prehash, const uint8_t *);
typedef int (*vfh_fn)(const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *, size_t,
                      nc_slhdsa_prehash, const uint8_t *);
typedef int (*sgi_fn)(uint8_t *, size_t *, const uint8_t *, size_t, const uint8_t *,
                      const uint8_t *);

typedef struct {
    const char *name;   /* FIPS 205 / ACVP name */
    int small;          /* 's' (slow signing) set */
    size_t n, pklen, sklen, siglen;
    kp_fn keypair;
    kpi_fn keypair_internal;
    sg_fn sign;
    vf_fn verify;
    sgc_fn sign_ctx, sign_ctx_det;
    vfc_fn verify_ctx;
    sgh_fn hash_sign, hash_sign_det;
    vfh_fn hash_verify;
    sgi_fn sign_internal;
    vf_fn verify_internal;
} ps_t;

#define PS(nm, s, ps, PS_)                                                                          \
    { nm, s, NC_SLHDSA_##PS_##_N, NC_SLHDSA_##PS_##_PUBLICKEYBYTES,                                 \
      NC_SLHDSA_##PS_##_SECRETKEYBYTES, NC_SLHDSA_##PS_##_BYTES, nc_slhdsa_##ps##_keypair,          \
      nc_slhdsa_##ps##_keypair_internal, nc_slhdsa_##ps##_sign, nc_slhdsa_##ps##_verify,            \
      nc_slhdsa_##ps##_sign_ctx, nc_slhdsa_##ps##_sign_ctx_deterministic,                           \
      nc_slhdsa_##ps##_verify_ctx, nc_slhdsa_##ps##_hash_sign,                                      \
      nc_slhdsa_##ps##_hash_sign_deterministic, nc_slhdsa_##ps##_hash_verify,                       \
      nc_slhdsa_##ps##_sign_internal, nc_slhdsa_##ps##_verify_internal }

static const ps_t sets[] = {
    PS("SLH-DSA-SHA2-128s", 1, sha2_128s, SHA2_128S),
    PS("SLH-DSA-SHA2-128f", 0, sha2_128f, SHA2_128F),
    PS("SLH-DSA-SHA2-192s", 1, sha2_192s, SHA2_192S),
    PS("SLH-DSA-SHA2-192f", 0, sha2_192f, SHA2_192F),
    PS("SLH-DSA-SHA2-256s", 1, sha2_256s, SHA2_256S),
    PS("SLH-DSA-SHA2-256f", 0, sha2_256f, SHA2_256F),
    PS("SLH-DSA-SHAKE-128s", 1, shake_128s, SHAKE_128S),
    PS("SLH-DSA-SHAKE-128f", 0, shake_128f, SHAKE_128F),
    PS("SLH-DSA-SHAKE-192s", 1, shake_192s, SHAKE_192S),
    PS("SLH-DSA-SHAKE-192f", 0, shake_192f, SHAKE_192F),
    PS("SLH-DSA-SHAKE-256s", 1, shake_256s, SHAKE_256S),
    PS("SLH-DSA-SHAKE-256f", 0, shake_256f, SHAKE_256F),
};
#define NSETS (sizeof sets / sizeof sets[0])
#define MAX_SIG ((size_t)NC_SLHDSA_SHA2_256F_BYTES)

/* ---------------------------------------------------------------- RNG hooks */
static uint8_t fixed_rnd[32];
static size_t fixed_rnd_len;
/* returns the ACVP additionalRandomness; any other request size is an error */
static int fixed_rng(uint8_t *buf, size_t n) {
    if (n != fixed_rnd_len || n > sizeof fixed_rnd) return NC_ERR;
    memcpy(buf, fixed_rnd, n);
    return NC_OK;
}
static int failing_rng(uint8_t *buf, size_t n) {
    memset(buf, 0xA5, n);
    return NC_ERR;
}

static int all_zero(const uint8_t *p, size_t n) {
    uint8_t acc = 0;
    for (size_t i = 0; i < n; i++) acc |= p[i];
    return acc == 0;
}

/* ---------------------------------------------------------------- round trips */
static int roundtrip(const ps_t *p) {
    uint8_t pk[64], sk[128], msg[100], ctx[256];
    uint8_t *sig = malloc(p->siglen), *sig2 = malloc(p->siglen);
    size_t siglen = 0, mlen = sizeof msg;
    int fails = 0;

    if (!sig || !sig2) {
        free(sig); free(sig2);
        printf("%s round-trip: out of memory\n", p->name);
        return 1;
    }
    nc_randombytes(msg, sizeof msg);
    nc_randombytes(ctx, sizeof ctx);

    if (p->keypair(pk, sk) != 0) fails++;
    if (memcmp(pk, sk + 2 * p->n, 2 * p->n) != 0) fails++;   /* sk = .. || PK.seed || PK.root */

    /* pure, empty context (hedged) */
    if (p->sign(sig, &siglen, msg, mlen, sk) != 0 || siglen != p->siglen) fails++;
    if (p->verify(sig, siglen, msg, mlen, pk) != 0) fails++;
    if (p->verify_ctx(sig, siglen, msg, mlen, NULL, 0, pk) != 0) fails++;   /* same thing */
    msg[3] ^= 1;
    if (p->verify(sig, siglen, msg, mlen, pk) == 0) fails++;
    msg[3] ^= 1;
    sig[siglen / 2] ^= 0x10;
    if (p->verify(sig, siglen, msg, mlen, pk) == 0) fails++;
    sig[siglen / 2] ^= 0x10;
    sig[0] ^= 0x01;                                               /* randomizer R */
    if (p->verify(sig, siglen, msg, mlen, pk) == 0) fails++;
    sig[0] ^= 0x01;
    if (p->verify(sig, siglen - 1, msg, mlen, pk) == 0) fails++;
    pk[p->pklen - 1] ^= 0x80;                                     /* PK.root */
    if (p->verify(sig, siglen, msg, mlen, pk) == 0) fails++;
    pk[p->pklen - 1] ^= 0x80;
    if (p->verify_internal(sig, siglen, msg, mlen, pk) == 0) fails++;   /* domain separation */

    /* empty message */
    if (p->sign(sig, &siglen, NULL, 0, sk) != 0 || p->verify(sig, siglen, NULL, 0, pk) != 0)
        fails++;

    if (!p->small) {
        /* context strings */
        if (p->sign_ctx(sig, &siglen, msg, mlen, ctx, 255, sk) != 0) fails++;
        if (p->verify_ctx(sig, siglen, msg, mlen, ctx, 255, pk) != 0) fails++;
        if (p->verify_ctx(sig, siglen, msg, mlen, ctx, 254, pk) == 0) fails++;
        if (p->verify(sig, siglen, msg, mlen, pk) == 0) fails++;
        ctx[7] ^= 2;
        if (p->verify_ctx(sig, siglen, msg, mlen, ctx, 255, pk) == 0) fails++;
        ctx[7] ^= 2;
        /* deterministic: reproducible; hedged: differs */
        if (p->sign_ctx_det(sig, &siglen, msg, mlen, ctx, 10, sk) != 0) fails++;
        if (p->sign_ctx_det(sig2, &siglen, msg, mlen, ctx, 10, sk) != 0) fails++;
        if (memcmp(sig, sig2, p->siglen) != 0) fails++;
        if (p->verify_ctx(sig, siglen, msg, mlen, ctx, 10, pk) != 0) fails++;
        if (p->sign_ctx(sig2, &siglen, msg, mlen, ctx, 10, sk) != 0) fails++;
        if (memcmp(sig, sig2, p->siglen) == 0) fails++;
        if (p->verify_ctx(sig2, siglen, msg, mlen, ctx, 10, pk) != 0) fails++;
        /* pre-hash */
        if (p->hash_sign(sig, &siglen, msg, mlen, ctx, 5, NC_SLHDSA_PH_SHA2_512, sk) != 0) fails++;
        if (p->hash_verify(sig, siglen, msg, mlen, ctx, 5, NC_SLHDSA_PH_SHA2_512, pk) != 0) fails++;
        if (p->hash_verify(sig, siglen, msg, mlen, ctx, 5, NC_SLHDSA_PH_SHA3_512, pk) == 0) fails++;
        if (p->verify_ctx(sig, siglen, msg, mlen, ctx, 5, pk) == 0) fails++;
        if (p->hash_sign_det(sig, &siglen, msg, mlen, NULL, 0, NC_SLHDSA_PH_SHAKE_128, sk) != 0 ||
            p->hash_verify(sig, siglen, msg, mlen, NULL, 0, NC_SLHDSA_PH_SHAKE_128, pk) != 0)
            fails++;
        /* internal interface, explicit and deterministic randomness */
        if (p->sign_internal(sig, &siglen, msg, mlen, sk, ctx) != 0 ||
            p->verify_internal(sig, siglen, msg, mlen, pk) != 0 ||
            p->verify(sig, siglen, msg, mlen, pk) == 0)
            fails++;
    }

    /* argument checks: oversized context, bad pre-hash id, NULL with length */
    if (p->sign_ctx(sig, &siglen, msg, mlen, ctx, 256, sk) == 0 || siglen != 0) fails++;
    if (p->verify_ctx(sig, p->siglen, msg, mlen, ctx, 256, pk) == 0) fails++;
    if (p->hash_sign(sig, &siglen, msg, mlen, NULL, 0, (nc_slhdsa_prehash)0, sk) == 0) fails++;
    if (p->hash_sign(sig, &siglen, msg, mlen, NULL, 0, (nc_slhdsa_prehash)99, sk) == 0) fails++;
    if (p->sign_ctx(sig, &siglen, NULL, 5, NULL, 0, sk) == 0) fails++;
    if (p->sign_ctx(sig, &siglen, msg, mlen, NULL, 5, sk) == 0) fails++;
    if (p->verify(NULL, p->siglen, msg, mlen, pk) == 0) fails++;

    /* RNG failure is propagated by every function that draws randomness; outputs are wiped.
     * (The failing hook fills the buffer with 0xA5 before reporting the error, so a function
     * that ignored the return value would produce a non-zero output.) The deterministic
     * functions do not use the RNG. */
    nc_randombytes_set_hook(failing_rng);
    memset(sig, 0xAA, p->siglen); siglen = 1;
    if (p->sign(sig, &siglen, msg, mlen, sk) == 0 || siglen != 0 || !all_zero(sig, p->siglen))
        fails++;
    memset(sig, 0xAA, p->siglen); siglen = 1;
    if (p->sign_ctx(sig, &siglen, msg, mlen, ctx, 3, sk) == 0 || siglen != 0 ||
        !all_zero(sig, p->siglen))
        fails++;
    memset(sig, 0xAA, p->siglen); siglen = 1;
    if (p->hash_sign(sig, &siglen, msg, mlen, ctx, 3, NC_SLHDSA_PH_SHA2_256, sk) == 0 ||
        siglen != 0 || !all_zero(sig, p->siglen))
        fails++;
    {
        uint8_t pk2[64], sk2[128];
        memset(pk2, 0xAA, sizeof pk2); memset(sk2, 0xAA, sizeof sk2);
        if (p->keypair(pk2, sk2) == 0 || !all_zero(sk2, p->sklen) || !all_zero(pk2, p->pklen))
            fails++;
    }
    if (p->small == 0) {   /* one more signature: keep it to the fast sets */
        if (p->sign_ctx_det(sig, &siglen, msg, mlen, ctx, 3, sk) != 0 ||
            p->verify_ctx(sig, siglen, msg, mlen, ctx, 3, pk) != 0)
            fails++;
    }
    nc_randombytes_set_hook(NULL);

    free(sig); free(sig2);
    printf("%s round-trip: %s\n", p->name, fails ? "FAIL" : "ok");
    return fails;
}

/* ---------------------------------------------------------------- vector file parsing */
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
    const char *key;
    size_t cap;      /* byte capacity (hex) or char capacity incl. NUL (text) */
    int is_hex;
    uint8_t *buf;
    size_t len;      /* decoded bytes (hex) or chars (text) */
    int present;
} field_t;

enum { F_TC, F_PS, F_IF, F_PH, F_DET, F_PASS, F_SIGLEN, F_SKSEED, F_SKPRF, F_PKSEED, F_SK, F_PK,
       F_ADDRND, F_MSG, F_CTX, F_SIG, F_SIGSHA, F_COUNT };

#define LINECAP ((size_t)1 << 18)

static field_t fields[F_COUNT] = {
    {"tc", 16, 0, NULL, 0, 0},       {"ps", 32, 0, NULL, 0, 0},      {"if", 16, 0, NULL, 0, 0},
    {"ph", 16, 0, NULL, 0, 0},       {"det", 4, 0, NULL, 0, 0},      {"pass", 4, 0, NULL, 0, 0},
    {"siglen", 16, 0, NULL, 0, 0},   {"skseed", 32, 1, NULL, 0, 0},  {"skprf", 32, 1, NULL, 0, 0},
    {"pkseed", 32, 1, NULL, 0, 0},   {"sk", 128, 1, NULL, 0, 0},     {"pk", 64, 1, NULL, 0, 0},
    {"addrnd", 32, 1, NULL, 0, 0},   {"msg", 65536, 1, NULL, 0, 0},  {"ctx", 255, 1, NULL, 0, 0},
    {"sig", 65536, 1, NULL, 0, 0},   {"sigsha256", 32, 1, NULL, 0, 0},
};

static int fields_alloc(void) {
    for (size_t i = 0; i < F_COUNT; i++) {
        fields[i].buf = malloc(fields[i].cap);
        if (!fields[i].buf) return -1;
    }
    return 0;
}
static void fields_free(void) {
    for (size_t i = 0; i < F_COUNT; i++) { free(fields[i].buf); fields[i].buf = NULL; }
}
static void fields_reset(void) {
    for (size_t i = 0; i < F_COUNT; i++) { fields[i].len = 0; fields[i].present = 0; }
}

/* Decode the hex string s (exactly slen chars) into f; every length is checked against the
 * capacity before any byte is written. */
static int set_hex(field_t *f, const char *s, size_t slen) {
    size_t nbytes, i;
    if (slen % 2 != 0) return -1;
    nbytes = slen / 2;
    if (nbytes > f->cap) return -1;
    for (i = 0; i < nbytes; i++) {
        int hi = hex_tab[(unsigned char)s[2 * i]], lo = hex_tab[(unsigned char)s[2 * i + 1]];
        if (hi < 0 || lo < 0) return -1;
        f->buf[i] = (uint8_t)((hi << 4) | lo);
    }
    f->len = nbytes;
    return 0;
}
static int set_text(field_t *f, const char *s, size_t slen) {
    if (slen + 1 > f->cap) return -1;
    memcpy(f->buf, s, slen);
    f->buf[slen] = 0;
    f->len = slen;
    return 0;
}

/* Reads one record ("key = value" lines terminated by "end"). Returns 1 on a record, 0 at EOF,
 * -1 on a malformed line. */
static int read_record(FILE *f, char *line) {
    int any = 0;
    fields_reset();
    while (fgets(line, (int)LINECAP, f) != NULL) {
        size_t len = strlen(line), klen, i;
        const char *eq;
        if (len == 0 || line[len - 1] != '\n') return -1;   /* over-long line */
        line[--len] = 0;
        if (len > 0 && line[len - 1] == '\r') line[--len] = 0;
        if (len == 0 || line[0] == '#') continue;
        if (!strcmp(line, "end")) { if (any) return 1; return -1; }
        eq = strstr(line, " = ");
        if (eq == NULL) {
            /* "key =" with an empty value */
            if (len >= 2 && line[len - 1] == '=' && line[len - 2] == ' ') eq = &line[len - 2];
            else return -1;
        }
        klen = (size_t)(eq - line);
        for (i = 0; i < F_COUNT; i++)
            if (strlen(fields[i].key) == klen && !strncmp(line, fields[i].key, klen)) break;
        if (i == F_COUNT || fields[i].present) return -1;
        {
            const char *val = (eq[2] == ' ') ? eq + 3 : eq + 2;
            size_t vlen = len - (size_t)(val - line);
            if ((fields[i].is_hex ? set_hex(&fields[i], val, vlen)
                                  : set_text(&fields[i], val, vlen)) != 0)
                return -1;
        }
        fields[i].present = 1;
        any = 1;
    }
    return any ? -1 : 0;
}

static const char *txt(int id) { return fields[id].present ? (const char *)fields[id].buf : ""; }
static int has(int id, size_t len) { return fields[id].present && fields[id].len == len; }

static const ps_t *find_ps(const char *name) {
    for (size_t i = 0; i < NSETS; i++)
        if (!strcmp(sets[i].name, name)) return &sets[i];
    return NULL;
}

static int find_ph(const char *s, nc_slhdsa_prehash *ph) {
    static const struct { const char *name; nc_slhdsa_prehash id; } t[] = {
        {"SHA2-224", NC_SLHDSA_PH_SHA2_224},   {"SHA2-256", NC_SLHDSA_PH_SHA2_256},
        {"SHA2-384", NC_SLHDSA_PH_SHA2_384},   {"SHA2-512", NC_SLHDSA_PH_SHA2_512},
        {"SHA2-512/224", NC_SLHDSA_PH_SHA2_512_224}, {"SHA2-512/256", NC_SLHDSA_PH_SHA2_512_256},
        {"SHA3-224", NC_SLHDSA_PH_SHA3_224},   {"SHA3-256", NC_SLHDSA_PH_SHA3_256},
        {"SHA3-384", NC_SLHDSA_PH_SHA3_384},   {"SHA3-512", NC_SLHDSA_PH_SHA3_512},
        {"SHAKE-128", NC_SLHDSA_PH_SHAKE_128}, {"SHAKE-256", NC_SLHDSA_PH_SHAKE_256},
    };
    for (size_t i = 0; i < sizeof t / sizeof t[0]; i++)
        if (!strcmp(t[i].name, s)) { *ph = t[i].id; return 0; }
    return -1;
}

/* ---------------------------------------------------------------- ACVP runners */
typedef int (*rec_fn)(int *done, int *perset);

static int kat_keygen_rec(int *done, int *perset) {
    uint8_t pk[64], sk[128];
    const ps_t *p = find_ps(txt(F_PS));
    if (p == NULL || !has(F_SKSEED, p->n) || !has(F_SKPRF, p->n) || !has(F_PKSEED, p->n) ||
        !has(F_SK, p->sklen) || !has(F_PK, p->pklen))
        return 1;
    if (p->keypair_internal(pk, sk, fields[F_SKSEED].buf, fields[F_SKPRF].buf,
                            fields[F_PKSEED].buf) != 0 ||
        memcmp(pk, fields[F_PK].buf, p->pklen) != 0 || memcmp(sk, fields[F_SK].buf, p->sklen) != 0) {
        printf("  keyGen tc %s (%s) mismatch\n", txt(F_TC), p->name);
        return 1;
    }
    (*done)++;
    perset[p - sets]++;
    return 0;
}

static unsigned ph_seen;            /* bit (id - 1): pre-hash function had a sigGen vector */
static unsigned mode_seen[NSETS];   /* bit 2*interface + det, per parameter set */

static int kat_siggen_rec(int *done, int *perset) {
    static uint8_t sig[MAX_SIG];
    uint8_t md[32];
    size_t siglen = 0;
    nc_slhdsa_prehash ph = NC_SLHDSA_PH_SHA2_256;
    const ps_t *p = find_ps(txt(F_PS));
    const char *iface = txt(F_IF);
    int det, r, ifk;
    if (p == NULL || !has(F_SK, p->sklen) || !fields[F_MSG].present || !has(F_SIGSHA, 32) ||
        !fields[F_DET].present || !fields[F_SIGLEN].present)
        return 1;
    det = !strcmp(txt(F_DET), "1");
    if (!det && !has(F_ADDRND, p->n)) return 1;
    if (strtoul(txt(F_SIGLEN), NULL, 10) != p->siglen) return 1;
    ifk = !strcmp(iface, "pure") ? 0 : !strcmp(iface, "prehash") ? 1 : !strcmp(iface, "internal") ? 2 : -1;
    if (ifk < 0 || (ifk != 2 && !fields[F_CTX].present)) return 1;
    if (ifk == 1 && find_ph(txt(F_PH), &ph) != 0) return 1;

    if (!det) {   /* hedged external signing draws opt_rand from nc_randombytes */
        memcpy(fixed_rnd, fields[F_ADDRND].buf, p->n);
        fixed_rnd_len = p->n;
        nc_randombytes_set_hook(fixed_rng);
    }
    if (ifk == 0) {
        r = det ? p->sign_ctx_det(sig, &siglen, fields[F_MSG].buf, fields[F_MSG].len,
                                  fields[F_CTX].buf, fields[F_CTX].len, fields[F_SK].buf)
                : p->sign_ctx(sig, &siglen, fields[F_MSG].buf, fields[F_MSG].len,
                              fields[F_CTX].buf, fields[F_CTX].len, fields[F_SK].buf);
    } else if (ifk == 1) {
        r = det ? p->hash_sign_det(sig, &siglen, fields[F_MSG].buf, fields[F_MSG].len,
                                   fields[F_CTX].buf, fields[F_CTX].len, ph, fields[F_SK].buf)
                : p->hash_sign(sig, &siglen, fields[F_MSG].buf, fields[F_MSG].len,
                               fields[F_CTX].buf, fields[F_CTX].len, ph, fields[F_SK].buf);
    } else {
        r = p->sign_internal(sig, &siglen, fields[F_MSG].buf, fields[F_MSG].len, fields[F_SK].buf,
                             det ? NULL : fields[F_ADDRND].buf);
    }
    nc_randombytes_set_hook(NULL);
    if (r == 0 && siglen == p->siglen) nc_slhdsa_sha2_256(md, sig, siglen);
    if (r != 0 || siglen != p->siglen || memcmp(md, fields[F_SIGSHA].buf, 32) != 0) {
        printf("  sigGen tc %s (%s %s det=%d) mismatch\n", txt(F_TC), p->name, iface, det);
        return 1;
    }
    /* the produced signature must verify with the public key at the end of sk */
    {
        const uint8_t *pk = fields[F_SK].buf + 2 * p->n;
        int v = ifk == 0 ? p->verify_ctx(sig, siglen, fields[F_MSG].buf, fields[F_MSG].len,
                                         fields[F_CTX].buf, fields[F_CTX].len, pk)
              : ifk == 1 ? p->hash_verify(sig, siglen, fields[F_MSG].buf, fields[F_MSG].len,
                                          fields[F_CTX].buf, fields[F_CTX].len, ph, pk)
                         : p->verify_internal(sig, siglen, fields[F_MSG].buf, fields[F_MSG].len, pk);
        if (v != 0) { printf("  sigGen tc %s: own signature rejected\n", txt(F_TC)); return 1; }
    }
    (*done)++;
    perset[p - sets]++;
    mode_seen[p - sets] |= 1u << (2 * ifk + (det ? 1 : 0));
    if (ifk == 1) ph_seen |= 1u << ((unsigned)ph - 1);
    return 0;
}

static int kat_sigver_rec(int *done, int *perset) {
    nc_slhdsa_prehash ph = NC_SLHDSA_PH_SHA2_256;
    const ps_t *p = find_ps(txt(F_PS));
    const char *iface = txt(F_IF);
    int expect, r, ifk;
    if (p == NULL || !has(F_PK, p->pklen) || !fields[F_MSG].present || !fields[F_SIG].present ||
        !fields[F_PASS].present)
        return 1;
    expect = !strcmp(txt(F_PASS), "1");
    ifk = !strcmp(iface, "pure") ? 0 : !strcmp(iface, "prehash") ? 1 : !strcmp(iface, "internal") ? 2 : -1;
    if (ifk < 0 || (ifk != 2 && !fields[F_CTX].present)) return 1;
    if (ifk == 1 && find_ph(txt(F_PH), &ph) != 0) return 1;
    if (ifk == 0)
        r = p->verify_ctx(fields[F_SIG].buf, fields[F_SIG].len, fields[F_MSG].buf, fields[F_MSG].len,
                          fields[F_CTX].buf, fields[F_CTX].len, fields[F_PK].buf);
    else if (ifk == 1)
        r = p->hash_verify(fields[F_SIG].buf, fields[F_SIG].len, fields[F_MSG].buf,
                           fields[F_MSG].len, fields[F_CTX].buf, fields[F_CTX].len, ph,
                           fields[F_PK].buf);
    else
        r = p->verify_internal(fields[F_SIG].buf, fields[F_SIG].len, fields[F_MSG].buf,
                               fields[F_MSG].len, fields[F_PK].buf);
    if ((r == 0) != expect) {
        printf("  sigVer tc %s (%s %s) expected %s\n", txt(F_TC), p->name, iface,
               expect ? "accept" : "reject");
        return 1;
    }
    (*done)++;
    perset[p - sets]++;
    return 0;
}

/* need_all: every parameter set must occur in the file; expect: exact number of vectors */
static int run_file(const char *fname, const char *what, rec_fn fn, int need_all, int expect) {
    FILE *f = fopen(fname, "r");
    char *line = malloc(LINECAP);
    int perset[NSETS] = {0};
    int fails = 0, done = 0, r;
    if (!f || !line) {
        printf("%s: cannot open %s\n", what, fname);
        if (f) fclose(f);
        free(line);
        return 1;
    }
    while ((r = read_record(f, line)) == 1) fails += fn(&done, perset);
    if (r < 0) { printf("%s: malformed record in %s\n", what, fname); fails++; }
    fclose(f);
    free(line);
    for (size_t i = 0; need_all && i < NSETS; i++)
        if (perset[i] == 0) { printf("%s: no vector for %s\n", what, sets[i].name); fails++; }
    if (done != expect) { printf("%s: %d vectors passed, expected %d\n", what, done, expect); fails++; }
    printf("ACVP %s (%s, %d vectors%s): %s\n", what, fname, done, need_all ? ", all 12 sets" : "",
           fails ? "FAIL" : "ok");
    return fails;
}

int main(void) {
    int fails = 0;
    hex_tab_init();
    for (size_t i = 0; i < NSETS; i++) fails += roundtrip(&sets[i]);
    if (fields_alloc() != 0) { printf("out of memory\n"); fields_free(); return 1; }
    fails += run_file("slhdsa_keygen.txt", "keyGen", kat_keygen_rec, 1, 48);
    fails += run_file("slhdsa_siggen.txt", "sigGen", kat_siggen_rec, 1, 60);
    fails += run_file("slhdsa_siggen_ext.txt", "sigGen", kat_siggen_rec, 0, 46);
    fails += run_file("slhdsa_sigver.txt", "sigVer", kat_sigver_rec, 1, 38);
    fails += run_file("slhdsa_sigver_ext.txt", "sigVer", kat_sigver_rec, 0, 7);
    /* Bit-exact sigGen coverage: every pre-hash function, and for every parameter set at
     * least five of the six combinations {pure, pre-hash, internal} x {hedged, deterministic}
     * including pure deterministic, pure hedged and one vector of each other interface. */
    if (ph_seen != (1u << 12) - 1) { printf("sigGen: pre-hash coverage %03x\n", ph_seen); fails++; }
    for (size_t i = 0; i < NSETS; i++) {
        unsigned m = mode_seen[i];
        int n = 0;
        for (unsigned b = 0; b < 6; b++) n += (int)((m >> b) & 1);
        if (n < 5 || (m & 0x03) != 0x03 || (m & 0x0C) == 0 || (m & 0x30) == 0) {
            printf("sigGen: %s interface coverage %02x\n", sets[i].name, m);
            fails++;
        }
    }
    fields_free();
    printf(fails ? "FAILED\n" : "ALL OK\n");
    return fails ? 1 : 0;
}
