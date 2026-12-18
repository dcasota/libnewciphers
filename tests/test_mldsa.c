/* libnewciphers - ML-DSA (FIPS 204) tests:
 *   1. round trips (keypair / sign / verify, with and without context) + tamper rejection,
 *      context-length limit, RNG-failure propagation;
 *   2. NIST ACVP vectors (trimmed subset of ACVP-Server ML-DSA-keyGen/sigGen/sigVer-FIPS204,
 *      see tests/kat/mldsa/): keyGen from xi, sigGen deterministic + hedged for the internal
 *      (M') and external/pure (context) interfaces, sigVer including negative cases.
 * The vector files are opened by fixed basename from the working directory (CTest sets it to
 * tests/kat/mldsa); no path is taken from the command line. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "nc_mldsa.h"

typedef struct {
    const char *name, *id;
    size_t pklen, sklen, siglen;
    int (*keypair)(uint8_t *, uint8_t *);
    int (*sign)(uint8_t *, size_t *, const uint8_t *, size_t, const uint8_t *);
    int (*verify)(const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *);
    int (*sign_ctx)(uint8_t *, size_t *, const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *);
    int (*verify_ctx)(const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *);
    int (*keypair_internal)(uint8_t *, uint8_t *, const uint8_t *);
    int (*sign_internal)(uint8_t *, size_t *, const uint8_t *, size_t, const uint8_t *, const uint8_t *);
    int (*verify_internal)(const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *);
} ps_t;

#define PS(n) { "ML-DSA-" #n, #n, NC_MLDSA_##n##_PUBLICKEYBYTES, NC_MLDSA_##n##_SECRETKEYBYTES, \
    NC_MLDSA_##n##_BYTES, nc_mldsa_##n##_keypair, nc_mldsa_##n##_sign, nc_mldsa_##n##_verify,   \
    nc_mldsa_##n##_sign_ctx, nc_mldsa_##n##_verify_ctx, nc_mldsa_##n##_keypair_internal,        \
    nc_mldsa_##n##_sign_internal, nc_mldsa_##n##_verify_internal }
static const ps_t sets[] = { PS(44), PS(65), PS(87) };
#define NSETS (sizeof sets / sizeof sets[0])

/* largest sizes over all parameter sets */
#define MAX_PK NC_MLDSA_87_PUBLICKEYBYTES
#define MAX_SK NC_MLDSA_87_SECRETKEYBYTES
#define MAX_SIG NC_MLDSA_87_BYTES
#define MAX_MSG ((size_t)16384)                       /* ACVP messages are at most 8192 bytes */
#define MAX_MPRIME (2 + NC_MLDSA_CTX_MAXBYTES + MAX_MSG)

/* ---------- test RNG hooks ---------- */
static uint8_t fixed_rnd[NC_MLDSA_RNDBYTES];
static int fixed_rng(uint8_t *buf, size_t n) {       /* returns the vector's rnd exactly once per sign */
    if (n != sizeof fixed_rnd) return NC_ERR;
    memcpy(buf, fixed_rnd, sizeof fixed_rnd);
    return NC_OK;
}
static int failing_rng(uint8_t *buf, size_t n) {
    (void)buf; (void)n;
    return NC_ERR;
}

static int all_zero(const uint8_t *p, size_t n) {
    uint8_t acc = 0;
    for (size_t i = 0; i < n; i++) acc |= p[i];
    return acc == 0;
}

/* ---------- round trips ---------- */
static int roundtrip(const ps_t *p) {
    uint8_t *pk = malloc(p->pklen), *sk = malloc(p->sklen), *sig = malloc(p->siglen);
    uint8_t msg[64], ctx[NC_MLDSA_CTX_MAXBYTES + 1];
    int fails = 0;
    if (!pk || !sk || !sig) {
        free(pk); free(sk); free(sig);
        printf("%s round-trip: out of memory\n", p->name);
        return 1;
    }
    for (size_t i = 0; i < sizeof ctx; i++) ctx[i] = (uint8_t)(i * 7 + 1);
    for (int i = 0; i < 4; i++) {
        size_t siglen = 0, mlen = (size_t)(i * 21) % sizeof msg, ctxlen = (size_t)i * 85; /* 0..255 */
        if (nc_randombytes(msg, sizeof msg) != NC_OK) { fails++; continue; }
        if (p->keypair(pk, sk) != 0) { fails++; continue; }
        /* empty-context API */
        if (p->sign(sig, &siglen, msg, mlen, sk) != 0 || siglen != p->siglen) { fails++; continue; }
        if (p->verify(sig, siglen, msg, mlen, pk) != 0) fails++;
        if (p->verify_ctx(sig, siglen, msg, mlen, NULL, 0, pk) != 0) fails++;
        if (p->verify_ctx(sig, siglen, msg, mlen, ctx, 1, pk) == 0) fails++;      /* other ctx */
        if (mlen > 0) {
            msg[mlen - 1] ^= 1;
            if (p->verify(sig, siglen, msg, mlen, pk) == 0) fails++;
            msg[mlen - 1] ^= 1;
        }
        if (p->verify(sig, siglen, msg, mlen + 1, pk) == 0) fails++;              /* longer msg */
        sig[i * 97 % p->siglen] ^= 0x04;
        if (p->verify(sig, siglen, msg, mlen, pk) == 0) fails++;
        sig[i * 97 % p->siglen] ^= 0x04;
        sig[p->siglen - 1] ^= 0x80;                                                 /* hint area */
        if (p->verify(sig, siglen, msg, mlen, pk) == 0) fails++;
        sig[p->siglen - 1] ^= 0x80;
        if (p->verify(sig, siglen - 1, msg, mlen, pk) == 0) fails++;
        if (p->verify(sig, siglen + 1, msg, mlen, pk) == 0) fails++;
        pk[5] ^= 1;
        if (p->verify(sig, siglen, msg, mlen, pk) == 0) fails++;
        pk[5] ^= 1;
        /* context API */
        if (p->sign_ctx(sig, &siglen, msg, mlen, ctx, ctxlen, sk) != 0 || siglen != p->siglen) {
            fails++; continue;
        }
        if (p->verify_ctx(sig, siglen, msg, mlen, ctx, ctxlen, pk) != 0) fails++;
        if (ctxlen > 0) {
            if (p->verify(sig, siglen, msg, mlen, pk) == 0) fails++;                /* ctx dropped */
            ctx[0] ^= 1;
            if (p->verify_ctx(sig, siglen, msg, mlen, ctx, ctxlen, pk) == 0) fails++;
            ctx[0] ^= 1;
            if (p->verify_ctx(sig, siglen, msg, mlen, ctx, ctxlen - 1, pk) == 0) fails++;
        }
    }
    /* hedged signing: two signatures of the same message differ, both verify */
    {
        uint8_t *sig2 = malloc(p->siglen);
        size_t l1 = 0, l2 = 0;
        if (!sig2 || p->sign(sig, &l1, msg, 10, sk) != 0 || p->sign(sig2, &l2, msg, 10, sk) != 0 ||
            memcmp(sig, sig2, p->siglen) == 0 || p->verify(sig2, l2, msg, 10, pk) != 0)
            fails++;
        free(sig2);
    }
    /* context longer than 255 bytes: error, zeroized output, siglen 0 */
    {
        size_t siglen = 1;
        memset(sig, 0xAA, p->siglen);
        if (p->sign_ctx(sig, &siglen, msg, 8, ctx, sizeof ctx, sk) == 0 || siglen != 0 ||
            !all_zero(sig, p->siglen))
            fails++;
        if (p->sign(sig, &siglen, msg, 8, sk) != 0 ||
            p->verify_ctx(sig, siglen, msg, 8, ctx, sizeof ctx, pk) == 0)
            fails++;
    }
    /* RNG failure is propagated (and outputs are wiped) */
    {
        size_t siglen = 1;
        nc_randombytes_set_hook(failing_rng);
        memset(sig, 0xAA, p->siglen);
        if (p->sign(sig, &siglen, msg, 8, sk) == 0 || siglen != 0 || !all_zero(sig, p->siglen)) fails++;
        memset(pk, 0xAA, p->pklen); memset(sk, 0xAA, p->sklen);
        if (p->keypair(pk, sk) == 0 || !all_zero(pk, p->pklen) || !all_zero(sk, p->sklen)) fails++;
        nc_randombytes_set_hook(NULL);
    }
    free(pk); free(sk); free(sig);
    printf("%s round-trip/tamper/ctx/rng-failure: %s\n", p->name, fails ? "FAIL" : "ok");
    return fails;
}

/* ---------- ACVP vector files ---------- */
static signed char hex_tab[256];
static void hex_tab_init(void) {
    static const char lo[] = "0123456789abcdef", up[] = "0123456789ABCDEF";
    for (size_t i = 0; i < sizeof hex_tab; i++) hex_tab[i] = -1;
    for (size_t i = 0; i < 16; i++) {
        hex_tab[(unsigned char)lo[i]] = (signed char)i;
        hex_tab[(unsigned char)up[i]] = (signed char)i;
    }
}

/* Decode the hex string s (terminated by NUL / CR / LF) into out[0..cap). The string length is
 * validated (even, at most 2*cap, only hex digits) before anything is written.
 * Returns the decoded length, or (size_t)-1 on any error. */
static size_t unhex(uint8_t *out, size_t cap, const char *s) {
    size_t len = strcspn(s, "\r\n");
    if (len % 2 != 0 || len / 2 > cap) return (size_t)-1;
    for (size_t i = 0; i < len; i++)
        if (hex_tab[(unsigned char)s[i]] < 0) return (size_t)-1;
    for (size_t i = 0; i < len / 2; i++)
        out[i] = (uint8_t)(hex_tab[(unsigned char)s[2 * i]] << 4 | hex_tab[(unsigned char)s[2 * i + 1]]);
    return len / 2;
}

typedef struct {
    char ps[8], iface[16];
    unsigned long tcid;
    int det, pass, have_rnd, have_ctx;
    uint8_t seed[NC_MLDSA_SEEDBYTES], rnd[NC_MLDSA_RNDBYTES], ctx[NC_MLDSA_CTX_MAXBYTES];
    size_t seedlen, rndlen, ctxlen, msglen, pklen, sklen, siglen;
    uint8_t msg[MAX_MSG], pk[MAX_PK], sk[MAX_SK], sig[MAX_SIG];
} vec_t;

static void vec_reset(vec_t *v) {
    memset(v->ps, 0, sizeof v->ps); memset(v->iface, 0, sizeof v->iface);
    v->tcid = 0; v->det = -1; v->pass = -1; v->have_rnd = 0; v->have_ctx = 0;
    v->seedlen = v->rndlen = v->ctxlen = v->msglen = v->pklen = v->sklen = v->siglen = 0;
}

/* copy a short token value (bounded) */
static int copy_token(char *dst, size_t cap, const char *s) {
    size_t len = strcspn(s, "\r\n");
    if (len == 0 || len >= cap) return -1;
    memcpy(dst, s, len);
    dst[len] = '\0';
    return 0;
}

static int parse_ulong(const char *s, unsigned long max, unsigned long *out) {
    char *end = NULL;
    unsigned long v = strtoul(s, &end, 10);
    if (end == s || v > max) return -1;
    *out = v;
    return 0;
}

/* Parse one "key = value" line into v. Returns 0 on success, -1 on a malformed field. */
static int parse_field(vec_t *v, const char *line) {
    unsigned long u = 0;
    size_t r;
#define FIELD(k) (!strncmp(line, k " = ", sizeof(k " = ") - 1) ? (line + sizeof(k " = ") - 1) : NULL)
    const char *val;
    if ((val = FIELD("ps")) != NULL) return copy_token(v->ps, sizeof v->ps, val);
    if ((val = FIELD("iface")) != NULL) return copy_token(v->iface, sizeof v->iface, val);
    if ((val = FIELD("tcId")) != NULL) return parse_ulong(val, 1000000UL, &v->tcid);
    if ((val = FIELD("det")) != NULL) { if (parse_ulong(val, 1, &u)) return -1; v->det = (int)u; return 0; }
    if ((val = FIELD("pass")) != NULL) { if (parse_ulong(val, 1, &u)) return -1; v->pass = (int)u; return 0; }
    if ((val = FIELD("reason")) != NULL) return 0;
    if ((val = FIELD("seed")) != NULL) { r = unhex(v->seed, sizeof v->seed, val); v->seedlen = r; }
    else if ((val = FIELD("rnd")) != NULL) { r = unhex(v->rnd, sizeof v->rnd, val); v->rndlen = r; v->have_rnd = 1; }
    else if ((val = FIELD("ctx")) != NULL) { r = unhex(v->ctx, sizeof v->ctx, val); v->ctxlen = r; v->have_ctx = 1; }
    else if ((val = FIELD("msg")) != NULL) { r = unhex(v->msg, sizeof v->msg, val); v->msglen = r; }
    else if ((val = FIELD("pk")) != NULL) { r = unhex(v->pk, sizeof v->pk, val); v->pklen = r; }
    else if ((val = FIELD("sk")) != NULL) { r = unhex(v->sk, sizeof v->sk, val); v->sklen = r; }
    else if ((val = FIELD("sig")) != NULL) { r = unhex(v->sig, sizeof v->sig, val); v->siglen = r; }
    else return -1;
#undef FIELD
    return r == (size_t)-1 ? -1 : 0;
}

static const ps_t *find_ps(const char *id) {
    for (size_t i = 0; i < NSETS; i++)
        if (!strcmp(sets[i].id, id)) return &sets[i];
    return NULL;
}

/* M' = 0x00 || ctxlen || ctx || M (FIPS 204 Algorithm 2 line 10); lengths were validated by the
 * parser (ctxlen <= 255, msglen <= MAX_MSG), so the result fits MAX_MPRIME. */
static size_t format_mprime(uint8_t *out, const vec_t *v) {
    out[0] = 0;
    out[1] = (uint8_t)v->ctxlen;
    memcpy(out + 2, v->ctx, v->ctxlen);
    memcpy(out + 2 + v->ctxlen, v->msg, v->msglen);
    return 2 + v->ctxlen + v->msglen;
}

enum { OP_KEYGEN, OP_SIGGEN, OP_SIGVER };

/* returns 0 if the vector passes */
static int run_vector(int op, const vec_t *v, uint8_t *pk, uint8_t *sk, uint8_t *sig, uint8_t *mprime) {
    const ps_t *p = find_ps(v->ps);
    size_t siglen = 0, mplen;
    int ext, r;
    if (p == NULL) return 1;
    if (op == OP_KEYGEN) {
        if (v->seedlen != NC_MLDSA_SEEDBYTES || v->pklen != p->pklen || v->sklen != p->sklen) return 1;
        if (p->keypair_internal(pk, sk, v->seed) != 0) return 1;
        return memcmp(pk, v->pk, p->pklen) != 0 || memcmp(sk, v->sk, p->sklen) != 0;
    }
    ext = !strcmp(v->iface, "external");
    if (!ext && strcmp(v->iface, "internal") != 0) return 1;
    if (ext != v->have_ctx || v->pklen != p->pklen || v->siglen != p->siglen) return 1;
    if (op == OP_SIGVER) {
        if (v->pass < 0) return 1;
        r = ext ? p->verify_ctx(v->sig, v->siglen, v->msg, v->msglen, v->ctx, v->ctxlen, v->pk)
                : p->verify_internal(v->sig, v->siglen, v->msg, v->msglen, v->pk);
        return (r == 0) != (v->pass == 1);
    }
    /* sigGen: rnd = 0^32 for the deterministic variant (FIPS 204 Algorithm 2 line 7) */
    if (v->sklen != p->sklen || v->det < 0 || (v->det == 0) != v->have_rnd ||
        (v->have_rnd && v->rndlen != NC_MLDSA_RNDBYTES))
        return 1;
    if (v->det) memset(fixed_rnd, 0, sizeof fixed_rnd);
    else memcpy(fixed_rnd, v->rnd, sizeof fixed_rnd);
    if (ext) {
        /* public hedged API with the vector's rnd delivered through nc_randombytes() */
        nc_randombytes_set_hook(fixed_rng);
        r = p->sign_ctx(sig, &siglen, v->msg, v->msglen, v->ctx, v->ctxlen, v->sk);
        nc_randombytes_set_hook(NULL);
        if (r != 0 || siglen != p->siglen || memcmp(sig, v->sig, p->siglen) != 0) return 1;
        if (v->ctxlen == 0) {                         /* empty context: the plain API too */
            nc_randombytes_set_hook(fixed_rng);
            r = p->sign(sig, &siglen, v->msg, v->msglen, v->sk);
            nc_randombytes_set_hook(NULL);
            if (r != 0 || memcmp(sig, v->sig, p->siglen) != 0) return 1;
            if (p->verify(sig, siglen, v->msg, v->msglen, v->pk) != 0) return 1;
        }
        if (p->verify_ctx(sig, siglen, v->msg, v->msglen, v->ctx, v->ctxlen, v->pk) != 0) return 1;
        /* same result through the internal interface on M' */
        mplen = format_mprime(mprime, v);
        if (p->sign_internal(sig, &siglen, mprime, mplen, fixed_rnd, v->sk) != 0 ||
            memcmp(sig, v->sig, p->siglen) != 0 || p->verify_internal(sig, siglen, mprime, mplen, v->pk) != 0)
            return 1;
        return 0;
    }
    if (p->sign_internal(sig, &siglen, v->msg, v->msglen, fixed_rnd, v->sk) != 0 || siglen != p->siglen ||
        memcmp(sig, v->sig, p->siglen) != 0)
        return 1;
    return p->verify_internal(sig, siglen, v->msg, v->msglen, v->pk) != 0;
}

#define LINECAP ((size_t)1 << 16)

static int acvp_file(const char *fname, int op, int *nvec) {
    FILE *f = fopen(fname, "r");
    char *line = malloc(LINECAP);
    vec_t *v = malloc(sizeof *v);
    uint8_t *pk = malloc(MAX_PK), *sk = malloc(MAX_SK), *sig = malloc(MAX_SIG), *mprime = malloc(MAX_MPRIME);
    int fails = 0, n = 0, pos = 0, neg = 0;
    if (!f || !line || !v || !pk || !sk || !sig || !mprime) {
        printf("ACVP %s: cannot open / out of memory\n", fname);
        fails++;
        goto out;
    }
    vec_reset(v);
    while (fgets(line, (int)LINECAP, f) != NULL) {
        if (strchr(line, '\n') == NULL && !feof(f)) { fails++; printf("  %s: line too long\n", fname); break; }
        if (line[0] == '#' || line[0] == '\n' || line[0] == '\r') continue;
        if (!strncmp(line, "end", 3)) {
            if (run_vector(op, v, pk, sk, sig, mprime) != 0) {
                fails++;
                printf("  %s: ML-DSA-%s tcId %lu FAILED\n", fname, v->ps, v->tcid);
            }
            n++;
            if (op == OP_SIGVER) { if (v->pass == 1) pos++; else neg++; }
            vec_reset(v);
            continue;
        }
        if (parse_field(v, line) != 0) { fails++; printf("  %s: malformed field\n", fname); break; }
    }
out:
    if (f) fclose(f);
    free(line); free(v); free(pk); free(sk); free(sig); free(mprime);
    if (n == 0) fails++;
    if (op == OP_SIGVER)
        printf("ACVP %s: %d vectors (%d valid, %d invalid): %s\n", fname, n, pos, neg, fails ? "FAIL" : "ok");
    else
        printf("ACVP %s: %d vectors: %s\n", fname, n, fails ? "FAIL" : "ok");
    *nvec += n;
    return fails;
}

int main(void) {
    int fails = 0, nvec = 0;
    hex_tab_init();
    for (size_t i = 0; i < NSETS; i++) fails += roundtrip(&sets[i]);
    fails += acvp_file("mldsa_keygen.txt", OP_KEYGEN, &nvec);
    fails += acvp_file("mldsa_siggen.txt", OP_SIGGEN, &nvec);
    fails += acvp_file("mldsa_sigver.txt", OP_SIGVER, &nvec);
    printf("%d ACVP vectors\n", nvec);
    printf(fails ? "FAILED\n" : "ALL OK\n");
    return fails ? 1 : 0;
}
