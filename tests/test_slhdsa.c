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
 *      the 192s / 256s sets), sigVer (valid and negative cases, all 12 sets). Vectors whose pre-hash
 *      function is weaker than the parameter set (FIPS 205 Sect. 10.2: fewer than 8n bits of
 *      collision strength) are expected refusals: hash_sign / hash_verify must fail on them; their
 *      number per file is fixed below, so none is dropped silently.
 *   1b. The pre-hash strength policy for every set x every pre-hash function: refused
 *      combinations fail on signing (before any randomness is drawn) and on verification, also
 *      of a signature that FIPS 205 Alg. 25 alone would accept (f sets); accepted ones round-trip
 *      (f sets) and sign the M' the test builds itself.
 *   3. The SHA-256 compression of slhdsa-c (upstream/sha2_256.c), which runs the hardware
 *      compression of nc_hash (SHA-NI / ARMv8 SHA-256) where the processor has it: 1. and 2. run
 *      on the compression the library selects; where that is the hardware one, a differential
 *      test follows: the compression function itself on random states, slhdsa-c's SHA-224 /
 *      SHA-256 against nc_hash's portable code (one-shot, incremental, with the compression
 *      chosen at random for every call), and key generation, signing and verification of the
 *      six SHA2 sets (and HashSLH-DSA with SHA2-256 on a SHA2 and a SHAKE set) on both, which
 *      must give the same bytes. The selection is printed, so that a CI log shows what ran.
 * Vector files are opened by fixed basename from the working directory that CTest sets to
 * tests/kat/slhdsa; no path is taken from the command line.
 *
 *   test_slhdsa            all of the above
 *   test_slhdsa cpu-env    puts NC_CPU_DISABLE=sha_ni,sha2 into its own environment before the
 *                          first call into the library: the portable compression must be
 *                          selected, and every test and vector of 1. and 2. must still pass
 *   test_slhdsa bench      running times of keygen, sign and verify of the six SHA2 sets on both
 *                          compressions (fails only on a wrong result, never because of a time) */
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
#include "nc_slhdsa.h"
#include "nc_hash.h"
#include "nc_cpu.h"           /* private: the test mask (src/common) */
#include "nc_hash_internal.h" /* private: which SHA-256 compression is selected (src/hash) */
/* slhdsa-c's own SHA-256 (namespaced, nc_slhdsa_*; not part of the public API): used to compare
 * produced signatures with the SHA-256 digests stored in slhdsa_siggen.txt, and in 3. */
#include "nc_slhdsa_namespace.h"
#include "sha2_api.h"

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
/* counts the requests and fails them: an operation refused for a bad argument makes none */
static unsigned rng_calls;
static int counting_rng(uint8_t *buf, size_t n) {
    rng_calls++;
    memset(buf, 0xA5, n);
    return NC_ERR;
}

/* ---------------------------------------------------------------- pre-hash strength
 * The test's own statement of the rule: digest length in bytes per nc_slhdsa_prehash id (SHAKE128 /
 * SHAKE256 with the 256 / 512 output bits of FIPS 205 Alg. 23), accepted iff the digest is at least
 * 2n bytes (FIPS 205 Sect. 10.2, footnote 18). The library states it as collision strength
 * (FIPS 202 Table 4) >= 8n bits; for these 12 functions the two are the same. */
static const size_t ph_dlen[13] = {0, 28, 32, 48, 64, 28, 32, 28, 32, 48, 64, 32, 64};
static int ph_allowed(nc_slhdsa_prehash ph, size_t n) {
    return (unsigned)ph >= 1 && (unsigned)ph <= 12 && ph_dlen[ph] >= 2 * n;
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
        if (p->hash_sign_det(sig, &siglen, msg, mlen, NULL, 0, NC_SLHDSA_PH_SHAKE_256, sk) != 0 ||
            p->hash_verify(sig, siglen, msg, mlen, NULL, 0, NC_SLHDSA_PH_SHAKE_256, pk) != 0)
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
    if (p->hash_sign(sig, &siglen, msg, mlen, ctx, 3, NC_SLHDSA_PH_SHA2_512, sk) == 0 ||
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
/* ---------------------------------------------------------------- pre-hash strength policy */
/* PH(m) with an implementation other than the one the library's HashSLH-DSA uses where there is one
 * (nc_hash; SHA-512/224 is not in nc_hash, slhdsa-c's own is used). Returns the digest length. */
static size_t ph_digest(nc_slhdsa_prehash ph, uint8_t out[64], const uint8_t *m, size_t mlen) {
    int r;
    switch (ph) {
    case NC_SLHDSA_PH_SHA2_224: r = nc_hash_sha224(out, m, mlen); break;
    case NC_SLHDSA_PH_SHA2_256: r = nc_hash_sha256(out, m, mlen); break;
    case NC_SLHDSA_PH_SHA2_384: r = nc_hash_sha384(out, m, mlen); break;
    case NC_SLHDSA_PH_SHA2_512: r = nc_hash_sha512(out, m, mlen); break;
    case NC_SLHDSA_PH_SHA2_512_224: sha2_512_224(out, m, mlen); r = 0; break;
    case NC_SLHDSA_PH_SHA2_512_256: r = nc_hash_sha512_256(out, m, mlen); break;
    case NC_SLHDSA_PH_SHA3_224: r = nc_hash_sha3_224(out, m, mlen); break;
    case NC_SLHDSA_PH_SHA3_256: r = nc_hash_sha3_256(out, m, mlen); break;
    case NC_SLHDSA_PH_SHA3_384: r = nc_hash_sha3_384(out, m, mlen); break;
    case NC_SLHDSA_PH_SHA3_512: r = nc_hash_sha3_512(out, m, mlen); break;
    case NC_SLHDSA_PH_SHAKE_128: r = nc_hash_shake128(out, 32, m, mlen); break;
    case NC_SLHDSA_PH_SHAKE_256: r = nc_hash_shake256(out, 64, m, mlen); break;
    default: return 0;
    }
    return r == 0 ? ph_dlen[ph] : 0;
}

/* Every pre-hash function on one set. Refused (digest shorter than 2n bytes): hash_sign and
 * hash_sign_deterministic fail without asking the RNG, siglen 0, signature zeroed; hash_verify
 * fails - on the f sets for a signature that FIPS 205 Alg. 25 without the policy accepts (signed
 * with sign_internal over M' = 1 || |ctx| || ctx || OID || PH(m), built here; verify_internal
 * accepts it), on the s sets (where a signature costs seconds) for a random one. Accepted (f sets):
 * hash_sign_deterministic, hash_verify, and verify_internal of the same signature over the M'
 * built here. On the s sets the accepted combinations are left to the ACVP sigGen vectors (every
 * s set has a pre-hash vector there); the rule depends on n only, which an s set shares with an f
 * set. A dummy key does for the s sets: a refusal comes before any use of the key. */
static int prehash_policy(const ps_t *p) {
    static const uint8_t oid[11] = {0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x00};
    static const uint8_t oid_last[13] = {0, 4, 1, 2, 3, 5, 6, 7, 8, 9, 10, 11, 12};
    uint8_t pk[64], sk[128], seeds[96], msg[50], ctx[7], mp[2 + 7 + 11 + 64];
    uint8_t *sig = malloc(p->siglen);
    size_t siglen = 0, mplen, i;
    int fails = 0, nacc = 0, nrej = 0, id;

    if (!sig) { printf("%s pre-hash policy: out of memory\n", p->name); return 1; }
    for (i = 0; i < sizeof msg; i++) msg[i] = (uint8_t)(7 * i + 3);
    for (i = 0; i < sizeof ctx; i++) ctx[i] = (uint8_t)(0xC0 + i);
    for (i = 0; i < sizeof seeds; i++) seeds[i] = (uint8_t)(11 * i + 5);
    memset(pk, 0x5C, sizeof pk);
    memset(sk, 0x5C, sizeof sk);
    if (!p->small && p->keypair_internal(pk, sk, seeds, seeds + 32, seeds + 64) != 0) fails++;
    for (id = 1; id <= 12; id++) {
        nc_slhdsa_prehash ph = (nc_slhdsa_prehash)id;
        int bad = 0;
        mp[0] = 1;
        mp[1] = (uint8_t)sizeof ctx;
        memcpy(mp + 2, ctx, sizeof ctx);
        memcpy(mp + 2 + sizeof ctx, oid, 10);
        mp[2 + sizeof ctx + 10] = oid_last[id];
        mplen = 2 + sizeof ctx + 11;
        if (ph_digest(ph, mp + mplen, msg, sizeof msg) != ph_dlen[id]) { fails++; continue; }
        mplen += ph_dlen[id];
        if (ph_allowed(ph, p->n)) {
            if (p->small) continue;
            nacc++;
            if (p->hash_sign_det(sig, &siglen, msg, sizeof msg, ctx, sizeof ctx, ph, sk) != 0 ||
                siglen != p->siglen ||
                p->hash_verify(sig, siglen, msg, sizeof msg, ctx, sizeof ctx, ph, pk) != 0 ||
                p->verify_internal(sig, siglen, mp, mplen, pk) != 0)
                bad = 1;
        } else {
            nrej++;
            rng_calls = 0;
            nc_randombytes_set_hook(counting_rng);
            memset(sig, 0xAA, p->siglen); siglen = 1;
            if (p->hash_sign(sig, &siglen, msg, sizeof msg, ctx, sizeof ctx, ph, sk) == 0 ||
                siglen != 0 || !all_zero(sig, p->siglen))
                bad = 1;
            memset(sig, 0xAA, p->siglen); siglen = 1;
            if (p->hash_sign_det(sig, &siglen, msg, sizeof msg, ctx, sizeof ctx, ph, sk) == 0 ||
                siglen != 0 || !all_zero(sig, p->siglen))
                bad = 1;
            nc_randombytes_set_hook(NULL);
            if (rng_calls != 0) bad = 1;
            if (!p->small) {
                if (p->sign_internal(sig, &siglen, mp, mplen, sk, NULL) != 0 ||
                    p->verify_internal(sig, siglen, mp, mplen, pk) != 0)
                    bad = 1;
            } else {
                nc_randombytes(sig, p->siglen);
            }
            if (p->hash_verify(sig, p->siglen, msg, sizeof msg, ctx, sizeof ctx, ph, pk) == 0) bad = 1;
        }
        if (bad) {
            printf("  %s pre-hash id %d: expected %s\n", p->name, id,
                   ph_allowed(ph, p->n) ? "acceptance" : "refusal");
            fails++;
        }
    }
    free(sig);
    printf("%s pre-hash strength policy (%d accepted%s, %d refused): %s\n", p->name, nacc,
           p->small ? " - left to the ACVP vectors" : "", nrej, fails ? "FAIL" : "ok");
    return fails;
}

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
static unsigned ph_refused;         /* bit (id - 1): ... had a vector refused as too weak */
static int policy_refused;          /* vectors of the current file refused as too weak */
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

    if (ifk == 1 && !ph_allowed(ph, p->n)) {
        /* pre-hash weaker than the set (FIPS 205 Sect. 10.2): an expected refusal, before any
         * randomness is drawn; the signature buffer is zeroed */
        rng_calls = 0;
        nc_randombytes_set_hook(counting_rng);
        memset(sig, 0xAA, p->siglen);
        siglen = 1;
        r = det ? p->hash_sign_det(sig, &siglen, fields[F_MSG].buf, fields[F_MSG].len,
                                   fields[F_CTX].buf, fields[F_CTX].len, ph, fields[F_SK].buf)
                : p->hash_sign(sig, &siglen, fields[F_MSG].buf, fields[F_MSG].len,
                               fields[F_CTX].buf, fields[F_CTX].len, ph, fields[F_SK].buf);
        nc_randombytes_set_hook(NULL);
        if (r == 0 || siglen != 0 || rng_calls != 0 || !all_zero(sig, p->siglen)) {
            printf("  sigGen tc %s (%s %s): pre-hash too weak for the set, not refused\n", txt(F_TC),
                   p->name, txt(F_PH));
            return 1;
        }
        (*done)++;
        perset[p - sets]++;
        policy_refused++;
        ph_refused |= 1u << ((unsigned)ph - 1);
        return 0;
    }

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
    if (ifk == 1 && !ph_allowed(ph, p->n)) {
        /* pre-hash weaker than the set: refused whatever the signature (pass = 1 or 0) */
        r = p->hash_verify(fields[F_SIG].buf, fields[F_SIG].len, fields[F_MSG].buf,
                           fields[F_MSG].len, fields[F_CTX].buf, fields[F_CTX].len, ph,
                           fields[F_PK].buf);
        if (r == 0) {
            printf("  sigVer tc %s (%s %s): pre-hash too weak for the set, accepted\n", txt(F_TC),
                   p->name, txt(F_PH));
            return 1;
        }
        (*done)++;
        perset[p - sets]++;
        policy_refused++;
        return 0;
    }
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

/* need_all: every parameter set must occur in the file; expect: exact number of vectors;
 * refused: how many of them are expected refusals (pre-hash weaker than the set) */
static int run_file(const char *fname, const char *what, rec_fn fn, int need_all, int expect,
                    int refused) {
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
    policy_refused = 0;
    while ((r = read_record(f, line)) == 1) fails += fn(&done, perset);
    if (r < 0) { printf("%s: malformed record in %s\n", what, fname); fails++; }
    fclose(f);
    free(line);
    for (size_t i = 0; need_all && i < NSETS; i++)
        if (perset[i] == 0) { printf("%s: no vector for %s\n", what, sets[i].name); fails++; }
    if (done != expect) { printf("%s: %d vectors passed, expected %d\n", what, done, expect); fails++; }
    if (policy_refused != refused) {
        printf("%s: %d vectors refused as too weak, expected %d\n", what, policy_refused, refused);
        fails++;
    }
    printf("ACVP %s (%s, %d vectors%s, %d of them refused: pre-hash weaker than the set): %s\n",
           what, fname, done, need_all ? ", all 12 sets" : "", policy_refused, fails ? "FAIL" : "ok");
    return fails;
}

/* 1. and 2. on the SHA-256 compression selected now */
static int suite(const char *what) {
    int fails = 0;
    printf("---- round trips and ACVP vectors, SHA-256 compression: %s\n", what);
    ph_seen = 0;
    ph_refused = 0;
    memset(mode_seen, 0, sizeof mode_seen);
    for (size_t i = 0; i < NSETS; i++) fails += roundtrip(&sets[i]);
    for (size_t i = 0; i < NSETS; i++) fails += prehash_policy(&sets[i]);
    if (fields_alloc() != 0) { printf("out of memory\n"); fields_free(); return 1; }
    fails += run_file("slhdsa_keygen.txt", "keyGen", kat_keygen_rec, 1, 48, 0);
    fails += run_file("slhdsa_siggen.txt", "sigGen", kat_siggen_rec, 1, 60, 4);
    fails += run_file("slhdsa_siggen_ext.txt", "sigGen", kat_siggen_rec, 0, 57, 13);
    fails += run_file("slhdsa_sigver.txt", "sigVer", kat_sigver_rec, 1, 38, 1);
    fails += run_file("slhdsa_sigver_ext.txt", "sigVer", kat_sigver_rec, 0, 7, 5);
    /* Bit-exact sigGen coverage: every pre-hash function the library accepts on some set (all
     * but the three 224-bit ones, which are refused on every set and must occur as refusals),
     * and for every parameter set at least five of the six combinations {pure, pre-hash,
     * internal} x {hedged, deterministic} including pure deterministic, pure hedged and one
     * vector of each other interface. */
    {
        unsigned usable = 0;
        for (unsigned id = 1; id <= 12; id++)
            if (ph_allowed((nc_slhdsa_prehash)id, 16)) usable |= 1u << (id - 1);
        if (ph_seen != usable || (ph_seen | ph_refused) != (1u << 12) - 1) {
            printf("sigGen: pre-hash coverage %03x, refused %03x\n", ph_seen, ph_refused);
            fails++;
        }
    }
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
    return fails;
}

/* ---------------------------------------------------------------- 3. hardware and portable SHA-256 */
static uint64_t prng_state = 0x9e3779b97f4a7c15ULL;
static uint64_t prng_next(void) {
    uint64_t x = prng_state; /* xorshift64*, test data only */
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    prng_state = x;
    return x * 0x2545f4914f6cdd1dULL;
}
static void prng_fill(uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; i++) p[i] = (uint8_t)(prng_next() >> 56);
}

/* path 0: the library's selection (the hardware compression), 1: portable (features masked) */
static uint32_t hw_need;
static void select_path(int path) { nc_cpu_internal_set_mask(path ? hw_need : 0); }

/* The compression function itself, on random chaining values and blocks (upstream's state:
 * eight big-endian words, then the block), and on all-zero / all-one states. */
static int diff_compress(void) {
    uint32_t a[8 + 24], b[8 + 24];
    int bad = 0, k;
    for (k = 0; k < 3000; k++) {
        if (k == 0) memset(a, 0x00, sizeof a);
        else if (k == 1) memset(a, 0xff, sizeof a);
        else prng_fill((uint8_t *)a, sizeof a);
        memcpy(b, a, sizeof b);
        select_path(0);
        sha2_256_compress(a);
        select_path(1);
        sha2_256_compress(b);
        if (memcmp(a, b, sizeof a)) bad++;
    }
    select_path(0);
    printf("  compression function       3000 states, hardware == portable: %s\n", bad ? "FAIL" : "ok");
    return bad;
}

/* slhdsa-c's SHA-224 / SHA-256 against nc_hash's portable code: one-shot on both compressions,
 * and incremental in random pieces with the compression chosen at random for every call (a
 * context that changes implementation), with a copy of the context taken half-way. */
static int diff_hash_one(int is224, const uint8_t *in, size_t len) {
    uint8_t ref[32], out[32];
    const size_t dl = is224 ? 28 : 32;
    sha2_256_t c, d;
    size_t off = 0, mid = 0;
    int bad = 0, path;
    select_path(1);
    if (nc_hash_digest(is224 ? NC_HASH_SHA224 : NC_HASH_SHA256, ref, in, len) != 0) return 1;
    for (path = 0; path < 2; path++) {
        select_path(path);
        if (is224) sha2_224(out, in, len); else sha2_256(out, in, len);
        if (memcmp(ref, out, dl)) bad++;
    }
    if (is224) sha2_224_init(&c); else sha2_256_init(&c);
    sha2_256_copy(&d, &c);
    while (off < len) {
        size_t n = (size_t)(prng_next() % 300);
        if (n > len - off) n = len - off;
        select_path((int)(prng_next() & 1));
        sha2_256_update(&c, in + off, n);
        off += n;
        if (mid == 0 && off >= len / 2) { sha2_256_copy(&d, &c); mid = off; }
    }
    select_path((int)(prng_next() & 1));
    sha2_256_final_len(&c, out, dl);
    if (memcmp(ref, out, dl)) bad++;
    /* the copy goes on from the middle in one piece, on a compression chosen at random */
    select_path((int)(prng_next() & 1));
    sha2_256_update(&d, in + mid, len - mid);
    sha2_256_final_len(&d, out, dl);
    if (memcmp(ref, out, dl)) bad++;
    select_path(0);
    return bad;
}

static int diff_hash(void) {
    static const size_t EDGE[] = {0, 1, 31, 32, 33, 55, 56, 57, 63, 64, 65, 119, 120, 121, 127, 128,
                                  129, 255, 256, 257, 1023, 1024, 1025, 4095, 4096, 4097, 16384, 16385};
    static uint8_t buf[20001];
    int bad = 0, cases = 0, a, k;
    size_t len, e;
    prng_fill(buf, sizeof buf);
    for (a = 0; a < 2; a++) {
        for (len = 0; len <= 300; len++, cases++) bad += diff_hash_one(a, buf, len);
        for (e = 0; e < sizeof EDGE / sizeof EDGE[0]; e++, cases++) bad += diff_hash_one(a, buf + 1, EDGE[e]);
        for (k = 0; k < 100; k++, cases++) {
            len = (size_t)(prng_next() % 20000);
            bad += diff_hash_one(a, buf, len);
        }
    }
    printf("  SHA-224 / SHA-256          %d messages against nc_hash, one-shot on both compressions "
           "and mixed incremental: %s\n", cases, bad ? "FAIL" : "ok");
    return bad;
}

/* Key generation, deterministic and hedged signing (internal interface, so the randomness is
 * explicit), verification across the two compressions and a rejected forgery, for one set. */
static int diff_scheme_one(const ps_t *p, int nmsg) {
    uint8_t seeds[3][32], pk[2][64], sk[2][128], rnd[32], msg[200];
    uint8_t *sig[2];
    size_t siglen[2] = {0, 0}, mlen;
    int bad = 0, path, m, det;
    sig[0] = malloc(p->siglen);
    sig[1] = malloc(p->siglen);
    if (!sig[0] || !sig[1]) { free(sig[0]); free(sig[1]); return 1; }
    prng_fill(&seeds[0][0], sizeof seeds);
    for (path = 0; path < 2; path++) {
        select_path(path);
        if (p->keypair_internal(pk[path], sk[path], seeds[0], seeds[1], seeds[2]) != 0) bad++;
    }
    if (memcmp(pk[0], pk[1], p->pklen) || memcmp(sk[0], sk[1], p->sklen)) bad++;
    for (m = 0; m < nmsg; m++) {
        mlen = (size_t)(prng_next() % sizeof msg);
        prng_fill(msg, mlen);
        prng_fill(rnd, sizeof rnd);
        for (det = 0; det < 2; det++) {
            for (path = 0; path < 2; path++) {
                select_path(path);
                if (p->sign_internal(sig[path], &siglen[path], msg, mlen, sk[0], det ? NULL : rnd) != 0) bad++;
            }
            if (siglen[0] != p->siglen || siglen[1] != p->siglen || memcmp(sig[0], sig[1], p->siglen)) bad++;
            for (path = 0; path < 2; path++) {          /* each verifies the other's signature */
                select_path(path);
                if (p->verify_internal(sig[1 - path], p->siglen, msg, mlen, pk[0]) != 0) bad++;
            }
            for (path = 0; path < 2; path++) {          /* a byte of the top tree's auth path */
                select_path(path);
                sig[path][p->siglen - 1 - (size_t)(prng_next() % 64)] ^= 0x04;
                if (p->verify_internal(sig[path], p->siglen, msg, mlen, pk[0]) == 0) bad++;
            }
        }
    }
    select_path(0);
    free(sig[0]);
    free(sig[1]);
    printf("  %-20s keygen, %d x sign (deterministic + hedged), verify across: %s\n", p->name, nmsg,
           bad ? "FAIL" : "ok");
    return bad;
}

/* HashSLH-DSA with the pre-hash function SHA2-256 (slhdsa-c's SHA-256), also on a SHAKE set.
 * (SHA2-224, the other user of that compression, is refused as a pre-hash on every set; slhdsa-c's
 * SHA-224 itself is compared in diff_hash.) */
static int diff_prehash(const ps_t *p) {
    static const nc_slhdsa_prehash PH[1] = {NC_SLHDSA_PH_SHA2_256};
    uint8_t pk[64], sk[128], msg[300], ctx[20];
    uint8_t *sig[2];
    size_t siglen = 0;
    int bad = 0, path, h;
    sig[0] = malloc(p->siglen);
    sig[1] = malloc(p->siglen);
    if (!sig[0] || !sig[1]) { free(sig[0]); free(sig[1]); return 1; }
    prng_fill(msg, sizeof msg);
    prng_fill(ctx, sizeof ctx);
    prng_fill(sk, sizeof sk);
    select_path(0);
    if (p->keypair_internal(pk, sk, sk, sk + 32, sk + 64) != 0) bad++;
    for (h = 0; h < 1; h++) {
        for (path = 0; path < 2; path++) {
            select_path(path);
            if (p->hash_sign_det(sig[path], &siglen, msg, sizeof msg, ctx, sizeof ctx, PH[h], sk) != 0) bad++;
        }
        if (memcmp(sig[0], sig[1], p->siglen)) bad++;
        for (path = 0; path < 2; path++) {
            select_path(path);
            if (p->hash_verify(sig[1 - path], p->siglen, msg, sizeof msg, ctx, sizeof ctx, PH[h], pk) != 0) bad++;
        }
    }
    select_path(0);
    free(sig[0]);
    free(sig[1]);
    printf("  %-20s HashSLH-DSA with SHA2-256, deterministic: %s\n", p->name, bad ? "FAIL" : "ok");
    return bad;
}

static int differential(void) {
    int bad = 0;
    printf("---- differential test, hardware against portable SHA-256 compression\n");
    bad += diff_compress();
    bad += diff_hash();
    for (size_t i = 0; i < NSETS; i++)
        if (!strncmp(sets[i].name, "SLH-DSA-SHA2-", 13)) bad += diff_scheme_one(&sets[i], sets[i].small ? 1 : 3);
    bad += diff_prehash(&sets[1]);   /* SLH-DSA-SHA2-128f */
    bad += diff_prehash(&sets[7]);   /* SLH-DSA-SHAKE-128f */
    return bad;
}

/* ---------------------------------------------------------------- running times */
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

/* What the processor calls itself, for the record (best effort, test code only; the same as in
 * tests/test_hash.c). */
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
    FILE *f = fopen("/proc/cpuinfo", "r");
    char ln[256];
    size_t len = 0;
    if (f != NULL) {
        while (fgets(ln, sizeof ln, f) != NULL && len < sizeof name - 80) {
            if (!strncmp(ln, "CPU implementer", 15) || !strncmp(ln, "CPU part", 8) ||
                !strncmp(ln, "CPU variant", 11) || !strncmp(ln, "CPU revision", 12)) {
                char *nl = strchr(ln, '\n');
                int w;
                if (nl != NULL) *nl = '\0';
                w = snprintf(name + len, sizeof name - len, "%s%s", len ? "; " : "", ln);
                if (w > 0) len += (size_t)w;
            }
            if (!strncmp(ln, "CPU revision", 12)) break;
        }
        fclose(f);
    }
#elif defined(_WIN32)
    DWORD n = GetEnvironmentVariableA("PROCESSOR_IDENTIFIER", name, (DWORD)sizeof name);
    if (n == 0 || n >= sizeof name) name[0] = '\0';
#endif
    printf("processor: %s\n", name[0] ? name : "(not known to this program)");
}

static int cmp_double(const void *x, const void *y) {
    double a = *(const double *)x, b = *(const double *)y;
    return (a > b) - (a < b);
}

#define BENCH_MAX 15
/* Median wall-clock seconds of one call of op (0 keypair, 1 sign, 2 verify) over reps calls. */
static double bench_op(const ps_t *p, int op, int reps, uint8_t *pk, uint8_t *sk, uint8_t *sig,
                       const uint8_t *msg, size_t mlen, int *bad) {
    double t[BENCH_MAX], t0;
    size_t siglen;
    int k;
    for (k = 0; k < reps; k++) {
        t0 = now_s();
        if (op == 0) { if (p->keypair(pk, sk) != 0) (*bad)++; }
        else if (op == 1) { if (p->sign(sig, &siglen, msg, mlen, sk) != 0 || siglen != p->siglen) (*bad)++; }
        else { if (p->verify(sig, p->siglen, msg, mlen, pk) != 0) (*bad)++; }
        t[k] = now_s() - t0;
    }
    qsort(t, (size_t)reps, sizeof t[0], cmp_double);
    return t[reps / 2];
}

/* keygen, sign (pure, hedged, a 32-byte message) and verify of the six SHA2 sets, on both
 * compressions in the same process; the portable one selected with the test mask. The signature
 * of each compression is verified on the other one, and deterministic signatures of the two
 * must be equal. */
static int bench(int have_hw) {
    static const char *OPS[3] = {"keygen", "sign", "verify"};
    uint8_t pk[64], sk[128], msg[32];
    uint8_t *sig[2] = {malloc(MAX_SIG), malloc(MAX_SIG)};
    double ms[2][3];
    int bad = 0;
    size_t siglen = 0;
    if (!sig[0] || !sig[1]) { free(sig[0]); free(sig[1]); return 1; }
    memset(msg, 0x5a, sizeof msg);
    print_cpu_model();
    printf("method: wall-clock time per call, median of 15 calls (keygen of the s sets 7, sign of the "
           "s sets 5); pure SLH-DSA, hedged, 32-byte message; both compressions in the same process, "
           "the portable one selected with the test mask of nc_cpu\n");
    printf("%-20s %-7s %13s %13s %9s\n", "set", "op", "hardware ms", "portable ms", "speed-up");
    for (size_t i = 0; i < NSETS; i++) {
        const ps_t *p = &sets[i];
        int path, op;
        if (strncmp(p->name, "SLH-DSA-SHA2-", 13) != 0) continue;
        for (path = have_hw ? 0 : 1; path < 2; path++) {
            select_path(path);
            if (nc_hash_internal_sha256_hw_selected() != (path == 0)) bad++;
            for (op = 0; op < 3; op++) {
                int reps = !p->small ? 15 : op == 0 ? 7 : op == 1 ? 5 : 15;
                ms[path][op] = 1e3 * bench_op(p, op, reps, pk, sk, sig[path], msg, sizeof msg, &bad);
            }
            /* the last key pair: a deterministic signature on this compression */
            if (p->sign_internal(sig[path], &siglen, msg, sizeof msg, sk, NULL) != 0) bad++;
            if (path == 0) {
                select_path(1);
                if (p->verify_internal(sig[0], p->siglen, msg, sizeof msg, pk) != 0) bad++;
                if (p->sign_internal(sig[1], &siglen, msg, sizeof msg, sk, NULL) != 0 ||
                    memcmp(sig[0], sig[1], p->siglen) != 0)
                    bad++;
            }
        }
        select_path(0);
        for (op = 0; op < 3; op++) {
            if (have_hw)
                printf("%-20s %-7s %13.3f %13.3f %8.2fx\n", p->name, OPS[op], ms[0][op], ms[1][op],
                       ms[1][op] / ms[0][op]);
            else
                printf("%-20s %-7s %13s %13.3f %9s\n", p->name, OPS[op], "-", ms[1][op], "-");
        }
    }
    free(sig[0]);
    free(sig[1]);
    if (bad) printf("bench: %d WRONG RESULTS\n", bad);
    return bad;
}

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "";
    int cpu_env = !strcmp(mode, "cpu-env"), selected, fails = 0;
    char cpu[256];

    if (cpu_env) { /* before the first call into the library: the variable is read once */
#if defined(_WIN32)
        if (SetEnvironmentVariableA("NC_CPU_DISABLE", "sha_ni,sha2") == 0) { printf("cannot set NC_CPU_DISABLE\n"); return 1; }
#else
        if (setenv("NC_CPU_DISABLE", "sha_ni,sha2", 1) != 0) { printf("cannot set NC_CPU_DISABLE\n"); return 1; }
#endif
    } else if (*mode != '\0' && strcmp(mode, "bench") != 0) {
        fprintf(stderr, "usage: test_slhdsa [cpu-env | bench]\n");
        return 2;
    }
    hex_tab_init();
    hw_need = nc_hash_internal_sha256_hw_need();
    selected = nc_hash_internal_sha256_hw_selected();
    nc_cpu_features(cpu, sizeof cpu);
    printf("cpu features in use: %s\n", cpu[0] ? cpu : "(none)");
    printf("hardware SHA-256 compression (nc_hash, used by slhdsa-c's SHA-256): %s; %s\n",
           nc_hash_internal_sha256_hw_name(),
           hw_need == 0 ? "not part of this library"
           : selected   ? "selected (the CPU has every feature it needs)"
                        : "NOT selected (a feature it needs is missing or switched off)");

    if (!strcmp(mode, "bench")) {
        fails = bench(selected);
        printf(fails ? "FAILED\n" : "ALL OK\n");
        return fails ? 1 : 0;
    }

    /* the selection follows the test mask and NC_CPU_DISABLE */
    if (hw_need == 0 && selected) { printf("FAIL: selected, but no hardware compression in this build\n"); fails++; }
    if (hw_need != 0) {
        uint32_t prev = nc_cpu_internal_set_mask(hw_need);
        if (nc_hash_internal_sha256_hw_selected()) { printf("FAIL: the test mask did not select the portable compression\n"); fails++; }
        nc_cpu_internal_set_mask(prev);
        if (nc_hash_internal_sha256_hw_selected() != selected) { printf("FAIL: the selection did not come back\n"); fails++; }
    }
    if (cpu_env && nc_cpu_internal_env_mode() == 1 && selected) {
        printf("FAIL: NC_CPU_DISABLE=sha_ni,sha2 did not select the portable compression\n");
        fails++;
    }

    if (selected) {
        fails += suite(nc_hash_internal_sha256_hw_name());
        fails += differential();
    } else {
        fails += suite(cpu_env ? "portable (NC_CPU_DISABLE)" : "portable");
        printf("hardware SHA-256 compression: NOT TESTED in this run\n");
    }
    printf(fails ? "FAILED\n" : "ALL OK\n");
    return fails ? 1 : 0;
}
