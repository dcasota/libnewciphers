/* libnewciphers - ML-DSA (FIPS 204): tests of the signing mask y.
 *
 * D. J. Bernstein, "Exploiting ML-DSA bugs" (2026), describes two bugs that pass every
 * sign-then-verify test and every test that only checks signatures for validity, but give a
 * forgery from two signatures: a mask polynomial with pairs of equal consecutive coefficients
 * (sections 3 and 4), and a mask used twice (section 6). The tests follow RustCrypto/signatures
 * pull request 1567 (ml-dsa: test that signing masks are not repeating):
 *
 *   - the mask is recovered from a signature and the signing key, y = z - c*s1: z and c~ are
 *     decoded from the signature, c = SampleInBall(c~) (FIPS 204 Algorithm 29, recomputed here
 *     with nc_hash's SHAKE256), s1 from the secret key; c*s1 is computed exactly over the
 *     integers in Z[X]/(X^256 + 1) (c has tau coefficients +-1, |s1| <= eta), without the NTT;
 *   - the masks of NMASK different messages under one key and one rnd share no polynomial;
 *   - the masks of one message under NMASK different values of rnd share no polynomial;
 *   - each mask polynomial has fewer than four pairs of equal coefficients at distance 1, fewer
 *     than four at distance 2 and fewer than four zero coefficients.
 *
 * "Share no polynomial" is checked more strictly than in #1567: no polynomial of any mask may
 * equal any polynomial of any mask of the same group, at any position and within one mask too.
 * This also catches an ExpandMask that reuses its counter (the same nonce for two polynomials of
 * one mask), and it does not depend on the two signatures accepting the same iteration of the
 * signing loop: with a mask that does not depend on the message (or on rnd), two signatures share
 * a mask only if they accept in the same iteration, and among NMASK = 8 signatures two do so
 * with high probability.
 *
 * False positives. A coefficient of y is drawn uniformly from [-gamma1 + 1, gamma1], 2*gamma1
 * values, so two coefficients are equal, and a coefficient is 0, with probability
 * p = 1/(2*gamma1) (2^-18 for ML-DSA-44, 2^-20 for ML-DSA-65 and -87). The pairs at distance d
 * form paths, so any 4 of them impose 4 independent equalities and, by the union bound,
 *   P(>= 4 equal pairs at distance d) <= C(256 - d, 4) * p^4,  P(>= 4 zeros) <= C(256, 4) * p^4.
 * With C(255,4) = 172061505, C(254,4) = 169362501, C(256,4) = 174792640 that is at most
 * 5.17e8 * p^4 for the three conditions together: 1.10e-13 per polynomial for gamma1 = 2^17 and
 * 4.3e-16 for gamma1 = 2^19. The mask in a signature is the one of the accepted iteration; the
 * condition of acceptance (probability 1/4.25, 1/5.1, 1/3.85 per iteration, FIPS 204 Table 1)
 * raises a probability at most by that factor, so at most 5.6e-13 per polynomial. Over all
 * masks of this program (15 per set and build, 4 + 5 + 7 polynomials, two builds) that is below
 * 1e-10. The inputs are fixed, so the outcome is deterministic: a false positive would fail
 * every run, never intermittently. Two different uniform polynomials are equal with probability
 * (2*gamma1)^-256.
 *
 * Every test runs on both builds of the library (nc_mldsa_internal.h) where the native one is
 * selected. The signatures must also verify. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "nc_mldsa.h"
#include "nc_mldsa_internal.h"   /* private: which build runs (and nc_cpu.h, the feature mask) */
#include "nc_hash.h"

#define N 256
#define NMASK 8       /* signatures per group */
#define MAXL 7

typedef struct {
    const char *name;
    int l, eta, tau, gamma1_bits;
    size_t ctilde, sklen, siglen;
    int (*keypair_internal)(uint8_t *, uint8_t *, const uint8_t *);
    int (*sign_internal)(uint8_t *, size_t *, const uint8_t *, size_t, const uint8_t *, const uint8_t *);
    int (*verify_internal)(const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *);
} ps_t;

/* FIPS 204 Table 1: l, eta, tau, log2(gamma1), lambda/4 */
#define PS(n, l, eta, tau, g1, ct) { "ML-DSA-" #n, l, eta, tau, g1, ct, NC_MLDSA_##n##_SECRETKEYBYTES, \
    NC_MLDSA_##n##_BYTES, nc_mldsa_##n##_keypair_internal, nc_mldsa_##n##_sign_internal,             \
    nc_mldsa_##n##_verify_internal }
static const ps_t sets[] = { PS(44, 4, 2, 39, 17, 32), PS(65, 5, 4, 49, 19, 48), PS(87, 7, 2, 60, 19, 64) };
#define NSETS (sizeof sets / sizeof sets[0])

typedef struct { int32_t c[MAXL][N]; } mask_t;

/* bits [off, off + bits) of a little-endian bit string (FIPS 204 Algorithms 17 and 19) */
static uint32_t get_bits(const uint8_t *p, size_t off, int bits) {
    uint32_t v = 0;
    for (int i = 0; i < bits; i++, off++) v |= (uint32_t)((p[off >> 3] >> (off & 7)) & 1u) << i;
    return v;
}

/* SampleInBall (FIPS 204 Algorithm 29). Returns 0 if the fixed XOF output did not suffice
 * (probability below 2^-200). */
static int sample_in_ball(int32_t c[N], const uint8_t *ctilde, size_t ctlen, int tau) {
    uint8_t buf[8 + 8 * 136];
    size_t pos = 8;
    if (nc_hash_shake256(buf, sizeof buf, ctilde, ctlen) != 0) return 0;
    memset(c, 0, N * sizeof c[0]);
    for (int i = N - tau; i < N; i++) {
        int j;
        do {
            if (pos >= sizeof buf) return 0;
            j = buf[pos++];
        } while (j > i);
        int k = i + tau - N;   /* sign bit h[k] of the first 8 bytes */
        c[i] = c[j];
        c[j] = ((buf[k >> 3] >> (k & 7)) & 1) ? -1 : 1;
    }
    return 1;
}

/* y = z - c*s1 from a signature and the secret key, exactly over the integers. Returns 0 if
 * the recovered mask is outside [-gamma1 + 1, gamma1]. */
static int recover_mask(const ps_t *p, mask_t *y, const uint8_t *sig, const uint8_t *sk) {
    int32_t c[N], s1[N], cs1[N];
    const int32_t gamma1 = (int32_t)1 << p->gamma1_bits;
    const int zbits = p->gamma1_bits + 1, ebits = p->eta == 2 ? 3 : 4;
    if (!sample_in_ball(c, sig, p->ctilde, p->tau)) return 0;
    for (int i = 0; i < p->l; i++) {
        const uint8_t *zp = sig + p->ctilde + (size_t)i * N * zbits / 8;
        const uint8_t *sp = sk + 128 + (size_t)i * N * ebits / 8;   /* rho, K, tr: 32 + 32 + 64 */
        for (int j = 0; j < N; j++) s1[j] = p->eta - (int32_t)get_bits(sp, (size_t)j * ebits, ebits);
        memset(cs1, 0, sizeof cs1);
        for (int a = 0; a < N; a++) {
            if (c[a] == 0) continue;
            for (int b = 0; b < N; b++) {   /* X^256 = -1 */
                if (a + b < N) cs1[a + b] += c[a] * s1[b];
                else cs1[a + b - N] -= c[a] * s1[b];
            }
        }
        for (int j = 0; j < N; j++) {
            int32_t z = gamma1 - (int32_t)get_bits(zp, (size_t)j * zbits, zbits);
            y->c[i][j] = z - cs1[j];
            if (y->c[i][j] <= -gamma1 || y->c[i][j] > gamma1) return 0;
        }
    }
    return 1;
}

/* Number of pairs of equal polynomials among the l * n polynomials of the masks m[0..n-1]. */
static int shared_polynomials(const ps_t *p, const mask_t *m, int n, const char *what) {
    int shared = 0;
    for (int a = 0; a < n * p->l; a++)
        for (int b = a + 1; b < n * p->l; b++)
            if (!memcmp(m[a / p->l].c[a % p->l], m[b / p->l].c[b % p->l], N * sizeof(int32_t))) {
                if (shared++ < 4)
                    printf("  %s %s: polynomial %d of mask %d equals polynomial %d of mask %d\n", p->name,
                           what, a % p->l, a / p->l, b % p->l, b / p->l);
            }
    return shared;
}

/* Fewer than 4 equal coefficients at distance 1 and 2, fewer than 4 zeros, in every polynomial. */
static int coefficient_faults(const ps_t *p, const mask_t *m, int n, const char *what) {
    int faults = 0;
    for (int s = 0; s < n; s++)
        for (int i = 0; i < p->l; i++) {
            const int32_t *y = m[s].c[i];
            int rep[3] = {0, 0, 0}, zeros = 0;
            for (int d = 1; d <= 2; d++)
                for (int j = 0; j + d < N; j++) rep[d] += y[j] == y[j + d];
            for (int j = 0; j < N; j++) zeros += y[j] == 0;
            if (rep[1] >= 4 || rep[2] >= 4 || zeros >= 4) {
                if (faults++ < 4)
                    printf("  %s %s: mask %d polynomial %d has %d equal pairs at distance 1, %d at distance 2, %d zeros\n",
                           p->name, what, s, i, rep[1], rep[2], zeros);
            }
        }
    return faults;
}

/* Signs M' = mprime with rnd and recovers the mask; 0 on success. */
static int sign_and_recover(const ps_t *p, mask_t *y, uint8_t *sig, const uint8_t *pk, const uint8_t *sk,
                            const uint8_t *mprime, size_t mlen, const uint8_t rnd[NC_MLDSA_RNDBYTES]) {
    size_t siglen = 0;
    if (p->sign_internal(sig, &siglen, mprime, mlen, rnd, sk) != 0 || siglen != p->siglen) {
        printf("  %s: sign_internal failed\n", p->name);
        return 1;
    }
    if (p->verify_internal(sig, siglen, mprime, mlen, pk) != 0) {
        printf("  %s: the signature does not verify\n", p->name);
        return 1;
    }
    if (!recover_mask(p, y, sig, sk)) {
        printf("  %s: the recovered mask is out of range\n", p->name);
        return 1;
    }
    return 0;
}

/* Signs the two groups and runs the three tests: failed[t] = 1 if test t failed. Returns
 * non-zero if signing, verification or the recovery failed (the tests did not run). */
static int mask_tests(const ps_t *p, int failed[3]) {
    static mask_t by_msg[NMASK], by_rnd[NMASK];
    uint8_t xi[NC_MLDSA_SEEDBYTES], rnd[NC_MLDSA_RNDBYTES], msg[16];
    uint8_t *pk = malloc(NC_MLDSA_87_PUBLICKEYBYTES), *sk = malloc(p->sklen), *sig = malloc(p->siglen);
    int fails = 0;
    if (!pk || !sk || !sig) { printf("  %s: out of memory\n", p->name); fails = 1; goto out; }
    for (size_t i = 0; i < sizeof xi; i++) xi[i] = (uint8_t)i;
    if (p->keypair_internal(pk, sk, xi) != 0) { printf("  %s: keypair_internal failed\n", p->name); fails = 1; goto out; }
    /* NMASK messages, rnd = 0^32 */
    memset(rnd, 0, sizeof rnd);
    for (int s = 0; s < NMASK && !fails; s++) {
        int mlen = snprintf((char *)msg, sizeof msg, "message %d", s);
        fails += sign_and_recover(p, &by_msg[s], sig, pk, sk, msg, (size_t)mlen, rnd);
    }
    /* one message, NMASK values of rnd (s = 0 is the zero rnd of the first group) */
    for (int s = 0; s < NMASK && !fails; s++) {
        memset(rnd, s, sizeof rnd);
        fails += sign_and_recover(p, &by_rnd[s], sig, pk, sk, (const uint8_t *)"message 0", 9, rnd);
    }
    if (fails) goto out;
    failed[0] = shared_polynomials(p, by_msg, NMASK, "different messages") != 0;
    failed[1] = shared_polynomials(p, by_rnd, NMASK, "different rnd") != 0;
    /* by_rnd[0] is the mask of by_msg[0] (same message, same rnd) */
    failed[2] = coefficient_faults(p, by_msg, NMASK, "different messages") +
                coefficient_faults(p, by_rnd + 1, NMASK - 1, "different rnd") != 0;
out:
    free(pk); free(sk); free(sig);
    return fails;
}

/* Select a build: 1 = native (the automatic selection), 0 = portable (the native features
 * masked). Returns 0 if the selection is not the one asked for. */
static int use_build(int native) {
    nc_cpu_internal_set_mask(native ? 0 : nc_mldsa_internal_native_need());
    return nc_mldsa_internal_native_selected() == native;
}

int main(void) {
    static const char *const test_name[3] = {
        "masks of different messages share no polynomial",
        "masks of different rnd share no polynomial",
        "fewer than 4 equal coefficients at distance 1 and 2 and fewer than 4 zeros"};
    int fails = 0, nbuilds = nc_mldsa_internal_native_selected() ? 2 : 1;
    setvbuf(stdout, NULL, _IONBF, 0);
    for (int b = 0; b < nbuilds; b++) {
        int native = nbuilds == 2 && b == 0;
        if (nbuilds == 2 && !use_build(native)) { printf("FAIL: build %d not selectable\n", native); fails++; continue; }
        printf("==== %s\n", nc_mldsa_internal_backend_name());
        for (size_t i = 0; i < NSETS; i++) {
            int failed[3] = {0, 0, 0};
            if (mask_tests(&sets[i], failed)) {
                printf("%s: FAIL, the mask tests did not run\n", sets[i].name);
                fails++;
                continue;
            }
            for (int t = 0; t < 3; t++) {
                printf("%s: %s: %s\n", sets[i].name, test_name[t], failed[t] ? "FAIL" : "ok");
                fails += failed[t];
            }
        }
    }
    nc_cpu_internal_set_mask(0);
    printf(fails ? "FAILED\n" : "ALL OK\n");
    return fails ? 1 : 0;
}
