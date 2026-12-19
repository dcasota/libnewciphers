/* libnewciphers - QR-UOV: unit test of the constant-time rejection sampler.
 *
 * fastop_rejection_sample_ct() (used for everything derived from a secret seed) must give
 * exactly the bytes of upstream's branching fastop_rejection_sample(). The known-answer tests
 * only ever see the rejection patterns of 100 seeds and never the "spares exhausted" case, so
 * the two are compared here directly on random buffers with rejection rates from 0 to 1, on
 * every (tau, length) shape up to 96 bytes and on the real sizes of the parameter set. The
 * sorting network underneath is checked against qsort().
 *
 * Compiled once per field size (q = 7, 31, 127) with the private QR-UOV headers. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "qruov.h"
#include "fastop.h"

static uint64_t g_state = 0x9e3779b97f4a7c15ull;
static uint32_t rnd(void) {   /* xorshift64*, test data only */
    g_state ^= g_state >> 12;
    g_state ^= g_state << 25;
    g_state ^= g_state >> 27;
    return (uint32_t)((g_state * 0x2545f4914f6cdd1dull) >> 32);
}

static int cmp_u32(const void *a, const void *b) {
    uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
    return (x > y) - (x < y);
}

static int test_sort(void) {
    enum { MAXN = 5000 };
    static uint32_t a[MAXN], b[MAXN];
    static const size_t big[] = { 127, 128, 129, 1000, 2916, 4097, 5000 };
    size_t n, i, k;
    int fails = 0;
    for (k = 0; k < 200 + sizeof big / sizeof big[0]; k++) {
        n = k < 200 ? k % 100 : big[k - 200];
        for (i = 0; i < n; i++) {
            /* words below 2^31; small ranges produce many equal keys */
            a[i] = (k & 1) ? (rnd() & 0x7fffffffu) : (rnd() % 7u);
            b[i] = a[i];
        }
        fastop_ct_sort(a, n);
        qsort(b, n, sizeof b[0], cmp_u32);
        if (n != 0 && memcmp(a, b, n * sizeof a[0]) != 0) { printf("  sort mismatch, n = %zu\n", n); fails++; }
    }
    return fails;
}

/* fill buf with raw bytes; each byte is a "rejected" pattern with probability rate/256 */
static void fill(uint8_t *buf, size_t n, unsigned rate) {
    size_t i;
    for (i = 0; i < n; i++) {
        uint32_t r = rnd();
        uint8_t v = (uint8_t)(r >> 8);
        if ((r & 0xffu) < rate) {
            v |= (uint8_t)QRUOV_q;                   /* masked value == q: rejected */
        } else if ((v & QRUOV_q) == QRUOV_q) {
            v &= (uint8_t)~1u;                       /* make it an accepted value */
        }
        buf[i] = v;
    }
}

static int compare(size_t tau, size_t length, unsigned rate) {
    enum { MAXTAU = 40000 };
    static uint8_t ref[MAXTAU], ct[MAXTAU];
    static uint32_t work[MAXTAU];
    if (tau > MAXTAU) { printf("  test buffer too small\n"); return 1; }
    fill(ref, tau, rate);
    memcpy(ct, ref, tau);
    fastop_rejection_sample(ref, (int)tau, (int)length);
    fastop_rejection_sample_ct(ct, tau, length, work);
    if (tau != 0 && memcmp(ref, ct, tau) != 0) {
        printf("  sampler mismatch: tau = %zu, length = %zu, rate = %u/256\n", tau, length, rate);
        return 1;
    }
    return 0;
}

int main(void) {
    static const unsigned rates[] = { 0, 2, 8, 32, 128, 230, 256 };
    size_t tau, length, r, rep;
    int fails = test_sort();
    printf("qruov sampler (q = %d): sorting network vs qsort: %s\n", QRUOV_q, fails ? "FAIL" : "OK");
    for (r = 0; r < sizeof rates / sizeof rates[0]; r++) {
        int f = 0;
        for (tau = 0; tau <= 96; tau++) {
            for (length = 0; length <= tau; length++) f += compare(tau, length, rates[r]);
        }
        for (rep = 0; rep < 20; rep++) {             /* the real shapes of this parameter set */
            f += compare(QRUOV_tau_n2, QRUOV_n2, rates[r]);
            f += compare(QRUOV_tau_v, QRUOV_v, rates[r]);
            f += compare(QRUOV_tau_m, QRUOV_m, rates[r]);
        }
        printf("  rejection rate %3u/256: constant-time sampler == reference sampler: %s\n", rates[r], f ? "FAIL" : "OK");
        fails += f;
    }
    printf("%s\n", fails ? "QRUOV SAMPLER TESTS FAILED" : "ALL QRUOV SAMPLER TESTS PASSED");
    return fails ? 1 : 0;
}
