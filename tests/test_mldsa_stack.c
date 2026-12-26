/* libnewciphers - ML-DSA (FIPS 204): stack use of key generation, signing and verification.
 *
 * In the spirit of RustCrypto/signatures ml-dsa/tests/stack.rs: every operation of ML-DSA-44, -65
 * and -87 (keypair, keypair_internal, sign, sign_ctx_deterministic, verify of a valid and of a
 * modified signature) runs on a thread whose stack is STACK_LIMIT bytes, on both builds of the
 * library where the native one is selected (nc_mldsa_internal.h). Keys, messages and signatures
 * are outside that stack. A stack overflow crashes the program, so the test fails.
 *
 * The test also measures the peak: before each operation the thread paints PAINT_BYTES of its
 * stack below its own frame with a pattern; after the operation it counts the bytes the
 * operation overwrote (the deepest overwritten byte). The peaks are printed. The test fails if
 * an operation overwrote the whole painted area, that is if less than STACK_RESERVE bytes of
 * the limit are left (thread start, thread-local storage, the guard pages of Windows).
 *
 * Measured peaks in bytes, the largest over the three parameter sets and both builds
 * (keypair / sign / verify):
 *   STACK_MEASURED
 * STACK_LIMIT is chosen from these with a margin: see its definition.
 *
 * POSIX: pthread_attr_setstacksize. Windows: CreateThread with
 * STACK_SIZE_PARAM_IS_A_RESERVATION, so that the size is the whole reservation and not only the
 * initially committed part. Elsewhere the test is skipped (exit code 77, ctest SKIP_RETURN_CODE). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "nc_mldsa.h"
#include "nc_mldsa_internal.h"   /* private: which build runs (and nc_cpu.h, the feature mask) */

#if defined(_WIN32)
#include <windows.h>
#define HAVE_THREADS 1
#elif defined(__unix__) || defined(__APPLE__)
#include <pthread.h>
#include <unistd.h>
#define HAVE_THREADS 1
#else
#define HAVE_THREADS 0
#endif

/* -DSTACK_LIMIT=<bytes> overrides it, to try another size */
#ifndef STACK_LIMIT
#define STACK_LIMIT ((size_t)1024 * 1024)
#endif
#define STACK_RESERVE ((size_t)32 * 1024)
#define PAINT_BYTES (STACK_LIMIT - STACK_RESERVE)
#define PAINT 0xA5

#if defined(__GNUC__) || defined(__clang__)
/* not inlined (its frame must be the same for painting and for scanning) and not instrumented
 * by AddressSanitizer (no redzones in buf, no fake stack) */
#define PROBE_ATTR __attribute__((noinline, no_sanitize_address))
#else
#define PROBE_ATTR
#endif

/* probe_scan = 0: paints buf, returns 0. probe_scan = 1: returns the number of bytes at the top
 * of buf (towards the caller's frame; the stack grows downwards) that were overwritten since.
 * The mode is read from a volatile variable, not passed as an argument, so that the compiler
 * cannot make two specialised copies of the function with different frames. Scanning reads
 * what an earlier call (or the operation) left in that memory, on purpose. */
static volatile int probe_scan;
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wmaybe-uninitialized"
#pragma GCC diagnostic ignored "-Wuninitialized"
#endif
static PROBE_ATTR size_t probe(void) {
    volatile unsigned char buf[PAINT_BYTES];
    size_t i;
    if (!probe_scan) {
        for (i = 0; i < PAINT_BYTES; i++) buf[i] = PAINT;
        return 0;
    }
    for (i = 0; i < PAINT_BYTES && buf[i] == PAINT; i++) continue;
    return PAINT_BYTES - i;
}
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic pop
#endif
static void paint(void) { probe_scan = 0; (void)probe(); }
static size_t used(void) { probe_scan = 1; return probe(); }

typedef struct {
    const char *name;
    size_t pklen, sklen, siglen;
    int (*keypair)(uint8_t *, uint8_t *);
    int (*keypair_internal)(uint8_t *, uint8_t *, const uint8_t *);
    int (*sign)(uint8_t *, size_t *, const uint8_t *, size_t, const uint8_t *);
    int (*sign_ctx_det)(uint8_t *, size_t *, const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *);
    int (*verify)(const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *);
} ps_t;
#define PS(n) { "ML-DSA-" #n, NC_MLDSA_##n##_PUBLICKEYBYTES, NC_MLDSA_##n##_SECRETKEYBYTES, NC_MLDSA_##n##_BYTES, \
    nc_mldsa_##n##_keypair, nc_mldsa_##n##_keypair_internal, nc_mldsa_##n##_sign,                       \
    nc_mldsa_##n##_sign_ctx_deterministic, nc_mldsa_##n##_verify }
static const ps_t sets[] = { PS(44), PS(65), PS(87) };
#define NSETS (sizeof sets / sizeof sets[0])

enum { OP_KEYGEN, OP_SIGN, OP_VERIFY, NOPS };
static const char *const op_name[NOPS] = {"keypair", "sign", "verify"};

/* outside the small stack */
static uint8_t pk[NC_MLDSA_87_PUBLICKEYBYTES], sk[NC_MLDSA_87_SECRETKEYBYTES], sig[NC_MLDSA_87_BYTES];
static size_t peak[2][NSETS][NOPS];   /* [native][set][op] */
static int nbuilds, errors;

static void record(size_t *max, size_t n) {
    if (n > *max) *max = n;
}

static void run_set(int native, size_t si) {
    const ps_t *p = &sets[si];
    static const uint8_t msg[] = "message", ctx[] = "context";
    uint8_t xi[NC_MLDSA_SEEDBYTES];
    size_t *pp = peak[native][si], siglen = 0;
    int r;
    memset(xi, 7, sizeof xi);

    paint(); r = p->keypair(pk, sk); record(&pp[OP_KEYGEN], used());
    errors += r != 0;
    paint(); r = p->keypair_internal(pk, sk, xi); record(&pp[OP_KEYGEN], used());
    errors += r != 0;

    paint(); r = p->sign(sig, &siglen, msg, sizeof msg - 1, sk); record(&pp[OP_SIGN], used());
    errors += r != 0 || siglen != p->siglen;
    paint(); r = p->verify(sig, siglen, msg, sizeof msg - 1, pk); record(&pp[OP_VERIFY], used());
    errors += r != 0;

    paint(); r = p->sign_ctx_det(sig, &siglen, msg, sizeof msg - 1, ctx, sizeof ctx - 1, sk);
    record(&pp[OP_SIGN], used());
    errors += r != 0 || siglen != p->siglen;
    sig[p->siglen / 2] ^= 1;
    paint(); r = p->verify(sig, siglen, msg, sizeof msg - 1, pk); record(&pp[OP_VERIFY], used());
    errors += r == 0;   /* must reject */
}

/* the body of the small-stack thread */
static void run_all(void) {
    for (int b = 0; b < nbuilds; b++) {
        int native = nbuilds == 2 && b == 0;   /* with one build, it is the portable one */
        if (nbuilds == 2) {
            nc_cpu_internal_set_mask(native ? 0 : nc_mldsa_internal_native_need());
            errors += nc_mldsa_internal_native_selected() != native;
        }
        for (size_t i = 0; i < NSETS; i++) run_set(native, i);
    }
    nc_cpu_internal_set_mask(0);
}

#if defined(_WIN32)
static DWORD WINAPI thread_main(LPVOID a) {
    (void)a;
    run_all();
    return 0;
}
static int run_on_small_stack(void) {
    HANDLE h = CreateThread(NULL, STACK_LIMIT, thread_main, NULL, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    if (h == NULL) return 1;
    WaitForSingleObject(h, INFINITE);
    CloseHandle(h);
    return 0;
}
#elif HAVE_THREADS
static void *thread_main(void *a) {
    (void)a;
    run_all();
    return NULL;
}
static int run_on_small_stack(void) {
    pthread_attr_t at;
    pthread_t th;
    int e = pthread_attr_init(&at) != 0 || pthread_attr_setstacksize(&at, STACK_LIMIT) != 0 ||
            pthread_create(&th, &at, thread_main, NULL) != 0;
    if (!e) e = pthread_join(th, NULL) != 0;
    pthread_attr_destroy(&at);
    return e;
}
#endif

int main(void) {
    int fails = 0;
    setvbuf(stdout, NULL, _IONBF, 0);   /* keep the log if the thread overflows its stack */
#if !HAVE_THREADS
    printf("SKIP: no thread with a chosen stack size on this platform\n");
    return 77;
#else
    nbuilds = nc_mldsa_internal_native_selected() ? 2 : 1;
    printf("thread stack %zu bytes, painted %zu bytes; builds: %s%s\n", (size_t)STACK_LIMIT, (size_t)PAINT_BYTES,
           nc_mldsa_internal_backend_name(), nbuilds == 2 ? " and portable C" : "");
    if (run_on_small_stack() != 0) { printf("FAIL: could not run the thread\n"); return 1; }
    if (errors) { printf("FAIL: %d operations gave a wrong result\n", errors); fails++; }
    for (int b = 0; b < nbuilds; b++)
        for (size_t i = 0; i < NSETS; i++)
            for (int o = 0; o < NOPS; o++) {
                int native = nbuilds == 2 && b == 0;
                size_t u = peak[native][i][o];
                printf("%s %-7s %-8s peak stack %7zu bytes%s\n", sets[i].name, op_name[o],
                       native ? "native" : "portable", u,
                       u >= PAINT_BYTES ? "  FAIL: the whole painted area was used" : "");
                fails += u >= PAINT_BYTES;
            }
    printf(fails ? "FAILED\n" : "ALL OK\n");
    return fails ? 1 : 0;
#endif
}
