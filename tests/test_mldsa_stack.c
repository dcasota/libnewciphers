/* libnewciphers - ML-DSA (FIPS 204): stack use of key generation, signing and verification.
 *
 * In the spirit of RustCrypto/signatures ml-dsa/tests/stack.rs: every operation of ML-DSA-44, -65
 * and -87 (keypair, keypair_internal, sign, sign_ctx_deterministic, verify of a valid and of a
 * modified signature) runs on a thread whose stack is STACK_LIMIT bytes, on both builds of the
 * library where the native one is selected (nc_mldsa_internal.h). Keys, messages and signatures
 * are outside that stack. A stack overflow crashes the program, so the test fails.
 *
 * The test also measures the peak of each operation: the thread finds the bounds of its own stack
 * (pthread_getattr_np on Linux, pthread_get_stackaddr_np on macOS, VirtualQuery on Windows),
 * paints the part below its frame down to STACK_RESERVE bytes above the lowest address with a
 * pattern before each operation, and afterwards finds the deepest byte the operation changed.
 * The peaks are printed (elsewhere the bounds are unknown and only the limit is tested). The
 * test fails if an operation changed the whole painted area, that is if less than STACK_RESERVE
 * bytes of the stack were left (for thread start, thread-local storage and the guard pages of
 * Windows).
 *
 * Measured peaks in bytes, the largest over the three parameter sets (ML-DSA-87 in every case)
 * and both builds, with STACK_LIMIT = 1 MiB; CI run 52010757948 (gcc and clang on Linux
 * x86-64, gcc on Linux arm64, MinGW gcc on Windows x86-64, the default Release build and a Debug
 * build of each; clang RelWithDebInfo with AddressSanitizer and with
 * UndefinedBehaviorSanitizer):
 *                                     keypair   sign   sign_ctx_deterministic   verify
 *   Linux x86-64 gcc, Release          72967  113479          113255            75239
 *   Linux x86-64 gcc, Debug            73055  113279          112991            75519
 *   Linux x86-64 clang, Release        72775  113223          112935            75079
 *   Linux x86-64 clang, Debug          73199  113391          113071            75727
 *   Linux arm64 gcc, Release           72279  112855          112631            74583
 *   Linux arm64 gcc, Debug             72727  112903          112599            75191
 *   Windows x86-64 MinGW, Release      73647  113967          113743            75695
 *   Windows x86-64 MinGW, Debug        73191  113383          113095            75655
 *   Linux x86-64 clang, ASan           63311  112591          112495            73199
 *   Linux x86-64 clang, UBSan          73263  113455          113167            75503
 * MinGW gcc 13.2 on a Windows x86-64 workstation gave 113951 (Release) and 113391 (Debug) for
 * sign. The peak is set by mldsa-native's arrays (the matrix A and the vectors of signing), not
 * by the compiler: the largest peak, signing, differs by less than 1.3 % between all these
 * builds. STACK_LIMIT = 192 KiB is
 * 1.7 times the largest peak, 113967 bytes: about 78 KiB stay free, of which STACK_RESERVE is
 * kept unpainted, so the painted area (some 158 KiB) is 1.4 times the peak. It is a multiple of
 * 64 KiB, the granularity of a stack reservation on Windows.
 *
 * POSIX: pthread_attr_setstacksize. Windows: CreateThread with
 * STACK_SIZE_PARAM_IS_A_RESERVATION, so that the size is the whole reservation and not only the
 * initially committed part. Elsewhere the test is skipped (exit code 77, ctest SKIP_RETURN_CODE). */
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE   /* pthread_getattr_np */
#endif
#include <stdint.h>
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
#define STACK_LIMIT ((size_t)192 * 1024)
#endif
#define STACK_RESERVE ((size_t)32 * 1024)
#define PAINT 0xA5

#if defined(__GNUC__) || defined(__clang__)
/* not inlined (each needs a frame of its own, below the caller's) and not instrumented by
 * AddressSanitizer (they write and read stack memory that belongs to no live object) */
#define PROBE_ATTR __attribute__((noinline, no_sanitize_address))
#else
#define PROBE_ATTR
#endif

/* The painted area of the thread's stack: [paint_lo, paint_hi). paint_lo is STACK_RESERVE above
 * the lowest address of the stack; paint_hi is set below the frame of the caller of paint(). */
static unsigned char *paint_lo, *paint_hi;
static int measured;   /* 1 if the stack bounds are known */
static int exhausted;  /* operations that overwrote the whole painted area */

/* An address in the frame of a function called from the caller: just below the caller's frame. */
static PROBE_ATTR uintptr_t below_caller(void) {
    volatile unsigned char here = 0;
    uintptr_t a = (uintptr_t)&here;   /* only the number is used, after the frame is gone */
    return a;
}

/* The lowest address of the calling thread's stack, or NULL if unknown. */
static unsigned char *thread_stack_lo(void) {
#if defined(_WIN32)
    MEMORY_BASIC_INFORMATION mbi;
    volatile unsigned char here = 0;
    if (VirtualQuery((const void *)&here, &mbi, sizeof mbi) == 0) return NULL;
    return (unsigned char *)mbi.AllocationBase;   /* base of the stack reservation */
#elif defined(__linux__)
    pthread_attr_t at;
    void *addr = NULL;
    size_t size = 0;
    if (pthread_getattr_np(pthread_self(), &at) != 0) return NULL;
    if (pthread_attr_getstack(&at, &addr, &size) != 0) addr = NULL;
    pthread_attr_destroy(&at);
    return (unsigned char *)addr;
#elif defined(__APPLE__)
    pthread_t t = pthread_self();
    return (unsigned char *)pthread_get_stackaddr_np(t) - pthread_get_stacksize_np(t);
#else
    return NULL;
#endif
}

/* Fills [paint_lo, paint_hi) with PAINT, from the top down (on Windows every page below the
 * committed part of the stack is reached through the guard page, in order). paint_hi is 1 KiB
 * below the frame of this function, below any red zone. */
static PROBE_ATTR void paint(void) {
    if (!measured) return;
    paint_hi = (unsigned char *)(below_caller() - 1024);
    for (volatile unsigned char *q = paint_hi; q > paint_lo;) *--q = PAINT;
}

/* The number of bytes from paint_hi down to the deepest byte that is no longer PAINT: the stack
 * the operation since paint() used below the caller's frame (0 if not measured). */
static PROBE_ATTR size_t used(void) {
    volatile unsigned char *q = paint_lo;
    if (!measured) return 0;
    while (q < paint_hi && *q == PAINT) q++;
    exhausted += q == paint_lo;   /* not even the lowest painted byte is left */
    return (size_t)(paint_hi - (unsigned char *)q) + 1024;
}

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

enum { OP_KEYGEN, OP_SIGN, OP_SIGN_DET, OP_VERIFY, NOPS };
static const char *const op_name[NOPS] = {"keypair", "sign", "sign_det", "verify"};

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
    record(&pp[OP_SIGN_DET], used());
    errors += r != 0 || siglen != p->siglen;
    sig[p->siglen / 2] ^= 1;
    paint(); r = p->verify(sig, siglen, msg, sizeof msg - 1, pk); record(&pp[OP_VERIFY], used());
    errors += r == 0;   /* must reject */
}

/* the body of the small-stack thread */
static void run_all(void) {
    unsigned char *lo = thread_stack_lo();
    measured = lo != NULL && (uintptr_t)lo + STACK_RESERVE + 4096 < below_caller();
    if (measured) paint_lo = lo + STACK_RESERVE;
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
    printf("thread stack %zu bytes; builds: %s%s\n", (size_t)STACK_LIMIT, nc_mldsa_internal_backend_name(),
           nbuilds == 2 ? " and portable C" : "");
    if (run_on_small_stack() != 0) { printf("FAIL: could not run the thread\n"); return 1; }
    if (errors) { printf("FAIL: %d operations gave a wrong result\n", errors); fails++; }
    if (!measured) printf("the stack bounds of the thread are unknown here: peaks not measured\n");
    else printf("painted %zu bytes, from %zu bytes above the lowest address of the stack\n",
                (size_t)(paint_hi - paint_lo), (size_t)STACK_RESERVE);
    if (exhausted) {
        printf("FAIL: %d operations overwrote the whole painted area (less than %zu bytes of the stack left)\n",
               exhausted, (size_t)STACK_RESERVE);
        fails++;
    }
    for (int b = 0; b < nbuilds; b++)
        for (size_t i = 0; i < NSETS; i++)
            for (int o = 0; o < NOPS; o++) {
                int native = nbuilds == 2 && b == 0;
                size_t u = peak[native][i][o];
                if (measured)
                    printf("%s %-8s %-8s peak stack %7zu bytes\n", sets[i].name, op_name[o],
                           native ? "native" : "portable", u);
            }
    printf(fails ? "FAILED\n" : "ALL OK\n");
    return fails ? 1 : 0;
#endif
}
