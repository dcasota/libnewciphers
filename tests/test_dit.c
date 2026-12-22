/* libnewciphers: test of the Arm DIT entry wrappers (src/common/nc_dit.h).
 *
 * Built only for AArch64 with NC_ARM_DIT, as two programs from this file:
 *
 *   test_dit_wrappers  (NC_DIT_TEST_WRAPPERS)  nc_dit_wrappers.c compiled with NC_DIT_SELFTEST:
 *       the program holds the wrapper of EVERY public function and none of the library; where
 *       a wrapper would call its function it calls nc_dit_selftest_probe() of this file.  For
 *       each wrapper the test checks that the probe ran exactly once under that wrapper's
 *       name, that the value the probe returned came back to the caller, and, on a machine
 *       that reports DIT:
 *         - caller had DIT clear: DIT is set inside, clear again afterwards;
 *         - caller had DIT set:   DIT is set inside, still set afterwards;
 *         - DIT removed by the test mask of nc_cpu: the wrapper leaves the bit alone.
 *       This tests the generated code of every wrapper.  It does not test that the library
 *       was built with them; that is the second program.
 *
 *   test_dit_lib       (NC_DIT_TEST_LIB)       linked against the libraries:
 *         - link check: nc_dit_wrappers.c compiled with NC_DIT_LINKCHECK refers to every
 *           public function and to the library function behind it (suffix _nodit); the
 *           program links only if every library defines both, and the test checks that the
 *           two addresses differ for each of them;
 *         - end to end: nc_mlkem_768_keypair() calls the hook of nc_randombytes_set_hook()
 *           from inside the library; the hook reads DIT.  Same three cases as above.  An
 *           error return (nc_aead_aes_gcm_encrypt with a key length that does not exist)
 *           restores the caller's bit as well;
 *         - "bench" as first argument: the cost of a wrapper, printed, not judged.
 *
 * On a machine that does not report DIT (the Linux and Windows arm64 runners of GitHub) the
 * state checks are skipped and the program says so; everything else runs.  Exit code 0 = ok. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "nc_dit.h"

#if !NC_DIT_COMPILED
#error "test_dit is built for AArch64 with GCC or Clang only (CMakeLists.txt, NC_ARM_DIT)"
#endif

static int failures;
#define CHECK(cond, ...) \
    do { if (!(cond)) { failures++; if (failures <= 20) { printf("FAIL: " __VA_ARGS__); printf("\n"); } } } while (0)

static void dit_set(void)   { __asm__ volatile(".inst 0xd503415f"); }
static void dit_clear(void) { __asm__ volatile(".inst 0xd503405f"); }

/* 1 if the machine reports DIT (before any test mask). */
static int dit_reported(void) { return (nc_cpu_internal_detected() & NC_CPU_ARM_DIT) != 0; }

/* ------------------------------------------------------------------------------------------ */
#if defined(NC_DIT_TEST_WRAPPERS)

extern const struct nc_dit_selftest_entry { const char *name; void (*call)(void); int returns_value; }
    nc_dit_selftest_table[];
extern const unsigned nc_dit_selftest_count;
extern uintptr_t nc_dit_selftest_returned;

static const char *probe_name;   /* the wrapper that called the probe last */
static unsigned probe_calls;
static int probe_dit;            /* DIT as the probe saw it, -1 = not read */
static int probe_read;           /* read DIT in the probe? */
#define PROBE_VALUE ((uintptr_t)0x5a)

uintptr_t nc_dit_selftest_probe(const char *name)
{
    probe_name = name;
    probe_calls++;
    probe_dit = probe_read ? (int)nc_dit_read() : -1;
    return PROBE_VALUE;
}

static void run_all(const char *what, int have, int before, int expect_inside)
{
    unsigned bad = failures;
    for (unsigned i = 0; i < nc_dit_selftest_count; i++) {
        const struct nc_dit_selftest_entry *e = &nc_dit_selftest_table[i];
        if (have) { if (before) dit_set(); else dit_clear(); }
        probe_name = NULL; probe_calls = 0; probe_dit = -1; probe_read = have;
        nc_dit_selftest_returned = ~(uintptr_t)0;
        e->call();
        int after = have ? (int)nc_dit_read() : -1;
        CHECK(probe_calls == 1, "%s: %s: the function behind the wrapper ran %u times", what, e->name, probe_calls);
        CHECK(probe_name && !strcmp(probe_name, e->name), "%s: %s: wrapper called %s", what, e->name,
              probe_name ? probe_name : "(nothing)");
        CHECK(nc_dit_selftest_returned == (e->returns_value ? PROBE_VALUE : 0),
              "%s: %s: return value not passed on", what, e->name);
        if (have) {
            CHECK(probe_dit == expect_inside, "%s: %s: DIT inside the call is %d, expected %d", what, e->name,
                  probe_dit, expect_inside);
            CHECK(after == before, "%s: %s: DIT after the call is %d, the caller had %d", what, e->name, after, before);
        }
    }
    if (have) dit_clear();
    printf("%-58s %u wrappers, %u failures\n", what, nc_dit_selftest_count, failures - bad);
}

int main(void)
{
    int have = dit_reported();
    printf("DIT reported by nc_cpu on this machine: %s\n", have ? "yes" : "no");
    if (!have) {
        printf("  the checks of the DIT bit are SKIPPED here (the instructions are not executed where the\n"
               "  feature is not reported); the wrappers are still called and checked for what they call\n"
               "  and return\n");
        run_all("DIT not reported", 0, 0, 0);
    } else {
        run_all("caller has DIT clear: set inside, clear afterwards", 1, 0, 1);
        run_all("caller has DIT set: set inside, set afterwards", 1, 1, 1);
        uint32_t old = nc_cpu_internal_set_mask(NC_CPU_ARM_DIT);
        CHECK(!nc_cpu_has(NC_CPU_ARM_DIT), "the test mask did not remove DIT");
        run_all("DIT masked for the test, caller clear: untouched", 1, 0, 0);
        run_all("DIT masked for the test, caller set: untouched", 1, 1, 1);
        nc_cpu_internal_set_mask(old);
    }
    printf(failures ? "test_dit_wrappers: %d FAILURES\n" : "test_dit_wrappers: ok\n", failures);
    return failures ? 1 : 0;
}

/* ------------------------------------------------------------------------------------------ */
#elif defined(NC_DIT_TEST_LIB)

#include "nc_common.h"
#include "nc_mlkem.h"
#include "nc_aead.h"
#include "nc_x25519.h"
#if defined(_WIN32)
#include <windows.h>
#else
#include <time.h>
#endif

typedef void (*nc_dit_fn)(void);
extern const struct nc_dit_link_entry { const char *name; nc_dit_fn wrapper, function; } nc_dit_link_table[];
extern const unsigned nc_dit_link_count;
int nc_x25519_check_nonzero_nodit(const uint8_t ss[NC_X25519_BYTES]);

static int hook_calls, hook_dit, hook_read;
static int rng_hook(uint8_t *buf, size_t n)
{
    hook_calls++;
    hook_dit = hook_read ? (int)nc_dit_read() : -1;
    memset(buf, 0x42, n);   /* a fixed "random" value: this is a test of DIT, not of keys */
    return 0;
}

static void end_to_end(const char *what, int have, int before, int expect_inside)
{
    static uint8_t pk[NC_MLKEM_768_PUBLICKEYBYTES], sk[NC_MLKEM_768_SECRETKEYBYTES];
    uint8_t key[32] = {0}, nonce[12] = {0}, pt[16] = {0}, ct[16], tag[16];
    if (have) { if (before) dit_set(); else dit_clear(); }
    hook_calls = 0; hook_dit = -1; hook_read = have;
    int r = nc_mlkem_768_keypair(pk, sk);
    int after = have ? (int)nc_dit_read() : -1;
    CHECK(r == 0, "%s: nc_mlkem_768_keypair failed (%d)", what, r);
    CHECK(hook_calls > 0, "%s: the random-number hook was not called", what);
    if (have) {
        CHECK(hook_dit == expect_inside, "%s: DIT inside nc_mlkem_768_keypair is %d, expected %d", what, hook_dit, expect_inside);
        CHECK(after == before, "%s: DIT after nc_mlkem_768_keypair is %d, the caller had %d", what, after, before);
    }
    /* an error path: 17 is not an AES key length */
    r = nc_aead_aes_gcm_encrypt(key, 17, nonce, NULL, 0, pt, sizeof pt, ct, tag, 16);
    after = have ? (int)nc_dit_read() : -1;
    CHECK(r != 0, "%s: nc_aead_aes_gcm_encrypt accepted a 17-byte key", what);
    if (have) CHECK(after == before, "%s: DIT after a failed call is %d, the caller had %d", what, after, before);
    if (have) dit_clear();
    printf("%-58s hook called %d time(s)%s\n", what, hook_calls, have ? "" : ", DIT not read");
}

static double now_ns(void)
{
#if defined(_WIN32)
    LARGE_INTEGER f, c;
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&c);
    return (double)c.QuadPart * 1e9 / (double)f.QuadPart;
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e9 + (double)ts.tv_nsec;
#endif
}

/* The cost of a wrapper: one cheap public function (32 bytes ORed together), called through
 * its wrapper and directly, best of 15 batches.  Printed for the record, never judged: the
 * runners are shared machines. */
static double per_call(int (*fn)(const uint8_t *), const uint8_t *in)
{
    enum { N = 2000000, REP = 15 };
    volatile int sink = 0;
    double best = 0;
    for (int r = 0; r < REP; r++) {
        double t0 = now_ns();
        for (int i = 0; i < N; i++) sink += fn(in);
        double t = (now_ns() - t0) / N;
        if (r == 0 || t < best) best = t;
    }
    (void)sink;
    return best;
}

static void bench(int have)
{
    static const uint8_t in[32] = {1};
    printf("cost of one call of nc_x25519_check_nonzero (ns, best of 15 batches of 2,000,000 calls):\n");
    printf("  library function called directly (no wrapper)        %8.2f\n",
           per_call((int (*)(const uint8_t *))nc_x25519_check_nonzero_nodit, in));
    if (have) {
        dit_clear();
        printf("  through the wrapper, caller has DIT clear            %8.2f   (read, set, call, clear)\n",
               per_call((int (*)(const uint8_t *))nc_x25519_check_nonzero, in));
        dit_set();
        printf("  through the wrapper, caller has DIT set              %8.2f   (read, call)\n",
               per_call((int (*)(const uint8_t *))nc_x25519_check_nonzero, in));
        dit_clear();
        uint32_t old = nc_cpu_internal_set_mask(NC_CPU_ARM_DIT);
        printf("  through the wrapper, DIT masked for the test         %8.2f   (feature query, call)\n",
               per_call((int (*)(const uint8_t *))nc_x25519_check_nonzero, in));
        nc_cpu_internal_set_mask(old);
    } else {
        printf("  through the wrapper, DIT not reported                %8.2f   (feature query, call)\n",
               per_call((int (*)(const uint8_t *))nc_x25519_check_nonzero, in));
    }
}

int main(int argc, char **argv)
{
    int have = dit_reported();
    printf("DIT reported by nc_cpu on this machine: %s\n", have ? "yes" : "no");

    unsigned same = 0;
    for (unsigned i = 0; i < nc_dit_link_count; i++)
        if (!nc_dit_link_table[i].wrapper || !nc_dit_link_table[i].function ||
            nc_dit_link_table[i].wrapper == nc_dit_link_table[i].function) {
            same++;
            CHECK(0, "%s: no wrapper in front of the library function", nc_dit_link_table[i].name);
        }
    printf("link check: %u public functions, each with a wrapper and a library function of its own: %s\n",
           nc_dit_link_count, same ? "NO" : "yes");

    nc_randombytes_set_hook(rng_hook);
    if (!have) {
        printf("  the checks of the DIT bit are SKIPPED here (not reported)\n");
        end_to_end("DIT not reported", 0, 0, 0);
    } else {
        end_to_end("caller has DIT clear: set inside, clear afterwards", 1, 0, 1);
        end_to_end("caller has DIT set: set inside, set afterwards", 1, 1, 1);
        uint32_t old = nc_cpu_internal_set_mask(NC_CPU_ARM_DIT);
        end_to_end("DIT masked for the test, caller clear: untouched", 1, 0, 0);
        end_to_end("DIT masked for the test, caller set: untouched", 1, 1, 1);
        nc_cpu_internal_set_mask(old);
    }
    nc_randombytes_set_hook(NULL);

    if (argc > 1 && !strcmp(argv[1], "bench")) bench(have);
    printf(failures ? "test_dit_lib: %d FAILURES\n" : "test_dit_lib: ok\n", failures);
    return failures ? 1 : 0;
}

#else
#error "define NC_DIT_TEST_WRAPPERS or NC_DIT_TEST_LIB"
#endif
