/* libnewciphers - ML-DSA running times on the two builds of mldsa-native (CTest mldsa_bench).
 *
 * For ML-DSA-44/65/87: key generation from a seed (keypair_internal), deterministic signing of a
 * 32-byte message with an empty context (sign_ctx_deterministic) and verification (verify), each
 * on the native build (x86-64 AVX2 / AArch64 Neon, if it is selected on this machine) and on the
 * portable build (the native build's CPU features masked, nc_mldsa_internal.h). Every operation
 * is timed on its own with a monotonic clock; the table gives the median and the mean in
 * microseconds and the ratio portable / native of the medians. Signing time varies with the
 * number of rejection rounds: every signature is of another message, so the median and the
 * mean are over that distribution, the same messages on both builds.
 *
 * It also prints what the machine is (processor name as the system reports it, the CPU features
 * the library uses), so that a log identifies the hardware the numbers were measured on. It is a
 * measurement, not a test of speed: it fails only if an operation fails or a signature does not
 * verify, never because of a time. Running times depend on the machine and its load; a shared
 * CI runner gives an indication, not a benchmark result. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(_WIN32)
#if !defined(_WIN32_WINNT)
#define _WIN32_WINNT 0x0600   /* RegGetValueA: Windows Vista and later */
#endif
#include <windows.h>
#else
#include <time.h>
#endif
#if defined(__APPLE__)
#include <sys/types.h>
#include <sys/sysctl.h>
#endif
#if (defined(__GNUC__) || defined(__clang__)) && (defined(__x86_64__) || defined(__i386__))
#include <cpuid.h>
#endif
#include "nc_mldsa.h"
#include "nc_mldsa_internal.h"

#define ITER 200 /* timed operations per (operation, parameter set, build) */

/* ---- clock ---- */
static double now_us(void) {
#if defined(_WIN32)
    static LARGE_INTEGER f;
    LARGE_INTEGER c;
    if (f.QuadPart == 0) QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&c);
    return (double)c.QuadPart * 1e6 / (double)f.QuadPart;
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e6 + (double)ts.tv_nsec / 1e3;
#endif
}

/* ---- what the machine is ---- */
static void print_processor(void) {
    char name[160] = "";
#if (defined(__GNUC__) || defined(__clang__)) && (defined(__x86_64__) || defined(__i386__))
    unsigned r[12];
    if (__get_cpuid_max(0x80000000u, NULL) >= 0x80000004u) {
        for (unsigned i = 0; i < 3; i++) __cpuid(0x80000002u + i, r[4 * i], r[4 * i + 1], r[4 * i + 2], r[4 * i + 3]);
        memcpy(name, r, sizeof r);
        name[sizeof r] = '\0';
    }
#elif defined(__APPLE__)
    size_t n = sizeof name - 1;
    if (sysctlbyname("machdep.cpu.brand_string", name, &n, NULL, 0) != 0) name[0] = '\0';
    else name[n < sizeof name ? n : sizeof name - 1] = '\0';
#elif defined(_WIN32)
    DWORD n = (DWORD)sizeof name;
    if (RegGetValueA(HKEY_LOCAL_MACHINE, "HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0",
                     "ProcessorNameString", RRF_RT_REG_SZ, NULL, name, &n) != ERROR_SUCCESS)
        name[0] = '\0';
#elif defined(__linux__)
    /* AArch64 Linux has no model name; the implementer and part numbers identify the core
     * (Arm's "Main ID Register" values, e.g. 0x41 / 0xd49 = Arm Neoverse N2). */
    FILE *f = fopen("/proc/cpuinfo", "r");
    char line[256], impl[32] = "?", part[32] = "?";
    if (f != NULL) {
        while (fgets(line, sizeof line, f) != NULL) {
            char *v = strchr(line, ':');
            if (v == NULL) continue;
            v += 2;
            v[strcspn(v, "\r\n")] = '\0';
            if (!strncmp(line, "CPU implementer", 15) && impl[0] == '?') snprintf(impl, sizeof impl, "%s", v);
            if (!strncmp(line, "CPU part", 8) && part[0] == '?') snprintf(part, sizeof part, "%s", v);
        }
        fclose(f);
    }
    snprintf(name, sizeof name, "CPU implementer %s, CPU part %s (/proc/cpuinfo)", impl, part);
#endif
    {   /* x86 brand strings are padded with leading spaces */
        char *s = name;
        while (*s == ' ') s++;
        printf("processor: %s\n", *s ? s : "(not reported)");
    }
}

/* ---- the parameter sets ---- */
typedef struct {
    const char *name;
    size_t pklen, sklen, siglen;
    int (*keypair_internal)(uint8_t *, uint8_t *, const uint8_t *);
    int (*sign_det)(uint8_t *, size_t *, const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *);
    int (*verify)(const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *);
} ps_t;
#define PS(n) { "ML-DSA-" #n, NC_MLDSA_##n##_PUBLICKEYBYTES, NC_MLDSA_##n##_SECRETKEYBYTES, NC_MLDSA_##n##_BYTES, \
    nc_mldsa_##n##_keypair_internal, nc_mldsa_##n##_sign_ctx_deterministic, nc_mldsa_##n##_verify }
static const ps_t sets[] = { PS(44), PS(65), PS(87) };

static int cmp_double(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

typedef struct { double median, mean; } stat_t;
static stat_t stats(double *t, size_t n) {
    stat_t s = {0, 0};
    for (size_t i = 0; i < n; i++) s.mean += t[i];
    s.mean /= (double)n;
    qsort(t, n, sizeof *t, cmp_double);
    s.median = n % 2 ? t[n / 2] : (t[n / 2 - 1] + t[n / 2]) / 2;
    return s;
}

/* One parameter set on the build currently selected: res[0..2] = keygen, sign, verify. */
static int measure(const ps_t *p, stat_t res[3]) {
    uint8_t *pk = malloc(p->pklen), *sk = malloc(p->sklen), *sig = malloc(p->siglen);
    double *t = malloc(ITER * sizeof *t), a;
    uint8_t seed[NC_MLDSA_SEEDBYTES], msg[32];
    size_t siglen = 0;
    int fails = 0;
    if (!pk || !sk || !sig || !t) { fails = 1; goto out; }
    /* warm-up: caches, branch predictors, frequency */
    memset(seed, 0x11, sizeof seed);
    memset(msg, 0x22, sizeof msg);
    for (int i = 0; i < 10; i++) {
        fails |= p->keypair_internal(pk, sk, seed) != 0;
        fails |= p->sign_det(sig, &siglen, msg, sizeof msg, NULL, 0, sk) != 0;
        fails |= p->verify(sig, siglen, msg, sizeof msg, pk) != 0;
    }
    for (int i = 0; i < ITER; i++) {
        memset(seed, 0, sizeof seed);
        memcpy(seed, &i, sizeof i);
        a = now_us();
        fails |= p->keypair_internal(pk, sk, seed) != 0;
        t[i] = now_us() - a;
    }
    res[0] = stats(t, ITER);
    for (int i = 0; i < ITER; i++) {
        memset(msg, 0, sizeof msg);
        memcpy(msg, &i, sizeof i);
        a = now_us();
        fails |= p->sign_det(sig, &siglen, msg, sizeof msg, NULL, 0, sk) != 0;
        t[i] = now_us() - a;
    }
    res[1] = stats(t, ITER);
    for (int i = 0; i < ITER; i++) {
        a = now_us();
        fails |= p->verify(sig, siglen, msg, sizeof msg, pk) != 0;   /* the last signature */
        t[i] = now_us() - a;
    }
    res[2] = stats(t, ITER);
out:
    free(pk); free(sk); free(sig); free(t);
    return fails;
}

int main(void) {
    static const char *OPS[3] = {"keygen", "sign", "verify"};
    stat_t r[3][2][3];   /* set, build (0 = portable, 1 = native), operation */
    int fails = 0, native = nc_mldsa_internal_native_selected();
    char cpu[256];
    print_processor();
    nc_cpu_features(cpu, sizeof cpu);
    printf("cpu features in use: %s\n", cpu[0] ? cpu : "(none)");
    printf("native build: %s; automatic selection: %s\n",
           nc_mldsa_internal_native_built() ? "present" : "not present", nc_mldsa_internal_backend_name());
    printf("%d timed operations per row; microseconds per operation; sign = sign_ctx_deterministic, "
           "32-byte message, empty context\n", ITER);
    for (int b = native ? 1 : 0; b >= 0; b--) {
        nc_cpu_internal_set_mask(b ? 0 : nc_mldsa_internal_native_need());
        if (nc_mldsa_internal_native_selected() != b) { printf("FAIL: cannot select build %d\n", b); return 1; }
        for (size_t i = 0; i < 3; i++) fails += measure(&sets[i], r[i][b]);
    }
    nc_cpu_internal_set_mask(0);
    printf("\n| Parameter set | Operation | %s median | %s mean | portable median | portable mean | portable / native |\n",
           native ? nc_mldsa_internal_backend_name() : "(no native)", native ? "native" : "-");
    printf("|---|---|---:|---:|---:|---:|---:|\n");
    for (size_t i = 0; i < 3; i++)
        for (int o = 0; o < 3; o++) {
            if (native)
                printf("| %s | %s | %.1f | %.1f | %.1f | %.1f | %.2f |\n", sets[i].name, OPS[o], r[i][1][o].median,
                       r[i][1][o].mean, r[i][0][o].median, r[i][0][o].mean, r[i][0][o].median / r[i][1][o].median);
            else
                printf("| %s | %s | - | - | %.1f | %.1f | - |\n", sets[i].name, OPS[o], r[i][0][o].median, r[i][0][o].mean);
        }
    printf(fails ? "FAILED: an operation failed\n" : "done\n");
    return fails ? 1 : 0;
}
