/* Tests of the CPU feature detection of the shared core (src/common/nc_cpu.c).
 *
 *   test_cpu               the environment as it is (NC_CPU_DISABLE normally unset)
 *   test_cpu env-list      puts NC_CPU_DISABLE=" AVX2 , sha2,\tPCLMULQDQ,," into its own environment
 *   test_cpu env-invalid   puts NC_CPU_DISABLE="avx2,bogus" there: not understood -> everything off
 *
 * The variable is read once per process, at the first feature query, so the program sets it
 * before it calls the library for the first time, and each setting is a run of its own.
 *
 * The program PRINTS what was detected.  On the CI runners that output is the evidence of what
 * each of the six release platforms reports; it does not fail because a machine lacks a
 * feature.  What it checks:
 *   1. first use from several threads at once: every thread gets the same answer
 *   2. the detected set is consistent (AVX2 only with AVX, ...), contains only bits of this
 *      architecture, and contains everything the compiler was told to assume (a binary built
 *      with -mavx2 that runs at all is on a machine with AVX2)
 *   3. the NC_CPU_DISABLE parser, and that the usable set is exactly "detected minus the
 *      variable, minus what builds on the removed features"; the variable cannot remove DIT
 *   4. the test mask: removes, never adds, replaces the previous mask, can be restored
 *   5. the public nc_cpu_features(): content, length, truncation */
#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE 1
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "nc_common.h"
#include "nc_cpu.h"

#if defined(_WIN32)
#include <windows.h>
#else
#include <pthread.h>
#endif

static int failures = 0;
#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            printf("FAIL line %d: %s\n", __LINE__, #cond);                   \
            failures++;                                                      \
        }                                                                    \
    } while (0)

#define ENV_NAME "NC_CPU_DISABLE"
#define X86_BITS 0x0000FFFFu
#define ARM_BITS 0x007F0000u

/* ---- environment of this process ---- */
static void env_set(const char *value)
{
#if defined(_WIN32)
    CHECK(SetEnvironmentVariableA(ENV_NAME, value) != 0);
#else
    CHECK(setenv(ENV_NAME, value, 1) == 0);
#endif
}

/* the value as the library will read it; NULL if unset (or empty on Windows) */
static const char *env_get(char *buf, size_t buflen)
{
#if defined(_WIN32)
    DWORD n = GetEnvironmentVariableA(ENV_NAME, buf, (DWORD)buflen);
    if (n == 0) return NULL;
    if (n >= buflen) return "(too long)";      /* not a valid list: parsed as "everything" */
    return buf;
#else
    (void)buf; (void)buflen;
    return getenv(ENV_NAME);
#endif
}

/* ---- the rules, stated a second time, independently of nc_cpu.c ---- */
static const struct { uint32_t feature, needs; } NEEDS[] = {
    { NC_CPU_X86_SSSE3, NC_CPU_X86_SSE2 },   { NC_CPU_X86_SSE41, NC_CPU_X86_SSSE3 },
    { NC_CPU_X86_AES, NC_CPU_X86_SSE2 },     { NC_CPU_X86_PCLMULQDQ, NC_CPU_X86_SSE2 },
    { NC_CPU_X86_SHA, NC_CPU_X86_SSE2 },     { NC_CPU_X86_AVX, NC_CPU_X86_SSE2 },
    { NC_CPU_X86_AVX2, NC_CPU_X86_AVX },
    { NC_CPU_X86_VAES, NC_CPU_X86_AVX2 },    { NC_CPU_X86_VAES, NC_CPU_X86_AES },
    { NC_CPU_X86_VPCLMULQDQ, NC_CPU_X86_AVX2 }, { NC_CPU_X86_VPCLMULQDQ, NC_CPU_X86_PCLMULQDQ },
    { NC_CPU_ARM_AES, NC_CPU_ARM_NEON },     { NC_CPU_ARM_PMULL, NC_CPU_ARM_NEON },
    { NC_CPU_ARM_SHA2, NC_CPU_ARM_NEON },    { NC_CPU_ARM_SHA512, NC_CPU_ARM_NEON },
    { NC_CPU_ARM_SHA3, NC_CPU_ARM_NEON },
};
#define N_NEEDS (sizeof NEEDS / sizeof NEEDS[0])

static int consistent(uint32_t set)
{
    size_t i;
    if (set & ~NC_CPU_ALL) return 0;
    for (i = 0; i < N_NEEDS; i++)
        if ((set & NEEDS[i].feature) && !(set & NEEDS[i].needs)) return 0;
    return 1;
}

/* `set` without `removed` and without everything that then lacks something it needs */
static uint32_t without(uint32_t set, uint32_t removed)
{
    size_t i, round;
    set &= ~removed;
    for (round = 0; round < N_NEEDS; round++)
        for (i = 0; i < N_NEEDS; i++)
            if ((set & NEEDS[i].feature) && !(set & NEEDS[i].needs)) set &= ~NEEDS[i].feature;
    return set;
}

#if defined(__linux__) && (defined(__x86_64__) || defined(__aarch64__))
/* The kernel's own list, as a second opinion: the features of this architecture that the first
 * "flags" (x86) or "Features" (arm64) line of /proc/cpuinfo names.  Returns 0 if there is no
 * such line (no /proc, or an emulator that shows the cpuinfo of another architecture). */
static int linux_cpuinfo(uint32_t *set)
{
#if defined(__x86_64__)
    const char *key = "flags";
    const uint32_t arch = X86_BITS;
#else
    const char *key = "Features";
    const uint32_t arch = ARM_BITS;
#endif
    static char line[32768];
    FILE *f = fopen("/proc/cpuinfo", "r");
    int found = 0;
    if (f == NULL) return 0;
    while (!found && fgets(line, sizeof line, f) != NULL) {
        char *p = strchr(line, ':'), *tok;
        if (strncmp(line, key, strlen(key)) || p == NULL) continue;
        found = 1;
        *set = 0;
        for (tok = strtok(p + 1, " \t\r\n"); tok != NULL; tok = strtok(NULL, " \t\r\n")) {
            uint32_t bit;
            for (bit = 1; bit != 0 && bit <= NC_CPU_ALL; bit <<= 1) {
                const char *name = (bit & arch) ? nc_cpu_internal_name(bit) : NULL;
                if (name != NULL && !strcmp(name, tok)) *set |= bit;
            }
        }
    }
    fclose(f);
    return found;
}
#endif

static void print_set(const char *label, uint32_t set)
{
    char buf[256];
    size_t n = nc_cpu_internal_format(set, buf, sizeof buf);
    CHECK(n < sizeof buf);
    printf("%-34s %s\n", label, n ? buf : "(none)");
}

/* ---- 1. first use from several threads ---- */
#define THREADS 8
static uint32_t thread_result[THREADS];
#if defined(_WIN32)
static HANDLE start_event;
static DWORD WINAPI first_use(LPVOID arg)
{
    WaitForSingleObject(start_event, INFINITE);
    *(uint32_t *)arg = nc_cpu_internal_features() | 0x80000000u;
    return 0;
}
static void test_first_use(void)
{
    HANDLE t[THREADS];
    int i;
    start_event = CreateEventA(NULL, TRUE, FALSE, NULL);     /* manual reset: releases all */
    CHECK(start_event != NULL);
    if (start_event == NULL) return;
    for (i = 0; i < THREADS; i++) {
        t[i] = CreateThread(NULL, 0, first_use, &thread_result[i], 0, NULL);
        CHECK(t[i] != NULL);
    }
    SetEvent(start_event);
    for (i = 0; i < THREADS; i++)
        if (t[i] != NULL) { WaitForSingleObject(t[i], INFINITE); CloseHandle(t[i]); }
    CloseHandle(start_event);
}
#else
static pthread_mutex_t start_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t start_cond = PTHREAD_COND_INITIALIZER;
static int start_go;
static void *first_use(void *arg)
{
    pthread_mutex_lock(&start_lock);
    while (!start_go) pthread_cond_wait(&start_cond, &start_lock);
    pthread_mutex_unlock(&start_lock);
    *(uint32_t *)arg = nc_cpu_internal_features() | 0x80000000u;
    return NULL;
}
static void test_first_use(void)
{
    pthread_t t[THREADS];
    int i, started[THREADS];
    for (i = 0; i < THREADS; i++) {
        started[i] = pthread_create(&t[i], NULL, first_use, &thread_result[i]) == 0;
        CHECK(started[i]);
    }
    pthread_mutex_lock(&start_lock);
    start_go = 1;
    pthread_cond_broadcast(&start_cond);
    pthread_mutex_unlock(&start_lock);
    for (i = 0; i < THREADS; i++)
        if (started[i]) pthread_join(t[i], NULL);
}
#endif

/* ---- 3. the parser ---- */
static void test_parser(void)
{
    static const struct { const char *text; uint32_t mask; } T[] = {
        { "", 0 },
        { " ", 0 },
        { ",", 0 },
        { " , ,\t,", 0 },
        { "avx2", NC_CPU_X86_AVX2 },
        { "AVX2", NC_CPU_X86_AVX2 },
        { "  Avx2\t", NC_CPU_X86_AVX2 },
        { "avx2,avx2", NC_CPU_X86_AVX2 },
        { "aes", NC_CPU_X86_AES | NC_CPU_ARM_AES },                 /* one name, both architectures */
        { "sse4_1,sha_ni,asimd", NC_CPU_X86_SSE41 | NC_CPU_X86_SHA | NC_CPU_ARM_NEON },
        { "pclmulqdq , pmull", NC_CPU_X86_PCLMULQDQ | NC_CPU_ARM_PMULL },
        { "rdrand,rdseed,adx,bmi1,bmi2", NC_CPU_X86_RDRAND | NC_CPU_X86_RDSEED | NC_CPU_X86_ADX |
                                         NC_CPU_X86_BMI1 | NC_CPU_X86_BMI2 },
        { "POPCNT", NC_CPU_X86_POPCNT },
        { "sha2,sha512,sha3", NC_CPU_ARM_SHA2 | NC_CPU_ARM_SHA512 | NC_CPU_ARM_SHA3 },
        { "all", NC_CPU_ENV_MASKABLE },
        { "ALL", NC_CPU_ENV_MASKABLE },
        { "avx2, all", NC_CPU_ENV_MASKABLE },
        /* not understood: everything the variable may remove */
        { "dit", NC_CPU_ENV_MASKABLE },                             /* DIT cannot be named here */
        { "avx512f", NC_CPU_ENV_MASKABLE },
        { "avx2,bogus", NC_CPU_ENV_MASKABLE },
        { "avx2;aes", NC_CPU_ENV_MASKABLE },
        { "avx 2", NC_CPU_ENV_MASKABLE },
        { "avx2=0", NC_CPU_ENV_MASKABLE },
        { "-avx2", NC_CPU_ENV_MASKABLE },
        { "none", NC_CPU_ENV_MASKABLE },
        { "0", NC_CPU_ENV_MASKABLE },
        { "sse4.1", NC_CPU_ENV_MASKABLE },
        { "al", NC_CPU_ENV_MASKABLE },
        { "alll", NC_CPU_ENV_MASKABLE },
        { "avx2\n", NC_CPU_ENV_MASKABLE },
    };
    char longtext[300];
    size_t i;
    uint32_t bit;
    CHECK(nc_cpu_internal_parse_disable(NULL) == 0);
    for (i = 0; i < sizeof T / sizeof T[0]; i++) {
        uint32_t got = nc_cpu_internal_parse_disable(T[i].text);
        if (got != T[i].mask) {
            printf("FAIL: parse(\"%s\") = 0x%08lx, expected 0x%08lx\n", T[i].text,
                   (unsigned long)got, (unsigned long)T[i].mask);
            failures++;
        }
    }
    /* length limit: 255 characters are read, 256 are "not understood" */
    memset(longtext, ',', sizeof longtext);
    memcpy(longtext, "avx2", 4);
    longtext[255] = '\0';
    CHECK(nc_cpu_internal_parse_disable(longtext) == NC_CPU_X86_AVX2);
    longtext[255] = ',';
    longtext[256] = '\0';
    CHECK(nc_cpu_internal_parse_disable(longtext) == NC_CPU_ENV_MASKABLE);
    /* every feature has exactly one name; the parser knows it, except for DIT */
    for (bit = 1; bit != 0 && bit <= NC_CPU_ALL; bit <<= 1) {
        const char *name = nc_cpu_internal_name(bit);
        if (!(bit & NC_CPU_ALL)) { CHECK(name == NULL); continue; }
        CHECK(name != NULL);
        if (name == NULL) continue;
        if (bit == NC_CPU_ARM_DIT) CHECK(nc_cpu_internal_parse_disable(name) == NC_CPU_ENV_MASKABLE);
        else CHECK((nc_cpu_internal_parse_disable(name) & bit) == bit &&
                   nc_cpu_internal_parse_disable(name) != NC_CPU_ENV_MASKABLE);
    }
    CHECK(nc_cpu_internal_name(0) == NULL);
    CHECK(nc_cpu_internal_name(NC_CPU_X86_AVX | NC_CPU_X86_AVX2) == NULL);
    CHECK(nc_cpu_internal_name(1u << 31) == NULL);
    CHECK(!(NC_CPU_ENV_MASKABLE & NC_CPU_ARM_DIT) && (NC_CPU_ENV_MASKABLE | NC_CPU_ARM_DIT) == NC_CPU_ALL);
    CHECK((X86_BITS | ARM_BITS) == NC_CPU_ALL);
}

/* ---- 4. the test mask ---- */
static void test_mask(uint32_t detected, uint32_t base)
{
    uint32_t bit, prev;
    CHECK(nc_cpu_internal_set_mask(0) == 0);                 /* nothing was set before */
    for (bit = 1; bit != 0 && bit <= NC_CPU_ALL; bit <<= 1) {
        uint32_t f;
        if (!(bit & NC_CPU_ALL)) continue;
        nc_cpu_internal_set_mask(bit);
        f = nc_cpu_internal_features();
        CHECK(!(f & bit));                                   /* removed */
        CHECK(!nc_cpu_has(bit));
        CHECK((f & ~base) == 0);                             /* nothing added */
        CHECK(f == without(base, bit));                      /* exactly it and what builds on it */
        CHECK(consistent(f));
        CHECK(nc_cpu_internal_detected() == detected);       /* detection is not touched */
    }
    /* a mask replaces the previous one, and the previous one is returned (expanded) */
    nc_cpu_internal_set_mask(NC_CPU_X86_AVX | NC_CPU_ARM_AES);
    prev = nc_cpu_internal_set_mask(NC_CPU_X86_BMI2);
    CHECK((prev & (NC_CPU_X86_AVX | NC_CPU_X86_AVX2 | NC_CPU_X86_VAES | NC_CPU_ARM_AES)) ==
          (NC_CPU_X86_AVX | NC_CPU_X86_AVX2 | NC_CPU_X86_VAES | NC_CPU_ARM_AES));
    CHECK(nc_cpu_internal_features() == without(base, NC_CPU_X86_BMI2));
    CHECK(nc_cpu_internal_set_mask(prev) == NC_CPU_X86_BMI2);
    CHECK(nc_cpu_internal_features() == without(base, NC_CPU_X86_AVX | NC_CPU_ARM_AES));
    /* everything off; bits that are no features are ignored */
    nc_cpu_internal_set_mask(0xFFFFFFFFu);
    CHECK(nc_cpu_internal_features() == 0);
    CHECK(nc_cpu_has(0) == 1);
    CHECK(nc_cpu_has(NC_CPU_X86_SSE2) == 0 && nc_cpu_has(NC_CPU_ARM_NEON) == 0);
    CHECK(nc_cpu_features(NULL, 0) == 0);
    CHECK(nc_cpu_internal_set_mask(NC_CPU_ALL) == NC_CPU_ALL);
    CHECK(nc_cpu_internal_features() == 0);
    /* masking what the machine does not have changes nothing, and adds nothing */
    nc_cpu_internal_set_mask(NC_CPU_ALL & ~detected);
    CHECK(nc_cpu_internal_features() == base);
    /* DIT: the test mask can remove it (the environment variable cannot) */
    nc_cpu_internal_set_mask(NC_CPU_ARM_DIT);
    CHECK(nc_cpu_internal_features() == (base & ~NC_CPU_ARM_DIT));
    nc_cpu_internal_set_mask(0);
    CHECK(nc_cpu_internal_features() == base);
}

/* ---- 5. the public function ---- */
static void test_public(uint32_t features)
{
    char expect[256], buf[256], small[8];
    size_t want = nc_cpu_internal_format(features, expect, sizeof expect), n, i;
    uint32_t bit, seen = 0;
    const char *p;
    CHECK(want < sizeof expect);
    CHECK(nc_cpu_features(NULL, 0) == want);
    memset(buf, 'x', sizeof buf);
    CHECK(nc_cpu_features(buf, sizeof buf) == want);
    CHECK(strlen(buf) == want && !strcmp(buf, expect));
    for (i = want + 1; i < sizeof buf; i++) CHECK(buf[i] == 'x');        /* nothing beyond the NUL */
    /* exact fit, one short, tiny, and a size of 1 */
    memset(buf, 'x', sizeof buf);
    CHECK(nc_cpu_features(buf, want + 1) == want && !strcmp(buf, expect) && buf[want + 1] == 'x');
    if (want > 0) {
        memset(buf, 'x', sizeof buf);
        CHECK(nc_cpu_features(buf, want) == want);
        CHECK(strlen(buf) == want - 1 && !strncmp(buf, expect, want - 1) && buf[want] == 'x');
    }
    memset(small, 'x', sizeof small);
    n = nc_cpu_features(small, 4);
    CHECK(n == want && strlen(small) == (want < 3 ? want : 3) && !strncmp(small, expect, strlen(small)));
    CHECK(small[4] == 'x');
    memset(small, 'x', sizeof small);
    CHECK(nc_cpu_features(small, 1) == want && small[0] == '\0' && small[1] == 'x');
    /* the list parses back into the same set: single spaces, known names, bit order */
    for (p = expect; *p; ) {
        const char *e = strchr(p, ' ');
        size_t len = e ? (size_t)(e - p) : strlen(p);
        uint32_t found = 0;
        CHECK(len > 0);
        for (bit = 1; bit != 0 && bit <= NC_CPU_ALL; bit <<= 1) {
            const char *name = nc_cpu_internal_name(bit);
            if (name && (features & bit) && !(seen & bit) && strlen(name) == len && !strncmp(name, p, len)) {
                found = bit;
                break;
            }
        }
        CHECK(found != 0 && found > seen);
        seen |= found;
        p += len;
        if (*p == ' ') { p++; CHECK(*p != '\0' && *p != ' '); }
    }
    CHECK(seen == features);
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "";
    char envbuf[600];
    const char *env;
    uint32_t detected, features, parsed, expect;
    int env_mode, i;

    if (!strcmp(mode, "env-list")) env_set(" AVX2 , sha2,\tPCLMULQDQ,,");
    else if (!strcmp(mode, "env-invalid")) env_set("avx2,bogus");
    else if (*mode) { printf("usage: test_cpu [env-list | env-invalid]\n"); return 2; }
    env = env_get(envbuf, sizeof envbuf);

    /* 1. the first call into the library, from THREADS threads at once */
    test_first_use();
    features = nc_cpu_internal_features();
    for (i = 0; i < THREADS; i++) CHECK(thread_result[i] == (features | 0x80000000u));
    detected = nc_cpu_internal_detected();
    env_mode = nc_cpu_internal_env_mode();

#if defined(__x86_64__)
    printf("architecture:                      x86_64\n");
#elif defined(__aarch64__)
    printf("architecture:                      aarch64\n");
#else
    printf("architecture:                      other (no detection)\n");
#endif
#if defined(__clang__)
    printf("compiler:                          clang %s\n", __clang_version__);
#elif defined(__GNUC__)
    printf("compiler:                          gcc %s\n", __VERSION__);
#else
    printf("compiler:                          other (no detection)\n");
#endif
    print_set("detected (CPU and OS):", detected);
    printf("%-34s %s\n", ENV_NAME ":", env ? env : "(not set)");
    printf("%-34s %s\n", "environment variable is:",
           env_mode == 1 ? "read" : env_mode == 2 ? "ignored (privileged process)" : "ignored (built with NC_CPU_ENV=OFF)");
    print_set("usable (after " ENV_NAME "):", features);
    print_set("removed by " ENV_NAME ":", detected & ~features);

#if defined(__linux__) && (defined(__x86_64__) || defined(__aarch64__))
    {
        uint32_t kernel = 0;
        if (linux_cpuinfo(&kernel)) {
            print_set("/proc/cpuinfo names of these:", kernel);
            printf("%-34s %s\n", "detected and /proc/cpuinfo:", kernel == detected ? "agree" : "DIFFER");
#if defined(__aarch64__)
            /* arm64: both come from the kernel's hwcaps, so they must agree.  (x86: printed
             * only; the kernel may hide a flag that CPUID still shows, e.g. after clearcpuid.) */
            CHECK(kernel == detected);
#endif
        } else {
            printf("%-34s %s\n", "/proc/cpuinfo:", "no feature line for this architecture");
        }
    }
#endif

    /* 2. consistency of what was detected */
    CHECK(env_mode == 0 || env_mode == 1 || env_mode == 2);
    CHECK(consistent(detected));
    CHECK(consistent(features));
    CHECK((features & ~detected) == 0);
#if defined(__x86_64__)
    CHECK((detected & ~X86_BITS) == 0);
#if defined(__GNUC__) || defined(__clang__)
    CHECK(detected & NC_CPU_X86_SSE2);                       /* part of the x86-64 base */
#endif
#elif defined(__aarch64__)
    CHECK((detected & ~ARM_BITS) == 0);
#if (defined(__GNUC__) || defined(__clang__)) && (defined(__linux__) || defined(__APPLE__) || defined(_WIN32))
    CHECK(detected & NC_CPU_ARM_NEON);                       /* part of the AArch64 base of these systems */
#endif
#else
    CHECK(detected == 0);
#endif
    /* What the compiler was told to assume for the whole program must have been detected: this
     * very program already relies on it.  (Shows, per platform, what the compiler's base is.) */
    {
        uint32_t assumed = 0;
#if defined(__x86_64__)
#if defined(__SSE2__)
        assumed |= NC_CPU_X86_SSE2;
#endif
#if defined(__SSSE3__)
        assumed |= NC_CPU_X86_SSSE3;
#endif
#if defined(__SSE4_1__)
        assumed |= NC_CPU_X86_SSE41;
#endif
#if defined(__AES__)
        assumed |= NC_CPU_X86_AES;
#endif
#if defined(__PCLMUL__)
        assumed |= NC_CPU_X86_PCLMULQDQ;
#endif
#if defined(__AVX__)
        assumed |= NC_CPU_X86_AVX;
#endif
#if defined(__AVX2__)
        assumed |= NC_CPU_X86_AVX2;
#endif
#if defined(__BMI__)
        assumed |= NC_CPU_X86_BMI1;
#endif
#if defined(__BMI2__)
        assumed |= NC_CPU_X86_BMI2;
#endif
#if defined(__POPCNT__)
        assumed |= NC_CPU_X86_POPCNT;
#endif
#if defined(__ADX__)
        assumed |= NC_CPU_X86_ADX;
#endif
#if defined(__SHA__)
        assumed |= NC_CPU_X86_SHA;
#endif
#elif defined(__aarch64__)
#if defined(__ARM_NEON)
        assumed |= NC_CPU_ARM_NEON;
#endif
#if defined(__ARM_FEATURE_AES)
        assumed |= NC_CPU_ARM_AES | NC_CPU_ARM_PMULL;        /* ACLE: AES and 64-bit PMULL */
#endif
#if defined(__ARM_FEATURE_SHA2)
        assumed |= NC_CPU_ARM_SHA2;
#endif
#if defined(__ARM_FEATURE_SHA512)
        assumed |= NC_CPU_ARM_SHA512;
#endif
#if defined(__ARM_FEATURE_SHA3)
        assumed |= NC_CPU_ARM_SHA3;
#endif
#endif
        print_set("assumed by the compiler:", assumed);
#if (defined(__GNUC__) || defined(__clang__)) && \
    (defined(__x86_64__) || (defined(__aarch64__) && (defined(__linux__) || defined(__APPLE__) || defined(_WIN32))))
        CHECK((assumed & ~detected) == 0);
#endif
    }

    /* 3. the parser, and the effect of the variable in this process */
    test_parser();
    parsed = strcmp(env ? env : "", "(too long)") ? nc_cpu_internal_parse_disable(env) : NC_CPU_ENV_MASKABLE;
    CHECK((parsed & ~NC_CPU_ENV_MASKABLE) == 0);
    expect = env_mode == 1 ? without(detected, parsed) : detected;
    CHECK(features == expect);
    if (!strcmp(mode, "env-list")) {
        CHECK(parsed == (NC_CPU_X86_AVX2 | NC_CPU_ARM_SHA2 | NC_CPU_X86_PCLMULQDQ));
        if (env_mode == 1)
            CHECK(!(features & (NC_CPU_X86_AVX2 | NC_CPU_X86_VAES | NC_CPU_X86_VPCLMULQDQ |
                                NC_CPU_X86_PCLMULQDQ | NC_CPU_ARM_SHA2)));
        /* and nothing else went: e.g. AVX, AES-NI, the other AArch64 features stay */
        CHECK((features | parsed | NC_CPU_X86_VAES | NC_CPU_X86_VPCLMULQDQ) ==
              (detected | parsed | NC_CPU_X86_VAES | NC_CPU_X86_VPCLMULQDQ));
    }
    if (!strcmp(mode, "env-invalid")) {
        CHECK(parsed == NC_CPU_ENV_MASKABLE);
        if (env_mode == 1) CHECK(features == (detected & NC_CPU_ARM_DIT));   /* only DIT can be left */
    }
    if (env_mode != 1) CHECK(features == detected);

    /* 4. and 5. */
    test_mask(detected, features);
    test_public(features);
    CHECK(nc_cpu_internal_features() == features);

    if (failures) { printf("nc_cpu: %d FAILURES\n", failures); return 1; }
    printf("nc_cpu: all tests passed\n");
    return 0;
}
