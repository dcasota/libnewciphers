/* libnewciphers - nc_common: run-time CPU feature detection (interface and rules: nc_cpu.h).
 *
 * Detection is implemented for GCC and clang on x86-64 and AArch64.  With any other compiler or
 * architecture, and on an AArch64 operating system without a documented interface, the feature
 * set is empty and every scheme runs its portable code.
 *
 * Sources, per platform:
 *
 * x86-64, every operating system: CPUID and XGETBV.
 *   [SDM]  Intel 64 and IA-32 Architectures Software Developer's Manual, volume 2A, instruction
 *          reference "CPUID - CPU Identification" (feature bits of leaf 01H and of leaf 07H
 *          sub-leaf 0), and volume 1, chapter "Programming with Intel AVX, FMA and AVX2",
 *          sections "Detection of Intel AVX Instructions" and "Detection of Intel AVX2": AVX may
 *          be used only if CPUID.1:ECX.OSXSAVE[bit 27] = 1 and XGETBV(0) reports XMM and YMM
 *          state enabled (XCR0 bits 1 and 2), in addition to the CPUID bit of the extension.
 *   [APM]  AMD64 Architecture Programmer's Manual, volume 3, appendix E "Obtaining Processor
 *          Information Via the CPUID Instruction" (the same bits).
 *   The bit positions used below were compared with the bit_* macros of the <cpuid.h> of the
 *   development compiler.
 *
 * AArch64 Linux: getauxval(AT_HWCAP).
 *   [HWCAP] Linux kernel documentation, Documentation/arch/arm64/elf_hwcaps.rst
 *          (https://www.kernel.org/doc/html/latest/arch/arm64/elf_hwcaps.html): "Features cannot
 *          be probed reliably through other means"; the HWCAP_* flags used here are all in
 *          AT_HWCAP (none of them is in AT_HWCAP2).
 *   [AUXV] getauxval(3) (https://man7.org/linux/man-pages/man3/getauxval.3.html), glibc 2.16;
 *          returns 0 for an entry that does not exist.
 *
 * AArch64 macOS: sysctlbyname("hw.optional...").
 *   [APPLE-ISA] Apple, "Determining Instruction Set Characteristics"
 *          (https://developer.apple.com/documentation/kernel/1387446-sysctlbyname/determining_instruction_set_characteristics):
 *          hw.optional.arm.FEAT_AES, FEAT_PMULL, FEAT_SHA256, FEAT_SHA512 (replaces
 *          hw.optional.armv8_2_sha512), FEAT_SHA3 (replaces hw.optional.armv8_2_sha3),
 *          hw.optional.AdvSIMD (replaces hw.optional.neon); 1 = implemented, 0 = not, an error
 *          for a name the system does not know.
 *   [APPLE-DIT] Apple, "Writing ARM64 code for Apple platforms", section on data-independent
 *          timing (https://developer.apple.com/documentation/xcode/writing-arm64-code-for-apple-platforms):
 *          "test the hw.optional.arm.FEAT_DIT system control using sysctlbyname".
 *
 * AArch64 Windows: IsProcessorFeaturePresent().
 *   [WINPF] Microsoft, IsProcessorFeaturePresent
 *          (https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-isprocessorfeaturepresent):
 *          PF_ARM_NEON_INSTRUCTIONS_AVAILABLE (19), PF_ARM_V8_CRYPTO_INSTRUCTIONS_AVAILABLE (30,
 *          "the Arm v8 extra cryptographic instructions (for example, AES, SHA1 and SHA2)"),
 *          PF_ARM_SHA3_INSTRUCTIONS_AVAILABLE (64, FEAT_SHA3) and
 *          PF_ARM_SHA512_INSTRUCTIONS_AVAILABLE (65, FEAT_SHA512); the last two "were added in
 *          the Windows SDK (26100) and are supported by Windows 11, version 24H2 and Windows
 *          Server 2025 or later".  "If the HAL does not support detection of the feature,
 *          whether or not the hardware supports the feature, the return value is also zero" -
 *          an older Windows therefore reports such a feature as absent, which is the safe
 *          answer.  The page lists no constant for DIT and no separate one for PMULL.
 *
 * Feature-test macros must come before the first header (getuid() and friends in a strict ISO
 * mode). */
#if !defined(_WIN32)
#if !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE 1
#endif
#endif

#include "nc_cpu.h"
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <windows.h>
#elif defined(__linux__)
#include <sys/auxv.h>
#elif defined(__APPLE__)
#include <sys/types.h>
#include <sys/sysctl.h>
#include <unistd.h>
#elif defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__) || defined(__DragonFly__)
#include <unistd.h>
#elif defined(__unix__) || defined(__unix)
#include <sys/types.h>
#include <unistd.h>
#endif

#if (defined(__GNUC__) || defined(__clang__)) && defined(__x86_64__)
#define NC_CPU_DETECT_X86_64 1
#include <cpuid.h>
#elif (defined(__GNUC__) || defined(__clang__)) && defined(__aarch64__)
#define NC_CPU_DETECT_AARCH64 1
#endif

/* ============================== names and dependencies ============================== */

/* The names are the flag names of Linux /proc/cpuinfo (and of lscpu), so that what a user types
 * into NC_CPU_DISABLE is what the system's own tools print.  "aes" is the name on both
 * architectures.  Order = bit order = the order in which nc_cpu_features() prints. */
static const struct { uint32_t bit; const char *name; } cpu_names[] = {
    { NC_CPU_X86_SSE2,       "sse2" },
    { NC_CPU_X86_SSSE3,      "ssse3" },
    { NC_CPU_X86_SSE41,      "sse4_1" },
    { NC_CPU_X86_AES,        "aes" },
    { NC_CPU_X86_PCLMULQDQ,  "pclmulqdq" },
    { NC_CPU_X86_AVX,        "avx" },
    { NC_CPU_X86_AVX2,       "avx2" },
    { NC_CPU_X86_BMI1,       "bmi1" },
    { NC_CPU_X86_BMI2,       "bmi2" },
    { NC_CPU_X86_ADX,        "adx" },
    { NC_CPU_X86_SHA,        "sha_ni" },
    { NC_CPU_X86_VAES,       "vaes" },
    { NC_CPU_X86_VPCLMULQDQ, "vpclmulqdq" },
    { NC_CPU_X86_RDRAND,     "rdrand" },
    { NC_CPU_X86_RDSEED,     "rdseed" },
    { NC_CPU_X86_POPCNT,     "popcnt" },
    { NC_CPU_ARM_NEON,       "asimd" },
    { NC_CPU_ARM_AES,        "aes" },
    { NC_CPU_ARM_PMULL,      "pmull" },
    { NC_CPU_ARM_SHA2,       "sha2" },
    { NC_CPU_ARM_SHA512,     "sha512" },
    { NC_CPU_ARM_SHA3,       "sha3" },
    { NC_CPU_ARM_DIT,        "dit" },
};
#define CPU_NAMES (sizeof cpu_names / sizeof cpu_names[0])

/* "feature needs": a feature is reported only together with everything it is built on, and
 * removing a feature removes what is built on it.  Reasons: the instructions of the left column
 * operate on the register set or are the wider form of the right column (AES-NI, PCLMULQDQ and
 * SHA-NI work on XMM registers; AVX2 needs the AVX state; VAES and VPCLMULQDQ here mean their
 * VEX-encoded YMM forms, which are of use only next to the AVX2 integer instructions and are
 * the wide forms of AES-NI and PCLMULQDQ; the AArch64 cryptographic instructions are Advanced
 * SIMD instructions), and SSSE3 / SSE4.1 are kept as a chain so that "no SSSE3" never leaves a
 * backend that asks for SSE4.1 only.  The practical effect for a user: "aes" switches off every
 * AES instruction, "avx" every use of the YMM registers, "asimd" everything on AArch64 but DIT.
 * Each row comes after the rows of what it needs, so one pass over the table is the transitive
 * closure. */
static const struct { uint32_t feature, needs; } cpu_deps[] = {
    { NC_CPU_X86_SSSE3,      NC_CPU_X86_SSE2 },
    { NC_CPU_X86_SSE41,      NC_CPU_X86_SSSE3 },
    { NC_CPU_X86_AES,        NC_CPU_X86_SSE2 },
    { NC_CPU_X86_PCLMULQDQ,  NC_CPU_X86_SSE2 },
    { NC_CPU_X86_SHA,        NC_CPU_X86_SSE2 },
    { NC_CPU_X86_AVX,        NC_CPU_X86_SSE2 },
    { NC_CPU_X86_AVX2,       NC_CPU_X86_AVX },
    { NC_CPU_X86_VAES,       NC_CPU_X86_AVX2 | NC_CPU_X86_AES },
    { NC_CPU_X86_VPCLMULQDQ, NC_CPU_X86_AVX2 | NC_CPU_X86_PCLMULQDQ },
    { NC_CPU_ARM_AES,        NC_CPU_ARM_NEON },
    { NC_CPU_ARM_PMULL,      NC_CPU_ARM_NEON },
    { NC_CPU_ARM_SHA2,       NC_CPU_ARM_NEON },
    { NC_CPU_ARM_SHA512,     NC_CPU_ARM_NEON },
    { NC_CPU_ARM_SHA3,       NC_CPU_ARM_NEON },
};

/* `removed` plus every feature that needs one of them. */
static uint32_t cpu_expand(uint32_t removed)
{
    size_t i;
    removed &= NC_CPU_ALL;
    for (i = 0; i < sizeof cpu_deps / sizeof cpu_deps[0]; i++)
        if (cpu_deps[i].needs & removed) removed |= cpu_deps[i].feature;
    return removed;
}

const char *nc_cpu_internal_name(uint32_t bit)
{
    size_t i;
    for (i = 0; i < CPU_NAMES; i++)
        if (cpu_names[i].bit == bit) return cpu_names[i].name;
    return NULL;
}

size_t nc_cpu_internal_format(uint32_t set, char *buf, size_t buflen)
{
    size_t i, len = 0;
    for (i = 0; i < CPU_NAMES; i++) {
        const char *s;
        if (!(set & cpu_names[i].bit)) continue;
        if (len) {
            if (buf != NULL && len + 1 < buflen) buf[len] = ' ';
            len++;
        }
        for (s = cpu_names[i].name; *s; s++) {
            if (buf != NULL && len + 1 < buflen) buf[len] = *s;
            len++;
        }
    }
    if (buf != NULL && buflen > 0) buf[len < buflen ? len : buflen - 1] = '\0';
    return len;
}

/* ============================== NC_CPU_DISABLE ==============================
 *
 * NC_CPU_DISABLE=<name>[,<name>...]
 *
 *   - a list of feature names (table above), separated by commas; spaces and tabs around a name
 *     are ignored; upper and lower case are the same; empty items are ignored;
 *   - "all" stands for every feature the variable may remove;
 *   - a name of the other architecture is valid and does nothing here, so one setting can be
 *     rolled out to x86-64 and AArch64 machines alike;
 *   - a feature that builds on a removed one is removed with it (cpu_deps);
 *   - the variable can only REMOVE features.  It cannot add one, and it cannot remove "dit"
 *     (NC_CPU_ENV_MASKABLE): DIT protects, it does not accelerate;
 *   - FAIL-SAFE: if the value is not understood - an unknown name (which includes "dit"), a
 *     character outside names and separators, a value longer than NC_CPU_ENV_MAX characters -
 *     everything the variable may remove IS removed.  The person who set it wanted something
 *     off; the library cannot tell what, cannot report an error from here, and the portable
 *     code is always correct.  A typing error thus costs speed, never the intended effect;
 *   - an unset or empty variable removes nothing;
 *   - it is read ONCE, at the first feature query of the process; later changes of the
 *     environment have no effect;
 *   - it is not read in a process that runs with privileges its caller does not have (see
 *     cpu_env_trusted), and not at all in a library built with -DNC_CPU_ENV=OFF. */
#define NC_CPU_ENV_NAME "NC_CPU_DISABLE"
#define NC_CPU_ENV_MAX  255

static int cpu_lower(int c) { return (c >= 'A' && c <= 'Z') ? c + ('a' - 'A') : c; }

/* 1 if the n characters at s are, ignoring case, the NUL-terminated lower-case name */
static int cpu_name_eq(const char *s, size_t n, const char *name)
{
    size_t i;
    for (i = 0; i < n; i++)
        if (name[i] == '\0' || cpu_lower((unsigned char)s[i]) != name[i]) return 0;
    return name[n] == '\0';
}

uint32_t nc_cpu_internal_parse_disable(const char *text)
{
    uint32_t mask = 0;
    size_t len, pos = 0;
    if (text == NULL) return 0;
    for (len = 0; text[len] != '\0'; len++)
        if (len >= NC_CPU_ENV_MAX) return NC_CPU_ENV_MASKABLE;
    while (pos < len) {
        size_t start, end, i;
        uint32_t bits = 0;
        int known = 0;
        for (start = pos; pos < len && text[pos] != ','; pos++) { }
        end = pos;
        pos++;                                  /* the comma, or one past the end */
        while (start < end && (text[start] == ' ' || text[start] == '\t')) start++;
        while (end > start && (text[end - 1] == ' ' || text[end - 1] == '\t')) end--;
        if (end == start) continue;             /* empty item */
        if (cpu_name_eq(text + start, end - start, "all")) {
            bits = NC_CPU_ENV_MASKABLE;
            known = 1;
        }
        for (i = 0; i < CPU_NAMES; i++) {
            if ((cpu_names[i].bit & NC_CPU_ENV_MASKABLE) &&
                cpu_name_eq(text + start, end - start, cpu_names[i].name)) {
                bits |= cpu_names[i].bit;
                known = 1;
            }
        }
        if (!known) return NC_CPU_ENV_MASKABLE;
        mask |= bits;
    }
    return mask;
}

/* May this process let its environment influence it?  Not when it runs with more privileges
 * than the user who started it: the environment then comes from a less privileged party, and
 * even a setting that can only select the slower implementation is not that party's to make.
 *   Linux (glibc, musl, bionic): AT_SECURE, "has a nonzero value if this executable should be
 *     treated securely" [AUXV] - set-user-ID, set-group-ID and file capabilities; the same
 *     condition under which secure_getenv(3) returns NULL.
 *   macOS and the BSDs: issetugid(2).
 *   Other POSIX systems: real and effective IDs differ.
 *   Windows has no set-user-ID mode and no counterpart of AT_SECURE: the variable is always
 *     read there (a deployment that starts privileged processes with an environment supplied
 *     by an unprivileged party builds with -DNC_CPU_ENV=OFF). */
#if !defined(NC_CPU_NO_ENV)
static int cpu_env_trusted(void)
{
#if defined(_WIN32)
    return 1;
#elif defined(__linux__)
    return getauxval(AT_SECURE) == 0;
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__) || \
    defined(__DragonFly__)
    return issetugid() == 0;
#elif defined(__unix__) || defined(__unix)
    return getuid() == geteuid() && getgid() == getegid();
#else
    return 1;
#endif
}
#endif

int nc_cpu_internal_env_mode(void)
{
#if defined(NC_CPU_NO_ENV)
    return 0;
#else
    return cpu_env_trusted() ? 1 : 2;
#endif
}

static uint32_t cpu_env_mask(void)
{
#if defined(NC_CPU_NO_ENV)
    return 0;
#elif defined(_WIN32)
    /* GetEnvironmentVariableA reads the environment block of the process under its lock; the C
     * run-time's getenv() works on a private copy and is not safe against a concurrent
     * _putenv().  Return value: 0 = not set (or set to the empty string), a value >= the buffer
     * size = the value does not fit. */
    char v[NC_CPU_ENV_MAX + 2];
    DWORD n = GetEnvironmentVariableA(NC_CPU_ENV_NAME, v, (DWORD)sizeof v);
    if (n == 0) return 0;
    if (n >= (DWORD)sizeof v) return NC_CPU_ENV_MASKABLE;
    return nc_cpu_internal_parse_disable(v);
#else
    /* getenv() races with a setenv() / putenv() in another thread (POSIX leaves that to the
     * application).  It is called once per process here; an application that changes its
     * environment while other threads run has to do so before it first uses the library. */
    if (!cpu_env_trusted()) return 0;
    return nc_cpu_internal_parse_disable(getenv(NC_CPU_ENV_NAME));
#endif
}

/* ============================== detection ============================== */

#if defined(NC_CPU_DETECT_X86_64)
/* XGETBV with ECX = 0: the extended control register XCR0, low 32 bits.  Written as its opcode
 * bytes so that neither a -mxsave option nor a recent assembler is needed.  Only executed after
 * CPUID.1:ECX.OSXSAVE was found set, as [SDM] requires. */
static uint32_t cpu_xcr0(void)
{
    uint32_t eax, edx;
    __asm__ __volatile__(".byte 0x0f, 0x01, 0xd0" : "=a"(eax), "=d"(edx) : "c"(0));
    (void)edx;
    return eax;
}

static uint32_t cpu_detect_raw(void)
{
    uint32_t f = 0;
    unsigned a = 0, b = 0, c = 0, d = 0, max;
    int ymm = 0;
    max = __get_cpuid_max(0, NULL);            /* 0 if CPUID itself is missing */
    if (max < 1) return 0;
    __cpuid(1, a, b, c, d);                    /* leaf 01H [SDM] [APM] */
    if (d & (1u << 26)) f |= NC_CPU_X86_SSE2;
    if (c & (1u << 9))  f |= NC_CPU_X86_SSSE3;
    if (c & (1u << 19)) f |= NC_CPU_X86_SSE41;
    if (c & (1u << 23)) f |= NC_CPU_X86_POPCNT;    /* general-purpose registers, no OS support needed */
    if (c & (1u << 25)) f |= NC_CPU_X86_AES;
    if (c & (1u << 1))  f |= NC_CPU_X86_PCLMULQDQ;
    if (c & (1u << 30)) f |= NC_CPU_X86_RDRAND;
    if (c & (1u << 23)) f |= NC_CPU_X86_POPCNT;  /* general-purpose registers: no OS state */
    /* AVX state: OSXSAVE (bit 27) says that XGETBV exists and the OS uses XSAVE; XCR0 bits 1
     * (XMM) and 2 (YMM) say that it saves both halves of the YMM registers. */
    if ((c & (1u << 27)) && (cpu_xcr0() & 0x6u) == 0x6u) ymm = 1;
    if (ymm && (c & (1u << 28))) f |= NC_CPU_X86_AVX;
    if (max >= 7) {
        __cpuid_count(7, 0, a, b, c, d);       /* leaf 07H, sub-leaf 0 [SDM] [APM] */
        if (b & (1u << 3))  f |= NC_CPU_X86_BMI1;
        if (b & (1u << 8))  f |= NC_CPU_X86_BMI2;
        if (b & (1u << 19)) f |= NC_CPU_X86_ADX;
        if (b & (1u << 18)) f |= NC_CPU_X86_RDSEED;
        if (b & (1u << 29)) f |= NC_CPU_X86_SHA;
        /* BMI1, BMI2 and ADX work on general-purpose registers and need no OS support.  The
         * three below are reported for their YMM forms and need the AVX state (cpu_deps
         * removes them when NC_CPU_X86_AVX is not set). */
        if (b & (1u << 5))  f |= NC_CPU_X86_AVX2;
        if (c & (1u << 9))  f |= NC_CPU_X86_VAES;
        if (c & (1u << 10)) f |= NC_CPU_X86_VPCLMULQDQ;
    }
    return f;
}

#elif defined(NC_CPU_DETECT_AARCH64) && defined(__linux__)
/* Bit numbers of AT_HWCAP on arm64 (arch/arm64/include/uapi/asm/hwcap.h; part of the kernel's
 * stable user-space ABI, described in [HWCAP]).  Spelled out so that the file does not depend
 * on the age of the installed kernel headers. */
#define NC_HWCAP_ASIMD   (1ul << 1)
#define NC_HWCAP_AES     (1ul << 3)
#define NC_HWCAP_PMULL   (1ul << 4)
#define NC_HWCAP_SHA2    (1ul << 6)
#define NC_HWCAP_SHA3    (1ul << 17)
#define NC_HWCAP_SHA512  (1ul << 21)
#define NC_HWCAP_DIT     (1ul << 24)

static uint32_t cpu_detect_raw(void)
{
    uint32_t f = 0;
    unsigned long caps = getauxval(AT_HWCAP);
    if (caps & NC_HWCAP_ASIMD)  f |= NC_CPU_ARM_NEON;
    if (caps & NC_HWCAP_AES)    f |= NC_CPU_ARM_AES;
    if (caps & NC_HWCAP_PMULL)  f |= NC_CPU_ARM_PMULL;
    if (caps & NC_HWCAP_SHA2)   f |= NC_CPU_ARM_SHA2;
    if (caps & NC_HWCAP_SHA512) f |= NC_CPU_ARM_SHA512;
    if (caps & NC_HWCAP_SHA3)   f |= NC_CPU_ARM_SHA3;
    if (caps & NC_HWCAP_DIT)    f |= NC_CPU_ARM_DIT;
    return f;
}

#elif defined(NC_CPU_DETECT_AARCH64) && defined(__APPLE__)
/* 1 / 0 = the system knows the name and says implemented / not implemented; -1 = it does not
 * know the name ("Non-existent features return an error" [APPLE-ISA]).  Apple's example reads
 * the value into an int [APPLE-DIT]; an 8-byte buffer that starts as 0 gives the same answer
 * for a 4-byte and for an 8-byte value (arm64 macOS is little-endian). */
static int cpu_sysctl(const char *name)
{
    uint64_t v = 0;
    size_t n = sizeof v;
    if (sysctlbyname(name, &v, &n, NULL, 0) != 0) return -1;
    return v != 0;
}

/* The first of the two names the system knows; `unknown` if it knows neither. */
static int cpu_sysctl2(const char *name, const char *old_name, int unknown)
{
    int r = cpu_sysctl(name);
    if (r < 0 && old_name != NULL) r = cpu_sysctl(old_name);
    return r < 0 ? unknown : r;
}

static uint32_t cpu_detect_raw(void)
{
    uint32_t f = 0;
    /* Advanced SIMD, AES, PMULL and SHA-256: if a system is too old to know the documented
     * names, they count as present.  Every Apple arm64 processor has them; that is the
     * assumption this library made unconditionally before this module existed, and it is now
     * used only where the system cannot be asked.  SHA-512, SHA-3 and DIT are not assumed. */
    if (cpu_sysctl2("hw.optional.AdvSIMD", "hw.optional.neon", 1))                   f |= NC_CPU_ARM_NEON;
    if (cpu_sysctl2("hw.optional.arm.FEAT_AES", NULL, 1))                            f |= NC_CPU_ARM_AES;
    if (cpu_sysctl2("hw.optional.arm.FEAT_PMULL", NULL, 1))                          f |= NC_CPU_ARM_PMULL;
    if (cpu_sysctl2("hw.optional.arm.FEAT_SHA256", NULL, 1))                         f |= NC_CPU_ARM_SHA2;
    if (cpu_sysctl2("hw.optional.arm.FEAT_SHA512", "hw.optional.armv8_2_sha512", 0)) f |= NC_CPU_ARM_SHA512;
    if (cpu_sysctl2("hw.optional.arm.FEAT_SHA3", "hw.optional.armv8_2_sha3", 0))     f |= NC_CPU_ARM_SHA3;
    if (cpu_sysctl2("hw.optional.arm.FEAT_DIT", NULL, 0))                            f |= NC_CPU_ARM_DIT;
    return f;
}

#elif defined(NC_CPU_DETECT_AARCH64) && defined(_WIN32)
/* Numeric values from [WINPF]: the mingw-w64 headers of GCC 13 stop at 44, and the value, not
 * the name, is the interface. */
#define NC_PF_ARM_NEON    19   /* PF_ARM_NEON_INSTRUCTIONS_AVAILABLE */
#define NC_PF_ARM_CRYPTO  30   /* PF_ARM_V8_CRYPTO_INSTRUCTIONS_AVAILABLE */
#define NC_PF_ARM_SHA3    64   /* PF_ARM_SHA3_INSTRUCTIONS_AVAILABLE */
#define NC_PF_ARM_SHA512  65   /* PF_ARM_SHA512_INSTRUCTIONS_AVAILABLE */

static uint32_t cpu_detect_raw(void)
{
    uint32_t f = 0;
    if (IsProcessorFeaturePresent(NC_PF_ARM_NEON)) f |= NC_CPU_ARM_NEON;
    /* One constant for the ARMv8.0 cryptographic extension as a whole.  Windows has no separate
     * constant for PMULL; this library has always taken constant 30 to cover AES and PMULL
     * (src/aead), and SHA-256 is named in its description. */
    if (IsProcessorFeaturePresent(NC_PF_ARM_CRYPTO)) f |= NC_CPU_ARM_AES | NC_CPU_ARM_PMULL | NC_CPU_ARM_SHA2;
    if (IsProcessorFeaturePresent(NC_PF_ARM_SHA512)) f |= NC_CPU_ARM_SHA512;
    if (IsProcessorFeaturePresent(NC_PF_ARM_SHA3))   f |= NC_CPU_ARM_SHA3;
    /* DIT: Windows documents no way to ask for it (no PF_ARM_* constant in [WINPF]) and does
     * not document that PSTATE.DIT is kept across context switches.  Not reported. */
    return f;
}

#else
/* Another compiler, another architecture, or an AArch64 system without a documented interface:
 * nothing is reported and nothing is probed. */
static uint32_t cpu_detect_raw(void) { return 0; }
#endif

/* ============================== state ==============================
 *
 *   cpu_detected  NC_CPU_READY | what the hardware and the OS report (made consistent)
 *   cpu_base      NC_CPU_READY | cpu_detected minus NC_CPU_DISABLE
 *   cpu_test      features removed by nc_cpu_internal_set_mask(), already expanded
 *
 * 0 in the first two means "not computed yet".  Any thread that finds 0 computes the value and
 * publishes it with a compare-and-swap from 0; a thread that loses the race takes the winner's
 * value.  Detection gives the same answer in every thread, and whichever reading of the
 * environment is published first is the one every thread uses from then on.  Each word stands
 * for itself (no other memory is published through it), so relaxed ordering is enough. */
#define NC_CPU_READY (1u << 31)

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L && !defined(__STDC_NO_ATOMICS__)
#include <stdatomic.h>
static atomic_uint_least32_t cpu_detected, cpu_base, cpu_test;
#define CPU_LOAD(v)      ((uint32_t)atomic_load_explicit(&(v), memory_order_relaxed))
#define CPU_XCHG(v, x)   ((uint32_t)atomic_exchange_explicit(&(v), (uint_least32_t)(x), memory_order_relaxed))
/* store x if the word is still 0; returns what the word holds afterwards */
static uint32_t cpu_publish(atomic_uint_least32_t *v, uint32_t x)
{
    uint_least32_t expected = 0;
    if (atomic_compare_exchange_strong_explicit(v, &expected, (uint_least32_t)x,
                                                memory_order_relaxed, memory_order_relaxed)) return x;
    return (uint32_t)expected;
}
#elif defined(__GNUC__) || defined(__clang__)
static uint32_t cpu_detected, cpu_base, cpu_test;
#define CPU_LOAD(v)      __atomic_load_n(&(v), __ATOMIC_RELAXED)
#define CPU_XCHG(v, x)   __atomic_exchange_n(&(v), (uint32_t)(x), __ATOMIC_RELAXED)
static uint32_t cpu_publish(uint32_t *v, uint32_t x)
{
    uint32_t expected = 0;
    if (__atomic_compare_exchange_n(v, &expected, x, 0, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) return x;
    return expected;
}
#else
/* No atomics known for this compiler.  cpu_detect_raw() is the empty set here (see above), so
 * the words only ever hold NC_CPU_READY, a mask from the environment and the test mask: plain
 * word-sized objects, as in nc_randombytes.c. */
static volatile uint32_t cpu_detected, cpu_base, cpu_test;
#define CPU_LOAD(v)      (v)
static uint32_t cpu_xchg_plain(volatile uint32_t *v, uint32_t x) { uint32_t o = *v; *v = x; return o; }
#define CPU_XCHG(v, x)   cpu_xchg_plain(&(v), (x))
static uint32_t cpu_publish(volatile uint32_t *v, uint32_t x) { if (*v == 0) *v = x; return *v; }
#endif

/* First use (and every later call that still sees 0): returns the published cpu_base. */
static uint32_t cpu_init(void)
{
    uint32_t det = CPU_LOAD(cpu_detected);
    if (det == 0) {
        det = cpu_detect_raw() & NC_CPU_ALL;
        det &= ~cpu_expand(~det);              /* nothing without what it needs */
        det = cpu_publish(&cpu_detected, det | NC_CPU_READY);
    }
    return cpu_publish(&cpu_base, (det & ~cpu_expand(cpu_env_mask() & NC_CPU_ENV_MASKABLE)) | NC_CPU_READY);
}

uint32_t nc_cpu_internal_features(void)
{
    uint32_t base = CPU_LOAD(cpu_base);
    if (base == 0) base = cpu_init();
    return base & ~CPU_LOAD(cpu_test) & NC_CPU_ALL;
}

uint32_t nc_cpu_internal_detected(void)
{
    uint32_t det = CPU_LOAD(cpu_detected);
    if (det == 0) {
        (void)cpu_init();
        det = CPU_LOAD(cpu_detected);
    }
    return det & NC_CPU_ALL;
}

uint32_t nc_cpu_internal_set_mask(uint32_t disable)
{
    return CPU_XCHG(cpu_test, cpu_expand(disable));
}

/* The one public function of this file (include/nc_common.h). */
size_t nc_cpu_features(char *buf, size_t buflen)
{
    return nc_cpu_internal_format(nc_cpu_internal_features(), buf, buflen);
}
