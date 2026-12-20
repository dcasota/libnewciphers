/* libnewciphers - nc_common: run-time CPU feature detection.  PRIVATE header, not installed.
 *
 * The one place in the library that asks the processor and the operating system which
 * instruction-set extensions may be used.  Every accelerated code path ("backend") of every
 * scheme takes its decision from here; none asks CPUID, getauxval, sysctl or the compiler
 * (__builtin_cpu_supports is not reliable: it always answers 0 with the release compiler on
 * x86_64 Linux, see tools/release/zig-toolchain.cmake).  docs/CONVENTIONS.md, section "CPU
 * features", states the rules for a backend.
 *
 * How a backend uses it:
 *
 *     #include "nc_cpu.h"      (target_include_directories(... PRIVATE ${NC_ROOT_DIR}/src/common))
 *     if (nc_cpu_has(NC_CPU_X86_AVX2 | NC_CPU_X86_BMI2)) fast_path(...); else portable_path(...);
 *
 * nc_cpu_has() may be called at every operation: after the first call it is two atomic loads.
 * Ask once per operation and keep the answer for that operation (the test mask below may change
 * between two calls; within one operation the same implementation must be used throughout).
 *
 * What a bit means: the instructions exist on this processor AND the operating system keeps the
 * register state they need across context switches.  A bit that is set is therefore usable
 * without any further check.  A bit that is clear means "do not use", for whatever reason: the
 * CPU lacks it, the OS does not enable its state, the platform has no documented way to ask, the
 * compiler is not GCC or clang, or the feature was masked (see below).
 *
 * Bits are only ever REMOVED by the masks.  Nothing can make a bit appear that detection did not
 * find, so no setting can make the library execute an instruction the machine does not have.
 *
 * Masking, to force a backend onto its portable path:
 *   - the environment variable NC_CPU_DISABLE, read once at the first query (syntax and rules:
 *     nc_cpu.c and README.md, "CPU features");
 *   - nc_cpu_internal_set_mask(), for the library's own test programs and the constant-time
 *     harness.
 *
 * Thread safety: every function may be called from any thread at any time, including the first
 * call.  The state is three atomic words; detection is idempotent and its result is published
 * with a compare-and-swap, so all threads see the same answer.  Nothing depends on a constructor
 * or on an initialisation call. */
#ifndef NC_CPU_H
#define NC_CPU_H
#include "nc_common.h"
#ifdef __cplusplus
extern "C" {
#endif

/* ---- x86-64 (bits 0 .. 15) ---------------------------------------------------------------- */
#define NC_CPU_X86_SSE2        (1u << 0)
#define NC_CPU_X86_SSSE3       (1u << 1)
#define NC_CPU_X86_SSE41       (1u << 2)
#define NC_CPU_X86_AES         (1u << 3)    /* AES-NI */
#define NC_CPU_X86_PCLMULQDQ   (1u << 4)
#define NC_CPU_X86_AVX         (1u << 5)    /* CPUID bit and XMM + YMM state enabled in XCR0 */
#define NC_CPU_X86_AVX2        (1u << 6)    /* implies NC_CPU_X86_AVX */
#define NC_CPU_X86_BMI1        (1u << 7)
#define NC_CPU_X86_BMI2        (1u << 8)
#define NC_CPU_X86_ADX         (1u << 9)
#define NC_CPU_X86_SHA         (1u << 10)   /* SHA-NI: SHA-1 and SHA-256 instructions */
#define NC_CPU_X86_VAES        (1u << 11)   /* VEX-encoded AES on YMM; implies AVX2 and AES */
#define NC_CPU_X86_VPCLMULQDQ  (1u << 12)   /* VEX-encoded PCLMULQDQ on YMM; implies AVX2 and PCLMULQDQ */
#define NC_CPU_X86_RDRAND      (1u << 13)   /* CPUID bit only; says nothing about its quality */
#define NC_CPU_X86_RDSEED      (1u << 14)   /* CPUID bit only; says nothing about its quality */
#define NC_CPU_X86_POPCNT      (1u << 15)   /* POPCNT (general-purpose registers) */
/* No AVX-512 bit exists on purpose: it would need the opmask / ZMM state check as well, and the
 * library has no AVX-512 code.  The EVEX forms of VAES and VPCLMULQDQ are not reported either. */

/* ---- AArch64 (bits 16 .. 22) -------------------------------------------------------------- */
#define NC_CPU_ARM_NEON        (1u << 16)   /* Advanced SIMD */
#define NC_CPU_ARM_AES         (1u << 17)   /* AESE / AESD / AESMC / AESIMC */
#define NC_CPU_ARM_PMULL       (1u << 18)   /* PMULL / PMULL2 on 64-bit polynomials */
#define NC_CPU_ARM_SHA2        (1u << 19)   /* SHA-256 instructions (FEAT_SHA256) */
#define NC_CPU_ARM_SHA512      (1u << 20)   /* FEAT_SHA512 */
#define NC_CPU_ARM_SHA3        (1u << 21)   /* EOR3 / RAX1 / XAR / BCAX (FEAT_SHA3) */
#define NC_CPU_ARM_DIT         (1u << 22)   /* PSTATE.DIT exists and may be written at EL0 (FEAT_DIT) */

/* Every feature bit that is defined. */
#define NC_CPU_ALL             0x007FFFFFu
/* What the environment variable may remove: everything except DIT.  DIT is not an acceleration
 * but a protection (data-independent timing); the environment must not be able to switch a
 * protection off.  The test hook can mask it. */
#define NC_CPU_ENV_MASKABLE    (NC_CPU_ALL & ~NC_CPU_ARM_DIT)

/* The features that may be used now: detected, minus NC_CPU_DISABLE, minus the test mask.
 * Bits outside NC_CPU_ALL are always 0. */
uint32_t nc_cpu_internal_features(void);

/* 1 if every feature in `need` may be used now.  need == 0 gives 1. */
static inline int nc_cpu_has(uint32_t need)
{
    return (nc_cpu_internal_features() & need) == need;
}

/* ---- for test programs and the constant-time harness only --------------------------------- */

/* What the processor and the operating system report, before any mask. */
uint32_t nc_cpu_internal_detected(void);

/* Test mask: remove the features in `disable` from all following queries of the process, in
 * every thread (an atomic word; each operation of the library reads the feature set once).
 * The mask REPLACES the previous test mask, it does not add to it; 0 removes it.  Features that
 * build on a removed one go with it (the same rule as for NC_CPU_DISABLE; table in nc_cpu.c).
 * It cannot add a feature and it does not undo NC_CPU_DISABLE.  Returns the previous test mask,
 * so that a test can restore it. */
uint32_t nc_cpu_internal_set_mask(uint32_t disable);

/* The value of NC_CPU_DISABLE as the library reads it, as a mask of features to remove.  The
 * parser itself, exposed for its unit test: text == NULL or an empty list gives 0, the name
 * "all" and any text that is not understood give NC_CPU_ENV_MASKABLE. */
uint32_t nc_cpu_internal_parse_disable(const char *text);

/* How this process treats NC_CPU_DISABLE:
 *   0  not read: the library was built with -DNC_CPU_ENV=OFF
 *   1  read
 *   2  not read: the process runs with privileges its caller does not have (set-user-ID,
 *      set-group-ID, file capabilities) */
int nc_cpu_internal_env_mode(void);

/* Name of ONE feature bit ("avx2", "pmull", ...), or NULL for anything else. */
const char *nc_cpu_internal_name(uint32_t bit);

/* Write the names of the features in `set`, separated by single spaces, into buf (always
 * NUL-terminated if buflen > 0).  Returns the length the complete text has; the text was cut
 * short if that is >= buflen.  The public nc_cpu_features() is this function applied to
 * nc_cpu_internal_features(). */
size_t nc_cpu_internal_format(uint32_t set, char *buf, size_t buflen);

#ifdef __cplusplus
}
#endif
#endif
