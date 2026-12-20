/* libnewciphers - ML-KEM: PRIVATE header (not installed). The two builds of mlkem-native, the
 * dispatcher between them, and what the test programs may ask.
 *
 *   portable build   nc_mlkem.c         upstream's C code only, on every platform
 *   native build     nc_mlkem_native.c  upstream's x86_64 AVX2 / AArch64 assembly backends
 *                    + nc_mlkem_native_asm.S
 *
 * Every public function (include/nc_mlkem.h) asks nc_cpu_has(NC_MLKEM_NATIVE_NEED) once, at its
 * start, and runs the whole operation in the build the answer selects (docs/CONVENTIONS.md,
 * "CPU features"). The question depends on the processor, the environment variable
 * NC_CPU_DISABLE and the test mask only, never on an argument: there is no secret-dependent
 * control flow in the selection.
 *
 * This header is also read by the assembler (nc_mlkem_native_asm.S): everything that is not a
 * preprocessor definition is inside !__ASSEMBLER__. */
#ifndef NC_MLKEM_INTERNAL_H
#define NC_MLKEM_INTERNAL_H

/* Does this compilation target get the native build? CMake allows it (NC_MLKEM_NATIVE_ALLOWED,
 * option NC_MLKEM_NATIVE, only where it can assemble .S files with GCC or clang); the target
 * decides. Upstream's x86_64 kernels use the System V calling convention, which GCC and clang
 * can call on Windows too (__attribute__((sysv_abi)), upstream src/sys.h); its AArch64 kernels
 * are little-endian AAPCS64. Any other target, including a 32-bit build on a 64-bit machine,
 * compiles the portable build only. */
#if defined(NC_MLKEM_NATIVE_ALLOWED) && (defined(__GNUC__) || defined(__clang__))
#if defined(__x86_64__)
#define NC_MLKEM_NATIVE 1
#define NC_MLKEM_NATIVE_X86_64 1
#elif defined(__aarch64__) && (defined(__AARCH64EL__) || defined(_M_ARM64))
#define NC_MLKEM_NATIVE 1
#define NC_MLKEM_NATIVE_AARCH64 1
#endif
#endif

/* Every CPU feature an instruction of the native kernels needs (the kernels were read for this;
 * README.md, "Native backends"):
 *   x86_64   AVX2 (implies AVX and the YMM state); SSE4.1, SSSE3, SSE2 (the legacy-encoded
 *            pinsrq, pinsrd, pblendw, pshufb of the rejection sampler); BMI2 (pext) and POPCNT
 *            (popcnt), both in the rejection sampler.
 *   AArch64  Advanced SIMD (Neon). Every instruction of the kernels is Armv8.0-A. Advanced SIMD is
 *            required by the AArch64 ABIs of Linux, macOS and Windows, so on those systems the
 *            check fails only when NC_CPU_DISABLE=asimd or the test mask removed it. */
#if defined(NC_MLKEM_NATIVE_X86_64)
#define NC_MLKEM_NATIVE_NEED \
    (NC_CPU_X86_AVX2 | NC_CPU_X86_SSE41 | NC_CPU_X86_BMI2 | NC_CPU_X86_POPCNT)
#define NC_MLKEM_NATIVE_NAME "x86_64 AVX2"
#elif defined(NC_MLKEM_NATIVE_AARCH64)
#define NC_MLKEM_NATIVE_NEED NC_CPU_ARM_NEON
#define NC_MLKEM_NATIVE_NAME "AArch64 Neon"
#endif

#if !defined(__ASSEMBLER__)
#include <stdint.h>
#include "nc_common.h"
#include "nc_cpu.h"

/* Symbols shared between the two translation units: not part of the API. Kept out of the dynamic
 * symbol table of a shared library where the object format allows it (ELF, Mach-O). */
#if (defined(__GNUC__) || defined(__clang__)) && (defined(__ELF__) || defined(__APPLE__))
#define NC_MLKEM_INTERNAL_API __attribute__((visibility("hidden")))
#else
#define NC_MLKEM_INTERNAL_API
#endif

#if defined(NC_MLKEM_NATIVE)
#define NC_MLKEM_NATIVE_DECLARE(PS)                                                              \
    NC_MLKEM_INTERNAL_API int nc_mlkem_native_##PS##_keypair_derand(uint8_t *pk, uint8_t *sk,    \
                                                                    const uint8_t *coins);       \
    NC_MLKEM_INTERNAL_API int nc_mlkem_native_##PS##_keypair(uint8_t *pk, uint8_t *sk);          \
    NC_MLKEM_INTERNAL_API int nc_mlkem_native_##PS##_encaps_derand(                              \
        uint8_t *ct, uint8_t *ss, const uint8_t *pk, const uint8_t *m);                          \
    NC_MLKEM_INTERNAL_API int nc_mlkem_native_##PS##_encaps(uint8_t *ct, uint8_t *ss,            \
                                                            const uint8_t *pk);                  \
    NC_MLKEM_INTERNAL_API int nc_mlkem_native_##PS##_decaps(uint8_t *ss, const uint8_t *ct,      \
                                                            const uint8_t *sk);                  \
    NC_MLKEM_INTERNAL_API int nc_mlkem_native_##PS##_check_pk(const uint8_t *pk);                \
    NC_MLKEM_INTERNAL_API int nc_mlkem_native_##PS##_check_sk(const uint8_t *sk);
NC_MLKEM_NATIVE_DECLARE(512)
NC_MLKEM_NATIVE_DECLARE(768)
NC_MLKEM_NATIVE_DECLARE(1024)
#endif

/* ---- for the test programs and the constant-time harness only ---------------------------- */

/* 1 if this library contains the native build, 0 if it was built without it (another
 * architecture or compiler, or -DNC_MLKEM_NATIVE=OFF). */
NC_MLKEM_INTERNAL_API int nc_mlkem_internal_native_built(void);

/* Which build the next operation would use, as the dispatcher sees the CPU now:
 * 1 = native, 0 = portable. */
NC_MLKEM_INTERNAL_API int nc_mlkem_internal_native_selected(void);

/* "x86_64 AVX2", "AArch64 Neon", or "none" (no native build). */
NC_MLKEM_INTERNAL_API const char *nc_mlkem_internal_native_name(void);

/* The features the native build needs (NC_MLKEM_NATIVE_NEED), 0 without a native build. Masking
 * them with nc_cpu_internal_set_mask() selects the portable build. */
NC_MLKEM_INTERNAL_API uint32_t nc_mlkem_internal_native_need(void);
#endif /* !__ASSEMBLER__ */

#endif /* NC_MLKEM_INTERNAL_H */
