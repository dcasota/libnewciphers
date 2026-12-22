/* libnewciphers - ML-DSA: the native backend of mldsa-native and its selection.  PRIVATE header,
 * not installed: used by nc_mldsa.c, nc_mldsa_native.c, the test program and the constant-time
 * harness.
 *
 * libnc_mldsa.a contains mldsa-native twice:
 *   - the portable C build (nc_mldsa.c, upstream namespace nc_mldsa_up), on every platform;
 *   - the native build (nc_mldsa_native.c + nc_mldsa_native_asm.S, upstream namespace
 *     nc_mldsa_nup): the same C with upstream's assembly backends, x86-64 AVX2 or AArch64
 *     Advanced SIMD, present where NC_MLDSA_HAVE_NATIVE is 1.
 * Every public nc_mldsa_* function decides ONCE, at its start, which of the two runs the whole
 * operation: the native build if it is present and nc_cpu_has(NC_MLDSA_NATIVE_NEED) answers 1,
 * otherwise the portable one.  The decision depends on CPU features only (and on the test mask
 * and NC_CPU_DISABLE, which can only remove features), never on a key, a message or any other
 * data.  Both builds compute the same function; their outputs are identical byte for byte
 * (tests/test_mldsa.c checks that on every vector). */
#ifndef NC_MLDSA_INTERNAL_H
#define NC_MLDSA_INTERNAL_H

/* ---- is there a native build? -------------------------------------------------------------
 * NC_MLDSA_NATIVE is defined by src/mldsa/CMakeLists.txt when the option NC_MLDSA_NATIVE is ON
 * and the assembly sources are part of the library.  The rest is decided here, by the target the
 * compiler generates code for (one place for the wrapper, the native C file and the assembly):
 *   x86-64     GCC or clang, 64-bit pointers (not the x32 ABI). On Windows the assembly is
 *              called through __attribute__((sysv_abi)), which GCC and clang provide
 *              (upstream sys.h, MLD_SYSV_ABI).
 *   AArch64    little-endian, GCC or clang, Advanced SIMD in the compilation target (__ARM_NEON;
 *              every AArch64 target of GCC and clang has it unless +nosimd is given).
 * Upstream's own conditions (sys.h: MLD_SYS_X86_64 / MLD_SYS_AARCH64_NEON) are a superset. */
#if defined(NC_MLDSA_NATIVE) && (defined(__GNUC__) || defined(__clang__)) && \
    defined(__x86_64__) && !defined(__ILP32__)
#define NC_MLDSA_HAVE_NATIVE 1
#define NC_MLDSA_NATIVE_X86_64 1
#elif defined(NC_MLDSA_NATIVE) && (defined(__GNUC__) || defined(__clang__)) && \
    defined(__aarch64__) && defined(__AARCH64EL__) && !defined(__ILP32__) && defined(__ARM_NEON)
#define NC_MLDSA_HAVE_NATIVE 1
#define NC_MLDSA_NATIVE_AARCH64 1
#else
#define NC_MLDSA_HAVE_NATIVE 0
#endif

#if !defined(__ASSEMBLER__)
#include <stddef.h>
#include <stdint.h>
#include "nc_cpu.h"

/* Everything declared below is shared between the files of libnc_mldsa.a and the test programs,
 * not part of the API.  It is kept out of the dynamic symbol table of a shared library built
 * from the static one (NC_BUILD_SHARED, the Python native library) where the object format
 * allows it (ELF, Mach-O); COFF has no such attribute.  The assembly routines are hidden in
 * nc_mldsa_native_asm.S. */
#if (defined(__GNUC__) || defined(__clang__)) && (defined(__ELF__) || defined(__APPLE__))
#define NC_MLDSA_HIDE_INTERNAL 1
#pragma GCC visibility push(hidden)
#endif

/* ---- what the native build needs from the processor ---------------------------------------
 * Every instruction-set extension the imported assembly uses (counted in the .S files):
 *   x86-64   AVX2 (all arithmetic and the 4-way Keccak; AVX2 implies the AVX state check of
 *            nc_cpu) and POPCNT (9 uses in the rejection samplers rej_uniform,
 *            rej_uniform_eta2, rej_uniform_eta4).  POPCNT has a CPUID bit of its own.
 *   AArch64  Advanced SIMD; plus FEAT_SHA3 where the compiler targets it (__ARM_FEATURE_SHA3):
 *            upstream (fips202/native/aarch64/auto.h) then compiles in a Keccak that uses the
 *            v8.4-A SHA3 instructions (single and 2-way on Apple targets, the 4-way "triple
 *            hybrid" elsewhere).  The release targets for Linux and Windows do not target it.
 * Advanced SIMD is mandatory in the AArch64 execution environments the library supports (the
 * Linux, Apple and Windows ABIs require it, and the compilers use it in ordinary C code), so on
 * AArch64 the run-time check cannot fail on real hardware.  It is kept because it costs two
 * atomic loads per operation and because NC_CPU_DISABLE=asimd (and the test mask) must be able to
 * select the portable build, as for every other accelerated path. */
#if NC_MLDSA_HAVE_NATIVE && defined(NC_MLDSA_NATIVE_X86_64)
#define NC_MLDSA_NATIVE_NEED (NC_CPU_X86_AVX2 | NC_CPU_X86_POPCNT)
#elif NC_MLDSA_HAVE_NATIVE && defined(__ARM_FEATURE_SHA3)
#define NC_MLDSA_NATIVE_NEED (NC_CPU_ARM_NEON | NC_CPU_ARM_SHA3)
#elif NC_MLDSA_HAVE_NATIVE
#define NC_MLDSA_NATIVE_NEED (NC_CPU_ARM_NEON)
#else
#define NC_MLDSA_NATIVE_NEED 0u
#endif

/* ---- for the test program and the constant-time harness ------------------------------------ */

/* 1 if this library contains the native build (for this platform and compiler). */
int nc_mldsa_internal_native_built(void);
/* The nc_cpu features the native build needs; 0 if there is none.  Masking them with
 * nc_cpu_internal_set_mask() (or NC_CPU_DISABLE) makes every following operation portable. */
uint32_t nc_mldsa_internal_native_need(void);
/* 1 if an operation started now would run the native build. */
int nc_mldsa_internal_native_selected(void);
/* "x86-64 AVX2", "AArch64 Neon", "AArch64 Neon + SHA3" or "portable C": what an operation
 * started now would run. */
const char *nc_mldsa_internal_backend_name(void);

/* ---- entry points of the native build (nc_mldsa_native.c) ---------------------------------
 * The upstream functions the wrapper calls, one forwarder each, with upstream's prototypes
 * (mldsa_native.h; MLD_CONFIG_CONTEXT_PARAMETER is not set).  Only nc_mldsa.c calls them, and
 * only after nc_cpu_has(NC_MLDSA_NATIVE_NEED) returned 1: they execute AVX2 / Advanced SIMD
 * instructions unconditionally. */
#if NC_MLDSA_HAVE_NATIVE
#define NC_MLDSA_NATIVE_DECL(PS)                                                                  \
  int nc_mldsa_nat##PS##_keypair(uint8_t *pk, uint8_t *sk);                                       \
  int nc_mldsa_nat##PS##_keypair_internal(uint8_t *pk, uint8_t *sk, const uint8_t *seed);         \
  int nc_mldsa_nat##PS##_signature(uint8_t *sig, const uint8_t *m, size_t mlen,                   \
                                   const uint8_t *ctx, size_t ctxlen, const uint8_t *sk);         \
  int nc_mldsa_nat##PS##_signature_internal(uint8_t *sig, const uint8_t *m, size_t mlen,          \
                                            const uint8_t *pre, size_t prelen,                    \
                                            const uint8_t *rnd, const uint8_t *sk,                \
                                            int externalmu);                                      \
  int nc_mldsa_nat##PS##_signature_pre_hash_internal(uint8_t *sig, const uint8_t *ph,             \
                                                     size_t phlen, const uint8_t *ctx,            \
                                                     size_t ctxlen, const uint8_t *rnd,           \
                                                     const uint8_t *sk, int hashalg);             \
  int nc_mldsa_nat##PS##_verify(const uint8_t *sig, const uint8_t *m, size_t mlen,                \
                                const uint8_t *ctx, size_t ctxlen, const uint8_t *pk);            \
  int nc_mldsa_nat##PS##_verify_internal(const uint8_t *sig, const uint8_t *m, size_t mlen,       \
                                         const uint8_t *pre, size_t prelen, const uint8_t *pk,    \
                                         int externalmu);                                         \
  int nc_mldsa_nat##PS##_verify_pre_hash_internal(const uint8_t *sig, const uint8_t *ph,          \
                                                  size_t phlen, const uint8_t *ctx,               \
                                                  size_t ctxlen, const uint8_t *pk, int hashalg); \
  int nc_mldsa_nat##PS##_verify_extmu(const uint8_t *sig, const uint8_t *mu, const uint8_t *pk);  \
  int nc_mldsa_nat##PS##_pk_from_sk(uint8_t *pk, const uint8_t *sk);
NC_MLDSA_NATIVE_DECL(44)
NC_MLDSA_NATIVE_DECL(65)
NC_MLDSA_NATIVE_DECL(87)
#endif /* NC_MLDSA_HAVE_NATIVE */

#if defined(NC_MLDSA_HIDE_INTERNAL)
#pragma GCC visibility pop
#endif
#endif /* !__ASSEMBLER__ */
#endif /* NC_MLDSA_INTERNAL_H */
