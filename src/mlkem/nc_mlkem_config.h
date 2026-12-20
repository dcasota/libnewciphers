/* libnewciphers - mlkem-native configuration (replaces upstream mlkem_native_config.h).
 * Selected via -DMLK_CONFIG_FILE="nc_mlkem_config.h".
 *
 * Monolithic multi-level build: a translation unit includes upstream mlkem_native.c once per
 * parameter set (512 / 768 / 1024). All upstream functions and data (internal AND upstream
 * "external" API) get internal linkage (static).
 *
 * The same upstream code is built twice (README.md, "Native backends"):
 *
 *   portable build   nc_mlkem.c: the portable C backend only. MLK_CONFIG_USE_NATIVE_BACKEND_ARITH
 *                    and MLK_CONFIG_USE_NATIVE_BACKEND_FIPS202 are NOT defined. Namespace prefix
 *                    nc_mlkem_mlk (-> nc_mlkem_mlk512_enc, ...; all static).
 *   native build     nc_mlkem_native.c and nc_mlkem_native_asm.S, which define
 *                    NC_MLKEM_BUILD_NATIVE before anything else: upstream's x86_64 AVX2 or AArch64
 *                    assembly backends for the arithmetic and for Keccak. Namespace prefix
 *                    nc_mlkem_native; the C functions are static, the assembly kernels are global
 *                    symbols nc_mlkem_native_<kernel> (assembly has no internal linkage across
 *                    files).
 *
 * The public functions in nc_mlkem.c choose one of the two builds per operation with
 * nc_cpu_has() (src/common/nc_cpu.h). */
#ifndef NC_MLKEM_CONFIG_H
#define NC_MLKEM_CONFIG_H

/* MLK_CONFIG_PARAMETER_SET is set by nc_mlkem.c / nc_mlkem_native.c before each inclusion. */
#define MLK_CONFIG_MULTILEVEL_BUILD
#define MLK_CONFIG_INTERNAL_API_QUALIFIER static
#define MLK_CONFIG_EXTERNAL_API_QUALIFIER static

#if defined(NC_MLKEM_BUILD_NATIVE)
#define MLK_CONFIG_NAMESPACE_PREFIX nc_mlkem_native

/* x86_64: upstream enables its AVX2 backend only when the compiler targets AVX2 (__AVX2__ in
 * src/sys.h). This build is NOT compiled with -mavx2: the C code of both builds is compiled with
 * the same flags, and the AVX2 instructions are only those of the upstream assembly kernels. The
 * build therefore states the fact itself; the dispatcher (nc_mlkem.c) guarantees that the native
 * build runs only on a processor that has every feature the kernels use. sys.h defines the same
 * macro, with the same (empty) value, when a user compiles with -mavx2. */
#if defined(__x86_64__) || defined(_M_X64) || defined(_M_AMD64)
#define MLK_SYS_X86_64_AVX2
#endif

#define MLK_CONFIG_USE_NATIVE_BACKEND_ARITH
#define MLK_CONFIG_ARITH_BACKEND_FILE "native/meta.h"
#define MLK_CONFIG_USE_NATIVE_BACKEND_FIPS202
#define MLK_CONFIG_FIPS202_BACKEND_FILE "nc_mlkem_fips202_backend.h"

/* Upstream asks mlk_sys_check_capability() before every call of a kernel and falls back to C
 * when it says no. In this build the answer is a constant: the decision is taken ONCE per
 * operation by the dispatcher in nc_mlkem.c, which enters this build only after
 * nc_cpu_has(NC_MLKEM_NATIVE_NEED) said yes. A per-call query of nc_cpu would let one operation
 * mix kernels and C code if the CPU test mask changed in another thread meanwhile; with the x86_64
 * backend that would be wrong, not merely slow (the AVX2 NTT keeps polynomials in a permuted
 * coefficient order, mlk_poly_permute_bitrev_to_custom, that the C code does not use).
 * AVX-512 and the Armv8.4-A SHA3 extension are never reported: their code is not used
 * (nc_mlkem_fips202_backend.h). */
#define MLK_CONFIG_CUSTOM_CAPABILITY_FUNC
#if !defined(__ASSEMBLER__)
#include "src/sys.h"
static MLK_INLINE int mlk_sys_check_capability(mlk_sys_cap cap)
{
    return cap == MLK_SYS_CAP_X86_64_AVX2 || cap == MLK_SYS_CAP_AARCH64_NEON;
}
#endif

#else /* !NC_MLKEM_BUILD_NATIVE */
#define MLK_CONFIG_NAMESPACE_PREFIX nc_mlkem_mlk
#endif /* NC_MLKEM_BUILD_NATIVE */

/* Pairwise consistency test (encaps + decaps with the fresh key, MLK_ERR_PCT_FAIL on a
 * mismatch). It is a FIPS 140-3 module requirement (IG 10.3.A), not a FIPS 203 one, so it
 * is off by default to keep keygen at its specified cost; the CMake option
 * NC_MLKEM_KEYGEN_PCT turns it on for deployments that want the self-check. */
#if defined(NC_MLKEM_KEYGEN_PCT)
#define MLK_CONFIG_KEYGEN_PCT
#endif

/* Constant-time testing: route upstream secret/declassify markings through
 * include/nc_ct.h (see the small patch in upstream/mlkem/src/common.h). */
#if defined(NC_CT_TESTING)
#define MLK_CONFIG_CT_TESTING_ENABLED
#endif

/* Randomness: the library-wide RNG. A failure is reported as MLK_ERR_RNG_FAIL. */
#define MLK_CONFIG_CUSTOM_RANDOMBYTES
#if !defined(__ASSEMBLER__)
#include <stddef.h>
#include <stdint.h>
#include "nc_common.h"
#include "src/sys.h"
static MLK_INLINE int mlk_randombytes(uint8_t *ptr, size_t len)
{
  return nc_randombytes(ptr, len) == NC_OK ? 0 : -1;
}
#endif

/* Zeroization of secrets: the library-wide wipe that is never optimized away. */
#define MLK_CONFIG_CUSTOM_ZEROIZE
#if !defined(__ASSEMBLER__)
static MLK_INLINE void mlk_zeroize(void *ptr, size_t len)
{
  nc_memzero(ptr, len);
}
#endif

/* Default namespace (required by upstream internals; unused because of the explicit
 * MLK_CONFIG_NAMESPACE_PREFIX above). */
#define MLK_DEFAULT_NAMESPACE_PREFIX PQCP_MLKEM_NATIVE_MLKEM

#endif /* NC_MLKEM_CONFIG_H */
