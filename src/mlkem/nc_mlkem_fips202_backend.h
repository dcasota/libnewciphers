/* libnewciphers - FIPS 202 (Keccak) backend of the native build of ML-KEM.
 * Selected with MLK_CONFIG_FIPS202_BACKEND_FILE in nc_mlkem_config.h (native build only).
 *
 * It replaces upstream's default profile (upstream/mlkem/src/fips202/native/auto.h) by a fixed
 * choice that needs nothing beyond what the dispatcher in nc_mlkem.c checks at run time:
 *
 *   x86_64   Keccak-f1600x4 in AVX2 assembly (upstream keccak_f1600_x4_avx2.h). Single Keccak-f1600
 *            stays in C, as in upstream's default profile without AVX-512. The AVX-512 variants are
 *            not used: the library has no AVX-512 feature bit (src/common/nc_cpu.h), and Valgrind
 *            cannot execute EVEX code.
 *   aarch64  Keccak-f1600 in scalar assembly (x1_scalar.h) and Keccak-f1600x4 as the scalar/Neon
 *            hybrid (x4_v8a_scalar.h). Both use Armv8.0-A instructions only. Upstream's default
 *            profile selects the Armv8.4-A SHA3 variants (EOR3/RAX1/XAR/BCAX) when the COMPILER
 *            targets them (__ARM_FEATURE_SHA3, e.g. every macOS arm64 build). That is a
 *            compile-time decision, which docs/CONVENTIONS.md does not allow for a default path,
 *            and the SHA3 instructions are not part of the run-time check; they are left out.
 *
 * The files included here are upstream's, unchanged. */
#ifndef NC_MLKEM_FIPS202_BACKEND_H
#define NC_MLKEM_FIPS202_BACKEND_H

#include "src/sys.h"

#if defined(MLK_SYS_X86_64) && defined(MLK_SYS_X86_64_AVX2) && defined(MLK_SYSV_ABI_SUPPORTED)
#include "src/fips202/native/x86_64/keccak_f1600_x4_avx2.h"
#elif defined(MLK_SYS_AARCH64) && defined(MLK_SYS_AARCH64_NEON)
#include "src/fips202/native/aarch64/x1_scalar.h"
#include "src/fips202/native/aarch64/x4_v8a_scalar.h"
#else
#error "nc_mlkem_fips202_backend.h: the native build of ML-KEM exists for x86_64 (AVX2) and AArch64 only"
#endif

#endif /* NC_MLKEM_FIPS202_BACKEND_H */
