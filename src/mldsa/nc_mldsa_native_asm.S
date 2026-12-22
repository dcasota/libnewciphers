/* libnewciphers - ML-DSA: the assembly of the native build of mldsa-native v2.1.0.
 *
 * One assembly unit for all three parameter sets: upstream mldsa_native_asm.S included once with
 * MLD_CONFIG_MULTILEVEL_WITH_SHARED (upstream examples/monolithic_build_multilevel_native,
 * Makefile: ASMFLAGS = -DMLD_CONFIG_MULTILEVEL_WITH_SHARED). The routines do not depend on the
 * parameter set; 44 is named because upstream's headers require a set to be configured.
 *
 * The configuration (nc_mldsa_config.h, NC_MLDSA_NATIVE_BUILD) is the one of nc_mldsa_native.c,
 * so the assembly defines exactly the routines that file calls, under the same namespace prefix
 * (global labels nc_mldsa_nup_<routine>, with a leading underscore on Apple targets). Upstream
 * guards every file by its architecture and backend macros: on a target without a native backend
 * this unit assembles to an empty object. */
#include "nc_mldsa_internal.h"

#if NC_MLDSA_HAVE_NATIVE
/* The routines are global labels (assembly has no internal linkage across files; nc_mldsa_native.c
 * calls them). On ELF and Mach-O they are marked hidden here, so that a shared library built from
 * the static one does not export them; the directives set a symbol attribute and change no byte
 * of the code (mldsa_asm_proved compares the bytes, and checks the attribute on ELF). COFF has no
 * such attribute. The lists are the 19 routines upstream assembles for this configuration on
 * each architecture: the arithmetic of native/<arch>/meta.h and the Keccak that upstream
 * fips202/native/<arch>/auto.h selects. */
#if defined(__ELF__)
#define NC_HIDE(r) .hidden nc_mldsa_nup_##r
#elif defined(__APPLE__)
#define NC_HIDE(r) .private_extern _nc_mldsa_nup_##r
#else
#define NC_HIDE(r)
#endif
#if defined(NC_MLDSA_NATIVE_X86_64)
NC_HIDE(ntt_avx2_asm)
NC_HIDE(invntt_avx2_asm)
NC_HIDE(nttunpack_avx2_asm)
NC_HIDE(pointwise_avx2_asm)
NC_HIDE(pointwise_acc_l4_avx2_asm)
NC_HIDE(pointwise_acc_l5_avx2_asm)
NC_HIDE(pointwise_acc_l7_avx2_asm)
NC_HIDE(poly_caddq_avx2_asm)
NC_HIDE(poly_chknorm_avx2_asm)
NC_HIDE(poly_decompose_32_avx2_asm)
NC_HIDE(poly_decompose_88_avx2_asm)
NC_HIDE(poly_use_hint_32_avx2_asm)
NC_HIDE(poly_use_hint_88_avx2_asm)
NC_HIDE(polyz_unpack_17_avx2_asm)
NC_HIDE(polyz_unpack_19_avx2_asm)
NC_HIDE(rej_uniform_avx2_asm)
NC_HIDE(rej_uniform_eta2_avx2_asm)
NC_HIDE(rej_uniform_eta4_avx2_asm)
NC_HIDE(keccak_f1600_x4_avx2_asm)
#else
NC_HIDE(ntt_aarch64_asm)
NC_HIDE(intt_aarch64_asm)
NC_HIDE(poly_pointwise_montgomery_aarch64_asm)
NC_HIDE(polyvecl_pointwise_acc_montgomery_l4_aarch64_asm)
NC_HIDE(polyvecl_pointwise_acc_montgomery_l5_aarch64_asm)
NC_HIDE(polyvecl_pointwise_acc_montgomery_l7_aarch64_asm)
NC_HIDE(poly_caddq_aarch64_asm)
NC_HIDE(poly_chknorm_aarch64_asm)
NC_HIDE(poly_decompose_32_aarch64_asm)
NC_HIDE(poly_decompose_88_aarch64_asm)
NC_HIDE(poly_use_hint_32_aarch64_asm)
NC_HIDE(poly_use_hint_88_aarch64_asm)
NC_HIDE(polyz_unpack_17_aarch64_asm)
NC_HIDE(polyz_unpack_19_aarch64_asm)
NC_HIDE(rej_uniform_aarch64_asm)
NC_HIDE(rej_uniform_eta2_aarch64_asm)
NC_HIDE(rej_uniform_eta4_aarch64_asm)
#if defined(MLD_SYS_AARCH64_FAST_SHA3) || defined(MLD_SYS_AARCH64_SLOW_BARREL_SHIFTER)
#error "the Keccak list below assumes upstream's default AArch64 tuning"
#endif
#if defined(__ARM_FEATURE_SHA3) && defined(__APPLE__)
NC_HIDE(keccak_f1600_x1_v84a_aarch64_asm)
NC_HIDE(keccak_f1600_x2_v84a_aarch64_asm)
#elif defined(__ARM_FEATURE_SHA3)
NC_HIDE(keccak_f1600_x1_scalar_aarch64_asm)
NC_HIDE(keccak_f1600_x4_v8a_v84a_scalar_hybrid_aarch64_asm)
#else
NC_HIDE(keccak_f1600_x1_scalar_aarch64_asm)
NC_HIDE(keccak_f1600_x4_v8a_scalar_hybrid_aarch64_asm)
#endif
#endif

#define NC_MLDSA_NATIVE_BUILD
#define MLD_CONFIG_FILE "nc_mldsa_config.h"
#define MLD_CONFIG_MULTILEVEL_WITH_SHARED
#define MLD_CONFIG_PARAMETER_SET 44
#include "mldsa_native_asm.S"
#endif

/* A non-executable stack for this object on ELF targets, also when it is empty (the upstream
 * files mark their own objects; an object without the note would make the linker assume an
 * executable stack for the whole program). */
#if defined(__ELF__)
.section .note.GNU-stack,"",%progbits
#endif
