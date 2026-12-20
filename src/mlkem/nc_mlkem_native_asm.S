/* libnewciphers - ML-KEM: the assembly kernels of the native build (see nc_mlkem_native.c).
 *
 * Upstream's single assembly unit (upstream/mlkem/mlkem_native_asm.S, unchanged) under the
 * configuration of the native build (nc_mlkem_config.h with NC_MLKEM_BUILD_NATIVE). Each kernel
 * file is guarded by upstream for its architecture and backend, so this unit contains the
 * x86_64 AVX2 kernels on x86_64 and the AArch64 kernels on AArch64, and nothing else: the
 * AVX-512 and Armv8.4-A SHA3 Keccak files are included by upstream's unit but are empty here
 * (nc_mlkem_fips202_backend.h does not request them).
 *
 * The kernels are global symbols nc_mlkem_native_<kernel> (with the leading underscore of Mach-O
 * on macOS): assembly has no internal linkage across files, and nc_mlkem_native.c calls them.
 * On ELF and Mach-O they are marked hidden below, so that a shared library built from the static
 * library does not export them; the directives only set a symbol attribute and change no byte of
 * the code. COFF (Windows) has no such attribute. The list is the one of
 * tests/kat/mlkem/hol_light_kernels.txt (src/mlkem/hol_light_kernels.py).
 *
 * Empty for a target without a native backend (nc_mlkem_internal.h). */
#define NC_MLKEM_BUILD_NATIVE 1
#include "nc_mlkem_internal.h"

#if defined(NC_MLKEM_NATIVE)

#if defined(__ELF__)
#define NC_HIDE(k) .hidden nc_mlkem_native_##k
#elif defined(__APPLE__)
#define NC_HIDE(k) .private_extern _nc_mlkem_native_##k
#else
#define NC_HIDE(k)
#endif

#if defined(NC_MLKEM_NATIVE_X86_64)
NC_HIDE(ntt_avx2_asm)
NC_HIDE(invntt_avx2_asm)
NC_HIDE(nttunpack_avx2_asm)
NC_HIDE(nttfrombytes_avx2_asm)
NC_HIDE(ntttobytes_avx2_asm)
NC_HIDE(reduce_avx2_asm)
NC_HIDE(tomont_avx2_asm)
NC_HIDE(rej_uniform_avx2_asm)
NC_HIDE(poly_mulcache_compute_avx2_asm)
NC_HIDE(polyvec_basemul_acc_montgomery_cached_k2_avx2_asm)
NC_HIDE(polyvec_basemul_acc_montgomery_cached_k3_avx2_asm)
NC_HIDE(polyvec_basemul_acc_montgomery_cached_k4_avx2_asm)
NC_HIDE(poly_compress_d4_avx2_asm)
NC_HIDE(poly_compress_d5_avx2_asm)
NC_HIDE(poly_compress_d10_avx2_asm)
NC_HIDE(poly_compress_d11_avx2_asm)
NC_HIDE(poly_decompress_d4_avx2_asm)
NC_HIDE(poly_decompress_d5_avx2_asm)
NC_HIDE(poly_decompress_d10_avx2_asm)
NC_HIDE(poly_decompress_d11_avx2_asm)
NC_HIDE(keccak_f1600_x4_avx2_asm)
#else
NC_HIDE(ntt_aarch64_asm)
NC_HIDE(intt_aarch64_asm)
NC_HIDE(poly_reduce_aarch64_asm)
NC_HIDE(poly_tomont_aarch64_asm)
NC_HIDE(poly_mulcache_compute_aarch64_asm)
NC_HIDE(polyvec_basemul_acc_montgomery_cached_k2_aarch64_asm)
NC_HIDE(polyvec_basemul_acc_montgomery_cached_k3_aarch64_asm)
NC_HIDE(polyvec_basemul_acc_montgomery_cached_k4_aarch64_asm)
NC_HIDE(poly_tobytes_aarch64_asm)
NC_HIDE(poly_frombytes_aarch64_asm)
NC_HIDE(rej_uniform_aarch64_asm)
NC_HIDE(poly_compress_d4_aarch64_asm)
NC_HIDE(poly_compress_d5_aarch64_asm)
NC_HIDE(poly_compress_d10_aarch64_asm)
NC_HIDE(poly_compress_d11_aarch64_asm)
NC_HIDE(poly_decompress_d4_aarch64_asm)
NC_HIDE(poly_decompress_d5_aarch64_asm)
NC_HIDE(poly_decompress_d10_aarch64_asm)
NC_HIDE(poly_decompress_d11_aarch64_asm)
NC_HIDE(keccak_f1600_x1_scalar_aarch64_asm)
NC_HIDE(keccak_f1600_x4_v8a_scalar_hybrid_aarch64_asm)
#endif

#define MLK_CONFIG_MULTILEVEL_WITH_SHARED
#define MLK_CONFIG_PARAMETER_SET 512
#include "mlkem_native_asm.S"

#elif defined(__ELF__)
/* No native backend for this target: an empty object that still marks the stack non-executable. */
.section .note.GNU-stack,"",%progbits
#endif
