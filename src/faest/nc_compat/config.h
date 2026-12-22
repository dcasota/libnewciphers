/* libnewciphers - build configuration of the vendored FAEST sources.
 * SPDX-License-Identifier: MIT
 *
 * Upstream generates <config.h> with meson. This file takes its place (the nc_faest target
 * defines HAVE_CONFIG_H and has this directory first on its include path), so that what is
 * compiled is written down here and not decided by which intrinsics headers a compiler happens
 * to ship (that is what upstream/compat.h does without a config.h; it would also enable the
 * AVX-512 and GFNI code).
 *
 * A HAVE_<isa> macro means "compile the code for this instruction set extension". Whether that
 * code RUNS is decided at run time, by the shared CPU feature module (../nc_faest_cpu.c). The
 * functions carry target attributes; no -maes / -mavx2 is given for these files. (The field
 * arithmetic is different: it is compiled once per backend, see CMakeLists.txt.)
 *
 * Compiled:
 *   x86-64            SSE2, AVX2, AES-NI, PCLMULQDQ
 *   AArch64, little   NEON, ARMv8 AES
 *   everything else   portable C only
 * Compiled only on request (CMake option NC_FAEST_VAES, default OFF):
 *   x86-64            VAES, 256-bit, VEX encoding (AES of PRG and OWF, two or more blocks at a
 *                     time). Valgrind 3.20, the version of this project's constant-time runs,
 *                     presents a processor without VAES, so the library never selects this
 *                     code there and no constant-time target can execute it; by the rule of
 *                     docs/CONVENTIONS.md it therefore cannot be on by default. Its known
 *                     answers were checked on one machine (src/faest/README.md).
 * Not compiled on any platform (NC_FAEST has no switch for them):
 *   AVX-512F / AVX-512BW / VPCLMULQDQ-512 and GFNI code. Valgrind cannot execute these
 *   instructions, so the constant-time check of this library (tests/ct) could not cover them,
 *   and no test machine of the project is guaranteed to have them. HAVE_OPENSSL: no OpenSSL
 *   dependency. 32-bit x86 and 32-bit ARM: portable C (not a release platform, not testable
 *   here). */
#ifndef NC_FAEST_CONFIG_H
#define NC_FAEST_CONFIG_H

#if !defined(NC_FAEST_PORTABLE_ONLY) /* CMake option NC_FAEST_HWACCEL=OFF */
#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
#define HAVE_SSE2
#define HAVE_AVX2
#define HAVE_AESNI
#define HAVE_PCLMUL
#if defined(NC_FAEST_VAES)
#define HAVE_VAES
#endif
/* _mm_loadu_si64(): GCC 9, clang 8. _mm_cvtsi128_si64(): every x86-64 compiler. Without the
 * macro upstream/compat.h supplies its own definition, so an older compiler still builds. */
#if (defined(__clang__) && __clang_major__ >= 8) || (!defined(__clang__) && __GNUC__ >= 9)
#define HAVE_MM_LOADU_SI64
#endif
#define HAVE_MM_CVTSI128_SI64
#endif

#if defined(__aarch64__) && defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__ && \
    (defined(__GNUC__) || defined(__clang__))
#define HAVE_NEON
#define HAVE_ARM_AES
#endif
#endif /* !NC_FAEST_PORTABLE_ONLY */

/* run-time detection on Linux/ARM: getauxval(AT_HWCAP) */
#if defined(__linux__)
#define HAVE_SYS_AUXV_H
#if defined(__aarch64__) || defined(__arm__)
#define HAVE_ASM_HWCAP_H
#endif
#endif

/* C11 atomics for the caches of the detected capabilities and of the selected field backend
 * (upstream uses InitOnceExecuteOnce() on Windows and does not look at this macro there). */
#if !defined(_WIN32) && !defined(__STDC_NO_ATOMICS__)
#define HAVE_STDATOMIC
#endif

/* upstream's faest_aligned_alloc()/faest_aligned_free() become aligned_alloc()/free(), which
 * nc_faest_namespace.h redirects to the tracked heap of nc_faest.c */
#define HAVE_ALIGNED_ALLOC

/* Deliberately not defined: HAVE_EXPLICIT_BZERO, HAVE_MEMSET_EXPLICIT, HAVE_MEMPCPY,
 * HAVE_TIMINGSAFE_BCMP. Upstream's own compat_*.c are compiled instead on every platform, so
 * that wiping, the constant-time comparison and mempcpy do not depend on what the C library of
 * the target has (explicit_bzero: glibc 2.25; timingsafe_bcmp: macOS 10.12.1, not glibc). */

#endif
