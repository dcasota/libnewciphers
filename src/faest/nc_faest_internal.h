/* libnewciphers - FAEST: selection of the implementation, for tests only.
 * SPDX-License-Identifier: MIT
 *
 * NOT part of the public API and not installed. The test programs (tests/test_faest.c,
 * tests/ct/ct_check.c, tests/ct/dudect.c) use it to run the same vectors through every
 * implementation that is compiled into the library, and to say in their output which one a
 * normal call uses on the machine they run on.
 *
 * The library chooses by itself from what the shared CPU feature module allows
 * (src/common/nc_cpu.h, through nc_faest_cpu.c; upstream/field_dispatch.c), at every use and
 * without a cache. The selectors below act AFTER that module: what NC_CPU_DISABLE or the test
 * mask of nc_cpu removed is gone for them as well ("the processor" below means: what nc_cpu
 * reports). Two things are chosen (with the field backend on AUTO, an instruction set level
 * also limits the choice of the field backend):
 *
 *  1. the FIELD ARITHMETIC backend (prover, verifier, VOLE hash, leaf hash): one of
 *     u64 (portable C), sse2, avx2 (AVX2 + PCLMULQDQ), neon;
 *  2. the INSTRUCTION SET LEVEL that the AES code (PRG, OWF, witness) and the XOR / bit matrix
 *     transpose helpers may use.
 *
 * Both selectors are process-wide plain variables, meant to be set while no other thread is
 * inside a FAEST function. They only ever REMOVE capabilities: no call here can make the
 * library execute an instruction the processor does not have (a request for something the
 * build or the processor lacks returns NC_ERR and changes nothing). */
#ifndef NC_FAEST_INTERNAL_H
#define NC_FAEST_INTERNAL_H

#include "nc_common.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Field arithmetic backend. */
#define NC_FAEST_FIELDS_AUTO 0 /* the library's own choice (default) */
#define NC_FAEST_FIELDS_U64 1  /* portable C, 64-bit words; in every build */
#define NC_FAEST_FIELDS_SSE2 2 /* x86-64 */
#define NC_FAEST_FIELDS_AVX2 3 /* x86-64 with AVX2 and PCLMULQDQ */
#define NC_FAEST_FIELDS_NEON 4 /* AArch64 */

/* Returns NC_OK, or NC_ERR if the backend is not in this build or the processor cannot run it. */
int nc_faest_internal_set_fields(int backend);
/* Name of the backend the next call uses: "u64", "sse2", "avx2" or "neon". */
const char *nc_faest_internal_fields_name(void);

/* Instruction set level of the AES code and of the XOR / transpose helpers. Each level is a
 * set of processor capabilities; the library then behaves exactly as on a processor that has
 * these and no others. */
#define NC_FAEST_ISA_AUTO 0       /* everything the processor has (default) */
#define NC_FAEST_ISA_PORTABLE 1   /* none: C helpers; C AES, or Windows CNG AES on Windows */
#define NC_FAEST_ISA_X86_SSE2 2   /* SSE2 helpers; AES as PORTABLE */
#define NC_FAEST_ISA_X86_AESNI 3  /* SSE2 helpers, AES-NI */
#define NC_FAEST_ISA_X86_AVX2 4   /* AVX2 helpers, AES-NI with AVX2 (several blocks at a time) */
#define NC_FAEST_ISA_X86_VAES 5   /* AVX2 helpers, VAES (256-bit); builds with NC_FAEST_VAES only */
#define NC_FAEST_ISA_ARM_NEON 6   /* NEON helpers; AES as PORTABLE */
#define NC_FAEST_ISA_ARM_AES 7    /* NEON helpers, ARMv8 AES */

/* Returns NC_OK, or NC_ERR if the level is not in this build or the processor cannot run it. */
int nc_faest_internal_set_isa(int level);
/* What the next call uses for AES: "vaes", "aesni+avx2", "aesni", "armv8-aes", "cng" (Windows
 * CNG, BCryptEncrypt) or "c" (upstream's portable AES). */
const char *nc_faest_internal_aes_name(void);
/* What the next call uses for XOR and bit matrix transposition: "avx2", "sse2", "neon" or "c". */
const char *nc_faest_internal_simd_name(void);

#ifdef __cplusplus
}
#endif

#endif
