/* libnewciphers: Arm data-independent timing (PSTATE.DIT, FEAT_DIT, Armv8.4-A) around the
 * public functions.  Private header: not installed, not part of the API.
 *
 * WHAT DIT IS.  The register description of the architecture says, for DIT = 0: "The
 * architecture makes no statement about the timing properties of any instructions", and for
 * DIT = 1: "The architecture requires that the execution time of a data-independent-time
 * sequence of code must be independent of all data-independent-time values", followed by the
 * list of the instructions that count as data-independent-time instructions.  [ARM-DIT]  The
 * division instructions are not in that list.  DIT says nothing about branches or addresses
 * that depend on a secret: those remain the library's own business (docs/CT_EVIDENCE.md).
 *
 * WHAT THE LIBRARY DOES.  On AArch64 every public function declared in a scheme header
 * (include/nc_<scheme>.h) is entered through a generated wrapper (nc_dit_wrappers.c) that
 *   1. reads the caller's PSTATE.DIT,
 *   2. sets it,
 *   3. calls the function,
 *   4. restores the bit to what the caller had, on the one path by which the wrapper returns.
 * The function itself is unchanged: inside the library it carries the suffix _nodit (the
 * build force-includes nc_dit_rename.h), and all its return paths, error paths included, come
 * back through the wrapper.  A caller that had DIT set keeps it set; one that had it clear
 * gets it clear again.  The state is per thread (it is part of PSTATE), so nothing is shared.
 * Calls between libraries (nc_hpke -> nc_mlkem) use the _nodit names and do not pass a second
 * wrapper.  A callback the library calls (the hook of nc_randombytes_set_hook) runs with DIT
 * set.  The library does not use longjmp; code that leaves a public function by longjmp from
 * a signal handler would skip the restore, like any other clean-up.
 *
 * WHEN.  Only where nc_cpu reports the feature (src/common/nc_cpu.c): Linux reads HWCAP_DIT,
 * macOS reads hw.optional.arm.FEAT_DIT, and on Windows the feature is never reported, because
 * Windows documents neither a way to ask for it nor that the bit survives a context switch.
 * Where it is not reported the wrapper only calls the function.  NC_CPU_DISABLE cannot remove
 * "dit" (NC_CPU_ENV_MASKABLE); the test mask of nc_cpu can, which is how the tests run both
 * branches on one machine.  The feature set is read once per call.
 *
 * HOW.  The register is read under its generic name and the bit is written with the immediate
 * form as an instruction word, so that an assembler without the DIT mnemonic accepts both:
 *   mrs  x, S3_3_C4_C2_5      "mrs x, DIT"; PSTATE.DIT is bit 24 of the value  [ARM-DIT] [LINUX]
 *   .inst 0xd503415f          "msr DIT, #1"
 *   .inst 0xd503405f          "msr DIT, #0"
 * The two words are 0xd500401f | op1 3 << 16 | op2 2 << 5 | imm << 8, the encoding the Linux
 * kernel uses for the same purpose [LINUX]; they are the words tests/ct/vg_arm64_probe.c
 * executes on the runners, and tests/test_dit.c checks on a machine with DIT that the bit
 * read back is the bit written.  All three are unprivileged.  They are executed only when the
 * feature is reported; a processor without FEAT_DIT, or Valgrind (which hides HWCAP_DIT and
 * raises SIGILL on them, docs/CT_EVIDENCE.md section 1a), never reaches them.
 *
 * NOT DONE.  x86: Intel's data operand independent timing mode is bit 0 of the model-specific
 * register IA32_UARCH_MISC_CTL (1B01H), which Intel tells applications to "ask the operating
 * system" for [INTEL-DOIT]; a library cannot write a model-specific register from user mode,
 * and this one does not try, nor does it look for an AMD counterpart.  Nothing in this file
 * compiles to an instruction on x86.  Compilers without GNU inline assembly for AArch64
 * (MSVC) are not supported by the library on this architecture; with one, the wrappers are
 * not built (CMakeLists.txt).
 *
 * [ARM-DIT]    Arm A-profile Architecture Registers (DDI 0601), "DIT, Data Independent Timing":
 *              field DIT, bit [24]; MRS/MSR DIT is op0=3, op1=3, CRn=4, CRm=2, op2=5; MSR DIT,
 *              #imm is op0=0, op1=3, CRn=4, op2=2.  Read on 2026-12-22 in a mirror of that
 *              document (arm.jonpalmisc.com, version 2026.09); Arm's own pages did not load.
 * [LINUX]      Linux, arch/arm64/include/asm/sysreg.h (pstate_field(3, 2), ENCODE_PSTATE,
 *              SET_PSTATE_DIT) and arch/arm64/include/uapi/asm/ptrace.h (PSR_DIT_BIT
 *              0x01000000); Documentation/arch/arm64/elf_hwcaps.rst: HWCAP_DIT is
 *              "Functionality implied by ID_AA64PFR0_EL1.DIT == 0b0001".
 * [INTEL-DOIT] Intel, "Data Operand Independent Timing ISA Guidance" (as updated 2026-11-13).
 * How macOS is asked for the feature: [APPLE-DIT] in src/common/nc_cpu.c. */
#ifndef NC_DIT_H
#define NC_DIT_H

#include <stdint.h>
#include "nc_cpu.h"

/* What nc_ct_enter() found: NC_DIT_WAS_CLEAR (it set the bit and nc_ct_leave() clears it),
 * NC_DIT_WAS_SET (the caller had it set; nothing to undo) or NC_DIT_UNAVAILABLE (not reported
 * on this machine, or not AArch64; nothing was touched). */
typedef unsigned nc_dit_state;
#define NC_DIT_WAS_CLEAR   0u
#define NC_DIT_WAS_SET     1u
#define NC_DIT_UNAVAILABLE 2u

#if defined(__aarch64__) && (defined(__GNUC__) || defined(__clang__))
#define NC_DIT_COMPILED 1

/* The caller's PSTATE.DIT, 0 or 1.  Only where the feature is reported. */
static inline unsigned nc_dit_read(void)
{
    uint64_t v;
    __asm__ volatile("mrs %0, s3_3_c4_c2_5" : "=r"(v));
    return (unsigned)((v >> 24) & 1u);
}

static inline nc_dit_state nc_ct_enter(void)
{
    if (!nc_cpu_has(NC_CPU_ARM_DIT)) return NC_DIT_UNAVAILABLE;
    if (nc_dit_read()) return NC_DIT_WAS_SET;
    __asm__ volatile(".inst 0xd503415f"); /* msr DIT, #1 */
    return NC_DIT_WAS_CLEAR;
}

static inline void nc_ct_leave(nc_dit_state st)
{
    if (st == NC_DIT_WAS_CLEAR) __asm__ volatile(".inst 0xd503405f"); /* msr DIT, #0 */
}

#else
#define NC_DIT_COMPILED 0
static inline nc_dit_state nc_ct_enter(void) { return NC_DIT_UNAVAILABLE; }
static inline void nc_ct_leave(nc_dit_state st) { (void)st; }
#endif

/* The body of a generated wrapper.  `ret` is the return type, `name` the public function,
 * `fn` the library function and `args` its parenthesised argument list. */
#if defined(NC_DIT_SELFTEST)
/* Test build (tests/test_dit.c): the library function is not called.  The probe is told which
 * wrapper called it and returns the value the wrapper has to pass on. */
uintptr_t nc_dit_selftest_probe(const char *name);
#define NC_DIT_WRAP(ret, name, fn, args) \
    do { nc_dit_state st_ = nc_ct_enter(); ret r_ = (ret)nc_dit_selftest_probe(#name); nc_ct_leave(st_); return r_; } while (0)
#define NC_DIT_WRAP_VOID(name, fn, args) \
    do { nc_dit_state st_ = nc_ct_enter(); (void)nc_dit_selftest_probe(#name); nc_ct_leave(st_); } while (0)
#else
#define NC_DIT_WRAP(ret, name, fn, args) \
    do { nc_dit_state st_ = nc_ct_enter(); ret r_ = fn args; nc_ct_leave(st_); return r_; } while (0)
#define NC_DIT_WRAP_VOID(name, fn, args) \
    do { nc_dit_state st_ = nc_ct_enter(); fn args; nc_ct_leave(st_); } while (0)
#endif

#endif /* NC_DIT_H */
