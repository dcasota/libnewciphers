/* Which arm64 instructions can this machine, and Valgrind on this machine, execute?
 *
 * Runs one instruction of each group below and reports whether it executed or raised SIGILL.
 * Run it natively and under Valgrind and compare:
 *
 *   cc -O1 -o vg_arm64_probe tests/ct/vg_arm64_probe.c
 *   ./vg_arm64_probe
 *   valgrind -q ./vg_arm64_probe
 *
 * An instruction that executes natively and not under Valgrind cannot be covered by the
 * ct_check harness: a backend that uses it has no memcheck evidence on arm64, whatever the
 * source says. The groups are the ones the library uses on arm64 today (AES, PMULL in
 * src/aead) and the ones named for possible backends (SHA-2, SHA-512, SHA-3, the DIT bit).
 * It also prints AT_HWCAP as the program sees it: Valgrind hides the features it does not
 * implement, so code that selects a backend from AT_HWCAP takes another path under Valgrind
 * than natively.
 *
 * The instructions are given as words so that the file builds without -march options. The
 * words were checked against the output of the clang 22.1.8 assembler for the mnemonics in
 * the table. Linux arm64 only; the result is printed, the exit status is 0 unless the
 * program itself fails. Results of the runs made so far: docs/CT_EVIDENCE.md, section 1a. */
#if !defined(__linux__) || !defined(__aarch64__)
#error "vg_arm64_probe.c is for Linux on arm64"
#endif
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/auxv.h>

#define PROBE(fn, word)                                                                       \
    __attribute__((noinline)) static void fn(void) {                                          \
        __asm__ volatile(".inst " #word : : : "v0", "v1", "v2", "v3", "x9", "cc");            \
    }
PROBE(p_aese,      0x4e284820) /* aese      v0.16b, v1.16b */
PROBE(p_pmull,     0x0ee2e020) /* pmull     v0.1q, v1.1d, v2.1d */
PROBE(p_sha256h,   0x5e024020) /* sha256h   q0, q1, v2.4s */
PROBE(p_sha512h,   0xce628020) /* sha512h   q0, q1, v2.2d */
PROBE(p_sha512su0, 0xcec08020) /* sha512su0 v0.2d, v1.2d */
PROBE(p_eor3,      0xce020c20) /* eor3      v0.16b, v1.16b, v2.16b, v3.16b */
PROBE(p_rax1,      0xce628c20) /* rax1      v0.2d, v1.2d, v2.2d */
PROBE(p_xar,       0xce820420) /* xar       v0.2d, v1.2d, v2.2d, #1 */
PROBE(p_bcax,      0xce220c20) /* bcax      v0.16b, v1.16b, v2.16b, v3.16b */
PROBE(p_mrs_dit,   0xd53b42a9) /* mrs       x9, dit */
/* Sets PSTATE.DIT and clears it again; DIT is 0 at process start on Linux. */
__attribute__((noinline)) static void p_msr_dit(void) {
    __asm__ volatile(".inst 0xd503415f\n\t.inst 0xd503405f"); /* msr dit, #1 ; msr dit, #0 */
}

static const struct { const char *insn, *feature; void (*fn)(void); unsigned long hwcap; const char *hwcap_name; } T[] = {
    {"aese",        "FEAT_AES",    p_aese,      1ul << 3,  "HWCAP_AES"},
    {"pmull",       "FEAT_PMULL",  p_pmull,     1ul << 4,  "HWCAP_PMULL"},
    {"sha256h",     "FEAT_SHA256", p_sha256h,   1ul << 6,  "HWCAP_SHA2"},
    {"sha512h",     "FEAT_SHA512", p_sha512h,   1ul << 21, "HWCAP_SHA512"},
    {"sha512su0",   "FEAT_SHA512", p_sha512su0, 1ul << 21, "HWCAP_SHA512"},
    {"eor3",        "FEAT_SHA3",   p_eor3,      1ul << 17, "HWCAP_SHA3"},
    {"rax1",        "FEAT_SHA3",   p_rax1,      1ul << 17, "HWCAP_SHA3"},
    {"xar",         "FEAT_SHA3",   p_xar,       1ul << 17, "HWCAP_SHA3"},
    {"bcax",        "FEAT_SHA3",   p_bcax,      1ul << 17, "HWCAP_SHA3"},
    {"mrs x9, dit", "FEAT_DIT",    p_mrs_dit,   1ul << 24, "HWCAP_DIT"},
    {"msr dit, #1", "FEAT_DIT",    p_msr_dit,   1ul << 24, "HWCAP_DIT"},
};

static sigjmp_buf env;
static void on_sigill(int sig) { siglongjmp(env, sig); }

int main(void) {
    struct sigaction sa;
    unsigned long caps = getauxval(AT_HWCAP);
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_sigill;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGILL, &sa, NULL) != 0) { perror("sigaction"); return 1; }
    printf("AT_HWCAP = 0x%lx\n", caps);
    printf("%-12s %-12s %-13s %s\n", "instruction", "feature", "in AT_HWCAP", "executed");
    for (size_t i = 0; i < sizeof T / sizeof *T; i++) {
        volatile int ran = 0;
        if (sigsetjmp(env, 1) == 0) { T[i].fn(); ran = 1; }
        printf("%-12s %-12s %-13s %s\n", T[i].insn, T[i].feature, (caps & T[i].hwcap) ? "yes" : "no",
               ran ? "yes" : "no (SIGILL)");
        fflush(stdout);
    }
    return 0;
}
