/* libnewciphers - FAEST: CPU features for the upstream code, from the shared module.
 * SPDX-License-Identifier: MIT
 *
 * This file takes the place of upstream/cpu.c, which is in the tree unmodified and is not
 * compiled. Upstream's code asks one question, cpu_supports(caps), through the
 * CPU_SUPPORTS_* macros of upstream/cpu.h (a marked block at the end of that header routes
 * every one of them here). The answer comes from src/common/nc_cpu.h, the one place of the
 * library that reads CPUID, XGETBV, the auxiliary vector, sysctl or
 * IsProcessorFeaturePresent(). FAEST therefore has no detection code of its own, and
 *  - the environment variable NC_CPU_DISABLE,
 *  - the test mask nc_cpu_internal_set_mask(),
 *  - the rule that AVX2 (and with it VAES) is only reported when the operating system saves
 *    the YMM state (XGETBV),
 * apply to it as to every other accelerated path (docs/CONVENTIONS.md, "CPU features").
 *
 * Mapping of upstream's capability bits (upstream/cpu.h; the values are per architecture:
 * CPU_CAP_NEON has the value of CPU_CAP_SSE2 and CPU_CAP_ARM_AES that of CPU_CAP_AESNI):
 *
 *   x86-64   CPU_CAP_SSE2     NC_CPU_X86_SSE2
 *            CPU_CAP_AVX2     NC_CPU_X86_AVX2        (includes the XGETBV check)
 *            CPU_CAP_AESNI    NC_CPU_X86_AES
 *            CPU_CAP_PCLMUL   NC_CPU_X86_PCLMULQDQ
 *            CPU_CAP_VAES     NC_CPU_X86_VAES        (256-bit VEX form; implies AVX2 and AES)
 *   AArch64  CPU_CAP_NEON     NC_CPU_ARM_NEON
 *            CPU_CAP_ARM_AES  NC_CPU_ARM_AES
 *
 * Every other bit (AVX-512F, AVX-512BW, VPCLMULQDQ, GFNI) is answered "no": that code is not
 * compiled (nc_compat/config.h), and upstream/cpu.h defines its macros as 0 as well. On any
 * other architecture every question is answered "no".
 *
 * The answer is not cached here: nc_cpu caches the detection, and its masks have to take
 * effect at once. */
#include "nc_cpu.h"

#include "cpu.h"

/* Capability mask of the FAEST test selector (nc_faest_internal.h, nc_faest.c), in upstream's
 * bits. It can only take capabilities away, in addition to what nc_cpu already removed. A plain
 * variable: set by test programs while no other thread is inside the library. */
unsigned int nc_faest_cpu_mask = ~0u;

/* What nc_cpu allows now (after NC_CPU_DISABLE and its test mask), in upstream's bits, before
 * the FAEST mask above. */
unsigned int nc_faest_cpu_detected(void) {
  const uint32_t have = nc_cpu_internal_features();
  unsigned int caps   = 0;
#if defined(__x86_64__)
  if (have & NC_CPU_X86_SSE2) {
    caps |= CPU_CAP_SSE2;
  }
  if (have & NC_CPU_X86_AVX2) {
    caps |= CPU_CAP_AVX2;
  }
  if (have & NC_CPU_X86_AES) {
    caps |= CPU_CAP_AESNI;
  }
  if (have & NC_CPU_X86_PCLMULQDQ) {
    caps |= CPU_CAP_PCLMUL;
  }
  if (have & NC_CPU_X86_VAES) {
    caps |= CPU_CAP_VAES;
  }
#elif defined(__aarch64__)
  if (have & NC_CPU_ARM_NEON) {
    caps |= CPU_CAP_NEON;
  }
  if (have & NC_CPU_ARM_AES) {
    caps |= CPU_CAP_ARM_AES;
  }
#else
  (void)have;
#endif
  return caps;
}

bool cpu_supports(unsigned int caps) {
  return (nc_faest_cpu_detected() & nc_faest_cpu_mask & caps) == caps;
}
