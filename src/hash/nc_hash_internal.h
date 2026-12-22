/* libnewciphers - nc_hash: PRIVATE header, not installed, not part of the public API.
 *
 * Entry points for the library's own test programs (tests/test_hash.c) and the constant-time
 * harness (tests/ct/ct_check.c, tests/ct/dudect.c).  Applications must not use them: they may
 * change or disappear without notice.  They only report which SHA-256 compression the library
 * uses; the choice itself is made by the CPU feature set of nc_common (src/common/nc_cpu.h),
 * whose test mask nc_cpu_internal_set_mask() and environment variable NC_CPU_DISABLE select the
 * portable code. */
#ifndef NC_HASH_INTERNAL_H
#define NC_HASH_INTERNAL_H
#include "nc_common.h"
#ifdef __cplusplus
extern "C" {
#endif

/* The nc_cpu.h features the hardware SHA-224 / SHA-256 compression needs, or 0 if this build has
 * none (other architecture or compiler, or -DNC_HASH_HWACCEL=OFF).  Masking these features with
 * nc_cpu_internal_set_mask() selects the portable code. */
uint32_t nc_hash_internal_sha256_hw_need(void);
/* 1 if the next SHA-224 / SHA-256 call will use the hardware compression, else 0. */
int nc_hash_internal_sha256_hw_selected(void);
/* Name of the hardware compression of this build ("x86-64 SHA-NI", ...), or "none". */
const char *nc_hash_internal_sha256_hw_name(void);

#ifdef __cplusplus
}
#endif
#endif
