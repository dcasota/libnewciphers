/* libnewciphers - nc_hash: PRIVATE header, not installed, not part of the public API.
 *
 * Entry points for the library's own test programs (tests/test_hash.c, tests/test_slhdsa.c), the
 * constant-time harness (tests/ct/ct_check.c, tests/ct/dudect.c) and, for the last one, the
 * SLH-DSA module (src/slhdsa).  Applications must not use them: they may change or disappear
 * without notice, and they are not exported from the shared library.  The first three only
 * report which SHA-256 compression the library uses; the choice itself is made by the CPU feature
 * set of nc_common (src/common/nc_cpu.h), whose test mask nc_cpu_internal_set_mask() and
 * environment variable NC_CPU_DISABLE select the portable code. */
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

/* For the library's own SHA-256 code outside nc_hash (the vendored SHA-256 of slhdsa-c in
 * src/slhdsa/upstream/sha2_256.c), not only for tests.  If the hardware compression is selected
 * now (the same test as nc_hash_internal_sha256_hw_selected), processes the nblocks 64-byte
 * blocks at `in` into h and returns 1; h[0..7] are the chaining words a .. h as native 32-bit
 * integers, the format of FIPS 180-4.  Otherwise changes nothing, returns 0, and the caller runs
 * its own portable compression.  Constant time: the only branch is on the CPU feature set;
 * the compression is sha256_hw_blocks, the function the ctest hash_hw_disasm audits. */
int nc_hash_internal_sha256_hw_compress(uint32_t h[8], const uint8_t *in, size_t nblocks);

#ifdef __cplusplus
}
#endif
#endif
