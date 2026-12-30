/* libnewciphers - replaces upstream common/random/random.c: the randombytes() of the vendored
 * FrodoKEM code (renamed nc_frodokem_randombytes by nc_frodokem_namespace.h) draws from
 * nc_randombytes(). Upstream's contract is kept: 0 on success, non-zero on failure, and kem.c
 * returns an error without output when it fails. */
#include <stdint.h>
#include "nc_common.h"
#include "upstream/common/random/random.h"

int randombytes(unsigned char *random_array, unsigned long long nbytes) {
    if (nbytes > (unsigned long long)SIZE_MAX) return 1;
    return nc_randombytes(random_array, (size_t)nbytes) == NC_OK ? 0 : 1;
}
