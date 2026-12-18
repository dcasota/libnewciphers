/* libnewciphers - SQIsign randombytes shim: replaces upstream src/common/generic/randombytes_system.c.
 * All randomness is drawn from nc_randombytes() (OS RNG, or a test hook such as the NIST CTR_DRBG). */
#include <rng.h>
#include "nc_common.h"

int randombytes(unsigned char *x, unsigned long long xlen)
{
    return nc_randombytes((uint8_t *)x, (size_t)xlen) == NC_OK ? 0 : -1;
}
