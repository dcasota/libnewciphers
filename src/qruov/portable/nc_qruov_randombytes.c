/* libnewciphers - QR-UOV randombytes() shim: replaces upstream's NIST rng.c (OpenSSL AES)
 * with the library RNG nc_randombytes() (OS RNG, or a test DRBG installed via
 * nc_randombytes_set_hook()). Name mapped to nc_qruov_randombytes_ by nc_qruov_namespace.h. */
#include <stdlib.h>
#include "nc_common.h"
#include "rng.h"

void randombytes(unsigned char *x, unsigned long long xlen) {
    /* upstream's randombytes() has no error return: never continue with unfilled seeds */
    if (nc_randombytes(x, (size_t)xlen) != NC_OK) {
        abort();
    }
}
