/* libnewciphers - QR-UOV randombytes() shim: replaces upstream's NIST rng.c (OpenSSL AES)
 * with the library RNG nc_randombytes() (OS RNG, or a test DRBG installed via
 * nc_randombytes_set_hook()). Name mapped to nc_qruov_randombytes_ by nc_qruov_namespace.h. */
#include "nc_common.h"
#include "rng.h"

/* Returns 0 on success, -1 when the RNG failed. Every caller checks the result and returns
 * an error to the application; nothing in QR-UOV terminates the process. */
int randombytes(unsigned char *x, unsigned long long xlen) {
    return nc_randombytes(x, (size_t)xlen) == NC_OK ? 0 : -1;
}
