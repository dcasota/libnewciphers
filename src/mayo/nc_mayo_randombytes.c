/* libnewciphers: replaces upstream randombytes_system.c; routes MAYO randomness to nc_randombytes(). */
#include <stddef.h>
#include <stdint.h>
#include "nc_common.h"
#include <randombytes.h>

int randombytes(unsigned char *x, size_t xlen) {
    return nc_randombytes((uint8_t *)x, xlen) == NC_OK ? 0 : -1;
}
