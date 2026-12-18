// SPDX-License-Identifier: Apache-2.0

#include <mem.h>
#include <string.h>
#include <stdlib.h>
#include "nc_common.h" /* libnewciphers: secret wiping goes through nc_memzero() */

void
sqisign_secure_free(void *mem, size_t size)
{
    if (mem) {
        nc_memzero(mem, size);
        free(mem);
    }
}
void
sqisign_secure_clear(void *mem, size_t size)
{
    nc_memzero(mem, size);
}
