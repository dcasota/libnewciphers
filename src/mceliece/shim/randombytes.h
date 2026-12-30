/* libnewciphers - replaces the randombytes.h of the libmceliece build (librandombytes).
 * Upstream calls randombytes(buf, n) and ignores the result; the vendored code is changed to
 * check it (src/mceliece/README.md, "Local changes"), because nc_randombytes() can fail. */
#ifndef NC_MCELIECE_RANDOMBYTES_H
#define NC_MCELIECE_RANDOMBYTES_H
#include "nc_common.h"
#define randombytes(buf, n) nc_randombytes((uint8_t *)(buf), (size_t)(n))
#endif
