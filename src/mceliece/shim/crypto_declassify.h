/* libnewciphers - replaces include-build{,-valgrind}/crypto_declassify.h of libmceliece.
 * Every upstream crypto_declassify() becomes NC_CT_DECLASSIFY (include/nc_ct.h): nothing in a
 * normal build, VALGRIND_MAKE_MEM_DEFINED in the constant-time checks (NC_CT_TESTING), and a
 * record with the upstream file and line in the audit mode. The sites and why each value is
 * public are listed in docs/CT_DECLASSIFICATIONS.md. */
#ifndef NC_MCELIECE_CRYPTO_DECLASSIFY_H
#define NC_MCELIECE_CRYPTO_DECLASSIFY_H
#include <stddef.h>
#include "nc_ct.h"
#if defined(NC_CT_TESTING)
#define crypto_declassify_uses_valgrind 1
#else
#define crypto_declassify_uses_valgrind 0
#endif
#define crypto_declassify(p, n) NC_CT_DECLASSIFY((p), (size_t)(n))
#endif
