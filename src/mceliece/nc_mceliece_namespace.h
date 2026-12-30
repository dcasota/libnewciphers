/* libnewciphers - private symbol namespacing for the vendored libmceliece code.
 * Force-included into every Classic McEliece translation unit (src/mceliece/CMakeLists.txt).
 *
 *   - The KEM code of one parameter set is compiled with -DNC_MCELIECE_SET=<set> (348864,
 *     348864f, ..., 8192128f). Upstream names every external function and table through
 *     CRYPTO_NAMESPACE(name) and CRYPTO_SHARED_NAMESPACE(name), which the libmceliece build
 *     defines on the compiler command line (scripts-build/compile). Here both become
 *     nc_mceliece_<set>_<name>; libmceliece shares some tables between the sets of one field
 *     size, this build keeps one copy per set.
 *   - The parameter-independent code (sort, SHAKE256, bitwrite16) gets nc_mceliece_<name>
 *     through the headers in shim/, and the cryptoint optimisation blockers (global volatile
 *     variables, mceliece_* upstream) get nc_mceliece_*. */
#ifndef NC_MCELIECE_NAMESPACE_H
#define NC_MCELIECE_NAMESPACE_H

#define NC_MCELIECE_CAT_(a, b) a##b
#define NC_MCELIECE_CAT(a, b) NC_MCELIECE_CAT_(a, b)

#if defined(NC_MCELIECE_SET)
#define NC_MCELIECE_PREFIX NC_MCELIECE_CAT(NC_MCELIECE_CAT(nc_mceliece_, NC_MCELIECE_SET), _)
#define CRYPTO_NAMESPACE(name) NC_MCELIECE_CAT(NC_MCELIECE_PREFIX, name)
#define CRYPTO_SHARED_NAMESPACE(name) NC_MCELIECE_CAT(NC_MCELIECE_PREFIX, name)
#endif

#define CRYPTO_ALIGN(n) __attribute__((aligned(n)))

/* cryptoint 20250414: crypto_<type>_optblocker is #defined to mceliece_<type>_optblocker */
#define mceliece_int8_optblocker nc_mceliece_int8_optblocker
#define mceliece_int16_optblocker nc_mceliece_int16_optblocker
#define mceliece_int32_optblocker nc_mceliece_int32_optblocker
#define mceliece_int64_optblocker nc_mceliece_int64_optblocker
#define mceliece_uint8_signed_optblocker nc_mceliece_uint8_signed_optblocker
#define mceliece_uint16_signed_optblocker nc_mceliece_uint16_signed_optblocker
#define mceliece_uint32_signed_optblocker nc_mceliece_uint32_signed_optblocker
#define mceliece_uint64_signed_optblocker nc_mceliece_uint64_signed_optblocker

#endif
