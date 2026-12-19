/* libnewciphers - the one translation unit that belongs to the shared library itself
 * (NC_BUILD_SHARED); everything else is linked in whole from the static scheme libraries. */
#ifndef NC_VERSION_STRING
#define NC_VERSION_STRING "unknown"
#endif
const char nc_common_shared_version[] = NC_VERSION_STRING;
