/* libnewciphers - the one translation unit that belongs to the shared library itself
 * (NC_BUILD_SHARED); everything else is linked in whole from the static scheme libraries.
 * What the library exports is the list src/common/nc_exports.txt (see CMakeLists.txt); this
 * version string is not in it. It is in the file for "strings" and debuggers only. */
#ifndef NC_VERSION_STRING
#define NC_VERSION_STRING "unknown"
#endif
const char nc_common_shared_version[] = NC_VERSION_STRING;
