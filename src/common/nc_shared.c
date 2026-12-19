/* libnewciphers - the one translation unit that belongs to the shared library itself
 * (NC_BUILD_SHARED); everything else is linked in whole from the static scheme libraries. */
#ifndef NC_VERSION_STRING
#define NC_VERSION_STRING "unknown"
#endif
const char nc_common_shared_version[] = NC_VERSION_STRING;

/* Windows, clang + lld (the zig toolchain of the release binaries): a DLL without any
 * __declspec(dllexport) exports every external symbol. GNU ld leaves the C run-time start-up
 * code out of that by the names of the MinGW libraries; lld does the same, but the run-time
 * objects that zig builds have other names, so the DLL would also export _CRT_INIT, atexit and
 * __mingw_module_is_dll - and a program that links the import library could then take its
 * atexit() from this DLL. The linker directive below removes exactly these from the export
 * table (tools/release/check_dist.py verifies that only nc_* symbols are exported).
 * MinGW GCC with GNU ld does not need it and does not see it. */
#if defined(__MINGW32__) && defined(__clang__)
__asm__(".section .drectve,\"yni\"\n"
        ".ascii \" -exclude-symbols:_CRT_INIT,atexit,__mingw_module_is_dll\"\n"
        ".text\n");
#endif
