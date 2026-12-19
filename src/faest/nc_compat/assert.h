/* libnewciphers - replacement for <assert.h> inside the FAEST build (this directory is first on
 * the include path of the nc_faest target only).
 * SPDX-License-Identifier: MIT
 *
 * The upstream FAEST code uses assert() as its only check of heap allocations and of the return
 * codes of its AES backend. A standard assert() either disappears (NDEBUG: NULL dereference,
 * use of an uninitialized buffer) or aborts the process. Here a false condition always ends the
 * running API call with an error instead: nc_faest_fail() returns to the API function in
 * nc_faest.c, which releases everything and returns NC_ERR.
 *
 * Every assert() of the upstream sources tests a public value (a pointer, a return code, a
 * parameter of the parameter set), so the checks do not branch on secrets.
 *
 * Like the standard header, this file has no include guard. */
#undef assert

#ifdef __cplusplus
extern "C" {
#endif
#if defined(__cplusplus) || (defined(__STDC_VERSION__) && __STDC_VERSION__ >= 202311L)
[[noreturn]] void nc_faest_fail(void);
#else
_Noreturn void nc_faest_fail(void);
#endif
#ifdef __cplusplus
}
#endif

#define assert(e) ((e) ? (void)0 : nc_faest_fail())

#if !defined(__cplusplus) && !defined(static_assert) &&                                            \
    !(defined(__STDC_VERSION__) && __STDC_VERSION__ >= 202311L)
#define static_assert _Static_assert
#endif
