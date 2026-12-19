/* libnewciphers - ECDH: definitions shared by the three curve files (private header). */
#ifndef NC_ECDH_INTERNAL_H
#define NC_ECDH_INTERNAL_H

/* 64-bit field code needs a 128-bit integer type for the 64x64 -> 128-bit products (gcc and
 * clang on 64-bit targets). Everything else (MSVC, 32-bit targets) uses the 32-bit code, whose
 * products are 32x32 -> 64 bit. NC_ECDH_FORCE_32 selects the 32-bit code everywhere (the test
 * test_ecdh_fe32 builds it on 64-bit machines). */
#if defined(__SIZEOF_INT128__) && !defined(NC_ECDH_FORCE_32)
#define NC_ECDH_FIELD_64 1
#else
#define NC_ECDH_FIELD_64 0
#endif

/* Optimization barrier: hides a mask's value from the optimizer. A compiler that knows that a
 * mask is 0 or all-ones may compile `r |= t & mask` into a branch or into a load from a
 * secret-dependent address (clang did the former to the masked multiplication of
 * src/accordion/nc_accordion.c; see the comment in src/wgcm/nc_wgcm.c). The limb type is always
 * a register-sized integer here (64-bit limbs only on targets with a 128-bit type). */
#if defined(__GNUC__) || defined(__clang__)
#define NC_ECDH_CT_OPAQUE(v) __asm__("" : "+r"(v))
#else
#define NC_ECDH_CT_OPAQUE(v) ((void)0)
#endif

/* Candidates keypair() draws before it reports an error. A candidate is rejected with
 * probability < 2^-32 (P-256), < 2^-190 (P-384), < 2^-260 (P-521); 64 rejections in a row mean a
 * broken random number generator (for example one that returns only 0xff bytes). */
#define NC_ECDH_KEYPAIR_MAX_TRIES 64

#endif
