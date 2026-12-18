/* libnewciphers: private namespace header for HAWK, force-included into every
 * HAWK translation unit. Every global symbol gets the nc_hawk_ prefix. */
#ifndef NC_HAWK_NAMESPACE_H
#define NC_HAWK_NAMESPACE_H

/* Portable path only: never use AVX2 intrinsics. */
#define HAWK_AVX2     0
#define NTRUGEN_AVX2  0
/* Upstream's own prefixing (internal helpers + NTRUGEN code). */
#define HAWK_PREFIX   nc_hawk

/* Public upstream functions that are not covered by HAWK_PREFIX. */
#define hawk_decode_private_key    nc_hawk_hawk_decode_private_key
#define hawk_sign_finish           nc_hawk_hawk_sign_finish
#define hawk_sign_finish_alt       nc_hawk_hawk_sign_finish_alt
#define hawk_sign_start            nc_hawk_hawk_sign_start
#define sha3_close                 nc_hawk_sha3_close
#define sha3_init                  nc_hawk_sha3_init
#define sha3_update                nc_hawk_sha3_update
#define shake_extract              nc_hawk_shake_extract
#define shake_flip                 nc_hawk_shake_flip
#define shake_init                 nc_hawk_shake_init
#define shake_inject               nc_hawk_shake_inject
#define shake_x4_extract_words     nc_hawk_shake_x4_extract_words
#define shake_x4_flip              nc_hawk_shake_x4_flip

/* Public functions defined upstream as Zh(name) = HAWK_PREFIX_name, but
 * declared in hawk.h under their bare hawk_ names. */
#define hawk_keygen                nc_hawk_keygen
#define hawk_verify_finish         nc_hawk_verify_finish
#define hawk_decode_signature      nc_hawk_decode_signature
#define hawk_decode_public_key     nc_hawk_decode_public_key

#endif
