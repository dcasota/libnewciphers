/* libnewciphers - private symbol namespacing for the vendored ascon-c ref code.
 * Force-included into every upstream translation unit. Each upstream .c file
 * defines crypto_hash(), so it is renamed per variant via NC_ASCON_VARIANT_*
 * (set per source file from CMake). */
#ifndef NC_ASCON_NAMESPACE_H
#define NC_ASCON_NAMESPACE_H

#define crypto_aead_encrypt nc_ascon_ref_aead128_encrypt
#define crypto_aead_decrypt nc_ascon_ref_aead128_decrypt
#define crypto_cxof         nc_ascon_ref_cxof128
#define crypto_xof          nc_ascon_ref_xof128

#if defined(NC_ASCON_VARIANT_HASH256)
#define crypto_hash nc_ascon_ref_hash256
#elif defined(NC_ASCON_VARIANT_XOF128)
#define crypto_hash nc_ascon_ref_xof128_fixed
#elif defined(NC_ASCON_VARIANT_CXOF128)
#define crypto_hash nc_ascon_ref_cxof128_fixed
#else
#define crypto_hash nc_ascon_ref_crypto_hash
#endif

#endif
