/* libnewciphers test-only: namespacing for upstream randombytes_ctrdrbg.c (NIST AES-256 CTR_DRBG).
 * Its AES_256_ECB resolves to the library's namespaced portable AES. */
#ifndef NC_MAYO_KAT_NAMESPACE_H
#define NC_MAYO_KAT_NAMESPACE_H
#define AES_256_ECB nc_mayo_AES_256_ECB
#define randombytes nc_mayo_kat_randombytes
#define randombytes_init nc_mayo_kat_randombytes_init
#define DRBG_ctx nc_mayo_kat_DRBG_ctx
#define AES256_CTR_DRBG_Update nc_mayo_kat_AES256_CTR_DRBG_Update
#endif
