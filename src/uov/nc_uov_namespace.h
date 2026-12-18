/* libnewciphers - UOV private namespace header (force-included into every UOV object).
 * Upstream pqov already namespaces most symbols via PQOV_NAMESPACE() (prefix patched to
 * nc_uov_<param><variant>_ref_ in params.h). The remaining shared helpers are mapped here. */
#ifndef NC_UOV_NAMESPACE_H
#define NC_UOV_NAMESPACE_H

/* Portable utilities: SHAKE from utils/fips202.c, fixsliced AES from utils/aes128_4r_ffs.c,
 * randombytes() routed to nc_randombytes(). */
#ifndef _UTILS_PORTABLE_
#define _UTILS_PORTABLE_
#endif

#define FIPS202_NAMESPACE(s) nc_uov_fips202_##s

#define aes128_keyschedule_ffs_lut    nc_uov_aes128_keyschedule_ffs_lut
#define aes128_encrypt_ffs            nc_uov_aes128_encrypt_ffs
#define aes128_4r_keyschedule_ffs_lut nc_uov_aes128_4r_keyschedule_ffs_lut
#define aes128_4r_encrypt_ffs         nc_uov_aes128_4r_encrypt_ffs

#endif
