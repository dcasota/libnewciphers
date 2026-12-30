/* libnewciphers - crypto_xof.h as the libmceliece build writes it for the implementation of
 * crypto_xof_bitwrite16 (on the include path of that one source file only). */
#ifndef NC_MCELIECE_CRYPTO_XOF_H
#define NC_MCELIECE_CRYPTO_XOF_H
#define crypto_xof nc_mceliece_xof_bitwrite16
void crypto_xof(unsigned char *h, long long hlen, const unsigned char *m, long long mlen);
#endif
