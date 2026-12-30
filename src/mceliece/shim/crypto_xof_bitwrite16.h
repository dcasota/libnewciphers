/* libnewciphers - the header that the libmceliece build generates for crypto_xof_bitwrite16. */
#ifndef NC_MCELIECE_CRYPTO_XOF_BITWRITE16_H
#define NC_MCELIECE_CRYPTO_XOF_BITWRITE16_H
#define crypto_xof_bitwrite16 nc_mceliece_xof_bitwrite16
void crypto_xof_bitwrite16(unsigned char *h, long long hlen, const unsigned char *m, long long mlen);
#endif
