/* libnewciphers - the header that the libmceliece build generates for crypto_xof_shake256. */
#ifndef NC_MCELIECE_CRYPTO_XOF_SHAKE256_H
#define NC_MCELIECE_CRYPTO_XOF_SHAKE256_H
#define crypto_xof_shake256 nc_mceliece_xof_shake256
void crypto_xof_shake256(unsigned char *h, long long hlen, const unsigned char *m, long long mlen);
#endif
