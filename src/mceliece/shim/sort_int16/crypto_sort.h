/* libnewciphers - crypto_sort.h as the libmceliece build writes it for the implementation of
 * crypto_sort_int16 (on the include path of that one source file only). */
#ifndef NC_MCELIECE_CRYPTO_SORT_H
#define NC_MCELIECE_CRYPTO_SORT_H
#define crypto_sort nc_mceliece_sort_int16
void crypto_sort(void *array, long long n);
#endif
