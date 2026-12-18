/* libnewciphers - FAEST (VOLE-in-the-head signature based on AES)
 * NIST Additional PQC Signatures, round 3 submission package (FAEST v3.0 spec).
 * Parameter sets: FAEST-{128,192,256}{s,f} and FAEST-EM-{128,192,256}{s,f}.
 * L1: 128s / 128f (and EM variants em_128s / em_128f). "s" = small signatures, "f" = fast.
 * API: detached signatures; all functions return 0 on success, non-zero on failure. */
#ifndef NC_FAEST_H
#define NC_FAEST_H
#include "nc_common.h"
#ifdef __cplusplus
extern "C" {
#endif

/* FAEST-128s */
#define NC_FAEST_128S_PUBLICKEYBYTES 32
#define NC_FAEST_128S_SECRETKEYBYTES 32
#define NC_FAEST_128S_BYTES 4066
int nc_faest_128s_keypair(uint8_t *pk, uint8_t *sk);
int nc_faest_128s_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_faest_128s_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* FAEST-128f */
#define NC_FAEST_128F_PUBLICKEYBYTES 32
#define NC_FAEST_128F_SECRETKEYBYTES 32
#define NC_FAEST_128F_BYTES 5170
int nc_faest_128f_keypair(uint8_t *pk, uint8_t *sk);
int nc_faest_128f_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_faest_128f_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* FAEST-192s */
#define NC_FAEST_192S_PUBLICKEYBYTES 48
#define NC_FAEST_192S_SECRETKEYBYTES 40
#define NC_FAEST_192S_BYTES 9410
int nc_faest_192s_keypair(uint8_t *pk, uint8_t *sk);
int nc_faest_192s_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_faest_192s_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* FAEST-192f */
#define NC_FAEST_192F_PUBLICKEYBYTES 48
#define NC_FAEST_192F_SECRETKEYBYTES 40
#define NC_FAEST_192F_BYTES 11738
int nc_faest_192f_keypair(uint8_t *pk, uint8_t *sk);
int nc_faest_192f_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_faest_192f_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* FAEST-256s */
#define NC_FAEST_256S_PUBLICKEYBYTES 48
#define NC_FAEST_256S_SECRETKEYBYTES 48
#define NC_FAEST_256S_BYTES 16626
int nc_faest_256s_keypair(uint8_t *pk, uint8_t *sk);
int nc_faest_256s_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_faest_256s_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* FAEST-256f */
#define NC_FAEST_256F_PUBLICKEYBYTES 48
#define NC_FAEST_256F_SECRETKEYBYTES 48
#define NC_FAEST_256F_BYTES 20856
int nc_faest_256f_keypair(uint8_t *pk, uint8_t *sk);
int nc_faest_256f_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_faest_256f_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* FAEST-EM-128s */
#define NC_FAEST_EM_128S_PUBLICKEYBYTES 32
#define NC_FAEST_EM_128S_SECRETKEYBYTES 32
#define NC_FAEST_EM_128S_BYTES 3466
int nc_faest_em_128s_keypair(uint8_t *pk, uint8_t *sk);
int nc_faest_em_128s_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_faest_em_128s_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* FAEST-EM-128f */
#define NC_FAEST_EM_128F_PUBLICKEYBYTES 32
#define NC_FAEST_EM_128F_SECRETKEYBYTES 32
#define NC_FAEST_EM_128F_BYTES 4170
int nc_faest_em_128f_keypair(uint8_t *pk, uint8_t *sk);
int nc_faest_em_128f_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_faest_em_128f_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* FAEST-EM-192s */
#define NC_FAEST_EM_192S_PUBLICKEYBYTES 48
#define NC_FAEST_EM_192S_SECRETKEYBYTES 48
#define NC_FAEST_EM_192S_BYTES 7874
int nc_faest_em_192s_keypair(uint8_t *pk, uint8_t *sk);
int nc_faest_em_192s_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_faest_em_192s_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* FAEST-EM-192f */
#define NC_FAEST_EM_192F_PUBLICKEYBYTES 48
#define NC_FAEST_EM_192F_SECRETKEYBYTES 48
#define NC_FAEST_EM_192F_BYTES 9818
int nc_faest_em_192f_keypair(uint8_t *pk, uint8_t *sk);
int nc_faest_em_192f_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_faest_em_192f_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* FAEST-EM-256s */
#define NC_FAEST_EM_256S_PUBLICKEYBYTES 64
#define NC_FAEST_EM_256S_SECRETKEYBYTES 64
#define NC_FAEST_EM_256S_BYTES 14554
int nc_faest_em_256s_keypair(uint8_t *pk, uint8_t *sk);
int nc_faest_em_256s_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_faest_em_256s_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* FAEST-EM-256f */
#define NC_FAEST_EM_256F_PUBLICKEYBYTES 64
#define NC_FAEST_EM_256F_SECRETKEYBYTES 64
#define NC_FAEST_EM_256F_BYTES 18084
int nc_faest_em_256f_keypair(uint8_t *pk, uint8_t *sk);
int nc_faest_em_256f_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_faest_em_256f_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

#ifdef __cplusplus
}
#endif
#endif
