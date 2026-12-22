/* libnewciphers - FAEST (VOLE-in-the-head signature based on AES)
 * NIST Additional PQC Signatures, round 3 submission package (FAEST v3.0 spec).
 * Parameter sets: FAEST-{128,192,256}{s,f} and FAEST-EM-{128,192,256}{s,f}.
 * L1: 128s / 128f (and EM variants em_128s / em_128f). "s" = small signatures, "f" = fast.
 * API: detached signatures; all functions return 0 on success, non-zero on failure.
 *
 * Per parameter set <ps>:
 *   keypair(pk, sk)
 *       New key pair. Fails (NC_ERR, outputs zeroed) if the random number generator or a memory
 *       allocation fails.
 *   sign(sig, &siglen, m, mlen, sk)
 *       Randomized signature (lambda/8 fresh random bytes rho). sig must have room for
 *       NC_FAEST_<PS>_BYTES bytes; *siglen is always set to that value on success. On failure
 *       (RNG, memory) sig is zeroed, *siglen is 0 and NC_ERR is returned.
 *   sign_with_randomness(sig, &siglen, m, mlen, sk, rho, rholen)
 *       FAEST.Sign with caller-supplied randomness rho of any length. For fixed inputs the
 *       signature is deterministic; rholen = 0 gives the deterministic variant of the
 *       specification. Does not use the random number generator. rho is secret-grade input:
 *       never reuse a rho that an attacker may know or choose together with fault injection in
 *       mind; if in doubt use sign().
 *   verify(sig, siglen, m, mlen, pk)
 *       0 if the signature is valid. Any other siglen than NC_FAEST_<PS>_BYTES is invalid.
 *   validate_keypair(pk, sk)
 *       0 if sk is a well-formed secret key (the key-generation rule on the OWF key holds) and pk
 *       is the public key that belongs to it. Use it for keys that come from storage or from
 *       another party before signing with them: sign() and sign_with_randomness() only refuse
 *       a secret key that breaks the key-generation rule (NC_ERR, output wiped); they do not
 *       check that the public key belongs to it.
 *
 * m may be NULL if mlen is 0. Signing and verification allocate their working memory on the heap
 * (peak per signature: 0.3 MB for 128f up to 13 MB for 256s; per verification 0.1 MB to 3.4 MB);
 * an allocation failure is reported as NC_ERR, never a crash. The largest stack frame is below 8 kB. */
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
int nc_faest_128s_sign_with_randomness(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk,
        const uint8_t *rho, size_t rholen);
int nc_faest_128s_validate_keypair(const uint8_t *pk, const uint8_t *sk);

/* FAEST-128f */
#define NC_FAEST_128F_PUBLICKEYBYTES 32
#define NC_FAEST_128F_SECRETKEYBYTES 32
#define NC_FAEST_128F_BYTES 5170
int nc_faest_128f_keypair(uint8_t *pk, uint8_t *sk);
int nc_faest_128f_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_faest_128f_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);
int nc_faest_128f_sign_with_randomness(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk,
        const uint8_t *rho, size_t rholen);
int nc_faest_128f_validate_keypair(const uint8_t *pk, const uint8_t *sk);

/* FAEST-192s */
#define NC_FAEST_192S_PUBLICKEYBYTES 48
#define NC_FAEST_192S_SECRETKEYBYTES 40
#define NC_FAEST_192S_BYTES 9410
int nc_faest_192s_keypair(uint8_t *pk, uint8_t *sk);
int nc_faest_192s_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_faest_192s_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);
int nc_faest_192s_sign_with_randomness(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk,
        const uint8_t *rho, size_t rholen);
int nc_faest_192s_validate_keypair(const uint8_t *pk, const uint8_t *sk);

/* FAEST-192f */
#define NC_FAEST_192F_PUBLICKEYBYTES 48
#define NC_FAEST_192F_SECRETKEYBYTES 40
#define NC_FAEST_192F_BYTES 11738
int nc_faest_192f_keypair(uint8_t *pk, uint8_t *sk);
int nc_faest_192f_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_faest_192f_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);
int nc_faest_192f_sign_with_randomness(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk,
        const uint8_t *rho, size_t rholen);
int nc_faest_192f_validate_keypair(const uint8_t *pk, const uint8_t *sk);

/* FAEST-256s */
#define NC_FAEST_256S_PUBLICKEYBYTES 48
#define NC_FAEST_256S_SECRETKEYBYTES 48
#define NC_FAEST_256S_BYTES 16626
int nc_faest_256s_keypair(uint8_t *pk, uint8_t *sk);
int nc_faest_256s_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_faest_256s_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);
int nc_faest_256s_sign_with_randomness(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk,
        const uint8_t *rho, size_t rholen);
int nc_faest_256s_validate_keypair(const uint8_t *pk, const uint8_t *sk);

/* FAEST-256f */
#define NC_FAEST_256F_PUBLICKEYBYTES 48
#define NC_FAEST_256F_SECRETKEYBYTES 48
#define NC_FAEST_256F_BYTES 20856
int nc_faest_256f_keypair(uint8_t *pk, uint8_t *sk);
int nc_faest_256f_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_faest_256f_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);
int nc_faest_256f_sign_with_randomness(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk,
        const uint8_t *rho, size_t rholen);
int nc_faest_256f_validate_keypair(const uint8_t *pk, const uint8_t *sk);

/* FAEST-EM-128s */
#define NC_FAEST_EM_128S_PUBLICKEYBYTES 32
#define NC_FAEST_EM_128S_SECRETKEYBYTES 32
#define NC_FAEST_EM_128S_BYTES 3466
int nc_faest_em_128s_keypair(uint8_t *pk, uint8_t *sk);
int nc_faest_em_128s_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_faest_em_128s_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);
int nc_faest_em_128s_sign_with_randomness(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk,
        const uint8_t *rho, size_t rholen);
int nc_faest_em_128s_validate_keypair(const uint8_t *pk, const uint8_t *sk);

/* FAEST-EM-128f */
#define NC_FAEST_EM_128F_PUBLICKEYBYTES 32
#define NC_FAEST_EM_128F_SECRETKEYBYTES 32
#define NC_FAEST_EM_128F_BYTES 4170
int nc_faest_em_128f_keypair(uint8_t *pk, uint8_t *sk);
int nc_faest_em_128f_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_faest_em_128f_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);
int nc_faest_em_128f_sign_with_randomness(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk,
        const uint8_t *rho, size_t rholen);
int nc_faest_em_128f_validate_keypair(const uint8_t *pk, const uint8_t *sk);

/* FAEST-EM-192s */
#define NC_FAEST_EM_192S_PUBLICKEYBYTES 48
#define NC_FAEST_EM_192S_SECRETKEYBYTES 48
#define NC_FAEST_EM_192S_BYTES 7874
int nc_faest_em_192s_keypair(uint8_t *pk, uint8_t *sk);
int nc_faest_em_192s_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_faest_em_192s_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);
int nc_faest_em_192s_sign_with_randomness(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk,
        const uint8_t *rho, size_t rholen);
int nc_faest_em_192s_validate_keypair(const uint8_t *pk, const uint8_t *sk);

/* FAEST-EM-192f */
#define NC_FAEST_EM_192F_PUBLICKEYBYTES 48
#define NC_FAEST_EM_192F_SECRETKEYBYTES 48
#define NC_FAEST_EM_192F_BYTES 9818
int nc_faest_em_192f_keypair(uint8_t *pk, uint8_t *sk);
int nc_faest_em_192f_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_faest_em_192f_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);
int nc_faest_em_192f_sign_with_randomness(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk,
        const uint8_t *rho, size_t rholen);
int nc_faest_em_192f_validate_keypair(const uint8_t *pk, const uint8_t *sk);

/* FAEST-EM-256s */
#define NC_FAEST_EM_256S_PUBLICKEYBYTES 64
#define NC_FAEST_EM_256S_SECRETKEYBYTES 64
#define NC_FAEST_EM_256S_BYTES 14554
int nc_faest_em_256s_keypair(uint8_t *pk, uint8_t *sk);
int nc_faest_em_256s_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_faest_em_256s_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);
int nc_faest_em_256s_sign_with_randomness(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk,
        const uint8_t *rho, size_t rholen);
int nc_faest_em_256s_validate_keypair(const uint8_t *pk, const uint8_t *sk);

/* FAEST-EM-256f */
#define NC_FAEST_EM_256F_PUBLICKEYBYTES 64
#define NC_FAEST_EM_256F_SECRETKEYBYTES 64
#define NC_FAEST_EM_256F_BYTES 18084
int nc_faest_em_256f_keypair(uint8_t *pk, uint8_t *sk);
int nc_faest_em_256f_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int nc_faest_em_256f_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);
int nc_faest_em_256f_sign_with_randomness(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk,
        const uint8_t *rho, size_t rholen);
int nc_faest_em_256f_validate_keypair(const uint8_t *pk, const uint8_t *sk);

#ifdef __cplusplus
}
#endif
#endif
