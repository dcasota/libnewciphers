/* libnewciphers - Classic McEliece public API wrapper. Compiled once per parameter set with
 * -DNC_MCELIECE_SET=<set> (lower case, e.g. 6960119f) and -DNC_MCELIECE_SET_UPPER=<SET>
 * (6960119F); the upstream directory crypto_kem/<set>/vec is on the include path, and
 * CRYPTO_NAMESPACE(x) is nc_mceliece_<set>_x (nc_mceliece_namespace.h), so the functions below
 * are nc_mceliece_<set>_keypair / _encaps / _decaps of include/nc_mceliece.h. */
#include <stdlib.h>

#include "nc_mceliece.h"
#include "operations.h"
#include "params.h"

#define NC_MCELIECE_SZ_(U, X) NC_MCELIECE_##U##_##X
#define NC_MCELIECE_SZ(U, X) NC_MCELIECE_SZ_(U, X)

/* Sizes as the specification defines them (section "Parameters" and "Encoding"): public key
 * mt x k bits, row by row, each row padded to whole bytes; secret key delta (32 bytes), c
 * (8 bytes), g (t field elements of 2 bytes), the control bits of alpha, s (n bits); ciphertext
 * mt bits. */
_Static_assert(PK_NROWS * PK_ROW_BYTES == NC_MCELIECE_SZ(NC_MCELIECE_SET_UPPER, PUBLICKEYBYTES), "pk size");
_Static_assert(40 + IRR_BYTES + COND_BYTES + SYS_N / 8 == NC_MCELIECE_SZ(NC_MCELIECE_SET_UPPER, SECRETKEYBYTES),
               "sk size");
_Static_assert(SYND_BYTES == NC_MCELIECE_SZ(NC_MCELIECE_SET_UPPER, CIPHERTEXTBYTES), "ct size");
_Static_assert(32 == NC_MCELIECE_SZ(NC_MCELIECE_SET_UPPER, BYTES), "ss size");

/* The work space of pk_gen(): the matrix (PK_NROWS rows of (SYS_N + 63) / 64 words) and, in
 * the sets whose pk_gen() records the row operations (NC_MCELIECE_PK_GEN_OPS, CMakeLists.txt),
 * the matrix ops (PK_NROWS rows of (PK_NROWS + 63) / 64 words) behind it. Upstream keeps both in
 * local arrays, up to 1.7 MB and 346 kB, which do not fit a 1 MB thread stack for the large
 * sets; here they are one heap block per key generation, 411,648 bytes (348864{,f}) to
 * 2,050,048 bytes (8192128), see README.md, "Memory". */
#define NC_MCELIECE_MAT_WORDS ((size_t)PK_NROWS * (size_t)((SYS_N + 63) / 64))
#if defined(NC_MCELIECE_PK_GEN_OPS)
#define NC_MCELIECE_OPS_WORDS ((size_t)PK_NROWS * (size_t)((PK_NROWS + 63) / 64))
#else
#define NC_MCELIECE_OPS_WORDS ((size_t)0)
#endif
#define NC_MCELIECE_MAT_BYTES ((NC_MCELIECE_MAT_WORDS + NC_MCELIECE_OPS_WORDS) * sizeof(uint64_t))

int CRYPTO_NAMESPACE(keypair)(uint8_t *pk, uint8_t *sk) {
    void *mat = malloc(NC_MCELIECE_MAT_BYTES);
    int rc;
    if (mat == NULL) return NC_ERR; /* nothing written */
    rc = operation_keypair(pk, sk, mat);
    nc_memzero(mat, NC_MCELIECE_MAT_BYTES);
    free(mat);
    /* rc != 0 only when the first nc_randombytes() call failed; pk and sk are not written then */
    return rc == 0 ? NC_OK : NC_ERR;
}

int CRYPTO_NAMESPACE(encaps)(uint8_t *ct, uint8_t *ss, const uint8_t *pk) {
    /* upstream: 0, or -1 for an RNG failure (outputs not written) and, for 6960119{,f}, for a
     * public key with non-zero padding bits (upstream sets ct and ss to zero) */
    return operation_enc(ct, ss, pk) == 0 ? NC_OK : NC_ERR;
}

int CRYPTO_NAMESPACE(decaps)(uint8_t *ss, const uint8_t *ct, const uint8_t *sk) {
    /* upstream: 0 (also for a ciphertext that does not decode: implicit rejection), or -1 for
     * 6960119{,f} when the padding bits of the ciphertext are not zero (a public check);
     * upstream then sets ss to all ones, this wrapper sets it to zero */
    if (operation_dec(ss, ct, sk) != 0) {
        nc_memzero(ss, 32);
        return NC_ERR;
    }
    return NC_OK;
}
