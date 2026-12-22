/* libnewciphers: detached-signature wrapper for SNOVA (replaces upstream sign.c / NIST API).
 * Compiled once per parameter set (NC_SNOVA_PS + SNOVA_* parameters on the command line).
 * Behaviour matches upstream sign.c: seed/salt from randombytes, digest = SHAKE256(m, 64).
 *
 * Differences from upstream sign.c that matter to a caller:
 *  - every failure is an error return (RNG failure, NULL argument, allocation failure);
 *  - the expanded secret / public key (0.16 MB for level I up to 0.64 MB for level V) is taken
 *    from the heap instead of the stack, wiped and freed. */
#include <stdlib.h>
#include <string.h>

#include "nc_common.h"
#include "nc_ct.h"
#include "snova.h"
#include "symmetric.h"

/* The message digest. An empty message may be passed as (NULL, 0); upstream's shake256() copies
 * the last partial block with memcpy(block, in, inlen), and memcpy with a null pointer is
 * undefined behaviour also for a length of 0. So a null m (only allowed with mlen == 0) is
 * replaced by a valid pointer; nothing is read from it. */
static void nc_snova_digest(uint8_t digest[BYTES_DIGEST], const uint8_t *m, size_t mlen) {
	static const uint8_t empty[1] = {0};
	shake256(digest, BYTES_DIGEST, m != NULL ? m : empty, mlen);
}

int NC_SNOVA_NS(keypair)(uint8_t *pk, uint8_t *sk) {
	uint8_t seed[SEED_LENGTH_PUBLIC + SEED_LENGTH_PRIVATE];
	if (pk == NULL || sk == NULL) {
		return NC_ERR;
	}
	if (nc_randombytes(seed, sizeof(seed)) != NC_OK) {
		snova_secure_clear(seed, sizeof(seed));
		return NC_ERR;
	}
	/* Public by design: the first SEED_LENGTH_PUBLIC bytes are copied verbatim into pk and only
	 * drive the public-matrix expansion (P11, P12, P21 are table indices in lookup_row). The
	 * private seed stays secret. */
	NC_CT_DECLASSIFY(seed, SEED_LENGTH_PUBLIC);
	int res = SNOVA_NAMESPACE(genkeys)(pk, sk, seed);
	snova_secure_clear(seed, sizeof(seed));
	return res ? NC_ERR : NC_OK;
}

int NC_SNOVA_NS(sign)(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk) {
	expanded_SK *skx;
	uint8_t salt[BYTES_SALT];
	uint8_t digest[BYTES_DIGEST];
	uint8_t skc[BYTES_SK];
	int res;
	if (siglen != NULL) {
		*siglen = 0;
	}
	if (sig == NULL || sk == NULL || (m == NULL && mlen != 0)) {
		return NC_ERR;
	}
	skx = (expanded_SK *)malloc(sizeof(expanded_SK));
	if (skx == NULL) {
		return NC_ERR;
	}
	memcpy(skc, sk, BYTES_SK);
	/* Public by design: sk = pk_seed || sk_seed || H(pk). pk_seed is the first part of the public
	 * key and drives the public-matrix expansion (table indices in lookup_row); H(pk) is a hash of
	 * the public key. Only sk_seed remains secret. */
	NC_CT_DECLASSIFY(skc, SEED_LENGTH_PUBLIC);
	NC_CT_DECLASSIFY(skc + SEED_LENGTH_PUBLIC + SEED_LENGTH_PRIVATE, BYTES_SK - SEED_LENGTH_PUBLIC - SEED_LENGTH_PRIVATE);
	res = SNOVA_NAMESPACE(sk_expand)(skx, skc);
	snova_secure_clear(skc, sizeof(skc));
	if (res == 0 && nc_randombytes(salt, sizeof(salt)) != NC_OK) {
		res = -1;
	}
	if (res == 0) {
		/* Public by design: the salt is appended verbatim to the signature. */
		NC_CT_DECLASSIFY(salt, sizeof(salt));
		nc_snova_digest(digest, m, mlen);
		res = SNOVA_NAMESPACE(sign)(skx, sig, digest, BYTES_DIGEST, salt);
	}
	snova_secure_clear(skx, sizeof(expanded_SK));
	free(skx);
	if (res) {
		return NC_ERR;
	}
	if (siglen != NULL) {
		*siglen = BYTES_SIGNATURE;
	}
	return NC_OK;
}

int NC_SNOVA_NS(verify)(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk) {
	expanded_PK *pkx;
	uint8_t digest[BYTES_DIGEST];
	int res;
	if (sig == NULL || pk == NULL || (m == NULL && mlen != 0)) {
		return NC_ERR;
	}
	if (siglen != BYTES_SIGNATURE) {
		return NC_ERR;
	}
	pkx = (expanded_PK *)malloc(sizeof(expanded_PK));
	if (pkx == NULL) {
		return NC_ERR;
	}
	res = SNOVA_NAMESPACE(pk_expand)(pkx, pk);
	if (res == 0) {
		nc_snova_digest(digest, m, mlen);
		res = SNOVA_NAMESPACE(verify)(pkx, sig, digest, BYTES_DIGEST);
	}
	free(pkx); /* public data */
	return res ? NC_ERR : NC_OK;
}

/* Compile-time check that the public header agrees with the upstream size macros. */
#include "nc_snova.h"
#define NC_SNOVA_UP_(ps, x) NC_SNOVA_##ps##_##x
#define NC_SNOVA_UP(ps, x) NC_SNOVA_UP_(ps, x)
_Static_assert(NC_SNOVA_UP(NC_SNOVA_PS_UPPER, PUBLICKEYBYTES) == BYTES_PK, "pk size");
_Static_assert(NC_SNOVA_UP(NC_SNOVA_PS_UPPER, SECRETKEYBYTES) == BYTES_SK, "sk size");
_Static_assert(NC_SNOVA_UP(NC_SNOVA_PS_UPPER, BYTES) == BYTES_SIGNATURE, "sig size");
