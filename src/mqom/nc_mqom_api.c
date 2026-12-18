/* libnewciphers - MQOM public API wrapper, compiled once per parameter set.
 * NC_MQOM_PFX (e.g. nc_mqom_cat1_gf16_fast_ct_) and NC_MQOM_PSU (e.g. CAT1_GF16_FAST_CT) are
 * defined by src/mqom/CMakeLists.txt; nc_mqom_namespace.h is force-included. */
#include "api.h"
#include "nc_mqom.h"

#define NC_MQOM_FN(x) NC_MQOM_CAT(NC_MQOM_PFX, x)
#define NC_MQOM_SZ_(psu, what) NC_MQOM_##psu##_##what
#define NC_MQOM_SZ(psu, what) NC_MQOM_SZ_(psu, what)

_Static_assert(CRYPTO_PUBLICKEYBYTES == NC_MQOM_SZ(NC_MQOM_PSU, PUBLICKEYBYTES), "pk size mismatch");
_Static_assert(CRYPTO_SECRETKEYBYTES == NC_MQOM_SZ(NC_MQOM_PSU, SECRETKEYBYTES), "sk size mismatch");
_Static_assert(CRYPTO_BYTES == NC_MQOM_SZ(NC_MQOM_PSU, BYTES), "sig size mismatch");

int NC_MQOM_FN(keypair)(uint8_t *pk, uint8_t *sk)
{
	if (pk == NULL || sk == NULL) {
		return NC_ERR;
	}
	return (crypto_sign_keypair(pk, sk) == 0) ? NC_OK : NC_ERR;
}

int NC_MQOM_FN(sign)(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk)
{
	unsigned long long sl = 0;
	if (sig == NULL || siglen == NULL || sk == NULL || (m == NULL && mlen != 0)) {
		return NC_ERR;
	}
	if (crypto_sign_signature(sig, &sl, m, (unsigned long long)mlen, sk) != 0) {
		*siglen = 0;
		return NC_ERR;
	}
	*siglen = (size_t)sl;
	return NC_OK;
}

int NC_MQOM_FN(verify)(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk)
{
	if (sig == NULL || pk == NULL || (m == NULL && mlen != 0)) {
		return NC_ERR;
	}
	return (crypto_sign_verify(sig, (unsigned long long)siglen, m, (unsigned long long)mlen, pk) == 0) ? NC_OK : NC_ERR;
}
