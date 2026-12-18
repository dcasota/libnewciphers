/* libnewciphers wrapper around the upstream HAWK implementation
 * (adapted from upstream extra/api.c; MIT license, see LICENSE.txt). */
#include <string.h>
#include "nc_hawk.h"
#include "hawk.h"

/* Upstream's hawk.h declares the public functions under their bare names;
 * the namespace header maps those to nc_hawk_* (see nc_hawk_namespace.h). */

/* The RNG context is a pointer to an int error flag. */
static void
nc_rng(void *ctx, void *dst, size_t len)
{
	if (nc_randombytes((uint8_t *)dst, len) != NC_OK) {
		*(int *)ctx = 1;
		memset(dst, 0, len);
	}
}

/* Keygen temp buffer: HAWK_TMPSIZE_KEYGEN(10) = 22*1024+7 bytes. Kept on the
 * stack like upstream api.c (about 22 KiB for HAWK-1024). */
static int
do_keypair(unsigned logn, uint8_t *pk, uint8_t *sk)
{
	uint64_t tmp[(HAWK_TMPSIZE_KEYGEN(10) + 7) / 8];
	int ok, rng_err = 0;

	ok = hawk_keygen(logn, sk, pk, &nc_rng, &rng_err, tmp, sizeof tmp);
	memset(tmp, 0, sizeof tmp);
	if (!ok || rng_err) {
		return NC_ERR;
	}
	return NC_OK;
}

static int
do_sign(unsigned logn, uint8_t *sig, size_t *siglen,
	const uint8_t *m, size_t mlen, const uint8_t *sk)
{
	uint64_t tmp[(HAWK_TMPSIZE_SIGN(10) + 7) / 8];
	shake_context sc;
	int ok, rng_err = 0;

	hawk_sign_start(&sc);
	shake_inject(&sc, m, mlen);
	ok = hawk_sign_finish(logn, &nc_rng, &rng_err, sig, &sc, sk, tmp, sizeof tmp);
	memset(tmp, 0, sizeof tmp);
	if (!ok || rng_err) {
		return NC_ERR;
	}
	*siglen = HAWK_SIG_SIZE(logn);
	return NC_OK;
}

static int
do_verify(unsigned logn, const uint8_t *sig, size_t siglen,
	const uint8_t *m, size_t mlen, const uint8_t *pk)
{
	uint64_t tmp[(HAWK_TMPSIZE_VERIFY_FAST(10) + 7) / 8];
	shake_context sc;

	if (siglen != HAWK_SIG_SIZE(logn)) {
		return NC_ERR;
	}
	hawk_verify_start(&sc);
	shake_inject(&sc, m, mlen);
	if (!hawk_verify_finish(logn, sig, siglen, &sc,
		pk, HAWK_PUBKEY_SIZE(logn), tmp, sizeof tmp))
	{
		return NC_ERR;
	}
	return NC_OK;
}

#if HAWK_PRIVKEY_SIZE(9) != NC_HAWK_512_SECRETKEYBYTES \
	|| HAWK_PUBKEY_SIZE(9) != NC_HAWK_512_PUBLICKEYBYTES \
	|| HAWK_SIG_SIZE(9) != NC_HAWK_512_BYTES \
	|| HAWK_PRIVKEY_SIZE(10) != NC_HAWK_1024_SECRETKEYBYTES \
	|| HAWK_PUBKEY_SIZE(10) != NC_HAWK_1024_PUBLICKEYBYTES \
	|| HAWK_SIG_SIZE(10) != NC_HAWK_1024_BYTES
#error HAWK size mismatch
#endif

int nc_hawk_512_keypair(uint8_t *pk, uint8_t *sk) { return do_keypair(9, pk, sk); }
int nc_hawk_512_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk)
{ return do_sign(9, sig, siglen, m, mlen, sk); }
int nc_hawk_512_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk)
{ return do_verify(9, sig, siglen, m, mlen, pk); }

int nc_hawk_1024_keypair(uint8_t *pk, uint8_t *sk) { return do_keypair(10, pk, sk); }
int nc_hawk_1024_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk)
{ return do_sign(10, sig, siglen, m, mlen, sk); }
int nc_hawk_1024_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk)
{ return do_verify(10, sig, siglen, m, mlen, pk); }
