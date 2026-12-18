/* libnewciphers - HAWK tests: round-trip, tamper detection, NIST KAT. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "nc_hawk.h"
#include "rng.h"       /* NIST AES-256 CTR_DRBG (tests/kat/hawk/nist_rng.c) */
#include "hawk_kat.h"  /* first vectors of upstream PQCsignKAT_184/360.rsp */

typedef int (*kp_fn)(uint8_t *, uint8_t *);
typedef int (*sg_fn)(uint8_t *, size_t *, const uint8_t *, size_t, const uint8_t *);
typedef int (*vf_fn)(const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *);

typedef struct {
	const char *name;
	size_t pklen, sklen, siglen;
	kp_fn keypair; sg_fn sign; vf_fn verify;
	const hawk_kat_vec *kat; size_t nkat;
} param_set;

static const param_set PS[] = {
	{ "HAWK-512", NC_HAWK_512_PUBLICKEYBYTES, NC_HAWK_512_SECRETKEYBYTES, NC_HAWK_512_BYTES,
	  nc_hawk_512_keypair, nc_hawk_512_sign, nc_hawk_512_verify,
	  hawk_kat_512, sizeof hawk_kat_512 / sizeof hawk_kat_512[0] },
	{ "HAWK-1024", NC_HAWK_1024_PUBLICKEYBYTES, NC_HAWK_1024_SECRETKEYBYTES, NC_HAWK_1024_BYTES,
	  nc_hawk_1024_keypair, nc_hawk_1024_sign, nc_hawk_1024_verify,
	  hawk_kat_1024, sizeof hawk_kat_1024 / sizeof hawk_kat_1024[0] },
};

static int fails = 0;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL: "); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

static int drbg_hook(uint8_t *buf, size_t n)
{
	randombytes(buf, (unsigned long long)n);  /* upstream variant returns void */
	return NC_OK;
}

static size_t hex2bin(uint8_t *out, size_t cap, const char *hex)
{
	size_t n = strlen(hex) / 2;
	if (n > cap) return (size_t)-1;
	for (size_t i = 0; i < n; i++) {
		unsigned v;
		if (sscanf(hex + 2 * i, "%2x", &v) != 1) return (size_t)-1;
		out[i] = (uint8_t)v;
	}
	return n;
}

static void test_roundtrip(const param_set *p, int iters)
{
	uint8_t *pk = malloc(p->pklen), *sk = malloc(p->sklen), *sig = malloc(p->siglen);
	uint8_t msg[64];
	for (int it = 0; it < iters; it++) {
		size_t siglen = 0;
		size_t mlen = (size_t)(it * 7) % sizeof msg;
		nc_randombytes(msg, sizeof msg);
		CHECK(p->keypair(pk, sk) == 0, "%s keypair", p->name);
		CHECK(p->sign(sig, &siglen, msg, mlen, sk) == 0, "%s sign", p->name);
		CHECK(siglen <= p->siglen, "%s siglen", p->name);
		CHECK(p->verify(sig, siglen, msg, mlen, pk) == 0, "%s verify (iter %d)", p->name, it);
		/* tampered message */
		msg[mlen ? mlen - 1 : 0] ^= 1;
		CHECK(p->verify(sig, siglen, msg, mlen ? mlen : 1, pk) != 0, "%s tampered msg accepted", p->name);
		msg[mlen ? mlen - 1 : 0] ^= 1;
		/* tampered signature */
		sig[siglen / 2] ^= 0x10;
		CHECK(p->verify(sig, siglen, msg, mlen, pk) != 0, "%s tampered sig accepted", p->name);
		sig[siglen / 2] ^= 0x10;
		/* wrong length */
		CHECK(p->verify(sig, siglen - 1, msg, mlen, pk) != 0, "%s short sig accepted", p->name);
		/* tampered public key */
		pk[10] ^= 0x01;
		CHECK(p->verify(sig, siglen, msg, mlen, pk) != 0, "%s tampered pk accepted", p->name);
		pk[10] ^= 0x01;
	}
	free(pk); free(sk); free(sig);
}

static void test_kat(const param_set *p)
{
	uint8_t seed[48], msg[4096], pk[4096], sk[1024], sm[8192], epk[4096], esk[1024], sig[2048];
	for (size_t i = 0; i < p->nkat; i++) {
		const hawk_kat_vec *v = &p->kat[i];
		size_t slen = hex2bin(seed, sizeof seed, v->seed);
		size_t mlen = hex2bin(msg, sizeof msg, v->msg);
		size_t pklen = hex2bin(epk, sizeof epk, v->pk);
		size_t sklen = hex2bin(esk, sizeof esk, v->sk);
		size_t smlen = hex2bin(sm, sizeof sm, v->sm);
		size_t siglen = 0;
		CHECK(slen == 48 && pklen == p->pklen && sklen == p->sklen && smlen == mlen + p->siglen,
			"%s KAT %u: bad vector lengths", p->name, (unsigned)i);
		randombytes_init(seed, NULL, 256);
		nc_randombytes_set_hook(drbg_hook);
		int r1 = p->keypair(pk, sk);
		int r2 = p->sign(sig, &siglen, msg, mlen, sk);
		nc_randombytes_set_hook(NULL);
		CHECK(r1 == 0 && r2 == 0, "%s KAT %u: keypair/sign failed", p->name, (unsigned)i);
		CHECK(memcmp(pk, epk, p->pklen) == 0, "%s KAT %u: pk mismatch", p->name, (unsigned)i);
		CHECK(memcmp(sk, esk, p->sklen) == 0, "%s KAT %u: sk mismatch", p->name, (unsigned)i);
		CHECK(siglen == p->siglen && memcmp(sig, sm + mlen, siglen) == 0,
			"%s KAT %u: sig mismatch", p->name, (unsigned)i);
		CHECK(memcmp(sm, msg, mlen) == 0, "%s KAT %u: sm prefix mismatch", p->name, (unsigned)i);
		CHECK(p->verify(sm + mlen, p->siglen, msg, mlen, epk) == 0,
			"%s KAT %u: KAT signature rejected", p->name, (unsigned)i);
	}
	printf("%s: KAT %u vectors checked\n", p->name, (unsigned)p->nkat);
}

int main(void)
{
	for (size_t i = 0; i < sizeof PS / sizeof PS[0]; i++) {
		test_roundtrip(&PS[i], 10);
		test_kat(&PS[i]);
	}
	if (fails) {
		printf("test_hawk: %d failure(s)\n", fails);
		return 1;
	}
	printf("test_hawk: all tests passed\n");
	return 0;
}
