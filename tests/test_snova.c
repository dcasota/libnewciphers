/* libnewciphers - SNOVA tests: round-trip, tamper detection and upstream KAT (first 3 vectors).
 *
 * The KAT uses the NIST AES-256 CTR_DRBG (as in the submission's rng.c), re-implemented here with a
 * small portable AES-256 so that no OpenSSL is needed. It is installed via nc_randombytes_set_hook().
 * The expected values are the first 3 vectors of upstream PQCsignKAT_SNOVA_I_{K,B,S}.rsp
 * (tests/kat/snova/*_first3.rsp), whose full files match the official round-3 KAT SHAKE256 digests. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>

#include "nc_snova.h"

#ifndef NC_SNOVA_KAT_DIR
#define NC_SNOVA_KAT_DIR "." /* ctest runs this test inside tests/kat/snova */
#endif

/* ---------------------------------------------------------------- AES-256 (encrypt only) */
static const uint8_t sbox[256] = {
	0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76, 0xca, 0x82, 0xc9, 0x7d,
	0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0, 0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc,
	0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15, 0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2,
	0xeb, 0x27, 0xb2, 0x75, 0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
	0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf, 0xd0, 0xef, 0xaa, 0xfb,
	0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8, 0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5,
	0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2, 0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d,
	0x64, 0x5d, 0x19, 0x73, 0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
	0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79, 0xe7, 0xc8, 0x37, 0x6d,
	0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08, 0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6,
	0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a, 0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9,
	0x86, 0xc1, 0x1d, 0x9e, 0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
	0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16};

static uint8_t xtime(uint8_t x) {
	return (uint8_t)((x << 1) ^ ((x >> 7) * 0x1b));
}

static void aes256_ecb(const uint8_t key[32], const uint8_t in[16], uint8_t out[16]) {
	uint8_t rk[240];
	uint8_t s[16];
	uint8_t rcon = 1;
	memcpy(rk, key, 32);
	for (int i = 8; i < 60; i++) {
		uint8_t t[4];
		memcpy(t, &rk[4 * (i - 1)], 4);
		if (i % 8 == 0) {
			uint8_t u = t[0];
			t[0] = (uint8_t)(sbox[t[1]] ^ rcon);
			t[1] = sbox[t[2]];
			t[2] = sbox[t[3]];
			t[3] = sbox[u];
			rcon = xtime(rcon);
		} else if (i % 8 == 4) {
			for (int j = 0; j < 4; j++) t[j] = sbox[t[j]];
		}
		for (int j = 0; j < 4; j++) rk[4 * i + j] = (uint8_t)(rk[4 * (i - 8) + j] ^ t[j]);
	}
	for (int i = 0; i < 16; i++) s[i] = (uint8_t)(in[i] ^ rk[i]);
	for (int r = 1; r <= 14; r++) {
		uint8_t t[16];
		/* SubBytes + ShiftRows (state is column-major: s[4*c + row]) */
		for (int c = 0; c < 4; c++)
			for (int row = 0; row < 4; row++) t[4 * c + row] = sbox[s[4 * ((c + row) % 4) + row]];
		if (r != 14) {
			for (int c = 0; c < 4; c++) {
				uint8_t a0 = t[4 * c], a1 = t[4 * c + 1], a2 = t[4 * c + 2], a3 = t[4 * c + 3];
				uint8_t all = (uint8_t)(a0 ^ a1 ^ a2 ^ a3);
				t[4 * c] = (uint8_t)(a0 ^ all ^ xtime((uint8_t)(a0 ^ a1)));
				t[4 * c + 1] = (uint8_t)(a1 ^ all ^ xtime((uint8_t)(a1 ^ a2)));
				t[4 * c + 2] = (uint8_t)(a2 ^ all ^ xtime((uint8_t)(a2 ^ a3)));
				t[4 * c + 3] = (uint8_t)(a3 ^ all ^ xtime((uint8_t)(a3 ^ a0)));
			}
		}
		for (int i = 0; i < 16; i++) s[i] = (uint8_t)(t[i] ^ rk[16 * r + i]);
	}
	memcpy(out, s, 16);
}

/* ---------------------------------------------------------------- NIST AES-256 CTR_DRBG */
static struct {
	uint8_t key[32];
	uint8_t v[16];
} drbg;

static void drbg_inc_v(void) {
	for (int j = 15; j >= 0; j--) {
		if (++drbg.v[j]) break;
	}
}

static void drbg_update(const uint8_t *provided) {
	uint8_t temp[48];
	for (int i = 0; i < 3; i++) {
		drbg_inc_v();
		aes256_ecb(drbg.key, drbg.v, temp + 16 * i);
	}
	if (provided)
		for (int i = 0; i < 48; i++) temp[i] ^= provided[i];
	memcpy(drbg.key, temp, 32);
	memcpy(drbg.v, temp + 32, 16);
}

static void drbg_init(const uint8_t entropy[48]) {
	memset(drbg.key, 0, 32);
	memset(drbg.v, 0, 16);
	drbg_update(entropy);
}

static int drbg_randombytes(uint8_t *x, size_t xlen) {
	uint8_t block[16];
	while (xlen > 0) {
		drbg_inc_v();
		aes256_ecb(drbg.key, drbg.v, block);
		size_t n = xlen < 16 ? xlen : 16;
		memcpy(x, block, n);
		x += n;
		xlen -= n;
	}
	drbg_update(NULL);
	return 0;
}

/* ---------------------------------------------------------------- parameter-set table */
typedef struct {
	const char *name;
	size_t pkb, skb, sigb;
	int (*keypair)(uint8_t *, uint8_t *);
	int (*sign)(uint8_t *, size_t *, const uint8_t *, size_t, const uint8_t *);
	int (*verify)(const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *);
} ps_t;

static const ps_t PS[] = {
	{"SNOVA_I_K", NC_SNOVA_I_K_PUBLICKEYBYTES, NC_SNOVA_I_K_SECRETKEYBYTES, NC_SNOVA_I_K_BYTES, nc_snova_i_k_keypair,
	 nc_snova_i_k_sign, nc_snova_i_k_verify},
	{"SNOVA_I_B", NC_SNOVA_I_B_PUBLICKEYBYTES, NC_SNOVA_I_B_SECRETKEYBYTES, NC_SNOVA_I_B_BYTES, nc_snova_i_b_keypair,
	 nc_snova_i_b_sign, nc_snova_i_b_verify},
	{"SNOVA_I_S", NC_SNOVA_I_S_PUBLICKEYBYTES, NC_SNOVA_I_S_SECRETKEYBYTES, NC_SNOVA_I_S_BYTES, nc_snova_i_s_keypair,
	 nc_snova_i_s_sign, nc_snova_i_s_verify},
};

/* ---------------------------------------------------------------- round-trip */
static int roundtrip(const ps_t *p, int iters) {
	uint8_t pk[2048], sk[256], sig[1024], msg[128];
	size_t siglen = 0;
	for (int it = 0; it < iters; it++) {
		size_t mlen = (size_t)(it * 37 % 128);
		for (size_t i = 0; i < mlen; i++) msg[i] = (uint8_t)(i * 7 + it);
		if (p->keypair(pk, sk)) return printf("%s: keypair failed\n", p->name), 1;
		if (p->sign(sig, &siglen, msg, mlen, sk)) return printf("%s: sign failed\n", p->name), 1;
		if (siglen != p->sigb) return printf("%s: bad siglen %zu\n", p->name, siglen), 1;
		if (p->verify(sig, siglen, msg, mlen, pk)) return printf("%s: verify failed\n", p->name), 1;
		if (mlen > 0) {
			msg[0] ^= 1;
			if (!p->verify(sig, siglen, msg, mlen, pk)) return printf("%s: tampered msg accepted\n", p->name), 1;
			msg[0] ^= 1;
		}
		sig[(it * 13) % siglen] ^= 0x10;
		if (!p->verify(sig, siglen, msg, mlen, pk)) return printf("%s: tampered sig accepted\n", p->name), 1;
		sig[(it * 13) % siglen] ^= 0x10;
		if (!p->verify(sig, siglen - 1, msg, mlen, pk)) return printf("%s: short sig accepted\n", p->name), 1;
	}
	printf("%s: round-trip x%d OK (pk=%zu sk=%zu sig=%zu)\n", p->name, iters, p->pkb, p->skb, p->sigb);
	return 0;
}

/* ---------------------------------------------------------------- KAT */
/* Decode a hex string into out (capacity max). Returns the number of bytes decoded, or
 * (size_t)-1 if the string is malformed (odd length / non-hex) or does not fit. */
static size_t parse_hex(const char *s, uint8_t *out, size_t max) {
	size_t n = 0;
	while (isxdigit((unsigned char)s[0])) {
		unsigned int byte = 0;
		if (!isxdigit((unsigned char)s[1]) || n >= max) return (size_t)-1;
		if (sscanf(s, "%2x", &byte) != 1) return (size_t)-1;
		out[n++] = (uint8_t)byte;
		s += 2;
	}
	return n;
}

/* Parse a decimal length field; returns 0 and sets *v only if the value is <= limit. */
static int parse_len(const char *s, size_t limit, size_t *v) {
	char *end = NULL;
	errno = 0;
	unsigned long long x = strtoull(s, &end, 10);
	if (errno != 0 || end == s || x > (unsigned long long)limit) return -1;
	*v = (size_t)x;
	return 0;
}

static int kat(const ps_t *p) {
	char path[1024];
	snprintf(path, sizeof(path), "%s/PQCsignKAT_%s_first3.rsp", NC_SNOVA_KAT_DIR, p->name);
	FILE *f = fopen(path, "r");
	if (!f) return printf("%s: cannot open %s\n", p->name, path), 1;

	static char line[16384];
	static uint8_t seed[48], msg[4096], epk[2048], esk[256], esm[8192], pk[2048], sk[256], sig[1024];
	size_t mlen = 0, smlen = 0, n_ok = 0;
	int have = 0, count = -1, fail = 0;

	for (;;) {
		char *r = fgets(line, sizeof(line), f);
		if (r && strncmp(line, "count = ", 8) == 0) {
			size_t c = 0;
			count = parse_len(line + 8, 1000000, &c) == 0 ? (int)c : -1;
		} else if (r && strncmp(line, "seed = ", 7) == 0) {
			if (parse_hex(line + 7, seed, sizeof(seed)) != sizeof(seed)) fail = 1;
			have |= 1;
		} else if (r && strncmp(line, "mlen = ", 7) == 0) {
			if (parse_len(line + 7, sizeof(msg), &mlen) != 0) { fail = 1; break; }
		} else if (r && strncmp(line, "msg = ", 6) == 0) {
			if (parse_hex(line + 6, msg, sizeof(msg)) != mlen) { fail = 1; break; }
			have |= 2;
		} else if (r && strncmp(line, "pk = ", 5) == 0) {
			if (parse_hex(line + 5, epk, sizeof(epk)) != p->pkb) fail = 1;
			have |= 4;
		} else if (r && strncmp(line, "sk = ", 5) == 0) {
			if (parse_hex(line + 5, esk, sizeof(esk)) != p->skb) fail = 1;
			have |= 8;
		} else if (r && strncmp(line, "smlen = ", 8) == 0) {
			if (parse_len(line + 8, sizeof(esm), &smlen) != 0) { fail = 1; break; }
		} else if (r && strncmp(line, "sm = ", 5) == 0) {
			if (parse_hex(line + 5, esm, sizeof(esm)) != smlen) { fail = 1; break; }
			have |= 16;
		}
		if (have == 31) {
			size_t siglen = 0;
			/* lengths were range-checked at parse time; the sm field must be sig || msg */
			if (p->sigb > sizeof(sig) || smlen != mlen + p->sigb) {
				printf("%s: KAT vector %d has inconsistent lengths\n", p->name, count);
				fail = 1;
				break;
			}
			drbg_init(seed);
			nc_randombytes_set_hook(drbg_randombytes);
			int e = p->keypair(pk, sk);
			e |= memcmp(pk, epk, p->pkb) != 0;
			e |= memcmp(sk, esk, p->skb) != 0;
			e |= p->sign(sig, &siglen, msg, mlen, sk);
			nc_randombytes_set_hook(NULL);
			e |= siglen != p->sigb;
			e |= memcmp(sig, esm, p->sigb) != 0 || memcmp(esm + p->sigb, msg, mlen) != 0;
			e |= p->verify(sig, siglen, msg, mlen, pk);
			if (e) {
				printf("%s: KAT vector %d MISMATCH\n", p->name, count);
				fail = 1;
			} else {
				n_ok++;
			}
			have = 0;
		}
		if (!r) break;
	}
	fclose(f);
	if (n_ok == 0) fail = 1;
	printf("%s: KAT %zu vectors %s\n", p->name, n_ok, fail ? "FAILED" : "OK");
	return fail;
}

int main(void) {
	int fail = 0;
	for (size_t i = 0; i < sizeof(PS) / sizeof(PS[0]); i++) {
		fail |= roundtrip(&PS[i], 10);
		fail |= kat(&PS[i]);
	}
	printf(fail ? "SNOVA tests FAILED\n" : "SNOVA tests passed\n");
	return fail;
}
