/* libnewciphers - SNOVA tests: round-trip, tamper detection, error paths, thread safety, small
 * stack, and the official known answers of all nine parameter sets.
 *
 * Full KAT: the complete PQCsignKAT_<name>.rsp (100 vectors) is regenerated in memory exactly
 * as upstream's PQCgenKAT_sign.c writes it and its SHAKE256 digest (24 bytes) is compared with
 * the official value from upstream's dist/KATs (copy: tests/kat/snova/KATs). In addition the
 * first 3 vectors of the level-I files are compared field by field with the stored .rsp text.
 *
 * The KAT uses the NIST AES-256 CTR_DRBG (as in the submission's rng.c), re-implemented here with a
 * small portable AES-256 so that no OpenSSL is needed. It is installed via nc_randombytes_set_hook().
 * The expected values are the first 3 vectors of upstream PQCsignKAT_SNOVA_I_{K,B,S}.rsp
 * (tests/kat/snova/<name>_first3.rsp), whose full files match the official round-3 KAT SHAKE256 digests. */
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
	int has_first3;         /* tests/kat/snova/PQCsignKAT_<name>_first3.rsp exists */
	const char *kat_digest; /* SHAKE256 (24 bytes) of the official PQCsignKAT_<name>.rsp, upstream dist/KATs */
} ps_t;

static const ps_t PS[] = {
	{"SNOVA_I_K", NC_SNOVA_I_K_PUBLICKEYBYTES, NC_SNOVA_I_K_SECRETKEYBYTES, NC_SNOVA_I_K_BYTES, nc_snova_i_k_keypair,
	 nc_snova_i_k_sign, nc_snova_i_k_verify, 1,
	 "95b82ec747f3079445669640cfde77494d79d8e16cd2d7da"},
	{"SNOVA_I_B", NC_SNOVA_I_B_PUBLICKEYBYTES, NC_SNOVA_I_B_SECRETKEYBYTES, NC_SNOVA_I_B_BYTES, nc_snova_i_b_keypair,
	 nc_snova_i_b_sign, nc_snova_i_b_verify, 1,
	 "0ba77e8b6c1ef99ef1f83d2bd555340bbe77b728f61b4d92"},
	{"SNOVA_I_S", NC_SNOVA_I_S_PUBLICKEYBYTES, NC_SNOVA_I_S_SECRETKEYBYTES, NC_SNOVA_I_S_BYTES, nc_snova_i_s_keypair,
	 nc_snova_i_s_sign, nc_snova_i_s_verify, 1,
	 "37b863b07e411417e86dc9c4f81bbff4521d0b20d6b56f57"},
	{"SNOVA_III_K", NC_SNOVA_III_K_PUBLICKEYBYTES, NC_SNOVA_III_K_SECRETKEYBYTES, NC_SNOVA_III_K_BYTES, nc_snova_iii_k_keypair,
	 nc_snova_iii_k_sign, nc_snova_iii_k_verify, 1,
	 "3661057e284978c63f406a933d930e9b2a78271535f3091b"},
	{"SNOVA_III_B", NC_SNOVA_III_B_PUBLICKEYBYTES, NC_SNOVA_III_B_SECRETKEYBYTES, NC_SNOVA_III_B_BYTES, nc_snova_iii_b_keypair,
	 nc_snova_iii_b_sign, nc_snova_iii_b_verify, 1,
	 "92b2b898126365f1dc376da37b304348125779131ddee4a6"},
	{"SNOVA_III_S", NC_SNOVA_III_S_PUBLICKEYBYTES, NC_SNOVA_III_S_SECRETKEYBYTES, NC_SNOVA_III_S_BYTES, nc_snova_iii_s_keypair,
	 nc_snova_iii_s_sign, nc_snova_iii_s_verify, 1,
	 "fcec3ed2bf3e6038ae77792edfdabde1b15dad96c4ca971c"},
	{"SNOVA_V_K", NC_SNOVA_V_K_PUBLICKEYBYTES, NC_SNOVA_V_K_SECRETKEYBYTES, NC_SNOVA_V_K_BYTES, nc_snova_v_k_keypair,
	 nc_snova_v_k_sign, nc_snova_v_k_verify, 1,
	 "08cd3a932567ec362eb352c42fadb81e808c747b1f4d4fdd"},
	{"SNOVA_V_B", NC_SNOVA_V_B_PUBLICKEYBYTES, NC_SNOVA_V_B_SECRETKEYBYTES, NC_SNOVA_V_B_BYTES, nc_snova_v_b_keypair,
	 nc_snova_v_b_sign, nc_snova_v_b_verify, 1,
	 "40ae65e72d84a4a62a1cc3d0f4b021923d06aadfb2d61bc5"},
	{"SNOVA_V_S", NC_SNOVA_V_S_PUBLICKEYBYTES, NC_SNOVA_V_S_SECRETKEYBYTES, NC_SNOVA_V_S_BYTES, nc_snova_v_s_keypair,
	 nc_snova_v_s_sign, nc_snova_v_s_verify, 1,
	 "a3ced007ba19d42abb0a5bf62ae7ff7527a1d669f8eb8aaf"},
};

/* ---------------------------------------------------------------- round-trip */
static int roundtrip(const ps_t *p, int iters) {
	uint8_t pk[4096], sk[256], sig[1024], msg[128];
	if (p->pkb > sizeof(pk) || p->skb > sizeof(sk) || p->sigb > sizeof(sig)) return printf("%s: test buffers too small\n", p->name), 1;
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
	static uint8_t seed[48], msg[4096], epk[4096], esk[256], esm[8192], pk[4096], sk[256], sig[1024];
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

/* ---------------------------------------------------------------- SHAKE256 (test only) */
typedef struct { uint64_t s[25]; size_t pos; } tshake;
static void tkeccak_f(uint64_t s[25]) {
	static const uint64_t rc[24] = {
		0x0000000000000001ull, 0x0000000000008082ull, 0x800000000000808aull, 0x8000000080008000ull, 0x000000000000808bull,
		0x0000000080000001ull, 0x8000000080008081ull, 0x8000000000008009ull, 0x000000000000008aull, 0x0000000000000088ull,
		0x0000000080008009ull, 0x000000008000000aull, 0x000000008000808bull, 0x800000000000008bull, 0x8000000000008089ull,
		0x8000000000008003ull, 0x8000000000008002ull, 0x8000000000000080ull, 0x000000000000800aull, 0x800000008000000aull,
		0x8000000080008081ull, 0x8000000000008080ull, 0x0000000080000001ull, 0x8000000080008008ull};
	static const int rot[24] = {1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44};
	static const int pil[24] = {10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1};
	for (int round = 0; round < 24; round++) {
		uint64_t bc[5], t;
		for (int i = 0; i < 5; i++) bc[i] = s[i] ^ s[i + 5] ^ s[i + 10] ^ s[i + 15] ^ s[i + 20];
		for (int i = 0; i < 5; i++) {
			t = bc[(i + 4) % 5] ^ ((bc[(i + 1) % 5] << 1) | (bc[(i + 1) % 5] >> 63));
			for (int j = 0; j < 25; j += 5) s[j + i] ^= t;
		}
		t = s[1];
		for (int i = 0; i < 24; i++) {
			int j = pil[i];
			uint64_t b = s[j];
			s[j] = (t << rot[i]) | (t >> (64 - rot[i]));
			t = b;
		}
		for (int j = 0; j < 25; j += 5) {
			for (int i = 0; i < 5; i++) bc[i] = s[j + i];
			for (int i = 0; i < 5; i++) s[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
		}
		s[0] ^= rc[round];
	}
}
static void tshake_init(tshake *c) { memset(c, 0, sizeof(*c)); }
static void tshake_absorb(tshake *c, const void *data, size_t n) {
	const uint8_t *p = (const uint8_t *)data;
	for (size_t i = 0; i < n; i++) {
		c->s[c->pos / 8] ^= (uint64_t)p[i] << (8 * (c->pos % 8));
		if (++c->pos == 136) { tkeccak_f(c->s); c->pos = 0; }
	}
}
static void tshake_final(tshake *c, uint8_t *out, size_t n) { /* n <= 136 */
	c->s[c->pos / 8] ^= (uint64_t)0x1f << (8 * (c->pos % 8));
	c->s[16] ^= 0x8000000000000000ull;
	tkeccak_f(c->s);
	for (size_t i = 0; i < n; i++) out[i] = (uint8_t)(c->s[i / 8] >> (8 * (i % 8)));
}
static void tshake_hex(tshake *c, const char *label, const uint8_t *a, size_t n) {
	static const char hx[] = "0123456789ABCDEF";
	tshake_absorb(c, label, strlen(label));
	if (n == 0) tshake_absorb(c, "00", 2);
	for (size_t i = 0; i < n; i++) {
		char two[2] = {hx[a[i] >> 4], hx[a[i] & 15]};
		tshake_absorb(c, two, 2);
	}
	tshake_absorb(c, "\n", 1);
}
static void tshake_text(tshake *c, const char *fmt, unsigned long long v) {
	char line[96];
	int n = snprintf(line, sizeof(line), fmt, v);
	if (n > 0) tshake_absorb(c, line, (size_t)n);
}

/* ---------------------------------------------------------------- full official KAT */
static int kat_full(const ps_t *p) {
	enum { NVEC = 100 };
	static uint8_t seeds[NVEC][48], msgs[NVEC][3300], pk[4096], sk[256], sm[3300 + 1024];
	static const char hx[] = "0123456789abcdef";
	uint8_t entropy[48], dig[24];
	char hex[49];
	tshake h;
	int fail = 0;
	for (int i = 0; i < 48; i++) entropy[i] = (uint8_t)i;
	drbg_init(entropy);
	for (int i = 0; i < NVEC; i++) {
		drbg_randombytes(seeds[i], 48);
		drbg_randombytes(msgs[i], (size_t)(33 * (i + 1)));
	}
	tshake_init(&h);
	tshake_absorb(&h, "# ", 2);
	tshake_absorb(&h, p->name, strlen(p->name));
	tshake_absorb(&h, "\n\n", 2);
	nc_randombytes_set_hook(drbg_randombytes);
	for (int i = 0; i < NVEC && !fail; i++) {
		size_t mlen = (size_t)(33 * (i + 1)), siglen = 0;
		tshake_text(&h, "count = %llu\n", (unsigned long long)i);
		tshake_hex(&h, "seed = ", seeds[i], 48);
		tshake_text(&h, "mlen = %llu\n", (unsigned long long)mlen);
		tshake_hex(&h, "msg = ", msgs[i], mlen);
		drbg_init(seeds[i]);
		if (p->keypair(pk, sk)) { fail = 1; break; }
		tshake_hex(&h, "pk = ", pk, p->pkb);
		tshake_hex(&h, "sk = ", sk, p->skb);
		/* upstream crypto_sign(): sm = sig || m */
		if (p->sign(sm, &siglen, msgs[i], mlen, sk) || siglen != p->sigb) { fail = 1; break; }
		memcpy(sm + siglen, msgs[i], mlen);
		tshake_text(&h, "smlen = %llu\n", (unsigned long long)(mlen + siglen));
		tshake_hex(&h, "sm = ", sm, mlen + siglen);
		tshake_absorb(&h, "\n", 1);
		if (p->verify(sm, siglen, msgs[i], mlen, pk)) fail = 1;
	}
	nc_randombytes_set_hook(NULL);
	tshake_final(&h, dig, sizeof(dig));
	for (int i = 0; i < 24; i++) { hex[2 * i] = hx[dig[i] >> 4]; hex[2 * i + 1] = hx[dig[i] & 15]; }
	hex[48] = 0;
	if (!fail && strcmp(hex, p->kat_digest) != 0) {
		printf("%s: KAT digest mismatch: got %s, want %s\n", p->name, hex, p->kat_digest);
		fail = 1;
	}
	printf("%s: full KAT, 100 vectors, rsp SHAKE256-192 %s %s\n", p->name, hex, fail ? "FAILED" : "OK");
	return fail;
}

/* ---------------------------------------------------------------- error paths */
static int g_rng_calls_left;
static int failing_rng(uint8_t *buf, size_t n) {
	if (g_rng_calls_left <= 0) return NC_ERR;
	g_rng_calls_left--;
	memset(buf, 0x5a, n);
	return NC_OK;
}

static int error_paths(const ps_t *p) {
	uint8_t pk[4096], sk[256], sig[1024], msg[8] = {1, 2, 3, 4, 5, 6, 7, 8};
	size_t sl = 99;
	int fail = 0;
	if (p->keypair(pk, sk)) fail = 1;
	nc_randombytes_set_hook(failing_rng);
	g_rng_calls_left = 0;
	if (!p->keypair(pk, sk)) { printf("%s: keypair succeeded without RNG\n", p->name); fail = 1; }
	nc_randombytes_set_hook(NULL);
	if (p->keypair(pk, sk)) fail = 1;
	nc_randombytes_set_hook(failing_rng);
	g_rng_calls_left = 0;
	if (!p->sign(sig, &sl, msg, sizeof(msg), sk) || sl != 0) { printf("%s: sign succeeded without RNG\n", p->name); fail = 1; }
	nc_randombytes_set_hook(NULL);
	if (!p->keypair(NULL, sk) || !p->keypair(pk, NULL)) { printf("%s: keypair accepted NULL\n", p->name); fail = 1; }
	if (p->keypair(pk, sk)) fail = 1;
	sl = 99;
	if (!p->sign(NULL, &sl, msg, sizeof(msg), sk) || sl != 0) { printf("%s: sign accepted NULL sig\n", p->name); fail = 1; }
	if (!p->sign(sig, &sl, msg, sizeof(msg), NULL)) { printf("%s: sign accepted NULL sk\n", p->name); fail = 1; }
	if (!p->sign(sig, &sl, NULL, 1, sk)) { printf("%s: sign accepted NULL msg\n", p->name); fail = 1; }
	if (p->sign(sig, NULL, NULL, 0, sk)) { printf("%s: sign with NULL siglen / empty msg failed\n", p->name); fail = 1; }
	if (p->verify(sig, p->sigb, NULL, 0, pk)) { printf("%s: empty-message signature rejected\n", p->name); fail = 1; }
	if (!p->verify(NULL, p->sigb, msg, 1, pk) || !p->verify(sig, p->sigb, msg, 1, NULL) || !p->verify(sig, p->sigb, NULL, 1, pk)) {
		printf("%s: verify accepted NULL\n", p->name);
		fail = 1;
	}
	if (!p->verify(sig, p->sigb + 1, NULL, 0, pk) || !p->verify(sig, 0, NULL, 0, pk)) {
		printf("%s: wrong-length signature accepted\n", p->name);
		fail = 1;
	}
	printf("%s: RNG failure / NULL / length handling %s\n", p->name, fail ? "FAILED" : "OK");
	return fail;
}

/* ---------------------------------------------------------------- threads */
/* small_stack: one round trip on a thread with a 256 KB stack (Windows default: 1 MB).
 * threads: four threads sign and verify concurrently with the same key; the library keeps no
 * global state, so every signature must verify (a data race in lazily built tables would
 * show up as verification failures). */
typedef struct { const ps_t *p; const uint8_t *pk, *sk; int fail; } thr_arg;
static void thr_body(thr_arg *x) {
	if (x->sk == NULL) {
		x->fail = roundtrip(x->p, 1);
		return;
	}
	for (int it = 0; it < 20; it++) {
		uint8_t sig[1024], msg[32];
		size_t sl = 0;
		memset(msg, it, sizeof(msg));
		if (x->p->sign(sig, &sl, msg, sizeof(msg), x->sk) || x->p->verify(sig, sl, msg, sizeof(msg), x->pk)) x->fail = 1;
	}
}
#ifdef _WIN32
#include <windows.h>
typedef HANDLE thr_t;
static DWORD WINAPI thr_entry(LPVOID a) { thr_body((thr_arg *)a); return 0; }
static int thr_start(thr_t *t, thr_arg *a, size_t stack) {
	*t = CreateThread(NULL, stack, thr_entry, a, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
	return *t == NULL;
}
static void thr_join(thr_t t) { WaitForSingleObject(t, INFINITE); CloseHandle(t); }
#else
#include <pthread.h>
typedef pthread_t thr_t;
static void *thr_entry(void *a) { thr_body((thr_arg *)a); return NULL; }
static int thr_start(thr_t *t, thr_arg *a, size_t stack) {
	pthread_attr_t at;
	if (pthread_attr_init(&at) != 0 || pthread_attr_setstacksize(&at, stack) != 0) return 1;
	int r = pthread_create(t, &at, thr_entry, a);
	pthread_attr_destroy(&at);
	return r != 0;
}
static void thr_join(thr_t t) { pthread_join(t, NULL); }
#endif

static int small_stack(const ps_t *p) {
	thr_arg a = {p, NULL, NULL, 0};
	thr_t t;
	if (thr_start(&t, &a, 256 * 1024)) return printf("%s: cannot start thread\n", p->name), 1;
	thr_join(t);
	if (a.fail) printf("%s: round-trip on a 256 KB thread stack FAILED\n", p->name);
	return a.fail;
}

static int threads(const ps_t *p) {
	enum { NT = 4 };
	static uint8_t pk[4096], sk[256];
	thr_arg a[NT];
	thr_t t[NT];
	int fail = 0, started = 0;
	if (p->keypair(pk, sk)) return 1;
	for (int i = 0; i < NT; i++) {
		a[i].p = p; a[i].pk = pk; a[i].sk = sk; a[i].fail = 0;
		if (thr_start(&t[i], &a[i], 512 * 1024)) { fail = 1; break; }
		started++;
	}
	for (int i = 0; i < started; i++) { thr_join(t[i]); fail |= a[i].fail; }
	printf("%s: small stack + %d concurrent signers %s\n", p->name, NT, fail ? "FAILED" : "OK");
	return fail;
}

/* `test_snova --emit-first3 <name>` prints the first three records of PQCsignKAT_<name>.rsp
 * (the text the NIST KAT tool writes). The *_first3.rsp files of the level-III and level-V
 * sets in tests/kat/snova/ were produced this way; they are a prefix of the official files
 * because kat_full() reproduces the official digest of the complete file with the same code. */
static void put_hex(const char *label, const uint8_t *a, size_t n) {
	fputs(label, stdout);
	for (size_t i = 0; i < n; i++) printf("%02X", a[i]);
	if (n == 0) fputs("00", stdout);
	fputs("\n", stdout);
}

static int emit_first3(const ps_t *p) {
	static uint8_t seeds[3][48], msgs[3][99], pk[4096], sk[256], sm[99 + 1024];
	uint8_t entropy[48];
	for (int i = 0; i < 48; i++) entropy[i] = (uint8_t)i;
	drbg_init(entropy);
	for (int i = 0; i < 3; i++) {
		drbg_randombytes(seeds[i], 48);
		drbg_randombytes(msgs[i], (size_t)(33 * (i + 1)));
	}
	printf("# %s\n\n", p->name);
	nc_randombytes_set_hook(drbg_randombytes);
	for (int i = 0; i < 3; i++) {
		size_t mlen = (size_t)(33 * (i + 1)), siglen = 0;
		drbg_init(seeds[i]);
		if (p->keypair(pk, sk) || p->sign(sm, &siglen, msgs[i], mlen, sk)) return 1;
		memcpy(sm + siglen, msgs[i], mlen);
		printf("count = %d\n", i);
		put_hex("seed = ", seeds[i], 48);
		printf("mlen = %zu\n", mlen);
		put_hex("msg = ", msgs[i], mlen);
		put_hex("pk = ", pk, p->pkb);
		put_hex("sk = ", sk, p->skb);
		printf("smlen = %zu\n", mlen + siglen);
		put_hex("sm = ", sm, mlen + siglen);
		printf("\n");
	}
	nc_randombytes_set_hook(NULL);
	return 0;
}

int main(int argc, char **argv) {
	int fail = 0;
	setvbuf(stdout, NULL, _IONBF, 0); /* keep the log if a test crashes */
	if (argc == 3 && strcmp(argv[1], "--emit-first3") == 0) {
		for (size_t i = 0; i < sizeof(PS) / sizeof(PS[0]); i++) {
			if (strcmp(PS[i].name, argv[2]) == 0) return emit_first3(&PS[i]);
		}
		return 2;
	}
	for (size_t i = 0; i < sizeof(PS) / sizeof(PS[0]); i++) {
		fail |= roundtrip(&PS[i], 10);
		fail |= error_paths(&PS[i]);
		fail |= small_stack(&PS[i]);
		fail |= threads(&PS[i]);
		if (PS[i].has_first3) fail |= kat(&PS[i]);
		fail |= kat_full(&PS[i]);
		fflush(stdout);
	}
	printf(fail ? "SNOVA tests FAILED\n" : "SNOVA tests passed\n");
	return fail;
}
