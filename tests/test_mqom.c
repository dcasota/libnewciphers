/* libnewciphers - MQOM (round-3, v3.0.0) tests: round-trip, tamper, and NIST KAT reproduction.
 *
 * The KAT part re-implements the NIST PQC AES-256 CTR_DRBG (rng.c from the NIST submission
 * package) with a small portable AES-256 encryptor (no OpenSSL), installs it through
 * nc_randombytes_set_hook(), and compares keypair/signature outputs with the first 10 vectors of
 * the official round-3 PQCsignKAT_*.rsp files of all 18 parameter sets (trimmed copies in
 * tests/kat/mqom/). Negative tests: truncated, extended, all-zero and random signatures, single
 * bit flips in every signature field, wrong public key, NULL arguments, RNG failure, and (GNU ld
 * only) the failure of every single heap allocation of keypair, sign and verify. The test is
 * run with the KAT directory as its working directory. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "nc_mqom.h"

/* ------------------------------------------------------------------ */
/* Portable AES-256 (encryption only) for the NIST CTR_DRBG            */
/* ------------------------------------------------------------------ */
static const uint8_t sbox[256] = {
	0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
	0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
	0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
	0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
	0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
	0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
	0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
	0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
	0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
	0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
	0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
	0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
	0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
	0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
	0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
	0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

static uint8_t xtime(uint8_t x) { return (uint8_t)((x << 1) ^ ((x >> 7) * 0x1b)); }

static void aes256_ecb(const uint8_t key[32], const uint8_t in[16], uint8_t out[16])
{
	uint8_t rk[240];
	uint8_t s[16], t[16];
	uint8_t rcon = 1;
	int i, r, c;
	memcpy(rk, key, 32);
	for (i = 32; i < 240; i += 4) {
		uint8_t w[4];
		memcpy(w, rk + i - 4, 4);
		if (i % 32 == 0) {
			uint8_t tmp = w[0];
			w[0] = (uint8_t)(sbox[w[1]] ^ rcon); w[1] = sbox[w[2]]; w[2] = sbox[w[3]]; w[3] = sbox[tmp];
			rcon = xtime(rcon);
		} else if (i % 32 == 16) {
			for (c = 0; c < 4; c++) w[c] = sbox[w[c]];
		}
		for (c = 0; c < 4; c++) rk[i + c] = (uint8_t)(rk[i - 32 + c] ^ w[c]);
	}
	for (i = 0; i < 16; i++) s[i] = (uint8_t)(in[i] ^ rk[i]);
	for (r = 1; r <= 14; r++) {
		/* SubBytes + ShiftRows */
		for (c = 0; c < 4; c++)
			for (i = 0; i < 4; i++) t[4 * c + i] = sbox[s[4 * ((c + i) % 4) + i]];
		if (r != 14) { /* MixColumns */
			for (c = 0; c < 4; c++) {
				uint8_t a0 = t[4 * c], a1 = t[4 * c + 1], a2 = t[4 * c + 2], a3 = t[4 * c + 3];
				uint8_t x = (uint8_t)(a0 ^ a1 ^ a2 ^ a3);
				t[4 * c]     = (uint8_t)(a0 ^ x ^ xtime((uint8_t)(a0 ^ a1)));
				t[4 * c + 1] = (uint8_t)(a1 ^ x ^ xtime((uint8_t)(a1 ^ a2)));
				t[4 * c + 2] = (uint8_t)(a2 ^ x ^ xtime((uint8_t)(a2 ^ a3)));
				t[4 * c + 3] = (uint8_t)(a3 ^ x ^ xtime((uint8_t)(a3 ^ a0)));
			}
		}
		for (i = 0; i < 16; i++) s[i] = (uint8_t)(t[i] ^ rk[16 * r + i]);
	}
	memcpy(out, s, 16);
}

/* ------------------------------------------------------------------ */
/* NIST AES-256 CTR_DRBG (as in the submission package rng.c)          */
/* ------------------------------------------------------------------ */
static struct { uint8_t key[32]; uint8_t v[16]; } drbg;

static void drbg_incr_v(void)
{
	int j;
	for (j = 15; j >= 0; j--) {
		if (drbg.v[j] == 0xff) drbg.v[j] = 0x00;
		else { drbg.v[j]++; break; }
	}
}

static void drbg_update(const uint8_t *provided)
{
	uint8_t temp[48];
	int i;
	for (i = 0; i < 3; i++) {
		drbg_incr_v();
		aes256_ecb(drbg.key, drbg.v, temp + 16 * i);
	}
	if (provided) for (i = 0; i < 48; i++) temp[i] ^= provided[i];
	memcpy(drbg.key, temp, 32);
	memcpy(drbg.v, temp + 32, 16);
}

static void drbg_init(const uint8_t entropy[48])
{
	memset(drbg.key, 0, 32);
	memset(drbg.v, 0, 16);
	drbg_update(entropy);
}

static int drbg_randombytes(uint8_t *x, size_t xlen)
{
	uint8_t block[16];
	while (xlen > 0) {
		size_t n = xlen > 16 ? 16 : xlen;
		drbg_incr_v();
		aes256_ecb(drbg.key, drbg.v, block);
		memcpy(x, block, n);
		x += n;
		xlen -= n;
	}
	drbg_update(NULL);
	return 0;
}

/* ------------------------------------------------------------------ */
/* Parameter-set table                                                 */
/* ------------------------------------------------------------------ */
typedef struct {
	const char *name;
	const char *kat_file;
	size_t pklen, sklen, siglen;
	int (*keypair)(uint8_t *, uint8_t *);
	int (*sign)(uint8_t *, size_t *, const uint8_t *, size_t, const uint8_t *);
	int (*verify)(const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *);
} ps_t;

#define PS(ps, PSU) { #ps, "PQCsignKAT_" #ps ".rsp", NC_MQOM_##PSU##_PUBLICKEYBYTES, \
	NC_MQOM_##PSU##_SECRETKEYBYTES, NC_MQOM_##PSU##_BYTES, \
	nc_mqom_##ps##_keypair, nc_mqom_##ps##_sign, nc_mqom_##ps##_verify }

static const ps_t sets[] = {
	PS(cat1_gf16_fast_ct, CAT1_GF16_FAST_CT),
	PS(cat1_gf16_fast_ot, CAT1_GF16_FAST_OT),
	PS(cat1_gf16_short_ct, CAT1_GF16_SHORT_CT),
	PS(cat1_gf16_short_ot, CAT1_GF16_SHORT_OT),
	PS(cat1_gf2_shorter_ct, CAT1_GF2_SHORTER_CT),
	PS(cat1_gf2_shorter_ot, CAT1_GF2_SHORTER_OT),
	PS(cat3_gf16_fast_ct, CAT3_GF16_FAST_CT),
	PS(cat3_gf16_fast_ot, CAT3_GF16_FAST_OT),
	PS(cat3_gf16_short_ct, CAT3_GF16_SHORT_CT),
	PS(cat3_gf16_short_ot, CAT3_GF16_SHORT_OT),
	PS(cat3_gf2_shorter_ct, CAT3_GF2_SHORTER_CT),
	PS(cat3_gf2_shorter_ot, CAT3_GF2_SHORTER_OT),
	PS(cat5_gf16_fast_ct, CAT5_GF16_FAST_CT),
	PS(cat5_gf16_fast_ot, CAT5_GF16_FAST_OT),
	PS(cat5_gf16_short_ct, CAT5_GF16_SHORT_CT),
	PS(cat5_gf16_short_ot, CAT5_GF16_SHORT_OT),
	PS(cat5_gf2_shorter_ct, CAT5_GF2_SHORTER_CT),
	PS(cat5_gf2_shorter_ot, CAT5_GF2_SHORTER_OT),
};

/* ------------------------------------------------------------------ */
/* .rsp parsing                                                        */
/* ------------------------------------------------------------------ */
/* Hex digit values, built from constants only (0xFF = not a hex digit). Lookup by the input byte
 * avoids any arithmetic on file data. */
static uint8_t hex_tab[256];
static void hex_tab_init(void)
{
	static const char digits[] = "0123456789abcdef", udigits[] = "0123456789ABCDEF";
	size_t i;
	memset(hex_tab, 0xFF, sizeof(hex_tab));
	for (i = 0; i < 16; i++) {
		hex_tab[(unsigned char)digits[i]] = (uint8_t)i;
		hex_tab[(unsigned char)udigits[i]] = (uint8_t)i;
	}
}

/* Upper bound for any hex field of the official KAT vectors (msg <= 3300 bytes for the 100th
 * vector, sm <= msg + sig, largest signature 13540 bytes). */
#define RSP_MAX_HEX 32768u

static char rsp_line[1 << 17];

/* Finds the next "<key> = <value>" line; returns a pointer to the NUL-terminated value or NULL.
 * Lines that do not fit in the buffer are rejected. */
static char *rsp_find(FILE *f, const char *key)
{
	while (fgets(rsp_line, sizeof(rsp_line), f) != NULL) {
		char *nl = strpbrk(rsp_line, "\r\n"), *sep;
		if (nl == NULL && !feof(f)) return NULL;          /* truncated (over-long) line */
		if (nl != NULL) *nl = '\0';
		sep = strstr(rsp_line, " = ");
		if (sep == NULL) continue;
		*sep = '\0';                                      /* rsp_line now holds the key alone */
		if (strcmp(rsp_line, key) != 0) continue;
		return &sep[3];                                   /* value after " = " (NUL-terminated) */
	}
	return NULL;
}

/* Hex-decodes the value of the next <key> line into a fresh buffer of capacity cap (<= RSP_MAX_HEX).
 * The decoded length is counted, never computed from file data; any non-hex character or an odd
 * number of digits rejects the line. Returns 0 on success (caller frees *out). */
static int rsp_hex(FILE *f, const char *key, size_t cap, uint8_t **out, size_t *outlen)
{
	const char *v;
	uint8_t *buf;
	size_t len = 0;
	*out = NULL;
	*outlen = 0;
	if (cap == 0 || cap > RSP_MAX_HEX) return -1;
	if ((v = rsp_find(f, key)) == NULL) return -1;
	if ((buf = (uint8_t *)malloc(cap)) == NULL) return -1;
	for (;;) {
		uint8_t hi, lo;
		if (*v == '\0') break;
		hi = hex_tab[(unsigned char)v[0]];
		if (hi == 0xFF || v[1] == '\0') { free(buf); return -1; }
		lo = hex_tab[(unsigned char)v[1]];
		if (lo == 0xFF || len == cap) { free(buf); return -1; }
		buf[len] = (uint8_t)((hi << 4) | lo);
		len++;
		v += 2;
	}
	*out = buf;
	*outlen = len;
	return 0;
}

/* Number of official vectors per parameter set kept in tests/kat/mqom/ (first NKAT of 100). */
#define NKAT 10

static int run_kat(const ps_t *p)
{
	int fails = 0, k;
	FILE *f = fopen(p->kat_file, "r");
	if (f == NULL) { printf("  [%s] cannot open %s\n", p->name, p->kat_file); return 1; }
	uint8_t *pk = malloc(p->pklen), *sk = malloc(p->sklen), *sig = malloc(p->siglen);
	if (pk == NULL || sk == NULL || sig == NULL) {
		printf("  [%s] out of memory\n", p->name);
		free(pk); free(sk); free(sig); fclose(f);
		return 1;
	}
	hex_tab_init();
	/* Every vector of the file is run (the complete 100-vector official files can be used by
	 * pointing the working directory at them); at least NKAT must be present. */
	for (k = 0; ; k++) {
		uint8_t *seed = NULL, *msg = NULL, *epk = NULL, *esk = NULL, *esm = NULL;
		size_t seedlen = 0, msglen = 0, epklen = 0, esklen = 0, esmlen = 0, siglen = 0;
		if (rsp_find(f, "count") == NULL) break;           /* end of file */
		/* "mlen"/"smlen" precede their data: keep their text and compare it, after decoding
		 * "msg"/"sm", with the rendering of the counted lengths (no number parsed from the file). */
		char mlen_txt[32] = "", smlen_txt[32] = "";
		const char *t;
		int parsed = rsp_hex(f, "seed", 48, &seed, &seedlen) == 0 && seedlen == 48;
		if (parsed && (t = rsp_find(f, "mlen")) != NULL && strlen(t) < sizeof(mlen_txt)) {
			snprintf(mlen_txt, sizeof(mlen_txt), "%s", t);    /* always NUL-terminated */
		} else {
			parsed = 0;
		}
		parsed = parsed &&
		    rsp_hex(f, "msg", RSP_MAX_HEX, &msg, &msglen) == 0 &&
		    rsp_hex(f, "pk", p->pklen, &epk, &epklen) == 0 && epklen == p->pklen &&
		    rsp_hex(f, "sk", p->sklen, &esk, &esklen) == 0 && esklen == p->sklen;
		if (parsed && (t = rsp_find(f, "smlen")) != NULL && strlen(t) < sizeof(smlen_txt)) {
			snprintf(smlen_txt, sizeof(smlen_txt), "%s", t);  /* always NUL-terminated */
		} else {
			parsed = 0;
		}
		parsed = parsed && rsp_hex(f, "sm", RSP_MAX_HEX, &esm, &esmlen) == 0 &&
		         esmlen >= msglen;
		if (parsed) {
			char buf[32];
			snprintf(buf, sizeof(buf), "%zu", msglen);
			parsed = (strcmp(buf, mlen_txt) == 0);
			snprintf(buf, sizeof(buf), "%zu", esmlen);
			parsed = parsed && (strcmp(buf, smlen_txt) == 0);
		}
		if (!parsed) {
			printf("  [%s] KAT parse error at vector %d\n", p->name, k);
			fails++;
		} else {
			drbg_init(seed);
			nc_randombytes_set_hook(drbg_randombytes);
			int r1 = p->keypair(pk, sk);
			int r2 = p->sign(sig, &siglen, msg, msglen, sk);
			nc_randombytes_set_hook(NULL);
			/* sm = msg | sig: compare without deriving any length from file data. */
			int ok = (r1 == 0) && (r2 == 0) && (siglen <= p->siglen) &&
			         memcmp(pk, epk, p->pklen) == 0 &&
			         memcmp(sk, esk, p->sklen) == 0 &&
			         memcmp(esm, msg, msglen) == 0 &&
			         esmlen - msglen == siglen &&
			         memcmp(esm + msglen, sig, siglen) == 0 &&
			         p->verify(sig, siglen, msg, msglen, pk) == 0;
			if (!ok) {
				printf("  [%s] KAT vector %d MISMATCH (keypair=%d sign=%d pk=%d sk=%d siglen=%zu)\n",
				       p->name, k, r1, r2, memcmp(pk, epk, p->pklen) == 0,
				       memcmp(sk, esk, p->sklen) == 0, siglen);
				fails++;
			}
		}
		free(seed); free(msg); free(epk); free(esk); free(esm);
		if (fails) break;
	}
	fclose(f);
	free(pk); free(sk); free(sig);
	if (!fails && k < NKAT) { printf("  [%s] KAT: only %d vectors in %s\n", p->name, k, p->kat_file); fails++; }
	if (!fails) printf("  [%s] KAT: %d vectors match\n", p->name, k);
	return fails;
}

/* Deterministic filler for the negative tests (xorshift; not a security RNG). */
static uint32_t fuzz_state = 0x9E3779B9u;
static void fuzz_bytes(uint8_t *out, size_t n)
{
	size_t i;
	for (i = 0; i < n; i++) {
		fuzz_state ^= fuzz_state << 13;
		fuzz_state ^= fuzz_state >> 17;
		fuzz_state ^= fuzz_state << 5;
		out[i] = (uint8_t)(fuzz_state >> 11);
	}
}

static int failing_randombytes(uint8_t *out, size_t n)
{
	(void)out; (void)n;
	return NC_ERR;
}

static int run_roundtrip(const ps_t *p)
{
	/* sig has room for one extra byte (the "extended signature" test) */
	uint8_t *pk = malloc(p->pklen), *sk = malloc(p->sklen), *sig = malloc(p->siglen + 1);
	uint8_t *bad = malloc(p->siglen + 1), *pk2 = malloc(p->pklen);
	uint8_t msg[100];
	int fails = 0, i;
	size_t j;
	if (pk == NULL || sk == NULL || sig == NULL || bad == NULL || pk2 == NULL) {
		printf("  [%s] out of memory\n", p->name);
		free(pk); free(sk); free(sig); free(bad); free(pk2);
		return 1;
	}
	/* two key pairs for category 1, one for the (slower) categories 3 and 5 */
	const int rounds = (p->siglen < 5000) ? 2 : 1;
	for (i = 0; i < rounds; i++) {
		size_t siglen = 0, mlen = (i == 0) ? 17 : 0;   /* second round: empty message */
		nc_randombytes(msg, sizeof(msg));
		if (p->keypair(pk, sk) != 0) { fails++; break; }
		if (p->sign(sig, &siglen, msg, mlen, sk) != 0 || siglen != p->siglen) { fails++; break; }
		if (p->verify(sig, siglen, msg, mlen, pk) != 0) { printf("  [%s] valid signature rejected\n", p->name); fails++; break; }
		/* the empty message may be passed as NULL */
		if (mlen == 0 && p->verify(sig, siglen, NULL, 0, pk) != 0) { printf("  [%s] NULL empty message rejected\n", p->name); fails++; }
		if (mlen != 0) {
			msg[0] ^= 1;
			if (p->verify(sig, siglen, msg, mlen, pk) == 0) { printf("  [%s] tampered message accepted\n", p->name); fails++; }
			msg[0] ^= 1;
		}
		if (p->verify(sig, siglen, msg, mlen + 1, pk) == 0) { printf("  [%s] extended message accepted\n", p->name); fails++; }
		/* one bit flipped in every field: sig_id, salt, nonce, start/middle/end of the opening */
		{
			size_t dig = (p->siglen >= 10000) ? 64 : (p->siglen >= 5000 ? 48 : 32);
			size_t pos[8];
			pos[0] = 0; pos[1] = dig - 1; pos[2] = dig; pos[3] = dig + dig / 2 - 1;
			pos[4] = dig + dig / 2; pos[5] = dig + dig / 2 + 4; pos[6] = siglen / 2; pos[7] = siglen - 1;
			for (j = 0; j < 8; j++) {
				sig[pos[j]] ^= (uint8_t)(1u << (j & 7));
				if (p->verify(sig, siglen, msg, mlen, pk) == 0) {
					printf("  [%s] signature with a bit flipped at byte %zu accepted\n", p->name, pos[j]);
					fails++;
				}
				sig[pos[j]] ^= (uint8_t)(1u << (j & 7));
			}
		}
		/* wrong lengths: truncated by 1, half, empty, extended by 1 */
		if (p->verify(sig, siglen - 1, msg, mlen, pk) == 0) { printf("  [%s] truncated signature accepted\n", p->name); fails++; }
		if (p->verify(sig, siglen / 2, msg, mlen, pk) == 0) { printf("  [%s] half signature accepted\n", p->name); fails++; }
		if (p->verify(sig, 0, msg, mlen, pk) == 0) { printf("  [%s] empty signature accepted\n", p->name); fails++; }
		sig[siglen] = 0;
		if (p->verify(sig, siglen + 1, msg, mlen, pk) == 0) { printf("  [%s] extended signature accepted\n", p->name); fails++; }
		/* wrong public key */
		memcpy(pk2, pk, p->pklen);
		pk2[p->pklen - 1] ^= 1;
		if (p->verify(sig, siglen, msg, mlen, pk2) == 0) { printf("  [%s] wrong public key (y) accepted\n", p->name); fails++; }
		pk2[p->pklen - 1] ^= 1;
		pk2[0] ^= 1;
		if (p->verify(sig, siglen, msg, mlen, pk2) == 0) { printf("  [%s] wrong public key (seed) accepted\n", p->name); fails++; }
		/* garbage of the right length: all zero, all 0xFF, pseudo-random, and a valid header
		 * (sig_id | salt | nonce) followed by a pseudo-random opening */
		memset(bad, 0, p->siglen);
		if (p->verify(bad, p->siglen, msg, mlen, pk) == 0) { printf("  [%s] all-zero signature accepted\n", p->name); fails++; }
		memset(bad, 0xFF, p->siglen);
		if (p->verify(bad, p->siglen, msg, mlen, pk) == 0) { printf("  [%s] all-ones signature accepted\n", p->name); fails++; }
		for (j = 0; j < 8; j++) {
			fuzz_bytes(bad, p->siglen);
			if (p->verify(bad, p->siglen, msg, mlen, pk) == 0) { printf("  [%s] random signature accepted\n", p->name); fails++; }
		}
		for (j = 0; j < 8; j++) {
			size_t keep = (p->siglen >= 10000) ? 64 + 32 + 4 : (p->siglen >= 5000 ? 48 + 24 + 4 : 32 + 16 + 4);
			memcpy(bad, sig, p->siglen);
			/* j < 4: random opening; j >= 4: random tail of growing length */
			if (j < 4) fuzz_bytes(bad + keep, p->siglen - keep);
			else fuzz_bytes(bad + p->siglen - (j - 3) * 16, (j - 3) * 16);
			if (p->verify(bad, p->siglen, msg, mlen, pk) == 0) { printf("  [%s] signature with random opening accepted\n", p->name); fails++; }
		}
	}
	/* argument checks and RNG failure propagation */
	{
		size_t siglen = 12345;
		if (p->keypair(NULL, sk) == 0 || p->keypair(pk, NULL) == 0) { printf("  [%s] keypair accepts NULL\n", p->name); fails++; }
		if (p->sign(NULL, &siglen, msg, 1, sk) == 0 || p->sign(sig, NULL, msg, 1, sk) == 0 ||
		    p->sign(sig, &siglen, NULL, 1, sk) == 0 || p->sign(sig, &siglen, msg, 1, NULL) == 0) {
			printf("  [%s] sign accepts NULL\n", p->name); fails++;
		}
		if (p->verify(NULL, p->siglen, msg, 1, pk) == 0 || p->verify(sig, p->siglen, NULL, 1, pk) == 0 ||
		    p->verify(sig, p->siglen, msg, 1, NULL) == 0) {
			printf("  [%s] verify accepts NULL\n", p->name); fails++;
		}
		/* a message length whose bit count does not fit in a size_t is rejected before any
		 * byte of the message is read */
		siglen = 12345;
		if (p->sign(bad, &siglen, msg, SIZE_MAX, sk) == 0 || siglen != 0 ||
		    p->verify(sig, p->siglen, msg, SIZE_MAX, pk) == 0) {
			printf("  [%s] over-long message length accepted\n", p->name); fails++;
		}
		nc_randombytes_set_hook(failing_randombytes);
		memset(pk2, 0xA5, p->pklen);
		if (p->keypair(pk2, bad) == 0) { printf("  [%s] keypair ignores an RNG failure\n", p->name); fails++; }
		memset(bad, 0xA5, p->siglen);
		siglen = 12345;
		if (p->sign(bad, &siglen, msg, 1, sk) == 0 || siglen != 0) { printf("  [%s] sign ignores an RNG failure\n", p->name); fails++; }
		nc_randombytes_set_hook(NULL);
	}
	free(pk); free(sk); free(sig); free(bad); free(pk2);
	if (!fails) printf("  [%s] round-trip/negative tests OK (pk=%zu sk=%zu sig=%zu)\n", p->name, p->pklen, p->sklen, p->siglen);
	return fails;
}

/* ------------------------------------------------------------------ */
/* Allocation failure                                                  */
/* ------------------------------------------------------------------ */
/* With GNU ld the test executable wraps malloc()/calloc()/free() of everything linked into it
 * (-Wl,--wrap=..., see src/mqom/CMakeLists.txt), so that the n-th allocation of a library call
 * can be made to fail without any hook in the library. Upstream's ERR_NULL() jumped to the
 * cleanup without setting an error code, so a failed allocation after an earlier success was
 * reported as a success (mqom-v3 38213d974a). With the randomness fixed, every run of a call
 * makes the same allocations: for every n the call must either fail (sign: error, *siglen == 0,
 * and the signature buffer wiped) or, where upstream treats the buffer as optional (the
 * SeedExpand cache), succeed with exactly the output of the run without a failure. */
#if defined(NC_MQOM_TEST_WRAP_MALLOC)
void *__real_malloc(size_t n);
void *__real_calloc(size_t n, size_t m);
void __real_free(void *p);
void *__wrap_malloc(size_t n);
void *__wrap_calloc(size_t n, size_t m);
void __wrap_free(void *p);
static long alloc_count, alloc_fail_at, alloc_live;
void *__wrap_malloc(size_t n)
{
	void *p;
	alloc_count++;
	if (alloc_fail_at != 0 && alloc_count == alloc_fail_at) return NULL;
	p = __real_malloc(n);
	if (p) alloc_live++;
	return p;
}
void *__wrap_calloc(size_t n, size_t m)
{
	void *p;
	alloc_count++;
	if (alloc_fail_at != 0 && alloc_count == alloc_fail_at) return NULL;
	p = __real_calloc(n, m);
	if (p) alloc_live++;
	return p;
}
void __wrap_free(void *p)
{
	if (p) alloc_live--;
	__real_free(p);
}

static int all_zero(const uint8_t *x, size_t n)
{
	uint8_t acc = 0;
	size_t i;
	for (i = 0; i < n; i++) acc |= x[i];
	return acc == 0;
}

static const uint8_t alloc_seed_kp[48] = { 0x4D, 0x51, 0x4F, 0x4D, 1 };
static const uint8_t alloc_seed_sig[48] = { 0x4D, 0x51, 0x4F, 0x4D, 2 };

static int run_alloc_failure(const ps_t *p)
{
	uint8_t *pk = malloc(p->pklen), *sk = malloc(p->sklen), *pk1 = malloc(p->pklen), *sk1 = malloc(p->sklen);
	uint8_t *good = malloc(p->siglen), *sig = malloc(p->siglen), *bad = malloc(p->siglen);
	const uint8_t msg[3] = { 1, 2, 3 };
	size_t goodlen = 0, siglen;
	long n, n_kp, n_sign, n_verify, live, tolerated = 0;
	int fails = 0, r;
	if (!pk || !sk || !pk1 || !sk1 || !good || !sig || !bad) {
		printf("  [%s] out of memory\n", p->name);
		fails = 1;
		goto out;
	}
	nc_randombytes_set_hook(drbg_randombytes);
	/* reference run, and the number of allocations of each call */
	drbg_init(alloc_seed_kp);
	alloc_fail_at = 0; alloc_count = 0;
	r = p->keypair(pk, sk);
	n_kp = alloc_count;
	drbg_init(alloc_seed_sig);
	alloc_count = 0;
	r |= p->sign(good, &goodlen, msg, sizeof(msg), sk);
	n_sign = alloc_count;
	alloc_count = 0;
	r |= p->verify(good, goodlen, msg, sizeof(msg), pk);
	n_verify = alloc_count;
	if (r != 0 || goodlen != p->siglen) { printf("  [%s] reference run failed\n", p->name); fails++; goto out; }
	if (n_sign < 3 || n_verify < 1) { printf("  [%s] malloc is not wrapped (%ld, %ld)\n", p->name, n_sign, n_verify); fails++; goto out; }

	for (n = 1; n <= n_kp; n++) {
		live = alloc_live;
		memset(pk1, 0xEE, p->pklen); memset(sk1, 0xEE, p->sklen);
		drbg_init(alloc_seed_kp);
		alloc_count = 0; alloc_fail_at = n;
		r = p->keypair(pk1, sk1);
		alloc_fail_at = 0;
		if (r == 0 && (memcmp(pk1, pk, p->pklen) != 0 || memcmp(sk1, sk, p->sklen) != 0)) {
			printf("  [%s] keypair reported success with a wrong key pair (allocation %ld of %ld failed)\n", p->name, n, n_kp);
			fails++;
		}
		if (r != 0 && (!all_zero(pk1, p->pklen) || !all_zero(sk1, p->sklen))) {
			printf("  [%s] keypair left output behind (allocation %ld failed)\n", p->name, n);
			fails++;
		}
		if (r == 0) tolerated++;
		if (alloc_live != live) { printf("  [%s] keypair leaked %ld blocks (allocation %ld failed)\n", p->name, alloc_live - live, n); fails++; }
	}
	for (n = 1; n <= n_sign; n++) {
		live = alloc_live;
		memset(sig, 0xEE, p->siglen);
		siglen = 12345;
		drbg_init(alloc_seed_sig);
		alloc_count = 0; alloc_fail_at = n;
		r = p->sign(sig, &siglen, msg, sizeof(msg), sk);
		alloc_fail_at = 0;
		if (r == 0 && (siglen != goodlen || memcmp(sig, good, p->siglen) != 0)) {
			printf("  [%s] sign reported success with a wrong signature (allocation %ld of %ld failed)\n", p->name, n, n_sign);
			fails++;
		}
		if (r != 0 && (siglen != 0 || !all_zero(sig, p->siglen))) {
			printf("  [%s] sign left output behind (allocation %ld failed)\n", p->name, n);
			fails++;
		}
		if (r == 0) tolerated++;
		if (alloc_live != live) { printf("  [%s] sign leaked %ld blocks (allocation %ld failed)\n", p->name, alloc_live - live, n); fails++; }
	}
	/* verify: a failed allocation must never make a forged signature pass */
	memcpy(bad, good, p->siglen);
	bad[p->siglen / 2] ^= 0x10;
	for (n = 1; n <= n_verify; n++) {
		live = alloc_live;
		alloc_count = 0; alloc_fail_at = n;
		r = p->verify(bad, p->siglen, msg, sizeof(msg), pk);
		alloc_fail_at = 0;
		if (r == 0) { printf("  [%s] verify accepted a forged signature (allocation %ld of %ld failed)\n", p->name, n, n_verify); fails++; }
		alloc_count = 0; alloc_fail_at = n;
		(void)p->verify(good, goodlen, msg, sizeof(msg), pk);
		alloc_fail_at = 0;
		if (alloc_live != live) { printf("  [%s] verify leaked %ld blocks (allocation %ld failed)\n", p->name, alloc_live - live, n); fails++; }
	}
	/* the library still works */
	drbg_init(alloc_seed_sig);
	if (p->sign(sig, &siglen, msg, sizeof(msg), sk) != 0 || memcmp(sig, good, p->siglen) != 0 ||
	    p->verify(sig, siglen, msg, sizeof(msg), pk) != 0) {
		printf("  [%s] sign/verify broken after the allocation tests\n", p->name);
		fails++;
	}
	if (!fails)
		printf("  [%s] allocation failure OK (%ld keypair, %ld sign, %ld verify allocations failed in turn; %ld calls succeeded unchanged)\n",
		       p->name, n_kp, n_sign, n_verify, tolerated);
out:
	nc_randombytes_set_hook(NULL);
	free(pk); free(sk); free(pk1); free(sk1); free(good); free(sig); free(bad);
	return fails;
}
#endif

int main(void)
{
	int fails = 0;
	size_t i;
	for (i = 0; i < sizeof(sets) / sizeof(sets[0]); i++) {
		fails += run_roundtrip(&sets[i]);
		fails += run_kat(&sets[i]);
#if defined(NC_MQOM_TEST_WRAP_MALLOC)
		fails += run_alloc_failure(&sets[i]);
#endif
	}
	printf(fails ? "MQOM tests FAILED\n" : "MQOM tests passed\n");
	return fails ? 1 : 0;
}
