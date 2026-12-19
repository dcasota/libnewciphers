/* libnewciphers - nc_kdf tests (HMAC, HKDF). Vector files in tests/kat/kdf (see the README there).
 * 1. RFC 4231 test cases 1-7 (HMAC-SHA-224/256/384/512, including the truncated case 5)
 * 2. NIST CAVP HMAC.rsp (L = 28, 32, 48, 64; truncated tags)
 * 3. RFC 5869 appendix A test cases 1-3 (HKDF-SHA-256: PRK and OKM)
 * 4. Project Wycheproof: hmac_{sha224,sha256,sha384,sha512,sha512_256,sha3_224,sha3_256,
 *    sha3_384,sha3_512}_test.json and hkdf_{sha256,sha384,sha512}_test.json, valid and invalid
 * 5. Incremental == one-shot, context copy, tampering of tag / key / message
 * 6. Limits, zero lengths, in-place use, argument and state checks, wiping */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "nc_kdf.h"

static int fails = 0;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL: " __VA_ARGS__); printf("\n"); } } while (0)

#define MAXBUF 20000
static char line[80000];
static uint8_t key[MAXBUF], msg[MAXBUF], want[MAXBUF], salt[MAXBUF], info[MAXBUF], got[MAXBUF];

static int hexval(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

#define HEX_BAD ((size_t)-1)
static size_t hexdec(uint8_t *out, size_t cap, const char *hex)
{
    size_t len = strlen(hex), i;
    if (len % 2 != 0 || len / 2 > cap) return HEX_BAD;
    for (i = 0; i < len / 2; i++) {
        int hi = hexval(hex[2 * i]), lo = hexval(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return HEX_BAD;
        out[i] = (uint8_t)(hi << 4 | lo);
    }
    return len / 2;
}

/* "Name = value" lines of a CAVP-style file; "[L=32]" comes back as key "L". */
static int next_field(FILE *fp, char **k, char **v)
{
    while (fgets(line, sizeof line, fp)) {
        char *s = line, *e, *q;
        size_t n = strlen(s);
        while (n > 0 && (s[n - 1] == '\n' || s[n - 1] == '\r' || s[n - 1] == ' ')) s[--n] = 0;
        if (n == 0 || s[0] == '#') continue;
        if (s[0] == '[') {
            s++;
            if (n >= 2 && s[n - 2] == ']') s[n - 2] = 0;
        }
        e = strchr(s, '=');
        if (!e) continue;
        q = e;
        while (q > s && q[-1] == ' ') q--;
        *q = 0;
        e++;
        while (*e == ' ') e++;
        *k = s;
        *v = e;
        return 1;
    }
    return 0;
}

/* One line of a pretty-printed Wycheproof JSON file: `"name": value,`. The value is returned
 * without quotes and without the trailing comma. Lines of another shape are skipped. */
static int next_json(FILE *fp, char **k, char **v)
{
    while (fgets(line, sizeof line, fp)) {
        char *s = line, *e;
        size_t n;
        while (*s == ' ' || *s == '\t') s++;
        if (*s != '"') continue;
        s++;
        e = strstr(s, "\": ");
        if (!e) continue;
        *e = 0;
        e += 3;
        n = strlen(e);
        while (n > 0 && (e[n - 1] == '\n' || e[n - 1] == '\r' || e[n - 1] == ',' || e[n - 1] == ' ')) e[--n] = 0;
        if (n >= 2 && e[0] == '"' && e[n - 1] == '"') {
            e[n - 1] = 0;
            e++;
        }
        *k = s;
        *v = e;
        return 1;
    }
    return 0;
}

static int hmac_inc(nc_hash_id id, uint8_t *tag, const uint8_t *k, size_t kl, const uint8_t *m, size_t ml,
                    size_t step)
{
    nc_kdf_hmac_ctx c;
    size_t off = 0;
    int r = nc_kdf_hmac_init(&c, id, k, kl);
    while (off < ml) {
        size_t n = 1 + (off * 7 + step) % 67;
        if (n > ml - off) n = ml - off;
        r |= nc_kdf_hmac_update(&c, m + off, n);
        off += n;
    }
    r |= nc_kdf_hmac_final(&c, tag);
    return r;
}

static int taglen_ok(nc_hash_id id, size_t tl)
{
    size_t d = nc_hash_digest_len(id), min = d / 2 < 16 ? d / 2 : 16;
    return tl >= min && tl <= d;
}

/* Checks one valid (key, msg, tag) triple in every way the API offers. Returns 1 if all agree. */
static int check_valid_mac(nc_hash_id id, size_t kl, size_t ml, size_t tl, size_t n)
{
    uint8_t t[64], bad[64];
    nc_kdf_hmac_ctx c;
    int ok;
    const size_t d = nc_hash_digest_len(id);

    if (d == 0 || tl > d || tl == 0) return 0;
    memset(t, 0, sizeof t);
    ok = nc_kdf_hmac(id, t, key, kl, msg, ml) == 0 && !memcmp(t, want, tl);
    memset(t, 0, sizeof t);
    ok = ok && hmac_inc(id, t, key, kl, msg, ml, n) == 0 && !memcmp(t, want, tl);
    if (taglen_ok(id, tl)) {
        ok = ok && nc_kdf_hmac_verify(id, want, tl, key, kl, msg, ml) == 0;
        ok = ok && nc_kdf_hmac_init(&c, id, key, kl) == 0 && nc_kdf_hmac_update(&c, msg, ml) == 0 &&
             nc_kdf_hmac_final_verify(&c, want, tl) == 0;
        memcpy(bad, want, tl);
        bad[n % tl] ^= (uint8_t)(1u << (n % 8));
        ok = ok && nc_kdf_hmac_verify(id, bad, tl, key, kl, msg, ml) != 0;
    } else {
        ok = ok && nc_kdf_hmac_verify(id, want, tl, key, kl, msg, ml) != 0; /* refused length */
    }
    return ok;
}

/* ---- 1./2. CAVP-style HMAC files ---- */
static void run_hmac_rsp(const char *fname, int expect)
{
    char *k, *v;
    nc_hash_id id = (nc_hash_id)0;
    size_t kl = 0, ml = 0, tl = 0, klen = 0, tlen = 0;
    int n = 0, bad = 0, verified = 0;
    FILE *fp = fopen(fname, "r");
    if (!fp) { printf("FAIL: cannot open %s\n", fname); fails++; return; }
    while (next_field(fp, &k, &v)) {
        if (!strcmp(k, "L")) {
            int l = atoi(v);
            id = l == 28 ? NC_HASH_SHA224 : l == 32 ? NC_HASH_SHA256 : l == 48 ? NC_HASH_SHA384 :
                 l == 64 ? NC_HASH_SHA512 : (nc_hash_id)0;
        } else if (!strcmp(k, "Klen")) klen = (size_t)strtoul(v, NULL, 10);
        else if (!strcmp(k, "Tlen")) tlen = (size_t)strtoul(v, NULL, 10);
        else if (!strcmp(k, "Key")) kl = hexdec(key, sizeof key, v);
        else if (!strcmp(k, "Msg")) ml = hexdec(msg, sizeof msg, v);
        else if (!strcmp(k, "Mac")) {
            tl = hexdec(want, sizeof want, v);
            n++;
            if (kl == HEX_BAD || ml == HEX_BAD || tl == HEX_BAD || kl != klen || tl != tlen ||
                !check_valid_mac(id, kl, ml, tl, (size_t)n))
                bad++;
            else if (taglen_ok(id, tl))
                verified++;
        }
    }
    fclose(fp);
    CHECK(bad == 0, "%s: %d bad vectors", fname, bad);
    CHECK(n == expect, "%s: %d vectors, expected %d", fname, n, expect);
    printf("  %-28s %4d vectors (%d also through verify)\n", fname, n, verified);
}

/* ---- 3. RFC 5869 ---- */
static void run_rfc5869(void)
{
    char *k, *v;
    uint8_t prk[64], wprk[64];
    size_t il = 0, sl = 0, nl = 0, L = 0, ol;
    int n = 0;
    FILE *fp = fopen("rfc5869.rsp", "r");
    if (!fp) { printf("FAIL: cannot open rfc5869.rsp\n"); fails++; return; }
    while (next_field(fp, &k, &v)) {
        if (!strcmp(k, "Hash")) CHECK(!strcmp(v, "SHA-256"), "rfc5869: unexpected hash %s", v);
        else if (!strcmp(k, "IKM")) il = hexdec(key, sizeof key, v);
        else if (!strcmp(k, "salt")) sl = hexdec(salt, sizeof salt, v);
        else if (!strcmp(k, "info")) nl = hexdec(info, sizeof info, v);
        else if (!strcmp(k, "L")) L = (size_t)strtoul(v, NULL, 10);
        else if (!strcmp(k, "PRK")) CHECK(hexdec(wprk, sizeof wprk, v) == 32, "rfc5869: PRK length");
        else if (!strcmp(k, "OKM")) {
            n++;
            ol = hexdec(want, sizeof want, v);
            CHECK(ol == L && il != HEX_BAD && sl != HEX_BAD && nl != HEX_BAD, "rfc5869 case %d: parse", n);
            CHECK(nc_kdf_hkdf_extract(NC_HASH_SHA256, prk, salt, sl, key, il) == 0 && !memcmp(prk, wprk, 32),
                  "rfc5869 case %d: PRK", n);
            memset(got, 0, L);
            CHECK(nc_kdf_hkdf_expand(NC_HASH_SHA256, got, L, wprk, 32, info, nl) == 0 && !memcmp(got, want, L),
                  "rfc5869 case %d: expand", n);
            memset(got, 0, L);
            CHECK(nc_kdf_hkdf(NC_HASH_SHA256, got, L, salt, sl, key, il, info, nl) == 0 && !memcmp(got, want, L),
                  "rfc5869 case %d: hkdf", n);
        }
    }
    fclose(fp);
    CHECK(n == 3, "rfc5869: %d cases, expected 3", n);
    printf("  %-28s %4d cases\n", "rfc5869.rsp", n);
}

/* ---- 4. Wycheproof ---- */
static void run_wycheproof_hmac(const char *fname, nc_hash_id id, const char *alg)
{
    char *k, *v;
    size_t kl = 0, ml = 0, tl = 0, tagsize = 0;
    int n = 0, bad = 0, nvalid = 0, ninvalid = 0, total = -1, alg_ok = 0;
    FILE *fp = fopen(fname, "r");
    if (!fp) { printf("FAIL: cannot open %s\n", fname); fails++; return; }
    while (next_json(fp, &k, &v)) {
        if (!strcmp(k, "algorithm")) alg_ok = !strcmp(v, alg);
        else if (!strcmp(k, "numberOfTests")) total = atoi(v);
        else if (!strcmp(k, "tagSize")) tagsize = (size_t)strtoul(v, NULL, 10) / 8;
        else if (!strcmp(k, "key")) kl = hexdec(key, sizeof key, v);
        else if (!strcmp(k, "msg")) ml = hexdec(msg, sizeof msg, v);
        else if (!strcmp(k, "tag")) tl = hexdec(want, sizeof want, v);
        else if (!strcmp(k, "result")) {
            n++;
            if (kl == HEX_BAD || ml == HEX_BAD || tl == HEX_BAD) { bad++; continue; }
            if (!strcmp(v, "valid")) {
                nvalid++;
                if (tl != tagsize || !taglen_ok(id, tl) || !check_valid_mac(id, kl, ml, tl, (size_t)n)) {
                    bad++;
                    printf("    valid case %d rejected\n", n);
                }
            } else if (!strcmp(v, "invalid")) {
                nc_kdf_hmac_ctx c;
                int r1 = nc_kdf_hmac_verify(id, want, tl, key, kl, msg, ml);
                int r2 = nc_kdf_hmac_init(&c, id, key, kl) | nc_kdf_hmac_update(&c, msg, ml);
                r2 = r2 == 0 ? nc_kdf_hmac_final_verify(&c, want, tl) : 0;
                ninvalid++;
                if (r1 == 0 || r2 == 0) {
                    bad++;
                    printf("    invalid case %d accepted\n", n);
                }
            } else {
                bad++; /* "acceptable" does not occur in these files */
            }
        }
    }
    fclose(fp);
    CHECK(alg_ok, "%s: algorithm is not %s", fname, alg);
    CHECK(bad == 0, "%s: %d wrong results", fname, bad);
    CHECK(n == total && n > 0, "%s: %d tests run, file says %d", fname, n, total);
    printf("  %-28s %4d tests (%d valid, %d invalid)\n", fname, n, nvalid, ninvalid);
}

static void run_wycheproof_hkdf(const char *fname, nc_hash_id id, const char *alg)
{
    char *k, *v;
    uint8_t prk[64];
    const size_t d = nc_hash_digest_len(id);
    size_t il = 0, sl = 0, nl = 0, ol = 0, size = 0;
    int n = 0, bad = 0, nvalid = 0, ninvalid = 0, total = -1, alg_ok = 0;
    FILE *fp = fopen(fname, "r");
    if (!fp) { printf("FAIL: cannot open %s\n", fname); fails++; return; }
    while (next_json(fp, &k, &v)) {
        if (!strcmp(k, "algorithm")) alg_ok = !strcmp(v, alg);
        else if (!strcmp(k, "numberOfTests")) total = atoi(v);
        else if (!strcmp(k, "ikm")) il = hexdec(key, sizeof key, v);
        else if (!strcmp(k, "salt")) sl = hexdec(salt, sizeof salt, v);
        else if (!strcmp(k, "info")) nl = hexdec(info, sizeof info, v);
        else if (!strcmp(k, "size")) size = (size_t)strtoul(v, NULL, 10);
        else if (!strcmp(k, "okm")) ol = hexdec(want, sizeof want, v);
        else if (!strcmp(k, "result")) {
            n++;
            if (il == HEX_BAD || sl == HEX_BAD || nl == HEX_BAD || ol == HEX_BAD || size > sizeof got) {
                bad++;
                continue;
            }
            if (!strcmp(v, "valid")) {
                int ok = ol == size;
                nvalid++;
                memset(got, 0xA5, size);
                ok = ok && nc_kdf_hkdf(id, got, size, salt, sl, key, il, info, nl) == 0 && !memcmp(got, want, size);
                memset(got, 0xA5, size);
                ok = ok && nc_kdf_hkdf_extract(id, prk, salt, sl, key, il) == 0 &&
                     nc_kdf_hkdf_expand(id, got, size, prk, d, info, nl) == 0 && !memcmp(got, want, size);
                if (!ok) { bad++; printf("    valid case %d failed\n", n); }
            } else if (!strcmp(v, "invalid")) {
                size_t i;
                int untouched = 1;
                ninvalid++;
                memset(got, 0xA5, size);
                if (nc_kdf_hkdf(id, got, size, salt, sl, key, il, info, nl) == 0) {
                    bad++;
                    printf("    invalid case %d accepted\n", n);
                }
                for (i = 0; i < size; i++) untouched &= got[i] == 0xA5;
                if (!untouched) { bad++; printf("    invalid case %d wrote output\n", n); }
            } else {
                bad++;
            }
        }
    }
    fclose(fp);
    CHECK(alg_ok, "%s: algorithm is not %s", fname, alg);
    CHECK(bad == 0, "%s: %d wrong results", fname, bad);
    CHECK(n == total && n > 0, "%s: %d tests run, file says %d", fname, n, total);
    printf("  %-28s %4d tests (%d valid, %d invalid)\n", fname, n, nvalid, ninvalid);
}

/* ---- 5./6. own checks ---- */
static const nc_hash_id IDS[9] = {NC_HASH_SHA224, NC_HASH_SHA256, NC_HASH_SHA384, NC_HASH_SHA512,
                                  NC_HASH_SHA512_256, NC_HASH_SHA3_224, NC_HASH_SHA3_256, NC_HASH_SHA3_384,
                                  NC_HASH_SHA3_512};

static int all_zero(const void *p, size_t n)
{
    const uint8_t *b = (const uint8_t *)p;
    size_t i;
    for (i = 0; i < n; i++) if (b[i]) return 0;
    return 1;
}

static void run_hmac_props(void)
{
    uint8_t t1[64], t2[64], hk[64];
    nc_kdf_hmac_ctx c, d;
    size_t a, i, kl, ml, s;
    int bad = 0, cases = 0;

    for (i = 0; i < 600; i++) { key[i] = (uint8_t)(i * 29 + 1); msg[i] = (uint8_t)(i * 13 + 7); }
    for (a = 0; a < 9; a++) {
        const nc_hash_id id = IDS[a];
        const size_t L = nc_hash_digest_len(id), B = nc_hash_block_len(id);
        /* key lengths around the block length, message lengths around the block length */
        static const size_t KD[] = {0, 1, 2};
        for (kl = 0; kl <= 2 * B + 1; kl += (kl + 3 >= B && kl <= B + 1) || kl < 2 || kl + 2 >= 2 * B ? 1 : 13) {
            for (ml = 0; ml <= 2 * B + 2; ml += (ml + 2 >= B && ml <= B + 1) || ml < 2 ? 1 : 37) {
                if (nc_kdf_hmac(id, t1, key, kl, msg, ml)) bad++;
                for (s = 0; s < 3; s++) {
                    if (hmac_inc(id, t2, key, kl, msg, ml, KD[s] * 31 + 1) || memcmp(t1, t2, L)) bad++;
                    cases++;
                }
                if (nc_kdf_hmac_verify(id, t1, L, key, kl, msg, ml)) bad++;
            }
        }
        /* a key longer than the block equals the key H(key) (FIPS 198-1 step 2) */
        if (nc_hash_digest(id, hk, key, B + 5) || nc_kdf_hmac(id, t1, key, B + 5, msg, 77) ||
            nc_kdf_hmac(id, t2, hk, L, msg, 77) || memcmp(t1, t2, L))
            bad++;
        /* a key shorter than the block equals the same key padded with zero bytes */
        memcpy(got, key, 20);
        memset(got + 20, 0, B - 20);
        if (nc_kdf_hmac(id, t1, key, 20, msg, 77) || nc_kdf_hmac(id, t2, got, B, msg, 77) || memcmp(t1, t2, L))
            bad++;
        /* empty key == NULL key == key of zero bytes */
        memset(got, 0, B);
        if (nc_kdf_hmac(id, t1, NULL, 0, msg, 10) || nc_kdf_hmac(id, t2, got, B, msg, 10) || memcmp(t1, t2, L)) bad++;
        if (nc_kdf_hmac(id, t2, got, 0, msg, 10) || memcmp(t1, t2, L)) bad++;

        /* tamper: every bit of the tag, every byte of key and message, every accepted length */
        kl = 40;
        ml = 150;
        if (nc_kdf_hmac(id, t1, key, kl, msg, ml)) bad++;
        for (i = 0; i < 8 * L; i++) {
            memcpy(t2, t1, L);
            t2[i / 8] ^= (uint8_t)(1u << (i % 8));
            if (nc_kdf_hmac_verify(id, t2, L, key, kl, msg, ml) == 0) bad++;
        }
        for (i = 0; i < kl; i++) {
            key[i] ^= 0x80;
            if (nc_kdf_hmac_verify(id, t1, L, key, kl, msg, ml) == 0) bad++;
            key[i] ^= 0x80;
        }
        for (i = 0; i < ml; i++) {
            msg[i] ^= 0x01;
            if (nc_kdf_hmac_verify(id, t1, L, key, kl, msg, ml) == 0) bad++;
            msg[i] ^= 0x01;
        }
        if (nc_kdf_hmac_verify(id, t1, L, key, kl - 1, msg, ml) == 0) bad++;
        if (nc_kdf_hmac_verify(id, t1, L, key, kl, msg, ml - 1) == 0) bad++;
        for (i = 0; i <= L + 2; i++) {
            const int should = taglen_ok(id, i);
            const int r = nc_kdf_hmac_verify(id, t1, i, key, kl, msg, ml);
            if ((r == 0) != should) bad++;
            if (nc_kdf_hmac_init(&c, id, key, kl) || nc_kdf_hmac_update(&c, msg, ml)) bad++;
            if ((nc_kdf_hmac_final_verify(&c, t1, i) == 0) != should) bad++;
            if (!all_zero(&c, sizeof c)) bad++;
            if (should && i > 0) { /* truncated tag with its last byte changed */
                memcpy(t2, t1, L);
                t2[i - 1] ^= 0x40;
                if (nc_kdf_hmac_verify(id, t2, i, key, kl, msg, ml) == 0) bad++;
            }
        }

        /* copy: one keyed context, two messages */
        if (nc_kdf_hmac_init(&c, id, key, kl) || nc_kdf_hmac_update(&c, msg, 50)) bad++;
        if (nc_kdf_hmac_copy(&d, &c) || nc_kdf_hmac_copy(&c, &c)) bad++;
        if (nc_kdf_hmac_update(&c, msg + 50, 100) || nc_kdf_hmac_final(&c, t2) || memcmp(t1, t2, L)) bad++;
        if (!all_zero(&c, sizeof c)) bad++;
        if (nc_kdf_hmac_final(&d, t2) || nc_kdf_hmac(id, t1, key, kl, msg, 50) || memcmp(t1, t2, L)) bad++;
        /* in place: tag written over the message / over the key */
        if (nc_kdf_hmac(id, t1, key, kl, msg, ml)) bad++;
        memcpy(got, msg, ml);
        if (nc_kdf_hmac(id, got, key, kl, got, ml) || memcmp(t1, got, L)) bad++;
        memset(got, 0, 200);
        memcpy(got, key, kl);
        if (nc_kdf_hmac(id, got, got, kl, msg, ml) || memcmp(t1, got, L)) bad++;
    }
    CHECK(bad == 0, "hmac properties: %d failures", bad);
    printf("  hmac incremental/tamper/copy   %d chunked cases\n", cases);
}

static void run_hkdf_props(void)
{
    static uint8_t o1[255 * 64 + 8], o2[255 * 64 + 8];
    uint8_t prk[64], prk2[64], zeros[64] = {0}, t[64];
    size_t a, i, n;
    int bad = 0;

    for (i = 0; i < 300; i++) { key[i] = (uint8_t)(i * 5 + 3); salt[i] = (uint8_t)(i * 3 + 1); info[i] = (uint8_t)(i + 9); }
    for (a = 0; a < 9; a++) {
        const nc_hash_id id = IDS[a];
        const size_t L = nc_hash_digest_len(id), max = 255 * L;
        /* extract is HMAC(salt, ikm); no salt == HashLen zero bytes == NULL */
        if (nc_kdf_hkdf_extract(id, prk, salt, 20, key, 50) || nc_kdf_hmac(id, t, salt, 20, key, 50) ||
            memcmp(prk, t, L))
            bad++;
        if (nc_kdf_hkdf_extract(id, prk, NULL, 0, key, 50) || nc_kdf_hkdf_extract(id, prk2, zeros, L, key, 50) ||
            memcmp(prk, prk2, L))
            bad++;
        if (nc_kdf_hkdf_extract(id, prk2, salt, 0, key, 50) || memcmp(prk, prk2, L)) bad++;
        if (nc_kdf_hkdf_extract(id, prk2, salt, 20, NULL, 0) || nc_kdf_hmac(id, t, salt, 20, NULL, 0) ||
            memcmp(prk2, t, L))
            bad++;
        /* expand: first block is HMAC(PRK, info | 0x01), second HMAC(PRK, T1 | info | 0x02) */
        if (nc_kdf_hkdf_expand(id, o1, 2 * L, prk, L, info, 10)) bad++;
        memcpy(got, info, 10);
        got[10] = 1;
        if (nc_kdf_hmac(id, t, prk, L, got, 11) || memcmp(o1, t, L)) bad++;
        memcpy(got, t, L);
        memcpy(got + L, info, 10);
        got[L + 10] = 2;
        if (nc_kdf_hmac(id, t, prk, L, got, L + 11) || memcmp(o1 + L, t, L)) bad++;
        /* empty info == NULL info */
        if (nc_kdf_hkdf_expand(id, o1, 100, prk, L, NULL, 0) || nc_kdf_hkdf_expand(id, o2, 100, prk, L, info, 0) ||
            memcmp(o1, o2, 100))
            bad++;
        /* every output length is a prefix of the maximal output; maximal length works, one more does not */
        memset(o1, 0xEE, sizeof o1);
        if (nc_kdf_hkdf_expand(id, o1, max, prk, L, info, 30)) bad++;
        if (o1[max] != 0xEE) bad++;
        for (n = 0; n <= 3 * L + 1; n++) {
            memset(o2, 0xEE, n + 1);
            if (nc_kdf_hkdf_expand(id, o2, n, prk, L, info, 30) || memcmp(o1, o2, n) || o2[n] != 0xEE) bad++;
        }
        if (nc_kdf_hkdf_expand(id, o2, max - 1, prk, L, info, 30) || memcmp(o1, o2, max - 1)) bad++;
        memset(o2, 0xEE, sizeof o2);
        if (nc_kdf_hkdf_expand(id, o2, max + 1, prk, L, info, 30) == 0) bad++;
        for (i = 0; i < max + 1; i++) if (o2[i] != 0xEE) { bad++; break; }
        if (nc_kdf_hkdf(id, o2, max + 1, salt, 20, key, 50, info, 30) == 0) bad++;
        for (i = 0; i < max + 1; i++) if (o2[i] != 0xEE) { bad++; break; }
        if (nc_kdf_hkdf_expand(id, o2, (size_t)-1, prk, L, info, 30) == 0) bad++;
        /* zero-length output */
        if (nc_kdf_hkdf_expand(id, NULL, 0, prk, L, info, 30) || nc_kdf_hkdf(id, NULL, 0, salt, 20, key, 50, info, 30))
            bad++;
        /* PRK shorter than HashLen is refused, longer is allowed */
        if (nc_kdf_hkdf_expand(id, o2, 10, prk, L - 1, info, 30) == 0) bad++;
        if (nc_kdf_hkdf_expand(id, o2, 10, key, L + 9, info, 30)) bad++;
        /* hkdf == extract + expand; okm over ikm */
        if (nc_kdf_hkdf_extract(id, prk, salt, 20, key, 50) || nc_kdf_hkdf_expand(id, o1, 200, prk, L, info, 30) ||
            nc_kdf_hkdf(id, o2, 200, salt, 20, key, 50, info, 30) || memcmp(o1, o2, 200))
            bad++;
        memcpy(o2, key, 50);
        if (nc_kdf_hkdf(id, o2, 200, salt, 20, o2, 50, info, 30) || memcmp(o1, o2, 200)) bad++;
        /* different info / salt / ikm give different output */
        info[0] ^= 1;
        if (nc_kdf_hkdf(id, o2, 200, salt, 20, key, 50, info, 30) || !memcmp(o1, o2, 200)) bad++;
        info[0] ^= 1;
        salt[19] ^= 1;
        if (nc_kdf_hkdf(id, o2, 200, salt, 20, key, 50, info, 30) || !memcmp(o1, o2, 200)) bad++;
        salt[19] ^= 1;
        key[49] ^= 1;
        if (nc_kdf_hkdf(id, o2, 200, salt, 20, key, 50, info, 30) || !memcmp(o1, o2, 200)) bad++;
        key[49] ^= 1;
    }
    CHECK(bad == 0, "hkdf properties: %d failures", bad);
    printf("  hkdf limits/zero lengths done\n");
}

static void run_api(void)
{
    nc_kdf_hmac_ctx c, d;
    uint8_t t[64], o[64];
    static const nc_hash_id BADIDS[] = {(nc_hash_id)0, NC_HASH_SHAKE128, NC_HASH_SHAKE256, (nc_hash_id)12,
                                        (nc_hash_id)-1};
    size_t i;

    for (i = 0; i < sizeof BADIDS / sizeof BADIDS[0]; i++) {
        const nc_hash_id id = BADIDS[i];
        CHECK(nc_kdf_hmac(id, t, key, 16, msg, 10) != 0, "hmac bad id");
        CHECK(nc_kdf_hmac_verify(id, t, 32, key, 16, msg, 10) != 0, "verify bad id");
        CHECK(nc_kdf_hmac_init(&c, id, key, 16) != 0, "init bad id");
        CHECK(nc_kdf_hmac_update(&c, msg, 1) != 0 && nc_kdf_hmac_final(&c, t) != 0, "use after failed init");
        CHECK(nc_kdf_hkdf_extract(id, t, salt, 1, key, 16) != 0, "extract bad id");
        CHECK(nc_kdf_hkdf_expand(id, o, 16, key, 64, info, 1) != 0, "expand bad id");
        CHECK(nc_kdf_hkdf(id, o, 16, salt, 1, key, 16, info, 1) != 0, "hkdf bad id");
    }
    CHECK(nc_kdf_hmac(NC_HASH_SHA256, NULL, key, 16, msg, 10) != 0, "hmac NULL tag");
    CHECK(nc_kdf_hmac(NC_HASH_SHA256, t, NULL, 16, msg, 10) != 0, "hmac NULL key");
    CHECK(nc_kdf_hmac(NC_HASH_SHA256, t, key, 16, NULL, 10) != 0, "hmac NULL msg");
    CHECK(nc_kdf_hmac(NC_HASH_SHA256, t, key, 16, NULL, 0) == 0, "hmac empty msg");
    CHECK(nc_kdf_hmac_verify(NC_HASH_SHA256, NULL, 32, key, 16, msg, 10) != 0, "verify NULL tag");
    CHECK(nc_kdf_hmac_verify(NC_HASH_SHA256, t, 32, NULL, 16, msg, 10) != 0, "verify NULL key");
    CHECK(nc_kdf_hmac_verify(NC_HASH_SHA256, t, 32, key, 16, NULL, 10) != 0, "verify NULL msg");
    CHECK(nc_kdf_hmac_verify(NC_HASH_SHA256, t, 32, key, 16, NULL, 0) == 0, "verify empty msg");
    CHECK(nc_kdf_hmac_init(NULL, NC_HASH_SHA256, key, 16) != 0, "init NULL ctx");
    CHECK(nc_kdf_hmac_init(&c, NC_HASH_SHA256, NULL, 16) != 0, "init NULL key");
    CHECK(nc_kdf_hmac_update(NULL, msg, 1) != 0 && nc_kdf_hmac_final(NULL, t) != 0 &&
          nc_kdf_hmac_final_verify(NULL, t, 32) != 0, "NULL ctx");
    CHECK(nc_kdf_hmac_copy(NULL, &c) != 0 && nc_kdf_hmac_copy(&d, NULL) != 0, "copy NULL");
    nc_kdf_hmac_clear(NULL);
    memset(&c, 0, sizeof c);
    CHECK(nc_kdf_hmac_update(&c, msg, 1) != 0 && nc_kdf_hmac_final(&c, t) != 0 &&
          nc_kdf_hmac_final_verify(&c, t, 32) != 0 && nc_kdf_hmac_copy(&d, &c) != 0, "all-zero context accepted");

    CHECK(nc_kdf_hmac_init(&c, NC_HASH_SHA256, key, 16) == 0, "init");
    CHECK(nc_kdf_hmac_update(&c, NULL, 1) != 0, "update NULL");
    CHECK(nc_kdf_hmac_update(&c, NULL, 0) == 0, "update empty");
    CHECK(nc_kdf_hmac_final(&c, NULL) != 0, "final NULL");
    CHECK(all_zero(&c, sizeof c), "failed final did not wipe");
    CHECK(nc_kdf_hmac_init(&c, NC_HASH_SHA256, key, 16) == 0 && nc_kdf_hmac_final_verify(&c, NULL, 32) != 0 &&
          all_zero(&c, sizeof c), "final_verify NULL");
    CHECK(nc_kdf_hmac_init(&c, NC_HASH_SHA256, key, 16) == 0 && nc_kdf_hmac_final(&c, t) == 0, "final");
    CHECK(all_zero(&c, sizeof c), "final did not wipe");
    CHECK(nc_kdf_hmac_update(&c, msg, 1) != 0 && nc_kdf_hmac_final(&c, t) != 0, "use after final");
    CHECK(nc_kdf_hmac_init(&c, NC_HASH_SHA256, key, 16) == 0, "init");
    nc_kdf_hmac_clear(&c);
    CHECK(all_zero(&c, sizeof c), "clear did not wipe");

    CHECK(nc_kdf_hkdf_extract(NC_HASH_SHA256, NULL, salt, 1, key, 16) != 0, "extract NULL prk");
    CHECK(nc_kdf_hkdf_extract(NC_HASH_SHA256, t, NULL, 1, key, 16) != 0, "extract NULL salt");
    CHECK(nc_kdf_hkdf_extract(NC_HASH_SHA256, t, salt, 1, NULL, 16) != 0, "extract NULL ikm");
    CHECK(nc_kdf_hkdf_expand(NC_HASH_SHA256, NULL, 16, key, 32, info, 1) != 0, "expand NULL okm");
    CHECK(nc_kdf_hkdf_expand(NC_HASH_SHA256, o, 16, NULL, 32, info, 1) != 0, "expand NULL prk");
    CHECK(nc_kdf_hkdf_expand(NC_HASH_SHA256, o, 16, key, 32, NULL, 1) != 0, "expand NULL info");
    CHECK(nc_kdf_hkdf(NC_HASH_SHA256, NULL, 16, salt, 1, key, 16, info, 1) != 0, "hkdf NULL okm");
    CHECK(nc_kdf_hkdf(NC_HASH_SHA256, o, 16, NULL, 1, key, 16, info, 1) != 0, "hkdf NULL salt");
    CHECK(nc_kdf_hkdf(NC_HASH_SHA256, o, 16, salt, 1, NULL, 16, info, 1) != 0, "hkdf NULL ikm");
    CHECK(nc_kdf_hkdf(NC_HASH_SHA256, o, 16, salt, 1, key, 16, NULL, 1) != 0, "hkdf NULL info");
    CHECK(nc_kdf_hkdf(NC_HASH_SHA256, o, 16, NULL, 0, NULL, 0, NULL, 0) == 0, "hkdf all empty");
    printf("  API checks done\n");
}

int main(void)
{
    run_hmac_rsp("rfc4231.rsp", 28);
    run_hmac_rsp("HMAC.rsp", 1275);
    run_rfc5869();
    run_wycheproof_hmac("hmac_sha224_test.json", NC_HASH_SHA224, "HMACSHA224");
    run_wycheproof_hmac("hmac_sha256_test.json", NC_HASH_SHA256, "HMACSHA256");
    run_wycheproof_hmac("hmac_sha384_test.json", NC_HASH_SHA384, "HMACSHA384");
    run_wycheproof_hmac("hmac_sha512_test.json", NC_HASH_SHA512, "HMACSHA512");
    run_wycheproof_hmac("hmac_sha512_256_test.json", NC_HASH_SHA512_256, "HMACSHA512/256");
    run_wycheproof_hmac("hmac_sha3_224_test.json", NC_HASH_SHA3_224, "HMACSHA3-224");
    run_wycheproof_hmac("hmac_sha3_256_test.json", NC_HASH_SHA3_256, "HMACSHA3-256");
    run_wycheproof_hmac("hmac_sha3_384_test.json", NC_HASH_SHA3_384, "HMACSHA3-384");
    run_wycheproof_hmac("hmac_sha3_512_test.json", NC_HASH_SHA3_512, "HMACSHA3-512");
    run_wycheproof_hkdf("hkdf_sha256_test.json", NC_HASH_SHA256, "HKDF-SHA-256");
    run_wycheproof_hkdf("hkdf_sha384_test.json", NC_HASH_SHA384, "HKDF-SHA-384");
    run_wycheproof_hkdf("hkdf_sha512_test.json", NC_HASH_SHA512, "HKDF-SHA-512");
    run_hmac_props();
    run_hkdf_props();
    run_api();

    if (fails) { printf("nc_kdf: %d FAILURES\n", fails); return 1; }
    printf("nc_kdf: all tests passed\n");
    return 0;
}
