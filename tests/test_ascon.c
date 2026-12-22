/* libnewciphers - Ascon tests: round-trip/tamper + upstream LWC KAT files + the Wycheproof
 * AEAD128 file and the NIST ACVP sample vector sets (tests/kat/ascon, opened relative to the
 * working directory set by ctest). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "nc_ascon.h"
#include "nc_test_records.h"

static int g_fail = 0;
#define CHECK(c, ...)                                   \
    do {                                                \
        if (!(c)) {                                     \
            fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__); \
            fprintf(stderr, __VA_ARGS__);               \
            fprintf(stderr, "\n");                      \
            g_fail++;                                   \
        }                                               \
    } while (0)

/* ---------------- KAT file parsing ---------------- */
#define MAXF 6
#define MAXV 4096
typedef struct {
    char name[MAXF][16];
    uint8_t val[MAXF][MAXV];
    size_t len[MAXF];
    int n;
} record_t;

static signed char ascon_hex_tab[256];
static void ascon_hex_tab_init(void) {
    static const char digits[] = "0123456789abcdef", udigits[] = "0123456789ABCDEF";
    size_t i;
    for (i = 0; i < sizeof ascon_hex_tab; i++) ascon_hex_tab[i] = -1;
    for (i = 0; i < 16; i++) {
        ascon_hex_tab[(unsigned char)digits[i]] = (signed char)i;
        ascon_hex_tab[(unsigned char)udigits[i]] = (signed char)i;
    }
}
/* table lookup: no arithmetic on file-derived characters */
static int ascon_hexval(int c) { return ascon_hex_tab[(unsigned char)c]; }

static const uint8_t *field(const record_t *r, const char *name, size_t *len) {
    int i;
    for (i = 0; i < r->n; i++)
        if (strcmp(r->name[i], name) == 0) {
            *len = r->len[i];
            return r->val[i];
        }
    return NULL;
}

/* Reads next record; returns 1 if a record was read, 0 at EOF. */
static int next_record(FILE *f, record_t *r) {
    static char line[2 * MAXV + 64];
    r->n = 0;
    while (fgets(line, sizeof line, f)) {
        char *eq, *p, *v;
        size_t l = strlen(line);
        while (l && (line[l - 1] == '\n' || line[l - 1] == '\r' || line[l - 1] == ' ')) line[--l] = 0;
        if (l == 0) {
            if (r->n) return 1;
            continue;
        }
        eq = strchr(line, '=');
        if (!eq || r->n >= MAXF) continue;
        p = line;
        {
            size_t k = 0;
            while (p < eq && *p != ' ' && k < 15) r->name[r->n][k++] = *p++;
            r->name[r->n][k] = 0;
        }
        v = eq + 1;
        while (*v == ' ') v++;
        r->len[r->n] = 0;
        if (strcmp(r->name[r->n], "Count") == 0) {
            r->len[r->n] = (size_t)atoi(v);
        } else {
            while (ascon_hexval(v[0]) >= 0 && ascon_hexval(v[1]) >= 0 && r->len[r->n] < MAXV) {
                r->val[r->n][r->len[r->n]++] = (uint8_t)(ascon_hexval(v[0]) << 4 | ascon_hexval(v[1]));
                v += 2;
            }
        }
        r->n++;
    }
    return r->n ? 1 : 0;
}

static record_t rec;

static void aead_options(int n, const uint8_t *k, const uint8_t *nn, const uint8_t *p, size_t pl,
                         const uint8_t *a, size_t al, const uint8_t *c, size_t cl);

static int kat_aead(void) {
    FILE *f = fopen("LWC_AEAD_KAT_128_128.txt", "r");
    int n = 0;
    uint8_t buf[MAXV], pt[MAXV];
    if (!f) { CHECK(0, "cannot open AEAD KAT"); return 0; }
    while (next_record(f, &rec)) {
        size_t kl = 0, nl = 0, pl = 0, al = 0, cl = 0, outl = 0, ml = 0;
        const uint8_t *k = field(&rec, "Key", &kl), *nn = field(&rec, "Nonce", &nl);
        const uint8_t *p = field(&rec, "PT", &pl), *a = field(&rec, "AD", &al), *c = field(&rec, "CT", &cl);
        if (!k || !nn || !p || !a || !c) continue;
        CHECK(nc_ascon_aead128_encrypt(buf, &outl, p, pl, a, al, nn, k) == 0, "aead enc rc");
        CHECK(outl == cl && memcmp(buf, c, cl) == 0, "AEAD KAT encrypt mismatch at vector %d", n + 1);
        CHECK(nc_ascon_aead128_decrypt(pt, &ml, c, cl, a, al, nn, k) == 0, "AEAD KAT decrypt rc at %d", n + 1);
        CHECK(ml == pl && memcmp(pt, p, pl) == 0, "AEAD KAT decrypt mismatch at %d", n + 1);
        memcpy(buf, c, cl);
        buf[(n * 7) % cl] ^= 0x01;
        CHECK(nc_ascon_aead128_decrypt(pt, &ml, buf, cl, a, al, nn, k) != 0, "AEAD tampered accepted at %d", n + 1);
        aead_options(n, k, nn, p, pl, a, al, c, cl);
        n++;
    }
    fclose(f);
    return n;
}

/* In-place operation and the SP 800-232 Sec. 4.2 options, on one KAT vector (c = expected
 * ciphertext || 16-byte tag of plain Ascon-AEAD128). */
static void aead_options(int n, const uint8_t *k, const uint8_t *nn, const uint8_t *p, size_t pl,
                         const uint8_t *a, size_t al, const uint8_t *c, size_t cl) {
    static uint8_t buf[MAXV + 16], pt[MAXV];
    uint8_t k32[32], mn[16];
    size_t outl = 0, ml = 0, taglen, i;

    /* in place: c == m */
    memcpy(buf, p, pl);
    CHECK(nc_ascon_aead128_encrypt(buf, &outl, buf, pl, a, al, nn, k) == 0 && outl == cl &&
          memcmp(buf, c, cl) == 0, "AEAD in-place encrypt mismatch at %d", n + 1);
    CHECK(nc_ascon_aead128_decrypt(buf, &ml, buf, cl, a, al, nn, k) == 0 && ml == pl &&
          memcmp(buf, p, pl) == 0, "AEAD in-place decrypt mismatch at %d", n + 1);

    /* _ex with klen 16 / taglen 16 is plain Ascon-AEAD128 (independent of the upstream code path) */
    memset(buf, 0xA5, sizeof buf);
    CHECK(nc_ascon_aead128_encrypt_ex(buf, &outl, p, pl, a, al, nn, k, 16, 16) == 0 && outl == cl &&
          memcmp(buf, c, cl) == 0, "AEAD _ex encrypt mismatch at %d", n + 1);
    CHECK(nc_ascon_aead128_decrypt_ex(pt, &ml, c, cl, a, al, nn, k, 16, 16) == 0 && ml == pl &&
          memcmp(pt, p, pl) == 0, "AEAD _ex decrypt mismatch at %d", n + 1);
    memcpy(buf, p, pl);
    CHECK(nc_ascon_aead128_encrypt_ex(buf, &outl, buf, pl, a, al, nn, k, 16, 16) == 0 &&
          memcmp(buf, c, cl) == 0, "AEAD _ex in-place encrypt mismatch at %d", n + 1);
    CHECK(nc_ascon_aead128_decrypt_ex(buf, &ml, buf, cl, a, al, nn, k, 16, 16) == 0 &&
          memcmp(buf, p, pl) == 0, "AEAD _ex in-place decrypt mismatch at %d", n + 1);

    /* truncation (Sec. 4.2.1): ciphertext unchanged, tag = leftmost taglen bytes */
    taglen = 4 + (size_t)(n % 13); /* 4 .. 16 */
    memset(buf, 0xA5, sizeof buf);
    CHECK(nc_ascon_aead128_encrypt_ex(buf, &outl, p, pl, a, al, nn, k, 16, taglen) == 0 &&
          outl == pl + taglen && memcmp(buf, c, pl + taglen) == 0 && buf[pl + taglen] == 0xA5,
          "AEAD truncated encrypt mismatch at %d", n + 1);
    CHECK(nc_ascon_aead128_decrypt_ex(pt, &ml, buf, pl + taglen, a, al, nn, k, 16, taglen) == 0 &&
          ml == pl && memcmp(pt, p, pl) == 0, "AEAD truncated decrypt mismatch at %d", n + 1);
    for (i = 0; i < taglen; i++) { /* every tag byte is checked */
        buf[pl + i] ^= 0x10;
        memset(pt, 0x5A, pl + 1);
        CHECK(nc_ascon_aead128_decrypt_ex(pt, &ml, buf, pl + taglen, a, al, nn, k, 16, taglen) != 0 && ml == 0,
              "AEAD truncated: bad tag byte %u accepted at %d", (unsigned)i, n + 1);
        buf[pl + i] ^= 0x10;
    }
    {
        size_t z = 0;
        for (i = 0; i < pl; i++) z |= pt[i];
        CHECK(z == 0 && pt[pl] == 0x5A, "AEAD truncated: plaintext not wiped at %d", n + 1);
    }

    /* nonce masking (Sec. 4.2.2): E(K1 || K2, N) = Ascon-AEAD128.enc(K1, N xor K2) */
    memcpy(k32, k, 16);
    for (i = 0; i < 16; i++) { k32[16 + i] = (uint8_t)(0xC3 + 7 * i + n); mn[i] = (uint8_t)(nn[i] ^ k32[16 + i]); }
    CHECK(nc_ascon_aead128_encrypt_ex(buf, &outl, p, pl, a, al, mn, k32, 32, 16) == 0 && outl == cl &&
          memcmp(buf, c, cl) == 0, "AEAD nonce-masked encrypt mismatch at %d", n + 1);
    CHECK(nc_ascon_aead128_decrypt_ex(pt, &ml, c, cl, a, al, mn, k32, 32, 16) == 0 && ml == pl &&
          memcmp(pt, p, pl) == 0, "AEAD nonce-masked decrypt mismatch at %d", n + 1);
    k32[16 + (n % 16)] ^= 1;
    CHECK(nc_ascon_aead128_decrypt_ex(pt, &ml, c, cl, a, al, mn, k32, 32, 16) != 0,
          "AEAD nonce-masked: wrong K2 accepted at %d", n + 1);
}

/* Incremental API against one KAT vector: several chunkings of the input and of the output. */
static void incremental(const char *fn, int kind, int n, const uint8_t *m, size_t ml,
                        const uint8_t *z, size_t zl, const uint8_t *d, size_t dl) {
    static const size_t steps[] = {1, 3, 7, 8, 9, 16, 61, 4096};
    uint8_t out[MAXV];
    nc_ascon_hash_ctx ctx, copy;
    size_t si;
    for (si = 0; si < sizeof steps / sizeof steps[0]; si++) {
        size_t st = steps[(si + (size_t)n) % (sizeof steps / sizeof steps[0])], off, o;
        int rc = 0;
        if (si >= 2 && ml > 64 && (n % 16)) break; /* long inputs: two chunkings each, all of them every 16th */
        memset(out, 0xEE, dl + 1);
        if (kind == 0) rc |= nc_ascon_hash256_init(&ctx);
        else if (kind == 1) rc |= nc_ascon_xof128_init(&ctx);
        else rc |= nc_ascon_cxof128_init(&ctx, z, zl);
        for (off = 0; off < ml; off += st) {
            size_t l = ml - off < st ? ml - off : st;
            if (kind == 0) rc |= nc_ascon_hash256_update(&ctx, m + off, l);
            else if (kind == 1) rc |= nc_ascon_xof128_absorb(&ctx, m + off, l);
            else rc |= nc_ascon_cxof128_absorb(&ctx, m + off, l);
        }
        if (kind == 0) {
            copy = ctx;
            rc |= nc_ascon_hash256_final(&ctx, out);
            CHECK(nc_ascon_hash256_update(&ctx, m, 0) != 0 && nc_ascon_hash256_final(&ctx, out + 64) != 0,
                  "hash256 context usable after final");
            CHECK(nc_ascon_hash256_final(&copy, out + 64) == 0 && memcmp(out, out + 64, 32) == 0,
                  "hash256 copied context differs");
        } else {
            for (o = 0; o < dl; o += st) { /* output in pieces of the same step */
                size_t l = dl - o < st ? dl - o : st;
                if (kind == 1) rc |= nc_ascon_xof128_squeeze(&ctx, out + o, l);
                else rc |= nc_ascon_cxof128_squeeze(&ctx, out + o, l);
            }
            CHECK((kind == 1 ? nc_ascon_xof128_absorb(&ctx, m, 1) : nc_ascon_cxof128_absorb(&ctx, m, 1)) != 0,
                  "absorb after squeeze accepted");
            nc_ascon_hash_clear(&ctx);
        }
        CHECK(rc == 0 && memcmp(out, d, dl) == 0 && out[dl] == 0xEE,
              "%s incremental (step %u) mismatch at vector %d", fn, (unsigned)st, n + 1);
    }
}

/* kind: 0 = Hash256, 1 = XOF128, 2 = CXOF128 */
static int kat_hash(const char *fn, int kind) {
    FILE *f = fopen(fn, "r");
    int n = 0;
    uint8_t out[MAXV];
    if (!f) { CHECK(0, "cannot open %s", fn); return 0; }
    while (next_record(f, &rec)) {
        size_t ml = 0, dl = 0, zl = 0;
        const uint8_t *m = field(&rec, "Msg", &ml), *d = field(&rec, "MD", &dl);
        const uint8_t *z = field(&rec, "Z", &zl);
        if (!m || !d) continue;
        if (kind == 0) {
            CHECK(dl == NC_ASCON_HASH256_BYTES, "hash len");
            CHECK(nc_ascon_hash256(out, m, ml) == 0, "hash rc");
        } else if (kind == 1) {
            CHECK(nc_ascon_xof128(out, dl, m, ml) == 0, "xof rc");
        } else {
            CHECK(z != NULL, "Z missing");
            CHECK(nc_ascon_cxof128(out, dl, m, ml, z, zl) == 0, "cxof rc");
        }
        CHECK(memcmp(out, d, dl) == 0, "%s mismatch at vector %d", fn, n + 1);
        incremental(fn, kind, n, m, ml, z, zl, d, dl);
        if (kind != 0) { /* shorter output must be a prefix */
            size_t sl = (size_t)(n % 63) + 1;
            nc_memzero(out, sizeof out);   /* reset before the prefix check */
            if (kind == 1) nc_ascon_xof128(out, sl, m, ml);
            else nc_ascon_cxof128(out, sl, m, ml, z, zl);
            CHECK(memcmp(out, d, sl) == 0 && out[sl] == 0, "%s prefix mismatch at %d", fn, n + 1);
        }
        n++;
    }
    fclose(f);
    return n;
}

/* ---------------- round trip ---------------- */
static void roundtrip(void) {
    int it;
    uint8_t k[16], nn[16], m[300], ad[64], c[300 + 16], d[300];
    for (it = 0; it < 200; it++) {
        size_t mlen = (size_t)(it * 37 % 300), adlen = (size_t)(it * 11 % 64), clen = 0, dlen = 0;
        CHECK(nc_randombytes(k, 16) == 0 && nc_randombytes(nn, 16) == 0, "rng");
        nc_randombytes(m, mlen);
        nc_randombytes(ad, adlen);
        CHECK(nc_ascon_aead128_encrypt(c, &clen, m, mlen, ad, adlen, nn, k) == 0, "enc");
        CHECK(clen == mlen + 16, "clen");
        CHECK(nc_ascon_aead128_decrypt(d, &dlen, c, clen, ad, adlen, nn, k) == 0, "dec");
        CHECK(dlen == mlen && memcmp(d, m, mlen) == 0, "rt mismatch");
        /* tamper ciphertext/tag, AD, nonce, key */
        c[it % clen] ^= 0x80;
        CHECK(nc_ascon_aead128_decrypt(d, &dlen, c, clen, ad, adlen, nn, k) != 0, "tampered ct accepted");
        c[it % clen] ^= 0x80;
        if (adlen) {
            ad[0] ^= 1;
            CHECK(nc_ascon_aead128_decrypt(d, &dlen, c, clen, ad, adlen, nn, k) != 0, "tampered ad accepted");
            ad[0] ^= 1;
        }
        nn[15] ^= 1;
        CHECK(nc_ascon_aead128_decrypt(d, &dlen, c, clen, ad, adlen, nn, k) != 0, "wrong nonce accepted");
        nn[15] ^= 1;
        k[0] ^= 1;
        CHECK(nc_ascon_aead128_decrypt(d, &dlen, c, clen, ad, adlen, nn, k) != 0, "wrong key accepted");
    }
    {
        uint8_t cs[300] = {0}, out[32];
        CHECK(nc_ascon_cxof128(out, 32, cs, 1, cs, 256) == 0, "cxof cs=256 must be accepted");
        CHECK(nc_ascon_cxof128(out, 32, cs, 1, cs, 257) != 0, "cxof cs>256 must be rejected");
        CHECK(nc_ascon_aead128_decrypt(d, NULL, c, 15, NULL, 0, nn, k) != 0, "short ct must fail");
    }
    { /* option arguments and incremental-API misuse */
        uint8_t k32[32] = {1}, out[64], out2[64];
        size_t l = 0;
        nc_ascon_hash_ctx ctx, zero;
        CHECK(nc_ascon_aead128_encrypt_ex(c, &l, m, 5, NULL, 0, nn, k32, 16, 3) != 0, "taglen 3 accepted");
        CHECK(nc_ascon_aead128_encrypt_ex(c, &l, m, 5, NULL, 0, nn, k32, 16, 17) != 0, "taglen 17 accepted");
        CHECK(nc_ascon_aead128_encrypt_ex(c, &l, m, 5, NULL, 0, nn, k32, 24, 16) != 0, "klen 24 accepted");
        CHECK(nc_ascon_aead128_encrypt_ex(c, &l, m, 5, NULL, 0, nn, k32, 0, 16) != 0, "klen 0 accepted");
        CHECK(nc_ascon_aead128_decrypt_ex(d, &l, c, 9, NULL, 0, nn, k32, 16, 3) != 0, "dec taglen 3 accepted");
        CHECK(nc_ascon_aead128_decrypt_ex(d, &l, c, 7, NULL, 0, nn, k32, 16, 8) != 0, "ct shorter than tag accepted");
        CHECK(nc_ascon_aead128_encrypt_ex(c, &l, NULL, 0, NULL, 0, nn, k32, 32, 4) == 0 && l == 4, "empty message, 4-byte tag");
        CHECK(nc_ascon_aead128_decrypt_ex(NULL, &l, c, 4, NULL, 0, nn, k32, 32, 4) == 0 && l == 0, "empty message decrypt");

        memset(&zero, 0, sizeof zero);
        CHECK(nc_ascon_hash256_update(&zero, m, 1) != 0 && nc_ascon_hash256_final(&zero, out) != 0 &&
              nc_ascon_xof128_squeeze(&zero, out, 1) != 0, "all-zero context accepted");
        CHECK(nc_ascon_xof128_init(&ctx) == 0 && nc_ascon_hash256_update(&ctx, m, 1) != 0 &&
              nc_ascon_cxof128_absorb(&ctx, m, 1) != 0 && nc_ascon_hash256_final(&ctx, out) != 0,
              "context of another function accepted");
        CHECK(nc_ascon_cxof128_init(&ctx, m, 257) != 0 && nc_ascon_cxof128_absorb(&ctx, m, 1) != 0,
              "cxof init with cs > 256 must fail and leave the context unusable");
        CHECK(nc_ascon_cxof128_init(&ctx, m, 256) == 0 && nc_ascon_cxof128_squeeze(&ctx, out, 32) == 0 &&
              nc_ascon_cxof128(out2, 32, NULL, 0, m, 256) == 0 && memcmp(out, out2, 32) == 0,
              "cxof init with cs = 256, empty message");
        /* empty input, zero-length calls, squeeze(0) switches to squeezing */
        CHECK(nc_ascon_xof128_init(&ctx) == 0 && nc_ascon_xof128_absorb(&ctx, NULL, 0) == 0 &&
              nc_ascon_xof128_squeeze(&ctx, NULL, 0) == 0 && nc_ascon_xof128_absorb(&ctx, m, 1) != 0 &&
              nc_ascon_xof128_squeeze(&ctx, out, 64) == 0 && nc_ascon_xof128(out2, 64, NULL, 0) == 0 &&
              memcmp(out, out2, 64) == 0, "xof empty input / zero-length calls");
        CHECK(nc_ascon_hash256_init(&ctx) == 0 && nc_ascon_hash256_final(&ctx, out) == 0 &&
              nc_ascon_hash256(out2, NULL, 0) == 0 && memcmp(out, out2, 32) == 0, "hash256 empty input");
        { /* final wipes the context */
            const uint8_t *b = (const uint8_t *)&ctx;
            size_t i, acc = 0;
            for (i = 0; i < sizeof ctx; i++) acc |= b[i];
            CHECK(acc == 0, "hash256_final did not wipe the context");
        }
    }
}

/* ---------------- external conformance suites ----------------
 * wycheproof_ascon_sp800_232_aead128_test.txt: Project Wycheproof, 252 tests, all run
 *   (valid: encrypt gives ct || tag and decrypt gives msg; invalid: decrypt must fail).
 * acvp_ascon_{aead128,hash256,xof128,cxof128}.txt: NIST ACVP sample vector sets. Every test
 *   whose bit lengths are all multiples of 8 runs: AEAD128 through the _ex functions (the
 *   nonce-masking groups with the 32-byte key K || secondKey, the tag truncated to tagLen),
 *   Hash256, XOF128 and CXOF128 one-shot. The others are counted as not applicable: ACVP gives
 *   their lengths in bits, and this interface takes byte strings. run + not applicable must
 *   equal the number of tests of the file. Both files: tests/kat/ascon/README.md. */
static uint8_t *ext_hex(nc_rec *r, const char *k, size_t *n)
{
    uint8_t *b = nc_rec_hex(nc_rec_get(&r->test, k), n);
    if (!b) nc_rec_fail(r, "missing or bad hex field");
    return b;
}

static int ext_eq(const uint8_t *a, size_t an, const uint8_t *b, size_t bn)
{
    return an == bn && (an == 0 || memcmp(a, b, an) == 0);
}

static long wycheproof_aead(void)
{
    nc_rec r;
    long run = 0;
    if (nc_rec_open(&r, "wycheproof_ascon_sp800_232_aead128_test.txt") != 0) {
        CHECK(0, "cannot open the Wycheproof Ascon file");
        return 0;
    }
    while (nc_rec_next(&r) == 1) {
        size_t kn, nn, an, mn, cn, tn, outn = 0;
        uint8_t *k = ext_hex(&r, "key", &kn), *iv = ext_hex(&r, "iv", &nn), *aad = ext_hex(&r, "aad", &an),
                *msg = ext_hex(&r, "msg", &mn), *ct = ext_hex(&r, "ct", &cn), *tag = ext_hex(&r, "tag", &tn);
        const char *res = nc_rec_get(&r.test, "result");
        long tc = nc_rec_num(&r.test, "tcId");
        uint8_t *c = NULL, *m = NULL;
        if (k && iv && aad && msg && ct && tag && res) {
            int valid = strcmp(res, "valid") == 0;
            CHECK(valid || strcmp(res, "invalid") == 0, "Wycheproof Ascon tcId %ld: result %s", tc, res);
            CHECK(kn == NC_ASCON_AEAD128_KEYBYTES && nn == NC_ASCON_AEAD128_NONCEBYTES && tn == NC_ASCON_AEAD128_TAGBYTES,
                  "Wycheproof Ascon tcId %ld: sizes", tc);
            c = (uint8_t *)malloc(cn + tn + mn + NC_ASCON_AEAD128_TAGBYTES + 1);
            m = (uint8_t *)malloc(cn + mn + 1);
            if (c && m && kn == 16 && nn == 16 && tn == 16) {
                int rd;
                memcpy(c, ct, cn);
                memcpy(c + cn, tag, tn);
                rd = nc_ascon_aead128_decrypt(m, &outn, c, cn + tn, aad, an, iv, k);
                if (valid) {
                    size_t en = 0;
                    CHECK(rd == 0 && ext_eq(m, outn, msg, mn), "Wycheproof Ascon tcId %ld: decrypt", tc);
                    CHECK(nc_ascon_aead128_encrypt(c, &en, msg, mn, aad, an, iv, k) == 0 && en == cn + tn &&
                          memcmp(c, ct, cn) == 0 && memcmp(c + cn, tag, tn) == 0,
                          "Wycheproof Ascon tcId %ld: encrypt", tc);
                } else {
                    CHECK(rd != 0, "Wycheproof Ascon tcId %ld: invalid ciphertext accepted", tc);
                }
                run++;
            }
        }
        free(k); free(iv); free(aad); free(msg); free(ct); free(tag); free(c); free(m);
    }
    CHECK(!r.error && run == 252 && r.tests == 252, "Wycheproof Ascon: %ld of 252 tests run", run);
    CHECK(nc_rec_num(&r.file, "numberOfTests") == 252, "Wycheproof Ascon: numberOfTests");
    nc_rec_close(&r);
    printf("Wycheproof ascon_sp800_232_aead128_test: %ld tests run, 0 not applicable\n", run);
    return run;
}

/* kind: 0 AEAD128, 1 Hash256, 2 XOF128, 3 CXOF128 */
static void acvp_file(const char *name, int kind, long expected)
{
    nc_rec r;
    long run = 0, na = 0;
    if (nc_rec_open(&r, name) != 0) {
        CHECK(0, "cannot open %s", name);
        return;
    }
    while (nc_rec_next(&r) == 1) {
        long tc = nc_rec_num(&r.test, "tcId");
        if (nc_rec_get(&r.test, "bits")) {
            /* lengths in bits that are not whole bytes: not applicable to a byte interface */
            CHECK(strcmp(nc_rec_get(&r.test, "bits"), "not byte-aligned") == 0, "%s tcId %ld: bits", name, tc);
            na++;
            continue;
        }
        if (kind == 0) {
            const char *dir = nc_rec_get(&r.group, "direction"), *nm = nc_rec_get(&r.group, "supportsNonceMasking");
            const char *passed = nc_rec_get(&r.test, "testPassed");
            long taglen = nc_rec_num(&r.test, "tagLen");
            size_t kn, k2n = 0, nn, an, pn, cn, tn, outn = 0;
            uint8_t *k = ext_hex(&r, "key", &kn), *nonce = ext_hex(&r, "nonce", &nn), *ad = ext_hex(&r, "ad", &an),
                    *pt = ext_hex(&r, "pt", &pn), *ct = ext_hex(&r, "ct", &cn), *tag = ext_hex(&r, "tag", &tn);
            uint8_t *k2 = NULL, key[NC_ASCON_AEAD128_NM_KEYBYTES], *c = NULL, *m = NULL;
            int masked = nm && strcmp(nm, "true") == 0, decrypt = dir && strcmp(dir, "decrypt") == 0;
            if (masked) k2 = ext_hex(&r, "secondKey", &k2n);
            if (k && nonce && ad && pt && ct && tag && (!masked || k2) && dir && nm && taglen > 0) {
                size_t klen = masked ? 32 : 16;
                CHECK(kn == 16 && (!masked || k2n == 16) && nn == 16 && cn == pn && tn * 8 == (size_t)taglen,
                      "%s tcId %ld: sizes", name, tc);
                memcpy(key, k, 16);
                if (masked) memcpy(key + 16, k2, 16);
                c = (uint8_t *)malloc(cn + tn + 1);
                m = (uint8_t *)malloc(cn + tn + 1);
                if (c && m && kn == 16 && (!masked || k2n == 16) && nn == 16 && cn == pn) {
                    memcpy(c, ct, cn);
                    memcpy(c + cn, tag, tn);
                    if (!decrypt || (passed && strcmp(passed, "true") == 0)) {
                        size_t en = 0;
                        uint8_t *e = (uint8_t *)malloc(pn + tn + 1);
                        CHECK(e && nc_ascon_aead128_encrypt_ex(e, &en, pt, pn, ad, an, nonce, key, klen, tn) == 0 &&
                              ext_eq(e, en, c, cn + tn), "%s tcId %ld: encrypt", name, tc);
                        CHECK(nc_ascon_aead128_decrypt_ex(m, &outn, c, cn + tn, ad, an, nonce, key, klen, tn) == 0 &&
                              ext_eq(m, outn, pt, pn), "%s tcId %ld: decrypt", name, tc);
                        free(e);
                    } else {
                        CHECK(passed && strcmp(passed, "false") == 0, "%s tcId %ld: testPassed", name, tc);
                        CHECK(nc_ascon_aead128_decrypt_ex(m, &outn, c, cn + tn, ad, an, nonce, key, klen, tn) != 0,
                              "%s tcId %ld: invalid ciphertext accepted", name, tc);
                    }
                    run++;
                }
            }
            free(k); free(k2); free(nonce); free(ad); free(pt); free(ct); free(tag); free(c); free(m);
        } else {
            size_t mn, dn, csn = 0;
            uint8_t *msg = ext_hex(&r, "msg", &mn), *md = ext_hex(&r, "md", &dn), *cs = NULL, *out;
            long len = nc_rec_num(&r.test, "len"), outlen = kind == 1 ? 256 : nc_rec_num(&r.test, "outLen");
            if (kind == 3) cs = ext_hex(&r, "cs", &csn);
            out = (uint8_t *)malloc(dn + 1);
            if (msg && md && out && (kind != 3 || cs)) {
                int rc;
                CHECK(len >= 0 && (size_t)len == 8 * mn && outlen >= 0 && (size_t)outlen == 8 * dn,
                      "%s tcId %ld: lengths", name, tc);
                if (kind == 3)
                    CHECK(nc_rec_num(&r.test, "csLen") == (long)(8 * csn), "%s tcId %ld: csLen", name, tc);
                if (kind == 1) rc = dn == NC_ASCON_HASH256_BYTES ? nc_ascon_hash256(out, msg, mn) : -1;
                else if (kind == 2) rc = nc_ascon_xof128(out, dn, msg, mn);
                else rc = nc_ascon_cxof128(out, dn, msg, mn, cs, csn);
                CHECK(rc == 0 && memcmp(out, md, dn) == 0, "%s tcId %ld: digest", name, tc);
                run++;
            }
            free(msg); free(md); free(cs); free(out);
        }
    }
    CHECK(!r.error && run + na == expected && r.tests == expected, "%s: %ld run + %ld not applicable of %ld", name, run, na,
          expected);
    CHECK(nc_rec_num(&r.file, "numberOfTests") == expected, "%s: numberOfTests", name);
    nc_rec_close(&r);
    printf("ACVP %s: %ld tests run, %ld not applicable (bit lengths that are not whole bytes)\n", name, run, na);
}

static void external_suites(void)
{
    wycheproof_aead();
    acvp_file("acvp_ascon_aead128.txt", 0, 240);
    acvp_file("acvp_ascon_hash256.txt", 1, 60);
    acvp_file("acvp_ascon_xof128.txt", 2, 60);
    acvp_file("acvp_ascon_cxof128.txt", 3, 60);
}

int main(void) {
    ascon_hex_tab_init();
    int na, nh, nx, nc;
    roundtrip();
    na = kat_aead();
    nh = kat_hash("LWC_HASH_KAT_128_256.txt", 0);
    nx = kat_hash("LWC_XOF_KAT_128_512.txt", 1);
    nc = kat_hash("LWC_CXOF_KAT_128_512.txt", 2);
    printf("Ascon KAT vectors: AEAD128=%d Hash256=%d XOF128=%d CXOF128=%d\n", na, nh, nx, nc);
    CHECK(na == 1089 && nh == 1025 && nx == 1025 && nc == 1089, "unexpected KAT vector counts");
    external_suites();
    if (g_fail) {
        printf("ascon: %d FAILURES\n", g_fail);
        return 1;
    }
    printf("ascon: all tests passed\n");
    return 0;
}
