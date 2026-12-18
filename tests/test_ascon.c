/* libnewciphers - Ascon tests: round-trip/tamper + upstream LWC KAT files
 * (tests/kat/ascon, opened relative to the working directory set by ctest). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "nc_ascon.h"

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

static int kat_aead(void) {
    FILE *f = fopen("LWC_AEAD_KAT_128_128.txt", "r");
    int n = 0;
    uint8_t buf[MAXV], pt[MAXV];
    if (!f) { CHECK(0, "cannot open AEAD KAT"); return 0; }
    while (next_record(f, &rec)) {
        size_t kl, nl, pl, al, cl, outl = 0, ml = 0;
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
        n++;
    }
    fclose(f);
    return n;
}

/* kind: 0 = Hash256, 1 = XOF128, 2 = CXOF128 */
static int kat_hash(const char *fn, int kind) {
    FILE *f = fopen(fn, "r");
    int n = 0;
    uint8_t out[MAXV];
    if (!f) { CHECK(0, "cannot open %s", fn); return 0; }
    while (next_record(f, &rec)) {
        size_t ml, dl, zl = 0;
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
    CHECK(na == 1089 && nh == 257 && nx == 257 && nc == 1089, "unexpected KAT vector counts");
    if (g_fail) {
        printf("ascon: %d FAILURES\n", g_fail);
        return 1;
    }
    printf("ascon: all tests passed\n");
    return 0;
}
