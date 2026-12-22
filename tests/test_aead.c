/* libnewciphers - nc_aead tests.  Vector files: tests/kat/aead/ (sources in its README.md).
 *  1. AES-GCM: NIST CAVP gcmEncryptExtIV / gcmDecrypt (128/192/256, trimmed), the 18 test cases of
 *     the McGrew-Viega GCM specification, Wycheproof aes_gcm_test (valid and invalid cases)
 *  2. ChaCha20-Poly1305: RFC 8439 section 2 and appendix A (block, stream, Poly1305, key
 *     generation, AEAD), Wycheproof chacha20_poly1305_test
 *  3. AES key wrap: RFC 3394 section 4, RFC 5649 section 6, NIST CAVP KW/KWP AE and AD,
 *     Wycheproof aes_wrap_test / aes_kwp_test
 *  4. Round trips over many lengths, in place, combined form, every tag length
 *  5. Tampering: every byte of tag, ciphertext, AAD and nonce -> rejected, output zeroed
 *  6. Parameter checks (NULL, lengths, limits); nonce generators; RNG failure
 *  7. The AES and GHASH implementations themselves: FIPS 197 examples, a Monte-Carlo cross-check
 *     of the bitsliced and the hardware AES against the independent Rijndael core of
 *     src/rijndael256, and the GHASH implementations against each other
 *  8. A differential test of the hardware AES-GCM (eight-block GCTR, aggregated GHASH) against
 *     the portable code on random inputs, lengths, IV lengths and buffer offsets
 *  9. The CPU feature mask of nc_common (src/common/nc_cpu.h): with the AES instructions
 *     masked the automatic selection is the portable code and the hardware backend is refused;
 *     AES-GCM and AES key wrap give the same bytes with and without the mask
 * Everything that involves AES runs once per available backend (portable, hardware), selected
 * through the private header nc_aead_internal.h.
 * `test_aead bench` measures the speed of every backend instead; `test_aead speed` (ctest
 * aead_speed) only compares the hardware backend with its previous version, briefly, for the logs.
 * `test_aead cpu-env` puts NC_CPU_DISABLE=aes into the environment of the process before the
 * first call into the library and runs everything: the whole suite on the automatic selection
 * of a process in which a user switched the AES instructions off. */
#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE 1        /* setenv() */
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "nc_aead.h"
#include "nc_aead_internal.h"   /* private: backend selector, raw AES and GHASH */
#include "nc_cpu.h"             /* private (nc_common): CPU features and their test mask */
#if defined(_WIN32)
#include <windows.h>
#endif
#include "rijndael_ct_impl.h"    /* the independent (slow) Rijndael core, as reference for AES */

static int fails = 0;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL: " __VA_ARGS__); printf("\n"); } } while (0)

/* ------------------------------------------------------------ record reader
 * "name = value" lines, records separated by blank lines; '#' and '[' lines are skipped; a line
 * without '=' (CAVP "FAIL") is a field with that name and an empty value. */
#define REC_MAXF 12
#define REC_VMAX 4200
typedef struct {
    int n;
    char name[REC_MAXF][24];
    char val[REC_MAXF][REC_VMAX];
} record;

static record rec;
static char line[REC_VMAX + 64];

static int rec_read(FILE *fp, record *r)
{
    r->n = 0;
    while (fgets(line, sizeof line, fp)) {
        size_t n = strlen(line);
        char *eq, *name = line, *val;
        while (n && (line[n - 1] == '\n' || line[n - 1] == '\r' || line[n - 1] == ' ')) line[--n] = 0;
        if (n == 0) {
            if (r->n) return 1;
            continue;
        }
        if (line[0] == '#' || line[0] == '[') continue;
        if (r->n == REC_MAXF) { CHECK(0, "record has too many fields"); return 0; }
        eq = strchr(line, '=');
        if (eq) {
            char *e = eq;
            val = eq + 1;
            while (e > line && e[-1] == ' ') e--;
            *e = 0;
            while (*val == ' ') val++;
        } else {
            val = line + n;
        }
        if (strlen(name) >= sizeof r->name[0] || strlen(val) >= REC_VMAX) { CHECK(0, "field too long"); return 0; }
        strcpy(r->name[r->n], name);
        strcpy(r->val[r->n], val);
        r->n++;
    }
    return r->n > 0;
}

static const char *rec_get(const record *r, const char *name)
{
    int i;
    for (i = 0; i < r->n; i++)
        if (!strcmp(r->name[i], name)) return r->val[i];
    return NULL;
}

#define HEX_BAD ((size_t)-1)
static int hexval(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* field as bytes; HEX_BAD if the field is missing, malformed or longer than cap */
static size_t rec_hex(const record *r, const char *name, uint8_t *out, size_t cap)
{
    const char *hex = rec_get(r, name);
    size_t len, i;
    if (hex == NULL) return HEX_BAD;
    len = strlen(hex);
    if (len % 2 != 0 || len / 2 > cap) return HEX_BAD;
    for (i = 0; i < len / 2; i++) {
        int hi = hexval(hex[2 * i]), lo = hexval(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return HEX_BAD;
        out[i] = (uint8_t)(hi << 4 | lo);
    }
    return len / 2;
}

static int all_zero(const uint8_t *p, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++)
        if (p[i]) return 0;
    return 1;
}

#define BUF 2100
static uint8_t key[64], iv[BUF], aad[BUF], pt[BUF], ct[BUF], tag[64], out[BUF + 16], otag[64], out2[BUF + 16];

/* ------------------------------------------------------------ AES-GCM vectors */
/* one known-answer encryption: Key, IV, PT, AAD -> CT, Tag (tag length = length of Tag) */
static int gcm_check_encrypt(const record *r, const char *kpt, const char *kct)
{
    size_t kl = rec_hex(r, "Key", key, sizeof key), il = rec_hex(r, "IV", iv, BUF);
    size_t al = rec_hex(r, "AAD", aad, BUF), pl = rec_hex(r, kpt, pt, BUF);
    size_t cl = rec_hex(r, kct, ct, BUF), tl = rec_hex(r, "Tag", tag, sizeof tag);
    if (kl == HEX_BAD || il == HEX_BAD || al == HEX_BAD || pl == HEX_BAD || cl != pl || tl == HEX_BAD || tl > 16)
        return 0;
    if (nc_aead_aes_gcm_encrypt_iv(key, kl, iv, il, aad, al, pt, pl, out, otag, tl)) return 0;
    if (memcmp(out, ct, pl) || memcmp(otag, tag, tl)) return 0;
    if (nc_aead_aes_gcm_decrypt_iv(key, kl, iv, il, aad, al, ct, cl, out, tag, tl)) return 0;
    if (memcmp(out, pt, pl)) return 0;
    if (il == 12) {                           /* the 96-bit entry points and the combined form */
        if (nc_aead_aes_gcm_encrypt(key, kl, iv, aad, al, pt, pl, out, otag, tl)) return 0;
        if (memcmp(out, ct, pl) || memcmp(otag, tag, tl)) return 0;
        if (nc_aead_aes_gcm_decrypt(key, kl, iv, aad, al, ct, cl, out, tag, tl) || memcmp(out, pt, pl)) return 0;
        if (tl == 16) {
            if (nc_aead_aes_gcm_seal(key, kl, iv, aad, al, pt, pl, out)) return 0;
            if (memcmp(out, ct, pl) || memcmp(out + pl, tag, 16)) return 0;
            if (nc_aead_aes_gcm_open(key, kl, iv, aad, al, out, pl + 16, out2) || memcmp(out2, pt, pl)) return 0;
        }
    }
    return 1;
}

static void run_gcm_encrypt_file(const char *name, int expect)
{
    FILE *fp = fopen(name, "r");
    int n = 0, bad = 0;
    if (!fp) { CHECK(0, "cannot open %s", name); return; }
    while (rec_read(fp, &rec)) {
        if (!gcm_check_encrypt(&rec, "PT", "CT")) bad++;
        n++;
    }
    fclose(fp);
    CHECK(n == expect && bad == 0, "%s: %d vectors (expected %d), %d wrong", name, n, expect, bad);
    printf("aes-gcm %-26s %4d vectors, %d wrong\n", name, n, bad);
}

static void run_gcm_decrypt_file(const char *name, int expect)
{
    FILE *fp = fopen(name, "r");
    int n = 0, bad = 0, nfail = 0;
    if (!fp) { CHECK(0, "cannot open %s", name); return; }
    while (rec_read(fp, &rec)) {
        size_t kl = rec_hex(&rec, "Key", key, sizeof key), il = rec_hex(&rec, "IV", iv, BUF);
        size_t al = rec_hex(&rec, "AAD", aad, BUF), cl = rec_hex(&rec, "CT", ct, BUF);
        size_t tl = rec_hex(&rec, "Tag", tag, sizeof tag);
        int must_fail = rec_get(&rec, "FAIL") != NULL, rc;
        n++;
        if (kl == HEX_BAD || il == HEX_BAD || al == HEX_BAD || cl == HEX_BAD || tl == HEX_BAD || tl > 16) { bad++; continue; }
        memset(out, 0xA5, cl + 1);
        rc = nc_aead_aes_gcm_decrypt_iv(key, kl, iv, il, aad, al, ct, cl, out, tag, tl);
        if (must_fail) {
            nfail++;
            if (rc == 0 || !all_zero(out, cl) || out[cl] != 0xA5) bad++;
        } else {
            size_t pl = rec_hex(&rec, "PT", pt, BUF);
            if (rc != 0 || pl != cl || memcmp(out, pt, cl)) bad++;
        }
    }
    fclose(fp);
    CHECK(n == expect && bad == 0 && nfail > 0, "%s: %d vectors (expected %d), %d wrong", name, n, expect, bad);
    printf("aes-gcm %-26s %4d vectors (%d must fail), %d wrong\n", name, n, nfail, bad);
}

static void run_gcm_spec(void)
{
    FILE *fp = fopen("gcm_spec_testcases.txt", "r");
    int n = 0, bad = 0;
    if (!fp) { CHECK(0, "cannot open gcm_spec_testcases.txt"); return; }
    while (rec_read(fp, &rec)) {
        if (!gcm_check_encrypt(&rec, "PT", "CT")) { bad++; printf("  test case %s wrong\n", rec_get(&rec, "Count")); }
        n++;
    }
    fclose(fp);
    CHECK(n == 18 && bad == 0, "GCM specification test cases: %d read, %d wrong", n, bad);
    printf("aes-gcm McGrew-Viega test cases     %4d vectors, %d wrong\n", n, bad);
}

/* Wycheproof AEAD files.  chacha = 0: AES-GCM, 1: ChaCha20-Poly1305 */
static void run_wycheproof_aead(const char *name, int chacha, int expect)
{
    FILE *fp = fopen(name, "r");
    int n = 0, bad = 0, nvalid = 0, ninvalid = 0, niface = 0;
    if (!fp) { CHECK(0, "cannot open %s", name); return; }
    while (rec_read(fp, &rec)) {
        size_t kl = rec_hex(&rec, "key", key, sizeof key), il = rec_hex(&rec, "iv", iv, BUF);
        size_t al = rec_hex(&rec, "aad", aad, BUF), pl = rec_hex(&rec, "msg", pt, BUF);
        size_t cl = rec_hex(&rec, "ct", ct, BUF), tl = rec_hex(&rec, "tag", tag, sizeof tag);
        const char *res = rec_get(&rec, "result");
        int valid, rc, erc;
        n++;
        if (kl == HEX_BAD || il == HEX_BAD || al == HEX_BAD || pl == HEX_BAD || cl == HEX_BAD || tl == HEX_BAD || !res) {
            bad++; printf("  %s tcId %s: unreadable\n", name, rec_get(&rec, "tcId")); continue;
        }
        valid = !strcmp(res, "valid");
        if (!valid && strcmp(res, "invalid")) { bad++; continue; }      /* no "acceptable" cases in these files */
        if (chacha && (il != 12 || kl != 32)) {
            /* the interface takes exactly 12 nonce bytes: such a vector cannot be submitted at all */
            if (valid) bad++;
            niface++; ninvalid++;
            continue;
        }
        if (tl != 16) { bad++; continue; }      /* every other test of these files has a 128-bit tag */
        memset(out, 0xA5, cl + 1);
        if (chacha) {
            rc = nc_aead_chacha20_poly1305_decrypt(key, iv, aad, al, ct, cl, out, tag);
            erc = nc_aead_chacha20_poly1305_encrypt(key, iv, aad, al, pt, pl, out2, otag);
        } else {
            rc = nc_aead_aes_gcm_decrypt_iv(key, kl, iv, il, aad, al, ct, cl, out, tag, tl);
            erc = nc_aead_aes_gcm_encrypt_iv(key, kl, iv, il, aad, al, pt, pl, out2, otag, tl);
        }
        if (valid) {
            nvalid++;
            if (rc != 0 || pl != cl || memcmp(out, pt, pl) || erc != 0 || memcmp(out2, ct, cl) || memcmp(otag, tag, 16)) {
                bad++; printf("  %s tcId %s: valid vector not reproduced\n", name, rec_get(&rec, "tcId"));
            }
        } else {
            ninvalid++;
            if (rc == 0 || !all_zero(out, cl) || out[cl] != 0xA5) {
                bad++; printf("  %s tcId %s: invalid vector accepted\n", name, rec_get(&rec, "tcId"));
            }
            /* an invalid vector must not be what encryption produces either */
            if (erc == 0 && pl == cl && !memcmp(out2, ct, cl) && !memcmp(otag, tag, 16)) bad++;
        }
    }
    fclose(fp);
    CHECK(n == expect && bad == 0 && nvalid > 0 && ninvalid > 0, "%s: %d tests (expected %d), %d wrong", name, n, expect, bad);
    printf("%-42s %4d tests: %d valid, %d invalid (%d not expressible in the interface), %d wrong\n",
           name, n, nvalid, ninvalid, niface, bad);
}

/* ------------------------------------------------------------ RFC 8439 */
static void run_rfc8439(void)
{
    FILE *fp = fopen("rfc8439_vectors.txt", "r");
    int n = 0, bad = 0, per[5] = {0, 0, 0, 0, 0};
    if (!fp) { CHECK(0, "cannot open rfc8439_vectors.txt"); return; }
    while (rec_read(fp, &rec)) {
        const char *type = rec_get(&rec, "Type"), *cs = rec_get(&rec, "Counter");
        uint32_t counter = cs ? (uint32_t)strtoul(cs, NULL, 10) : 0;
        size_t kl = rec_hex(&rec, "Key", key, sizeof key), nl = rec_hex(&rec, "Nonce", iv, BUF);
        int ok = 0;
        n++;
        if (!type || kl != 32) { bad++; continue; }
        if (!strcmp(type, "block") || !strcmp(type, "keygen")) {
            size_t ol = rec_hex(&rec, "Out", ct, BUF);
            memset(pt, 0, 64);
            ok = nl == 12 && (ol == 64 || ol == 32) &&
                 nc_aead_chacha20_xor(key, iv, counter, pt, ol, out) == 0 && !memcmp(out, ct, ol);
            per[!strcmp(type, "keygen") ? 3 : 0]++;
        } else if (!strcmp(type, "encrypt")) {
            size_t pl = rec_hex(&rec, "In", pt, BUF), ol = rec_hex(&rec, "Out", ct, BUF);
            ok = nl == 12 && pl != HEX_BAD && ol == pl &&
                 nc_aead_chacha20_xor(key, iv, counter, pt, pl, out) == 0 && !memcmp(out, ct, pl);
            if (ok) {                          /* in place, and decryption = the same operation */
                memcpy(out, ct, pl);
                ok = nc_aead_chacha20_xor(key, iv, counter, out, pl, out) == 0 && !memcmp(out, pt, pl);
            }
            per[1]++;
        } else if (!strcmp(type, "poly1305")) {
            size_t pl = rec_hex(&rec, "In", pt, BUF), tl = rec_hex(&rec, "Tag", tag, sizeof tag);
            ok = pl != HEX_BAD && tl == 16 && nc_aead_poly1305(key, pt, pl, otag) == 0 && !memcmp(otag, tag, 16);
            per[2]++;
        } else if (!strcmp(type, "aead")) {
            size_t al = rec_hex(&rec, "AAD", aad, BUF), pl = rec_hex(&rec, "PT", pt, BUF);
            size_t cl = rec_hex(&rec, "CT", ct, BUF), tl = rec_hex(&rec, "Tag", tag, sizeof tag);
            ok = nl == 12 && al != HEX_BAD && pl != HEX_BAD && cl == pl && tl == 16 &&
                 nc_aead_chacha20_poly1305_encrypt(key, iv, aad, al, pt, pl, out, otag) == 0 &&
                 !memcmp(out, ct, pl) && !memcmp(otag, tag, 16) &&
                 nc_aead_chacha20_poly1305_decrypt(key, iv, aad, al, ct, cl, out, tag) == 0 && !memcmp(out, pt, pl) &&
                 nc_aead_chacha20_poly1305_seal(key, iv, aad, al, pt, pl, out) == 0 &&
                 !memcmp(out, ct, pl) && !memcmp(out + pl, tag, 16) &&
                 nc_aead_chacha20_poly1305_open(key, iv, aad, al, out, pl + 16, out2) == 0 && !memcmp(out2, pt, pl);
            per[4]++;
        }
        if (!ok) { bad++; printf("  RFC 8439 %s (%s) wrong\n", rec_get(&rec, "Section"), type); }
    }
    fclose(fp);
    CHECK(n == 28 && bad == 0 && per[0] == 6 && per[1] == 4 && per[2] == 12 && per[3] == 4 && per[4] == 2,
          "RFC 8439: %d vectors (expected 28), %d wrong", n, bad);
    printf("chacha20-poly1305 RFC 8439: %d block, %d stream, %d poly1305, %d keygen, %d aead vectors, %d wrong\n",
           per[0], per[1], per[2], per[3], per[4], bad);
}

/* ------------------------------------------------------------ key wrap */
/* kwp = 0: KW, 1: KWP.  Returns 0 and the output length in *olen on success. */
static int do_wrap(int kwp, const uint8_t *k, size_t kl, const uint8_t *p, size_t pl, uint8_t *c, size_t *olen)
{
    if (kwp) return nc_aead_aes_kwp_wrap(k, kl, p, pl, c, olen);
    *olen = pl + 8;
    return nc_aead_aes_kw_wrap(k, kl, p, pl, c);
}

static int do_unwrap(int kwp, const uint8_t *k, size_t kl, const uint8_t *c, size_t cl, uint8_t *p, size_t *olen)
{
    if (kwp) return nc_aead_aes_kwp_unwrap(k, kl, c, cl, p, olen);
    *olen = cl - 8;
    return nc_aead_aes_kw_unwrap(k, kl, c, cl, p);
}

/* K, P, C must wrap and unwrap to each other */
static int kw_check_pair(int kwp, size_t kl, size_t pl, size_t cl)
{
    size_t ol = 0;
    if (do_wrap(kwp, key, kl, pt, pl, out, &ol) || ol != cl || memcmp(out, ct, cl)) return 0;
    memset(out, 0xA5, cl);
    if (do_unwrap(kwp, key, kl, ct, cl, out, &ol) || ol != pl || memcmp(out, pt, pl)) return 0;
    return 1;
}

static void run_kw_rfc(void)
{
    FILE *fp = fopen("rfc3394_rfc5649_vectors.txt", "r");
    int n = 0, bad = 0, nkwp = 0;
    if (!fp) { CHECK(0, "cannot open rfc3394_rfc5649_vectors.txt"); return; }
    while (rec_read(fp, &rec)) {
        const char *alg = rec_get(&rec, "Alg");
        size_t kl = rec_hex(&rec, "K", key, sizeof key), pl = rec_hex(&rec, "P", pt, BUF), cl = rec_hex(&rec, "C", ct, BUF);
        int kwp = alg && !strcmp(alg, "KWP");
        n++;
        nkwp += kwp;
        if (!alg || kl == HEX_BAD || pl == HEX_BAD || cl == HEX_BAD || !kw_check_pair(kwp, kl, pl, cl)) {
            bad++; printf("  %s wrong\n", rec_get(&rec, "Section"));
        }
    }
    fclose(fp);
    CHECK(n == 8 && nkwp == 2 && bad == 0, "RFC 3394 / RFC 5649 vectors: %d read, %d wrong", n, bad);
    printf("aes-kw  RFC 3394 (6) + RFC 5649 (2) vectors: %d wrong\n", bad);
}

/* NIST CAVP KW_AE / KW_AD / KWP_AE / KWP_AD */
static void run_kw_cavp(const char *name, int kwp, int ad, int expect)
{
    FILE *fp = fopen(name, "r");
    int n = 0, bad = 0, nfail = 0;
    if (!fp) { CHECK(0, "cannot open %s", name); return; }
    while (rec_read(fp, &rec)) {
        size_t kl = rec_hex(&rec, "K", key, sizeof key), cl = rec_hex(&rec, "C", ct, BUF), pl, ol = 0;
        n++;
        if (kl == HEX_BAD || cl == HEX_BAD) { bad++; continue; }
        if (ad && rec_get(&rec, "FAIL")) {
            nfail++;
            memset(out, 0xA5, cl);
            if (do_unwrap(kwp, key, kl, ct, cl, out, &ol) == 0 || !all_zero(out, cl - 8) || (kwp && ol != 0)) bad++;
            continue;
        }
        pl = rec_hex(&rec, "P", pt, BUF);
        if (pl == HEX_BAD || !kw_check_pair(kwp, kl, pl, cl)) bad++;
    }
    fclose(fp);
    CHECK(n == expect && bad == 0 && (!ad || nfail > 0), "%s: %d vectors (expected %d), %d wrong", name, n, expect, bad);
    printf("aes-kw  %-18s %4d vectors (%d must fail), %d wrong\n", name, n, nfail, bad);
}

static void run_kw_wycheproof(const char *name, int kwp, int expect)
{
    FILE *fp = fopen(name, "r");
    int n = 0, bad = 0, nvalid = 0, ninvalid = 0, nacc = 0, nacc_rejected = 0;
    if (!fp) { CHECK(0, "cannot open %s", name); return; }
    while (rec_read(fp, &rec)) {
        size_t kl = rec_hex(&rec, "key", key, sizeof key), pl = rec_hex(&rec, "msg", pt, BUF);
        size_t cl = rec_hex(&rec, "ct", ct, BUF), ol = 0, wl = 0;
        const char *res = rec_get(&rec, "result");
        int urc, wrc, len_ok;
        n++;
        if (kl == HEX_BAD || pl == HEX_BAD || cl == HEX_BAD || !res) { bad++; continue; }
        /* The C interface requires at least the minimal well-formed lengths before it may touch a
         * buffer; shorter inputs are rejected by the length checks under test. */
        memset(out, 0xA5, cl + 8);
        urc = do_unwrap(kwp, key, kl, ct, cl, out, &ol);
        wrc = do_wrap(kwp, key, kl, pt, pl, out2, &wl);
        len_ok = urc == 0 && ol == pl && !memcmp(out, pt, pl);
        if (!strcmp(res, "valid")) {
            nvalid++;
            if (!len_ok || wrc != 0 || wl != cl || memcmp(out2, ct, cl)) {
                bad++; printf("  %s tcId %s: valid vector not reproduced\n", name, rec_get(&rec, "tcId"));
            }
        } else if (!strcmp(res, "invalid")) {
            ninvalid++;
            if (urc == 0 || (cl >= 8 && !all_zero(out, cl - 8))) {
                bad++; printf("  %s tcId %s: invalid vector accepted\n", name, rec_get(&rec, "tcId"));
            }
            if (wrc == 0 && wl == cl && !memcmp(out2, ct, cl)) bad++;
        } else if (!strcmp(res, "acceptable")) {
            nacc++;                            /* either verdict, but never a wrong plaintext */
            if (urc == 0 && !len_ok) bad++;
            nacc_rejected += urc != 0;
        } else {
            bad++;
        }
    }
    fclose(fp);
    CHECK(n == expect && bad == 0 && nvalid > 0 && ninvalid > 0, "%s: %d tests (expected %d), %d wrong", name, n, expect, bad);
    printf("%-34s %4d tests: %d valid, %d invalid, %d acceptable (%d of them rejected), %d wrong\n",
           name, n, nvalid, ninvalid, nacc, nacc_rejected, bad);
}

/* ------------------------------------------------------------ round trips, tampering, parameters */
static void fill(uint8_t *p, size_t n, unsigned seed)
{
    size_t i;
    uint32_t x = 0x9E3779B9u * (seed + 1);
    for (i = 0; i < n; i++) { x = x * 1664525u + 1013904223u; p[i] = (uint8_t)(x >> 24); }
}

static void test_roundtrip(void)
{
    static const size_t LENS[] = {0, 1, 15, 16, 17, 31, 32, 33, 47, 48, 49, 63, 64, 65, 127, 128, 129, 255, 256, 257, 1000};
    static const size_t KLS[] = {16, 24, 32};
    size_t li, ki, tl, al;
    int bad = 0, n = 0;
    for (li = 0; li < sizeof LENS / sizeof LENS[0]; li++) {
        size_t len = LENS[li];
        fill(pt, len, (unsigned)len);
        fill(iv, 12, 7u + (unsigned)len);
        al = (len * 7) % 41;
        fill(aad, al, 99u + (unsigned)len);
        for (ki = 0; ki < 3; ki++) {
            fill(key, KLS[ki], 3u + (unsigned)ki);
            for (tl = 12; tl <= 16; tl++) {
                n++;
                if (nc_aead_aes_gcm_encrypt(key, KLS[ki], iv, aad, al, pt, len, ct, tag, tl)) { bad++; continue; }
                if (nc_aead_aes_gcm_decrypt(key, KLS[ki], iv, aad, al, ct, len, out, tag, tl) || memcmp(out, pt, len)) bad++;
                /* in place */
                memcpy(out, pt, len);
                if (nc_aead_aes_gcm_encrypt(key, KLS[ki], iv, aad, al, out, len, out, otag, tl) ||
                    memcmp(out, ct, len) || memcmp(otag, tag, tl)) bad++;
                if (nc_aead_aes_gcm_decrypt(key, KLS[ki], iv, aad, al, out, len, out, tag, tl) || memcmp(out, pt, len)) bad++;
                /* a shorter tag is a prefix of the 16-byte tag */
                if (nc_aead_aes_gcm_encrypt(key, KLS[ki], iv, aad, al, pt, len, out, otag, 16) || memcmp(otag, tag, tl)) bad++;
            }
            /* combined form, in place */
            memcpy(out, pt, len);
            if (nc_aead_aes_gcm_seal(key, KLS[ki], iv, aad, al, out, len, out) || memcmp(out, ct, len)) bad++;
            if (nc_aead_aes_gcm_open(key, KLS[ki], iv, aad, al, out, len + 16, out) || memcmp(out, pt, len)) bad++;
            /* other IV lengths */
            fill(iv + 16, 100, 5);
            if (nc_aead_aes_gcm_encrypt_iv(key, KLS[ki], iv + 16, 1 + len % 100, aad, al, pt, len, ct, tag, 16) ||
                nc_aead_aes_gcm_decrypt_iv(key, KLS[ki], iv + 16, 1 + len % 100, aad, al, ct, len, out, tag, 16) ||
                memcmp(out, pt, len)) bad++;
        }
        /* ChaCha20-Poly1305 */
        fill(key, 32, 11u + (unsigned)len);
        n++;
        if (nc_aead_chacha20_poly1305_encrypt(key, iv, aad, al, pt, len, ct, tag)) { bad++; continue; }
        if (nc_aead_chacha20_poly1305_decrypt(key, iv, aad, al, ct, len, out, tag) || memcmp(out, pt, len)) bad++;
        memcpy(out, pt, len);
        if (nc_aead_chacha20_poly1305_encrypt(key, iv, aad, al, out, len, out, otag) ||
            memcmp(out, ct, len) || memcmp(otag, tag, 16)) bad++;
        if (nc_aead_chacha20_poly1305_decrypt(key, iv, aad, al, out, len, out, tag) || memcmp(out, pt, len)) bad++;
        memcpy(out, pt, len);
        if (nc_aead_chacha20_poly1305_seal(key, iv, aad, al, out, len, out) || memcmp(out, ct, len) ||
            memcmp(out + len, tag, 16)) bad++;
        if (nc_aead_chacha20_poly1305_open(key, iv, aad, al, out, len + 16, out) || memcmp(out, pt, len)) bad++;
        /* key wrap: KW for multiples of 8 from 16, KWP for every length from 1; in place */
        fill(key, 32, 21u + (unsigned)len);
        for (ki = 0; ki < 3; ki++) {
            size_t ol = 0, wl = 0;
            if (len >= 16 && len % 8 == 0) {
                n++;
                if (nc_aead_aes_kw_wrap(key, KLS[ki], pt, len, ct) ||
                    nc_aead_aes_kw_unwrap(key, KLS[ki], ct, len + 8, out) || memcmp(out, pt, len)) bad++;
                memcpy(out, pt, len);
                if (nc_aead_aes_kw_wrap(key, KLS[ki], out, len, out) || memcmp(out, ct, len + 8) ||
                    nc_aead_aes_kw_unwrap(key, KLS[ki], out, len + 8, out) || memcmp(out, pt, len)) bad++;
            }
            if (len >= 1) {
                n++;
                if (nc_aead_aes_kwp_wrap(key, KLS[ki], pt, len, ct, &wl) || wl != NC_AEAD_AES_KWP_CTBYTES(len) ||
                    nc_aead_aes_kwp_unwrap(key, KLS[ki], ct, wl, out, &ol) || ol != len || memcmp(out, pt, len)) bad++;
                memcpy(out, pt, len);
                if (nc_aead_aes_kwp_wrap(key, KLS[ki], out, len, out, &wl) || memcmp(out, ct, wl) ||
                    nc_aead_aes_kwp_unwrap(key, KLS[ki], out, wl, out, &ol) || ol != len || memcmp(out, pt, len)) bad++;
            }
        }
    }
    CHECK(bad == 0, "round trip: %d failures", bad);
    printf("round trips (lengths 0..1000, in place, combined form, tag lengths 12..16): %d cases, %d wrong\n", n, bad);
}

static void test_tamper(void)
{
    const size_t len = 45, al = 21;
    size_t i, tl, ol;
    int bad = 0, n = 0, kl;
    fill(key, 32, 1); fill(iv, 12, 2); fill(aad, al, 3); fill(pt, len, 4);
    for (kl = 16; kl <= 32; kl += 8)
        for (tl = 12; tl <= 16; tl += 2) {
            nc_aead_aes_gcm_encrypt(key, (size_t)kl, iv, aad, al, pt, len, ct, tag, tl);
#define GCM_REJECTS() (n++, memset(out, 0xA5, len), \
    nc_aead_aes_gcm_decrypt(key, (size_t)kl, iv, aad, al, ct, len, out, tag, tl) != 0 && all_zero(out, len))
            for (i = 0; i < 8 * tl; i++) { tag[i / 8] ^= (uint8_t)(1u << (i % 8)); if (!GCM_REJECTS()) bad++; tag[i / 8] ^= (uint8_t)(1u << (i % 8)); }
            for (i = 0; i < len; i++) { ct[i] ^= 0x01; if (!GCM_REJECTS()) bad++; ct[i] ^= 0x01; }
            for (i = 0; i < al; i++) { aad[i] ^= 0x80; if (!GCM_REJECTS()) bad++; aad[i] ^= 0x80; }
            for (i = 0; i < 12; i++) { iv[i] ^= 0x10; if (!GCM_REJECTS()) bad++; iv[i] ^= 0x10; }
            key[0] ^= 1; if (!GCM_REJECTS()) bad++; key[0] ^= 1;
            /* truncated / extended AAD and ciphertext, tag of another length */
            n += 3;
            if (nc_aead_aes_gcm_decrypt(key, (size_t)kl, iv, aad, al - 1, ct, len, out, tag, tl) == 0) bad++;
            if (nc_aead_aes_gcm_decrypt(key, (size_t)kl, iv, aad, al, ct, len - 1, out, tag, tl) == 0) bad++;
            if (nc_aead_aes_gcm_decrypt(key, (size_t)kl, iv, aad, al, ct, len, out, tag, tl) != 0) bad++;   /* untouched: accepted */
            /* in place: a rejected ciphertext is erased */
            memcpy(out, ct, len); tag[0] ^= 1;
            if (nc_aead_aes_gcm_decrypt(key, (size_t)kl, iv, aad, al, out, len, out, tag, tl) == 0 || !all_zero(out, len)) bad++;
            tag[0] ^= 1;
        }
    /* combined form */
    nc_aead_aes_gcm_seal(key, 32, iv, aad, al, pt, len, ct);
    for (i = 0; i < len + 16; i++) {
        n++; ct[i] ^= 0x04; memset(out, 0xA5, len);
        if (nc_aead_aes_gcm_open(key, 32, iv, aad, al, ct, len + 16, out) == 0 || !all_zero(out, len)) bad++;
        ct[i] ^= 0x04;
    }
    CHECK(bad == 0, "AES-GCM tamper: %d of %d not rejected", bad, n);
    printf("aes-gcm tamper (tag bits, ciphertext, AAD, nonce, key, lengths): %d cases, %d wrong\n", n, bad);

    bad = 0; n = 0;
    nc_aead_chacha20_poly1305_encrypt(key, iv, aad, al, pt, len, ct, tag);
#define CHP_REJECTS() (n++, memset(out, 0xA5, len), \
    nc_aead_chacha20_poly1305_decrypt(key, iv, aad, al, ct, len, out, tag) != 0 && all_zero(out, len))
    for (i = 0; i < 128; i++) { tag[i / 8] ^= (uint8_t)(1u << (i % 8)); if (!CHP_REJECTS()) bad++; tag[i / 8] ^= (uint8_t)(1u << (i % 8)); }
    for (i = 0; i < len; i++) { ct[i] ^= 0x01; if (!CHP_REJECTS()) bad++; ct[i] ^= 0x01; }
    for (i = 0; i < al; i++) { aad[i] ^= 0x80; if (!CHP_REJECTS()) bad++; aad[i] ^= 0x80; }
    for (i = 0; i < 12; i++) { iv[i] ^= 0x10; if (!CHP_REJECTS()) bad++; iv[i] ^= 0x10; }
    key[31] ^= 0x80; if (!CHP_REJECTS()) bad++; key[31] ^= 0x80;
    if (nc_aead_chacha20_poly1305_decrypt(key, iv, aad, al - 1, ct, len, out, tag) == 0) bad++;
    if (nc_aead_chacha20_poly1305_decrypt(key, iv, aad, al, ct, len - 1, out, tag) == 0) bad++;
    if (nc_aead_chacha20_poly1305_decrypt(key, iv, aad, al, ct, len, out, tag) != 0 || memcmp(out, pt, len)) bad++;
    memcpy(out, ct, len); tag[5] ^= 1;
    if (nc_aead_chacha20_poly1305_decrypt(key, iv, aad, al, out, len, out, tag) == 0 || !all_zero(out, len)) bad++;
    tag[5] ^= 1;
    nc_aead_chacha20_poly1305_seal(key, iv, aad, al, pt, len, ct);
    for (i = 0; i < len + 16; i++) {
        n++; ct[i] ^= 0x04; memset(out, 0xA5, len);
        if (nc_aead_chacha20_poly1305_open(key, iv, aad, al, ct, len + 16, out) == 0 || !all_zero(out, len)) bad++;
        ct[i] ^= 0x04;
    }
    CHECK(bad == 0, "ChaCha20-Poly1305 tamper: %d of %d not rejected", bad, n);
    printf("chacha20-poly1305 tamper: %d cases, %d wrong\n", n, bad);

    /* key wrap: every bit of a wrapped key, the wrong KEK, a truncated ciphertext */
    bad = 0; n = 0;
    for (kl = 16; kl <= 32; kl += 8) {
        size_t wl = 0;
        nc_aead_aes_kw_wrap(key, (size_t)kl, pt, 40, ct);
        for (i = 0; i < 8 * 48; i++) {
            n++; ct[i / 8] ^= (uint8_t)(1u << (i % 8)); memset(out, 0xA5, 40);
            if (nc_aead_aes_kw_unwrap(key, (size_t)kl, ct, 48, out) == 0 || !all_zero(out, 40)) bad++;
            ct[i / 8] ^= (uint8_t)(1u << (i % 8));
        }
        n += 2;
        if (nc_aead_aes_kw_unwrap(key, (size_t)kl, ct, 40, out) == 0) bad++;
        key[3] ^= 1; if (nc_aead_aes_kw_unwrap(key, (size_t)kl, ct, 48, out) == 0) bad++; key[3] ^= 1;
        for (ol = 1; ol <= 17; ol += 8) {      /* KWP: 1 block, 2 and 3 semiblocks */
            size_t got = 77;
            nc_aead_aes_kwp_wrap(key, (size_t)kl, pt, ol, ct, &wl);
            for (i = 0; i < 8 * wl; i++) {
                n++; ct[i / 8] ^= (uint8_t)(1u << (i % 8)); memset(out, 0xA5, wl - 8);
                if (nc_aead_aes_kwp_unwrap(key, (size_t)kl, ct, wl, out, &got) == 0 || !all_zero(out, wl - 8) || got != 0) bad++;
                ct[i / 8] ^= (uint8_t)(1u << (i % 8));
            }
            /* a KW ciphertext is not a KWP ciphertext and vice versa */
            n++;
            if (wl >= 24 && nc_aead_aes_kw_unwrap(key, (size_t)kl, ct, wl, out) == 0) bad++;
        }
        nc_aead_aes_kw_wrap(key, (size_t)kl, pt, 16, ct);
        n++; if (nc_aead_aes_kwp_unwrap(key, (size_t)kl, ct, 24, out, &ol) == 0) bad++;
    }
    CHECK(bad == 0, "key wrap tamper: %d of %d not rejected", bad, n);
    printf("aes-kw / kwp tamper (every ciphertext bit, wrong KEK, wrong mode): %d cases, %d wrong\n", n, bad);
}

static void test_params(void)
{
    uint8_t k[32] = {0}, n12[12] = {0}, buf[64] = {0}, t[16] = {0}, o[80];
    size_t l = 0, i;
    static const size_t BADK[] = {0, 1, 15, 17, 23, 25, 31, 33, 64};
    static const size_t BADT[] = {0, 1, 4, 8, 11, 17, 32};
    int bad = 0;
#define MUSTFAIL(e) do { if ((e) == 0) { bad++; printf("  accepted: %s\n", #e); } } while (0)
#define MUSTPASS(e) do { if ((e) != 0) { bad++; printf("  refused: %s\n", #e); } } while (0)
    /* AES-GCM */
    for (i = 0; i < sizeof BADK / sizeof BADK[0]; i++) {
        MUSTFAIL(nc_aead_aes_gcm_encrypt(k, BADK[i], n12, NULL, 0, buf, 16, o, t, 16));
        MUSTFAIL(nc_aead_aes_gcm_decrypt(k, BADK[i], n12, NULL, 0, buf, 16, o, t, 16));
        MUSTFAIL(nc_aead_aes_kw_wrap(k, BADK[i], buf, 16, o));
        MUSTFAIL(nc_aead_aes_kw_unwrap(k, BADK[i], buf, 24, o));
        MUSTFAIL(nc_aead_aes_kwp_wrap(k, BADK[i], buf, 16, o, &l));
        MUSTFAIL(nc_aead_aes_kwp_unwrap(k, BADK[i], buf, 24, o, &l));
    }
    for (i = 0; i < sizeof BADT / sizeof BADT[0]; i++) {
        MUSTFAIL(nc_aead_aes_gcm_encrypt(k, 32, n12, NULL, 0, buf, 16, o, t, BADT[i]));
        MUSTFAIL(nc_aead_aes_gcm_decrypt(k, 32, n12, NULL, 0, buf, 16, o, t, BADT[i]));
    }
    MUSTFAIL(nc_aead_aes_gcm_encrypt(NULL, 32, n12, NULL, 0, buf, 16, o, t, 16));
    MUSTFAIL(nc_aead_aes_gcm_encrypt(k, 32, NULL, NULL, 0, buf, 16, o, t, 16));
    MUSTFAIL(nc_aead_aes_gcm_encrypt(k, 32, n12, NULL, 1, buf, 16, o, t, 16));
    MUSTFAIL(nc_aead_aes_gcm_encrypt(k, 32, n12, NULL, 0, NULL, 16, o, t, 16));
    MUSTFAIL(nc_aead_aes_gcm_encrypt(k, 32, n12, NULL, 0, buf, 16, NULL, t, 16));
    MUSTFAIL(nc_aead_aes_gcm_encrypt(k, 32, n12, NULL, 0, buf, 16, o, NULL, 16));
    MUSTFAIL(nc_aead_aes_gcm_decrypt(k, 32, n12, NULL, 0, buf, 16, o, NULL, 16));
    MUSTFAIL(nc_aead_aes_gcm_decrypt(k, 32, n12, NULL, 0, buf, 16, NULL, t, 16));
    MUSTFAIL(nc_aead_aes_gcm_encrypt_iv(k, 32, n12, 0, NULL, 0, buf, 16, o, t, 16));       /* empty IV */
    MUSTFAIL(nc_aead_aes_gcm_decrypt_iv(k, 32, n12, 0, NULL, 0, buf, 16, o, t, 16));
    MUSTFAIL(nc_aead_aes_gcm_seal(k, 32, n12, NULL, 0, buf, 16, NULL));
    MUSTFAIL(nc_aead_aes_gcm_open(k, 32, n12, NULL, 0, buf, 15, o));                        /* shorter than a tag */
    MUSTFAIL(nc_aead_aes_gcm_open(k, 32, n12, NULL, 0, NULL, 16, o));
    MUSTPASS(nc_aead_aes_gcm_encrypt(k, 32, n12, NULL, 0, NULL, 0, NULL, t, 16));           /* empty message, GMAC-like */
    MUSTPASS(nc_aead_aes_gcm_decrypt(k, 32, n12, NULL, 0, NULL, 0, NULL, t, 16));
    MUSTPASS(nc_aead_aes_gcm_seal(k, 32, n12, NULL, 0, NULL, 0, o));
    MUSTPASS(nc_aead_aes_gcm_open(k, 32, n12, NULL, 0, o, 16, NULL));
    if (sizeof(size_t) >= 8) {
        /* Limits of SP 800-38D: the functions must refuse before touching the (too small) buffers. */
        size_t big = (size_t)NC_AEAD_AES_GCM_MAX_PT_BYTES + 1, biga = (size_t)NC_AEAD_AES_GCM_MAX_AAD_BYTES + 1;
        MUSTFAIL(nc_aead_aes_gcm_encrypt(k, 32, n12, NULL, 0, buf, big, o, t, 16));
        MUSTFAIL(nc_aead_aes_gcm_decrypt(k, 32, n12, NULL, 0, buf, big, o, t, 16));
        MUSTFAIL(nc_aead_aes_gcm_seal(k, 32, n12, NULL, 0, buf, big, o));
        MUSTFAIL(nc_aead_aes_gcm_encrypt(k, 32, n12, buf, biga, buf, 16, o, t, 16));
        MUSTFAIL(nc_aead_aes_gcm_decrypt(k, 32, n12, buf, biga, buf, 16, o, t, 16));
        MUSTFAIL(nc_aead_aes_gcm_encrypt_iv(k, 32, buf, biga, NULL, 0, buf, 16, o, t, 16));
        big = (size_t)NC_AEAD_CHACHA20_POLY1305_MAX_PT_BYTES + 1;
        MUSTFAIL(nc_aead_chacha20_poly1305_encrypt(k, n12, NULL, 0, buf, big, o, t));
        MUSTFAIL(nc_aead_chacha20_poly1305_decrypt(k, n12, NULL, 0, buf, big, o, t));
        MUSTFAIL(nc_aead_chacha20_poly1305_seal(k, n12, NULL, 0, buf, big, o));
        MUSTFAIL(nc_aead_aes_kwp_wrap(k, 32, buf, (size_t)NC_AEAD_AES_KWP_MAX_PT_BYTES + 1, o, &l));
        MUSTFAIL(nc_aead_aes_kwp_unwrap(k, 32, buf, (size_t)NC_AEAD_AES_KWP_MAX_PT_BYTES + 17, o, &l));
        MUSTFAIL(nc_aead_aes_kw_wrap(k, 32, buf, (size_t)NC_AEAD_AES_KW_MAX_PT_BYTES + 8, o));
        MUSTFAIL(nc_aead_aes_kw_unwrap(k, 32, buf, (size_t)NC_AEAD_AES_KW_MAX_PT_BYTES + 16, o));
    }
    /* ChaCha20-Poly1305, ChaCha20, Poly1305 */
    MUSTFAIL(nc_aead_chacha20_poly1305_encrypt(NULL, n12, NULL, 0, buf, 16, o, t));
    MUSTFAIL(nc_aead_chacha20_poly1305_encrypt(k, NULL, NULL, 0, buf, 16, o, t));
    MUSTFAIL(nc_aead_chacha20_poly1305_encrypt(k, n12, NULL, 1, buf, 16, o, t));
    MUSTFAIL(nc_aead_chacha20_poly1305_encrypt(k, n12, NULL, 0, NULL, 16, o, t));
    MUSTFAIL(nc_aead_chacha20_poly1305_encrypt(k, n12, NULL, 0, buf, 16, NULL, t));
    MUSTFAIL(nc_aead_chacha20_poly1305_encrypt(k, n12, NULL, 0, buf, 16, o, NULL));
    MUSTFAIL(nc_aead_chacha20_poly1305_decrypt(k, n12, NULL, 0, buf, 16, o, NULL));
    MUSTFAIL(nc_aead_chacha20_poly1305_decrypt(k, n12, NULL, 0, buf, 16, NULL, t));
    MUSTFAIL(nc_aead_chacha20_poly1305_seal(k, n12, NULL, 0, buf, 16, NULL));
    MUSTFAIL(nc_aead_chacha20_poly1305_open(k, n12, NULL, 0, buf, 15, o));
    MUSTFAIL(nc_aead_chacha20_poly1305_open(k, n12, NULL, 0, NULL, 16, o));
    MUSTPASS(nc_aead_chacha20_poly1305_encrypt(k, n12, NULL, 0, NULL, 0, NULL, t));
    MUSTPASS(nc_aead_chacha20_poly1305_decrypt(k, n12, NULL, 0, NULL, 0, NULL, t));
    MUSTFAIL(nc_aead_chacha20_xor(NULL, n12, 0, buf, 16, o));
    MUSTFAIL(nc_aead_chacha20_xor(k, NULL, 0, buf, 16, o));
    MUSTFAIL(nc_aead_chacha20_xor(k, n12, 0, NULL, 16, o));
    MUSTFAIL(nc_aead_chacha20_xor(k, n12, 0, buf, 16, NULL));
    MUSTPASS(nc_aead_chacha20_xor(k, n12, 0xFFFFFFFFu, buf, 64, o));        /* the last block */
    MUSTFAIL(nc_aead_chacha20_xor(k, n12, 0xFFFFFFFFu, buf, 65, o));        /* the counter would wrap */
    MUSTPASS(nc_aead_chacha20_xor(k, n12, 0xFFFFFFFEu, buf, 64, o));
    MUSTPASS(nc_aead_chacha20_xor(k, n12, 5, NULL, 0, NULL));
    MUSTFAIL(nc_aead_poly1305(NULL, buf, 16, t));
    MUSTFAIL(nc_aead_poly1305(k, NULL, 16, t));
    MUSTFAIL(nc_aead_poly1305(k, buf, 16, NULL));
    MUSTPASS(nc_aead_poly1305(k, NULL, 0, t));
    /* key wrap */
    MUSTFAIL(nc_aead_aes_kw_wrap(NULL, 32, buf, 16, o));
    MUSTFAIL(nc_aead_aes_kw_wrap(k, 32, NULL, 16, o));
    MUSTFAIL(nc_aead_aes_kw_wrap(k, 32, buf, 16, NULL));
    MUSTFAIL(nc_aead_aes_kw_wrap(k, 32, buf, 0, o));
    MUSTFAIL(nc_aead_aes_kw_wrap(k, 32, buf, 8, o));                         /* one semiblock: not KW */
    MUSTFAIL(nc_aead_aes_kw_wrap(k, 32, buf, 17, o));
    MUSTFAIL(nc_aead_aes_kw_wrap(k, 32, buf, 20, o));
    MUSTFAIL(nc_aead_aes_kw_unwrap(NULL, 32, buf, 24, o));
    MUSTFAIL(nc_aead_aes_kw_unwrap(k, 32, NULL, 24, o));
    MUSTFAIL(nc_aead_aes_kw_unwrap(k, 32, buf, 24, NULL));
    MUSTFAIL(nc_aead_aes_kw_unwrap(k, 32, buf, 0, o));
    MUSTFAIL(nc_aead_aes_kw_unwrap(k, 32, buf, 8, o));
    MUSTFAIL(nc_aead_aes_kw_unwrap(k, 32, buf, 16, o));
    MUSTFAIL(nc_aead_aes_kw_unwrap(k, 32, buf, 25, o));
    MUSTFAIL(nc_aead_aes_kwp_wrap(NULL, 32, buf, 16, o, &l));
    MUSTFAIL(nc_aead_aes_kwp_wrap(k, 32, NULL, 16, o, &l));
    MUSTFAIL(nc_aead_aes_kwp_wrap(k, 32, buf, 16, NULL, &l));
    MUSTFAIL(nc_aead_aes_kwp_wrap(k, 32, buf, 16, o, NULL));
    MUSTFAIL(nc_aead_aes_kwp_wrap(k, 32, buf, 0, o, &l));
    MUSTFAIL(nc_aead_aes_kwp_unwrap(NULL, 32, buf, 16, o, &l));
    MUSTFAIL(nc_aead_aes_kwp_unwrap(k, 32, NULL, 16, o, &l));
    MUSTFAIL(nc_aead_aes_kwp_unwrap(k, 32, buf, 16, NULL, &l));
    MUSTFAIL(nc_aead_aes_kwp_unwrap(k, 32, buf, 16, o, NULL));
    MUSTFAIL(nc_aead_aes_kwp_unwrap(k, 32, buf, 0, o, &l));
    MUSTFAIL(nc_aead_aes_kwp_unwrap(k, 32, buf, 8, o, &l));
    MUSTFAIL(nc_aead_aes_kwp_unwrap(k, 32, buf, 17, o, &l));
    CHECK(bad == 0, "parameter checks: %d wrong", bad);
    printf("parameter checks (NULL, key / tag / IV lengths, SP 800-38D and RFC 8439 limits): %d wrong\n", bad);
}

/* ------------------------------------------------------------ nonce helper */
static int rng_calls = 0, rng_fail_at = -1;
static int test_rng(uint8_t *b, size_t n)
{
    size_t i;
    if (rng_calls++ == rng_fail_at) return NC_ERR;
    for (i = 0; i < n; i++) b[i] = (uint8_t)(0x40u + (unsigned)rng_calls + (unsigned)i);
    return NC_OK;
}

static void test_noncegen(void)
{
    nc_aead_noncegen g;
    uint8_t fixed[4] = {0xDE, 0xAD, 0xBE, 0xEF}, n[12], prev[12];
    int bad = 0, i;
    if (nc_aead_noncegen_init_deterministic(&g, fixed)) bad++;
    for (i = 0; i < 300; i++) {
        if (nc_aead_noncegen_next(&g, n)) bad++;
        if (memcmp(n, fixed, 4) || n[4] || n[5] || n[6] || n[7] || n[8] || n[9] ||
            n[10] != (uint8_t)(i >> 8) || n[11] != (uint8_t)i) bad++;
        if (i && !memcmp(n, prev, 12)) bad++;
        memcpy(prev, n, 12);
    }
    g.count = 0x0102030405060708ULL;           /* layout of the 64-bit big-endian counter */
    if (nc_aead_noncegen_next(&g, n) || memcmp(n + 4, "\x01\x02\x03\x04\x05\x06\x07\x08", 8)) bad++;
    g.count = NC_AEAD_NONCE_MAX_DETERMINISTIC - 1;            /* the last nonce, then refusal for good */
    if (nc_aead_noncegen_next(&g, n) || memcmp(n + 4, "\xff\xff\xff\xff\xff\xff\xff\xfe", 8)) bad++;
    memset(n, 0x55, 12);
    if (nc_aead_noncegen_next(&g, n) == 0 || !all_zero(n, 12)) bad++;
    if (nc_aead_noncegen_next(&g, n) == 0 || g.count != NC_AEAD_NONCE_MAX_DETERMINISTIC) bad++;
    if (nc_aead_noncegen_init_deterministic(NULL, fixed) == 0 || nc_aead_noncegen_init_deterministic(&g, NULL) == 0) bad++;
    if (nc_aead_noncegen_init_random(NULL) == 0 || nc_aead_noncegen_next(&g, NULL) == 0) bad++;
    memset(n, 0x55, 12);
    if (nc_aead_noncegen_next(NULL, n) == 0 || !all_zero(n, 12)) bad++;

    /* random mode with the system RNG: two nonces differ */
    if (nc_aead_noncegen_init_random(&g) || nc_aead_noncegen_next(&g, n) || nc_aead_noncegen_next(&g, prev)) bad++;
    if (!memcmp(n, prev, 12) || g.count != 2) bad++;
    /* the 2^32 limit */
    g.count = NC_AEAD_NONCE_MAX_RANDOM - 1;
    if (nc_aead_noncegen_next(&g, n)) bad++;
    memset(n, 0x55, 12);
    if (nc_aead_noncegen_next(&g, n) == 0 || !all_zero(n, 12) || g.count != NC_AEAD_NONCE_MAX_RANDOM) bad++;
    /* RNG hook: bytes come from nc_randombytes(); a failure is passed on and not counted */
    nc_randombytes_set_hook(test_rng);
    rng_calls = 0; rng_fail_at = 1;
    nc_aead_noncegen_init_random(&g);
    if (nc_aead_noncegen_next(&g, n) || n[0] != 0x41 || n[11] != 0x4C || g.count != 1) bad++;
    memset(n, 0x55, 12);
    if (nc_aead_noncegen_next(&g, n) == 0 || !all_zero(n, 12) || g.count != 1) bad++;
    if (nc_aead_noncegen_next(&g, n) || g.count != 2) bad++;
    rng_calls = 0; rng_fail_at = 1;
    if (nc_aead_random_nonce(n) || n[0] != 0x41) bad++;
    memset(n, 0x55, 12);
    if (nc_aead_random_nonce(n) == 0 || !all_zero(n, 12)) bad++;
    if (nc_aead_random_nonce(NULL) == 0) bad++;
    nc_randombytes_set_hook(NULL);
    if (nc_aead_random_nonce(n) || nc_aead_random_nonce(prev) || !memcmp(n, prev, 12)) bad++;
    CHECK(bad == 0, "nonce generator: %d wrong", bad);
    printf("nonce helper (layout, refusal at the limits, RNG failure): %d wrong\n", bad);
}

/* ------------------------------------------------------------ AES and GHASH primitives */
static uint64_t prng_state = 0x243F6A8885A308D3ULL;
static void prng_fill(uint8_t *b, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        prng_state ^= prng_state << 13; prng_state ^= prng_state >> 7; prng_state ^= prng_state << 17;
        b[i] = (uint8_t)(prng_state >> 32);
    }
}

static size_t hexstr(uint8_t *dst, const char *hex)
{
    size_t n = strlen(hex) / 2, i;
    for (i = 0; i < n; i++) dst[i] = (uint8_t)(hexval(hex[2 * i]) << 4 | hexval(hex[2 * i + 1]));
    return n;
}

/* FIPS 197 (AES) appendix B and appendix C.1 - C.3 */
static void test_aes_fips197(int backend)
{
    static const char *V[4][3] = {
        {"2b7e151628aed2a6abf7158809cf4f3c", "3243f6a8885a308d313198a2e0370734", "3925841d02dc09fbdc118597196a0b32"},
        {"000102030405060708090a0b0c0d0e0f", "00112233445566778899aabbccddeeff", "69c4e0d86a7b0430d8cdb78070b4c55a"},
        {"000102030405060708090a0b0c0d0e0f1011121314151617", "00112233445566778899aabbccddeeff",
         "dda97ca4864cdfe06eaf70a0ec0d7191"},
        {"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "00112233445566778899aabbccddeeff",
         "8ea2b7ca516745bfeafc49904b496089"}};
    uint8_t k[32], p[16], c[16], o[16];
    int v, bad = 0;
    for (v = 0; v < 4; v++) {
        size_t kl = hexstr(k, V[v][0]);
        hexstr(p, V[v][1]); hexstr(c, V[v][2]);
        if (nc_aead_internal_aes_ecb(backend, k, kl, 0, p, o, 1) || memcmp(o, c, 16)) bad++;
        if (nc_aead_internal_aes_ecb(backend, k, kl, 1, c, o, 1) || memcmp(o, p, 16)) bad++;
    }
    CHECK(bad == 0, "FIPS 197 examples: %d wrong", bad);
    printf("aes FIPS 197 appendix B, C.1, C.2, C.3 (encrypt and decrypt): %d wrong\n", bad);
}

/* Random keys and blocks, 1..9 blocks per call (every lane count of the bitsliced code), all
 * three key sizes, both directions, against the Rijndael core of src/rijndael256. */
static void test_aes_montecarlo(int backend)
{
    static const unsigned KL[3] = {16, 24, 32};
    uint8_t k[32], rk[RJCT_RKBYTES], in[144], ref[144], got[144], back[144];
    int ki, it, bad = 0, n = 0;
    size_t i;
    for (ki = 0; ki < 3; ki++)
        for (it = 0; it < 1500; it++) {
            size_t nb = 1 + (size_t)(it % 9);
            unsigned nr;
            prng_fill(k, KL[ki]);
            if (it % 7 == 0) memcpy(in, ref, sizeof in);      /* chain: previous ciphertext as input */
            else prng_fill(in, 16 * nb);
            nr = rjct_expand_key(rk, k, KL[ki], 4);
            for (i = 0; i < nb; i++) rjct_encrypt(rk, 4, nr, ref + 16 * i, in + 16 * i);
            for (i = 0; i < nb; i++) rjct_decrypt(rk, 4, nr, back + 16 * i, in + 16 * i);
            n++;
            if (nc_aead_internal_aes_ecb(backend, k, KL[ki], 0, in, got, nb) || memcmp(got, ref, 16 * nb)) bad++;
            if (nc_aead_internal_aes_ecb(backend, k, KL[ki], 1, in, got, nb) || memcmp(got, back, 16 * nb)) bad++;
            memcpy(got, in, 16 * nb);                           /* in place */
            if (nc_aead_internal_aes_ecb(backend, k, KL[ki], 0, got, got, nb) || memcmp(got, ref, 16 * nb)) bad++;
        }
    CHECK(bad == 0, "AES Monte-Carlo cross-check: %d of %d wrong", bad, n);
    printf("aes cross-check against src/rijndael256 (%d random keys, 128/192/256, 1..9 blocks, both directions): %d wrong\n", n, bad);
}

/* The GHASH multiplications against each other: random and special H and blocks */
static void test_ghash_cross(void)
{
    uint8_t h[16], blk[16 * 20], a[16], b[16], c[16];
    int it, bad = 0, n = 0, have_hw = nc_aead_internal_set_backend(NC_AEAD_BACKEND_HW) == NC_OK;
    size_t i;
    nc_aead_internal_set_backend(NC_AEAD_BACKEND_AUTO);
    for (it = 0; it < 3000; it++) {
        size_t nb = 1 + (size_t)(it % 20);     /* 1 .. 20: every remainder of the eight-block groups */
        prng_fill(h, 16); prng_fill(blk, 16 * nb);
        if (it < 300) {                        /* special patterns: sparse, dense, single bits */
            memset(it % 2 ? h : blk, (it % 3 == 0) ? 0x00 : (it % 3 == 1) ? 0xFF : 0x80, 16);
            if (it % 5 == 0) { memset(h, 0, 16); h[(it / 5) % 16] = (uint8_t)(1u << (it % 8)); }
            if (it % 7 == 0) { memset(blk, 0, 16); blk[(it / 7) % 16] = (uint8_t)(1u << (it % 8)); }
        }
        n++;
        if (nc_aead_internal_ghash(NC_AEAD_GHASH_CTMUL, h, blk, nb, a) ||
            nc_aead_internal_ghash(NC_AEAD_GHASH_BITWISE_IMPL, h, blk, nb, b) || memcmp(a, b, 16)) bad++;
        if (have_hw && (nc_aead_internal_ghash(NC_AEAD_GHASH_HW, h, blk, nb, c) || memcmp(a, c, 16))) bad++;
        if (have_hw && (nc_aead_internal_ghash(NC_AEAD_GHASH_HW_AGGR, h, blk, nb, c) || memcmp(a, c, 16))) bad++;
    }
    /* H = 1 (the block 80 00 .. 00) is the identity: GHASH of one block is the block */
    memset(h, 0, 16); h[0] = 0x80;
    prng_fill(blk, 16);
    for (i = 0; i < 4; i++)
        if ((i < 2 || have_hw) && (nc_aead_internal_ghash((int)i, h, blk, 1, a) || memcmp(a, blk, 16))) bad++;
    CHECK(bad == 0, "GHASH cross-check: %d of %d wrong", bad, n);
    printf("ghash integer-multiplication vs bit-by-bit%s (%d random and special inputs): %d wrong\n",
           have_hw ? " vs hardware (one block at a time and eight per reduction)" : "", n, bad);
}

/* Differential test of the hardware backend (eight-block GCTR, aggregated GHASH, interleaved
 * encryption loop) against the portable code and against the hardware code as it was before
 * (nc_aead_internal_gcm_hw_ref: one-block GHASH, GCTR built in memory), on random inputs: every
 * length 0 .. 300 and some long ones up to 70000 bytes, AAD-only messages up to 69668 bytes and
 * AAD of 0 .. 300 bytes, 96-bit and other IV lengths, all three key sizes, buffers at every
 * offset 0 .. 15 from a 16-byte boundary, in place.  Each case: the three encryptions must give
 * the same ciphertext and tag, each backend must decrypt the other's output, and a modified tag
 * must be rejected on the hardware backend. */
#define DIFF_MAX 70000
static void test_gcm_differential(int have_hw)
{
    static uint8_t dp[DIFF_MAX + 32], dc1[DIFF_MAX + 32], dc2[DIFF_MAX + 32], dd[DIFF_MAX + 32], da[DIFF_MAX + 32];
    static const size_t KL[3] = {16, 24, 32};
    static const size_t LONG[] = {511, 512, 1023, 1024, 1025, 4096, 4111, 65536, 65552, DIFF_MAX};
    uint8_t k[32], ivb[80], t1[16], t2[16];
    int bad = 0, n = 0, c;
    if (!have_hw) { printf("gcm differential hardware vs portable: no hardware backend, not run\n"); return; }
    for (c = 0; c < 3 * 301 + 3 * 10 + 300; c++) {
        size_t kl = KL[c % 3], len, al, il, oi, oo, oa;
        uint8_t *p, *q, *r, *a;
        if (c < 3 * 301) { len = (size_t)c / 3; al = (size_t)((c * 37) % 301); }
        else if (c < 3 * 301 + 30) { len = LONG[(c - 3 * 301) / 3]; al = (size_t)(c % 7) * 33; }
        else { len = 0; al = (size_t)(c - 3 * 301 - 30) * 233 + 1; }   /* AAD only */
        il = (c % 5 == 0) ? 1 + (size_t)(c % 64) : 12;
        oi = (size_t)c % 16; oo = (size_t)(c / 16) % 16; oa = (size_t)(c / 3) % 16;
        p = dp + oi; q = dc1 + oo; r = dc2 + (15 - oo); a = da + oa;
        prng_fill(k, kl); prng_fill(ivb, il); prng_fill(p, len); prng_fill(a, al);
        n++;
        if (nc_aead_internal_set_backend(NC_AEAD_BACKEND_PORTABLE) ||
            nc_aead_aes_gcm_encrypt_iv(k, kl, ivb, il, a, al, p, len, q, t1, 16)) { bad++; continue; }
        if (nc_aead_internal_set_backend(NC_AEAD_BACKEND_HW) ||
            nc_aead_aes_gcm_encrypt_iv(k, kl, ivb, il, a, al, p, len, r, t2, 16) ||
            memcmp(q, r, len) || memcmp(t1, t2, 16)) { bad++; continue; }
        /* the hardware code before this change (one-block GHASH, GCTR built in memory) */
        if (nc_aead_internal_gcm_hw_ref(k, kl, ivb, il, a, al, p, len, dd + oo, t2) ||
            memcmp(dd + oo, q, len) || memcmp(t1, t2, 16)) { bad++; continue; }
        /* hardware decrypts the portable output (into an unaligned buffer), then in place */
        if (nc_aead_aes_gcm_decrypt_iv(k, kl, ivb, il, a, al, q, len, dd + oa, t1, 16) || memcmp(dd + oa, p, len)) bad++;
        memcpy(dd + oi, p, len);
        if (nc_aead_aes_gcm_encrypt_iv(k, kl, ivb, il, a, al, dd + oi, len, dd + oi, t2, 16) ||
            memcmp(dd + oi, q, len) || memcmp(t1, t2, 16)) bad++;
        if (nc_aead_aes_gcm_decrypt_iv(k, kl, ivb, il, a, al, dd + oi, len, dd + oi, t2, 16) || memcmp(dd + oi, p, len)) bad++;
        t2[c % 16] ^= (uint8_t)(1u << (c % 8));
        if (nc_aead_aes_gcm_decrypt_iv(k, kl, ivb, il, a, al, q, len, dd, t2, 16) == NC_OK) bad++;
        /* portable decrypts the hardware output */
        if (nc_aead_internal_set_backend(NC_AEAD_BACKEND_PORTABLE) ||
            nc_aead_aes_gcm_decrypt_iv(k, kl, ivb, il, a, al, r, len, dd, t1, 16) || memcmp(dd, p, len)) bad++;
    }
    nc_aead_internal_set_backend(NC_AEAD_BACKEND_AUTO);
    CHECK(bad == 0, "gcm differential hardware vs portable vs previous hardware code: %d of %d wrong", bad, n);
    printf("gcm differential hardware vs portable vs previous hardware code (%d random cases: lengths 0..300 and up to %d, AAD only, "
           "IV 1..64 bytes, unaligned, in place): %d wrong\n", n, DIFF_MAX, bad);
}

/* ------------------------------------------------------------ speed */
static double now_s(void) { return (double)clock() / CLOCKS_PER_SEC; }

static void bench(int backend)
{
    enum { N = 1 << 16 };
    static uint8_t b[N + 16];
    uint8_t k[32] = {1}, n12[12] = {2}, t[16], h[16] = {3}, o[16];
    size_t wl;
    int reps;
    double t0, dt;
#define BENCH(label, bytes, call) do { \
        reps = 0; t0 = now_s(); \
        do { call; reps++; dt = now_s() - t0; } while (dt < 1.0); \
        printf("  %-36s %9.2f MB/s\n", label, (double)(bytes) * reps / dt / 1e6); } while (0)
#define BENCHUS(label, call) do { \
        reps = 0; t0 = now_s(); \
        do { int q_; for (q_ = 0; q_ < 100; q_++) { call; } reps += 100; dt = now_s() - t0; } while (dt < 1.0); \
        printf("  %-36s %9.2f us per call\n", label, dt / reps * 1e6); } while (0)
    if (nc_aead_internal_set_backend(backend) != NC_OK) return;
    printf("backend: %s\n", nc_aead_internal_backend_name(backend));
    BENCH("AES-128-GCM encrypt (64 KiB)", N, nc_aead_aes_gcm_encrypt(k, 16, n12, NULL, 0, b, N, b, t, 16));
    BENCH("AES-256-GCM encrypt (64 KiB)", N, nc_aead_aes_gcm_encrypt(k, 32, n12, NULL, 0, b, N, b, t, 16));
    BENCH("AES-256-GCM encrypt (1 KiB)", 1024, nc_aead_aes_gcm_encrypt(k, 32, n12, NULL, 0, b, 1024, b, t, 16));
    BENCH("AES-256-GCM, AAD only (GHASH)", N, nc_aead_aes_gcm_encrypt(k, 32, n12, b, N, NULL, 0, NULL, t, 16));
    BENCHUS("AES-256-KW wrap (32-byte key)", nc_aead_aes_kw_wrap(k, 32, b, 32, b + 64));
    BENCHUS("AES-256-KW unwrap (32-byte key)", nc_aead_aes_kw_unwrap(k, 32, b + 64, 40, b + 128));
    BENCHUS("AES-256-KWP wrap (32-byte key)", nc_aead_aes_kwp_wrap(k, 32, b, 32, b + 64, &wl));
    if (backend == NC_AEAD_BACKEND_PORTABLE) {
        BENCH("GHASH integer multiplication", N, nc_aead_internal_ghash(NC_AEAD_GHASH_CTMUL, h, b, N / 16, o));
        BENCH("GHASH bit by bit", N, nc_aead_internal_ghash(NC_AEAD_GHASH_BITWISE_IMPL, h, b, N / 16, o));
        printf("independent of the backend:\n");
        BENCH("ChaCha20-Poly1305 encrypt (64 KiB)", N, nc_aead_chacha20_poly1305_encrypt(k, n12, NULL, 0, b, N, b, t));
        BENCH("ChaCha20 (64 KiB)", N, nc_aead_chacha20_xor(k, n12, 0, b, N, b));
        BENCH("Poly1305 (64 KiB)", N, nc_aead_poly1305(k, b, N, t));
    }
    nc_aead_internal_set_backend(NC_AEAD_BACKEND_AUTO);
}

/* The hardware backend against the hardware code as it was before the eight-block GCTR and the
 * aggregated GHASH (nc_aead_internal_gcm_hw_ref, raw NC_AEAD_GHASH_HW), on the same machine in
 * the same process.  `test_aead speed` (ctest aead_speed) measures each line for 0.25 s and
 * always passes: it is a measurement for the logs, not a test.  The reference has no decryption
 * function; its decryption runs the same steps as its encryption (GHASH over the ciphertext,
 * then GCTR), so the decryption line is compared with the reference's encryption. */
static void speed_compare(double secs)
{
    enum { N = 1 << 16 };
    static uint8_t b[N + 16], b2[N + 16];
    uint8_t k[32] = {1}, n12[12] = {2}, t[16], dt16[16], h[16] = {3}, o[16];
    int reps;
    double t0, dt, vn, vr;
#define RATE(var, bytes, call) do { \
        reps = 0; t0 = now_s(); \
        do { call; reps++; dt = now_s() - t0; } while (dt < secs); \
        var = (double)(bytes) * reps / dt / 1e6; } while (0)
#define CMP(label, bytes, newcall, refcall) do { \
        RATE(vn, bytes, newcall); RATE(vr, bytes, refcall); \
        printf("  %-36s %9.2f MB/s %9.2f MB/s   x %.2f\n", label, vn, vr, vr > 0 ? vn / vr : 0.0); } while (0)
    if (nc_aead_internal_set_backend(NC_AEAD_BACKEND_HW) != NC_OK) {
        printf("speed: no hardware backend in this build or on this CPU\n");
        return;
    }
    printf("speed: %s, this version against the previous hardware code\n", nc_aead_internal_backend_name(NC_AEAD_BACKEND_HW));
    printf("  %-36s %14s %14s %s\n", "", "now", "previous", "speed-up");
    CMP("AES-128-GCM encrypt (64 KiB)", N, nc_aead_aes_gcm_encrypt(k, 16, n12, NULL, 0, b, N, b, t, 16),
        nc_aead_internal_gcm_hw_ref(k, 16, n12, 12, NULL, 0, b, N, b, t));
    CMP("AES-256-GCM encrypt (64 KiB)", N, nc_aead_aes_gcm_encrypt(k, 32, n12, NULL, 0, b, N, b, t, 16),
        nc_aead_internal_gcm_hw_ref(k, 32, n12, 12, NULL, 0, b, N, b, t));
    nc_aead_aes_gcm_encrypt(k, 32, n12, NULL, 0, b, N, b, dt16, 16);
    CMP("AES-256-GCM decrypt (64 KiB)", N, nc_aead_aes_gcm_decrypt(k, 32, n12, NULL, 0, b, N, b2, dt16, 16),
        nc_aead_internal_gcm_hw_ref(k, 32, n12, 12, NULL, 0, b, N, b2, t));
    CMP("AES-256-GCM encrypt (1 KiB)", 1024, nc_aead_aes_gcm_encrypt(k, 32, n12, NULL, 0, b, 1024, b, t, 16),
        nc_aead_internal_gcm_hw_ref(k, 32, n12, 12, NULL, 0, b, 1024, b, t));
    CMP("AES-256-GCM encrypt (64 bytes)", 64, nc_aead_aes_gcm_encrypt(k, 32, n12, NULL, 0, b, 64, b, t, 16),
        nc_aead_internal_gcm_hw_ref(k, 32, n12, 12, NULL, 0, b, 64, b, t));
    CMP("AES-256-GCM, AAD only (64 KiB)", N, nc_aead_aes_gcm_encrypt(k, 32, n12, b, N, NULL, 0, NULL, t, 16),
        nc_aead_internal_gcm_hw_ref(k, 32, n12, 12, b, N, NULL, 0, NULL, t));
    CMP("raw GHASH (64 KiB)", N, nc_aead_internal_ghash(NC_AEAD_GHASH_HW_AGGR, h, b, N / 16, o),
        nc_aead_internal_ghash(NC_AEAD_GHASH_HW, h, b, N / 16, o));
    RATE(vn, N, nc_aead_aes_gcm_encrypt(k, 32, n12, NULL, 0, b, N, b, t, 16));
    nc_aead_internal_set_backend(NC_AEAD_BACKEND_PORTABLE);
    RATE(vr, N, nc_aead_aes_gcm_encrypt(k, 32, n12, NULL, 0, b, N, b, t, 16));
    printf("  %-36s %9.2f MB/s %9.2f MB/s   x %.2f  (against the portable code)\n", "AES-256-GCM encrypt (64 KiB)",
           vn, vr, vr > 0 ? vn / vr : 0.0);
    nc_aead_internal_set_backend(NC_AEAD_BACKEND_AUTO);
#undef CMP
#undef RATE
}

/* everything that uses AES, for the backend that is selected */
static void run_aes_tests(int backend)
{
    test_aes_fips197(backend);
    test_aes_montecarlo(backend);

    run_gcm_encrypt_file("gcmEncryptExtIV128.rsp", 1125);
    run_gcm_encrypt_file("gcmEncryptExtIV192.rsp", 1125);
    run_gcm_encrypt_file("gcmEncryptExtIV256.rsp", 1125);
    run_gcm_decrypt_file("gcmDecrypt128.rsp", 1125);
    run_gcm_decrypt_file("gcmDecrypt192.rsp", 1125);
    run_gcm_decrypt_file("gcmDecrypt256.rsp", 1125);
    run_gcm_spec();
    run_wycheproof_aead("wycheproof_aes_gcm_test.txt", 0, 316);

    run_kw_rfc();
    run_kw_cavp("KW_AE_128.txt", 0, 0, 100);  run_kw_cavp("KW_AE_192.txt", 0, 0, 100);  run_kw_cavp("KW_AE_256.txt", 0, 0, 100);
    run_kw_cavp("KW_AD_128.txt", 0, 1, 100);  run_kw_cavp("KW_AD_192.txt", 0, 1, 100);  run_kw_cavp("KW_AD_256.txt", 0, 1, 100);
    run_kw_cavp("KWP_AE_128.txt", 1, 0, 100); run_kw_cavp("KWP_AE_192.txt", 1, 0, 100); run_kw_cavp("KWP_AE_256.txt", 1, 0, 100);
    run_kw_cavp("KWP_AD_128.txt", 1, 1, 100); run_kw_cavp("KWP_AD_192.txt", 1, 1, 100); run_kw_cavp("KWP_AD_256.txt", 1, 1, 100);
    run_kw_wycheproof("wycheproof_aes_wrap_test.txt", 0, 165);
    run_kw_wycheproof("wycheproof_aes_kwp_test.txt", 1, 254);

    test_roundtrip();
    test_tamper();
    test_params();
}

/* AES-GCM (sizes around the block and the parallel-block boundaries, with and without AAD) and
 * AES key wrap on the automatic selection: a digest-free transcript of all outputs, to compare
 * two runs byte for byte. */
#define MASK_TRANSCRIPT 8192
static size_t mask_transcript(uint8_t *t)
{
    static const size_t LEN[] = {0, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 255, 256, 257};
    static const size_t KL[] = {16, 24, 32};
    uint8_t key[32], nonce[12], aad[40], pt[260], ct[260 + 16], kw[48];
    size_t ki, li, n = 0;
    prng_fill(nonce, sizeof nonce); prng_fill(aad, sizeof aad); prng_fill(pt, sizeof pt);
    for (ki = 0; ki < 3; ki++) {
        prng_fill(key, sizeof key);
        for (li = 0; li < sizeof LEN / sizeof LEN[0]; li++) {
            uint8_t back[260];
            if (nc_aead_aes_gcm_seal(key, KL[ki], nonce, aad, li % 3 ? sizeof aad : 0,
                                     pt, LEN[li], ct) != NC_OK) return 0;
            if (nc_aead_aes_gcm_open(key, KL[ki], nonce, aad, li % 3 ? sizeof aad : 0,
                                     ct, LEN[li] + 16, back) != NC_OK || memcmp(back, pt, LEN[li])) return 0;
            if (n + LEN[li] + 16 > MASK_TRANSCRIPT) return 0;
            memcpy(t + n, ct, LEN[li] + 16); n += LEN[li] + 16;
        }
        if (nc_aead_aes_kw_wrap(key, KL[ki], pt, 40, kw) != NC_OK) return 0;
        if (n + sizeof kw > MASK_TRANSCRIPT) return 0;
        memcpy(t + n, kw, sizeof kw); n += sizeof kw;
    }
    return n;
}

/* The CPU feature mask of nc_common decides what the automatic selection is. */
static void test_cpu_mask(int have_hw)
{
    static uint8_t plain[MASK_TRANSCRIPT], masked[MASK_TRANSCRIPT];
    const uint32_t aes = NC_CPU_X86_AES | NC_CPU_ARM_AES;
    uint64_t seed = prng_state;
    size_t n1, n2;
    int def = nc_aead_internal_backend();

    n1 = mask_transcript(plain);
    CHECK(nc_cpu_internal_set_mask(aes) == 0, "a CPU test mask was already set");
    CHECK(nc_aead_internal_backend() == NC_AEAD_BACKEND_PORTABLE, "AES masked, but the selection is not the portable code");
    CHECK(nc_aead_internal_set_backend(NC_AEAD_BACKEND_HW) != NC_OK, "AES masked, but the hardware backend was accepted");
    CHECK(nc_aead_internal_aes_ecb(NC_AEAD_BACKEND_HW, plain, 16, 0, plain, masked, 1) != NC_OK,
          "AES masked, but raw hardware AES ran");
    CHECK(nc_aead_internal_ghash(NC_AEAD_GHASH_HW, plain, plain, 1, masked) != NC_OK,
          "AES masked, but raw hardware GHASH ran");
    prng_state = seed;
    n2 = mask_transcript(masked);
    nc_cpu_internal_set_mask(0);
    CHECK(n1 > 0 && n1 == n2 && !memcmp(plain, masked, n1), "outputs differ with the AES instructions masked");
    CHECK(nc_aead_internal_backend() == def, "selection not restored after the mask was removed");
    CHECK((nc_aead_internal_set_backend(NC_AEAD_BACKEND_HW) == NC_OK) == have_hw, "hardware backend not back");
    nc_aead_internal_set_backend(NC_AEAD_BACKEND_AUTO);
    printf("cpu mask: automatic selection %s; with AES masked: portable, %u output bytes identical\n",
           def == NC_AEAD_BACKEND_HW ? "hardware" : "portable", (unsigned)n1);
}

int main(int argc, char **argv)
{
    int have_hw, def, cpu_env = argc > 1 && !strcmp(argv[1], "cpu-env");
    if (cpu_env) {                 /* before the first call into the library */
#if defined(_WIN32)
        CHECK(SetEnvironmentVariableA("NC_CPU_DISABLE", "aes") != 0, "cannot set NC_CPU_DISABLE");
#else
        CHECK(setenv("NC_CPU_DISABLE", "aes", 1) == 0, "cannot set NC_CPU_DISABLE");
#endif
    }
    have_hw = nc_aead_internal_set_backend(NC_AEAD_BACKEND_HW) == NC_OK;
    nc_aead_internal_set_backend(NC_AEAD_BACKEND_AUTO);
    def = nc_aead_internal_backend();
    if (argc > 1 && !strcmp(argv[1], "bench")) {
        bench(NC_AEAD_BACKEND_PORTABLE);
        bench(NC_AEAD_BACKEND_HW);
        speed_compare(1.0);
        return 0;
    }
    if (argc > 1 && !strcmp(argv[1], "speed")) {
        char cpu[256];
        nc_cpu_features(cpu, sizeof cpu);
        printf("cpu features in use: %s\n", cpu[0] ? cpu : "(none)");
        speed_compare(0.25);
        return 0;
    }
    {
        char cpu[256];
        nc_cpu_features(cpu, sizeof cpu);
        printf("cpu features in use: %s\n", cpu[0] ? cpu : "(none)");
    }
    printf("default backend: %s\n", nc_aead_internal_backend_name(def));
    CHECK(def == (have_hw ? NC_AEAD_BACKEND_HW : NC_AEAD_BACKEND_PORTABLE), "automatic selection is wrong");
    /* No AES instructions (absent, or switched off with NC_CPU_DISABLE): no hardware backend. */
    if (!nc_cpu_has(NC_CPU_X86_AES) && !nc_cpu_has(NC_CPU_ARM_AES))
        CHECK(!have_hw && def == NC_AEAD_BACKEND_PORTABLE, "hardware backend without AES instructions");
    if (cpu_env && nc_cpu_internal_env_mode() == 1) {
        CHECK(!nc_cpu_has(NC_CPU_X86_AES) && !nc_cpu_has(NC_CPU_ARM_AES), "NC_CPU_DISABLE=aes had no effect");
        CHECK(!have_hw && def == NC_AEAD_BACKEND_PORTABLE, "NC_CPU_DISABLE=aes, but the hardware backend is used");
    }
    CHECK(nc_aead_internal_set_backend(7) != NC_OK, "unknown backend accepted");

    printf("---- backend: %s\n", nc_aead_internal_backend_name(NC_AEAD_BACKEND_PORTABLE));
    CHECK(nc_aead_internal_set_backend(NC_AEAD_BACKEND_PORTABLE) == NC_OK &&
          nc_aead_internal_backend() == NC_AEAD_BACKEND_PORTABLE, "cannot select the portable backend");
    run_aes_tests(NC_AEAD_BACKEND_PORTABLE);
    if (have_hw) {
        printf("---- backend: %s\n", nc_aead_internal_backend_name(NC_AEAD_BACKEND_HW));
        CHECK(nc_aead_internal_set_backend(NC_AEAD_BACKEND_HW) == NC_OK &&
              nc_aead_internal_backend() == NC_AEAD_BACKEND_HW, "cannot select the hardware backend");
        run_aes_tests(NC_AEAD_BACKEND_HW);
    } else {
        printf("---- no hardware backend in this build or on this CPU: not tested\n");
    }
    nc_aead_internal_set_backend(NC_AEAD_BACKEND_AUTO);

    printf("---- the automatic selection (%s)\n", nc_aead_internal_backend_name(def));
    CHECK(nc_aead_internal_backend() == def, "automatic selection changed");
    run_aes_tests(def);
    test_cpu_mask(have_hw);
    test_gcm_differential(have_hw);

    printf("---- independent of the backend\n");
    test_ghash_cross();
    run_rfc8439();
    run_wycheproof_aead("wycheproof_chacha20_poly1305_test.txt", 1, 325);
    test_noncegen();

    if (fails) { printf("nc_aead: %d FAILURES\n", fails); return 1; }
    printf("nc_aead: all tests passed\n");
    return 0;
}
