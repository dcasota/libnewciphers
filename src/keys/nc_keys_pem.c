/* libnewciphers - nc_keys: PEM textual encoding (RFC 7468) with constant-time base64
 *
 * A PEM file with the label "PRIVATE KEY" holds a private key, so the base64 code must not
 * leak the 6-bit values: characters are mapped by range comparisons done with arithmetic and
 * masks, never by a table indexed with secret data and never with a branch on a value.
 * What IS public, and what control flow depends on: the lengths, the label, and the CLASS of
 * each character of the text (base64 alphabet / white space / '=' / '-' / anything else), i.e.
 * the layout of the file. The class is computed without branches and then declassified.
 */
#include <string.h>
#include "nc_keys.h"
#include "nc_ct.h"

#define LINE 64
#define MAX_LABEL 64

/* ---- constant-time character mapping ---- */

/* 0xff if lo <= c <= hi, else 0x00 (c, lo, hi < 256). No branch. */
static uint32_t in_range(uint32_t c, uint32_t lo, uint32_t hi)
{
    return ~(((c - lo) | (hi - c)) >> 8) & 0xff;
}

/* 6-bit value -> base64 character */
static char b64_char(uint32_t v)
{
    uint32_t c = v + 'A';
    c += ((25 - v) >> 8) & 6;  /* v >= 26: 'a' - 26 */
    c -= ((51 - v) >> 8) & 75; /* v >= 52: '0' - 52 */
    c -= ((61 - v) >> 8) & 15; /* v >= 62: '+' */
    c += ((62 - v) >> 8) & 3;  /* v == 63: '/' */
    return (char)c;
}

/* base64 character -> 6-bit value (0 for a character outside the alphabet) */
static uint32_t b64_val(uint32_t c)
{
    return (in_range(c, 'A', 'Z') & (c - 'A')) | (in_range(c, 'a', 'z') & (c - 'a' + 26)) |
           (in_range(c, '0', '9') & (c - '0' + 52)) | (in_range(c, '+', '+') & 62) |
           (in_range(c, '/', '/') & 63);
}

#define CL_OTHER 0
#define CL_DATA  1
#define CL_SPACE 2
#define CL_PAD   3
#define CL_DASH  4

static unsigned char_class(uint32_t c)
{
    uint32_t data = in_range(c, 'A', 'Z') | in_range(c, 'a', 'z') | in_range(c, '0', '9') |
                    in_range(c, '+', '+') | in_range(c, '/', '/');
    uint32_t space = in_range(c, ' ', ' ') | in_range(c, '\t', '\t') | in_range(c, '\r', '\r') |
                     in_range(c, '\n', '\n');
    uint32_t pad = in_range(c, '=', '=');
    uint32_t dash = in_range(c, '-', '-');
    unsigned char cls = (unsigned char)((data & CL_DATA) | (space & CL_SPACE) | (pad & CL_PAD) |
                                        (dash & CL_DASH));
    /* public: the class of a character describes the layout of the PEM text (where the base64
     * characters, line ends and padding are), which is fixed by the length of the encoded
     * structure; it says nothing about which base64 character it is. */
    NC_CT_DECLASSIFY(&cls, 1);
    return cls;
}

/* ---- label and sizes ---- */

/* RFC 7468: labelchar = %x21-2C / %x2E-7E; label = labelchar *( ["-" / SP] labelchar ).
 * The empty label, which the RFC allows, is not accepted here. Returns the length or 0. */
static size_t label_len(const char *label)
{
    size_t n = 0;
    int sep = 1; /* previous character was a separator (or start): next must be a labelchar */
    if (label == NULL) return 0;
    for (; label[n] != 0; n++) {
        unsigned char c = (unsigned char)label[n];
        if (n >= MAX_LABEL) return 0;
        if (c == ' ' || c == '-') {
            if (sep) return 0;
            sep = 1;
        } else if (c >= 0x21 && c <= 0x7e) {
            sep = 0;
        } else {
            return 0;
        }
    }
    return sep ? 0 : n;
}

size_t nc_keys_pem_len(const char *label, size_t derlen)
{
    size_t l = label_len(label), b64, lines, fixed;
    if (l == 0 || derlen == 0) return 0;
    if (derlen > (SIZE_MAX / 2 - 256) / 4 * 3) return 0; /* generous overflow bound */
    b64 = (derlen + 2) / 3 * 4;
    lines = (b64 + LINE - 1) / LINE;
    fixed = (11 + l + 5 + 1) + (9 + l + 5 + 1); /* "-----BEGIN " l "-----\n" "-----END " l "-----\n" */
    return fixed + b64 + lines;
}

size_t nc_keys_pem_decoded_max(size_t pemlen)
{
    return pemlen / 4 * 3 + 3;
}

/* ---- encode ---- */

static void put(char *out, size_t *pos, const char *s, size_t n)
{
    memcpy(out + *pos, s, n);
    *pos += n;
}

int nc_keys_pem_encode(const char *label, const uint8_t *der, size_t derlen,
                       char *out, size_t outcap, size_t *outlen)
{
    size_t total, l, pos = 0, i, col = 0;
    uint32_t v;

    if (outlen != NULL) *outlen = 0;
    if (out == NULL) return NC_KEYS_ERR_ARG;
    if (label == NULL || der == NULL) {
        nc_memzero(out, outcap);
        return NC_KEYS_ERR_ARG;
    }
    l = label_len(label);
    total = nc_keys_pem_len(label, derlen);
    if (total == 0) {
        nc_memzero(out, outcap);
        return NC_KEYS_ERR_ARG;
    }
    if (outcap < total + 1) {
        nc_memzero(out, outcap);
        if (outlen != NULL) *outlen = total + 1;
        return NC_KEYS_ERR_BUFFER;
    }
    put(out, &pos, "-----BEGIN ", 11);
    put(out, &pos, label, l);
    put(out, &pos, "-----\n", 6);
    for (i = 0; i < derlen; i += 3) {
        size_t rem = derlen - i; /* public */
        v = (uint32_t)der[i] << 16;
        if (rem > 1) v |= (uint32_t)der[i + 1] << 8;
        if (rem > 2) v |= der[i + 2];
        out[pos++] = b64_char((v >> 18) & 63);
        out[pos++] = b64_char((v >> 12) & 63);
        out[pos++] = rem > 1 ? b64_char((v >> 6) & 63) : '=';
        out[pos++] = rem > 2 ? b64_char(v & 63) : '=';
        col += 4;
        if (col == LINE) {
            out[pos++] = '\n';
            col = 0;
        }
    }
    if (col != 0) out[pos++] = '\n';
    put(out, &pos, "-----END ", 9);
    put(out, &pos, label, l);
    put(out, &pos, "-----\n", 6);
    out[pos] = 0;
    nc_memzero(&v, sizeof v);
    if (outlen != NULL) *outlen = pos;
    return pos == total ? NC_OK : NC_KEYS_ERR_ARG; /* cannot differ; total is the tested bound */
}

/* ---- decode ---- */

static int is_space(unsigned char c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

/* Match  prefix label "-----"  at p[*pos..n); advance. Boundary lines are public. */
static int match_boundary(const unsigned char *p, size_t n, size_t *pos, const char *prefix,
                          const char *label, size_t l)
{
    size_t plen = strlen(prefix), q = *pos;
    if (n - q < plen + l + 5) return 0;
    if (memcmp(p + q, prefix, plen) != 0) return 0;
    q += plen;
    if (memcmp(p + q, label, l) != 0) return 0;
    q += l;
    if (memcmp(p + q, "-----", 5) != 0) return 0;
    *pos = q + 5;
    return 1;
}

static int pem_decode(const char *label, const unsigned char *p, size_t n,
                      uint8_t *out, size_t outcap, size_t *outlen)
{
    size_t l = label_len(label), pos = 0, body, body_end, ndata = 0, npad = 0, need, i, o = 0;
    uint32_t acc = 0, tail;
    unsigned bits = 0, cls;
    unsigned char tail_ok;

    if (l == 0) return NC_KEYS_ERR_ARG;
    while (pos < n && is_space(p[pos])) pos++;
    if (!match_boundary(p, n, &pos, "-----BEGIN ", label, l)) return NC_KEYS_ERR_FORMAT;
    /* preeb *WSP eol */
    while (pos < n && (p[pos] == ' ' || p[pos] == '\t')) pos++;
    if (pos >= n || (p[pos] != '\r' && p[pos] != '\n')) return NC_KEYS_ERR_FORMAT;
    body = pos;

    /* pass 1: layout only (classes), no values */
    for (;; pos++) {
        if (pos >= n) return NC_KEYS_ERR_FORMAT; /* no END line */
        cls = char_class(p[pos]);
        if (cls == CL_DASH) break;
        if (cls == CL_SPACE) continue;
        if (cls == CL_DATA && npad == 0) {
            ndata++;
        } else if (cls == CL_PAD && npad < 2) {
            npad++;
        } else {
            return NC_KEYS_ERR_FORMAT; /* foreign character, data after '=', third '=' */
        }
    }
    body_end = pos;
    if (!match_boundary(p, n, &pos, "-----END ", label, l)) return NC_KEYS_ERR_FORMAT;
    while (pos < n && is_space(p[pos])) pos++;
    if (pos != n) return NC_KEYS_ERR_FORMAT; /* text after the block */

    if (ndata == 0 || ndata % 4 == 1 || npad != (4 - ndata % 4) % 4) return NC_KEYS_ERR_FORMAT;
    need = ndata / 4 * 3 + (ndata % 4 == 0 ? 0 : ndata % 4 - 1);
    if (outlen != NULL) *outlen = need;
    if (need > outcap) return NC_KEYS_ERR_BUFFER;

    /* pass 2: values, by arithmetic only */
    for (i = body; i < body_end; i++) {
        if (char_class(p[i]) != CL_DATA) continue;
        acc = (acc << 6) | b64_val(p[i]);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out[o++] = (uint8_t)(acc >> bits);
        }
    }
    /* the unused low bits of the last group must be zero (canonical base64) */
    tail = acc & ((1u << bits) - 1u);
    tail_ok = (unsigned char)(((tail | (0u - tail)) >> 31) ^ 1u);
    /* public: these 2 or 4 bits are not part of the encoded data; in a valid file they are
     * zero by definition, and whether the file is valid is public. */
    NC_CT_DECLASSIFY(&tail_ok, 1);
    nc_memzero(&acc, sizeof acc);
    nc_memzero(&tail, sizeof tail);
    if (!tail_ok || o != need) return NC_KEYS_ERR_FORMAT;
    return NC_OK;
}

int nc_keys_pem_decode(const char *label, const char *pem, size_t pemlen,
                       uint8_t *out, size_t outcap, size_t *outlen)
{
    int rc;
    size_t need = 0;
    if (outlen != NULL) *outlen = 0;
    if (out == NULL) return NC_KEYS_ERR_ARG;
    if (label == NULL || pem == NULL) {
        nc_memzero(out, outcap);
        return NC_KEYS_ERR_ARG;
    }
    rc = pem_decode(label, (const unsigned char *)pem, pemlen, out, outcap, &need);
    if (rc != NC_OK) {
        nc_memzero(out, outcap);
        if (rc != NC_KEYS_ERR_BUFFER) need = 0;
    }
    if (outlen != NULL) *outlen = need;
    return rc;
}
