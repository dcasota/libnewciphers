/* libnewciphers - nc_keys: minimal strict DER reader / writer (ITU-T X.690, DER subset)
 *
 * The reader handles untrusted input. Invariants kept everywhere:
 *   - r->pos <= r->len at all times; every index is compared with the remaining length
 *     BEFORE the octet is read; lengths are compared without additions that could wrap
 *     (always "n > len - pos", never "pos + n > len");
 *   - no recursion (nc_keys_der_check_tree keeps an explicit stack of fixed size);
 *   - every loop consumes at least one input octet per iteration or has a constant bound.
 * nc_keys_der_read looks only at tag and length octets, which are public also when the
 * content is a private key.
 */
#include "nc_keys.h"

void nc_keys_der_init(nc_keys_der_reader *r, const uint8_t *buf, size_t len)
{
    if (r == NULL) return;
    r->buf = buf;
    r->len = buf == NULL ? 0 : len;
    r->pos = 0;
}

int nc_keys_der_read(nc_keys_der_reader *r, uint8_t *tag, const uint8_t **val, size_t *vlen)
{
    size_t pos, n, i, nlen;
    uint8_t t, b;

    if (r == NULL || tag == NULL || val == NULL || vlen == NULL) return NC_KEYS_ERR_ARG;
    if (r->buf == NULL || r->pos > r->len) return NC_KEYS_ERR_FORMAT;
    pos = r->pos;
    if (r->len - pos < 2) return NC_KEYS_ERR_FORMAT; /* tag and first length octet */
    t = r->buf[pos++];
    if ((t & 0x1f) == 0x1f) return NC_KEYS_ERR_FORMAT; /* multi-octet tag: not used here */
    b = r->buf[pos++];
    if (b < 0x80) {
        n = b; /* short form */
    } else {
        nlen = (size_t)(b & 0x7f);
        /* 0x80 = indefinite form (BER only); more than 4 length octets: not supported */
        if (nlen == 0 || nlen > 4) return NC_KEYS_ERR_FORMAT;
        if (r->len - pos < nlen) return NC_KEYS_ERR_FORMAT;
        if (r->buf[pos] == 0) return NC_KEYS_ERR_FORMAT; /* leading zero: not minimal */
        n = 0;
        for (i = 0; i < nlen; i++) {
            if (n > (SIZE_MAX >> 8)) return NC_KEYS_ERR_FORMAT; /* only where size_t < 40 bits */
            n = (n << 8) | r->buf[pos++];
        }
        if (n < 0x80) return NC_KEYS_ERR_FORMAT; /* long form for a short length: not minimal */
    }
    if (n > r->len - pos) return NC_KEYS_ERR_FORMAT; /* content beyond the end of the input */
    *tag = t;
    *val = r->buf + pos;
    *vlen = n;
    r->pos = pos + n;
    return NC_OK;
}

int nc_keys_der_expect(nc_keys_der_reader *r, uint8_t tag, const uint8_t **val, size_t *vlen)
{
    nc_keys_der_reader save;
    uint8_t t;
    int rc;
    if (r == NULL) return NC_KEYS_ERR_ARG;
    save = *r;
    rc = nc_keys_der_read(r, &t, val, vlen);
    if (rc != NC_OK) return rc;
    if (t != tag) {
        *r = save;
        return NC_KEYS_ERR_FORMAT;
    }
    return NC_OK;
}

int nc_keys_der_at_end(const nc_keys_der_reader *r)
{
    return r != NULL && r->pos == r->len;
}

int nc_keys_der_get_uint(const uint8_t *val, size_t vlen, uint32_t *out)
{
    uint32_t v = 0;
    size_t i;
    if (val == NULL || out == NULL) return NC_KEYS_ERR_ARG;
    if (vlen == 0 || vlen > 4) return NC_KEYS_ERR_FORMAT;
    if (val[0] & 0x80) return NC_KEYS_ERR_FORMAT;                            /* negative */
    if (vlen > 1 && val[0] == 0 && !(val[1] & 0x80)) return NC_KEYS_ERR_FORMAT; /* not minimal */
    for (i = 0; i < vlen; i++) v = (v << 8) | val[i];
    *out = v;
    return NC_OK;
}

int nc_keys_der_check_oid(const uint8_t *val, size_t vlen)
{
    size_t i;
    int start = 1; /* at the first octet of a subidentifier */
    if (val == NULL) return NC_KEYS_ERR_ARG;
    if (vlen == 0) return NC_KEYS_ERR_FORMAT;
    for (i = 0; i < vlen; i++) {
        if (start && val[i] == 0x80) return NC_KEYS_ERR_FORMAT; /* leading zero septet */
        start = !(val[i] & 0x80);
    }
    return start ? NC_OK : NC_KEYS_ERR_FORMAT; /* last subidentifier must be complete */
}

int nc_keys_der_get_bits(const uint8_t *val, size_t vlen, const uint8_t **bits, size_t *nbytes,
                         unsigned *unused)
{
    unsigned u;
    if (val == NULL || bits == NULL || nbytes == NULL) return NC_KEYS_ERR_ARG;
    if (vlen == 0) return NC_KEYS_ERR_FORMAT;
    u = val[0];
    if (u > 7) return NC_KEYS_ERR_FORMAT;
    if (vlen == 1 && u != 0) return NC_KEYS_ERR_FORMAT;
    /* DER: unused bits are zero. Only reached with u != 0, which the key formats of this
     * library never have (they are rejected by the callers), so no key octet is inspected. */
    if (u != 0 && (val[vlen - 1] & ((1u << u) - 1u)) != 0) return NC_KEYS_ERR_FORMAT;
    *bits = val + 1;
    *nbytes = vlen - 1;
    if (unused != NULL) *unused = u;
    return NC_OK;
}

static int check_primitive(uint8_t tag, const uint8_t *val, size_t vlen)
{
    const uint8_t *bits;
    size_t nbytes;
    uint8_t cls = tag & 0xc0, num = tag & 0x1f;
    int cons = (tag & 0x20) != 0;

    if (cls != 0) return NC_OK; /* context / application / private: opaque when primitive */
    if (num == 0) return NC_KEYS_ERR_FORMAT; /* end-of-contents does not exist in DER */
    if (num == 16 || num == 17) return cons ? NC_OK : NC_KEYS_ERR_FORMAT; /* SEQUENCE, SET */
    if (num == 8 || num == 11) return cons ? NC_OK : NC_KEYS_ERR_FORMAT;  /* EXTERNAL, EMBEDDED PDV */
    if (cons) return NC_KEYS_ERR_FORMAT; /* DER: every other universal type is primitive */
    switch (num) {
    case 1: /* BOOLEAN */
        return (vlen == 1 && (val[0] == 0x00 || val[0] == 0xff)) ? NC_OK : NC_KEYS_ERR_FORMAT;
    case 2: /* INTEGER (any size): non-empty and minimal */
    case 10: /* ENUMERATED */
        if (vlen == 0) return NC_KEYS_ERR_FORMAT;
        if (vlen > 1 && ((val[0] == 0x00 && !(val[1] & 0x80)) || (val[0] == 0xff && (val[1] & 0x80))))
            return NC_KEYS_ERR_FORMAT;
        return NC_OK;
    case 3:
        return nc_keys_der_get_bits(val, vlen, &bits, &nbytes, NULL);
    case 5:
        return vlen == 0 ? NC_OK : NC_KEYS_ERR_FORMAT;
    case 6:
        return nc_keys_der_check_oid(val, vlen);
    default:
        return NC_OK;
    }
}

int nc_keys_der_check_tree(const uint8_t *buf, size_t len)
{
    /* end[d] = offset at which the constructed element of depth d ends; end[0] = len */
    size_t end[NC_KEYS_DER_MAX_DEPTH + 1];
    unsigned depth = 0;
    nc_keys_der_reader r;
    uint8_t tag;
    const uint8_t *val;
    size_t vlen;
    int rc;

    if (buf == NULL && len != 0) return NC_KEYS_ERR_ARG;
    nc_keys_der_init(&r, buf, len);
    end[0] = r.len;
    for (;;) {
        /* leave every element that is complete (terminates: depth only decreases here) */
        while (depth > 0 && r.pos == end[depth]) depth--;
        if (depth == 0 && r.pos == r.len) return NC_OK;
        /* each iteration below consumes at least two octets or returns */
        rc = nc_keys_der_read(&r, &tag, &val, &vlen);
        if (rc != NC_OK) return rc;
        if (r.pos > end[depth]) return NC_KEYS_ERR_FORMAT; /* child longer than its parent */
        rc = check_primitive(tag, val, vlen);
        if (rc != NC_OK) return rc;
        if (tag & 0x20) { /* constructed: descend into the content */
            if (depth == NC_KEYS_DER_MAX_DEPTH) return NC_KEYS_ERR_FORMAT;
            depth++;
            end[depth] = r.pos;
            r.pos -= vlen; /* back to the start of the content (vlen <= r.pos by construction) */
        }
    }
}

size_t nc_keys_der_tlv_len(size_t content_len)
{
    size_t h;
    if (content_len > 0xffffffffu) return 0;
    h = content_len < 0x80 ? 2 : content_len <= 0xff ? 3 : content_len <= 0xffff ? 4 :
        content_len <= 0xffffff ? 5 : 6;
    if (content_len > SIZE_MAX - h) return 0;
    return h + content_len;
}

int nc_keys_der_put_header(uint8_t *out, size_t outcap, size_t *pos, uint8_t tag, size_t content_len)
{
    size_t total = nc_keys_der_tlv_len(content_len), h, p;
    unsigned nlen, i;
    if (out == NULL || pos == NULL) return NC_KEYS_ERR_ARG;
    if (total == 0 || (tag & 0x1f) == 0x1f) return NC_KEYS_ERR_ARG;
    h = total - content_len;
    p = *pos;
    if (p > outcap || h > outcap - p) return NC_KEYS_ERR_BUFFER;
    out[p++] = tag;
    if (h == 2) {
        out[p++] = (uint8_t)content_len;
    } else {
        nlen = (unsigned)(h - 2);
        out[p++] = (uint8_t)(0x80 | nlen);
        for (i = nlen; i > 0; i--) out[p++] = (uint8_t)((uint64_t)content_len >> (8 * (i - 1)));
    }
    *pos = p;
    return NC_OK;
}

int nc_keys_der_put_bytes(uint8_t *out, size_t outcap, size_t *pos, const uint8_t *p, size_t n)
{
    size_t i, q;
    if (out == NULL || pos == NULL || (p == NULL && n != 0)) return NC_KEYS_ERR_ARG;
    q = *pos;
    if (q > outcap || n > outcap - q) return NC_KEYS_ERR_BUFFER;
    for (i = 0; i < n; i++) out[q + i] = p[i];
    *pos = q + n;
    return NC_OK;
}
