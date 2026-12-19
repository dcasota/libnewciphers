/* libnewciphers - nc_keys: SubjectPublicKeyInfo (RFC 5280), PKCS#8 / OneAsymmetricKey
 * (RFC 5958) with the key formats of RFC 9935 (ML-KEM), RFC 9881 (ML-DSA), RFC 9909 (SLH-DSA)
 * and RFC 8410 (X25519, Ed25519), and the library's own raw container.
 *
 * Private-key octets are only ever copied (nc_keys_der_put_bytes) or pointed at; all
 * decisions are taken on tags, lengths and object identifiers.
 */
#include <string.h>
#include "nc_keys.h"

/* ---- AlgorithmIdentifier ---- */

/* SEQUENCE { OBJECT IDENTIFIER oid }  -- parameters absent */
static size_t algid_len(const nc_keys_alg_info *a)
{
    return nc_keys_der_tlv_len(nc_keys_der_tlv_len(a->oid_len));
}

static int put_algid(uint8_t *out, size_t cap, size_t *pos, const nc_keys_alg_info *a)
{
    int rc = nc_keys_der_put_header(out, cap, pos, NC_KEYS_DER_SEQUENCE, nc_keys_der_tlv_len(a->oid_len));
    if (rc == NC_OK) rc = nc_keys_der_put_header(out, cap, pos, NC_KEYS_DER_OID, a->oid_len);
    if (rc == NC_OK) rc = nc_keys_der_put_bytes(out, cap, pos, a->oid, a->oid_len);
    return rc;
}

/* content of an AlgorithmIdentifier SEQUENCE -> oid and optional parameters element */
static int parse_algid(const uint8_t *val, size_t vlen, const uint8_t **oid, size_t *oid_len,
                       const uint8_t **params, size_t *params_len)
{
    nc_keys_der_reader r;
    uint8_t tag;
    const uint8_t *v;
    size_t n, start;
    int rc;

    nc_keys_der_init(&r, val, vlen);
    rc = nc_keys_der_expect(&r, NC_KEYS_DER_OID, oid, oid_len);
    if (rc != NC_OK) return rc;
    rc = nc_keys_der_check_oid(*oid, *oid_len);
    if (rc != NC_OK) return rc;
    *params = NULL;
    *params_len = 0;
    if (!nc_keys_der_at_end(&r)) {
        start = r.pos;
        rc = nc_keys_der_read(&r, &tag, &v, &n);
        if (rc != NC_OK) return rc;
        if (!nc_keys_der_at_end(&r)) return NC_KEYS_ERR_FORMAT;
        rc = nc_keys_der_check_tree(val + start, r.pos - start); /* parameters are public */
        if (rc != NC_OK) return rc;
        *params = val + start;
        *params_len = r.pos - start;
    }
    return NC_OK;
}

/* ---- SubjectPublicKeyInfo ---- */

int nc_keys_spki_parse(const uint8_t *der, size_t derlen, nc_keys_spki_raw *out)
{
    nc_keys_der_reader top, r;
    const uint8_t *seq, *alg, *bits;
    size_t seqlen, alglen, bitslen;
    int rc;

    if (out == NULL) return NC_KEYS_ERR_ARG;
    memset(out, 0, sizeof *out);
    if (der == NULL) return NC_KEYS_ERR_ARG;
    nc_keys_der_init(&top, der, derlen);
    rc = nc_keys_der_expect(&top, NC_KEYS_DER_SEQUENCE, &seq, &seqlen);
    if (rc != NC_OK) return rc;
    if (!nc_keys_der_at_end(&top)) return NC_KEYS_ERR_FORMAT; /* trailing data */
    nc_keys_der_init(&r, seq, seqlen);
    rc = nc_keys_der_expect(&r, NC_KEYS_DER_SEQUENCE, &alg, &alglen);
    if (rc == NC_OK) rc = parse_algid(alg, alglen, &out->oid, &out->oid_len, &out->params, &out->params_len);
    if (rc == NC_OK) rc = nc_keys_der_expect(&r, NC_KEYS_DER_BIT_STRING, &bits, &bitslen);
    if (rc == NC_OK) rc = nc_keys_der_get_bits(bits, bitslen, &out->key, &out->key_len, &out->unused_bits);
    if (rc == NC_OK && !nc_keys_der_at_end(&r)) rc = NC_KEYS_ERR_FORMAT;
    if (rc != NC_OK) memset(out, 0, sizeof *out);
    return rc;
}

static const nc_keys_alg_info *std_alg(nc_keys_alg alg)
{
    const nc_keys_alg_info *a = nc_keys_alg_get(alg);
    return (a != NULL && a->oid != NULL && a->sk_format != NC_KEYS_SKFMT_NONE) ? a : NULL;
}

/* a + b, 0 if a or b is 0 (error marker) or the sum overflows */
static size_t add(size_t a, size_t b)
{
    return (a == 0 || b == 0 || a > SIZE_MAX - b) ? 0 : a + b;
}

size_t nc_keys_spki_len(nc_keys_alg alg)
{
    const nc_keys_alg_info *a = std_alg(alg);
    if (a == NULL) return 0;
    return nc_keys_der_tlv_len(add(algid_len(a), nc_keys_der_tlv_len(1 + a->pk_len)));
}

int nc_keys_spki_encode(nc_keys_alg alg, const uint8_t *pk, size_t pklen,
                        uint8_t *out, size_t outcap, size_t *outlen)
{
    const nc_keys_alg_info *a = std_alg(alg);
    size_t total, pos = 0;
    static const uint8_t zero = 0;
    int rc;

    if (outlen != NULL) *outlen = 0;
    if (pk == NULL || out == NULL) return NC_KEYS_ERR_ARG;
    if (a == NULL) return nc_keys_alg_get(alg) == NULL ? NC_KEYS_ERR_ARG : NC_KEYS_ERR_UNSUPPORTED;
    if (pklen != a->pk_len) return NC_KEYS_ERR_LENGTH;
    total = nc_keys_spki_len(alg);
    if (total == 0) return NC_KEYS_ERR_ARG;
    if (outcap < total) {
        if (outlen != NULL) *outlen = total;
        return NC_KEYS_ERR_BUFFER;
    }
    rc = nc_keys_der_put_header(out, outcap, &pos, NC_KEYS_DER_SEQUENCE,
                                algid_len(a) + nc_keys_der_tlv_len(1 + pklen));
    if (rc == NC_OK) rc = put_algid(out, outcap, &pos, a);
    if (rc == NC_OK) rc = nc_keys_der_put_header(out, outcap, &pos, NC_KEYS_DER_BIT_STRING, 1 + pklen);
    if (rc == NC_OK) rc = nc_keys_der_put_bytes(out, outcap, &pos, &zero, 1); /* no unused bits */
    if (rc == NC_OK) rc = nc_keys_der_put_bytes(out, outcap, &pos, pk, pklen);
    if (rc == NC_OK && pos != total) rc = NC_KEYS_ERR_ARG;
    if (rc == NC_OK && outlen != NULL) *outlen = total;
    return rc;
}

int nc_keys_spki_decode(const uint8_t *der, size_t derlen, nc_keys_alg *alg,
                        const uint8_t **pk, size_t *pklen)
{
    nc_keys_spki_raw raw;
    const nc_keys_alg_info *a;
    int rc;

    if (alg != NULL) *alg = NC_KEYS_ALG_NONE;
    if (pk != NULL) *pk = NULL;
    if (pklen != NULL) *pklen = 0;
    if (der == NULL || alg == NULL || pk == NULL || pklen == NULL) return NC_KEYS_ERR_ARG;
    rc = nc_keys_spki_parse(der, derlen, &raw);
    if (rc != NC_OK) return rc;
    a = std_alg(nc_keys_alg_from_oid(raw.oid, raw.oid_len));
    if (a == NULL) return NC_KEYS_ERR_UNSUPPORTED;
    if (raw.params != NULL) return NC_KEYS_ERR_FORMAT; /* parameters MUST be absent */
    if (raw.unused_bits != 0) return NC_KEYS_ERR_FORMAT;
    if (raw.key_len != a->pk_len) return NC_KEYS_ERR_LENGTH;
    *alg = a->id;
    *pk = raw.key;
    *pklen = raw.key_len;
    return NC_OK;
}

/* ---- PKCS#8 / OneAsymmetricKey ---- */

int nc_keys_pkcs8_parse(const uint8_t *der, size_t derlen, nc_keys_pkcs8_raw *out)
{
    nc_keys_der_reader top, r;
    const uint8_t *seq, *v;
    size_t seqlen, n;
    uint8_t tag;
    unsigned unused = 0;
    int rc;

    if (out == NULL) return NC_KEYS_ERR_ARG;
    memset(out, 0, sizeof *out);
    if (der == NULL) return NC_KEYS_ERR_ARG;
    nc_keys_der_init(&top, der, derlen);
    rc = nc_keys_der_expect(&top, NC_KEYS_DER_SEQUENCE, &seq, &seqlen);
    if (rc != NC_OK) return rc;
    if (!nc_keys_der_at_end(&top)) return NC_KEYS_ERR_FORMAT; /* trailing data */
    nc_keys_der_init(&r, seq, seqlen);

    rc = nc_keys_der_expect(&r, NC_KEYS_DER_INTEGER, &v, &n);
    if (rc == NC_OK) rc = nc_keys_der_get_uint(v, n, &out->version);
    if (rc == NC_OK && out->version > 1) rc = NC_KEYS_ERR_FORMAT;
    if (rc == NC_OK) rc = nc_keys_der_expect(&r, NC_KEYS_DER_SEQUENCE, &v, &n);
    if (rc == NC_OK) rc = parse_algid(v, n, &out->oid, &out->oid_len, &out->params, &out->params_len);
    if (rc == NC_OK) rc = nc_keys_der_expect(&r, NC_KEYS_DER_OCTET_STRING, &out->private_key, &out->private_key_len);
    if (rc != NC_OK) goto fail;

    if (!nc_keys_der_at_end(&r)) {
        int have = 1; /* an element has been read and not yet consumed */
        rc = nc_keys_der_read(&r, &tag, &v, &n);
        if (rc != NC_OK) goto fail;
        if (tag == NC_KEYS_DER_CTX_CONS(0)) { /* attributes [0] IMPLICIT SET OF Attribute */
            rc = nc_keys_der_check_tree(v, n);
            if (rc != NC_OK) goto fail;
            out->attributes = v;
            out->attributes_len = n;
            have = 0;
            if (!nc_keys_der_at_end(&r)) {
                rc = nc_keys_der_read(&r, &tag, &v, &n);
                if (rc != NC_OK) goto fail;
                have = 1;
            }
        }
        if (have && tag == NC_KEYS_DER_CTX(1)) { /* publicKey [1] IMPLICIT BIT STRING */
            rc = nc_keys_der_get_bits(v, n, &out->public_key, &out->public_key_len, &unused);
            if (rc != NC_OK) goto fail;
            if (unused != 0) { rc = NC_KEYS_ERR_FORMAT; goto fail; }
            have = 0;
        }
        if (have || !nc_keys_der_at_end(&r)) { rc = NC_KEYS_ERR_FORMAT; goto fail; } /* unknown field */
    }
    /* RFC 5958 section 2: v2 if publicKey is present, else v1 */
    if ((out->version == 1) != (out->public_key != NULL)) { rc = NC_KEYS_ERR_FORMAT; goto fail; }
    return NC_OK;
fail:
    memset(out, 0, sizeof *out);
    return rc;
}

/* Check a key description and compute the size of the content of the privateKey OCTET
 * STRING. Returns 0 or an error code. */
static int private_shape(const nc_keys_private *k, const nc_keys_alg_info **info, size_t *inner)
{
    const nc_keys_alg_info *a;
    int need_seed, need_key;
    size_t n;

    if (k == NULL) return NC_KEYS_ERR_ARG;
    a = nc_keys_alg_get(k->alg);
    if (a == NULL) return NC_KEYS_ERR_ARG;
    if (std_alg(k->alg) == NULL) return NC_KEYS_ERR_UNSUPPORTED;
    if (a->sk_format == NC_KEYS_SKFMT_SEED_CHOICE) {
        if (k->form != NC_KEYS_FORM_SEED && k->form != NC_KEYS_FORM_EXPANDED && k->form != NC_KEYS_FORM_BOTH)
            return NC_KEYS_ERR_ARG;
    } else if (k->form != NC_KEYS_FORM_RAW) {
        return NC_KEYS_ERR_ARG;
    }
    need_seed = k->form == NC_KEYS_FORM_SEED || k->form == NC_KEYS_FORM_BOTH;
    need_key = k->form != NC_KEYS_FORM_SEED;
    if ((k->seed != NULL) != need_seed || (k->key != NULL) != need_key) return NC_KEYS_ERR_ARG;
    if (!need_seed && k->seed_len != 0) return NC_KEYS_ERR_ARG;
    if (!need_key && k->key_len != 0) return NC_KEYS_ERR_ARG;
    if (need_seed && k->seed_len != a->seed_len) return NC_KEYS_ERR_LENGTH;
    if (need_key && k->key_len != a->sk_len) return NC_KEYS_ERR_LENGTH;
    if (k->pub == NULL ? k->pub_len != 0 : k->pub_len != a->pk_len) return NC_KEYS_ERR_LENGTH;
    if (k->has_attributes) return NC_KEYS_ERR_ARG;

    switch (k->form) {
    case NC_KEYS_FORM_SEED:
        n = nc_keys_der_tlv_len(a->seed_len);
        break;
    case NC_KEYS_FORM_EXPANDED:
        n = nc_keys_der_tlv_len(a->sk_len);
        break;
    case NC_KEYS_FORM_BOTH:
        n = nc_keys_der_tlv_len(add(nc_keys_der_tlv_len(a->seed_len), nc_keys_der_tlv_len(a->sk_len)));
        break;
    default: /* RAW */
        n = a->sk_format == NC_KEYS_SKFMT_CURVE ? nc_keys_der_tlv_len(a->sk_len) : a->sk_len;
        break;
    }
    if (n == 0) return NC_KEYS_ERR_ARG;
    *info = a;
    *inner = n;
    return NC_OK;
}

/* size of the content of the outer SEQUENCE */
static size_t pkcs8_body_len(const nc_keys_private *k, const nc_keys_alg_info *a, size_t inner)
{
    size_t n = add(add(3, algid_len(a)), nc_keys_der_tlv_len(inner));
    if (k->pub != NULL) n = add(n, nc_keys_der_tlv_len(1 + a->pk_len));
    return n;
}

size_t nc_keys_pkcs8_len(const nc_keys_private *key)
{
    const nc_keys_alg_info *a;
    size_t inner;
    if (private_shape(key, &a, &inner) != NC_OK) return 0;
    return nc_keys_der_tlv_len(pkcs8_body_len(key, a, inner));
}

int nc_keys_pkcs8_encode(const nc_keys_private *key, uint8_t *out, size_t outcap, size_t *outlen)
{
    const nc_keys_alg_info *a = NULL;
    size_t inner = 0, body, total, pos = 0;
    uint8_t ver[3] = {NC_KEYS_DER_INTEGER, 1, 0};
    static const uint8_t zero = 0;
    int rc;

    if (outlen != NULL) *outlen = 0;
    if (out == NULL) return NC_KEYS_ERR_ARG;
    rc = private_shape(key, &a, &inner);
    if (rc != NC_OK) goto fail;
    body = pkcs8_body_len(key, a, inner);
    total = nc_keys_der_tlv_len(body);
    if (total == 0) { rc = NC_KEYS_ERR_ARG; goto fail; }
    if (outcap < total) {
        if (outlen != NULL) *outlen = total;
        rc = NC_KEYS_ERR_BUFFER;
        goto fail;
    }
    ver[2] = key->pub != NULL ? 1 : 0;
    rc = nc_keys_der_put_header(out, outcap, &pos, NC_KEYS_DER_SEQUENCE, body);
    if (rc == NC_OK) rc = nc_keys_der_put_bytes(out, outcap, &pos, ver, 3);
    if (rc == NC_OK) rc = put_algid(out, outcap, &pos, a);
    if (rc == NC_OK) rc = nc_keys_der_put_header(out, outcap, &pos, NC_KEYS_DER_OCTET_STRING, inner);
    if (rc != NC_OK) goto fail;
    switch (key->form) {
    case NC_KEYS_FORM_SEED: /* seed [0] IMPLICIT OCTET STRING */
        rc = nc_keys_der_put_header(out, outcap, &pos, NC_KEYS_DER_CTX(0), a->seed_len);
        if (rc == NC_OK) rc = nc_keys_der_put_bytes(out, outcap, &pos, key->seed, a->seed_len);
        break;
    case NC_KEYS_FORM_EXPANDED: /* expandedKey OCTET STRING */
        rc = nc_keys_der_put_header(out, outcap, &pos, NC_KEYS_DER_OCTET_STRING, a->sk_len);
        if (rc == NC_OK) rc = nc_keys_der_put_bytes(out, outcap, &pos, key->key, a->sk_len);
        break;
    case NC_KEYS_FORM_BOTH: /* both SEQUENCE { seed OCTET STRING, expandedKey OCTET STRING } */
        rc = nc_keys_der_put_header(out, outcap, &pos, NC_KEYS_DER_SEQUENCE,
                                    nc_keys_der_tlv_len(a->seed_len) + nc_keys_der_tlv_len(a->sk_len));
        if (rc == NC_OK) rc = nc_keys_der_put_header(out, outcap, &pos, NC_KEYS_DER_OCTET_STRING, a->seed_len);
        if (rc == NC_OK) rc = nc_keys_der_put_bytes(out, outcap, &pos, key->seed, a->seed_len);
        if (rc == NC_OK) rc = nc_keys_der_put_header(out, outcap, &pos, NC_KEYS_DER_OCTET_STRING, a->sk_len);
        if (rc == NC_OK) rc = nc_keys_der_put_bytes(out, outcap, &pos, key->key, a->sk_len);
        break;
    default: /* RAW */
        if (a->sk_format == NC_KEYS_SKFMT_CURVE) /* CurvePrivateKey ::= OCTET STRING */
            rc = nc_keys_der_put_header(out, outcap, &pos, NC_KEYS_DER_OCTET_STRING, a->sk_len);
        if (rc == NC_OK) rc = nc_keys_der_put_bytes(out, outcap, &pos, key->key, a->sk_len);
        break;
    }
    if (rc == NC_OK && key->pub != NULL) { /* publicKey [1] IMPLICIT BIT STRING */
        rc = nc_keys_der_put_header(out, outcap, &pos, NC_KEYS_DER_CTX(1), 1 + a->pk_len);
        if (rc == NC_OK) rc = nc_keys_der_put_bytes(out, outcap, &pos, &zero, 1);
        if (rc == NC_OK) rc = nc_keys_der_put_bytes(out, outcap, &pos, key->pub, a->pk_len);
    }
    if (rc == NC_OK && pos != total) rc = NC_KEYS_ERR_ARG;
    if (rc != NC_OK) goto fail;
    if (outlen != NULL) *outlen = total;
    return NC_OK;
fail:
    nc_memzero(out, outcap);
    return rc;
}

int nc_keys_pkcs8_decode(const uint8_t *der, size_t derlen, nc_keys_private *out)
{
    nc_keys_pkcs8_raw raw;
    const nc_keys_alg_info *a;
    nc_keys_der_reader r, s;
    nc_keys_private k;
    const uint8_t *v;
    size_t n;
    uint8_t tag;
    int rc;

    if (out == NULL) return NC_KEYS_ERR_ARG;
    memset(out, 0, sizeof *out);
    if (der == NULL) return NC_KEYS_ERR_ARG;
    rc = nc_keys_pkcs8_parse(der, derlen, &raw);
    if (rc != NC_OK) return rc;
    a = std_alg(nc_keys_alg_from_oid(raw.oid, raw.oid_len));
    if (a == NULL) return NC_KEYS_ERR_UNSUPPORTED;
    if (raw.params != NULL) return NC_KEYS_ERR_FORMAT; /* parameters MUST be absent */
    memset(&k, 0, sizeof k);
    k.alg = a->id;
    k.has_attributes = raw.attributes != NULL;
    if (raw.public_key != NULL) {
        if (raw.public_key_len != a->pk_len) return NC_KEYS_ERR_LENGTH;
        k.pub = raw.public_key;
        k.pub_len = raw.public_key_len;
    }

    if (a->sk_format == NC_KEYS_SKFMT_RAW) {
        if (raw.private_key_len != a->sk_len) return NC_KEYS_ERR_LENGTH;
        k.form = NC_KEYS_FORM_RAW;
        k.key = raw.private_key;
        k.key_len = raw.private_key_len;
    } else {
        /* one element, selected by its tag, covering the OCTET STRING exactly */
        nc_keys_der_init(&r, raw.private_key, raw.private_key_len);
        rc = nc_keys_der_read(&r, &tag, &v, &n);
        if (rc != NC_OK) return rc;
        if (!nc_keys_der_at_end(&r)) return NC_KEYS_ERR_FORMAT;
        if (a->sk_format == NC_KEYS_SKFMT_CURVE) {
            if (tag != NC_KEYS_DER_OCTET_STRING) return NC_KEYS_ERR_FORMAT;
            if (n != a->sk_len) return NC_KEYS_ERR_LENGTH;
            k.form = NC_KEYS_FORM_RAW;
            k.key = v;
            k.key_len = n;
        } else if (tag == NC_KEYS_DER_CTX(0)) {
            if (n != a->seed_len) return NC_KEYS_ERR_LENGTH;
            k.form = NC_KEYS_FORM_SEED;
            k.seed = v;
            k.seed_len = n;
        } else if (tag == NC_KEYS_DER_OCTET_STRING) {
            if (n != a->sk_len) return NC_KEYS_ERR_LENGTH;
            k.form = NC_KEYS_FORM_EXPANDED;
            k.key = v;
            k.key_len = n;
        } else if (tag == NC_KEYS_DER_SEQUENCE) {
            nc_keys_der_init(&s, v, n);
            rc = nc_keys_der_expect(&s, NC_KEYS_DER_OCTET_STRING, &k.seed, &k.seed_len);
            if (rc == NC_OK) rc = nc_keys_der_expect(&s, NC_KEYS_DER_OCTET_STRING, &k.key, &k.key_len);
            if (rc != NC_OK) return rc;
            if (!nc_keys_der_at_end(&s)) return NC_KEYS_ERR_FORMAT;
            if (k.seed_len != a->seed_len || k.key_len != a->sk_len) return NC_KEYS_ERR_LENGTH;
            k.form = NC_KEYS_FORM_BOTH;
        } else {
            return NC_KEYS_ERR_FORMAT;
        }
    }
    *out = k;
    return NC_OK;
}

/* ---- raw container (not a standard) ---- */

static const uint8_t RAW_MAGIC[4] = {'N', 'C', 'R', 'K'};

size_t nc_keys_raw_len(size_t keylen)
{
    if (keylen == 0 || keylen > 0xffffffffu || keylen > SIZE_MAX - NC_KEYS_RAW_HEADERBYTES) return 0;
    return keylen + NC_KEYS_RAW_HEADERBYTES;
}

/* is keylen a valid length of a public / private key of a? (lengths are public) */
static int raw_len_ok(const nc_keys_alg_info *a, int is_private, size_t keylen)
{
    if (!is_private) return keylen == a->pk_len;
    return keylen == a->sk_len || (a->seed_len != 0 && keylen == a->seed_len);
}

int nc_keys_raw_encode(nc_keys_alg alg, int is_private, const uint8_t *key, size_t keylen,
                       uint8_t *out, size_t outcap, size_t *outlen)
{
    const nc_keys_alg_info *a = nc_keys_alg_get(alg);
    size_t total = nc_keys_raw_len(keylen), i;
    int rc = NC_OK;

    if (outlen != NULL) *outlen = 0;
    if (out == NULL) return NC_KEYS_ERR_ARG;
    if (key == NULL || a == NULL || (is_private != 0 && is_private != 1)) rc = NC_KEYS_ERR_ARG;
    else if (total == 0 || !raw_len_ok(a, is_private, keylen)) rc = NC_KEYS_ERR_LENGTH;
    else if (outcap < total) {
        if (outlen != NULL) *outlen = total;
        rc = NC_KEYS_ERR_BUFFER;
    }
    if (rc != NC_OK) {
        nc_memzero(out, outcap);
        return rc;
    }
    memcpy(out, RAW_MAGIC, 4);
    out[4] = 1;
    out[5] = is_private ? 2 : 1;
    out[6] = (uint8_t)((unsigned)a->id >> 8);
    out[7] = (uint8_t)a->id;
    out[8] = (uint8_t)((uint64_t)keylen >> 24);
    out[9] = (uint8_t)(keylen >> 16);
    out[10] = (uint8_t)(keylen >> 8);
    out[11] = (uint8_t)keylen;
    for (i = 0; i < keylen; i++) out[NC_KEYS_RAW_HEADERBYTES + i] = key[i];
    if (outlen != NULL) *outlen = total;
    return NC_OK;
}

int nc_keys_raw_decode(const uint8_t *in, size_t inlen, nc_keys_alg *alg, int *is_private,
                       const uint8_t **key, size_t *keylen)
{
    const nc_keys_alg_info *a;
    size_t n;
    int priv;

    if (alg != NULL) *alg = NC_KEYS_ALG_NONE;
    if (key != NULL) *key = NULL;
    if (keylen != NULL) *keylen = 0;
    if (in == NULL || alg == NULL || is_private == NULL || key == NULL || keylen == NULL) return NC_KEYS_ERR_ARG;
    *is_private = 0;
    if (inlen < NC_KEYS_RAW_HEADERBYTES) return NC_KEYS_ERR_FORMAT;
    if (memcmp(in, RAW_MAGIC, 4) != 0 || in[4] != 1 || (in[5] != 1 && in[5] != 2)) return NC_KEYS_ERR_FORMAT;
    priv = in[5] == 2;
    a = nc_keys_alg_get((nc_keys_alg)(((unsigned)in[6] << 8) | in[7]));
    if (a == NULL) return NC_KEYS_ERR_UNSUPPORTED;
    n = ((size_t)in[8] << 24) | ((size_t)in[9] << 16) | ((size_t)in[10] << 8) | in[11];
    if (n != inlen - NC_KEYS_RAW_HEADERBYTES) return NC_KEYS_ERR_FORMAT; /* truncated or trailing data */
    if (!raw_len_ok(a, priv, n)) return NC_KEYS_ERR_LENGTH;
    *alg = a->id;
    *is_private = priv;
    *key = in + NC_KEYS_RAW_HEADERBYTES;
    *keylen = n;
    return NC_OK;
}
