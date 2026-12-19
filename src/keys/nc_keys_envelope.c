/* libnewciphers - nc_keys: envelope encryption of keys, wrapped-key container, re-wrap
 *
 * Library libnc_keys_envelope (nc_keys + nc_hpke + nc_aead + nc_hash). Format and security
 * argument: include/nc_keys.h and src/keys/README.md.
 *
 * Rules of this file:
 *   - the container is untrusted input: every length field is bounded and compared with the
 *     remaining input before it is used; sums are formed only from bounded terms;
 *   - nothing is released before it is authenticated; every failure wipes the output;
 *   - no allocation: the caller's output buffer is the only working memory;
 *   - control flow depends on public data only (header fields, lengths, verdicts).
 */
#include <string.h>
#include "nc_keys.h"
#include "nc_aead.h"
#include "nc_hash.h"
#include "nc_hpke.h"
#include "nc_ct.h"

#define FIXED   NC_KEYS_WRAP_FIXEDBYTES
#define BIND    NC_KEYS_WRAP_BINDBYTES
#define MAXKEY  NC_KEYS_WRAP_MAX_KEYBYTES
#define MAXID   NC_KEYS_WRAP_MAX_IDBYTES
#define MAXHDR  (FIXED + 2 * MAXID)
#define TAG     NC_HPKE_NT

static const uint8_t MAGIC[4] = {'N', 'C', 'W', 'K'};

static void put16(uint8_t *p, unsigned v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static unsigned get16(const uint8_t *p)
{
    return ((unsigned)p[0] << 8) | p[1];
}

/* 1 if a and b (n octets) differ. Constant time in the contents; the verdict is public. */
static int differ(const uint8_t *a, const uint8_t *b, size_t n)
{
    uint32_t d = 0;
    unsigned char r;
    size_t i;
    for (i = 0; i < n; i++) d |= (uint32_t)(a[i] ^ b[i]);
    r = (unsigned char)((d | (0u - d)) >> 31);
    /* public: accept / reject of the container (the header binding of a KWP container) */
    NC_CT_DECLASSIFY(&r, 1);
    return r;
}

/* KWP ciphertext length for n plaintext octets, n <= BIND + MAXKEY (no overflow) */
static size_t kwp_ct_len(size_t n)
{
    return (n + 7) / 8 * 8 + 8;
}

static int suite_ok(const nc_keys_suite *s, nc_hpke_suite *hs)
{
    hs->kem = s->kem;
    hs->kdf = s->kdf;
    hs->aead = s->aead;
    return nc_hpke_suite_is_supported(hs) && s->aead != NC_HPKE_AEAD_EXPORT_ONLY;
}

/* The wrapped octets must be what the header says they are. Looks at tags and lengths only. */
static int check_payload(unsigned key_alg, int key_form, const uint8_t *key, size_t keylen)
{
    const nc_keys_alg_info *a;
    nc_keys_private pk;
    nc_keys_alg alg;
    const uint8_t *raw;
    size_t rawlen;
    int is_private = 0, rc;

    if (key_form == NC_KEYS_KEYFORM_OPAQUE) return key_alg == 0 ? NC_OK : NC_KEYS_ERR_ARG;
    a = nc_keys_alg_get((nc_keys_alg)key_alg);
    if (a == NULL) return NC_KEYS_ERR_UNSUPPORTED;
    if (key_form == NC_KEYS_KEYFORM_PKCS8) {
        if (a->sk_format == NC_KEYS_SKFMT_NONE) return NC_KEYS_ERR_UNSUPPORTED;
        rc = nc_keys_pkcs8_decode(key, keylen, &pk);
        if (rc != NC_OK) return rc;
        return pk.alg == a->id ? NC_OK : NC_KEYS_ERR_FORMAT;
    }
    if (key_form == NC_KEYS_KEYFORM_RAW) {
        rc = nc_keys_raw_decode(key, keylen, &alg, &is_private, &raw, &rawlen);
        if (rc != NC_OK) return rc;
        return (alg == a->id && is_private) ? NC_OK : NC_KEYS_ERR_FORMAT;
    }
    return NC_KEYS_ERR_ARG;
}

int nc_keys_wrapped_parse(const uint8_t *in, size_t inlen, nc_keys_wrapped_info *info)
{
    nc_keys_wrapped_info w;
    nc_hpke_suite hs;
    const nc_keys_alg_info *a;
    size_t rest;

    if (info == NULL) return NC_KEYS_ERR_ARG;
    memset(info, 0, sizeof *info);
    if (in == NULL) return NC_KEYS_ERR_ARG;
    if (inlen < FIXED || memcmp(in, MAGIC, 4) != 0) return NC_KEYS_ERR_FORMAT;
    if (in[4] != NC_KEYS_WRAP_VERSION) return NC_KEYS_ERR_UNSUPPORTED;
    memset(&w, 0, sizeof w);
    w.version = in[4];
    w.method = in[5];
    w.suite.kem = (uint16_t)get16(in + 6);
    w.suite.kdf = (uint16_t)get16(in + 8);
    w.suite.aead = (uint16_t)get16(in + 10);
    w.key_alg = get16(in + 12);
    w.key_form = in[14];
    w.key_id_len = in[16];
    w.kek_id_len = in[17];
    w.enc_len = get16(in + 18);
    w.ct_len = ((size_t)in[20] << 24) | ((size_t)in[21] << 16) | ((size_t)in[22] << 8) | in[23];
    if (w.method != NC_KEYS_WRAP_KWP && w.method != NC_KEYS_WRAP_HPKE_BASE && w.method != NC_KEYS_WRAP_HPKE_PSK)
        return NC_KEYS_ERR_FORMAT;
    if (in[15] != 0) return NC_KEYS_ERR_FORMAT;
    if (w.key_form != NC_KEYS_KEYFORM_OPAQUE && w.key_form != NC_KEYS_KEYFORM_PKCS8 && w.key_form != NC_KEYS_KEYFORM_RAW)
        return NC_KEYS_ERR_FORMAT;
    if ((w.key_form == NC_KEYS_KEYFORM_OPAQUE) != (w.key_alg == 0)) return NC_KEYS_ERR_FORMAT;
    /* all terms are bounded (<= 24 + 255 + 255, <= 65535, <= 2^32 - 1): compare step by step */
    w.header_len = FIXED + w.key_id_len + w.kek_id_len;
    if (inlen < w.header_len) return NC_KEYS_ERR_FORMAT;
    rest = inlen - w.header_len;
    if (rest < w.enc_len) return NC_KEYS_ERR_FORMAT;
    rest -= w.enc_len;
    if (rest != w.ct_len) return NC_KEYS_ERR_FORMAT; /* truncated or trailing data */
    if (w.method == NC_KEYS_WRAP_KWP) {
        if (w.suite.kem != 0 || w.suite.kdf != 0 || w.suite.aead != 0 || w.enc_len != 0) return NC_KEYS_ERR_FORMAT;
        if (w.ct_len % 8 != 0 || w.ct_len < BIND + 16 || w.ct_len > BIND + MAXKEY + 16) return NC_KEYS_ERR_FORMAT;
        w.key_cap = w.ct_len - 8;
    } else {
        if (!suite_ok(&w.suite, &hs)) return NC_KEYS_ERR_UNSUPPORTED;
        if (w.enc_len != nc_hpke_kem_nenc(hs.kem)) return NC_KEYS_ERR_FORMAT;
        if (w.ct_len < TAG + 1 || w.ct_len > MAXKEY + TAG) return NC_KEYS_ERR_FORMAT;
        w.key_cap = w.ct_len - TAG;
    }
    if (w.key_alg != 0) {
        a = nc_keys_alg_get((nc_keys_alg)w.key_alg);
        if (a == NULL || (w.key_form == NC_KEYS_KEYFORM_PKCS8 && a->sk_format == NC_KEYS_SKFMT_NONE))
            return NC_KEYS_ERR_UNSUPPORTED;
    }
    w.key_id = in + FIXED;
    w.kek_id = w.key_id + w.key_id_len;
    w.enc = in + w.header_len;
    w.ct = w.enc + w.enc_len;
    *info = w;
    return NC_OK;
}

/* Validate `to` and compute the layout for a key of keylen octets. */
static int layout(const nc_keys_wrap_to *to, size_t key_id_len, size_t keylen,
                  nc_hpke_suite *hs, size_t *hlen, size_t *enc_len, size_t *ct_len)
{
    if (to == NULL) return NC_KEYS_ERR_ARG;
    if (keylen == 0 || keylen > MAXKEY) return NC_KEYS_ERR_LENGTH;
    if (key_id_len > MAXID || to->kek_id_len > MAXID) return NC_KEYS_ERR_LENGTH;
    if (to->kek_id == NULL && to->kek_id_len != 0) return NC_KEYS_ERR_ARG;
    *hlen = FIXED + key_id_len + to->kek_id_len;
    memset(hs, 0, sizeof *hs);
    if (to->method == NC_KEYS_WRAP_KWP) {
        if (to->kek == NULL) return NC_KEYS_ERR_ARG;
        *enc_len = 0;
        *ct_len = kwp_ct_len(BIND + keylen);
        return NC_OK;
    }
    if (to->method != NC_KEYS_WRAP_HPKE_BASE && to->method != NC_KEYS_WRAP_HPKE_PSK) return NC_KEYS_ERR_ARG;
    if (!suite_ok(&to->suite, hs)) return NC_KEYS_ERR_UNSUPPORTED;
    if (to->pk == NULL) return NC_KEYS_ERR_ARG;
    if (to->method == NC_KEYS_WRAP_HPKE_PSK) {
        if (to->psk == NULL || to->psk_id == NULL || to->psk_len == 0 || to->psk_id_len == 0) return NC_KEYS_ERR_ARG;
    } else if (to->psk != NULL || to->psk_id != NULL || to->psk_len != 0 || to->psk_id_len != 0) {
        return NC_KEYS_ERR_ARG; /* a PSK with the Base method: the caller meant the PSK mode */
    }
    *enc_len = nc_hpke_kem_nenc(hs->kem);
    if (*enc_len == 0 || *enc_len > 0xffff) return NC_KEYS_ERR_UNSUPPORTED;
    *ct_len = keylen + TAG;
    return NC_OK;
}

size_t nc_keys_wrapped_len(const nc_keys_wrap_to *to, size_t key_id_len, size_t keylen)
{
    nc_hpke_suite hs;
    size_t hlen, enc_len, ct_len;
    if (layout(to, key_id_len, keylen, &hs, &hlen, &enc_len, &ct_len) != NC_OK) return 0;
    return hlen + enc_len + ct_len; /* < 2^25: no overflow */
}

/* Wrap. `key` may lie inside `out` beyond the first `total` octets (re-wrap), never inside
 * them. Does not wipe on failure: the callers do. */
static int wrap_core(const nc_keys_wrap_to *to, unsigned key_alg, int key_form,
                     const uint8_t *key_id, size_t key_id_len,
                     const uint8_t *key, size_t keylen,
                     uint8_t *out, size_t outcap, size_t *total)
{
    nc_hpke_suite hs;
    size_t hlen, enc_len, ct_len, n, kwlen = 0;
    int rc;

    rc = layout(to, key_id_len, keylen, &hs, &hlen, &enc_len, &ct_len);
    if (rc != NC_OK) return rc;
    if (key_id == NULL && key_id_len != 0) return NC_KEYS_ERR_ARG;
    rc = check_payload(key_alg, key_form, key, keylen);
    if (rc != NC_OK) return rc;
    n = hlen + enc_len + ct_len;
    *total = n;
    if (outcap < n) return NC_KEYS_ERR_BUFFER;

    memcpy(out, MAGIC, 4);
    out[4] = NC_KEYS_WRAP_VERSION;
    out[5] = (uint8_t)to->method;
    put16(out + 6, hs.kem);
    put16(out + 8, hs.kdf);
    put16(out + 10, hs.aead);
    put16(out + 12, key_alg);
    out[14] = (uint8_t)key_form;
    out[15] = 0;
    out[16] = (uint8_t)key_id_len;
    out[17] = (uint8_t)to->kek_id_len;
    put16(out + 18, (unsigned)enc_len);
    out[20] = (uint8_t)(ct_len >> 24);
    out[21] = (uint8_t)(ct_len >> 16);
    out[22] = (uint8_t)(ct_len >> 8);
    out[23] = (uint8_t)ct_len;
    if (key_id_len) memcpy(out + FIXED, key_id, key_id_len);
    if (to->kek_id_len) memcpy(out + FIXED + key_id_len, to->kek_id, to->kek_id_len);

    if (to->method == NC_KEYS_WRAP_KWP) {
        /* plaintext = SHA-384(header) || key, built at the place of the ciphertext and
         * wrapped in place (ct_len >= BIND + keylen + 8) */
        uint8_t *p = out + hlen;
        if (nc_hash_sha384(p, out, hlen) != NC_OK) return NC_KEYS_ERR_ARG;
        memcpy(p + BIND, key, keylen);
        if (nc_aead_aes_kwp_wrap(to->kek, NC_KEYS_WRAP_KEKBYTES, p, BIND + keylen, p, &kwlen) != NC_OK ||
            kwlen != ct_len)
            return NC_KEYS_ERR_ARG;
        return NC_OK;
    }
    if (to->method == NC_KEYS_WRAP_HPKE_PSK)
        rc = nc_hpke_seal_psk(&hs, out + hlen, out + hlen + enc_len, to->pk, to->pk_len, out, hlen, out, hlen,
                              key, keylen, to->psk, to->psk_len, to->psk_id, to->psk_id_len);
    else
        rc = nc_hpke_seal(&hs, out + hlen, out + hlen + enc_len, to->pk, to->pk_len, out, hlen, out, hlen,
                          key, keylen);
    if (rc == NC_HPKE_ERR_RNG) return NC_KEYS_ERR_RNG;
    if (rc == NC_HPKE_ERR_UNSUPPORTED) return NC_KEYS_ERR_UNSUPPORTED;
    return rc == 0 ? NC_OK : NC_KEYS_ERR_ARG; /* invalid recipient key, PSK too short, ... */
}

int nc_keys_wrap(const nc_keys_wrap_to *to, const nc_keys_wrap_meta *meta,
                 const uint8_t *key, size_t keylen,
                 uint8_t *out, size_t outcap, size_t *outlen)
{
    size_t total = 0;
    int rc;

    if (outlen != NULL) *outlen = 0;
    if (out == NULL) return NC_KEYS_ERR_ARG;
    if (to == NULL || meta == NULL || key == NULL) {
        nc_memzero(out, outcap);
        return NC_KEYS_ERR_ARG;
    }
    rc = wrap_core(to, (unsigned)meta->key_alg, meta->key_form, meta->key_id, meta->key_id_len,
                   key, keylen, out, outcap, &total);
    if (rc != NC_OK) {
        nc_memzero(out, outcap);
        if (rc == NC_KEYS_ERR_BUFFER && outlen != NULL) *outlen = total;
        return rc;
    }
    if (outlen != NULL) *outlen = total;
    return NC_OK;
}

/* Unwrap the parsed container w (which points into `in`) to key[0..w->key_cap). Does not wipe
 * on failure beyond what the primitives do: the callers wipe. */
static int unwrap_core(const nc_keys_unwrap_with *with, const nc_keys_wrapped_info *w, const uint8_t *in,
                       uint8_t *key, size_t *keylen)
{
    nc_hpke_suite hs;
    uint8_t bind[BIND];
    size_t n = 0;
    int rc;

    *keylen = 0;
    if (w->method == NC_KEYS_WRAP_KWP) {
        /* the container must be of the kind the caller holds keys for */
        if (with->kek == NULL || with->sk != NULL || with->psk != NULL) return NC_KEYS_ERR_AUTH;
        if (nc_aead_aes_kwp_unwrap(with->kek, NC_KEYS_WRAP_KEKBYTES, w->ct, w->ct_len, key, &n) != NC_OK)
            return NC_KEYS_ERR_AUTH;
        if (n <= BIND || n > w->key_cap) return NC_KEYS_ERR_AUTH;
        if (nc_hash_sha384(bind, in, w->header_len) != NC_OK) return NC_KEYS_ERR_ARG;
        if (differ(bind, key, BIND)) return NC_KEYS_ERR_AUTH; /* header was changed */
        n -= BIND;
        memmove(key, key + BIND, n);
        nc_memzero(key + n, w->key_cap - n);
    } else {
        int want_psk = w->method == NC_KEYS_WRAP_HPKE_PSK;
        if (with->sk == NULL || with->kek != NULL || (with->psk != NULL) != want_psk) return NC_KEYS_ERR_AUTH;
        hs.kem = w->suite.kem;
        hs.kdf = w->suite.kdf;
        hs.aead = w->suite.aead;
        if (want_psk) {
            if (with->psk_id == NULL) return NC_KEYS_ERR_AUTH;
            rc = nc_hpke_open_psk(&hs, key, w->enc, w->enc_len, with->sk, with->sk_len, in, w->header_len,
                                  in, w->header_len, w->ct, w->ct_len, with->psk, with->psk_len,
                                  with->psk_id, with->psk_id_len);
        } else {
            rc = nc_hpke_open(&hs, key, w->enc, w->enc_len, with->sk, with->sk_len, in, w->header_len,
                              in, w->header_len, w->ct, w->ct_len);
        }
        if (rc != 0) return NC_KEYS_ERR_AUTH; /* wrong key, invalid enc, modified container */
        n = w->ct_len - TAG;
    }
    /* authenticated from here on; the content must be what the (authenticated) header says */
    if (check_payload(w->key_alg, w->key_form, key, n) != NC_OK) return NC_KEYS_ERR_FORMAT;
    *keylen = n;
    return NC_OK;
}

int nc_keys_unwrap(const nc_keys_unwrap_with *with, const uint8_t *in, size_t inlen,
                   uint8_t *key, size_t keycap, size_t *keylen, nc_keys_wrapped_info *info)
{
    nc_keys_wrapped_info w;
    size_t n = 0;
    int rc;

    if (keylen != NULL) *keylen = 0;
    if (info != NULL) memset(info, 0, sizeof *info);
    if (key == NULL) return NC_KEYS_ERR_ARG;
    if (with == NULL || in == NULL || keylen == NULL) {
        nc_memzero(key, keycap);
        return NC_KEYS_ERR_ARG;
    }
    rc = nc_keys_wrapped_parse(in, inlen, &w);
    if (rc == NC_OK && keycap < w.key_cap) {
        *keylen = w.key_cap;
        rc = NC_KEYS_ERR_BUFFER;
    }
    if (rc == NC_OK) rc = unwrap_core(with, &w, in, key, &n);
    if (rc != NC_OK) {
        nc_memzero(key, keycap);
        return rc;
    }
    *keylen = n;
    if (info != NULL) *info = w;
    return NC_OK;
}

size_t nc_keys_rewrap_bufsize(const nc_keys_wrap_to *to, const uint8_t *in, size_t inlen)
{
    nc_keys_wrapped_info w;
    size_t maxkey, total;
    if (to == NULL || in == NULL || nc_keys_wrapped_parse(in, inlen, &w) != NC_OK) return 0;
    /* largest key the container can hold */
    maxkey = w.method == NC_KEYS_WRAP_KWP ? w.key_cap - BIND : w.key_cap;
    if (maxkey == 0 || maxkey > MAXKEY) return 0;
    total = nc_keys_wrapped_len(to, w.key_id_len, maxkey);
    if (total == 0) return 0;
    return total + w.key_cap; /* both < 2^25 */
}

int nc_keys_rewrap(const nc_keys_unwrap_with *with, const nc_keys_wrap_to *to,
                   const uint8_t *in, size_t inlen,
                   uint8_t *out, size_t outcap, size_t *outlen)
{
    nc_keys_wrapped_info w;
    size_t need, n = 0, total = 0;
    uint8_t *scratch;
    int rc;

    if (outlen != NULL) *outlen = 0;
    if (out == NULL) return NC_KEYS_ERR_ARG;
    if (with == NULL || to == NULL || in == NULL) {
        nc_memzero(out, outcap);
        return NC_KEYS_ERR_ARG;
    }
    rc = nc_keys_wrapped_parse(in, inlen, &w);
    if (rc != NC_OK) goto fail;
    need = nc_keys_rewrap_bufsize(to, in, inlen);
    if (need == 0) { rc = NC_KEYS_ERR_ARG; goto fail; }
    if (outcap < need) {
        nc_memzero(out, outcap);
        if (outlen != NULL) *outlen = need;
        return NC_KEYS_ERR_BUFFER;
    }
    /* The key is unwrapped into the tail of the output buffer and wrapped from there into its
     * head; the two regions do not overlap (need = largest container + key_cap). */
    scratch = out + (need - w.key_cap);
    rc = unwrap_core(with, &w, in, scratch, &n);
    if (rc == NC_OK)
        rc = wrap_core(to, w.key_alg, w.key_form, w.key_id, w.key_id_len, scratch, n, out, need - w.key_cap, &total);
    if (rc != NC_OK) goto fail;
    nc_memzero(out + total, outcap - total); /* the key and everything behind the container */
    if (outlen != NULL) *outlen = total;
    return NC_OK;
fail:
    nc_memzero(out, outcap);
    return rc;
}

/* ---- plain AES-256-KWP ---- */

int nc_keys_kwp_wrap(const uint8_t kek[NC_KEYS_WRAP_KEKBYTES], const uint8_t *key, size_t keylen,
                     uint8_t *out, size_t outcap, size_t *outlen)
{
    size_t n = 0, need;
    if (outlen != NULL) *outlen = 0;
    if (out == NULL) return NC_KEYS_ERR_ARG;
    if (kek == NULL || key == NULL) {
        nc_memzero(out, outcap);
        return NC_KEYS_ERR_ARG;
    }
    if (keylen == 0 || keylen > MAXKEY) {
        nc_memzero(out, outcap);
        return NC_KEYS_ERR_LENGTH;
    }
    need = kwp_ct_len(keylen);
    if (outcap < need) {
        nc_memzero(out, outcap);
        if (outlen != NULL) *outlen = need;
        return NC_KEYS_ERR_BUFFER;
    }
    if (nc_aead_aes_kwp_wrap(kek, NC_KEYS_WRAP_KEKBYTES, key, keylen, out, &n) != NC_OK || n != need) {
        nc_memzero(out, outcap);
        return NC_KEYS_ERR_ARG;
    }
    if (outlen != NULL) *outlen = n;
    return NC_OK;
}

int nc_keys_kwp_unwrap(const uint8_t kek[NC_KEYS_WRAP_KEKBYTES], const uint8_t *ct, size_t ctlen,
                       uint8_t *key, size_t keycap, size_t *keylen)
{
    size_t n = 0;
    if (keylen != NULL) *keylen = 0;
    if (key == NULL) return NC_KEYS_ERR_ARG;
    if (kek == NULL || ct == NULL || keylen == NULL) {
        nc_memzero(key, keycap);
        return NC_KEYS_ERR_ARG;
    }
    if (ctlen < 16 || ctlen % 8 != 0 || ctlen > MAXKEY + 16) {
        nc_memzero(key, keycap);
        return NC_KEYS_ERR_FORMAT;
    }
    if (keycap < ctlen - 8) {
        nc_memzero(key, keycap);
        *keylen = ctlen - 8;
        return NC_KEYS_ERR_BUFFER;
    }
    if (nc_aead_aes_kwp_unwrap(kek, NC_KEYS_WRAP_KEKBYTES, ct, ctlen, key, &n) != NC_OK || n == 0 || n > ctlen - 8) {
        nc_memzero(key, keycap);
        return NC_KEYS_ERR_AUTH;
    }
    *keylen = n;
    return NC_OK;
}
