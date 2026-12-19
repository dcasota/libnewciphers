/* libnewciphers - nc_keys: key hierarchy (purpose-bound subkeys from a master key)
 *
 * HKDF (RFC 5869; the HMAC option of the two-step derivation of NIST SP 800-56C Rev. 2) with
 * a structured info string in which every variable field is length-prefixed. Part of
 * libnc_keys_envelope. See include/nc_keys.h and src/keys/README.md.
 */
#include <string.h>
#include "nc_keys.h"
#include "nc_kdf.h"

static const char LABEL[] = "newciphers key hierarchy"; /* 24 octets */
#define LABEL_LEN (sizeof LABEL - 1)
#define HIERARCHY_VERSION 1

int nc_keys_derive_info(const uint8_t *purpose, size_t purposelen,
                        const uint8_t *key_id, size_t key_idlen, uint64_t epoch, size_t outlen,
                        uint8_t *info, size_t infocap, size_t *infolen)
{
    size_t n = 0, need;
    unsigned i;

    if (infolen != NULL) *infolen = 0;
    if (info == NULL || infolen == NULL || purpose == NULL || (key_id == NULL && key_idlen != 0))
        return NC_KEYS_ERR_ARG;
    if (purposelen == 0 || purposelen > NC_KEYS_DERIVE_MAX_PURPOSEBYTES ||
        key_idlen > NC_KEYS_DERIVE_MAX_KEYIDBYTES || outlen == 0 || outlen > 0xffffffffu)
        return NC_KEYS_ERR_LENGTH;
    /* every term is bounded by the checks above: at most NC_KEYS_DERIVE_MAX_INFOBYTES */
    need = 1 + LABEL_LEN + 1 + 2 + purposelen + 2 + key_idlen + 8 + 4;
    if (infocap < need) {
        *infolen = need;
        return NC_KEYS_ERR_BUFFER;
    }
    info[n++] = (uint8_t)LABEL_LEN;
    memcpy(info + n, LABEL, LABEL_LEN);
    n += LABEL_LEN;
    info[n++] = HIERARCHY_VERSION;
    info[n++] = (uint8_t)(purposelen >> 8);
    info[n++] = (uint8_t)purposelen;
    memcpy(info + n, purpose, purposelen);
    n += purposelen;
    info[n++] = (uint8_t)(key_idlen >> 8);
    info[n++] = (uint8_t)key_idlen;
    if (key_idlen) memcpy(info + n, key_id, key_idlen);
    n += key_idlen;
    for (i = 0; i < 8; i++) info[n++] = (uint8_t)(epoch >> (56 - 8 * i));
    for (i = 0; i < 4; i++) info[n++] = (uint8_t)((uint64_t)outlen >> (24 - 8 * i));
    *infolen = n;
    return n == need ? NC_OK : NC_KEYS_ERR_ARG;
}

int nc_keys_derive(int hash, const uint8_t *master, size_t masterlen,
                   const uint8_t *purpose, size_t purposelen,
                   const uint8_t *key_id, size_t key_idlen, uint64_t epoch,
                   uint8_t *out, size_t outlen)
{
    uint8_t info[NC_KEYS_DERIVE_MAX_INFOBYTES];
    size_t infolen = 0, hlen;
    nc_hash_id id;
    int rc;

    if (out == NULL) return NC_KEYS_ERR_ARG;
    if (hash == 0) hash = NC_KEYS_DERIVE_SHA384;
    if (hash != NC_KEYS_DERIVE_SHA256 && hash != NC_KEYS_DERIVE_SHA384 && hash != NC_KEYS_DERIVE_SHA512) {
        rc = NC_KEYS_ERR_UNSUPPORTED;
        goto fail;
    }
    id = hash == NC_KEYS_DERIVE_SHA256 ? NC_HASH_SHA256 : hash == NC_KEYS_DERIVE_SHA384 ? NC_HASH_SHA384 : NC_HASH_SHA512;
    hlen = nc_hash_digest_len(id);
    if (master == NULL) { rc = NC_KEYS_ERR_ARG; goto fail; }
    if (masterlen < NC_KEYS_DERIVE_MIN_MASTERBYTES || masterlen > NC_KEYS_DERIVE_MAX_MASTERBYTES) {
        rc = NC_KEYS_ERR_LENGTH;
        goto fail;
    }
    if (outlen == 0 || hlen == 0 || outlen > (size_t)NC_KDF_HKDF_MAX_BLOCKS * hlen) {
        rc = NC_KEYS_ERR_LENGTH;
        goto fail;
    }
    rc = nc_keys_derive_info(purpose, purposelen, key_id, key_idlen, epoch, outlen, info, sizeof info, &infolen);
    if (rc != NC_OK) goto fail;
    if (nc_kdf_hkdf(id, out, outlen, NULL, 0, master, masterlen, info, infolen) != NC_OK) {
        rc = NC_KEYS_ERR_ARG;
        goto fail;
    }
    return NC_OK;
fail:
    /* outlen is the caller's statement about its buffer; wipe it only when it is a length this
     * function could have been asked to write */
    if (outlen > 0 && outlen <= (size_t)NC_KDF_HKDF_MAX_BLOCKS * NC_KDF_HMAC_MAX_BYTES) nc_memzero(out, outlen);
    return rc;
}
