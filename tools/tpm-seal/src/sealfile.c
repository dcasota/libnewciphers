/* tpm-seal: the sealed-KEK file, format version 1 (README.md, "File format").
 *
 *   offset size
 *    0     8   magic "NCTPMSL" followed by one zero octet
 *    8     2   format version, 1
 *   10     1   parent kind: 1 = primary key of template v1 under the owner hierarchy,
 *                           2 = persistent key at the handle below
 *   11     1   flags: bit 0 = the policy contains TPM2_PolicyAuthValue; all other bits zero
 *   12     4   persistent handle (kind 2: 0x81000000 .. 0x81FFFFFF), 0 for kind 1
 *   16     -   TPM2B_NAME          Name of the parent at seal time
 *              TPML_PCR_SELECTION  the PCR selection of the policy (exactly one bank)
 *              TPM2B_DIGEST        the policy digest (32 octets, SHA-256)
 *              TPM2B_PUBLIC        public area of the sealed object
 *              TPM2B_PRIVATE       private area of the sealed object (encrypted by the parent)
 * Integers big-endian; the TPM structures in the marshalling of TPM 2.0 Library Part 2
 * (Tss2_MU_*). Nothing follows the last field. The file holds no secret in clear: the KEK is
 * inside TPM2B_PRIVATE, encrypted and integrity-protected under the parent's AES-256 key. */
#include "tpm_seal.h"

#include <stdlib.h>
#include <string.h>

#include <tss2/tss2_mu.h>

static const uint8_t MAGIC[8] = {'N', 'C', 'T', 'P', 'M', 'S', 'L', 0};
#define FORMAT_VERSION 1
#define FIXED 16
#define FLAG_AUTH 0x01

/* The attributes of every object this tool seals (tpm_ops.c, ts_seal). */
#define SEALED_ATTRS (TPMA_OBJECT_FIXEDTPM | TPMA_OBJECT_FIXEDPARENT | TPMA_OBJECT_ADMINWITHPOLICY)

static void put16(uint8_t *p, unsigned v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}
static uint32_t get32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

int ts_sealed_encode(const ts_sealed *s, uint8_t **out, size_t *outlen)
{
    size_t cap = FIXED + sizeof(TPM2B_NAME) + sizeof(TPML_PCR_SELECTION) + sizeof(TPM2B_DIGEST)
                 + sizeof(TPM2B_PUBLIC) + sizeof(TPM2B_PRIVATE);
    size_t off = FIXED;
    uint8_t *b;
    TSS2_RC rc;

    *out = NULL;
    *outlen = 0;
    if ((s->parent_kind != TS_PARENT_PRIMARY && s->parent_kind != TS_PARENT_PERSISTENT) ||
        (s->parent_kind == TS_PARENT_PRIMARY && s->parent_handle != 0)) {
        ts_err("internal: bad parent description");
        return -1;
    }
    b = calloc(1, cap);
    if (b == NULL) {
        ts_err("out of memory");
        return -1;
    }
    memcpy(b, MAGIC, sizeof(MAGIC));
    put16(b + 8, FORMAT_VERSION);
    b[10] = (uint8_t)s->parent_kind;
    b[11] = s->needs_auth ? FLAG_AUTH : 0;
    put32(b + 12, s->parent_handle);
    rc = Tss2_MU_TPM2B_NAME_Marshal(&s->parent_name, b, cap, &off);
    if (rc == TSS2_RC_SUCCESS)
        rc = Tss2_MU_TPML_PCR_SELECTION_Marshal(&s->pcrs, b, cap, &off);
    if (rc == TSS2_RC_SUCCESS)
        rc = Tss2_MU_TPM2B_DIGEST_Marshal(&s->policy, b, cap, &off);
    if (rc == TSS2_RC_SUCCESS)
        rc = Tss2_MU_TPM2B_PUBLIC_Marshal(&s->pub, b, cap, &off);
    if (rc == TSS2_RC_SUCCESS)
        rc = Tss2_MU_TPM2B_PRIVATE_Marshal(&s->priv, b, cap, &off);
    if (rc != TSS2_RC_SUCCESS) {
        free(b);
        ts_err("cannot encode the sealed file (0x%08x)", (unsigned)rc);
        return -1;
    }
    *out = b;
    *outlen = off;
    return 0;
}

int ts_sealed_decode(const uint8_t *in, size_t inlen, ts_sealed *s)
{
    size_t off = FIXED;
    TSS2_RC rc;
    ts_pcrsel sel;
    const TPMT_PUBLIC *pa;

    memset(s, 0, sizeof(*s));
    if (inlen < FIXED || memcmp(in, MAGIC, sizeof(MAGIC)) != 0) {
        ts_err("not a tpm-seal file (magic)");
        return -1;
    }
    if (in[8] != 0 || in[9] != FORMAT_VERSION) {
        ts_err("unsupported tpm-seal file version %u", (unsigned)((in[8] << 8) | in[9]));
        return -1;
    }
    s->parent_kind = in[10];
    if ((in[11] & ~FLAG_AUTH) != 0) {
        ts_err("tpm-seal file: unknown flags 0x%02x", in[11]);
        return -1;
    }
    s->needs_auth = (in[11] & FLAG_AUTH) != 0;
    s->parent_handle = get32(in + 12);
    if (s->parent_kind == TS_PARENT_PRIMARY) {
        if (s->parent_handle != 0) {
            ts_err("tpm-seal file: handle given for a primary parent");
            return -1;
        }
    } else if (s->parent_kind == TS_PARENT_PERSISTENT) {
        if ((s->parent_handle & 0xFF000000u) != 0x81000000u) {
            ts_err("tpm-seal file: 0x%08x is not a persistent handle", (unsigned)s->parent_handle);
            return -1;
        }
    } else {
        ts_err("tpm-seal file: unknown parent kind %d", s->parent_kind);
        return -1;
    }
    rc = Tss2_MU_TPM2B_NAME_Unmarshal(in, inlen, &off, &s->parent_name);
    if (rc == TSS2_RC_SUCCESS)
        rc = Tss2_MU_TPML_PCR_SELECTION_Unmarshal(in, inlen, &off, &s->pcrs);
    if (rc == TSS2_RC_SUCCESS)
        rc = Tss2_MU_TPM2B_DIGEST_Unmarshal(in, inlen, &off, &s->policy);
    if (rc == TSS2_RC_SUCCESS)
        rc = Tss2_MU_TPM2B_PUBLIC_Unmarshal(in, inlen, &off, &s->pub);
    if (rc == TSS2_RC_SUCCESS)
        rc = Tss2_MU_TPM2B_PRIVATE_Unmarshal(in, inlen, &off, &s->priv);
    if (rc != TSS2_RC_SUCCESS) {
        ts_err("tpm-seal file: malformed (0x%08x)", (unsigned)rc);
        return -1;
    }
    if (off != inlen) {
        ts_err("tpm-seal file: %lu octets after the last field", (unsigned long)(inlen - off));
        return -1;
    }
    /* A Name is the 2-octet name algorithm and its digest: SHA-256, SHA-384 or SHA-512. */
    if (s->parent_name.size != 34 && s->parent_name.size != 50 && s->parent_name.size != 66) {
        ts_err("tpm-seal file: unexpected parent Name size %u", (unsigned)s->parent_name.size);
        return -1;
    }
    if (ts_tpml_to_pcrsel(&s->pcrs, &sel) != 0)
        return -1;
    if (s->policy.size != 32) {
        ts_err("tpm-seal file: policy digest is not 32 octets");
        return -1;
    }
    pa = &s->pub.publicArea;
    if (pa->type != TPM2_ALG_KEYEDHASH || pa->nameAlg != TPM2_ALG_SHA256 ||
        pa->objectAttributes != SEALED_ATTRS ||
        pa->parameters.keyedHashDetail.scheme.scheme != TPM2_ALG_NULL ||
        pa->authPolicy.size != 32 || memcmp(pa->authPolicy.buffer, s->policy.buffer, 32) != 0) {
        ts_err("tpm-seal file: the sealed object is not one this tool creates "
               "(type, name algorithm, attributes or policy)");
        return -1;
    }
    if (s->priv.size == 0) {
        ts_err("tpm-seal file: empty private area");
        return -1;
    }
    return 0;
}
