/* tpm-seal: everything that talks to the TPM (tpm2-tss ESAPI).
 *
 * References: TCG TPM 2.0 Library Specification (Part 1 Architecture: sessions, salting,
 * parameter encryption; Part 2 Structures; Part 3 Commands: TPM2_CreatePrimary, TPM2_Create,
 * TPM2_Load, TPM2_Unseal, TPM2_StartAuthSession, TPM2_PolicyPCR, TPM2_PolicyAuthValue,
 * TPM2_PCR_Read), TCG TSS 2.0 Enhanced System API (ESAPI) Specification, TCG PC Client
 * Platform TPM Profile (PTP) v1.06, section 4.2 Table 3 and section 4.3 Table 4. */
#include "tpm_seal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <tss2/tss2_mu.h>
#include <tss2/tss2_rc.h>
#include <tss2/tss2_tcti.h>
#include <tss2/tss2_tcti_mssim.h>
#include <tss2/tss2_tcti_swtpm.h>
#ifdef _WIN32
#include <tss2/tss2_tcti_tbs.h>
#else
#include <tss2/tss2_tcti_device.h>
#endif

#include "nc_common.h"
#include "nc_hash.h"

#define SEALED_ATTRS (TPMA_OBJECT_FIXEDTPM | TPMA_OBJECT_FIXEDPARENT | TPMA_OBJECT_ADMINWITHPOLICY)

/* ---- errors ------------------------------------------------------------------------------ */

static void tpm_err(const char *what, TSS2_RC rc)
{
    TSS2_RC base = rc & 0xFFFFu; /* without the layer */
    TSS2_RC fmt1 = (base & 0x80u) ? (base & 0xBFu) : 0;
    const char *hint = "";

    if (fmt1 == TPM2_RC_POLICY_FAIL)
        hint = " - the policy is not satisfied: a PCR of the selection has another value than at "
               "seal time";
    else if (fmt1 == TPM2_RC_AUTH_FAIL || fmt1 == TPM2_RC_BAD_AUTH)
        hint = " - wrong authorization value (the TPM counts this failure for its "
               "dictionary-attack protection)";
    else if ((base & 0xFFFu) == TPM2_RC_LOCKOUT)
        hint = " - the TPM is in dictionary-attack lockout; wait for its recovery time";
    else if (fmt1 == TPM2_RC_SYMMETRIC || fmt1 == TPM2_RC_KEY_SIZE || fmt1 == TPM2_RC_CURVE ||
             fmt1 == TPM2_RC_MODE || fmt1 == TPM2_RC_ASYMMETRIC || fmt1 == TPM2_RC_KDF ||
             fmt1 == TPM2_RC_HASH)
        hint = " - the TPM does not support a required algorithm (ECC P-384, AES-256-CFB, "
               "SHA-256); tpm-seal does not fall back to weaker parameters";
    else if (fmt1 == TPM2_RC_INTEGRITY)
        hint = " - the sealed file does not belong to this parent, or it was modified";
    ts_err("%s: %s (0x%08x)%s", what, Tss2_RC_Decode(rc), (unsigned)rc, hint);
}

/* ---- PCR selection ----------------------------------------------------------------------- */

#define TS_SIZEOF_SELECT 3   /* 24 PCRs: the PC Client PCR count (PTP v1.06, PCR attributes) */

static size_t bank_digest_len(TPMI_ALG_HASH bank)
{
    switch (bank) {
    case TPM2_ALG_SHA256: return 32;
    case TPM2_ALG_SHA384: return 48;
    case TPM2_ALG_SHA512: return 64;
    default: return 0;
    }
}

int ts_parse_pcrs(const char *spec, ts_pcrsel *sel)
{
    const char *p;
    size_t blen;

    memset(sel, 0, sizeof(*sel));
    p = strchr(spec, ':');
    if (p == NULL) {
        ts_err("--pcrs: expected <bank>:<n>[,<n>...], for example sha256:0,2,4,7");
        return -1;
    }
    blen = (size_t)(p - spec);
    if (blen == 6 && strncmp(spec, "sha256", 6) == 0)
        sel->bank = TPM2_ALG_SHA256;
    else if (blen == 6 && strncmp(spec, "sha384", 6) == 0)
        sel->bank = TPM2_ALG_SHA384;
    else if (blen == 6 && strncmp(spec, "sha512", 6) == 0)
        sel->bank = TPM2_ALG_SHA512;
    else {
        ts_err("--pcrs: bank must be sha256, sha384 or sha512 (SHA-1 is refused: PTP v1.06 "
               "makes it Not Allowed)");
        return -1;
    }
    p++;
    if (*p == '\0') {
        ts_err("--pcrs: no PCR given; tpm-seal has no default PCR selection");
        return -1;
    }
    while (*p != '\0') {
        unsigned v = 0;
        int digits = 0;
        while (*p >= '0' && *p <= '9' && digits < 3) {
            v = v * 10u + (unsigned)(*p - '0');
            p++;
            digits++;
        }
        if (digits == 0 || v > 23 || (*p != ',' && *p != '\0')) {
            ts_err("--pcrs: PCR numbers are 0 .. 23, separated by commas");
            return -1;
        }
        if (sel->mask & (1u << v)) {
            ts_err("--pcrs: PCR %u given twice", v);
            return -1;
        }
        sel->mask |= 1u << v;
        if (*p == ',') {
            p++;
            if (*p == '\0') {
                ts_err("--pcrs: trailing comma");
                return -1;
            }
        }
    }
    return 0;
}

void ts_pcrsel_to_tpml(const ts_pcrsel *sel, TPML_PCR_SELECTION *out)
{
    memset(out, 0, sizeof(*out));
    out->count = 1;
    out->pcrSelections[0].hash = sel->bank;
    out->pcrSelections[0].sizeofSelect = TS_SIZEOF_SELECT;
    out->pcrSelections[0].pcrSelect[0] = (BYTE)(sel->mask & 0xFF);
    out->pcrSelections[0].pcrSelect[1] = (BYTE)((sel->mask >> 8) & 0xFF);
    out->pcrSelections[0].pcrSelect[2] = (BYTE)((sel->mask >> 16) & 0xFF);
}

int ts_tpml_to_pcrsel(const TPML_PCR_SELECTION *in, ts_pcrsel *sel)
{
    const TPMS_PCR_SELECTION *s;
    memset(sel, 0, sizeof(*sel));
    if (in->count != 1) {
        ts_err("PCR selection: exactly one bank expected");
        return -1;
    }
    s = &in->pcrSelections[0];
    if (bank_digest_len(s->hash) == 0 || s->sizeofSelect != TS_SIZEOF_SELECT) {
        ts_err("PCR selection: unsupported bank or size");
        return -1;
    }
    sel->bank = s->hash;
    sel->mask = (uint32_t)s->pcrSelect[0] | ((uint32_t)s->pcrSelect[1] << 8) |
                ((uint32_t)s->pcrSelect[2] << 16);
    if (sel->mask == 0) {
        ts_err("PCR selection: empty");
        return -1;
    }
    return 0;
}

/* ---- TCTI and ESAPI context -------------------------------------------------------------- */

typedef TSS2_RC (*tcti_init_fn)(TSS2_TCTI_CONTEXT *, size_t *, const char *);

int ts_tpm_open(ts_tpm *t, const char *spec)
{
    char name[16];
    const char *conf = NULL;
    const char *colon;
    tcti_init_fn init = NULL;
    size_t size = 0, nlen;
    TSS2_RC rc;

    memset(t, 0, sizeof(*t));
    t->parent = ESYS_TR_NONE;
    if (spec == NULL) {
#ifdef _WIN32
        spec = "tbs";
#else
        spec = "device:/dev/tpmrm0";
#endif
    }
    colon = strchr(spec, ':');
    nlen = colon ? (size_t)(colon - spec) : strlen(spec);
    if (nlen == 0 || nlen >= sizeof(name)) {
        ts_err("--tcti: unknown interface '%s'", spec);
        return -1;
    }
    memcpy(name, spec, nlen);
    name[nlen] = '\0';
    if (colon && colon[1] != '\0')
        conf = colon + 1;
#ifdef _WIN32
    if (strcmp(name, "tbs") == 0)
        init = Tss2_Tcti_Tbs_Init;
#else
    if (strcmp(name, "device") == 0) {
        init = Tss2_Tcti_Device_Init;
        /* tpm2-tss would take /dev/tpm0 (no resource manager); the kernel's resource manager
         * is the safe default for a program that shares the TPM with others. */
        if (conf == NULL)
            conf = "/dev/tpmrm0";
    }
#endif
    if (strcmp(name, "swtpm") == 0 || strcmp(name, "mssim") == 0) {
        init = strcmp(name, "swtpm") == 0 ? Tss2_Tcti_Swtpm_Init : Tss2_Tcti_Mssim_Init;
        ts_info("warning: TCTI '%s' is a TPM simulator, for tests only; a key sealed there is "
                "protected by nothing but the simulator's state files", name);
    }
    if (init == NULL) {
#ifdef _WIN32
        ts_err("--tcti: unknown interface '%s' (known: tbs, swtpm, mssim)", name);
#else
        ts_err("--tcti: unknown interface '%s' (known: device, swtpm, mssim)", name);
#endif
        return -1;
    }
    rc = init(NULL, &size, conf);
    if (rc != TSS2_RC_SUCCESS) {
        tpm_err("TCTI initialisation", rc);
        return -1;
    }
    t->tcti = calloc(1, size);
    if (t->tcti == NULL) {
        ts_err("out of memory");
        return -1;
    }
    rc = init(t->tcti, &size, conf);
    if (rc != TSS2_RC_SUCCESS) {
        tpm_err("TCTI initialisation", rc);
        free(t->tcti);
        t->tcti = NULL;
        return -1;
    }
    rc = Esys_Initialize(&t->esys, t->tcti, NULL);
    if (rc != TSS2_RC_SUCCESS) {
        tpm_err("Esys_Initialize", rc);
        Tss2_Tcti_Finalize(t->tcti);
        free(t->tcti);
        t->tcti = NULL;
        return -1;
    }
    return 0;
}

void ts_tpm_close(ts_tpm *t)
{
    if (t->esys != NULL) {
        if (t->parent != ESYS_TR_NONE) {
            if (t->parent_transient)
                (void)Esys_FlushContext(t->esys, t->parent);
            else
                (void)Esys_TR_Close(t->esys, &t->parent);
        }
        Esys_Finalize(&t->esys);
    }
    if (t->tcti != NULL) {
        Tss2_Tcti_Finalize(t->tcti);
        free(t->tcti);
    }
    memset(t, 0, sizeof(*t));
    t->parent = ESYS_TR_NONE;
}

/* ---- storage parent ---------------------------------------------------------------------- */

/* Template v1 of the primary storage key: ECC NIST P-384, restricted decryption key, symmetric
 * AES-256-CFB, SHA-256 name algorithm. Both P-384 and AES-256 (with CFB) are Mandatory in the
 * PC Client TPM Profile v1.06 (Table 3: "SHALL support 128- and 256-bit keys and TPM_ALG_CFB",
 * "AES 256 support is mandatory as of PTP 1.03"; Table 4: TPM_ECC_NIST_P384 "Mandatory as of
 * Platform TPM Profile 1.04"). RSA 3072 is only mandatory as of PTP 1.05, and an RSA primary
 * takes far longer to create, so ECC is the more widely available choice. Changing anything
 * here changes the primary key (it is derived from the owner seed and the template): a new
 * template needs a new parent kind in the file format. */
static void parent_template_v1(TPM2B_PUBLIC *p)
{
    memset(p, 0, sizeof(*p));
    p->publicArea.type = TPM2_ALG_ECC;
    p->publicArea.nameAlg = TPM2_ALG_SHA256;
    p->publicArea.objectAttributes = TPMA_OBJECT_FIXEDTPM | TPMA_OBJECT_FIXEDPARENT |
                                     TPMA_OBJECT_SENSITIVEDATAORIGIN | TPMA_OBJECT_USERWITHAUTH |
                                     TPMA_OBJECT_NODA | TPMA_OBJECT_RESTRICTED |
                                     TPMA_OBJECT_DECRYPT;
    p->publicArea.parameters.eccDetail.symmetric.algorithm = TPM2_ALG_AES;
    p->publicArea.parameters.eccDetail.symmetric.keyBits.aes = 256;
    p->publicArea.parameters.eccDetail.symmetric.mode.aes = TPM2_ALG_CFB;
    p->publicArea.parameters.eccDetail.scheme.scheme = TPM2_ALG_NULL;
    p->publicArea.parameters.eccDetail.curveID = TPM2_ECC_NIST_P384;
    p->publicArea.parameters.eccDetail.kdf.scheme = TPM2_ALG_NULL;
    /* unique: empty x and y */
}

/* The rules for any parent, created here or found at a persistent handle. */
static int check_parent(const TPMT_PUBLIC *pa)
{
    const TPMT_SYM_DEF_OBJECT *sym;
    TPMA_OBJECT a = pa->objectAttributes;
    TPMA_OBJECT need = TPMA_OBJECT_RESTRICTED | TPMA_OBJECT_DECRYPT | TPMA_OBJECT_FIXEDTPM |
                       TPMA_OBJECT_FIXEDPARENT;

    if ((a & need) != need || (a & TPMA_OBJECT_SIGN_ENCRYPT) != 0) {
        ts_err("parent refused: not a restricted decryption (storage) key with fixedTPM and "
               "fixedParent (attributes 0x%08x)", (unsigned)a);
        return -1;
    }
    if (pa->nameAlg != TPM2_ALG_SHA256 && pa->nameAlg != TPM2_ALG_SHA384 &&
        pa->nameAlg != TPM2_ALG_SHA512) {
        ts_err("parent refused: name algorithm 0x%04x is not SHA-256, SHA-384 or SHA-512",
               (unsigned)pa->nameAlg);
        return -1;
    }
    if (pa->type == TPM2_ALG_ECC) {
        TPMI_ECC_CURVE c = pa->parameters.eccDetail.curveID;
        if (c != TPM2_ECC_NIST_P384 && c != TPM2_ECC_NIST_P521) {
            ts_err("parent refused: ECC curve 0x%04x; NIST P-384 or P-521 required", (unsigned)c);
            return -1;
        }
        sym = &pa->parameters.eccDetail.symmetric;
    } else if (pa->type == TPM2_ALG_RSA) {
        if (pa->parameters.rsaDetail.keyBits < 3072) {
            ts_err("parent refused: RSA-%u; RSA-3072 or larger required",
                   (unsigned)pa->parameters.rsaDetail.keyBits);
            return -1;
        }
        sym = &pa->parameters.rsaDetail.symmetric;
    } else {
        ts_err("parent refused: type 0x%04x is not ECC or RSA", (unsigned)pa->type);
        return -1;
    }
    if (sym->algorithm != TPM2_ALG_AES || sym->keyBits.aes != 256 ||
        sym->mode.aes != TPM2_ALG_CFB) {
        if (sym->algorithm == TPM2_ALG_AES)
            ts_err("parent refused: its symmetric protection is AES-%u, not AES-256-CFB "
                   "(tpm-seal never accepts AES-128)", (unsigned)sym->keyBits.aes);
        else
            ts_err("parent refused: its symmetric algorithm 0x%04x is not AES-256-CFB",
                   (unsigned)sym->algorithm);
        return -1;
    }
    return 0;
}

static void free_creation(TPM2B_CREATION_DATA *cd, TPM2B_DIGEST *ch, TPMT_TK_CREATION *ct)
{
    Esys_Free(cd);
    Esys_Free(ch);
    Esys_Free(ct);
}

int ts_open_parent(ts_tpm *t, int kind, uint32_t handle, const TPM2B_AUTH *owner_auth)
{
    TPM2B_PUBLIC *pub = NULL;
    TPM2B_NAME *name = NULL;
    TPM2B_AUTH empty;
    TSS2_RC rc;

    memset(&empty, 0, sizeof(empty));
    if (kind == TS_PARENT_PRIMARY) {
        TPM2B_SENSITIVE_CREATE insens;
        TPM2B_PUBLIC tmpl;
        TPM2B_DATA outside;
        TPML_PCR_SELECTION creation_pcr;
        TPM2B_CREATION_DATA *cd = NULL;
        TPM2B_DIGEST *ch = NULL;
        TPMT_TK_CREATION *ct = NULL;
        TPMT_SYM_DEF nosym;
        ESYS_TR hs = ESYS_TR_NONE;

        memset(&insens, 0, sizeof(insens));
        memset(&outside, 0, sizeof(outside));
        memset(&creation_pcr, 0, sizeof(creation_pcr));
        memset(&nosym, 0, sizeof(nosym));
        nosym.algorithm = TPM2_ALG_NULL;
        parent_template_v1(&tmpl);
        rc = Esys_TR_SetAuth(t->esys, ESYS_TR_RH_OWNER, owner_auth ? owner_auth : &empty);
        if (rc != TSS2_RC_SUCCESS) {
            tpm_err("setting the owner authorization", rc);
            return -1;
        }
        /* An HMAC session, so that a non-empty owner authorization is not sent in clear (it
         * cannot be salted: the parent does not exist yet). */
        rc = Esys_StartAuthSession(t->esys, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
                                   ESYS_TR_NONE, ESYS_TR_NONE, NULL, TPM2_SE_HMAC, &nosym,
                                   TPM2_ALG_SHA256, &hs);
        if (rc != TSS2_RC_SUCCESS) {
            tpm_err("TPM2_StartAuthSession (owner authorization)", rc);
            (void)Esys_TR_SetAuth(t->esys, ESYS_TR_RH_OWNER, &empty);
            return -1;
        }
        rc = Esys_CreatePrimary(t->esys, ESYS_TR_RH_OWNER, hs, ESYS_TR_NONE, ESYS_TR_NONE,
                                &insens, &tmpl, &outside, &creation_pcr, &t->parent, &pub, &cd,
                                &ch, &ct);
        free_creation(cd, ch, ct);
        (void)Esys_FlushContext(t->esys, hs);
        (void)Esys_TR_SetAuth(t->esys, ESYS_TR_RH_OWNER, &empty);
        if (rc != TSS2_RC_SUCCESS) {
            t->parent = ESYS_TR_NONE;
            tpm_err("TPM2_CreatePrimary (ECC P-384 storage key with AES-256-CFB)", rc);
            return -1;
        }
        t->parent_transient = 1;
    } else if (kind == TS_PARENT_PERSISTENT) {
        if ((handle & 0xFF000000u) != 0x81000000u) {
            ts_err("--parent: 0x%08x is not a persistent handle (0x81000000 .. 0x81FFFFFF)",
                   (unsigned)handle);
            return -1;
        }
        rc = Esys_TR_FromTPMPublic(t->esys, handle, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
                                   &t->parent);
        if (rc != TSS2_RC_SUCCESS) {
            t->parent = ESYS_TR_NONE;
            tpm_err("reading the persistent parent", rc);
            return -1;
        }
        t->parent_transient = 0;
        rc = Esys_ReadPublic(t->esys, t->parent, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, &pub,
                             NULL, NULL);
        if (rc != TSS2_RC_SUCCESS) {
            tpm_err("TPM2_ReadPublic (parent)", rc);
            return -1;
        }
    } else {
        ts_err("internal: parent kind");
        return -1;
    }
    if (check_parent(&pub->publicArea) != 0) {
        Esys_Free(pub);
        return -1;
    }
    Esys_Free(pub);
    rc = Esys_TR_GetName(t->esys, t->parent, &name);
    if (rc != TSS2_RC_SUCCESS) {
        tpm_err("parent Name", rc);
        return -1;
    }
    t->parent_name = *name;
    Esys_Free(name);
    /* The parent's own authorization is the empty value (template v1; for a persistent parent
     * this is a documented requirement). */
    rc = Esys_TR_SetAuth(t->esys, t->parent, &empty);
    if (rc != TSS2_RC_SUCCESS) {
        tpm_err("setting the parent authorization", rc);
        return -1;
    }
    return 0;
}

/* ---- sessions ---------------------------------------------------------------------------- */

/* A session salted to the parent (the salt is encrypted to the parent's public key: ECDH for
 * an ECC parent, OAEP for RSA), unbound, with AES-256-CFB for parameter encryption and SHA-256
 * as session hash. */
static int start_salted(ts_tpm *t, TPM2_SE type, ESYS_TR *s)
{
    TPMT_SYM_DEF sym;
    TSS2_RC rc;

    memset(&sym, 0, sizeof(sym));
    sym.algorithm = TPM2_ALG_AES;
    sym.keyBits.aes = 256;
    sym.mode.aes = TPM2_ALG_CFB;
    rc = Esys_StartAuthSession(t->esys, t->parent, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
                               ESYS_TR_NONE, NULL, type, &sym, TPM2_ALG_SHA256, s);
    if (rc != TSS2_RC_SUCCESS) {
        *s = ESYS_TR_NONE;
        tpm_err(type == TPM2_SE_POLICY ? "TPM2_StartAuthSession (salted policy session, AES-256-CFB)"
                                       : "TPM2_StartAuthSession (salted HMAC session, AES-256-CFB)",
                rc);
        return -1;
    }
    return 0;
}

static int set_attrs(ts_tpm *t, ESYS_TR s, TPMA_SESSION a)
{
    TSS2_RC rc = Esys_TRSess_SetAttributes(t->esys, s, a, 0xFF);
    if (rc != TSS2_RC_SUCCESS) {
        tpm_err("session attributes", rc);
        return -1;
    }
    return 0;
}

static void flush(ts_tpm *t, ESYS_TR *h)
{
    if (*h != ESYS_TR_NONE)
        (void)Esys_FlushContext(t->esys, *h);
    *h = ESYS_TR_NONE;
}

/* ---- policy ------------------------------------------------------------------------------ */

static void put32be(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}

void ts_policy_digest(const TPML_PCR_SELECTION *pcrs, const uint8_t pcr_digest[32], int with_auth,
                      uint8_t out[32])
{
    /* TPM2_PolicyPCR: policyDigest_new = H(policyDigest_old || TPM_CC_PolicyPCR || pcrs ||
     * digestTPM); TPM2_PolicyAuthValue: H(policyDigest_old || TPM_CC_PolicyAuthValue).
     * The initial digest is all zero (TPM 2.0 Library Part 3, sections of both commands). */
    uint8_t buf[32 + 4 + sizeof(TPML_PCR_SELECTION) + 32];
    size_t off = 0, sel_off = 0;
    nc_hash_ctx h;

    memset(buf, 0, 32);
    off = 32;
    put32be(buf + off, TPM2_CC_PolicyPCR);
    off += 4;
    (void)Tss2_MU_TPML_PCR_SELECTION_Marshal(pcrs, buf + off, sizeof(buf) - off - 32, &sel_off);
    off += sel_off;
    memcpy(buf + off, pcr_digest, 32);
    off += 32;
    (void)nc_hash_sha256(out, buf, off);
    if (with_auth) {
        uint8_t b2[36];
        memcpy(b2, out, 32);
        put32be(b2 + 32, TPM2_CC_PolicyAuthValue);
        (void)nc_hash_init(&h, NC_HASH_SHA256);
        (void)nc_hash_update(&h, b2, sizeof(b2));
        (void)nc_hash_final(&h, out);
    }
}

static int popcount24(uint32_t m)
{
    int n = 0;
    while (m) {
        n += (int)(m & 1u);
        m >>= 1;
    }
    return n;
}

/* Reads the selected PCRs through the salted session with the audit attribute: the TPM
 * computes an HMAC over the response with the session key and ESAPI verifies it, so a value
 * changed on the way is detected. digest = SHA-256 of the values in ascending PCR order. */
static int read_pcr_digest(ts_tpm *t, ESYS_TR s, const ts_pcrsel *sel, uint8_t digest[32])
{
    nc_hash_ctx h;
    uint32_t remaining = sel->mask;
    uint32_t counter = 0;
    int first = 1;
    size_t dlen = bank_digest_len(sel->bank);

    (void)nc_hash_init(&h, NC_HASH_SHA256);
    while (remaining != 0) {
        ts_pcrsel want = *sel;
        TPML_PCR_SELECTION in;
        TPML_PCR_SELECTION *out = NULL;
        TPML_DIGEST *vals = NULL;
        ts_pcrsel got;
        UINT32 ctr = 0;
        TSS2_RC rc;
        uint32_t i;
        UINT32 k = 0;

        want.mask = remaining;
        ts_pcrsel_to_tpml(&want, &in);
        if (set_attrs(t, s, TPMA_SESSION_AUDIT | TPMA_SESSION_CONTINUESESSION) != 0)
            return -1;
        rc = Esys_PCR_Read(t->esys, s, ESYS_TR_NONE, ESYS_TR_NONE, &in, &ctr, &out, &vals);
        if (rc != TSS2_RC_SUCCESS) {
            tpm_err("TPM2_PCR_Read", rc);
            return -1;
        }
        if (out->count != 1 || out->pcrSelections[0].hash != sel->bank || vals->count == 0) {
            Esys_Free(out);
            Esys_Free(vals);
            ts_err("TPM2_PCR_Read returned no values: is the bank allocated on this TPM?");
            return -1;
        }
        got.mask = (uint32_t)out->pcrSelections[0].pcrSelect[0] |
                   ((uint32_t)out->pcrSelections[0].pcrSelect[1] << 8) |
                   ((uint32_t)out->pcrSelections[0].pcrSelect[2] << 16);
        if (out->pcrSelections[0].sizeofSelect > 3) {
            for (i = 3; i < out->pcrSelections[0].sizeofSelect && i < TPM2_PCR_SELECT_MAX; i++)
                if (out->pcrSelections[0].pcrSelect[i] != 0)
                    got.mask = 0xFFFFFFFFu; /* forces the error below */
        }
        if ((got.mask & ~remaining) != 0 || got.mask == 0 ||
            (UINT32)popcount24(got.mask) != vals->count || (!first && ctr != counter)) {
            Esys_Free(out);
            Esys_Free(vals);
            ts_err("TPM2_PCR_Read: inconsistent answer, or the PCRs changed while being read");
            return -1;
        }
        for (i = 0; i < 24; i++) {
            if (got.mask & (1u << i)) {
                if (vals->digests[k].size != dlen) {
                    Esys_Free(out);
                    Esys_Free(vals);
                    ts_err("TPM2_PCR_Read: PCR %u has %u octets, not %lu", (unsigned)i,
                           (unsigned)vals->digests[k].size, (unsigned long)dlen);
                    return -1;
                }
                (void)nc_hash_update(&h, vals->digests[k].buffer, dlen);
                k++;
            }
        }
        counter = ctr;
        first = 0;
        remaining &= ~got.mask;
        Esys_Free(out);
        Esys_Free(vals);
    }
    (void)nc_hash_final(&h, digest);
    return 0;
}

/* Cross-check of the software digest: the same policy in a trial session, where the TPM takes
 * the current PCR values itself. */
static int trial_policy(ts_tpm *t, const TPML_PCR_SELECTION *pcrs, int with_auth, uint8_t out[32])
{
    TPMT_SYM_DEF nosym;
    ESYS_TR ts = ESYS_TR_NONE;
    TPM2B_DIGEST empty;
    TPM2B_DIGEST *d = NULL;
    TSS2_RC rc;

    memset(&nosym, 0, sizeof(nosym));
    nosym.algorithm = TPM2_ALG_NULL;
    memset(&empty, 0, sizeof(empty));
    rc = Esys_StartAuthSession(t->esys, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
                               ESYS_TR_NONE, NULL, TPM2_SE_TRIAL, &nosym, TPM2_ALG_SHA256, &ts);
    if (rc != TSS2_RC_SUCCESS) {
        tpm_err("TPM2_StartAuthSession (trial)", rc);
        return -1;
    }
    rc = Esys_PolicyPCR(t->esys, ts, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, &empty, pcrs);
    if (rc == TSS2_RC_SUCCESS && with_auth)
        rc = Esys_PolicyAuthValue(t->esys, ts, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE);
    if (rc == TSS2_RC_SUCCESS)
        rc = Esys_PolicyGetDigest(t->esys, ts, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, &d);
    flush(t, &ts);
    if (rc != TSS2_RC_SUCCESS) {
        tpm_err("trial policy", rc);
        return -1;
    }
    if (d->size != 32) {
        ts_err("trial policy: digest of %u octets", (unsigned)d->size);
        Esys_Free(d);
        return -1;
    }
    memcpy(out, d->buffer, 32);
    Esys_Free(d);
    return 0;
}

/* ---- seal / unseal ----------------------------------------------------------------------- */

int ts_seal(ts_tpm *t, const ts_pcrsel *sel, const TPM2B_AUTH *auth,
            const uint8_t kek[TS_KEKBYTES], TPM2B_PUBLIC *pub, TPM2B_PRIVATE *priv,
            TPM2B_DIGEST *policy)
{
    ESYS_TR s = ESYS_TR_NONE;
    TPML_PCR_SELECTION pcrs, creation_pcr;
    uint8_t pcr_digest[32], soft[32], trial[32];
    TPM2B_SENSITIVE_CREATE insens;
    TPM2B_PUBLIC tmpl;
    TPM2B_DATA outside;
    TPM2B_PRIVATE *opriv = NULL;
    TPM2B_PUBLIC *opub = NULL;
    TPM2B_CREATION_DATA *cd = NULL;
    TPM2B_DIGEST *ch = NULL;
    TPMT_TK_CREATION *ct = NULL;
    int with_auth = auth != NULL && auth->size > 0;
    int ret = -1;
    TSS2_RC rc;

    memset(&insens, 0, sizeof(insens));
    ts_pcrsel_to_tpml(sel, &pcrs);
    if (start_salted(t, TPM2_SE_HMAC, &s) != 0)
        goto out;
    if (read_pcr_digest(t, s, sel, pcr_digest) != 0)
        goto out;
    ts_policy_digest(&pcrs, pcr_digest, with_auth, soft);
    if (trial_policy(t, &pcrs, with_auth, trial) != 0)
        goto out;
    if (memcmp(soft, trial, 32) != 0) {
        ts_err("the policy digest computed from the authenticated PCR values differs from the "
               "TPM's trial digest (PCRs changed meanwhile, or the bus was tampered with); "
               "nothing sealed");
        goto out;
    }

    memset(&tmpl, 0, sizeof(tmpl));
    tmpl.publicArea.type = TPM2_ALG_KEYEDHASH;
    tmpl.publicArea.nameAlg = TPM2_ALG_SHA256;
    /* fixedTPM, fixedParent; userWithAuth CLEAR (the USER role needs the policy, the auth value
     * alone does not release the KEK); adminWithPolicy SET (the ADMIN role, e.g.
     * TPM2_ObjectChangeAuth, needs the policy too); noDA CLEAR (dictionary-attack protection
     * on); sensitiveDataOrigin CLEAR (the data comes from the caller). */
    tmpl.publicArea.objectAttributes = SEALED_ATTRS;
    tmpl.publicArea.authPolicy.size = 32;
    memcpy(tmpl.publicArea.authPolicy.buffer, soft, 32);
    tmpl.publicArea.parameters.keyedHashDetail.scheme.scheme = TPM2_ALG_NULL;

    insens.sensitive.data.size = TS_KEKBYTES;
    memcpy(insens.sensitive.data.buffer, kek, TS_KEKBYTES);
    if (with_auth)
        insens.sensitive.userAuth = *auth;
    memset(&outside, 0, sizeof(outside));
    memset(&creation_pcr, 0, sizeof(creation_pcr));

    /* decrypt: the first command parameter (inSensitive, with the KEK) is encrypted with
     * AES-256-CFB under the session key; encrypt: so is the first response parameter. */
    if (set_attrs(t, s, TPMA_SESSION_DECRYPT | TPMA_SESSION_ENCRYPT |
                        TPMA_SESSION_CONTINUESESSION) != 0)
        goto out;
    rc = Esys_Create(t->esys, t->parent, s, ESYS_TR_NONE, ESYS_TR_NONE, &insens, &tmpl, &outside,
                     &creation_pcr, &opriv, &opub, &cd, &ch, &ct);
    nc_memzero(&insens, sizeof(insens));
    free_creation(cd, ch, ct);
    if (rc != TSS2_RC_SUCCESS) {
        tpm_err("TPM2_Create (sealed object)", rc);
        goto out;
    }
    if (opub->publicArea.type != TPM2_ALG_KEYEDHASH ||
        opub->publicArea.objectAttributes != SEALED_ATTRS ||
        opub->publicArea.authPolicy.size != 32 ||
        memcmp(opub->publicArea.authPolicy.buffer, soft, 32) != 0) {
        ts_err("TPM2_Create returned a public area other than the one requested");
        goto out;
    }
    *pub = *opub;
    *priv = *opriv;
    policy->size = 32;
    memcpy(policy->buffer, soft, 32);
    ret = 0;
out:
    nc_memzero(&insens, sizeof(insens));
    Esys_Free(opriv);
    Esys_Free(opub);
    flush(t, &s);
    return ret;
}

int ts_unseal(ts_tpm *t, const ts_pcrsel *sel, const TPM2B_AUTH *auth,
              const TPM2B_PUBLIC *pub, const TPM2B_PRIVATE *priv, uint8_t kek[TS_KEKBYTES])
{
    ESYS_TR s = ESYS_TR_NONE, ps = ESYS_TR_NONE, obj = ESYS_TR_NONE;
    TPML_PCR_SELECTION pcrs;
    TPM2B_DIGEST empty;
    TPM2B_AUTH noauth;
    TPM2B_SENSITIVE_DATA *data = NULL;
    int with_auth = auth != NULL && auth->size > 0;
    int ret = -1;
    TSS2_RC rc;

    nc_memzero(kek, TS_KEKBYTES);
    memset(&empty, 0, sizeof(empty));
    memset(&noauth, 0, sizeof(noauth));
    ts_pcrsel_to_tpml(sel, &pcrs);

    if (start_salted(t, TPM2_SE_HMAC, &s) != 0)
        goto out;
    if (set_attrs(t, s, TPMA_SESSION_CONTINUESESSION) != 0)
        goto out;
    rc = Esys_Load(t->esys, t->parent, s, ESYS_TR_NONE, ESYS_TR_NONE, priv, pub, &obj);
    if (rc != TSS2_RC_SUCCESS) {
        obj = ESYS_TR_NONE;
        tpm_err("TPM2_Load (sealed object)", rc);
        goto out;
    }
    flush(t, &s);

    if (start_salted(t, TPM2_SE_POLICY, &ps) != 0)
        goto out;
    rc = Esys_PolicyPCR(t->esys, ps, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, &empty, &pcrs);
    if (rc != TSS2_RC_SUCCESS) {
        tpm_err("TPM2_PolicyPCR", rc);
        goto out;
    }
    if (with_auth) {
        rc = Esys_PolicyAuthValue(t->esys, ps, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE);
        if (rc != TSS2_RC_SUCCESS) {
            tpm_err("TPM2_PolicyAuthValue", rc);
            goto out;
        }
    }
    rc = Esys_TR_SetAuth(t->esys, obj, with_auth ? auth : &noauth);
    if (rc != TSS2_RC_SUCCESS) {
        tpm_err("setting the authorization value", rc);
        goto out;
    }
    /* encrypt: the response parameter (the KEK) is encrypted with AES-256-CFB under the
     * session key. decrypt does not apply: TPM2_Unseal has no command parameter. The session
     * ends with the command (continueSession CLEAR). */
    if (set_attrs(t, ps, TPMA_SESSION_ENCRYPT) != 0)
        goto out;
    rc = Esys_Unseal(t->esys, obj, ps, ESYS_TR_NONE, ESYS_TR_NONE, &data);
    if (rc != TSS2_RC_SUCCESS) {
        tpm_err("TPM2_Unseal", rc);
        goto out;
    }
    ps = ESYS_TR_NONE; /* closed by the TPM and by ESAPI after a successful command */
    if (data->size != TS_KEKBYTES) {
        ts_err("the sealed object holds %u octets, not %d", (unsigned)data->size, TS_KEKBYTES);
        goto out;
    }
    memcpy(kek, data->buffer, TS_KEKBYTES);
    ret = 0;
out:
    if (data != NULL) {
        nc_memzero(data, sizeof(*data));
        Esys_Free(data);
    }
    if (obj != ESYS_TR_NONE) {
        (void)Esys_TR_SetAuth(t->esys, obj, &noauth); /* overwrite ESAPI's copy of the value */
        flush(t, &obj);
    }
    flush(t, &ps);
    flush(t, &s);
    if (ret != 0)
        nc_memzero(kek, TS_KEKBYTES);
    return ret;
}
