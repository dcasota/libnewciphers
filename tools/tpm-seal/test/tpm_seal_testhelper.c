/* Test helper of tools/tpm-seal (built only with -DTPMSEAL_BUILD_TESTS=ON, used only against
 * swtpm by test/e2e.sh). It does what the end-to-end test needs besides tpm-seal itself:
 *
 *   tpm-seal-testhelper <tcti> mkparent aes128|aes256 <persistent handle>
 *       creates an ECC P-384 primary storage key under the owner hierarchy with AES-128-CFB or
 *       AES-256-CFB and makes it persistent at the handle (the same curve for both, so that
 *       the AES-128 case tests the symmetric rule of tpm-seal and nothing else)
 *   tpm-seal-testhelper <tcti> extend sha256|sha384|sha512 <pcr>
 *       extends one PCR of one bank with a fixed digest (changes its value)
 *
 * <tcti> is "swtpm:<conf>" or "mssim:<conf>"; nothing else is accepted, so that the helper
 * cannot touch a real TPM. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <tss2/tss2_esys.h>
#include <tss2/tss2_rc.h>
#include <tss2/tss2_tcti.h>
#include <tss2/tss2_tcti_mssim.h>
#include <tss2/tss2_tcti_swtpm.h>

static int fail(const char *what, TSS2_RC rc)
{
    fprintf(stderr, "tpm-seal-testhelper: %s: %s (0x%08x)\n", what, Tss2_RC_Decode(rc), (unsigned)rc);
    return 1;
}

static int mkparent(ESYS_CONTEXT *e, int aes256, TPMI_DH_PERSISTENT handle)
{
    TPM2B_SENSITIVE_CREATE insens;
    TPM2B_PUBLIC tmpl;
    TPM2B_DATA outside;
    TPML_PCR_SELECTION pcr;
    ESYS_TR obj = ESYS_TR_NONE, pers = ESYS_TR_NONE;
    TSS2_RC rc;

    memset(&insens, 0, sizeof(insens));
    memset(&tmpl, 0, sizeof(tmpl));
    memset(&outside, 0, sizeof(outside));
    memset(&pcr, 0, sizeof(pcr));
    tmpl.publicArea.type = TPM2_ALG_ECC;
    tmpl.publicArea.nameAlg = TPM2_ALG_SHA256;
    tmpl.publicArea.objectAttributes = TPMA_OBJECT_FIXEDTPM | TPMA_OBJECT_FIXEDPARENT |
        TPMA_OBJECT_SENSITIVEDATAORIGIN | TPMA_OBJECT_USERWITHAUTH | TPMA_OBJECT_NODA |
        TPMA_OBJECT_RESTRICTED | TPMA_OBJECT_DECRYPT;
    tmpl.publicArea.parameters.eccDetail.symmetric.algorithm = TPM2_ALG_AES;
    tmpl.publicArea.parameters.eccDetail.symmetric.keyBits.aes = aes256 ? 256 : 128;
    tmpl.publicArea.parameters.eccDetail.symmetric.mode.aes = TPM2_ALG_CFB;
    tmpl.publicArea.parameters.eccDetail.scheme.scheme = TPM2_ALG_NULL;
    tmpl.publicArea.parameters.eccDetail.curveID = TPM2_ECC_NIST_P384;
    tmpl.publicArea.parameters.eccDetail.kdf.scheme = TPM2_ALG_NULL;
    rc = Esys_CreatePrimary(e, ESYS_TR_RH_OWNER, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE,
                            &insens, &tmpl, &outside, &pcr, &obj, NULL, NULL, NULL, NULL);
    if (rc != TSS2_RC_SUCCESS)
        return fail("TPM2_CreatePrimary", rc);
    rc = Esys_EvictControl(e, ESYS_TR_RH_OWNER, obj, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE,
                           handle, &pers);
    (void)Esys_FlushContext(e, obj);
    if (rc != TSS2_RC_SUCCESS)
        return fail("TPM2_EvictControl", rc);
    (void)Esys_TR_Close(e, &pers);
    return 0;
}

static int extend(ESYS_CONTEXT *e, TPMI_ALG_HASH bank, unsigned pcr)
{
    TPML_DIGEST_VALUES d;
    size_t n = bank == TPM2_ALG_SHA256 ? 32 : bank == TPM2_ALG_SHA384 ? 48 : 64;
    TSS2_RC rc;

    memset(&d, 0, sizeof(d));
    d.count = 1;
    d.digests[0].hashAlg = bank;
    memset(&d.digests[0].digest, 0x5a, n);
    rc = Esys_PCR_Extend(e, ESYS_TR_PCR0 + pcr, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE, &d);
    if (rc != TSS2_RC_SUCCESS)
        return fail("TPM2_PCR_Extend", rc);
    return 0;
}

int main(int argc, char **argv)
{
    TSS2_TCTI_CONTEXT *tcti = NULL;
    ESYS_CONTEXT *e = NULL;
    TSS2_RC (*init)(TSS2_TCTI_CONTEXT *, size_t *, const char *) = NULL;
    const char *conf = NULL;
    size_t size = 0;
    TSS2_RC rc;
    int r = 2;

    if (argc != 5) {
        fprintf(stderr, "usage: tpm-seal-testhelper <swtpm:conf|mssim:conf> mkparent aes128|aes256 <handle>\n"
                        "       tpm-seal-testhelper <swtpm:conf|mssim:conf> extend <bank> <pcr>\n");
        return 2;
    }
    if (strncmp(argv[1], "swtpm:", 6) == 0) {
        init = Tss2_Tcti_Swtpm_Init;
        conf = argv[1] + 6;
    } else if (strncmp(argv[1], "mssim:", 6) == 0) {
        init = Tss2_Tcti_Mssim_Init;
        conf = argv[1] + 6;
    } else {
        fprintf(stderr, "tpm-seal-testhelper: simulators only (swtpm:..., mssim:...)\n");
        return 2;
    }
    rc = init(NULL, &size, conf);
    if (rc != TSS2_RC_SUCCESS)
        return fail("TCTI", rc);
    tcti = calloc(1, size);
    if (tcti == NULL)
        return 1;
    rc = init(tcti, &size, conf);
    if (rc != TSS2_RC_SUCCESS) {
        free(tcti);
        return fail("TCTI", rc);
    }
    rc = Esys_Initialize(&e, tcti, NULL);
    if (rc != TSS2_RC_SUCCESS) {
        Tss2_Tcti_Finalize(tcti);
        free(tcti);
        return fail("Esys_Initialize", rc);
    }
    if (strcmp(argv[2], "mkparent") == 0) {
        unsigned long h = strtoul(argv[4], NULL, 16);
        int aes256 = strcmp(argv[3], "aes256") == 0;
        if ((aes256 || strcmp(argv[3], "aes128") == 0) && (h & 0xFF000000ul) == 0x81000000ul)
            r = mkparent(e, aes256, (TPMI_DH_PERSISTENT)h);
    } else if (strcmp(argv[2], "extend") == 0) {
        TPMI_ALG_HASH bank = strcmp(argv[3], "sha256") == 0 ? TPM2_ALG_SHA256
                           : strcmp(argv[3], "sha384") == 0 ? TPM2_ALG_SHA384
                           : strcmp(argv[3], "sha512") == 0 ? TPM2_ALG_SHA512 : TPM2_ALG_NULL;
        unsigned long p = strtoul(argv[4], NULL, 10);
        if (bank != TPM2_ALG_NULL && p < 24)
            r = extend(e, bank, (unsigned)p);
    }
    if (r == 2)
        fprintf(stderr, "tpm-seal-testhelper: bad arguments\n");
    Esys_Finalize(&e);
    Tss2_Tcti_Finalize(tcti);
    free(tcti);
    return r;
}
