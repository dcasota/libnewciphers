/* tpm-seal - seal a 32-byte key-encryption key in a TPM 2.0 and use it with nc_keys.
 *
 * An optional tool of libnewciphers, built on tpm2-tss (ESAPI). It is not part of the library:
 * the library, the OpenSSL provider and the ports never link tpm2-tss. See README.md. */
#ifndef TPM_SEAL_H
#define TPM_SEAL_H

#include <stddef.h>
#include <stdint.h>

#include <tss2/tss2_esys.h>

#define TS_KEKBYTES 32          /* the sealed key-encryption key: AES-256 (NC_KEYS_WRAP_KEKBYTES) */
#define TS_MAX_FILEBYTES ((size_t)16 * 1024 * 1024 + 4096) /* largest input file read */

/* Exit codes of the tool. */
#define TS_OK        0
#define TS_ERR       1  /* any failure; the message on stderr says which */
#define TS_USAGE     2  /* bad command line */

/* ---- util.c ---------------------------------------------------------------------------- */
void ts_err(const char *fmt, ...)
#if defined(__GNUC__)
    __attribute__((format(printf, 1, 2)))
#endif
    ;
void ts_info(const char *fmt, ...)
#if defined(__GNUC__)
    __attribute__((format(printf, 1, 2)))
#endif
    ;
/* Reads a whole file ("-" = standard input) into a fresh buffer of at most max octets. The
 * caller wipes (if secret) and frees it. Returns 0 on success. */
int ts_read_file(const char *path, size_t max, uint8_t **buf, size_t *len);
/* Creates path (it must not exist), mode 0600 where the system honours it, writes data and
 * closes. On failure the partial file is removed. Returns 0 on success. */
int ts_write_new_file(const char *path, const uint8_t *data, size_t len);
/* Reads an authorization value from a file or "-" (standard input): the octets of the file,
 * with one trailing "\n" or "\r\n" removed; 1 .. sizeof(auth->buffer) octets after that, and
 * at most maxlen. Returns 0 on success. On failure *auth is wiped. */
int ts_read_auth(const char *path, TPM2B_AUTH *auth, size_t maxlen);
/* Process hardening before any secret exists: no core dump (Linux: RLIMIT_CORE 0 and
 * PR_SET_DUMPABLE 0). Returns 0 on success. */
int ts_harden_process(void);

/* ---- tpm_ops.c ------------------------------------------------------------------------- */
/* How the storage parent is obtained. */
#define TS_PARENT_PRIMARY    1  /* TPM2_CreatePrimary under the owner hierarchy, template v1 */
#define TS_PARENT_PERSISTENT 2  /* a persistent key (handle 0x81xxxxxx) checked against the rules */

typedef struct ts_tpm {
    TSS2_TCTI_CONTEXT *tcti;
    ESYS_CONTEXT *esys;
    ESYS_TR parent;        /* ESYS_TR_NONE if not open */
    int parent_transient;  /* 1: created here (flush it), 0: persistent (only close the ESYS_TR) */
    TPM2B_NAME parent_name;
} ts_tpm;

/* The PCR selection given on the command line: one bank, PCRs 0..23. */
typedef struct ts_pcrsel {
    TPMI_ALG_HASH bank;    /* TPM2_ALG_SHA256, _SHA384 or _SHA512 */
    uint32_t mask;         /* bit i = PCR i */
} ts_pcrsel;

int ts_parse_pcrs(const char *spec, ts_pcrsel *sel);
void ts_pcrsel_to_tpml(const ts_pcrsel *sel, TPML_PCR_SELECTION *out);
int ts_tpml_to_pcrsel(const TPML_PCR_SELECTION *in, ts_pcrsel *sel);

int ts_tpm_open(ts_tpm *t, const char *tcti_spec);
void ts_tpm_close(ts_tpm *t);
/* Opens the storage parent: kind TS_PARENT_PRIMARY (handle ignored; owner_auth may be NULL for
 * the empty owner authorization) or TS_PARENT_PERSISTENT. Fails unless the parent is a
 * restricted decryption key with AES-256-CFB and ECC P-384 / P-521 or RSA >= 3072. */
int ts_open_parent(ts_tpm *t, int kind, uint32_t handle, const TPM2B_AUTH *owner_auth);

/* Seals kek under the open parent with a policy over the current values of sel (and the
 * auth value, if auth is not NULL). Returns the public and private areas. */
int ts_seal(ts_tpm *t, const ts_pcrsel *sel, const TPM2B_AUTH *auth,
            const uint8_t kek[TS_KEKBYTES], TPM2B_PUBLIC *pub, TPM2B_PRIVATE *priv,
            TPM2B_DIGEST *policy);
/* Loads and unseals. kek receives TS_KEKBYTES octets; wiped on failure. */
int ts_unseal(ts_tpm *t, const ts_pcrsel *sel, const TPM2B_AUTH *auth,
              const TPM2B_PUBLIC *pub, const TPM2B_PRIVATE *priv, uint8_t kek[TS_KEKBYTES]);

/* Software computation of the policy digest (TPM 2.0 Library Part 3, TPM2_PolicyPCR and
 * TPM2_PolicyAuthValue) over SHA-256. pcr_digest = SHA-256 of the concatenated PCR values. */
void ts_policy_digest(const TPML_PCR_SELECTION *pcrs, const uint8_t pcr_digest[32], int with_auth,
                      uint8_t out[32]);

/* ---- sealfile.c ------------------------------------------------------------------------ */
typedef struct ts_sealed {
    int parent_kind;           /* TS_PARENT_* */
    uint32_t parent_handle;    /* TS_PARENT_PERSISTENT only, 0 otherwise */
    int needs_auth;            /* 1: the policy contains TPM2_PolicyAuthValue */
    TPM2B_NAME parent_name;    /* Name of the parent at seal time */
    TPML_PCR_SELECTION pcrs;   /* the selection of the policy */
    TPM2B_DIGEST policy;       /* the policy digest (also inside pub) */
    TPM2B_PUBLIC pub;
    TPM2B_PRIVATE priv;
} ts_sealed;

/* Encodes into a fresh buffer (the caller frees it; it holds no secret in clear). */
int ts_sealed_encode(const ts_sealed *s, uint8_t **out, size_t *outlen);
/* Strict parser: version, magic, every field, no trailing data. */
int ts_sealed_decode(const uint8_t *in, size_t inlen, ts_sealed *s);

#endif
