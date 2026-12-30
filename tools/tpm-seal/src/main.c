/* tpm-seal: command line. Usage: README.md, or `tpm-seal --help`. */
#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include "tpm_seal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "nc_common.h"
#include "nc_keys.h"

#ifndef TPMSEAL_VERSION
#define TPMSEAL_VERSION "unknown"
#endif

static const char USAGE[] =
    "usage:\n"
    "  tpm-seal seal   --pcrs <bank>:<n>[,<n>...] --out <sealed file> [--auth-file <f>]\n"
    "                  [--parent <persistent handle>] [common options]\n"
    "  tpm-seal check  --sealed <sealed file> [--auth-file <f>] [common options]\n"
    "  tpm-seal wrap   --sealed <sealed file> --in <key> --out <wrapped key>\n"
    "                  [--form pkcs8|opaque] [--key-id <text>] [--kek-id <text>]\n"
    "                  [--auth-file <f>] [common options]\n"
    "  tpm-seal unwrap --sealed <sealed file> --in <wrapped key> --out <key>\n"
    "                  [--auth-file <f>] [common options]\n"
    "  tpm-seal --version | --help\n"
    "common options:\n"
    "  --tcti <spec>             device[:<path>] (Linux, default device:/dev/tpmrm0),\n"
    "                            tbs (Windows, default), swtpm[:<conf>] or mssim[:<conf>]\n"
    "                            (simulators, for tests)\n"
    "  --owner-auth-file <f>     owner hierarchy authorization (default: empty)\n"
    "Secrets are read from files only ('-' = standard input), never from the command line.\n"
    "Output files must not exist; they are created with mode 0600.\n";

typedef struct opts {
    const char *cmd;
    const char *pcrs, *out, *in, *sealed, *auth_file, *owner_auth_file, *tcti, *form;
    const char *key_id, *kek_id, *parent;
} opts;

static int parse_args(int argc, char **argv, opts *o)
{
    int i;
    memset(o, 0, sizeof(*o));
    if (argc < 2) {
        fputs(USAGE, stderr);
        return -1;
    }
    o->cmd = argv[1];
    for (i = 2; i < argc; i++) {
        const char *a = argv[i];
        const char **dst = NULL;
        if (strcmp(a, "--pcrs") == 0) dst = &o->pcrs;
        else if (strcmp(a, "--out") == 0) dst = &o->out;
        else if (strcmp(a, "--in") == 0) dst = &o->in;
        else if (strcmp(a, "--sealed") == 0) dst = &o->sealed;
        else if (strcmp(a, "--auth-file") == 0) dst = &o->auth_file;
        else if (strcmp(a, "--owner-auth-file") == 0) dst = &o->owner_auth_file;
        else if (strcmp(a, "--tcti") == 0) dst = &o->tcti;
        else if (strcmp(a, "--form") == 0) dst = &o->form;
        else if (strcmp(a, "--key-id") == 0) dst = &o->key_id;
        else if (strcmp(a, "--kek-id") == 0) dst = &o->kek_id;
        else if (strcmp(a, "--parent") == 0) dst = &o->parent;
        else {
            ts_err("unknown option %s", a);
            fputs(USAGE, stderr);
            return -1;
        }
        if (i + 1 >= argc) {
            ts_err("%s needs a value", a);
            return -1;
        }
        if (*dst != NULL) {
            ts_err("%s given twice", a);
            return -1;
        }
        *dst = argv[++i];
    }
    return 0;
}

/* Every option a command does not take is an error, so that nothing is silently ignored. */
static int only(const opts *o, const char *allowed)
{
    struct { const char *name; const char *val; } all[] = {
        {"pcrs", o->pcrs}, {"out", o->out}, {"in", o->in}, {"sealed", o->sealed},
        {"auth-file", o->auth_file}, {"owner-auth-file", o->owner_auth_file},
        {"tcti", o->tcti}, {"form", o->form}, {"key-id", o->key_id}, {"kek-id", o->kek_id},
        {"parent", o->parent},
    };
    size_t i;
    for (i = 0; i < sizeof(all) / sizeof(all[0]); i++) {
        char pat[32];
        snprintf(pat, sizeof(pat), " %s ", all[i].name);
        if (all[i].val != NULL && strstr(allowed, pat) == NULL) {
            ts_err("%s does not take --%s", o->cmd, all[i].name);
            return -1;
        }
    }
    return 0;
}

static int need(const char *val, const char *name)
{
    if (val == NULL) {
        ts_err("--%s is required", name);
        return -1;
    }
    return 0;
}

static int parse_handle(const char *s, uint32_t *h)
{
    char *end = NULL;
    unsigned long v;
    if (strncmp(s, "0x", 2) != 0 || strlen(s) != 10) {
        ts_err("--parent: expected a handle written as 0x81xxxxxx");
        return -1;
    }
    v = strtoul(s + 2, &end, 16);
    if (end == NULL || *end != '\0' || (v & 0xFF000000ul) != 0x81000000ul) {
        ts_err("--parent: expected a persistent handle 0x81000000 .. 0x81FFFFFF");
        return -1;
    }
    *h = (uint32_t)v;
    return 0;
}

static int read_optional_auth(const char *path, TPM2B_AUTH *auth, int *have)
{
    memset(auth, 0, sizeof(*auth));
    *have = 0;
    if (path == NULL)
        return 0;
    if (ts_read_auth(path, auth, 32) != 0)
        return -1;
    *have = 1;
    return 0;
}

/* ---- seal -------------------------------------------------------------------------------- */

static int cmd_seal(const opts *o)
{
    ts_pcrsel sel;
    ts_tpm t;
    ts_sealed s;
    TPM2B_AUTH auth, owner;
    int have_auth = 0, have_owner = 0, ret = TS_ERR;
    uint32_t handle = 0;
    uint8_t kek[TS_KEKBYTES];
    uint8_t *enc = NULL;
    size_t enclen = 0;

    memset(&t, 0, sizeof(t));
    t.parent = ESYS_TR_NONE;
    memset(&s, 0, sizeof(s));
    if (only(o, " pcrs out auth-file parent owner-auth-file tcti ") != 0 ||
        need(o->pcrs, "pcrs") != 0 || need(o->out, "out") != 0)
        return TS_USAGE;
    if (ts_parse_pcrs(o->pcrs, &sel) != 0)
        return TS_USAGE;
    if (o->parent != NULL) {
        if (parse_handle(o->parent, &handle) != 0)
            return TS_USAGE;
        if (o->owner_auth_file != NULL) {
            ts_err("--owner-auth-file is used only for the primary parent, not with --parent");
            return TS_USAGE;
        }
    }
    if (read_optional_auth(o->auth_file, &auth, &have_auth) != 0)
        goto out;
    if (read_optional_auth(o->owner_auth_file, &owner, &have_owner) != 0)
        goto out;

    if (ts_tpm_open(&t, o->tcti) != 0)
        goto out;
    if (ts_open_parent(&t, o->parent ? TS_PARENT_PERSISTENT : TS_PARENT_PRIMARY, handle,
                       have_owner ? &owner : NULL) != 0)
        goto out;
    /* The KEK comes from the library's random generator (the operating system's CSPRNG), not
     * from TPM2_GetRandom. */
    if (nc_randombytes(kek, sizeof(kek)) != NC_OK) {
        ts_err("nc_randombytes failed");
        goto out;
    }
    if (ts_seal(&t, &sel, have_auth ? &auth : NULL, kek, &s.pub, &s.priv, &s.policy) != 0)
        goto out;
    nc_memzero(kek, sizeof(kek));
    s.parent_kind = o->parent ? TS_PARENT_PERSISTENT : TS_PARENT_PRIMARY;
    s.parent_handle = handle;
    s.needs_auth = have_auth;
    s.parent_name = t.parent_name;
    ts_pcrsel_to_tpml(&sel, &s.pcrs);
    if (ts_sealed_encode(&s, &enc, &enclen) != 0)
        goto out;
    if (ts_write_new_file(o->out, enc, enclen) != 0)
        goto out;
    ts_info("sealed a new 32-byte key-encryption key to %s (PCRs %s)", o->out, o->pcrs);
    ret = TS_OK;
out:
    nc_memzero(kek, sizeof(kek));
    nc_memzero(&auth, sizeof(auth));
    nc_memzero(&owner, sizeof(owner));
    free(enc);
    ts_tpm_close(&t);
    return ret;
}

/* ---- unseal (shared by check, wrap, unwrap) ------------------------------------------------ */

static int unseal_kek(const opts *o, uint8_t kek[TS_KEKBYTES])
{
    uint8_t *buf = NULL;
    size_t len = 0;
    ts_sealed s;
    ts_pcrsel sel;
    ts_tpm t;
    TPM2B_AUTH auth, owner;
    int have_auth = 0, have_owner = 0, ret = -1;

    memset(&t, 0, sizeof(t));
    t.parent = ESYS_TR_NONE;
    memset(&auth, 0, sizeof(auth));
    memset(&owner, 0, sizeof(owner));
    nc_memzero(kek, TS_KEKBYTES);
    if (ts_read_file(o->sealed, 1u << 16, &buf, &len) != 0)
        return -1;
    if (ts_sealed_decode(buf, len, &s) != 0) {
        free(buf);
        return -1;
    }
    free(buf);
    if (ts_tpml_to_pcrsel(&s.pcrs, &sel) != 0)
        return -1;
    if (s.needs_auth && o->auth_file == NULL) {
        ts_err("%s was sealed with an authorization value: give --auth-file", o->sealed);
        return -1;
    }
    if (!s.needs_auth && o->auth_file != NULL) {
        ts_err("%s was sealed without an authorization value: leave --auth-file out", o->sealed);
        return -1;
    }
    if (s.parent_kind == TS_PARENT_PERSISTENT && o->owner_auth_file != NULL) {
        ts_err("%s uses a persistent parent: --owner-auth-file does not apply", o->sealed);
        return -1;
    }
    if (read_optional_auth(o->auth_file, &auth, &have_auth) != 0)
        goto out;
    if (read_optional_auth(o->owner_auth_file, &owner, &have_owner) != 0)
        goto out;
    if (ts_tpm_open(&t, o->tcti) != 0)
        goto out;
    if (ts_open_parent(&t, s.parent_kind, s.parent_handle, have_owner ? &owner : NULL) != 0)
        goto out;
    if (t.parent_name.size != s.parent_name.size ||
        memcmp(t.parent_name.name, s.parent_name.name, s.parent_name.size) != 0) {
        ts_err("the storage parent is not the one of seal time (another TPM, a TPM2_Clear since "
               "then, another key at the persistent handle, or a substituted public key)");
        goto out;
    }
    if (ts_unseal(&t, &sel, have_auth ? &auth : NULL, &s.pub, &s.priv, kek) != 0)
        goto out;
    ret = 0;
out:
    nc_memzero(&auth, sizeof(auth));
    nc_memzero(&owner, sizeof(owner));
    ts_tpm_close(&t);
    if (ret != 0)
        nc_memzero(kek, TS_KEKBYTES);
    return ret;
}

static int cmd_check(const opts *o)
{
    uint8_t kek[TS_KEKBYTES];
    int r;
    if (only(o, " sealed auth-file owner-auth-file tcti ") != 0 || need(o->sealed, "sealed") != 0)
        return TS_USAGE;
    r = unseal_kek(o, kek);
    nc_memzero(kek, sizeof(kek));
    if (r != 0)
        return TS_ERR;
    ts_info("%s: the key-encryption key can be unsealed with the current PCR values", o->sealed);
    return TS_OK;
}

/* ---- wrap / unwrap ----------------------------------------------------------------------- */

static int id_arg(const char *s, size_t *len)
{
    *len = s ? strlen(s) : 0;
    if (*len > NC_KEYS_WRAP_MAX_IDBYTES) {
        ts_err("an identifier is at most %d octets", NC_KEYS_WRAP_MAX_IDBYTES);
        return -1;
    }
    return 0;
}

static int cmd_wrap(const opts *o)
{
    uint8_t kek[TS_KEKBYTES];
    uint8_t *key = NULL, *out = NULL;
    size_t keylen = 0, outlen = 0, outcap, kidlen, kekidlen;
    nc_keys_wrap_to to;
    nc_keys_wrap_meta meta;
    int ret = TS_ERR, rc;

    nc_memzero(kek, sizeof(kek));
    if (only(o, " sealed in out form key-id kek-id auth-file owner-auth-file tcti ") != 0 ||
        need(o->sealed, "sealed") != 0 || need(o->in, "in") != 0 || need(o->out, "out") != 0)
        return TS_USAGE;
    if (id_arg(o->key_id, &kidlen) != 0 || id_arg(o->kek_id, &kekidlen) != 0)
        return TS_USAGE;
    if (o->auth_file != NULL && strcmp(o->auth_file, "-") == 0 && strcmp(o->in, "-") == 0) {
        ts_err("--in and --auth-file cannot both be standard input");
        return TS_USAGE;
    }
    memset(&meta, 0, sizeof(meta));
    if (ts_read_file(o->in, NC_KEYS_WRAP_MAX_KEYBYTES, &key, &keylen) != 0)
        return TS_ERR;
    if (keylen == 0) {
        ts_err("%s is empty", o->in);
        goto out;
    }
    if (o->form == NULL || strcmp(o->form, "pkcs8") == 0) {
        nc_keys_private pk;
        rc = nc_keys_pkcs8_decode(key, keylen, &pk);
        if (rc != NC_OK) {
            ts_err("%s is not a PKCS#8 private key (DER) of a known algorithm (nc_keys error %d); "
                   "use --form opaque for other octets", o->in, rc);
            goto out;
        }
        meta.key_alg = pk.alg;
        meta.key_form = NC_KEYS_KEYFORM_PKCS8;
        nc_memzero(&pk, sizeof(pk));
    } else if (strcmp(o->form, "opaque") == 0) {
        meta.key_alg = NC_KEYS_ALG_NONE;
        meta.key_form = NC_KEYS_KEYFORM_OPAQUE;
    } else {
        ts_err("--form must be pkcs8 or opaque");
        ret = TS_USAGE;
        goto out;
    }
    meta.key_id = (const uint8_t *)o->key_id;
    meta.key_id_len = kidlen;

    memset(&to, 0, sizeof(to));
    to.method = NC_KEYS_WRAP_KWP;
    to.kek = kek;
    to.kek_id = (const uint8_t *)o->kek_id;
    to.kek_id_len = kekidlen;
    outcap = nc_keys_wrapped_len(&to, kidlen, keylen);
    if (outcap == 0) {
        ts_err("the key cannot be wrapped (length)");
        goto out;
    }
    out = malloc(outcap);
    if (out == NULL) {
        ts_err("out of memory");
        goto out;
    }
    if (unseal_kek(o, kek) != 0)
        goto out;
    rc = nc_keys_wrap(&to, &meta, key, keylen, out, outcap, &outlen);
    nc_memzero(kek, sizeof(kek));
    if (rc != NC_OK) {
        ts_err("nc_keys_wrap failed (nc_keys error %d)", rc);
        goto out;
    }
    if (ts_write_new_file(o->out, out, outlen) != 0)
        goto out;
    ts_info("wrapped %s into %s (AES-256-KWP container)", o->in, o->out);
    ret = TS_OK;
out:
    nc_memzero(kek, sizeof(kek));
    if (key != NULL) {
        nc_memzero(key, keylen);
        free(key);
    }
    free(out);
    return ret;
}

static int cmd_unwrap(const opts *o)
{
    uint8_t kek[TS_KEKBYTES];
    uint8_t *in = NULL, *key = NULL;
    size_t inlen = 0, keylen = 0;
    nc_keys_wrapped_info info;
    nc_keys_unwrap_with with;
    int ret = TS_ERR, rc;

    nc_memzero(kek, sizeof(kek));
    if (only(o, " sealed in out auth-file owner-auth-file tcti ") != 0 ||
        need(o->sealed, "sealed") != 0 || need(o->in, "in") != 0 || need(o->out, "out") != 0)
        return TS_USAGE;
    if (o->auth_file != NULL && strcmp(o->auth_file, "-") == 0 && strcmp(o->in, "-") == 0) {
        ts_err("--in and --auth-file cannot both be standard input");
        return TS_USAGE;
    }
    if (ts_read_file(o->in, TS_MAX_FILEBYTES, &in, &inlen) != 0)
        return TS_ERR;
    rc = nc_keys_wrapped_parse(in, inlen, &info);
    if (rc != NC_OK) {
        ts_err("%s is not a wrapped-key container (nc_keys error %d)", o->in, rc);
        goto out;
    }
    if (info.method != NC_KEYS_WRAP_KWP) {
        ts_err("%s is not an AES-256-KWP container (method %d)", o->in, info.method);
        goto out;
    }
    key = malloc(info.key_cap);
    if (key == NULL) {
        ts_err("out of memory");
        goto out;
    }
    if (unseal_kek(o, kek) != 0)
        goto out;
    memset(&with, 0, sizeof(with));
    with.kek = kek;
    rc = nc_keys_unwrap(&with, in, inlen, key, info.key_cap, &keylen, NULL);
    nc_memzero(kek, sizeof(kek));
    if (rc != NC_OK) {
        ts_err("nc_keys_unwrap failed (nc_keys error %d%s)", rc,
               rc == NC_KEYS_ERR_AUTH ? ": wrong KEK, or the container was modified" : "");
        goto out;
    }
    if (ts_write_new_file(o->out, key, keylen) != 0)
        goto out;
    ts_info("unwrapped %s into %s", o->in, o->out);
    ret = TS_OK;
out:
    nc_memzero(kek, sizeof(kek));
    if (key != NULL) {
        nc_memzero(key, info.key_cap);
        free(key);
    }
    free(in);
    return ret;
}

int main(int argc, char **argv)
{
    opts o;
    if (argc == 2 && strcmp(argv[1], "--version") == 0) {
        printf("tpm-seal %s (libnewciphers; tpm2-tss ESAPI)\n", TPMSEAL_VERSION);
        return TS_OK;
    }
    if (argc == 2 && (strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0)) {
        fputs(USAGE, stdout);
        return TS_OK;
    }
    if (parse_args(argc, argv, &o) != 0)
        return TS_USAGE;
    if (ts_harden_process() != 0)
        return TS_ERR;
    /* tpm2-tss writes session keys (ESAPI, debug level) and command and response buffers
     * (trace level) to its log when TSS2_LOG asks for it. Fix the level at "error" for every
     * module before the first tpm2-tss call, whatever the environment says. */
#ifdef _WIN32
    if (_putenv_s("TSS2_LOG", "all+error") != 0) {
#else
    if (setenv("TSS2_LOG", "all+error", 1) != 0) {
#endif
        ts_err("cannot set TSS2_LOG");
        return TS_ERR;
    }
    if (strcmp(o.cmd, "seal") == 0)
        return cmd_seal(&o);
    if (strcmp(o.cmd, "check") == 0)
        return cmd_check(&o);
    if (strcmp(o.cmd, "wrap") == 0)
        return cmd_wrap(&o);
    if (strcmp(o.cmd, "unwrap") == 0)
        return cmd_unwrap(&o);
    ts_err("unknown command %s", o.cmd);
    fputs(USAGE, stderr);
    return TS_USAGE;
}
