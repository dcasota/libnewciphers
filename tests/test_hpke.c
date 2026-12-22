/* libnewciphers - nc_hpke tests. Vector files in tests/kat/hpke (see the README there).
 *  1. rfc9180_cfrg.txt: the official RFC 9180 vectors (64 suites x modes; those of the KEMs the library has): DeriveKeyPair of
 *     every key, enc, shared_secret, key_schedule_context, secret, key, base_nonce,
 *     exporter_secret, every ciphertext (sender and receiver, with the sequence numbers in
 *     between filled by real messages), every exported value, single-shot open
 *  2. hpke_pq_05.txt: the vectors of draft-ietf-hpke-pq-05 (ML-KEM, hybrid KEMs, one-stage KDFs)
 *  3. rfc9861_turboshake.txt: TurboSHAKE128/256 through nc_hpke_kdf_derive
 *  3a. wycheproof_hpke_*.txt: the twelve HPKE files of Project Wycheproof (X25519, ML-KEM-512,
 *     -768, -1024; encap, decrypt and sequence tests), every test
 *  4. round trips of every KEM x KDF x AEAD x mode, single-shot and context, in place
 *  5. negative tests: tampering, wrong suite / mode / key / info / PSK, PSK rules, lengths,
 *     NULL, invalid keys and enc, roles, sequence-number limit, failed open, RNG failure
 *  6. a run on a thread with a small stack */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "nc_hpke.h"
#include "nc_hybrid.h"
#include "nc_test_records.h"

static int failures = 0;
static long checks = 0;

#define CHECK(cond, ...)                                              \
    do {                                                              \
        checks++;                                                     \
        if (!(cond)) {                                                \
            failures++;                                               \
            if (failures <= 30) {                                     \
                printf("FAIL %s:%d: ", __FILE__, __LINE__);           \
                printf(__VA_ARGS__);                                  \
                printf("\n");                                         \
            }                                                         \
        }                                                             \
    } while (0)

/* ------------------------------------------------------------------ vector files */

#define MAXF 1700
#define MAXENC 12
#define MAXEXP 8

typedef struct {
    uint8_t b[MAXF];
    size_t n;
    int set;
} field;

typedef struct {
    unsigned long seq;
    field aad, nonce, pt, ct;
} enc_rec;

typedef struct {
    field ctx, val;
    unsigned long L;
} exp_rec;

typedef struct {
    int mode;
    nc_hpke_suite suite;
    field info, ikmE, ikmR, ikmS, skEm, skRm, skSm, pkEm, pkRm, pkSm, psk, psk_id, enc,
          shared_secret, suite_id, ksc, secret, key, base_nonce, exporter_secret;
    enc_rec e[MAXENC];
    size_t ne;
    exp_rec x[MAXEXP];
    size_t nx;
} vector;

static char line[8192];

static int hexval(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static void sethex(field *f, const char *hex)
{
    size_t len = strlen(hex), i;
    f->set = 0;
    if (len % 2 != 0 || len / 2 > MAXF) {
        CHECK(0, "bad hex field of length %u", (unsigned)len);
        return;
    }
    for (i = 0; i < len / 2; i++) {
        int hi = hexval(hex[2 * i]), lo = hexval(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            CHECK(0, "bad hex digit");
            return;
        }
        f->b[i] = (uint8_t)(hi << 4 | lo);
    }
    f->n = len / 2;
    f->set = 1;
}

/* next "name = value" line; returns 0 at end of file, 2 for an empty line */
static int next_field(FILE *fp, char **k, char **v)
{
    while (fgets(line, sizeof line, fp)) {
        char *s = line, *e;
        size_t n = strlen(s);
        while (n > 0 && (s[n - 1] == '\n' || s[n - 1] == '\r' || s[n - 1] == ' ')) s[--n] = 0;
        if (s[0] == '#') continue;
        if (n == 0) return 2;
        e = strstr(s, " =");
        if (!e) continue;
        *e = 0;
        e += 2;
        while (*e == ' ') e++;
        *k = s;
        *v = e;
        return 1;
    }
    return 0;
}

static int eq(const field *f, const uint8_t *got, size_t n)
{
    return f->set && f->n == n && memcmp(f->b, got, n) == 0;
}

/* ------------------------------------------------------------------ one known-answer vector */

static uint8_t g_pk[NC_HPKE_MAX_NPK], g_enc[NC_HPKE_MAX_NENC], g_ct[4096], g_pt[4096], g_tmp[4096];

static void run_vector(const vector *v, const char *file, int count)
{
    const nc_hpke_suite *su = &v->suite;
    uint16_t kem = su->kem;
    size_t npk = nc_hpke_kem_npk(kem), nsk = nc_hpke_kem_nsk(kem), nenc = nc_hpke_kem_nenc(kem);
    size_t nsec = nc_hpke_kem_nsecret(kem), nk = nc_hpke_aead_nk(su->aead), nh = nc_hpke_kdf_nh(su->kdf);
    uint8_t sk[NC_HPKE_MAX_NSK], ss[NC_HPKE_MAX_NSECRET], ss2[NC_HPKE_MAX_NSECRET], out[64];
    const uint8_t *skS = v->skSm.set ? v->skSm.b : NULL, *pkS = v->pkSm.set ? v->pkSm.b : NULL;
    size_t skSlen = v->skSm.set ? v->skSm.n : 0, pkSlen = v->pkSm.set ? v->pkSm.n : 0;
    const uint8_t *psk = v->psk.set ? v->psk.b : NULL, *psk_id = v->psk_id.set ? v->psk_id.b : NULL;
    size_t psklen = v->psk.set ? v->psk.n : 0, psk_idlen = v->psk_id.set ? v->psk_id.n : 0;
    nc_hpke_ctx cs, cr, c3;
    nc_hpke_kat_trace tr;
    unsigned long seq = 0;
    size_t i;
    int r;
#define IDF "%s #%d (kem %04x kdf %04x aead %04x mode %d)"
#define IDA file, count, su->kem, su->kdf, su->aead, v->mode
#define ID IDF, IDA

    CHECK(nc_hpke_suite_is_supported(su), ID);
    if (!nc_hpke_suite_is_supported(su)) return;
    CHECK(v->pkRm.n == npk && v->skRm.n == nsk && v->enc.n == nenc && v->shared_secret.n == nsec, ID);

    /* DeriveKeyPair */
    r = nc_hpke_derive_key_pair(kem, g_pk, sk, v->ikmR.b, v->ikmR.n);
    CHECK(r == 0 && eq(&v->pkRm, g_pk, npk) && eq(&v->skRm, sk, nsk), "DeriveKeyPair(ikmR) " ID);
    r = nc_hpke_public_from_private(kem, g_pk, v->skRm.b, v->skRm.n);
    CHECK(r == 0 && eq(&v->pkRm, g_pk, npk), "pk(skR) " ID);
    if (v->skEm.set) {
        r = nc_hpke_derive_key_pair(kem, g_pk, sk, v->ikmE.b, v->ikmE.n);
        CHECK(r == 0 && eq(&v->pkEm, g_pk, npk) && eq(&v->skEm, sk, nsk), "DeriveKeyPair(ikmE) " ID);
    }
    if (v->ikmS.set) {
        r = nc_hpke_derive_key_pair(kem, g_pk, sk, v->ikmS.b, v->ikmS.n);
        CHECK(r == 0 && eq(&v->pkSm, g_pk, npk) && eq(&v->skSm, sk, nsk), "DeriveKeyPair(ikmS) " ID);
    }
    CHECK(nc_hpke_deserialize_public_key(kem, g_pk, v->pkRm.b, v->pkRm.n) == 0 && eq(&v->pkRm, g_pk, npk),
          "DeserializePublicKey " ID);

    /* KEM */
    r = nc_hpke_kem_encap_derand(kem, ss, g_enc, v->pkRm.b, v->pkRm.n, skS, skSlen, v->ikmE.b, v->ikmE.n);
    CHECK(r == 0 && eq(&v->enc, g_enc, nenc) && eq(&v->shared_secret, ss, nsec), "Encap " ID);
    r = nc_hpke_kem_decap(kem, ss2, v->enc.b, v->enc.n, v->skRm.b, v->skRm.n, pkS, pkSlen);
    CHECK(r == 0 && eq(&v->shared_secret, ss2, nsec), "Decap " ID);

    /* key schedule from the shared secret of the vector */
    r = nc_hpke_key_schedule(&c3, su, NC_HPKE_ROLE_SENDER, v->mode, v->shared_secret.b, v->shared_secret.n,
                             v->info.b, v->info.n, psk, psklen, psk_id, psk_idlen, &tr);
    CHECK(r == 0, "KeySchedule " ID);
    if (v->ksc.set) {
        CHECK(eq(&v->ksc, tr.key_schedule_context, tr.key_schedule_context_len), "key_schedule_context " ID);
        CHECK(eq(&v->secret, tr.secret, tr.secret_len), "secret " ID);
    } else if (nc_hpke_kdf_is_one_stage(su->kdf)) {
        CHECK(tr.secret_len == 0 && tr.key_schedule_context_len == 0, "one-stage KDF " ID);
    } /* else: the hpke-pq file does not list the two intermediate values of the HKDF suites */
    if (v->suite_id.set) {
        uint8_t sid[10] = { 'H', 'P', 'K', 'E' };
        sid[4] = (uint8_t)(su->kem >> 8); sid[5] = (uint8_t)su->kem;
        sid[6] = (uint8_t)(su->kdf >> 8); sid[7] = (uint8_t)su->kdf;
        sid[8] = (uint8_t)(su->aead >> 8); sid[9] = (uint8_t)su->aead;
        CHECK(eq(&v->suite_id, sid, 10), "suite_id " ID);
    }
    if (nk != 0) {
        CHECK(eq(&v->key, c3.key, nk), "key " ID);
        CHECK(eq(&v->base_nonce, c3.base_nonce, NC_HPKE_NN), "base_nonce " ID);
    }
    CHECK(eq(&v->exporter_secret, c3.exporter_secret, nh), "exporter_secret " ID);
    nc_hpke_context_clear(&c3);

    /* the public way: SetupS (deterministic) and SetupR */
    r = nc_hpke_setup_sender_derand(&cs, g_enc, su, v->mode, v->pkRm.b, v->pkRm.n, v->info.b, v->info.n,
                                    psk, psklen, psk_id, psk_idlen, skS, skSlen, v->ikmE.b, v->ikmE.n);
    CHECK(r == 0 && eq(&v->enc, g_enc, nenc), "SetupS " ID);
    r = nc_hpke_setup_receiver(&cr, su, v->mode, v->enc.b, v->enc.n, v->skRm.b, v->skRm.n,
                               v->info.b, v->info.n, psk, psklen, psk_id, psk_idlen, pkS, pkSlen);
    CHECK(r == 0, "SetupR " ID);
    CHECK(eq(&v->exporter_secret, cs.exporter_secret, nh) && eq(&v->exporter_secret, cr.exporter_secret, nh)
          && cs.role == NC_HPKE_ROLE_SENDER && cr.role == NC_HPKE_ROLE_RECEIVER, "contexts " ID);
    if (nk != 0)
        CHECK(eq(&v->key, cs.key, nk) && eq(&v->key, cr.key, nk) && eq(&v->base_nonce, cs.base_nonce, 12)
              && eq(&v->base_nonce, cr.base_nonce, 12), "context keys " ID);

    for (i = 0; i < v->ne; i++) {
        const enc_rec *e = &v->e[i];
        uint8_t nonce[12];
        int j;
        /* messages the file does not list: advance both contexts with a real message */
        while (seq < e->seq) {
            static const uint8_t filler[5] = { 'f', 'i', 'l', 'l', 0 };
            r = nc_hpke_context_seal(&cs, NULL, 0, filler, 5, g_ct);
            if (r == 0) r = nc_hpke_context_open(&cr, NULL, 0, g_ct, 5 + 16, g_tmp);
            if (r != 0 || memcmp(g_tmp, filler, 5) != 0) {
                CHECK(0, "filler message %lu " IDF, seq, IDA);
                return;
            }
            seq++;
        }
        memcpy(nonce, v->base_nonce.b, 12);
        for (j = 0; j < 8; j++) nonce[11 - j] ^= (uint8_t)((uint64_t)e->seq >> (8 * j));
        CHECK(eq(&e->nonce, nonce, 12), "nonce of seq %lu " IDF, e->seq, IDA);
        r = nc_hpke_context_seal(&cs, e->aad.b, e->aad.n, e->pt.b, e->pt.n, g_ct);
        CHECK(r == 0 && eq(&e->ct, g_ct, e->pt.n + 16), "ct of seq %lu " IDF, e->seq, IDA);
        r = nc_hpke_context_open(&cr, e->aad.b, e->aad.n, e->ct.b, e->ct.n, g_pt);
        CHECK(r == 0 && eq(&e->pt, g_pt, e->ct.n - 16), "pt of seq %lu " IDF, e->seq, IDA);
        seq++;
        CHECK(cs.seq == seq && cr.seq == seq, "sequence number " ID);
        if (e->seq == 0) {
            /* single-shot open of the first message */
            switch (v->mode) {
            case NC_HPKE_MODE_BASE:
                r = nc_hpke_open(su, g_pt, v->enc.b, v->enc.n, v->skRm.b, v->skRm.n, v->info.b, v->info.n,
                                 e->aad.b, e->aad.n, e->ct.b, e->ct.n);
                break;
            case NC_HPKE_MODE_PSK:
                r = nc_hpke_open_psk(su, g_pt, v->enc.b, v->enc.n, v->skRm.b, v->skRm.n, v->info.b, v->info.n,
                                     e->aad.b, e->aad.n, e->ct.b, e->ct.n, psk, psklen, psk_id, psk_idlen);
                break;
            case NC_HPKE_MODE_AUTH:
                r = nc_hpke_open_auth(su, g_pt, v->enc.b, v->enc.n, v->skRm.b, v->skRm.n, v->info.b, v->info.n,
                                      e->aad.b, e->aad.n, e->ct.b, e->ct.n, pkS, pkSlen);
                break;
            default:
                r = nc_hpke_open_auth_psk(su, g_pt, v->enc.b, v->enc.n, v->skRm.b, v->skRm.n, v->info.b,
                                          v->info.n, e->aad.b, e->aad.n, e->ct.b, e->ct.n, psk, psklen,
                                          psk_id, psk_idlen, pkS, pkSlen);
                break;
            }
            CHECK(r == 0 && eq(&e->pt, g_pt, e->ct.n - 16), "single-shot open " ID);
        }
    }
    if (nk == 0) {
        CHECK(v->ne == 0, "export-only vector with encryptions " ID);
        CHECK(nc_hpke_context_seal(&cs, NULL, 0, g_tmp, 1, g_ct) == NC_HPKE_ERR_UNSUPPORTED
              && nc_hpke_context_open(&cr, NULL, 0, g_ct, 17, g_pt) == NC_HPKE_ERR_UNSUPPORTED,
              "export-only context must not encrypt " ID);
    }
    for (i = 0; i < v->nx; i++) {
        const exp_rec *x = &v->x[i];
        CHECK(x->L <= sizeof out, "export length");
        r = nc_hpke_context_export(&cs, out, x->L, x->ctx.b, x->ctx.n);
        CHECK(r == 0 && eq(&x->val, out, x->L), "export (sender) " ID);
        r = nc_hpke_context_export(&cr, out, x->L, x->ctx.b, x->ctx.n);
        CHECK(r == 0 && eq(&x->val, out, x->L), "export (receiver) " ID);
    }
    nc_hpke_context_clear(&cs);
    nc_hpke_context_clear(&cr);
#undef ID
#undef IDF
#undef IDA
}

static vector V; /* large */

static int run_vector_file(const char *name, int *with_enc, int *nenc, int *nexp)
{
    FILE *fp = fopen(name, "r");
    char *k, *v;
    int count = -1, n = 0, t;
    if (!fp) {
        CHECK(0, "cannot open %s", name);
        return 0;
    }
    for (;;) {
        t = next_field(fp, &k, &v);
        if (t == 0 || (t == 1 && strcmp(k, "count") == 0)) {
            if (count >= 0) {
                run_vector(&V, name, count);
                n++;
                if (V.ne) (*with_enc)++;
                *nenc += (int)V.ne;
                *nexp += (int)V.nx;
            }
            if (t == 0) break;
            memset(&V, 0, sizeof V);
            count = atoi(v);
            continue;
        }
        if (t != 1) continue;
#define F(nm, fld) else if (strcmp(k, nm) == 0) sethex(&V.fld, v)
        if (strcmp(k, "mode") == 0) V.mode = atoi(v);
        else if (strcmp(k, "kem_id") == 0) V.suite.kem = (uint16_t)atoi(v);
        else if (strcmp(k, "kdf_id") == 0) V.suite.kdf = (uint16_t)atoi(v);
        else if (strcmp(k, "aead_id") == 0) V.suite.aead = (uint16_t)atoi(v);
        F("info", info); F("ikmE", ikmE); F("ikmR", ikmR); F("ikmS", ikmS);
        F("skEm", skEm); F("skRm", skRm); F("skSm", skSm);
        F("pkEm", pkEm); F("pkRm", pkRm); F("pkSm", pkSm);
        F("psk", psk); F("psk_id", psk_id); F("enc", enc); F("shared_secret", shared_secret);
        F("suite_id", suite_id); F("key_schedule_context", ksc); F("secret", secret); F("key", key);
        F("base_nonce", base_nonce); F("exporter_secret", exporter_secret);
        else if (strcmp(k, "seq") == 0) {
            if (V.ne < MAXENC) V.e[V.ne].seq = strtoul(v, NULL, 10);
            else CHECK(0, "too many encryptions");
        }
        else if (strcmp(k, "aad") == 0 && V.ne < MAXENC) sethex(&V.e[V.ne].aad, v);
        else if (strcmp(k, "nonce") == 0 && V.ne < MAXENC) sethex(&V.e[V.ne].nonce, v);
        else if (strcmp(k, "pt") == 0 && V.ne < MAXENC) sethex(&V.e[V.ne].pt, v);
        else if (strcmp(k, "ct") == 0 && V.ne < MAXENC) { sethex(&V.e[V.ne].ct, v); V.ne++; }
        else if (strcmp(k, "exporter_context") == 0) {
            if (V.nx < MAXEXP) sethex(&V.x[V.nx].ctx, v);
            else CHECK(0, "too many exports");
        }
        else if (strcmp(k, "L") == 0 && V.nx < MAXEXP) V.x[V.nx].L = strtoul(v, NULL, 10);
        else if (strcmp(k, "exported_value") == 0 && V.nx < MAXEXP) { sethex(&V.x[V.nx].val, v); V.nx++; }
        else CHECK(0, "%s: unknown field %s", name, k);
#undef F
    }
    fclose(fp);
    return n;
}

/* ------------------------------------------------------------------ TurboSHAKE (RFC 9861) */

static void test_turboshake(void)
{
    FILE *fp = fopen("rfc9861_turboshake.txt", "r");
    char *k, *v;
    unsigned long kdf = 0, msglen = 0, outlen = 0, i;
    field tail;
    int n = 0, t;
    if (!fp) {
        CHECK(0, "cannot open rfc9861_turboshake.txt");
        return;
    }
    while ((t = next_field(fp, &k, &v)) != 0) {
        if (t != 1) continue;
        if (strcmp(k, "kdf") == 0) kdf = strtoul(v, NULL, 10);
        else if (strcmp(k, "msglen") == 0) msglen = strtoul(v, NULL, 10);
        else if (strcmp(k, "outlen") == 0) outlen = strtoul(v, NULL, 10);
        else if (strcmp(k, "tail") == 0) {
            uint8_t *msg = malloc(msglen + 1), *out = malloc(outlen + 1);
            sethex(&tail, v);
            if (!msg || !out) {
                CHECK(0, "out of memory");
            } else {
                for (i = 0; i < msglen; i++) msg[i] = (uint8_t)(i % 251);
                CHECK(nc_hpke_kdf_derive((uint16_t)kdf, out, outlen, msg, msglen) == 0
                      && outlen >= tail.n && memcmp(out + outlen - tail.n, tail.b, tail.n) == 0,
                      "TurboSHAKE vector %d (kdf %lu, msglen %lu, outlen %lu)", n, kdf, msglen, outlen);
            }
            free(msg);
            free(out);
            n++;
        }
    }
    fclose(fp);
    CHECK(n == 19, "TurboSHAKE: %d vectors", n);
    /* SHAKE through the same entry point: SHAKE128("") and SHAKE256("") of FIPS 202 */
    {
        static const uint8_t s128[8] = { 0x7f, 0x9c, 0x2b, 0xa4, 0xe8, 0x8f, 0x82, 0x7d };
        static const uint8_t s256[8] = { 0x46, 0xb9, 0xdd, 0x2b, 0x0b, 0xa8, 0x8d, 0x13 };
        uint8_t o[8];
        CHECK(nc_hpke_kdf_derive(NC_HPKE_KDF_SHAKE128, o, 8, NULL, 0) == 0 && memcmp(o, s128, 8) == 0, "SHAKE128");
        CHECK(nc_hpke_kdf_derive(NC_HPKE_KDF_SHAKE256, o, 8, NULL, 0) == 0 && memcmp(o, s256, 8) == 0, "SHAKE256");
        CHECK(nc_hpke_kdf_derive(NC_HPKE_KDF_HKDF_SHA256, o, 8, NULL, 0) == NC_HPKE_ERR_UNSUPPORTED, "Derive of HKDF");
    }
    printf("TurboSHAKE (RFC 9861): %d vectors\n", n);
}

/* ------------------------------------------------------------------ round trips */

static const uint16_t KEMS[] = { 0x0010, 0x0011, 0x0020, 0x0040, 0x0041, 0x0042, 0x0050, 0x0051, 0x647a };
static const uint16_t KDFS[] = { 1, 2, 3, 0x10, 0x11, 0x12, 0x13 };
static const uint16_t AEADS[] = { 1, 2, 3, 0xFFFF };
#define NKEMS (sizeof KEMS / sizeof KEMS[0])
#define NKDFS (sizeof KDFS / sizeof KDFS[0])
#define NAEADS (sizeof AEADS / sizeof AEADS[0])

static uint8_t PSK[32], PSK_ID[7] = { 'p', 's', 'k', '-', 'i', 'd', '1' };
static const uint8_t INFO[9] = { 't', 'e', 's', 't', ' ', 'i', 'n', 'f', 'o' };
static const uint8_t AAD[3] = { 'a', 'a', 'd' };

typedef struct {
    uint8_t pk[NC_HPKE_MAX_NPK], sk[NC_HPKE_MAX_NSK];
    uint8_t pkS[NC_HPKE_MAX_NPK], skS[NC_HPKE_MAX_NSK];
    size_t npk, nsk, nenc;
} keys_t;

static keys_t KEYS[NKEMS];

static void make_keys(void)
{
    size_t i;
    for (i = 0; i < NKEMS; i++) {
        keys_t *k = &KEYS[i];
        uint8_t pk2[NC_HPKE_MAX_NPK];
        k->npk = nc_hpke_kem_npk(KEMS[i]);
        k->nsk = nc_hpke_kem_nsk(KEMS[i]);
        k->nenc = nc_hpke_kem_nenc(KEMS[i]);
        CHECK(nc_hpke_generate_key_pair(KEMS[i], k->pk, k->sk) == 0, "GenerateKeyPair %04x", KEMS[i]);
        CHECK(nc_hpke_generate_key_pair(KEMS[i], k->pkS, k->skS) == 0, "GenerateKeyPair %04x", KEMS[i]);
        CHECK(memcmp(k->sk, k->skS, k->nsk) != 0, "two generated keys are equal");
        CHECK(nc_hpke_public_from_private(KEMS[i], pk2, k->sk, k->nsk) == 0 && memcmp(pk2, k->pk, k->npk) == 0,
              "pk(sk) of a generated key %04x", KEMS[i]);
        CHECK(nc_hpke_deserialize_public_key(KEMS[i], pk2, k->pk, k->npk) == 0
              && nc_hpke_deserialize_public_key(KEMS[i], NULL, k->pk, k->npk) == 0
              && nc_hpke_deserialize_private_key(KEMS[i], NULL, k->sk, k->nsk) == 0, "deserialize %04x", KEMS[i]);
        CHECK(nc_hpke_deserialize_public_key(KEMS[i], pk2, k->pk, k->npk - 1) == NC_HPKE_ERR_KEY
              && nc_hpke_deserialize_private_key(KEMS[i], NULL, k->sk, k->nsk + 1) == NC_HPKE_ERR_KEY,
              "deserialize, wrong length %04x", KEMS[i]);
    }
}

static int seal_mode(const nc_hpke_suite *su, int mode, const keys_t *k, uint8_t *enc, uint8_t *ct,
                     const uint8_t *pt, size_t ptlen)
{
    switch (mode) {
    case 0: return nc_hpke_seal(su, enc, ct, k->pk, k->npk, INFO, sizeof INFO, AAD, sizeof AAD, pt, ptlen);
    case 1: return nc_hpke_seal_psk(su, enc, ct, k->pk, k->npk, INFO, sizeof INFO, AAD, sizeof AAD, pt, ptlen,
                                    PSK, sizeof PSK, PSK_ID, sizeof PSK_ID);
    case 2: return nc_hpke_seal_auth(su, enc, ct, k->pk, k->npk, INFO, sizeof INFO, AAD, sizeof AAD, pt, ptlen,
                                     k->skS, k->nsk);
    default: return nc_hpke_seal_auth_psk(su, enc, ct, k->pk, k->npk, INFO, sizeof INFO, AAD, sizeof AAD, pt,
                                          ptlen, PSK, sizeof PSK, PSK_ID, sizeof PSK_ID, k->skS, k->nsk);
    }
}

static int open_mode(const nc_hpke_suite *su, int mode, const keys_t *k, uint8_t *pt, const uint8_t *enc,
                     const uint8_t *ct, size_t ctlen)
{
    switch (mode) {
    case 0: return nc_hpke_open(su, pt, enc, k->nenc, k->sk, k->nsk, INFO, sizeof INFO, AAD, sizeof AAD, ct, ctlen);
    case 1: return nc_hpke_open_psk(su, pt, enc, k->nenc, k->sk, k->nsk, INFO, sizeof INFO, AAD, sizeof AAD, ct,
                                    ctlen, PSK, sizeof PSK, PSK_ID, sizeof PSK_ID);
    case 2: return nc_hpke_open_auth(su, pt, enc, k->nenc, k->sk, k->nsk, INFO, sizeof INFO, AAD, sizeof AAD, ct,
                                     ctlen, k->pkS, k->npk);
    default: return nc_hpke_open_auth_psk(su, pt, enc, k->nenc, k->sk, k->nsk, INFO, sizeof INFO, AAD, sizeof AAD,
                                          ct, ctlen, PSK, sizeof PSK, PSK_ID, sizeof PSK_ID, k->pkS, k->npk);
    }
}

static int setup_pair(nc_hpke_ctx *cs, nc_hpke_ctx *cr, const nc_hpke_suite *su, int mode, const keys_t *k,
                      uint8_t *enc)
{
    int psk = mode == 1 || mode == 3, auth = mode >= 2, r;
    r = nc_hpke_setup_sender(cs, enc, su, mode, k->pk, k->npk, INFO, sizeof INFO, psk ? PSK : NULL,
                             psk ? sizeof PSK : 0, psk ? PSK_ID : NULL, psk ? sizeof PSK_ID : 0,
                             auth ? k->skS : NULL, auth ? k->nsk : 0);
    if (r != 0) return r;
    return nc_hpke_setup_receiver(cr, su, mode, enc, k->nenc, k->sk, k->nsk, INFO, sizeof INFO,
                                  psk ? PSK : NULL, psk ? sizeof PSK : 0, psk ? PSK_ID : NULL,
                                  psk ? sizeof PSK_ID : 0, auth ? k->pkS : NULL, auth ? k->npk : 0);
}

static void test_roundtrips(int small)
{
    static uint8_t msg[300], buf[300 + 16], back[300];
    static const size_t LENS[] = { 0, 1, 15, 16, 17, 300 };
    size_t ki, di, ai, li, i;
    int mode, n = 0, r;
    nc_hpke_ctx cs, cr;
    for (i = 0; i < sizeof msg; i++) msg[i] = (uint8_t)(i * 7 + 1);
    for (ki = 0; ki < NKEMS; ki++) {
        const keys_t *k = &KEYS[ki];
        int auth_ok = nc_hpke_kem_has_auth(KEMS[ki]);
        for (di = 0; di < NKDFS; di++) for (ai = 0; ai < NAEADS; ai++) for (mode = 0; mode < 4; mode++) {
            nc_hpke_suite su;
            uint8_t e1[32], e2[32];
            su.kem = KEMS[ki]; su.kdf = KDFS[di]; su.aead = AEADS[ai];
            if (small && (di + ai + (size_t)mode) % 5 != 0) continue;   /* a sample on the small stack */
            if (mode >= 2 && !auth_ok) {
                CHECK(seal_mode(&su, mode, k, g_enc, buf, msg, 5) == NC_HPKE_ERR_UNSUPPORTED,
                      "auth mode with KEM %04x must be refused", su.kem);
                CHECK(nc_hpke_setup_receiver(&cr, &su, mode, g_enc, k->nenc, k->sk, k->nsk, NULL, 0,
                                             mode == 3 ? PSK : NULL, mode == 3 ? 32 : 0,
                                             mode == 3 ? PSK_ID : NULL, mode == 3 ? 7 : 0, k->pkS, k->npk)
                      == NC_HPKE_ERR_UNSUPPORTED && cr.role == 0, "auth receiver with KEM %04x", su.kem);
                continue;
            }
            n++;
            if (su.aead == 0xFFFF) {
                CHECK(seal_mode(&su, mode, k, g_enc, buf, msg, 5) == NC_HPKE_ERR_UNSUPPORTED, "seal, export-only");
            } else {
                li = (ki + di + ai + (size_t)mode) % (sizeof LENS / sizeof LENS[0]);
                r = seal_mode(&su, mode, k, g_enc, buf, msg, LENS[li]);
                CHECK(r == 0, "seal kem %04x kdf %04x aead %04x mode %d: %d", su.kem, su.kdf, su.aead, mode, r);
                memset(back, 0xEE, sizeof back);
                r = open_mode(&su, mode, k, back, g_enc, buf, LENS[li] + 16);
                CHECK(r == 0 && memcmp(back, msg, LENS[li]) == 0,
                      "open kem %04x kdf %04x aead %04x mode %d: %d", su.kem, su.kdf, su.aead, mode, r);
                /* in place */
                memcpy(buf, msg, LENS[li]);
                r = seal_mode(&su, mode, k, g_enc, buf, buf, LENS[li]);
                if (r == 0) r = open_mode(&su, mode, k, buf, g_enc, buf, LENS[li] + 16);
                CHECK(r == 0 && memcmp(buf, msg, LENS[li]) == 0, "in place kem %04x kdf %04x", su.kem, su.kdf);
            }
            /* context: three messages and exports */
            r = setup_pair(&cs, &cr, &su, mode, k, g_enc);
            CHECK(r == 0, "setup kem %04x kdf %04x aead %04x mode %d: %d", su.kem, su.kdf, su.aead, mode, r);
            if (r != 0) continue;
            if (su.aead != 0xFFFF) {
                for (i = 0; i < 3; i++) {
                    r = nc_hpke_context_seal(&cs, AAD, i, msg, 40 + i, buf);
                    if (r == 0) r = nc_hpke_context_open(&cr, AAD, i, buf, 40 + i + 16, back);
                    CHECK(r == 0 && memcmp(back, msg, 40 + i) == 0 && cs.seq == i + 1 && cr.seq == i + 1,
                          "context message %u kem %04x kdf %04x", (unsigned)i, su.kem, su.kdf);
                }
            }
            CHECK(nc_hpke_context_export(&cs, e1, 32, INFO, 4) == 0 && nc_hpke_context_export(&cr, e2, 32, INFO, 4) == 0
                  && memcmp(e1, e2, 32) == 0, "export kem %04x kdf %04x", su.kem, su.kdf);
            CHECK(nc_hpke_context_export(&cr, e2, 32, INFO, 5) == 0 && memcmp(e1, e2, 32) != 0, "export context");
            nc_hpke_context_clear(&cs);
            nc_hpke_context_clear(&cr);
        }
    }
    if (!small) printf("round trips: %d suite/mode combinations (single-shot, in place, context, export)\n", n);
}

/* ------------------------------------------------------------------ negative tests */

static int all_zero(const uint8_t *p, size_t n)
{
    size_t i;
    uint8_t a = 0;
    for (i = 0; i < n; i++) a |= p[i];
    return a == 0;
}

static void test_tamper(void)
{
    static const uint8_t msg[24] = "attack at dawn, 24 bytes";
    uint8_t ct[24 + 16], pt[24], bad[NC_HPKE_MAX_NENC];
    size_t ki, i;
    for (ki = 0; ki < NKEMS; ki++) {
        const keys_t *k = &KEYS[ki];
        nc_hpke_suite su, su2;
        size_t step;
        int r;
        su.kem = KEMS[ki];
        su.kdf = ki % 2 ? NC_HPKE_KDF_HKDF_SHA256 : NC_HPKE_KDF_SHAKE256;
        su.aead = ki % 3 == 0 ? NC_HPKE_AEAD_CHACHA20_POLY1305 : NC_HPKE_AEAD_AES_256_GCM;
        CHECK(nc_hpke_seal(&su, g_enc, ct, k->pk, k->npk, INFO, 9, AAD, 3, msg, 24) == 0, "seal");
        CHECK(nc_hpke_open(&su, pt, g_enc, k->nenc, k->sk, k->nsk, INFO, 9, AAD, 3, ct, 40) == 0, "open");
        /* every bit position class of ciphertext and tag */
        for (i = 0; i < 40; i++) {
            ct[i] ^= (uint8_t)(1u << (i % 8));
            memset(pt, 0xAA, sizeof pt);
            CHECK(nc_hpke_open(&su, pt, g_enc, k->nenc, k->sk, k->nsk, INFO, 9, AAD, 3, ct, 40) == NC_HPKE_ERR_OPEN
                  && all_zero(pt, 24), "tampered ct byte %u, kem %04x", (unsigned)i, su.kem);
            ct[i] ^= (uint8_t)(1u << (i % 8));
        }
        /* aad, info, truncation, extension */
        CHECK(nc_hpke_open(&su, pt, g_enc, k->nenc, k->sk, k->nsk, INFO, 9, AAD, 2, ct, 40) == NC_HPKE_ERR_OPEN, "aad");
        CHECK(nc_hpke_open(&su, pt, g_enc, k->nenc, k->sk, k->nsk, INFO, 8, AAD, 3, ct, 40) == NC_HPKE_ERR_OPEN, "info");
        CHECK(nc_hpke_open(&su, pt, g_enc, k->nenc, k->sk, k->nsk, INFO, 9, AAD, 3, ct, 39) == NC_HPKE_ERR_OPEN, "short");
        CHECK(nc_hpke_open(&su, pt, g_enc, k->nenc, k->sk, k->nsk, INFO, 9, AAD, 3, ct, 15) == NC_HPKE_ERR_OPEN, "< tag");
        CHECK(nc_hpke_open(&su, pt, g_enc, k->nenc, k->sk, k->nsk, INFO, 9, AAD, 3, ct, 0) == NC_HPKE_ERR_OPEN, "empty");
        /* enc: wrong length is a key error; a modified enc never opens */
        CHECK(nc_hpke_open(&su, pt, g_enc, k->nenc - 1, k->sk, k->nsk, INFO, 9, AAD, 3, ct, 40) == NC_HPKE_ERR_KEY
              && nc_hpke_open(&su, pt, g_enc, k->nenc + 1, k->sk, k->nsk, INFO, 9, AAD, 3, ct, 40) == NC_HPKE_ERR_KEY,
              "enc length, kem %04x", su.kem);
        step = k->nenc > 200 ? 97 : 1;
        for (i = 0; i < k->nenc; i += step) {
            memcpy(bad, g_enc, k->nenc);
            bad[i] ^= 0x04;
            r = nc_hpke_open(&su, pt, bad, k->nenc, k->sk, k->nsk, INFO, 9, AAD, 3, ct, 40);
            CHECK((r == NC_HPKE_ERR_OPEN || r == NC_HPKE_ERR_KEY) && all_zero(pt, 24),
                  "tampered enc byte %u, kem %04x: %d", (unsigned)i, su.kem, r);
        }
        /* wrong private key, wrong mode */
        CHECK(nc_hpke_open(&su, pt, g_enc, k->nenc, k->skS, k->nsk, INFO, 9, AAD, 3, ct, 40) == NC_HPKE_ERR_OPEN,
              "wrong key, kem %04x", su.kem);
        CHECK(nc_hpke_open_psk(&su, pt, g_enc, k->nenc, k->sk, k->nsk, INFO, 9, AAD, 3, ct, 40, PSK, 32, PSK_ID, 7)
              == NC_HPKE_ERR_OPEN, "base message opened in PSK mode");
        /* cross-suite confusion: another KDF, another AEAD */
        su2 = su;
        su2.kdf = su.kdf == NC_HPKE_KDF_HKDF_SHA256 ? NC_HPKE_KDF_HKDF_SHA512 : NC_HPKE_KDF_SHAKE128;
        CHECK(nc_hpke_open(&su2, pt, g_enc, k->nenc, k->sk, k->nsk, INFO, 9, AAD, 3, ct, 40) == NC_HPKE_ERR_OPEN,
              "other KDF, kem %04x", su.kem);
        su2 = su;
        su2.aead = su.aead == NC_HPKE_AEAD_AES_256_GCM ? NC_HPKE_AEAD_CHACHA20_POLY1305 : NC_HPKE_AEAD_AES_256_GCM;
        CHECK(nc_hpke_open(&su2, pt, g_enc, k->nenc, k->sk, k->nsk, INFO, 9, AAD, 3, ct, 40) == NC_HPKE_ERR_OPEN,
              "other AEAD, kem %04x", su.kem);
        su2.aead = NC_HPKE_AEAD_AES_128_GCM;
        CHECK(nc_hpke_open(&su2, pt, g_enc, k->nenc, k->sk, k->nsk, INFO, 9, AAD, 3, ct, 40) == NC_HPKE_ERR_OPEN,
              "AES-128-GCM, kem %04x", su.kem);
    }
    /* another KEM of the same sizes: DHKEM(X25519) message opened as ... there is none with
     * equal Nenc and Nsk among the KEMs, so the length check already separates them */
    {
        nc_hpke_suite a = { 0x0020, 1, 1 }, b = { 0x0010, 1, 1 };
        CHECK(nc_hpke_seal(&a, g_enc, ct, KEYS[2].pk, 32, NULL, 0, NULL, 0, msg, 24) == 0, "seal");
        CHECK(nc_hpke_open(&b, pt, g_enc, 32, KEYS[2].sk, 32, NULL, 0, NULL, 0, ct, 40) == NC_HPKE_ERR_KEY,
              "X25519 message with the P-256 suite");
        /* ML-KEM-768 vs MLKEM768-X25519 share nothing either */
        b.kem = 0x0041;
        CHECK(nc_hpke_open(&b, pt, g_enc, 32, KEYS[4].sk, 64, NULL, 0, NULL, 0, ct, 40) == NC_HPKE_ERR_KEY,
              "X25519 message with the ML-KEM suite");
    }
    /* auth: wrong sender key, and auth vs base */
    {
        nc_hpke_suite su = { 0x0010, 1, 2 };
        const keys_t *k = &KEYS[0];
        CHECK(nc_hpke_seal_auth(&su, g_enc, ct, k->pk, k->npk, INFO, 9, AAD, 3, msg, 24, k->skS, k->nsk) == 0, "seal_auth");
        CHECK(nc_hpke_open_auth(&su, pt, g_enc, k->nenc, k->sk, k->nsk, INFO, 9, AAD, 3, ct, 40, k->pkS, k->npk) == 0,
              "open_auth");
        CHECK(nc_hpke_open_auth(&su, pt, g_enc, k->nenc, k->sk, k->nsk, INFO, 9, AAD, 3, ct, 40, k->pk, k->npk)
              == NC_HPKE_ERR_OPEN, "open_auth with another sender key");
        CHECK(nc_hpke_open(&su, pt, g_enc, k->nenc, k->sk, k->nsk, INFO, 9, AAD, 3, ct, 40) == NC_HPKE_ERR_OPEN,
              "auth message opened in base mode");
        CHECK(nc_hpke_open_auth(&su, pt, g_enc, k->nenc, k->sk, k->nsk, INFO, 9, AAD, 3, ct, 40, k->pkS, k->npk - 1)
              == NC_HPKE_ERR_KEY, "pkS length");
        memcpy(bad, k->pkS, k->npk);
        bad[k->npk - 1] ^= 1; /* not on the curve */
        CHECK(nc_hpke_open_auth(&su, pt, g_enc, k->nenc, k->sk, k->nsk, INFO, 9, AAD, 3, ct, 40, bad, k->npk)
              == NC_HPKE_ERR_KEY, "invalid pkS");
        CHECK(nc_hpke_seal_auth(&su, g_enc, ct, k->pk, k->npk, INFO, 9, AAD, 3, msg, 24, k->skS, k->nsk - 1)
              == NC_HPKE_ERR_KEY, "skS length");
        CHECK(nc_hpke_seal_auth(&su, g_enc, ct, k->pk, k->npk, INFO, 9, AAD, 3, msg, 24, NULL, 0)
              == NC_HPKE_ERR_FAIL, "auth without skS");
    }
    /* PSK: wrong psk, wrong psk_id */
    {
        nc_hpke_suite su = { 0x0041, 0x11, 3 };
        const keys_t *k = &KEYS[4];
        uint8_t psk2[32];
        memcpy(psk2, PSK, 32);
        psk2[31] ^= 1;
        CHECK(nc_hpke_seal_psk(&su, g_enc, ct, k->pk, k->npk, INFO, 9, AAD, 3, msg, 24, PSK, 32, PSK_ID, 7) == 0, "seal_psk");
        CHECK(nc_hpke_open_psk(&su, pt, g_enc, k->nenc, k->sk, k->nsk, INFO, 9, AAD, 3, ct, 40, PSK, 32, PSK_ID, 7) == 0
              && memcmp(pt, msg, 24) == 0, "open_psk");
        CHECK(nc_hpke_open_psk(&su, pt, g_enc, k->nenc, k->sk, k->nsk, INFO, 9, AAD, 3, ct, 40, psk2, 32, PSK_ID, 7)
              == NC_HPKE_ERR_OPEN, "wrong psk");
        CHECK(nc_hpke_open_psk(&su, pt, g_enc, k->nenc, k->sk, k->nsk, INFO, 9, AAD, 3, ct, 40, PSK, 32, PSK_ID, 6)
              == NC_HPKE_ERR_OPEN, "wrong psk_id");
        CHECK(nc_hpke_open(&su, pt, g_enc, k->nenc, k->sk, k->nsk, INFO, 9, AAD, 3, ct, 40) == NC_HPKE_ERR_OPEN,
              "psk message opened in base mode");
    }
    printf("tampering and confusion tests done\n");
}

static void test_arguments(void)
{
    static const uint8_t msg[8] = "8 bytes";
    static uint8_t big[70000];
    uint8_t ct[64], pt[64], out[64], enc[NC_HPKE_MAX_NENC], sk[NC_HPKE_MAX_NSK];
    nc_hpke_suite su = { 0x0020, 1, 1 }, bad;
    const keys_t *k = &KEYS[2];
    nc_hpke_ctx cs, cr, cx;
    int mode, r;

    /* lookups */
    CHECK(nc_hpke_kem_nsecret(0x0010) == 32 && nc_hpke_kem_nenc(0x0010) == 65 && nc_hpke_kem_npk(0x0010) == 65
          && nc_hpke_kem_nsk(0x0010) == 32, "P-256 sizes (RFC 9180 table 2)");
    CHECK(nc_hpke_kem_nsecret(0x0011) == 48 && nc_hpke_kem_nenc(0x0011) == 97 && nc_hpke_kem_nsk(0x0011) == 48, "P-384");
    /* DHKEM(P-521) and DHKEM(X448) of RFC 9180 are not in the library */
    CHECK(nc_hpke_kem_nsecret(0x0012) == 0 && nc_hpke_kem_nenc(0x0012) == 0 && nc_hpke_kem_npk(0x0012) == 0
          && nc_hpke_kem_nsk(0x0012) == 0 && nc_hpke_kem_nrandom(0x0012) == 0 && !nc_hpke_kem_has_auth(0x0012), "P-521 is unknown");
    CHECK(NC_HPKE_MAX_NSECRET == 48 && NC_HPKE_MAX_NSK == 64 && NC_HPKE_MAX_NPK == 1665 && NC_HPKE_MAX_NENC == 1665, "maxima");
    CHECK(nc_hpke_kem_nsecret(0x0020) == 32 && nc_hpke_kem_nenc(0x0020) == 32 && nc_hpke_kem_nsk(0x0020) == 32, "X25519");
    CHECK(nc_hpke_kem_nenc(0x0040) == 768 && nc_hpke_kem_npk(0x0040) == 800 && nc_hpke_kem_nsk(0x0040) == 64
          && nc_hpke_kem_nenc(0x0041) == 1088 && nc_hpke_kem_npk(0x0041) == 1184
          && nc_hpke_kem_nenc(0x0042) == 1568 && nc_hpke_kem_npk(0x0042) == 1568, "ML-KEM sizes (pq draft table 2)");
    CHECK(nc_hpke_kem_nenc(0x0050) == 1153 && nc_hpke_kem_npk(0x0050) == 1249 && nc_hpke_kem_nsk(0x0050) == 32
          && nc_hpke_kem_nenc(0x0051) == 1665 && nc_hpke_kem_npk(0x0051) == 1665
          && nc_hpke_kem_nenc(0x647a) == 1120 && nc_hpke_kem_npk(0x647a) == 1216 && nc_hpke_kem_nsecret(0x647a) == 32,
          "hybrid sizes (pq draft table 3)");
    CHECK(nc_hpke_kem_nrandom(0x0040) == 32 && nc_hpke_kem_nrandom(0x0050) == 160 && nc_hpke_kem_nrandom(0x0051) == 80
          && nc_hpke_kem_nrandom(0x647a) == 64, "Nrandom");
    CHECK(nc_hpke_kem_has_auth(0x0010) && nc_hpke_kem_has_auth(0x0020) && !nc_hpke_kem_has_auth(0x0041)
          && !nc_hpke_kem_has_auth(0x647a) && !nc_hpke_kem_has_auth(0x0021), "auth column");
    CHECK(nc_hpke_kem_npk(0x0021) == 0 && nc_hpke_kem_npk(0) == 0 && nc_hpke_kdf_nh(0) == 0 && nc_hpke_kdf_nh(4) == 0
          && nc_hpke_aead_nk(0) == 0 && nc_hpke_aead_nk(4) == 0, "unknown identifiers");
    CHECK(nc_hpke_kdf_nh(1) == 32 && nc_hpke_kdf_nh(2) == 48 && nc_hpke_kdf_nh(3) == 64 && nc_hpke_kdf_nh(0x10) == 32
          && nc_hpke_kdf_nh(0x11) == 64 && nc_hpke_kdf_nh(0x12) == 32 && nc_hpke_kdf_nh(0x13) == 64, "Nh");
    CHECK(!nc_hpke_kdf_is_one_stage(1) && nc_hpke_kdf_is_one_stage(0x10) && nc_hpke_kdf_is_one_stage(0x13), "one-stage");
    CHECK(nc_hpke_aead_nk(1) == 16 && nc_hpke_aead_nk(2) == 32 && nc_hpke_aead_nk(3) == 32 && nc_hpke_aead_nk(0xFFFF) == 0
          && nc_hpke_aead_nn(1) == 12 && nc_hpke_aead_nt(3) == 16 && nc_hpke_aead_nn(0xFFFF) == 0, "AEAD sizes");
    bad = su; bad.kem = 0x0012;
    CHECK(!nc_hpke_suite_is_supported(&bad) && !nc_hpke_suite_is_provisional(&bad), "P-521 suite");
    bad = su; bad.kem = 0x0021;
    CHECK(nc_hpke_suite_is_supported(&su) && !nc_hpke_suite_is_supported(&bad) && !nc_hpke_suite_is_supported(NULL)
          && !nc_hpke_suite_is_provisional(&su), "suite checks");
    bad = su; bad.kdf = 0x11;
    CHECK(nc_hpke_suite_is_provisional(&bad), "provisional KDF");
    bad = su; bad.kem = 0x0041;
    CHECK(nc_hpke_suite_is_provisional(&bad), "provisional KEM");

    /* unknown algorithms */
    bad = su; bad.kem = 0x0021;
    CHECK(nc_hpke_seal(&bad, enc, ct, k->pk, 32, NULL, 0, NULL, 0, msg, 8) == NC_HPKE_ERR_UNSUPPORTED, "X448");
    bad = su; bad.kem = 0x0012;
    CHECK(nc_hpke_seal(&bad, enc, ct, k->pk, 32, NULL, 0, NULL, 0, msg, 8) == NC_HPKE_ERR_UNSUPPORTED, "P-521");
    bad = su; bad.kdf = 4;
    CHECK(nc_hpke_seal(&bad, enc, ct, k->pk, 32, NULL, 0, NULL, 0, msg, 8) == NC_HPKE_ERR_UNSUPPORTED, "KDF 4");
    bad = su; bad.aead = 0;
    CHECK(nc_hpke_seal(&bad, enc, ct, k->pk, 32, NULL, 0, NULL, 0, msg, 8) == NC_HPKE_ERR_UNSUPPORTED, "AEAD 0");
    CHECK(nc_hpke_generate_key_pair(0x0021, enc, sk) == NC_HPKE_ERR_UNSUPPORTED
          && nc_hpke_derive_key_pair(0x0021, enc, sk, msg, 8) == NC_HPKE_ERR_UNSUPPORTED, "X448 keys");
    CHECK(nc_hpke_generate_key_pair(0x0012, enc, sk) == NC_HPKE_ERR_UNSUPPORTED
          && nc_hpke_derive_key_pair(0x0012, enc, sk, msg, 8) == NC_HPKE_ERR_UNSUPPORTED, "P-521 keys");

    /* NULL pointers */
    CHECK(nc_hpke_seal(NULL, enc, ct, k->pk, 32, NULL, 0, NULL, 0, msg, 8) != 0, "NULL suite");
    CHECK(nc_hpke_seal(&su, NULL, ct, k->pk, 32, NULL, 0, NULL, 0, msg, 8) == NC_HPKE_ERR_FAIL, "NULL enc");
    CHECK(nc_hpke_seal(&su, enc, NULL, k->pk, 32, NULL, 0, NULL, 0, msg, 8) == NC_HPKE_ERR_FAIL, "NULL ct");
    CHECK(nc_hpke_seal(&su, enc, ct, NULL, 32, NULL, 0, NULL, 0, msg, 8) == NC_HPKE_ERR_FAIL, "NULL pkR");
    CHECK(nc_hpke_seal(&su, enc, ct, k->pk, 32, NULL, 1, NULL, 0, msg, 8) == NC_HPKE_ERR_FAIL, "NULL info");
    CHECK(nc_hpke_seal(&su, enc, ct, k->pk, 32, NULL, 0, NULL, 1, msg, 8) == NC_HPKE_ERR_FAIL, "NULL aad");
    CHECK(nc_hpke_seal(&su, enc, ct, k->pk, 32, NULL, 0, NULL, 0, NULL, 8) == NC_HPKE_ERR_FAIL, "NULL pt");
    CHECK(nc_hpke_open(&su, NULL, enc, 32, k->sk, 32, NULL, 0, NULL, 0, ct, 24) == NC_HPKE_ERR_FAIL, "NULL pt out");
    CHECK(nc_hpke_open(&su, pt, NULL, 32, k->sk, 32, NULL, 0, NULL, 0, ct, 24) == NC_HPKE_ERR_FAIL, "NULL enc in");
    CHECK(nc_hpke_open(&su, pt, enc, 32, NULL, 32, NULL, 0, NULL, 0, ct, 24) == NC_HPKE_ERR_FAIL, "NULL skR");
    CHECK(nc_hpke_open(&su, pt, enc, 32, k->sk, 32, NULL, 0, NULL, 0, NULL, 24) == NC_HPKE_ERR_FAIL, "NULL ct in");
    CHECK(nc_hpke_setup_sender(NULL, enc, &su, 0, k->pk, 32, NULL, 0, NULL, 0, NULL, 0, NULL, 0) == NC_HPKE_ERR_FAIL,
          "NULL ctx");
    CHECK(nc_hpke_generate_key_pair(0x0020, NULL, sk) == NC_HPKE_ERR_FAIL
          && nc_hpke_generate_key_pair(0x0020, enc, NULL) == NC_HPKE_ERR_FAIL
          && nc_hpke_derive_key_pair(0x0020, enc, sk, NULL, 1) == NC_HPKE_ERR_FAIL
          && nc_hpke_public_from_private(0x0020, NULL, sk, 32) == NC_HPKE_ERR_FAIL
          && nc_hpke_public_from_private(0x0020, enc, NULL, 32) == NC_HPKE_ERR_FAIL
          && nc_hpke_deserialize_public_key(0x0020, enc, NULL, 32) == NC_HPKE_ERR_FAIL, "NULL in key functions");
    nc_hpke_context_clear(NULL);
    CHECK(nc_hpke_context_seal(NULL, NULL, 0, msg, 8, ct) == NC_HPKE_ERR_FAIL
          && nc_hpke_context_open(NULL, NULL, 0, ct, 24, pt) == NC_HPKE_ERR_FAIL
          && nc_hpke_context_export(NULL, out, 8, NULL, 0) == NC_HPKE_ERR_FAIL, "NULL context");

    /* key lengths */
    CHECK(nc_hpke_seal(&su, enc, ct, k->pk, 31, NULL, 0, NULL, 0, msg, 8) == NC_HPKE_ERR_KEY
          && nc_hpke_seal(&su, enc, ct, k->pk, 33, NULL, 0, NULL, 0, msg, 8) == NC_HPKE_ERR_KEY, "pkR length");
    CHECK(nc_hpke_seal(&su, enc, ct, k->pk, 32, NULL, 0, NULL, 0, msg, 8) == 0, "seal");
    CHECK(nc_hpke_open(&su, pt, enc, 32, k->sk, 31, NULL, 0, NULL, 0, ct, 24) == NC_HPKE_ERR_KEY, "skR length");

    /* PSK rules (RFC 9180 section 5.1, VerifyPSKInputs) in every mode */
    for (mode = 0; mode < 4; mode++) {
        int want = mode == 1 || mode == 3;
        const uint8_t *skS = mode >= 2 ? k->skS : NULL;
        size_t skSlen = mode >= 2 ? 32 : 0;
        r = nc_hpke_setup_sender(&cs, enc, &su, mode, k->pk, 32, NULL, 0, PSK, 32, PSK_ID, 7, skS, skSlen);
        CHECK(want ? r == 0 : r == NC_HPKE_ERR_FAIL, "psk + psk_id in mode %d: %d", mode, r);
        r = nc_hpke_setup_sender(&cs, enc, &su, mode, k->pk, 32, NULL, 0, NULL, 0, NULL, 0, skS, skSlen);
        CHECK(want ? r == NC_HPKE_ERR_FAIL : r == 0, "no psk in mode %d: %d", mode, r);
        r = nc_hpke_setup_sender(&cs, enc, &su, mode, k->pk, 32, NULL, 0, PSK, 32, NULL, 0, skS, skSlen);
        CHECK(r == NC_HPKE_ERR_FAIL && cs.role == 0, "psk without psk_id in mode %d", mode);
        r = nc_hpke_setup_sender(&cs, enc, &su, mode, k->pk, 32, NULL, 0, NULL, 0, PSK_ID, 7, skS, skSlen);
        CHECK(r == NC_HPKE_ERR_FAIL, "psk_id without psk in mode %d", mode);
        r = nc_hpke_setup_receiver(&cr, &su, mode, enc, 32, k->sk, 32, NULL, 0, PSK, 32, NULL, 0,
                                   mode >= 2 ? k->pkS : NULL, mode >= 2 ? 32 : 0);
        CHECK(r == NC_HPKE_ERR_FAIL && cr.role == 0, "receiver: psk without psk_id in mode %d", mode);
    }
    CHECK(nc_hpke_setup_sender(&cs, enc, &su, 1, k->pk, 32, NULL, 0, PSK, 31, PSK_ID, 7, NULL, 0) == NC_HPKE_ERR_FAIL,
          "PSK shorter than 32 bytes");
    CHECK(nc_hpke_setup_sender(&cs, enc, &su, 4, k->pk, 32, NULL, 0, NULL, 0, NULL, 0, NULL, 0) == NC_HPKE_ERR_FAIL
          && nc_hpke_setup_sender(&cs, enc, &su, -1, k->pk, 32, NULL, 0, NULL, 0, NULL, 0, NULL, 0) == NC_HPKE_ERR_FAIL,
          "unknown mode");
    CHECK(nc_hpke_setup_sender(&cs, enc, &su, 0, k->pk, 32, NULL, 0, NULL, 0, NULL, 0, k->skS, 32) == NC_HPKE_ERR_FAIL,
          "skS in base mode");
    CHECK(nc_hpke_setup_receiver(&cr, &su, 0, enc, 32, k->sk, 32, NULL, 0, NULL, 0, NULL, 0, k->pkS, 32)
          == NC_HPKE_ERR_FAIL, "pkS in base mode");

    /* one-stage KDF: 65535-byte limit of info, psk, psk_id and of the export length */
    bad = su; bad.kdf = NC_HPKE_KDF_SHAKE128;
    CHECK(nc_hpke_setup_sender(&cs, enc, &bad, 0, k->pk, 32, big, 65535, NULL, 0, NULL, 0, NULL, 0) == 0, "info 65535");
    CHECK(nc_hpke_context_export(&cs, big, 65535, NULL, 0) == 0, "export 65535");
    CHECK(nc_hpke_context_export(&cs, big, 65536, NULL, 0) == NC_HPKE_ERR_FAIL && all_zero(big, 65536), "export 65536");
    CHECK(nc_hpke_context_export(&cs, out, 8, big, 70000) == 0, "long exporter_context");
    CHECK(nc_hpke_setup_sender(&cs, enc, &bad, 0, k->pk, 32, big, 65536, NULL, 0, NULL, 0, NULL, 0) == NC_HPKE_ERR_FAIL,
          "info 65536");
    CHECK(nc_hpke_setup_sender(&cs, enc, &bad, 1, k->pk, 32, NULL, 0, big, 65536, PSK_ID, 7, NULL, 0) == NC_HPKE_ERR_FAIL
          && nc_hpke_setup_sender(&cs, enc, &bad, 1, k->pk, 32, NULL, 0, PSK, 32, big, 65536, NULL, 0) == NC_HPKE_ERR_FAIL,
          "psk / psk_id 65536");
    CHECK(nc_hpke_setup_sender(&cs, enc, &bad, 1, k->pk, 32, NULL, 0, big, 65535, big, 65535, NULL, 0) == 0, "psk 65535");
    /* HKDF: long info is fine, export is limited to 255 * Nh */
    CHECK(nc_hpke_setup_sender(&cs, enc, &su, 0, k->pk, 32, big, 70000, NULL, 0, NULL, 0, NULL, 0) == 0, "info 70000");
    CHECK(nc_hpke_setup_receiver(&cr, &su, 0, enc, 32, k->sk, 32, big, 70000, NULL, 0, NULL, 0, NULL, 0) == 0, "info 70000");
    CHECK(nc_hpke_context_export(&cs, big, 255 * 32, NULL, 0) == 0, "export 255 * Nh");
    memcpy(g_tmp, big, 64);
    CHECK(nc_hpke_context_export(&cr, big, 255 * 32, NULL, 0) == 0 && memcmp(g_tmp, big, 64) == 0, "export, receiver");
    CHECK(nc_hpke_context_export(&cs, big, 255 * 32 + 1, NULL, 0) == NC_HPKE_ERR_FAIL && all_zero(big, 255 * 32 + 1),
          "export 255 * Nh + 1");
    CHECK(nc_hpke_context_export(&cs, NULL, 0, NULL, 0) == 0, "export of nothing");
    memset(big, 0, sizeof big);

    /* roles */
    CHECK(nc_hpke_context_seal(&cr, NULL, 0, msg, 8, ct) == NC_HPKE_ERR_FAIL && all_zero(ct, 24), "seal with a receiver context");
    CHECK(nc_hpke_context_seal(&cs, NULL, 0, msg, 8, ct) == 0, "seal");
    CHECK(nc_hpke_context_open(&cs, NULL, 0, ct, 24, pt) == NC_HPKE_ERR_FAIL, "open with a sender context");
    CHECK(cs.seq == 1 && cr.seq == 0, "sequence numbers after role errors");

    /* failed open: nothing released, sequence number unchanged, context still usable */
    ct[3] ^= 1;
    memset(pt, 0x55, sizeof pt);
    CHECK(nc_hpke_context_open(&cr, NULL, 0, ct, 24, pt) == NC_HPKE_ERR_OPEN && all_zero(pt, 8) && cr.seq == 0, "failed open");
    ct[3] ^= 1;
    CHECK(nc_hpke_context_open(&cr, NULL, 0, ct, 24, pt) == 0 && memcmp(pt, msg, 8) == 0 && cr.seq == 1, "open after a failed open");
    /* replay within a context and skipping a message both fail */
    CHECK(nc_hpke_context_open(&cr, NULL, 0, ct, 24, pt) == NC_HPKE_ERR_OPEN, "replayed message");
    CHECK(nc_hpke_context_seal(&cs, NULL, 0, msg, 8, ct) == 0 && nc_hpke_context_seal(&cs, NULL, 0, msg, 8, g_ct) == 0, "seal 2, 3");
    CHECK(memcmp(ct, g_ct, 24) != 0, "two messages, same plaintext, different ciphertext");
    CHECK(nc_hpke_context_open(&cr, NULL, 0, g_ct, 24, pt) == NC_HPKE_ERR_OPEN, "skipped message");
    CHECK(nc_hpke_context_open(&cr, NULL, 0, ct, 24, pt) == 0 && nc_hpke_context_open(&cr, NULL, 0, g_ct, 24, pt) == 0, "in order");
    /* failed seal (bad argument) does not consume a sequence number */
    CHECK(nc_hpke_context_seal(&cs, NULL, 1, msg, 8, ct) == NC_HPKE_ERR_FAIL && cs.seq == 3, "failed seal");

    /* sequence-number limit */
    cs.seq = UINT64_MAX - 1;
    cr.seq = UINT64_MAX - 1;
    CHECK(nc_hpke_context_seal(&cs, NULL, 0, msg, 8, ct) == 0 && cs.seq == UINT64_MAX, "last message");
    CHECK(nc_hpke_context_open(&cr, NULL, 0, ct, 24, pt) == 0 && memcmp(pt, msg, 8) == 0, "last message, receiver");
    memset(g_ct, 0x77, 24);
    CHECK(nc_hpke_context_seal(&cs, NULL, 0, msg, 8, g_ct) == NC_HPKE_ERR_LIMIT && all_zero(g_ct, 24)
          && cs.seq == UINT64_MAX, "message limit, sender");
    CHECK(nc_hpke_context_seal(&cs, NULL, 0, msg, 8, g_ct) == NC_HPKE_ERR_LIMIT, "message limit stays");
    CHECK(nc_hpke_context_open(&cr, NULL, 0, ct, 24, pt) == NC_HPKE_ERR_LIMIT && all_zero(pt, 8), "message limit, receiver");
    CHECK(nc_hpke_context_export(&cs, out, 16, NULL, 0) == 0, "export still works at the limit");

    /* cleared and never-initialised contexts */
    nc_hpke_context_clear(&cs);
    CHECK(all_zero((const uint8_t *)&cs, sizeof cs), "context wiped");
    CHECK(nc_hpke_context_seal(&cs, NULL, 0, msg, 8, ct) == NC_HPKE_ERR_FAIL
          && nc_hpke_context_export(&cs, out, 16, NULL, 0) == NC_HPKE_ERR_FAIL && all_zero(out, 16), "cleared context");
    memset(&cx, 0, sizeof cx);
    CHECK(nc_hpke_context_open(&cx, NULL, 0, ct, 24, pt) == NC_HPKE_ERR_FAIL, "zero context");
    /* a failed setup leaves a wiped context */
    memset(&cx, 0x5A, sizeof cx);
    memset(enc, 0x5A, 32);
    CHECK(nc_hpke_setup_sender(&cx, enc, &su, 0, k->pk, 31, NULL, 0, NULL, 0, NULL, 0, NULL, 0) == NC_HPKE_ERR_KEY
          && all_zero((const uint8_t *)&cx, sizeof cx) && all_zero(enc, 32), "failed setup wipes context and enc");
    memset(&cx, 0x5A, sizeof cx);
    CHECK(nc_hpke_setup_receiver(&cx, &su, 0, enc, 31, k->sk, 32, NULL, 0, NULL, 0, NULL, 0, NULL, 0) == NC_HPKE_ERR_KEY
          && all_zero((const uint8_t *)&cx, sizeof cx), "failed receiver setup wipes the context");
    nc_hpke_context_clear(&cr);

    /* key schedule entry point */
    CHECK(nc_hpke_key_schedule(&cx, &su, 3, 0, PSK, 32, NULL, 0, NULL, 0, NULL, 0, NULL) == NC_HPKE_ERR_FAIL, "role 3");
    CHECK(nc_hpke_key_schedule(&cx, &su, 1, 0, PSK, 31, NULL, 0, NULL, 0, NULL, 0, NULL) == NC_HPKE_ERR_FAIL,
          "shared secret length");
    bad = su; bad.kem = 0x0041;
    CHECK(nc_hpke_key_schedule(&cx, &bad, 1, 2, PSK, 32, NULL, 0, NULL, 0, NULL, 0, NULL) == NC_HPKE_ERR_UNSUPPORTED,
          "auth key schedule for ML-KEM");
    /* deterministic setup: wrong ikmE length for the KEMs with fixed randomness */
    CHECK(nc_hpke_setup_sender_derand(&cx, enc, &bad, 0, KEYS[4].pk, 1184, NULL, 0, NULL, 0, NULL, 0, NULL, 0, PSK, 31)
          == NC_HPKE_ERR_FAIL && cx.role == 0, "ML-KEM ikmE length");
    bad.kem = 0x647a;
    CHECK(nc_hpke_setup_sender_derand(&cx, enc, &bad, 0, KEYS[8].pk, 1216, NULL, 0, NULL, 0, NULL, 0, NULL, 0, big, 65)
          == NC_HPKE_ERR_FAIL, "hybrid ikmE length");
    printf("argument, PSK, limit, role and state tests done\n");
}

static void test_invalid_keys(void)
{
    static const uint8_t msg[4] = "abc";
    uint8_t ct[20], pt[4], pk[NC_HPKE_MAX_NPK], sk[NC_HPKE_MAX_NSK], enc[NC_HPKE_MAX_NENC];
    nc_hpke_suite su = { 0, 1, 2 };
    size_t ki, i;
    int r;

    /* X25519: low-order points give the all-zero shared secret (RFC 9180 section 7.1.4) */
    {
        static const uint8_t low1[32] = { 1 };
        static const uint8_t low2[32] = { 0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3,
                                          0xfa, 0xf1, 0x9f, 0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32,
                                          0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49, 0xb8, 0x00 };
        const keys_t *k = &KEYS[2];
        su.kem = 0x0020;
        memset(pk, 0, 32);
        CHECK(nc_hpke_seal(&su, enc, ct, pk, 32, NULL, 0, NULL, 0, msg, 4) == NC_HPKE_ERR_KEY && all_zero(ct, 20),
              "X25519: all-zero pkR");
        CHECK(nc_hpke_seal(&su, enc, ct, low1, 32, NULL, 0, NULL, 0, msg, 4) == NC_HPKE_ERR_KEY
              && nc_hpke_seal(&su, enc, ct, low2, 32, NULL, 0, NULL, 0, msg, 4) == NC_HPKE_ERR_KEY, "X25519: low-order pkR");
        CHECK(nc_hpke_open(&su, pt, pk, 32, k->sk, 32, NULL, 0, NULL, 0, ct, 20) == NC_HPKE_ERR_KEY
              && nc_hpke_open(&su, pt, low2, 32, k->sk, 32, NULL, 0, NULL, 0, ct, 20) == NC_HPKE_ERR_KEY, "X25519: low-order enc");
        CHECK(nc_hpke_seal_auth(&su, enc, ct, k->pk, 32, NULL, 0, NULL, 0, msg, 4, k->skS, 32) == 0
              && nc_hpke_open_auth(&su, pt, enc, 32, k->sk, 32, NULL, 0, NULL, 0, ct, 20, low1, 32) == NC_HPKE_ERR_KEY,
              "X25519: low-order pkS");
    }
    /* NIST curves: point not on the curve, wrong format byte, coordinates out of range,
     * scalar 0 and scalar >= n */
    for (ki = 0; ki < 2; ki++) {
        const keys_t *k = &KEYS[ki];
        su.kem = KEMS[ki];
        memcpy(pk, k->pk, k->npk);
        pk[k->npk - 1] ^= 1;
        CHECK(nc_hpke_deserialize_public_key(su.kem, NULL, pk, k->npk) == NC_HPKE_ERR_KEY, "off-curve point %04x", su.kem);
        CHECK(nc_hpke_seal(&su, enc, ct, pk, k->npk, NULL, 0, NULL, 0, msg, 4) == NC_HPKE_ERR_KEY, "off-curve pkR");
        CHECK(nc_hpke_open(&su, pt, pk, k->npk, k->sk, k->nsk, NULL, 0, NULL, 0, ct, 20) == NC_HPKE_ERR_KEY, "off-curve enc");
        memcpy(pk, k->pk, k->npk);
        pk[0] = 0x02;
        CHECK(nc_hpke_seal(&su, enc, ct, pk, k->npk, NULL, 0, NULL, 0, msg, 4) == NC_HPKE_ERR_KEY, "compressed-point byte");
        memset(pk, 0xFF, k->npk);
        pk[0] = 0x04;
        CHECK(nc_hpke_seal(&su, enc, ct, pk, k->npk, NULL, 0, NULL, 0, msg, 4) == NC_HPKE_ERR_KEY, "coordinates >= p");
        memset(pk, 0, k->npk);
        CHECK(nc_hpke_seal(&su, enc, ct, pk, k->npk, NULL, 0, NULL, 0, msg, 4) == NC_HPKE_ERR_KEY, "all-zero pkR");
        memset(sk, 0, k->nsk);
        CHECK(nc_hpke_public_from_private(su.kem, pk, sk, k->nsk) == NC_HPKE_ERR_KEY && all_zero(pk, k->npk)
              && nc_hpke_deserialize_private_key(su.kem, NULL, sk, k->nsk) == NC_HPKE_ERR_KEY, "scalar 0");
        memset(sk, 0xFF, k->nsk);
        CHECK(nc_hpke_public_from_private(su.kem, pk, sk, k->nsk) == NC_HPKE_ERR_KEY, "scalar >= n");
        CHECK(nc_hpke_seal(&su, enc, ct, k->pk, k->npk, NULL, 0, NULL, 0, msg, 4) == 0
              && nc_hpke_open(&su, pt, enc, k->nenc, sk, k->nsk, NULL, 0, NULL, 0, ct, 20) == NC_HPKE_ERR_KEY, "skR >= n");
    }
    /* ML-KEM and hybrids: an encapsulation key with coefficients >= q fails the FIPS 203 check */
    for (ki = 3; ki < NKEMS; ki++) {
        const keys_t *k = &KEYS[ki];
        su.kem = KEMS[ki];
        memcpy(pk, k->pk, k->npk);
        for (i = 0; i < 16; i++) pk[i] = 0xFF;
        CHECK(nc_hpke_deserialize_public_key(su.kem, NULL, pk, k->npk) == NC_HPKE_ERR_KEY, "ML-KEM key check %04x", su.kem);
        memset(enc, 0x11, k->nenc);
        memset(ct, 0x11, sizeof ct);
        r = nc_hpke_seal(&su, enc, ct, pk, k->npk, NULL, 0, NULL, 0, msg, 4);
        CHECK(r == NC_HPKE_ERR_KEY && all_zero(enc, k->nenc) && all_zero(ct, 20), "invalid ML-KEM pkR %04x: %d", su.kem, r);
        CHECK(nc_hpke_seal(&su, enc, ct, k->pk, k->npk - 1, NULL, 0, NULL, 0, msg, 4) == NC_HPKE_ERR_KEY, "pk length");
    }
    /* hybrids with a NIST curve: invalid group element in pk and in enc */
    for (ki = 6; ki < 8; ki++) {
        const keys_t *k = &KEYS[ki];
        su.kem = KEMS[ki];
        memcpy(pk, k->pk, k->npk);
        pk[k->npk - 1] ^= 1;
        CHECK(nc_hpke_seal(&su, enc, ct, pk, k->npk, NULL, 0, NULL, 0, msg, 4) == NC_HPKE_ERR_KEY, "hybrid: off-curve ek_T");
        CHECK(nc_hpke_seal(&su, enc, ct, k->pk, k->npk, NULL, 0, NULL, 0, msg, 4) == 0, "hybrid seal");
        enc[k->nenc - 1] ^= 1;
        CHECK(nc_hpke_open(&su, pt, enc, k->nenc, k->sk, k->nsk, NULL, 0, NULL, 0, ct, 20) == NC_HPKE_ERR_KEY,
              "hybrid: off-curve ct_T is an explicit error");
    }
    printf("invalid key and enc tests done\n");
}

/* ------------------------------------------------------------------ 0x647a == X-Wing of nc_hybrid
 * MLKEM768-X25519 (draft-irtf-cfrg-concrete-hybrid-kems-04, built in nc_hpke with the generic
 * hybrid framework) must give the keys, ciphertexts and secrets of nc_hybrid's X-Wing for the
 * same seeds. Only the HPKE DeriveKeyPair differs between the two drafts. */
static void test_xwing_cross(void)
{
    static uint8_t xpk[1216], xct[1120], pk[1216], enc[1120], dpk[1216], xdpk[1216];
    uint8_t seed[32], eseed[64], xsk[32], xss[32], ss[32], ss2[32], dsk[32], xdsk[32];
    int t, i;
    for (t = 0; t < 4; t++) {
        for (i = 0; i < 32; i++) seed[i] = (uint8_t)(i ^ (t * 37));
        for (i = 0; i < 64; i++) eseed[i] = (uint8_t)((i * 3) ^ (t * 91));
        CHECK(nc_hybrid_xwing_keypair_derand(xpk, xsk, seed) == 0 && memcmp(xsk, seed, 32) == 0, "xwing keypair");
        CHECK(nc_hpke_public_from_private(NC_HPKE_KEM_XWING, pk, seed, 32) == 0 && memcmp(pk, xpk, 1216) == 0,
              "0x647a public key == X-Wing public key");
        CHECK(nc_hybrid_xwing_encaps_derand(xct, xss, xpk, eseed) == 0, "xwing encaps");
        CHECK(nc_hpke_kem_encap_derand(NC_HPKE_KEM_XWING, ss, enc, xpk, 1216, NULL, 0, eseed, 64) == 0
              && memcmp(ss, xss, 32) == 0 && memcmp(enc, xct, 1120) == 0, "0x647a Encap == X-Wing");
        CHECK(nc_hpke_kem_decap(NC_HPKE_KEM_XWING, ss2, xct, 1120, seed, 32, NULL, 0) == 0 && memcmp(ss2, xss, 32) == 0
              && nc_hybrid_xwing_decaps(ss2, enc, seed) == 0 && memcmp(ss2, ss, 32) == 0, "0x647a Decap == X-Wing");
        CHECK(nc_hpke_derive_key_pair(NC_HPKE_KEM_XWING, dpk, dsk, seed, 32) == 0
              && nc_hybrid_xwing_derive_keypair(xdpk, xdsk, seed, 32) == 0 && memcmp(dsk, xdsk, 32) != 0,
              "DeriveKeyPair of the two drafts differs (labelled vs. plain SHAKE256)");
    }
    CHECK(NC_HYBRID_XWING_HPKE_KEM_ID == NC_HPKE_KEM_MLKEM768_X25519, "code point");
    printf("0x647a cross-checked against nc_hybrid X-Wing\n");
}

/* ------------------------------------------------------------------ length of ikm
 * RFC 9180 section 7.1.3: "the ikm parameter given to DeriveKeyPair() SHOULD have length at
 * least Nsk". The library enforces it for every KEM in DeriveKeyPair, and for the DHKEMs
 * also in the deterministic encapsulation (ikmE is the ikm of the ephemeral key pair; the
 * other KEMs take exactly Nrandom bytes there). */
static void test_ikm_length(void)
{
    static uint8_t ikm[256], pk[NC_HPKE_MAX_NPK], pk2[NC_HPKE_MAX_NPK], enc[NC_HPKE_MAX_NENC];
    uint8_t sk[NC_HPKE_MAX_NSK], sk2[NC_HPKE_MAX_NSK], ss[NC_HPKE_MAX_NSECRET];
    nc_hpke_ctx cx;
    size_t ki, i, n;
    int ndh = 0;
    for (i = 0; i < sizeof ikm; i++) ikm[i] = (uint8_t)(i * 11 + 5);
    for (ki = 0; ki < NKEMS; ki++) {
        const keys_t *k = &KEYS[ki];
        uint16_t kem = KEMS[ki];
        size_t nsk = k->nsk, nrand = nc_hpke_kem_nrandom(kem), nsec = nc_hpke_kem_nsecret(kem);
        nc_hpke_suite su;
        int dh = kem == 0x0010 || kem == 0x0011 || kem == 0x0020;
        su.kem = kem; su.kdf = 1; su.aead = 1;
        if (dh) {
            static const int SHORT[] = { 0, 1, -1 };   /* -1: Nsk - 1 */
            ndh++;
            CHECK(nrand == nsk && nsk == (kem == 0x0011 ? 48u : 32u), "Nsk of DHKEM %04x", kem);
            for (i = 0; i < 3; i++) {
                n = SHORT[i] < 0 ? nsk - 1 : (size_t)SHORT[i];
                memset(pk, 0x33, sizeof pk); memset(sk, 0x33, sizeof sk);
                CHECK(nc_hpke_derive_key_pair(kem, pk, sk, ikm, n) == NC_HPKE_ERR_FAIL
                      && all_zero(pk, k->npk) && all_zero(sk, nsk), "DeriveKeyPair %04x, ikm of %u bytes", kem, (unsigned)n);
                memset(enc, 0x33, sizeof enc); memset(ss, 0x33, sizeof ss);
                CHECK(nc_hpke_kem_encap_derand(kem, ss, enc, k->pk, k->npk, NULL, 0, ikm, n) == NC_HPKE_ERR_FAIL
                      && all_zero(enc, k->nenc) && all_zero(ss, nsec), "Encap %04x, ikmE of %u bytes", kem, (unsigned)n);
                memset(enc, 0x33, sizeof enc);
                CHECK(nc_hpke_kem_encap_derand(kem, ss, enc, k->pk, k->npk, k->skS, nsk, ikm, n) == NC_HPKE_ERR_FAIL
                      && all_zero(enc, k->nenc), "AuthEncap %04x, ikmE of %u bytes", kem, (unsigned)n);
                memset(enc, 0x33, sizeof enc);
                CHECK(nc_hpke_setup_sender_derand(&cx, enc, &su, 0, k->pk, k->npk, NULL, 0, NULL, 0, NULL, 0, NULL, 0,
                                                  ikm, n) == NC_HPKE_ERR_FAIL
                      && cx.role == 0 && all_zero(enc, k->nenc), "SetupBaseS %04x, ikmE of %u bytes", kem, (unsigned)n);
            }
            memset(pk, 0x33, sizeof pk); memset(sk, 0x33, sizeof sk);
            CHECK(nc_hpke_derive_key_pair(kem, pk, sk, NULL, 0) == NC_HPKE_ERR_FAIL
                  && all_zero(pk, k->npk) && all_zero(sk, nsk), "DeriveKeyPair %04x, no ikm", kem);
            /* Nsk and longer are accepted, and every length gives another key */
            memset(sk2, 0, sizeof sk2);
            for (n = nsk; n <= 2 * nsk + 1; n += (n == nsk ? 1 : nsk)) {
                CHECK(nc_hpke_derive_key_pair(kem, pk, sk, ikm, n) == 0
                      && nc_hpke_public_from_private(kem, pk2, sk, nsk) == 0 && memcmp(pk, pk2, k->npk) == 0
                      && memcmp(sk, sk2, nsk) != 0, "DeriveKeyPair %04x, ikm of %u bytes", kem, (unsigned)n);
                memcpy(sk2, sk, nsk);
                CHECK(nc_hpke_kem_encap_derand(kem, ss, enc, k->pk, k->npk, NULL, 0, ikm, n) == 0
                      && memcmp(enc, pk, k->npk) == 0, "Encap %04x, ikmE of %u bytes: enc = pk(DeriveKeyPair(ikmE))",
                      kem, (unsigned)n);
                CHECK(nc_hpke_setup_sender_derand(&cx, enc, &su, 0, k->pk, k->npk, NULL, 0, NULL, 0, NULL, 0, NULL, 0,
                                                  ikm, n) == 0 && cx.role == NC_HPKE_ROLE_SENDER,
                      "SetupBaseS %04x, ikmE of %u bytes", kem, (unsigned)n);
            }
        } else {
            /* ML-KEM (Nsk = 64) and hybrid KEMs (Nsk = 32). DeriveKeyPair: the same minimum.
             * Encapsulation: ikmE has exactly Nrandom bytes. */
            static const int SHORT[] = { 0, 1, -1 };   /* -1: Nsk - 1 */
            CHECK(nsk == (kem >= 0x0040 && kem <= 0x0042 ? 64u : 32u), "Nsk of KEM %04x", kem);
            for (i = 0; i < 3; i++) {
                n = SHORT[i] < 0 ? nsk - 1 : (size_t)SHORT[i];
                memset(pk, 0x33, sizeof pk); memset(sk, 0x33, sizeof sk);
                CHECK(nc_hpke_derive_key_pair(kem, pk, sk, ikm, n) == NC_HPKE_ERR_FAIL
                      && all_zero(pk, k->npk) && all_zero(sk, nsk), "DeriveKeyPair %04x, ikm of %u bytes", kem, (unsigned)n);
            }
            memset(pk, 0x33, sizeof pk); memset(sk, 0x33, sizeof sk);
            CHECK(nc_hpke_derive_key_pair(kem, pk, sk, NULL, 0) == NC_HPKE_ERR_FAIL
                  && all_zero(pk, k->npk) && all_zero(sk, nsk), "DeriveKeyPair %04x, no ikm", kem);
            memset(sk2, 0, sizeof sk2);
            for (n = nsk; n <= 2 * nsk + 1; n += (n == nsk ? 1 : nsk)) {
                CHECK(nc_hpke_derive_key_pair(kem, pk, sk, ikm, n) == 0
                      && nc_hpke_public_from_private(kem, pk2, sk, nsk) == 0 && memcmp(pk, pk2, k->npk) == 0
                      && memcmp(sk, sk2, nsk) != 0, "DeriveKeyPair %04x, ikm of %u bytes", kem, (unsigned)n);
                memcpy(sk2, sk, nsk);
            }
            CHECK(nc_hpke_kem_encap_derand(kem, ss, enc, k->pk, k->npk, NULL, 0, ikm, nrand) == 0,
                  "Encap %04x, ikmE of Nrandom bytes", kem);
            for (i = 0; i < 3; i++) {
                n = i == 0 ? 0 : i == 1 ? nrand - 1 : nrand + 1;
                memset(enc, 0x33, sizeof enc); memset(ss, 0x33, sizeof ss);
                CHECK(nc_hpke_kem_encap_derand(kem, ss, enc, k->pk, k->npk, NULL, 0, ikm, n) == NC_HPKE_ERR_FAIL
                      && all_zero(enc, k->nenc) && all_zero(ss, nsec), "Encap %04x, ikmE of %u bytes", kem, (unsigned)n);
                memset(enc, 0x33, sizeof enc);
                CHECK(nc_hpke_setup_sender_derand(&cx, enc, &su, 0, k->pk, k->npk, NULL, 0, NULL, 0, NULL, 0, NULL, 0,
                                                  ikm, n) == NC_HPKE_ERR_FAIL
                      && cx.role == 0 && all_zero(enc, k->nenc), "SetupBaseS %04x, ikmE of %u bytes", kem, (unsigned)n);
            }
        }
    }
    CHECK(ndh == 3, "three DHKEMs");
    /* Parity: the same table is in src_rust/nc_hpke/tests/kat.rs (ikm_length_parity) and in
     * src_python/tests/test_hpke.py (IKM_PARITY). ikm[i] = 11 * i + 5 mod 256; DeriveKeyPair
     * with the first n bytes gives these private keys in every language. */
    {
        static const struct { uint16_t kem; uint8_t n; const char *sk; } P[] = {
            { 0x0010, 32, "5651747b7a092a1e7d643afee8a2937a613a2513bf68840875d013b46baf8d3e" },
            { 0x0010, 33, "3d06f7813667fe3afda150d1c5fb3d90438ccae4039a71343cde0a1b6dd90df6" },
            { 0x0011, 48, "988acb285cc68b9421db361c1be1888439173f9b964f5f1d73ba748f679438e9"
                          "2023d75d5fff75505a18d61163042331" },
            { 0x0011, 49, "2486babe299cb08ecebdf1e2c0cf09601c89a2f22ea6265563fe042643755c7a"
                          "da51fd5ff55c560d85e79679fc9f3dbd" },
            { 0x0020, 32, "ab9bfbcfe9d0f218e4c5f8c62d565a4c0e774b02d04f8a60d97e56ab398e65ca" },
            { 0x0020, 33, "5fea43537c411cd8452d22ddff948938284abc328e63528d54d9da41c36384a4" },
            { 0x0040, 64, "713a313fe021a6694344a07833eeee11826abeb5098a89f609296277c22eb644"
                          "17f06cdcfb08e3621605ac054a1b21f7d38a79fc81c07915e74de4d1d614e506" },
            { 0x0041, 64, "fb0e48e4d790a750487a3ceff7d6945f20aa771d1e9999a46670f48989f4d690"
                          "d124531e2b743eab9a3ae59901682c7b2308f3d693ecf080db70cdb56ab08e4a" },
            { 0x0042, 64, "3afe7e4285aa61bab008ec8ec26a4091a71c317b5802d7ddc752e182395f44e6"
                          "040a0e4144357b94b056a6edec6dd5e14c587297b8a5bfaf2510e511bd06521a" },
            { 0x0050, 32, "88e0e7706780c757fb2e384134ac396c53bb70c277ecaff2837728fbf4a47ca2" },
            { 0x0051, 32, "5dbc83fc585450e31f1f0aa76c8c0380af03924b62719e923255c0d3d8255389" },
            { 0x647a, 32, "500a2fcddc9bb84831d976401247c836dc6625f676cc6d72c6c971c178ffed10" },
        };
        static field want;
        for (i = 0; i < sizeof P / sizeof P[0]; i++) {
            sethex(&want, P[i].sk);
            CHECK(nc_hpke_derive_key_pair(P[i].kem, pk, sk, ikm, P[i].n) == 0 && want.n == nc_hpke_kem_nsk(P[i].kem)
                  && eq(&want, sk, want.n), "DeriveKeyPair parity value, kem %04x, %u bytes", P[i].kem, P[i].n);
        }
    }
    printf("ikm length: DeriveKeyPair below Nsk refused for every KEM; ikmE below Nsk (DHKEM) or not Nrandom bytes (other KEMs) refused\n");
}

/* ------------------------------------------------------------------ input limits
 * RFC 9180 section 7.2.1, table 4, HKDF-SHA256: psk <= 2^61 - 88, psk_id <= 2^61 - 93,
 * info <= 2^61 - 91, exporter_context <= 2^61 - 120, ikm <= 2^61 - 84 bytes. Every limit is
 * compared before a byte of the input is read, so one byte above it is refused with a small
 * buffer and a large length: no memory is needed and none outside the buffer is touched
 * (AddressSanitizer would report it). Only where size_t can hold the lengths. The limits at
 * HKDF-SHA384 and -SHA512 are beyond 2^64. */
static void test_input_limits(void)
{
#if SIZE_MAX >= 0xFFFFFFFFFFFFFFFFu
    static uint8_t buf[64], pk[NC_HPKE_MAX_NPK], sk[NC_HPKE_MAX_NSK], enc[NC_HPKE_MAX_NENC], out[32];
    uint8_t ss[NC_HPKE_MAX_NSECRET];
    const size_t top = (size_t)1 << 61;
    const size_t psk1 = top - 88 + 1, pskid1 = top - 93 + 1, info1 = top - 91 + 1;
    const size_t expctx1 = top - 120 + 1, ikm1 = top - 84 + 1;
    nc_hpke_ctx cx;
    nc_hpke_suite su;
    size_t ki;
    int n = 0;

    memset(buf, 0x5a, sizeof buf);
    for (ki = 0; ki < NKEMS; ki++) {
        const keys_t *k = &KEYS[ki];
        uint16_t kem = KEMS[ki];
        if (kem != 0x0010 && kem != 0x0020) continue;   /* the DHKEMs with HKDF-SHA256 */
        su.kem = kem; su.kdf = NC_HPKE_KDF_HKDF_SHA256; su.aead = NC_HPKE_AEAD_AES_128_GCM;
        memset(pk, 0x33, sizeof pk); memset(sk, 0x33, sizeof sk);
        CHECK(nc_hpke_derive_key_pair(kem, pk, sk, buf, ikm1) == NC_HPKE_ERR_FAIL
              && all_zero(pk, k->npk) && all_zero(sk, k->nsk), "DeriveKeyPair %04x, ikm of 2^61 - 83 bytes", kem);
        CHECK(nc_hpke_kem_encap_derand(kem, ss, enc, k->pk, k->npk, NULL, 0, buf, ikm1) == NC_HPKE_ERR_FAIL,
              "Encap %04x, ikmE of 2^61 - 83 bytes", kem);
        CHECK(nc_hpke_kem_encap_derand(kem, ss, enc, k->pk, k->npk, k->skS, k->nsk, buf, ikm1) == NC_HPKE_ERR_FAIL,
              "AuthEncap %04x, ikmE of 2^61 - 83 bytes", kem);
        CHECK(nc_hpke_setup_sender_derand(&cx, enc, &su, NC_HPKE_MODE_BASE, k->pk, k->npk, NULL, 0, NULL, 0, NULL, 0,
                                          NULL, 0, buf, ikm1) == NC_HPKE_ERR_FAIL && cx.role == 0,
              "SetupBaseS %04x, ikmE of 2^61 - 83 bytes", kem);
        CHECK(nc_hpke_setup_sender(&cx, enc, &su, NC_HPKE_MODE_BASE, k->pk, k->npk, buf, info1, NULL, 0, NULL, 0,
                                   NULL, 0) == NC_HPKE_ERR_FAIL && cx.role == 0, "SetupBaseS %04x, info of 2^61 - 90 bytes", kem);
        CHECK(nc_hpke_setup_receiver(&cx, &su, NC_HPKE_MODE_BASE, k->pk, k->nenc, k->sk, k->nsk, buf, info1, NULL, 0,
                                     NULL, 0, NULL, 0) == NC_HPKE_ERR_FAIL && cx.role == 0,
              "SetupBaseR %04x, info of 2^61 - 90 bytes", kem);
        CHECK(nc_hpke_setup_sender(&cx, enc, &su, NC_HPKE_MODE_PSK, k->pk, k->npk, NULL, 0, buf, psk1, PSK_ID,
                                   sizeof PSK_ID, NULL, 0) == NC_HPKE_ERR_FAIL && cx.role == 0,
              "SetupPSKS %04x, psk of 2^61 - 87 bytes", kem);
        CHECK(nc_hpke_setup_sender(&cx, enc, &su, NC_HPKE_MODE_PSK, k->pk, k->npk, NULL, 0, PSK, sizeof PSK, buf,
                                   pskid1, NULL, 0) == NC_HPKE_ERR_FAIL && cx.role == 0,
              "SetupPSKS %04x, psk_id of 2^61 - 92 bytes", kem);
        CHECK(nc_hpke_setup_sender(&cx, enc, &su, NC_HPKE_MODE_BASE, k->pk, k->npk, NULL, 0, NULL, 0, NULL, 0,
                                   NULL, 0) == 0, "SetupBaseS %04x", kem);
        memset(out, 0x33, sizeof out);
        CHECK(nc_hpke_context_export(&cx, out, sizeof out, buf, expctx1) == NC_HPKE_ERR_FAIL
              && all_zero(out, sizeof out), "Export %04x, exporter_context of 2^61 - 119 bytes", kem);
        CHECK(nc_hpke_context_export(&cx, out, sizeof out, buf, sizeof buf) == 0, "Export %04x", kem);
        nc_hpke_context_clear(&cx);
        n++;
    }
    CHECK(n == 2, "two DHKEMs with HKDF-SHA256");
    printf("input limits: one byte above every HKDF-SHA256 limit of RFC 9180 table 4 refused (P-256, X25519)\n");
#else
    printf("input limits: skipped, size_t cannot hold 2^61\n");
#endif
}

/* ------------------------------------------------------------------ outputs wiped on failure
 * src/hpke/README.md: "On every failure all outputs are zeroed". Three error paths that did not
 * (found by the api-misuse-and-parity audit): setup with a known KEM but an unknown KDF or AEAD
 * (enc), context_seal with a NULL context or aad (ct), kdf_derive with a NULL ikm (out). Each
 * output is pre-filled with a non-zero pattern. */
static void test_failure_wipes(void)
{
    static uint8_t enc[NC_HPKE_MAX_NENC], ct[5 + NC_HPKE_NT], out[32];
    const keys_t *k = &KEYS[2];   /* DHKEM(X25519), Nenc = 32 */
    nc_hpke_suite su;
    nc_hpke_ctx cx;
    int i;

    CHECK(KEMS[2] == 0x0020 && k->nenc == 32, "KEYS[2] is X25519");
    for (i = 0; i < 2; i++) {
        su.kem = 0x0020;
        su.kdf = i == 0 ? 0x00ff : NC_HPKE_KDF_HKDF_SHA256;          /* unknown KDF, or */
        su.aead = i == 0 ? NC_HPKE_AEAD_AES_128_GCM : 0x00ff;        /* unknown AEAD */
        memset(enc, 0x33, sizeof enc);
        CHECK(nc_hpke_setup_sender(&cx, enc, &su, NC_HPKE_MODE_BASE, k->pk, k->npk, NULL, 0, NULL, 0, NULL, 0,
                                   NULL, 0) == NC_HPKE_ERR_UNSUPPORTED && all_zero(enc, k->nenc)
              && enc[k->nenc] == 0x33, "SetupBaseS, unknown %s: enc wiped", i == 0 ? "KDF" : "AEAD");
        memset(enc, 0x33, sizeof enc);
        CHECK(nc_hpke_setup_sender_derand(&cx, enc, &su, NC_HPKE_MODE_BASE, k->pk, k->npk, NULL, 0, NULL, 0, NULL, 0,
                                          NULL, 0, PSK, 32) == NC_HPKE_ERR_UNSUPPORTED && all_zero(enc, k->nenc),
              "SetupBaseS derand, unknown %s: enc wiped", i == 0 ? "KDF" : "AEAD");
    }
    su.kem = 0x0020; su.kdf = NC_HPKE_KDF_HKDF_SHA256; su.aead = NC_HPKE_AEAD_AES_128_GCM;
    memset(ct, 0x33, sizeof ct);
    CHECK(nc_hpke_context_seal(NULL, NULL, 0, INFO, 5, ct) == NC_HPKE_ERR_FAIL && all_zero(ct, sizeof ct),
          "Seal without context: ct wiped");
    CHECK(nc_hpke_setup_sender(&cx, enc, &su, NC_HPKE_MODE_BASE, k->pk, k->npk, NULL, 0, NULL, 0, NULL, 0,
                               NULL, 0) == 0, "SetupBaseS");
    memset(ct, 0x33, sizeof ct);
    CHECK(nc_hpke_context_seal(&cx, NULL, 3, INFO, 5, ct) == NC_HPKE_ERR_FAIL && all_zero(ct, sizeof ct)
          && cx.seq == 0, "Seal with aad NULL and length 3: ct wiped, no nonce used");
    memset(ct, 0x33, sizeof ct);
    CHECK(nc_hpke_context_seal(&cx, AAD, sizeof AAD, NULL, 5, ct) == NC_HPKE_ERR_FAIL && all_zero(ct, sizeof ct),
          "Seal with pt NULL and length 5: ct wiped");
    CHECK(nc_hpke_context_seal(&cx, AAD, sizeof AAD, INFO, 5, ct) == 0 && cx.seq == 1, "Seal");
    nc_hpke_context_clear(&cx);
    memset(out, 0x33, sizeof out);
    CHECK(nc_hpke_kdf_derive(NC_HPKE_KDF_SHAKE256, out, sizeof out, NULL, 5) == NC_HPKE_ERR_FAIL && all_zero(out, sizeof out),
          "Derive (SHAKE256) with ikm NULL and length 5: out wiped");
    CHECK(nc_hpke_kdf_derive(NC_HPKE_KDF_SHAKE256, out, sizeof out, INFO, 5) == 0 && !all_zero(out, sizeof out), "Derive (SHAKE256)");
    printf("failure wipes: enc of setup with an unknown KDF or AEAD, ct of seal, out of kdf_derive\n");
}

/* ------------------------------------------------------------------ empty plaintext
 * A plaintext of length zero is a valid message (RFC 9180 section 5.2 has no minimum): the
 * ciphertext is the 16-byte tag, and it authenticates aad, key and sequence number. */
static void test_empty_plaintext(void)
{
    static uint8_t msg[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    uint8_t ct[8 + 16], back[8 + 16], tag2[16];
    nc_hpke_ctx cs, cr;
    size_t ki, ai, a;
    int mode, n = 0, r;
    for (ki = 0; ki < NKEMS; ki++) for (ai = 0; ai < 3; ai++) for (mode = 0; mode < 2; mode++) for (a = 0; a < 2; a++) {
        const keys_t *k = &KEYS[ki];
        const uint8_t *aad = a ? AAD : NULL;
        size_t aadlen = a ? sizeof AAD : 0;
        nc_hpke_suite su;
        su.kem = KEMS[ki]; su.kdf = KDFS[(ki + ai) % NKDFS]; su.aead = AEADS[ai];
        n++;
        /* single-shot, pt = NULL */
        memset(ct, 0x33, sizeof ct);
        if (mode == 0)
            r = nc_hpke_seal(&su, g_enc, ct, k->pk, k->npk, INFO, sizeof INFO, aad, aadlen, NULL, 0);
        else
            r = nc_hpke_seal_psk(&su, g_enc, ct, k->pk, k->npk, INFO, sizeof INFO, aad, aadlen, NULL, 0,
                                 PSK, sizeof PSK, PSK_ID, sizeof PSK_ID);
        CHECK(r == 0 && !all_zero(ct, 16) && ct[16] == 0x33, "seal, empty plaintext: kem %04x aead %04x mode %d aad %u: %d",
              su.kem, su.aead, mode, (unsigned)aadlen, r);
        memset(back, 0xEE, sizeof back);
        if (mode == 0)
            r = nc_hpke_open(&su, back, g_enc, k->nenc, k->sk, k->nsk, INFO, sizeof INFO, aad, aadlen, ct, 16);
        else
            r = nc_hpke_open_psk(&su, back, g_enc, k->nenc, k->sk, k->nsk, INFO, sizeof INFO, aad, aadlen, ct, 16,
                                 PSK, sizeof PSK, PSK_ID, sizeof PSK_ID);
        CHECK(r == 0 && back[0] == 0xEE, "open, empty plaintext: kem %04x aead %04x mode %d aad %u: %d",
              su.kem, su.aead, mode, (unsigned)aadlen, r);
        /* the tag is checked: other aad, modified tag, truncated tag */
        if (mode == 0) {
            CHECK(nc_hpke_open(&su, back, g_enc, k->nenc, k->sk, k->nsk, INFO, sizeof INFO, AAD, a ? 2 : 3, ct, 16)
                  == NC_HPKE_ERR_OPEN, "open, empty plaintext, other aad: kem %04x aead %04x", su.kem, su.aead);
            ct[15] ^= 1;
            CHECK(nc_hpke_open(&su, back, g_enc, k->nenc, k->sk, k->nsk, INFO, sizeof INFO, aad, aadlen, ct, 16)
                  == NC_HPKE_ERR_OPEN, "open, empty plaintext, modified tag: kem %04x aead %04x", su.kem, su.aead);
            ct[15] ^= 1;
            CHECK(nc_hpke_open(&su, back, g_enc, k->nenc, k->sk, k->nsk, INFO, sizeof INFO, aad, aadlen, ct, 15)
                  == NC_HPKE_ERR_OPEN, "open, 15 bytes: kem %04x aead %04x", su.kem, su.aead);
        }
        /* context: empty, empty again (another nonce: another tag), then a message */
        r = setup_pair(&cs, &cr, &su, mode, k, g_enc);
        CHECK(r == 0, "setup kem %04x aead %04x mode %d: %d", su.kem, su.aead, mode, r);
        if (r != 0) continue;
        CHECK(nc_hpke_context_seal(&cs, aad, aadlen, msg, 0, ct) == 0 && cs.seq == 1
              && nc_hpke_context_open(&cr, aad, aadlen, ct, 16, back) == 0 && cr.seq == 1,
              "context, empty plaintext: kem %04x aead %04x", su.kem, su.aead);
        CHECK(nc_hpke_context_seal(&cs, aad, aadlen, NULL, 0, tag2) == 0 && cs.seq == 2 && memcmp(tag2, ct, 16) != 0
              && nc_hpke_context_open(&cr, aad, aadlen, ct, 16, back) == NC_HPKE_ERR_OPEN && cr.seq == 1
              && nc_hpke_context_open(&cr, aad, aadlen, tag2, 16, back) == 0 && cr.seq == 2,
              "context, second empty plaintext: kem %04x aead %04x", su.kem, su.aead);
        CHECK(nc_hpke_context_seal(&cs, aad, aadlen, msg, 8, ct) == 0
              && nc_hpke_context_open(&cr, aad, aadlen, ct, 24, back) == 0 && memcmp(back, msg, 8) == 0 && cr.seq == 3,
              "context, message after the empty ones: kem %04x aead %04x", su.kem, su.aead);
        nc_hpke_context_clear(&cs);
        nc_hpke_context_clear(&cr);
    }
    printf("empty plaintext: %d suite/mode/aad combinations (single-shot and context)\n", n);
}

/* ------------------------------------------------------------------ RNG */

static int rng_calls, rng_fail_at;
static size_t rng_last;
static int rng_hook(uint8_t *buf, size_t n)
{
    size_t i;
    rng_calls++;
    rng_last = n;
    if (rng_fail_at != 0 && rng_calls >= rng_fail_at) return NC_ERR;
    for (i = 0; i < n; i++) buf[i] = (uint8_t)(0xA5 ^ i ^ (size_t)rng_calls);
    return NC_OK;
}

static void test_rng(void)
{
    static const uint8_t msg[4] = "abc";
    uint8_t ct[20], enc[NC_HPKE_MAX_NENC], enc2[NC_HPKE_MAX_NENC], pk[NC_HPKE_MAX_NPK], sk[NC_HPKE_MAX_NSK], rnd[160];
    nc_hpke_ctx c1, c2;
    size_t ki, i;
    nc_randombytes_set_hook(rng_hook);
    for (ki = 0; ki < NKEMS; ki++) {
        const keys_t *k = &KEYS[ki];
        nc_hpke_suite su;
        su.kem = KEMS[ki]; su.kdf = 1; su.aead = 1;
        /* one draw of Nrandom bytes; the randomised setup equals the deterministic one with them */
        rng_calls = 0; rng_fail_at = 0;
        CHECK(nc_hpke_setup_sender(&c1, enc, &su, 0, k->pk, k->npk, NULL, 0, NULL, 0, NULL, 0, NULL, 0) == 0
              && rng_calls == 1 && rng_last == nc_hpke_kem_nrandom(su.kem), "one draw, kem %04x", su.kem);
        for (i = 0; i < rng_last; i++) rnd[i] = (uint8_t)(0xA5 ^ i ^ 1);
        CHECK(nc_hpke_setup_sender_derand(&c2, enc2, &su, 0, k->pk, k->npk, NULL, 0, NULL, 0, NULL, 0, NULL, 0,
                                          rnd, rng_last) == 0
              && memcmp(enc, enc2, k->nenc) == 0 && memcmp(&c1, &c2, sizeof c1) == 0, "randomised == derand, kem %04x", su.kem);
        /* failure */
        rng_calls = 0; rng_fail_at = 1;
        memset(enc, 0x33, sizeof enc);
        memset(ct, 0x33, sizeof ct);
        CHECK(nc_hpke_seal(&su, enc, ct, k->pk, k->npk, NULL, 0, NULL, 0, msg, 4) == NC_HPKE_ERR_RNG
              && all_zero(enc, k->nenc) && all_zero(ct, 20), "RNG failure in seal, kem %04x", su.kem);
        memset(&c1, 0x33, sizeof c1);
        CHECK(nc_hpke_setup_sender(&c1, enc, &su, 0, k->pk, k->npk, NULL, 0, NULL, 0, NULL, 0, NULL, 0) == NC_HPKE_ERR_RNG
              && all_zero((const uint8_t *)&c1, sizeof c1), "RNG failure in setup");
        rng_calls = 0;
        memset(pk, 0x33, sizeof pk);
        memset(sk, 0x33, sizeof sk);
        CHECK(nc_hpke_generate_key_pair(su.kem, pk, sk) == NC_HPKE_ERR_RNG && all_zero(pk, k->npk) && all_zero(sk, k->nsk),
              "RNG failure in GenerateKeyPair, kem %04x", su.kem);
        rng_calls = 0; rng_fail_at = 0;
        CHECK(nc_hpke_generate_key_pair(su.kem, pk, sk) == 0 && rng_calls == 1 && rng_last == k->nsk, "one draw of Nsk");
    }
    nc_randombytes_set_hook(NULL);
    printf("RNG tests done\n");
}

/* ------------------------------------------------------------------ small stack */

static void run_small(void)
{
    test_roundtrips(1);
}

#define SMALL_STACK (160 * 1024)
#ifdef _WIN32
#include <windows.h>
static DWORD WINAPI small_stack_thread(LPVOID a)
{
    (void)a;
    run_small();
    return 0;
}
static int small_stack(void)
{
    HANDLE h = CreateThread(NULL, SMALL_STACK, small_stack_thread, NULL, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    if (h == NULL) return 1;
    WaitForSingleObject(h, INFINITE);
    CloseHandle(h);
    return 0;
}
#else
#include <pthread.h>
static void *small_stack_thread(void *a)
{
    (void)a;
    run_small();
    return NULL;
}
static int small_stack(void)
{
    pthread_attr_t at;
    pthread_t th;
    if (pthread_attr_init(&at) != 0 || pthread_attr_setstacksize(&at, SMALL_STACK) != 0
        || pthread_create(&th, &at, small_stack_thread, NULL) != 0) return 1;
    pthread_join(th, NULL);
    pthread_attr_destroy(&at);
    return 0;
}
#endif

/* ------------------------------------------------------------------ Project Wycheproof */

/* The twelve HPKE files of Wycheproof (tests/kat/hpke/README.md), converted by
 * tools/wycheproof/convert_hpke_ascon.py. Every test of every file runs; there is no
 * not-applicable case (the library has every KEM, KDF and AEAD these files use).
 *   encap:    SetupBaseS with the given ikmE must reproduce enc and ct (valid) or fail
 *             (invalid); skEm, where given, must be DeriveKeyPair(ikmE).
 *   decrypt:  SetupBaseR + Open must return pt (valid) or fail (invalid); valid tests with
 *             ikmE are also encapsulated again; acceptable: either, but an Open that
 *             succeeds must return pt.
 *   sequence: one SetupBaseR, then every listed Open in order with its own result; the
 *             number of successful Opens must equal the listed sequence number. */
typedef struct {
    const char *name;
    int kind; /* 0 encap, 1 decrypt, 2 sequence */
    long tests;
} wp_file;

static const wp_file WP_HPKE[] = {
    { "wycheproof_hpke_x25519_encap_test.txt", 0, 19 },
    { "wycheproof_hpke_x25519_decrypt_test.txt", 1, 83 },
    { "wycheproof_hpke_x25519_sequence_test.txt", 2, 14 },
    { "wycheproof_hpke_mlkem512_encap_test.txt", 0, 14 },
    { "wycheproof_hpke_mlkem512_decrypt_test.txt", 1, 43 },
    { "wycheproof_hpke_mlkem512_sequence_test.txt", 2, 7 },
    { "wycheproof_hpke_mlkem768_encap_test.txt", 0, 18 },
    { "wycheproof_hpke_mlkem768_decrypt_test.txt", 1, 88 },
    { "wycheproof_hpke_mlkem768_sequence_test.txt", 2, 7 },
    { "wycheproof_hpke_mlkem1024_encap_test.txt", 0, 22 },
    { "wycheproof_hpke_mlkem1024_decrypt_test.txt", 1, 45 },
    { "wycheproof_hpke_mlkem1024_sequence_test.txt", 2, 7 },
};

typedef struct {
    uint8_t *b;
    size_t n;
} wp_buf;

static wp_buf wp_hex(nc_rec *r, const char *k)
{
    wp_buf x;
    x.b = nc_rec_hex(nc_rec_get(&r->test, k), &x.n);
    if (!x.b && nc_rec_get(&r->test, k)) nc_rec_fail(r, "bad hex value");
    return x;
}

static int wp_eq(const uint8_t *a, size_t an, const uint8_t *b, size_t bn)
{
    return an == bn && (an == 0 || memcmp(a, b, an) == 0);
}

/* 0 valid, 1 invalid, 2 acceptable, -1 unknown */
static int wp_result(const char *v)
{
    if (!v) return -1;
    if (strcmp(v, "valid") == 0) return 0;
    if (strcmp(v, "invalid") == 0) return 1;
    if (strcmp(v, "acceptable") == 0) return 2;
    return -1;
}

/* SetupBaseS with ikmE; then Seal(aad, pt). 0 if both succeeded, enc and ct written. */
static int wp_encap(const nc_hpke_suite *su, const wp_buf *pkR, const wp_buf *info, const wp_buf *ikmE,
                    const wp_buf *aad, const wp_buf *pt, uint8_t *enc, uint8_t *ct)
{
    nc_hpke_ctx c;
    int r = nc_hpke_setup_sender_derand(&c, enc, su, NC_HPKE_MODE_BASE, pkR->b, pkR->n, info->b, info->n,
                                        NULL, 0, NULL, 0, NULL, 0, ikmE->b, ikmE->n);
    if (r == 0) r = nc_hpke_context_seal(&c, aad->b, aad->n, pt->b, pt->n, ct);
    nc_hpke_context_clear(&c);
    return r;
}

static void wp_hpke_test(nc_rec *rec, int kind, long *run)
{
    nc_hpke_suite su;
    long tc = nc_rec_num(&rec->test, "tcId");
    int res = wp_result(nc_rec_get(&rec->test, "result"));
    wp_buf skR = wp_hex(rec, "skRm"), pkR = wp_hex(rec, "pkRm"), ikmE = wp_hex(rec, "ikmE"),
           skE = wp_hex(rec, "skEm"), info = wp_hex(rec, "info"), aad = wp_hex(rec, "aad"),
           enc = wp_hex(rec, "enc"), ct = wp_hex(rec, "ct"), pt = wp_hex(rec, "pt");
    size_t nenc;
    uint8_t *genc, *gct, *gpt;
    su.kem = (uint16_t)nc_rec_num(&rec->group, "kemId");
    su.kdf = (uint16_t)nc_rec_num(&rec->group, "kdfId");
    su.aead = (uint16_t)nc_rec_num(&rec->group, "aeadId");
    nenc = nc_hpke_kem_nenc(su.kem);
    genc = (uint8_t *)malloc(NC_HPKE_MAX_NENC);
    gct = (uint8_t *)malloc(pt.n + ct.n + NC_HPKE_NT + 1);
    gpt = (uint8_t *)malloc(ct.n + 1);
    CHECK(genc && gct && gpt, "out of memory");
    CHECK(nc_hpke_suite_is_supported(&su), "%s tcId %ld: suite %#x/%#x/%#x not supported", rec->name, tc,
          su.kem, su.kdf, su.aead);
    CHECK(res >= 0, "%s tcId %ld: unknown result", rec->name, tc);
    if (!genc || !gct || !gpt || res < 0 || rec->error) goto done;
    (*run)++;

    if (ikmE.b && skE.b) {
        uint8_t dpk[NC_HPKE_MAX_NPK], dsk[NC_HPKE_MAX_NSK];
        int r = nc_hpke_derive_key_pair(su.kem, dpk, dsk, ikmE.b, ikmE.n);
        CHECK(r == 0 && wp_eq(dsk, nc_hpke_kem_nsk(su.kem), skE.b, skE.n),
              "%s tcId %ld: skEm is not DeriveKeyPair(ikmE)", rec->name, tc);
    }

    if (kind == 0) {
        int r;
        CHECK(ikmE.b != NULL, "%s tcId %ld: encap test without ikmE", rec->name, tc);
        if (!ikmE.b) goto done;
        r = wp_encap(&su, &pkR, &info, &ikmE, &aad, &pt, genc, gct);
        if (res == 0)
            CHECK(r == 0 && wp_eq(genc, nenc, enc.b, enc.n) && wp_eq(gct, pt.n + NC_HPKE_NT, ct.b, ct.n),
                  "%s tcId %ld: valid encapsulation: r=%d or enc/ct differ", rec->name, tc, r);
        else if (res == 1)
            CHECK(r != 0, "%s tcId %ld: invalid encapsulation key accepted", rec->name, tc);
        else if (r == 0 && enc.n)
            CHECK(wp_eq(genc, nenc, enc.b, enc.n) && wp_eq(gct, pt.n + NC_HPKE_NT, ct.b, ct.n),
                  "%s tcId %ld: acceptable encapsulation: enc/ct differ", rec->name, tc);
        if (res == 0 && skR.b) {
            int r2 = nc_hpke_open(&su, gpt, enc.b, enc.n, skR.b, skR.n, info.b, info.n, aad.b, aad.n, ct.b, ct.n);
            CHECK(r2 == 0 && wp_eq(gpt, ct.n - NC_HPKE_NT, pt.b, pt.n), "%s tcId %ld: open with skRm", rec->name, tc);
        }
    } else if (kind == 1) {
        nc_hpke_ctx c;
        int r = nc_hpke_setup_receiver(&c, &su, NC_HPKE_MODE_BASE, enc.b, enc.n, skR.b, skR.n, info.b, info.n,
                                       NULL, 0, NULL, 0, NULL, 0);
        int r2 = r == 0 ? nc_hpke_context_open(&c, aad.b, aad.n, ct.b, ct.n, gpt) : r;
        int opened = r2 == 0;
        nc_hpke_context_clear(&c);
        if (res == 0)
            CHECK(opened && ct.n >= NC_HPKE_NT && wp_eq(gpt, ct.n - NC_HPKE_NT, pt.b, pt.n),
                  "%s tcId %ld: valid ciphertext: setup %d, open %d", rec->name, tc, r, r2);
        else if (res == 1)
            CHECK(!opened, "%s tcId %ld: invalid ciphertext opened", rec->name, tc);
        else if (opened)
            CHECK(ct.n >= NC_HPKE_NT && wp_eq(gpt, ct.n - NC_HPKE_NT, pt.b, pt.n),
                  "%s tcId %ld: acceptable ciphertext opened to a different pt", rec->name, tc);
        if (res == 0) {
            uint8_t pk[NC_HPKE_MAX_NPK];
            CHECK(nc_hpke_public_from_private(su.kem, pk, skR.b, skR.n) == 0 &&
                  wp_eq(pk, nc_hpke_kem_npk(su.kem), pkR.b, pkR.n),
                  "%s tcId %ld: pkRm is not the public key of skRm", rec->name, tc);
            if (ikmE.b) {
                int r3 = wp_encap(&su, &pkR, &info, &ikmE, &aad, &pt, genc, gct);
                CHECK(r3 == 0 && wp_eq(genc, nenc, enc.b, enc.n) && wp_eq(gct, pt.n + NC_HPKE_NT, ct.b, ct.n),
                      "%s tcId %ld: encapsulation with ikmE does not reproduce enc and ct", rec->name, tc);
            }
        }
    } else {
        nc_hpke_ctx c;
        size_t i;
        unsigned long opened = 0;
        int r;
        CHECK(res == 0, "%s tcId %ld: sequence case that is not valid", rec->name, tc);
        r = nc_hpke_setup_receiver(&c, &su, NC_HPKE_MODE_BASE, enc.b, enc.n, skR.b, skR.n, info.b, info.n,
                                   NULL, 0, NULL, 0, NULL, 0);
        CHECK(r == 0, "%s tcId %ld: SetupBaseR failed (%d)", rec->name, tc, r);
        if (r == 0 && ikmE.b) {
            nc_hpke_ctx cs;
            int r3 = nc_hpke_setup_sender_derand(&cs, genc, &su, NC_HPKE_MODE_BASE, pkR.b, pkR.n, info.b, info.n,
                                                 NULL, 0, NULL, 0, NULL, 0, ikmE.b, ikmE.n);
            CHECK(r3 == 0 && wp_eq(genc, nenc, enc.b, enc.n), "%s tcId %ld: ikmE does not give enc", rec->name, tc);
            nc_hpke_context_clear(&cs);
        }
        for (i = 0; r == 0 && i < rec->test.n; i++) {
            /* decryption = <seq>, dresult, daad, dct, dpt */
            const nc_kv *kv = &rec->test.a[i];
            size_t an, cn, pn;
            uint8_t *da, *dc, *dp, *out;
            int dres, r2;
            if (strcmp(kv->k, "decryption") != 0) continue;
            CHECK(i + 4 < rec->test.n && strcmp(kv[1].k, "dresult") == 0 && strcmp(kv[2].k, "daad") == 0 &&
                  strcmp(kv[3].k, "dct") == 0 && strcmp(kv[4].k, "dpt") == 0,
                  "%s tcId %ld: malformed decryption", rec->name, tc);
            if (!(i + 4 < rec->test.n)) break;
            CHECK(strtoul(kv->v, NULL, 10) == opened, "%s tcId %ld: decryption at sequence number %s after %lu opens",
                  rec->name, tc, kv->v, opened);
            dres = wp_result(kv[1].v);
            da = nc_rec_hex(kv[2].v, &an);
            dc = nc_rec_hex(kv[3].v, &cn);
            dp = nc_rec_hex(kv[4].v, &pn);
            out = (uint8_t *)malloc(cn + 1);
            CHECK(da && dc && dp && out && dres >= 0, "%s tcId %ld: bad decryption fields", rec->name, tc);
            if (da && dc && dp && out && dres >= 0) {
                r2 = nc_hpke_context_open(&c, da, an, dc, cn, out);
                if (r2 == 0) opened++;
                if (dres == 0)
                    CHECK(r2 == 0 && cn >= NC_HPKE_NT && wp_eq(out, cn - NC_HPKE_NT, dp, pn),
                          "%s tcId %ld: valid message %s not opened (%d)", rec->name, tc, kv->v, r2);
                else if (dres == 1)
                    CHECK(r2 != 0, "%s tcId %ld: invalid message %s opened", rec->name, tc, kv->v);
                else if (r2 == 0)
                    CHECK(cn >= NC_HPKE_NT && wp_eq(out, cn - NC_HPKE_NT, dp, pn),
                          "%s tcId %ld: acceptable message %s opened to a different pt", rec->name, tc, kv->v);
            }
            free(da);
            free(dc);
            free(dp);
            free(out);
            i += 4;
        }
        nc_hpke_context_clear(&c);
    }
done:
    free(skR.b); free(pkR.b); free(ikmE.b); free(skE.b); free(info.b);
    free(aad.b); free(enc.b); free(ct.b); free(pt.b);
    free(genc); free(gct); free(gpt);
}

static void test_wycheproof(void)
{
    size_t i;
    long total = 0;
    for (i = 0; i < sizeof WP_HPKE / sizeof WP_HPKE[0]; i++) {
        nc_rec rec;
        long run = 0;
        if (nc_rec_open(&rec, WP_HPKE[i].name) != 0) {
            CHECK(0, "cannot open %s", WP_HPKE[i].name);
            continue;
        }
        while (nc_rec_next(&rec) == 1) wp_hpke_test(&rec, WP_HPKE[i].kind, &run);
        CHECK(!rec.error, "%s: malformed file", WP_HPKE[i].name);
        CHECK(run == WP_HPKE[i].tests && rec.tests == WP_HPKE[i].tests &&
              nc_rec_num(&rec.file, "numberOfTests") == WP_HPKE[i].tests,
              "%s: %ld tests run, %ld read, %ld expected", WP_HPKE[i].name, run, rec.tests, WP_HPKE[i].tests);
        printf("Wycheproof %s: %ld tests run, 0 not applicable\n", WP_HPKE[i].name, run);
        total += run;
        nc_rec_close(&rec);
    }
    printf("Wycheproof HPKE: %ld tests run in %u files\n", total, (unsigned)(sizeof WP_HPKE / sizeof WP_HPKE[0]));
}

int main(void)
{
    int n, with_enc = 0, nenc = 0, nexp = 0;
    size_t i;
    setvbuf(stdout, NULL, _IONBF, 0);
    for (i = 0; i < sizeof PSK; i++) PSK[i] = (uint8_t)(0x40 + i);

    n = run_vector_file("rfc9180_cfrg.txt", &with_enc, &nenc, &nexp);
    CHECK(n == 64 && nenc == 48 * 6 && nexp == 64 * 3, "rfc9180_cfrg.txt: %d vectors, %d encryptions, %d exports", n, nenc, nexp);
    printf("RFC 9180 vectors: %d (%d with encryptions), %d ciphertexts, %d exports\n", n, with_enc, nenc, nexp);
    with_enc = nenc = nexp = 0;
    n = run_vector_file("hpke_pq_05.txt", &with_enc, &nenc, &nexp);
    CHECK(n == 12 && nenc == 120 && nexp == 60, "hpke_pq_05.txt: %d vectors, %d encryptions, %d exports", n, nenc, nexp);
    printf("draft-ietf-hpke-pq-05 vectors: %d, %d ciphertexts, %d exports\n", n, nenc, nexp);
    test_turboshake();
    test_wycheproof();

    make_keys();
    test_roundtrips(0);
    test_tamper();
    test_arguments();
    test_invalid_keys();
    test_xwing_cross();
    test_ikm_length();
    test_input_limits();
    test_failure_wipes();
    test_empty_plaintext();
    test_rng();
    CHECK(small_stack() == 0, "small-stack thread could not be started");
    printf("small-stack run done\n");

    printf("%ld checks, %d failures\n", checks, failures);
    if (failures) {
        printf("test_hpke: FAILED\n");
        return 1;
    }
    printf("test_hpke: all tests passed\n");
    return 0;
}
