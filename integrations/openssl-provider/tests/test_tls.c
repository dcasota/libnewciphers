/* ncprovider tests - real TLS 1.3 handshakes, in one process, over memory BIOs.
 *
 * Two library contexts:
 *   "native"  only OpenSSL's default provider
 *   "nc"      default provider + ncprovider, SSL_CTX created with the property query
 *             "?provider=ncprovider" (prefer this provider wherever it has the algorithm)
 *   "nc (first)"  the same with ncprovider loaded before the default provider
 * The provider's operation counters prove which implementation did the key exchange / the
 * signature on the "nc" side.
 *
 * Part 1: the RFC 10024 groups X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 with an
 *         ECDSA P-256 certificate, nc <-> native in both role assignments (OpenSSL >= 3.5 for
 *         the native side) and nc <-> nc; HelloRetryRequest; tampered key shares.
 * Part 2: ML-DSA certificates (TLS-SIGALG capability, OpenSSL >= 3.2), nc <-> native.
 * Part 3: SLH-DSA certificates with the SignatureScheme code points 0x0911 .. 0x091C of
 *         draft-reddy-tls-slhdsa-02 (OpenSSL >= 3.2), nc <-> nc, and nc <-> native where
 *         OpenSSL has these signature schemes itself (>= 4.1).
 * Part 4: the same groups, ML-DSA and SLH-DSA certificates in DTLS 1.3 (OpenSSL >= 4.1), over
 *         in-memory datagram pairs; the datagrams of every handshake are counted.
 *
 * usage: test_tls <directory containing ncprovider.so>
 */
#include "test_common.h"

#include <openssl/ssl.h>
#include <openssl/x509.h>

/* DTLS 1.3 exists from OpenSSL 4.1 on (the header defines the version number). */
#ifdef DTLS1_3_VERSION
# define T_HAVE_DTLS13 1
#else
# define T_HAVE_DTLS13 0
#endif

static OSSL_LIB_CTX *nat_ctx, *nc_ctx, *first_ctx;
static OSSL_PROVIDER *ncprov, *first_prov, *first_def;
static int native_hybrid, native_mldsa, native_slh_tls;
/* 1: the connections that follow are DTLS 1.3 instead of TLS 1.3 */
static int use_dtls;
/* DTLS: largest datagram both sides may send. An in-memory datagram pair has no path MTU that
 * libssl could query (left alone it falls back to its minimum, 256 bytes), so the test always
 * sets one: 1472 (Ethernet, 1500 bytes minus the IPv4 and UDP headers) unless a run says
 * otherwise. */
#define T_DTLS_MTU_DEFAULT 1472
static long dtls_mtu = T_DTLS_MTU_DEFAULT;
/* DTLS: datagrams of the current connection, per direction (0 client -> server) */
static struct {
    int count;
    size_t max, bytes;
} dgram[2];

/* SIDE_NC: default provider loaded first, then ncprovider. SIDE_NC1ST: the other order. The
 * order matters to libssl where both providers describe the same group or signature
 * algorithm (OpenSSL >= 3.5): it keeps both TLS-GROUP / TLS-SIGALG entries and uses the first
 * one for the protocol versions, while the property query decides which implementation runs.
 * With SIDE_NC1ST the entries of this provider are the ones in force. */
enum { SIDE_NATIVE = 0, SIDE_NC = 1, SIDE_NC1ST = 2, N_SIDES = 3 };

static OSSL_LIB_CTX *side_ctx(int side)
{
    return side == SIDE_NC ? nc_ctx : side == SIDE_NC1ST ? first_ctx : nat_ctx;
}

/* the ncprovider instance of a side; NULL for the native side */
static OSSL_PROVIDER *side_prov(int side)
{
    return side == SIDE_NC ? ncprov : side == SIDE_NC1ST ? first_prov : NULL;
}

static const char *side_propq(int side)
{
    return side == SIDE_NATIVE ? NULL : NC_PREF;
}
enum {
    TAMPER_NONE = 0,
    TAMPER_CLIENT_MLKEM,  /* client share: ML-KEM encapsulation key with a coefficient >= q */
    TAMPER_CLIENT_POINT,  /* client share: EC point not on the curve (SecP groups) */
    TAMPER_CLIENT_X25519, /* client share: X25519 value with an all-zero result */
    TAMPER_SERVER_CT,     /* server share: one bit of the ML-KEM ciphertext */
    TAMPER_SERVER_ECDH    /* server share: invalid point / all-zero X25519 value */
};

typedef struct {
    SSL *ssl;
    BIO *rbio, *wbio; /* TLS: the SSL's memory BIOs. DTLS: both are "net" */
    BIO *net;         /* DTLS: the test's end of the datagram pair (owned by the test) */
    int alert_sent, alert_recv, failed;
} PEER;

static void info_cb(const SSL *ssl, int where, int ret)
{
    PEER *p = SSL_get_app_data(ssl);

    if (p == NULL || (where & SSL_CB_ALERT) == 0)
        return;
    if ((where & SSL_CB_READ) != 0)
        p->alert_recv = ret & 0xff;
    else
        p->alert_sent = ret & 0xff;
}

/* ---- certificates ---- */

static X509 *make_cert(OSSL_LIB_CTX *ctx, const char *propq, EVP_PKEY *key, const EVP_MD *md)
{
    X509 *x = X509_new_ex(ctx, propq);
    /* a name of its own: from OpenSSL 4.0 on the name inside the certificate is const */
    X509_NAME *name = X509_NAME_new();

    if (x == NULL || name == NULL
        || !X509_set_version(x, 2)
        || !ASN1_INTEGER_set(X509_get_serialNumber(x), 1)
        || X509_gmtime_adj(X509_getm_notBefore(x), -3600) == NULL
        || X509_gmtime_adj(X509_getm_notAfter(x), 86400) == NULL
        || !X509_set_pubkey(x, key)
        || !X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                       (const unsigned char *)"ncprovider test", -1, -1, 0)
        || !X509_set_subject_name(x, name)
        || !X509_set_issuer_name(x, name)
        || X509_sign(x, key, md) <= 0) {
        X509_free(x);
        x = NULL;
    }
    X509_NAME_free(name);
    return x;
}

/* The same certificate as an object of another library context. */
static X509 *copy_cert(OSSL_LIB_CTX *ctx, const char *propq, X509 *x)
{
    unsigned char *der = NULL;
    const unsigned char *p;
    int len = i2d_X509(x, &der);
    X509 *c = X509_new_ex(ctx, propq);

    p = der;
    if (len <= 0 || c == NULL || d2i_X509(&c, &p, len) == NULL) {
        X509_free(c);
        c = NULL;
    }
    OPENSSL_free(der);
    return c;
}

/* ---- handshake machinery ---- */

static SSL_CTX *new_ssl_ctx(int side, int server, const char *groups)
{
    const SSL_METHOD *meth = server ? TLS_server_method() : TLS_client_method();
    int minver = TLS1_3_VERSION;
    SSL_CTX *c;

#if T_HAVE_DTLS13
    if (use_dtls) {
        meth = server ? DTLS_server_method() : DTLS_client_method();
        minver = DTLS1_3_VERSION;
    }
#endif
    c = SSL_CTX_new_ex(side_ctx(side), side_propq(side), meth);
    if (c == NULL)
        return NULL;
    if (!SSL_CTX_set_min_proto_version(c, minver)
        || (groups != NULL && !SSL_CTX_set1_groups_list(c, groups))) {
        SSL_CTX_free(c);
        return NULL;
    }
    SSL_CTX_set_info_callback(c, info_cb);
    return c;
}

static int peer_init(PEER *p, SSL_CTX *ctx, int server)
{
    memset(p, 0, sizeof(*p));
    p->alert_sent = p->alert_recv = -1;
    p->ssl = SSL_new(ctx);
#if T_HAVE_DTLS13
    if (use_dtls) {
        /* One datagram pair per peer: libssl writes and reads whole datagrams at its end,
         * the test moves them, one by one, between the other ends. */
        BIO *ssl_end = NULL;

        if (p->ssl == NULL || !BIO_new_bio_dgram_pair(&ssl_end, 1 << 22, &p->net, 1 << 22))
            return 0;
        SSL_set_bio(p->ssl, ssl_end, ssl_end); /* the SSL owns its end */
        p->rbio = p->wbio = p->net;
        SSL_set_options(p->ssl, SSL_OP_NO_QUERY_MTU);
        if (!SSL_set_mtu(p->ssl, dtls_mtu))
            return 0;
        SSL_set_app_data(p->ssl, p);
        if (server)
            SSL_set_accept_state(p->ssl);
        else
            SSL_set_connect_state(p->ssl);
        return 1;
    }
#endif
    p->rbio = BIO_new(BIO_s_mem());
    p->wbio = BIO_new(BIO_s_mem());
    if (p->ssl == NULL || p->rbio == NULL || p->wbio == NULL)
        return 0;
    SSL_set_bio(p->ssl, p->rbio, p->wbio); /* the SSL owns the BIOs now */
    SSL_set_app_data(p->ssl, p);
    if (server)
        SSL_set_accept_state(p->ssl);
    else
        SSL_set_connect_state(p->ssl);
    return 1;
}

static void peer_free(PEER *p)
{
    SSL_free(p->ssl);
    BIO_free(p->net);
}

/* Locate an extension in the first record of a TLS flight (ClientHello or ServerHello);
 * returns its content and sets *extlen. */
static unsigned char *find_extension(unsigned char *buf, size_t len, int server, unsigned want,
                                     size_t *extlen)
{
    size_t p = 5 + 4 + 2 + 32, end, l;

    if (len < p + 1 || buf[0] != 22)
        return NULL;
    p += 1 + (size_t)buf[p]; /* legacy_session_id */
    if (!server) {
        if (p + 2 > len)
            return NULL;
        p += 2 + (((size_t)buf[p] << 8) | buf[p + 1]); /* cipher_suites */
        if (p + 1 > len)
            return NULL;
        p += 1 + (size_t)buf[p]; /* legacy_compression_methods */
    } else {
        p += 3; /* cipher_suite, legacy_compression_method */
    }
    if (p + 2 > len)
        return NULL;
    end = p + 2 + (((size_t)buf[p] << 8) | buf[p + 1]);
    p += 2;
    if (end > len)
        return NULL;
    while (p + 4 <= end) {
        unsigned type = ((unsigned)buf[p] << 8) | buf[p + 1];

        l = ((size_t)buf[p + 2] << 8) | buf[p + 3];
        if (p + 4 + l > end)
            return NULL;
        if (type == want) {
            *extlen = l;
            return buf + p + 4;
        }
        p += 4 + l;
    }
    return NULL;
}

/* Locate KeyShareEntry.key_exchange in the first record (ClientHello or ServerHello). */
static unsigned char *find_key_share(unsigned char *buf, size_t len, int server, size_t *kslen,
                                     unsigned *group)
{
    size_t l = 0, q = server ? 0 : 2;
    unsigned char *e = find_extension(buf, len, server, 51, &l);

    if (e == NULL || q + 4 > l)
        return NULL;
    *group = ((unsigned)e[q] << 8) | e[q + 1];
    *kslen = ((size_t)e[q + 2] << 8) | e[q + 3];
    if (q + 4 + *kslen > l)
        return NULL;
    return e + q + 4;
}

/* The SignatureScheme values a TLS ClientHello offers (extension signature_algorithms, 13):
 * sets sigalg_seen if watch_sigalg is among them, and counts them. Looked at once per
 * connection, in the first flight of the client. */
static unsigned watch_sigalg;
static int sigalg_seen, sigalg_offered;

static void watch_client_hello(unsigned char *buf, size_t len)
{
    size_t l = 0, i, n;
    unsigned char *e;

    if (use_dtls || sigalg_offered != 0)
        return;
    e = find_extension(buf, len, 0, 13, &l);
    if (e == NULL || l < 2)
        return;
    n = ((size_t)e[0] << 8) | e[1];
    if (n + 2 > l)
        return;
    for (i = 0; i + 1 < n; i += 2) {
        sigalg_offered++;
        if ((((unsigned)e[2 + i] << 8) | e[3 + i]) == watch_sigalg)
            sigalg_seen = 1;
    }
}

static int tamper_done;
/* a second alert that run_kex() accepts for a tampered share; -1: none */
static int also_alert = -1;

/* The alert libssl sends when the server's encapsulation fails (ssl_encapsulate() in
 * ssl/s3_lib.c) changed from internal_error (80) to illegal_parameter (47), which is what
 * RFC 10024 Sec. 4.3 asks for: OpenSSL commit e66097fc66 of 2025-05-16 ("s3_lib.c: Use
 * illegal_parameter for failing encapsulation in ml_kem"), backported to the stable branches
 * as f001f4e061 (3.0), 8e63e4b42b (3.2), 645f338684 (3.3), b8c8b88a8e (3.4) and 51e1bd46ca
 * (3.5). First releases with it, read from the release tags: 3.0.17, 3.2.5, 3.3.4, 3.4.2,
 * 3.5.1, and every release from 3.6.0 on. 3.1 never got it (3.1.8, its last release, sends
 * internal_error). */
static int encaps_failure_is_illegal_parameter(void)
{
    unsigned int minor = OPENSSL_version_minor(), patch = OPENSSL_version_patch();

    if (OPENSSL_version_major() != 3)
        return OPENSSL_version_major() > 3;
    switch (minor) {
    case 0:
        return patch >= 17;
    case 1:
        return 0;
    case 2:
        return patch >= 5;
    case 3:
        return patch >= 4;
    case 4:
        return patch >= 2;
    case 5:
        return patch >= 1;
    default:
        return 1;
    }
}

static void tamper_flight(unsigned char *buf, size_t len, int from_server, int tamper,
                          unsigned group_id)
{
    size_t kslen = 0, ec = group_id == 0x11EB ? 65 : group_id == 0x11ED ? 97 : 0;
    unsigned group = 0;
    unsigned char *ks;

    if (tamper == TAMPER_NONE || tamper_done)
        return;
    if (from_server != (tamper == TAMPER_SERVER_CT || tamper == TAMPER_SERVER_ECDH))
        return;
    ks = find_key_share(buf, len, from_server, &kslen, &group);
    if (ks == NULL || group != group_id || kslen < 1100)
        return;
    switch (tamper) {
    case TAMPER_CLIENT_MLKEM:
        ks[ec] = 0xff;
        ks[ec + 1] |= 0x0f;
        break;
    case TAMPER_CLIENT_POINT:
        ks[ec - 1] ^= 0x01;
        break;
    case TAMPER_CLIENT_X25519:
        /* X25519MLKEM768: the last 32 bytes of the share. A value of order 1 passes the
         * validation of the share (that checks the ML-KEM key) and fails the encapsulation. */
        memset(ks + kslen - 32, 0, 32);
        break;
    case TAMPER_SERVER_CT:
        ks[ec + 17] ^= 0x20;
        break;
    case TAMPER_SERVER_ECDH:
        if (ec != 0)
            ks[ec - 1] ^= 0x01;           /* point not on the curve */
        else
            memset(ks + kslen - 32, 0, 32); /* X25519 value of order 1: all-zero result */
        break;
    default:
        return;
    }
    tamper_done = 1;
}

static int transfer(PEER *from, PEER *to, int from_server, int tamper, unsigned group_id)
{
    unsigned char buf[65536];
    int n, moved = 0;

    /* DTLS: every BIO_read returns one datagram and every BIO_write sends one */
    while ((n = BIO_read(from->wbio, buf, sizeof(buf))) > 0) {
        if (use_dtls) {
            dgram[from_server].count++;
            dgram[from_server].bytes += (size_t)n;
            if ((size_t)n > dgram[from_server].max)
                dgram[from_server].max = (size_t)n;
        }
        if (!from_server)
            watch_client_hello(buf, (size_t)n);
        tamper_flight(buf, (size_t)n, from_server, tamper, group_id);
        if (BIO_write(to->rbio, buf, n) != n)
            return -1;
        moved += n;
    }
    return moved;
}

static void step(PEER *p)
{
    int rc, err;

    if (p->failed || SSL_is_init_finished(p->ssl))
        return;
    rc = SSL_do_handshake(p->ssl);
    if (rc == 1)
        return;
    err = SSL_get_error(p->ssl, rc);
    if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE)
        p->failed = 1;
}

/* Returns 1 if both sides finished the handshake. */
static int do_handshake(PEER *c, PEER *s, int tamper, unsigned group_id)
{
    int i;

    tamper_done = 0;
    sigalg_seen = sigalg_offered = 0;
    memset(dgram, 0, sizeof(dgram));
    for (i = 0; i < 16; i++) {
        step(c);
        if (transfer(c, s, 0, tamper, group_id) < 0)
            return 0;
        step(s);
        if (transfer(s, c, 1, tamper, group_id) < 0)
            return 0;
        if (SSL_is_init_finished(c->ssl) && SSL_is_init_finished(s->ssl))
            return 1;
        if (c->failed && s->failed)
            break;
        if ((c->failed || s->failed) && i > 6)
            break;
    }
    ERR_clear_error();
    return 0;
}

static int exchange_data(PEER *from, PEER *to, int from_server, const char *text)
{
    char buf[128];
    size_t len = strlen(text);
    int n, i;

    if (SSL_write(from->ssl, text, (int)len) != (int)len)
        return 0;
    if (transfer(from, to, from_server, TAMPER_NONE, 0) <= 0)
        return 0;
    n = SSL_read(to->ssl, buf, sizeof(buf));
    /* post-handshake messages (session tickets; in DTLS 1.3 also ACKs, which are answered)
     * may come first */
    for (i = 0; i < 4 && n <= 0 && SSL_get_error(to->ssl, n) == SSL_ERROR_WANT_READ; i++) {
        if (use_dtls && (transfer(to, from, !from_server, TAMPER_NONE, 0) < 0
                         || transfer(from, to, from_server, TAMPER_NONE, 0) < 0))
            return 0;
        n = SSL_read(to->ssl, buf, sizeof(buf));
    }
    return n == (int)len && memcmp(buf, text, len) == 0;
}

static int group_is(SSL *ssl, const char *name)
{
    const char *got = SSL_group_to_name(ssl, (int)SSL_get_negotiated_group(ssl));

    return got != NULL && OPENSSL_strcasecmp(got, name) == 0;
}

struct group {
    const char *name;
    unsigned id;
};
static const struct group groups[3] = {
    { "X25519MLKEM768", 0x11EC },
    { "SecP256r1MLKEM768", 0x11EB },
    { "SecP384r1MLKEM1024", 0x11ED },
};

static EVP_PKEY *ec_key[N_SIDES];
static X509 *ec_cert[N_SIDES];

static const char *side_name(int side)
{
    return side == SIDE_NC ? "ncprovider" : side == SIDE_NC1ST ? "nc (first)" : "native";
}

static int expected_version(void)
{
#if T_HAVE_DTLS13
    if (use_dtls)
        return DTLS1_3_VERSION;
#endif
    return TLS1_3_VERSION;
}

/* DTLS: what the handshake and the two application records looked like on the "wire". */
static void print_dgrams(void)
{
    if (use_dtls)
        printf("     MTU %ld: datagrams client->server %d (largest %zu, %zu bytes in all), "
               "server->client %d (largest %zu, %zu bytes in all)\n", dtls_mtu,
               dgram[0].count, dgram[0].max, dgram[0].bytes,
               dgram[1].count, dgram[1].max, dgram[1].bytes);
}

/* DTLS: no datagram was larger than the MTU that was set. */
static int dgrams_fit(void)
{
    return !use_dtls
           || (dgram[0].max <= (size_t)dtls_mtu && dgram[1].max <= (size_t)dtls_mtu);
}

/* One connection. cgroups/sgroups: the group lists of client and server. */
static void run_kex(const struct group *g, int cside, int sside, const char *cgroups,
                    int tamper, int expect_alert, const char *what)
{
    SSL_CTX *cctx = new_ssl_ctx(cside, 0, cgroups), *sctx = new_ssl_ctx(sside, 1, g->name);
    /* the provider instance whose counters show the client's (cp) and the server's (sp)
     * operations; where a side is native, the instance of the other side must not move */
    OSSL_PROVIDER *cp = side_prov(cside) != NULL ? side_prov(cside) : side_prov(sside);
    OSSL_PROVIDER *sp = side_prov(sside) != NULL ? side_prov(sside) : side_prov(cside);
    PEER c, s;
    int ok, kg0, en0, de0, done;

    memset(&c, 0, sizeof(c));
    memset(&s, 0, sizeof(s));
    CHECK(cctx != NULL && sctx != NULL);
    if (cctx == NULL || sctx == NULL)
        goto end;
    CHECK(SSL_CTX_use_certificate(sctx, ec_cert[sside]) == 1
          && SSL_CTX_use_PrivateKey(sctx, ec_key[sside]) == 1);
    SSL_CTX_set_verify(cctx, SSL_VERIFY_PEER, NULL);
    CHECK(X509_STORE_add_cert(SSL_CTX_get_cert_store(cctx), ec_cert[cside]) == 1);
    CHECK(peer_init(&c, cctx, 0) && peer_init(&s, sctx, 1));
    if (c.ssl == NULL || s.ssl == NULL)
        goto end;
    kg0 = t_stat(cp, "nc-keygen-count");
    en0 = t_stat(sp, "nc-encaps-count");
    de0 = t_stat(cp, "nc-decaps-count");

    done = do_handshake(&c, &s, tamper, g->id);
    if (tamper == TAMPER_NONE) {
        ok = done && group_is(c.ssl, g->name) && group_is(s.ssl, g->name)
             && SSL_version(c.ssl) == expected_version()
             && SSL_version(s.ssl) == expected_version()
             && SSL_get_verify_result(c.ssl) == X509_V_OK
             && exchange_data(&c, &s, 0, "hello from the client")
             && exchange_data(&s, &c, 1, "hello from the server");
        /* which implementation did the work */
        if (cside != SIDE_NATIVE)
            ok = ok && t_stat(cp, "nc-keygen-count") > kg0
                 && t_stat(cp, "nc-decaps-count") == de0 + 1;
        if (sside != SIDE_NATIVE)
            ok = ok && t_stat(sp, "nc-encaps-count") == en0 + 1;
        if (cside == SIDE_NATIVE)
            ok = ok && t_stat(cp, "nc-decaps-count") == de0;
        if (sside == SIDE_NATIVE)
            ok = ok && t_stat(sp, "nc-encaps-count") == en0;
        printf("%-4s %-18s client=%-10s server=%-10s %s: group %s, %s\n", ok ? "ok" : "FAIL",
               g->name, side_name(cside), side_name(sside), what,
               done ? SSL_group_to_name(c.ssl, (int)SSL_get_negotiated_group(c.ssl)) : "-",
               done ? SSL_get_cipher_name(c.ssl) : "no handshake");
        print_dgrams();
        CHECK(dgrams_fit());
        CHECK(ok);
    } else {
        /* who detects it and with which alert */
        int from_server = tamper == TAMPER_SERVER_CT || tamper == TAMPER_SERVER_ECDH;
        int sent = from_server ? c.alert_sent : s.alert_sent;
        int recv = from_server ? s.alert_recv : c.alert_recv;

        ok = !done && tamper_done
             && ((sent == expect_alert && recv == expect_alert)
                 || (also_alert >= 0 && sent == also_alert && recv == also_alert));
        printf("%-4s %-18s client=%-10s server=%-10s %s: handshake %s, alert %d (%s)%s\n",
               ok ? "ok" : "FAIL", g->name, side_name(cside), side_name(sside), what,
               done ? "COMPLETED" : "failed", sent,
               sent >= 0 ? SSL_alert_desc_string_long(sent) : "none",
               ok && sent != expect_alert ? " [not the alert of the upstream release with "
                                            "this version number: a backported fix]" : "");
        CHECK(ok);
    }
 end:
    peer_free(&c);
    peer_free(&s);
    SSL_CTX_free(cctx);
    SSL_CTX_free(sctx);
}

static void test_groups(void)
{
    int i, cs, ss;

    for (i = 0; i < 3; i++) {
        const struct group *g = &groups[i];
        char hrr[64];

        for (cs = 0; cs < 2; cs++) {
            for (ss = 0; ss < 2; ss++) {
                if (cs == SIDE_NATIVE && ss == SIDE_NATIVE)
                    continue; /* nothing of ours in it */
                if ((cs == SIDE_NATIVE || ss == SIDE_NATIVE) && !native_hybrid)
                    continue;
                run_kex(g, cs, ss, g->name, TAMPER_NONE, 0, "handshake");
            }
        }
        /* ncprovider loaded before the default provider */
        run_kex(g, SIDE_NC1ST, SIDE_NC1ST, g->name, TAMPER_NONE, 0, "handshake");
        if (native_hybrid) {
            run_kex(g, SIDE_NC1ST, SIDE_NATIVE, g->name, TAMPER_NONE, 0, "handshake");
            run_kex(g, SIDE_NATIVE, SIDE_NC1ST, g->name, TAMPER_NONE, 0, "handshake");
        }
        /* HelloRetryRequest: the client's first key share is for another group */
        snprintf(hrr, sizeof(hrr), "X25519:%s", g->name);
        run_kex(g, SIDE_NC, SIDE_NC, hrr, TAMPER_NONE, 0, "HelloRetryRequest");
        if (native_hybrid) {
            run_kex(g, SIDE_NATIVE, SIDE_NC, hrr, TAMPER_NONE, 0, "HelloRetryRequest");
            run_kex(g, SIDE_NC, SIDE_NATIVE, hrr, TAMPER_NONE, 0, "HelloRetryRequest");
        }

        /* Tampered shares. The peer of the tampering is this provider; the other side is the
         * native implementation where there is one. */
        {
            int other = native_hybrid ? SIDE_NATIVE : SIDE_NC;

            run_kex(g, other, SIDE_NC, g->name, TAMPER_CLIENT_MLKEM,
                    SSL_AD_ILLEGAL_PARAMETER, "client share, ML-KEM key invalid");
            if (g->id != 0x11EC)
                run_kex(g, other, SIDE_NC, g->name, TAMPER_CLIENT_POINT,
                        SSL_AD_ILLEGAL_PARAMETER, "client share, point not on curve");
            /* The share passes the validation and the server's encapsulation fails. Which
             * alert libssl sends for that depends on the release, see
             * encaps_failure_is_illegal_parameter(). A release that has the fix must send
             * illegal_parameter. An older version number is expected to send internal_error;
             * illegal_parameter is accepted there as well, because a distribution may have
             * backported the fix without changing the version number. */
            if (g->id == 0x11EC) {
                if (encaps_failure_is_illegal_parameter()) {
                    run_kex(g, other, SIDE_NC, g->name, TAMPER_CLIENT_X25519,
                            SSL_AD_ILLEGAL_PARAMETER, "client share, X25519 value invalid");
                } else {
                    also_alert = SSL_AD_ILLEGAL_PARAMETER;
                    run_kex(g, other, SIDE_NC, g->name, TAMPER_CLIENT_X25519,
                            SSL_AD_INTERNAL_ERROR, "client share, X25519 value invalid");
                    also_alert = -1;
                }
            }
            /* ML-KEM rejects implicitly: the secrets differ and the client cannot decrypt
             * the server's handshake messages */
            run_kex(g, SIDE_NC, other, g->name, TAMPER_SERVER_CT, SSL_AD_BAD_RECORD_MAC,
                    "server share, ML-KEM ciphertext modified");
            /* The provider rejects the ECDH part; libssl maps every decapsulation failure
             * to internal_error (RFC 10024 would have illegal_parameter). */
            run_kex(g, SIDE_NC, other, g->name, TAMPER_SERVER_ECDH, SSL_AD_INTERNAL_ERROR,
                    "server share, ECDH part invalid");
        }
    }
    /* OpenSSL >= 3.5 also has the pure groups MLKEM512/768/1024 (its own TLS-GROUP entries,
     * algorithm "ML-KEM-*"). With the preference for this provider, libssl runs them on this
     * provider's ML-KEM; the counters in run_kex check that. */
    if (native_hybrid) {
        static const struct group pure[3] = {
            { "MLKEM512", 0x0200 }, { "MLKEM768", 0x0201 }, { "MLKEM1024", 0x0202 }
        };

        for (i = 0; i < 3; i++) {
            run_kex(&pure[i], SIDE_NC, SIDE_NATIVE, pure[i].name, TAMPER_NONE, 0,
                    "OpenSSL's pure ML-KEM group");
            run_kex(&pure[i], SIDE_NATIVE, SIDE_NC, pure[i].name, TAMPER_NONE, 0,
                    "OpenSSL's pure ML-KEM group");
        }
    }
    if (!native_hybrid)
        SKIP("handshakes against OpenSSL's own X25519MLKEM768 / SecP256r1MLKEM768 / "
             "SecP384r1MLKEM1024 need OpenSSL >= 3.5 (only ncprovider <-> ncprovider was run)");
}

/* ---- ML-DSA and SLH-DSA certificates ----
 * sigalgs: NULL (the default list of libssl) or the SignatureScheme name both sides are
 * restricted to.
 * code: 0, or the SignatureScheme value that must be in the ClientHello (TLS only). */

/* Restrict a context to one signature scheme of a provider. From OpenSSL 3.5 on the list
 * takes the SignatureScheme name of the TLS-SIGALG capability ("slhdsa_sha2_128f"); 3.2 to
 * 3.4 know a provider's scheme by its algorithm name only ("SLH-DSA-SHA2-128f"). */
static int set_sigalg(SSL_CTX *ctx, const char *scheme, const char *alg)
{
    int ok;

    ERR_set_mark();
    ok = SSL_CTX_set1_sigalgs_list(ctx, scheme) == 1
         || SSL_CTX_set1_sigalgs_list(ctx, alg) == 1;
    ERR_pop_to_mark();
    return ok;
}

static void run_sig_ex(const char *alg, int cside, int sside, const char *sigalgs,
                       unsigned code)
{
    OSSL_LIB_CTX *sl = side_ctx(sside);
    const char *sprop = side_propq(sside);
    /* counters: see run_kex */
    OSSL_PROVIDER *cp = side_prov(cside) != NULL ? side_prov(cside) : side_prov(sside);
    OSSL_PROVIDER *sp = side_prov(sside) != NULL ? side_prov(sside) : side_prov(cside);
    EVP_PKEY *key = t_keygen(sl, alg, sside != SIDE_NATIVE ? NC_PROP : DEF_PROP);
    X509 *cert = key != NULL ? make_cert(sl, sprop, key, NULL) : NULL;
    X509 *ccert = cert != NULL ? copy_cert(side_ctx(cside), side_propq(cside), cert) : NULL;
    SSL_CTX *cctx = new_ssl_ctx(cside, 0, "X25519MLKEM768:X25519");
    SSL_CTX *sctx = new_ssl_ctx(sside, 1, "X25519MLKEM768:X25519");
    PEER c, s;
    int ok, done, sg0, vf0, nid = 0;

    memset(&c, 0, sizeof(c));
    memset(&s, 0, sizeof(s));
    CHECK(key != NULL && cert != NULL && ccert != NULL && cctx != NULL && sctx != NULL);
    if (key == NULL || cert == NULL || ccert == NULL || cctx == NULL || sctx == NULL)
        goto end;
    if (sigalgs != NULL)
        CHECK(set_sigalg(cctx, sigalgs, alg) && set_sigalg(sctx, sigalgs, alg));
    watch_sigalg = code;
    CHECK(t_is_from(key, sside != SIDE_NATIVE ? "ncprovider" : "default"));
    CHECK(SSL_CTX_use_certificate(sctx, cert) == 1 && SSL_CTX_use_PrivateKey(sctx, key) == 1);
    CHECK(SSL_CTX_check_private_key(sctx) == 1);
    SSL_CTX_set_verify(cctx, SSL_VERIFY_PEER, NULL);
    CHECK(X509_STORE_add_cert(SSL_CTX_get_cert_store(cctx), ccert) == 1);
    CHECK(peer_init(&c, cctx, 0) && peer_init(&s, sctx, 1));
    if (c.ssl == NULL || s.ssl == NULL)
        goto end;
    sg0 = t_stat(sp, "nc-sign-count");
    vf0 = t_stat(cp, "nc-verify-count");
    done = do_handshake(&c, &s, TAMPER_NONE, 0);
    ok = done && SSL_version(c.ssl) == expected_version()
         && SSL_get_verify_result(c.ssl) == X509_V_OK
         && SSL_get_peer_signature_type_nid(c.ssl, &nid) == 1
         && exchange_data(&c, &s, 0, "ping") && exchange_data(&s, &c, 1, "pong");
    if (code != 0 && !use_dtls)
        ok = ok && sigalg_seen && (sigalgs == NULL || sigalg_offered == 1);
    if (sside != SIDE_NATIVE)
        ok = ok && t_stat(sp, "nc-sign-count") == sg0 + 1;
    else
        ok = ok && t_stat(sp, "nc-sign-count") == sg0;
    if (cside != SIDE_NATIVE)
        ok = ok && t_stat(cp, "nc-verify-count") > vf0;
    else
        ok = ok && t_stat(cp, "nc-verify-count") == vf0;
    printf("%-4s %-18s certificate: client=%-10s server=%-10s peer signature type %s%s",
           ok ? "ok" : "FAIL", alg, side_name(cside), side_name(sside),
           done && nid != 0 ? OBJ_nid2sn(nid) : "-", done ? "" : " (no handshake)");
    if (code != 0 && !use_dtls)
        printf(", ClientHello %s 0x%04X (%d schemes offered)", sigalg_seen ? "offers" : "LACKS",
               code, sigalg_offered);
    printf("\n");
    print_dgrams();
    CHECK(dgrams_fit());
    CHECK(ok);
 end:
    peer_free(&c);
    peer_free(&s);
    SSL_CTX_free(cctx);
    SSL_CTX_free(sctx);
    X509_free(cert);
    X509_free(ccert);
    EVP_PKEY_free(key);
}

static void run_sig(const char *alg, int cside, int sside)
{
    run_sig_ex(alg, cside, sside, NULL, 0);
}

static void test_sigalgs(void)
{
    static const char *const algs[] = { "ML-DSA-44", "ML-DSA-65", "ML-DSA-87" };
    int i;

    if (OpenSSL_version_num() < 0x30200000L) {
        SKIP("ML-DSA certificates in TLS need provider signature algorithms (TLS-SIGALG), "
             "OpenSSL >= 3.2");
        return;
    }
    for (i = 0; i < 3; i++) {
        run_sig(algs[i], SIDE_NC, SIDE_NC);
        run_sig(algs[i], SIDE_NC1ST, SIDE_NC1ST);
        if (native_mldsa) {
            run_sig(algs[i], SIDE_NATIVE, SIDE_NC);
            run_sig(algs[i], SIDE_NC, SIDE_NATIVE);
            run_sig(algs[i], SIDE_NATIVE, SIDE_NC1ST);
            run_sig(algs[i], SIDE_NC1ST, SIDE_NATIVE);
        }
    }
    if (!native_mldsa)
        SKIP("ML-DSA handshakes against OpenSSL's own ML-DSA need OpenSSL >= 3.5 "
             "(only ncprovider <-> ncprovider was run)");
}

/* ---- SLH-DSA certificates ----
 * SignatureScheme names and values of draft-reddy-tls-slhdsa-02 (the IANA registry and
 * OpenSSL 4.1 have the same). */
struct slh_set {
    const char *alg, *iana;
    unsigned code;
};
static const struct slh_set slh_sets[12] = {
    { "SLH-DSA-SHA2-128s", "slhdsa_sha2_128s", 0x0911 },
    { "SLH-DSA-SHA2-128f", "slhdsa_sha2_128f", 0x0912 },
    { "SLH-DSA-SHA2-192s", "slhdsa_sha2_192s", 0x0913 },
    { "SLH-DSA-SHA2-192f", "slhdsa_sha2_192f", 0x0914 },
    { "SLH-DSA-SHA2-256s", "slhdsa_sha2_256s", 0x0915 },
    { "SLH-DSA-SHA2-256f", "slhdsa_sha2_256f", 0x0916 },
    { "SLH-DSA-SHAKE-128s", "slhdsa_shake_128s", 0x0917 },
    { "SLH-DSA-SHAKE-128f", "slhdsa_shake_128f", 0x0918 },
    { "SLH-DSA-SHAKE-192s", "slhdsa_shake_192s", 0x0919 },
    { "SLH-DSA-SHAKE-192f", "slhdsa_shake_192f", 0x091A },
    { "SLH-DSA-SHAKE-256s", "slhdsa_shake_256s", 0x091B },
    { "SLH-DSA-SHAKE-256f", "slhdsa_shake_256f", 0x091C },
};

static void test_slh_sigalgs(void)
{
    int i;

    if (OpenSSL_version_num() < 0x30200000L) {
        SKIP("SLH-DSA certificates in TLS need provider signature algorithms (TLS-SIGALG), "
             "OpenSSL >= 3.2");
        return;
    }
    printf("SLH-DSA (draft-reddy-tls-slhdsa-02 code points):\n");
    {
        /* which name a signature algorithm list of this libssl takes for these schemes */
        SSL_CTX *probe = SSL_CTX_new_ex(nc_ctx, NC_PREF, TLS_client_method());
        int by_scheme, by_alg;

        ERR_set_mark();
        by_scheme = probe != NULL && SSL_CTX_set1_sigalgs_list(probe, "slhdsa_sha2_128f") == 1;
        by_alg = probe != NULL && SSL_CTX_set1_sigalgs_list(probe, "SLH-DSA-SHA2-128f") == 1;
        ERR_pop_to_mark();
        SSL_CTX_free(probe);
        printf("info: SSL_CTX_set1_sigalgs_list accepts \"slhdsa_sha2_128f\": %s, "
               "\"SLH-DSA-SHA2-128f\": %s\n", by_scheme ? "yes" : "no", by_alg ? "yes" : "no");
        CHECK(by_scheme || by_alg);
    }
    /* What a client context that prefers ncprovider offers without any configuration, and
     * whether a handshake with an SLH-DSA certificate then works. */
    run_sig_ex("SLH-DSA-SHA2-128f", SIDE_NC, SIDE_NC, NULL, 0x0912);
    for (i = 0; i < 12; i++) {
        const struct slh_set *t = &slh_sets[i];

        /* both sides restricted to the one scheme: its code point is the only one offered */
        run_sig_ex(t->alg, SIDE_NC, SIDE_NC, t->iana, t->code);
        if (native_slh_tls) {
            run_sig_ex(t->alg, SIDE_NATIVE, SIDE_NC, t->iana, t->code);
            run_sig_ex(t->alg, SIDE_NC, SIDE_NATIVE, t->iana, t->code);
        }
    }
    /* ncprovider loaded before the default provider */
    run_sig_ex("SLH-DSA-SHA2-128f", SIDE_NC1ST, SIDE_NC1ST, "slhdsa_sha2_128f", 0x0912);
    if (native_slh_tls) {
        run_sig_ex("SLH-DSA-SHA2-128f", SIDE_NATIVE, SIDE_NC1ST, "slhdsa_sha2_128f", 0x0912);
        run_sig_ex("SLH-DSA-SHA2-128f", SIDE_NC1ST, SIDE_NATIVE, "slhdsa_sha2_128f", 0x0912);
    }
    if (!native_slh_tls)
        SKIP("SLH-DSA handshakes against OpenSSL's own SLH-DSA signature schemes need "
             "OpenSSL >= 4.1 (only ncprovider <-> ncprovider was run)");
}

/* ---- DTLS 1.3 ----
 * The provider declares its three groups and ML-DSA for DTLS 1.3 when it is built for an
 * OpenSSL that has that protocol version (4.1 and later). The same handshakes as above, over
 * datagrams. The handshake messages are larger than one datagram (key shares of 1216 to 1665
 * bytes, ML-DSA certificates and signatures of several kilobytes): libssl fragments them. */
static void test_dtls(void)
{
#if T_HAVE_DTLS13
    static const char *const algs[] = { "ML-DSA-44", "ML-DSA-65", "ML-DSA-87" };
    int i, cs, ss;

    use_dtls = 1;
    printf("DTLS 1.3:\n");
    for (i = 0; i < 3; i++) {
        const struct group *g = &groups[i];
        char hrr[64];

        for (cs = 0; cs < 2; cs++) {
            for (ss = 0; ss < 2; ss++) {
                if (cs == SIDE_NATIVE && ss == SIDE_NATIVE)
                    continue;
                run_kex(g, cs, ss, g->name, TAMPER_NONE, 0, "DTLS 1.3 handshake");
            }
        }
        snprintf(hrr, sizeof(hrr), "X25519:%s", g->name);
        run_kex(g, SIDE_NC, SIDE_NC, hrr, TAMPER_NONE, 0, "DTLS 1.3 HelloRetryRequest");
        run_kex(g, SIDE_NATIVE, SIDE_NC, hrr, TAMPER_NONE, 0, "DTLS 1.3 HelloRetryRequest");
        run_kex(g, SIDE_NC, SIDE_NATIVE, hrr, TAMPER_NONE, 0, "DTLS 1.3 HelloRetryRequest");
        /* smaller links (1280: the IPv6 minimum link MTU; 576: the size every IPv4 host
         * accepts; 256: the smallest libssl uses): the flights are split further */
        dtls_mtu = 1280;
        run_kex(g, SIDE_NC, SIDE_NC, g->name, TAMPER_NONE, 0, "DTLS 1.3 handshake");
        dtls_mtu = 576;
        run_kex(g, SIDE_NC, SIDE_NC, g->name, TAMPER_NONE, 0, "DTLS 1.3 handshake");
        run_kex(g, SIDE_NC, SIDE_NATIVE, g->name, TAMPER_NONE, 0, "DTLS 1.3 handshake");
        run_kex(g, SIDE_NATIVE, SIDE_NC, g->name, TAMPER_NONE, 0, "DTLS 1.3 handshake");
        dtls_mtu = 256;
        run_kex(g, SIDE_NC, SIDE_NC, g->name, TAMPER_NONE, 0, "DTLS 1.3 handshake");
        dtls_mtu = T_DTLS_MTU_DEFAULT;
        /* ncprovider loaded first: libssl takes the DTLS range of the group from this
         * provider's TLS-GROUP entry. These are the runs that fail if the provider declares
         * its groups as "not for DTLS". */
        run_kex(g, SIDE_NC1ST, SIDE_NC1ST, g->name, TAMPER_NONE, 0, "DTLS 1.3 handshake");
        run_kex(g, SIDE_NC1ST, SIDE_NATIVE, g->name, TAMPER_NONE, 0, "DTLS 1.3 handshake");
        run_kex(g, SIDE_NATIVE, SIDE_NC1ST, g->name, TAMPER_NONE, 0, "DTLS 1.3 handshake");
        run_kex(g, SIDE_NC1ST, SIDE_NC1ST, hrr, TAMPER_NONE, 0, "DTLS 1.3 HelloRetryRequest");
    }
    for (i = 0; i < 3; i++) {
        run_sig(algs[i], SIDE_NC, SIDE_NC);
        run_sig(algs[i], SIDE_NATIVE, SIDE_NC);
        run_sig(algs[i], SIDE_NC, SIDE_NATIVE);
        /* as above: this provider's TLS-SIGALG entries in force */
        run_sig(algs[i], SIDE_NC1ST, SIDE_NC1ST);
        run_sig(algs[i], SIDE_NATIVE, SIDE_NC1ST);
        run_sig(algs[i], SIDE_NC1ST, SIDE_NATIVE);
    }
    dtls_mtu = 576;
    run_sig("ML-DSA-87", SIDE_NC, SIDE_NC);
    dtls_mtu = T_DTLS_MTU_DEFAULT;
    /* SLH-DSA: the smallest and the largest signature (7856 and 49856 bytes) */
    run_sig_ex("SLH-DSA-SHA2-128s", SIDE_NC, SIDE_NC, "slhdsa_sha2_128s", 0);
    run_sig_ex("SLH-DSA-SHAKE-256f", SIDE_NC, SIDE_NC, "slhdsa_shake_256f", 0);
    if (native_slh_tls) {
        run_sig_ex("SLH-DSA-SHAKE-256f", SIDE_NATIVE, SIDE_NC, "slhdsa_shake_256f", 0);
        run_sig_ex("SLH-DSA-SHAKE-256f", SIDE_NC, SIDE_NATIVE, "slhdsa_shake_256f", 0);
    }
    run_sig_ex("SLH-DSA-SHA2-128f", SIDE_NC1ST, SIDE_NC1ST, "slhdsa_sha2_128f", 0);
    dtls_mtu = 576;
    run_sig_ex("SLH-DSA-SHAKE-256f", SIDE_NC, SIDE_NC, "slhdsa_shake_256f", 0);
    dtls_mtu = T_DTLS_MTU_DEFAULT;
    use_dtls = 0;
#else
    SKIP("DTLS 1.3 handshakes need OpenSSL >= 4.1 (this OpenSSL has no DTLS 1.3; the provider "
         "built for it declares its groups and signature algorithms as not usable in DTLS)");
#endif
}

int main(int argc, char **argv)
{
    int i, all;

    if (argc < 2) {
        fprintf(stderr, "usage: %s <provider directory>\n", argv[0]);
        return 2;
    }
    nat_ctx = t_libctx_new(argv[1], 0, NULL);
    nc_ctx = t_libctx_new(argv[1], 1, &ncprov);
    /* the third context: ncprovider first, then the default provider */
    first_ctx = OSSL_LIB_CTX_new();
    if (first_ctx != NULL && OSSL_PROVIDER_set_default_search_path(first_ctx, argv[1])) {
        first_prov = t_load_nc(first_ctx, "on");
        first_def = OSSL_PROVIDER_load(first_ctx, "default");
    }
    if (nat_ctx == NULL || nc_ctx == NULL || first_prov == NULL || first_def == NULL) {
        fprintf(stderr, "cannot set up the library contexts / load ncprovider from %s\n", argv[1]);
        return 1;
    }
    native_hybrid = t_native_has(nat_ctx, "X25519MLKEM768");
    native_mldsa = t_native_has(nat_ctx, "ML-DSA-65");
    {
        /* does this libssl know the SLH-DSA signature schemes without the provider? */
        SSL_CTX *probe = SSL_CTX_new_ex(nat_ctx, NULL, TLS_client_method());

        ERR_set_mark();
        native_slh_tls = probe != NULL
                         && SSL_CTX_set1_sigalgs_list(probe, "slhdsa_sha2_128f") == 1;
        ERR_pop_to_mark();
        SSL_CTX_free(probe);
    }

    /* Classical server certificate (ECDSA P-256, default provider). The same certificate
     * and key exist as objects of both library contexts: a server uses the pair of its
     * context, a client trusts the certificate object of its context. */
    ec_key[SIDE_NATIVE] = EVP_PKEY_Q_keygen(nat_ctx, NULL, "EC", "P-256");
    ec_cert[SIDE_NATIVE] = ec_key[SIDE_NATIVE] != NULL
        ? make_cert(nat_ctx, NULL, ec_key[SIDE_NATIVE], EVP_sha256()) : NULL;
    if (ec_cert[SIDE_NATIVE] != NULL) {
        unsigned char *der = NULL;
        const unsigned char *p;
        int len = i2d_PrivateKey(ec_key[SIDE_NATIVE], &der);

        p = der;
        ec_key[SIDE_NC] = len > 0 ? d2i_AutoPrivateKey_ex(NULL, &p, len, nc_ctx, NULL) : NULL;
        p = der;
        ec_key[SIDE_NC1ST] = len > 0 ? d2i_AutoPrivateKey_ex(NULL, &p, len, first_ctx, NULL)
                                     : NULL;
        OPENSSL_clear_free(der, len > 0 ? (size_t)len : 0);
        ec_cert[SIDE_NC] = copy_cert(nc_ctx, NULL, ec_cert[SIDE_NATIVE]);
        ec_cert[SIDE_NC1ST] = copy_cert(first_ctx, NULL, ec_cert[SIDE_NATIVE]);
    }
    all = 1;
    for (i = 0; i < N_SIDES; i++)
        all = all && ec_key[i] != NULL && ec_cert[i] != NULL;
    CHECK(all);
    if (all) {
        test_groups();
        test_sigalgs();
        test_slh_sigalgs();
        test_dtls();
    }
    for (i = 0; i < N_SIDES; i++) {
        X509_free(ec_cert[i]);
        EVP_PKEY_free(ec_key[i]);
    }
    OSSL_PROVIDER_unload(first_prov);
    OSSL_PROVIDER_unload(first_def);
    OSSL_LIB_CTX_free(first_ctx);
    t_libctx_free(nc_ctx);
    t_libctx_free(nat_ctx);
    return t_summary("test_tls");
}
