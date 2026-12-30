/*
 * hitls_peer: a TLS 1.3 client or server on the public API of openHiTLS, for the
 * interoperability job .github/workflows/interop-openhitls.yml (docs/CI.md, section
 * "openHiTLS interoperability").
 *
 * This file is libnewciphers' own code (MIT, like the rest of the repository). It contains no
 * openHiTLS code; it is compiled in CI against the headers and static libraries of an openHiTLS
 * build made from the pinned commit, and nothing of that build is kept or redistributed.
 *
 * Why a program of its own next to openHiTLS' "hitls s_client" / "hitls s_server": at the
 * pinned commit those two have no option to choose the key-exchange groups or the signature
 * schemes (apps/src/app_client.c and app_server.c, the option tables), and they print only the
 * protocol version after the handshake. The job runs them as well, with their defaults; this
 * program covers every group and every ML-DSA signature scheme and reports what was negotiated.
 * Its calls follow openHiTLS' demo testcode/demo/example_tls_tls13_hybrid_pq.c at that commit.
 *
 * usage: hitls_peer server <groups> <sigalgs> <chain.pem> <key.pem>
 *        hitls_peer client <groups> <sigalgs> <ca.pem> <port>
 *
 *   <groups>   comma-separated: X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, x25519,
 *              secp256r1, secp384r1 (HITLS_CFG_SetGroups, in that order)
 *   <sigalgs>  comma-separated: mldsa44, mldsa65, mldsa87 (HITLS_CFG_SetSignature), or
 *              "default" for openHiTLS' default list
 *
 * The server listens on an ephemeral port of 127.0.0.1, prints "listening 127.0.0.1:<port>"
 * and accepts one connection. The client connects to 127.0.0.1:<port>, verifies the server's
 * chain against <ca.pem> and the name "localhost". After the handshake both print
 * "hitls_peer: group 0x....", "hitls_peer: signature scheme 0x...." (the scheme of the server's
 * CertificateVerify: the peer's for the client, the local one for the server) and the cipher
 * suite; the client sends one line, the server answers with one, each prints what it received.
 * Exit status 0 if all of that worked, 1 if not ("hitls_peer: FAILED: ..."), 2 for a wrong
 * command line.
 */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>

#include "bsl_errno.h"
#include "bsl_uio.h"
#include "crypt_eal_init.h"
#include "crypt_errno.h"
#include "hitls.h"
#include "hitls_cert.h"
#include "hitls_cert_init.h"
#include "hitls_cert_type.h"
#include "hitls_config.h"
#include "hitls_crypt_init.h"
#include "hitls_crypt_type.h"
#include "hitls_error.h"
#include "hitls_session.h"

#define MAX_LIST 16
#define IO_TIMEOUT_S 30
#define CLIENT_LINE "C2S hello from openHiTLS\n"
#define SERVER_LINE "S2C hello from openHiTLS\n"

typedef struct {
    const char *name;
    uint16_t id;
} Name;

static const Name GROUPS[] = {
    {"X25519MLKEM768", HITLS_HYBRID_X25519_MLKEM768},
    {"SecP256r1MLKEM768", HITLS_HYBRID_ECDH_NISTP256_MLKEM768},
    {"SecP384r1MLKEM1024", HITLS_HYBRID_ECDH_NISTP384_MLKEM1024},
    {"x25519", HITLS_EC_GROUP_CURVE25519},
    {"secp256r1", HITLS_EC_GROUP_SECP256R1},
    {"secp384r1", HITLS_EC_GROUP_SECP384R1},
};

static const Name SIGALGS[] = {
    {"mldsa44", CERT_SIG_SCHEME_MLDSA44},
    {"mldsa65", CERT_SIG_SCHEME_MLDSA65},
    {"mldsa87", CERT_SIG_SCHEME_MLDSA87},
};

static int Fail(const char *what, int32_t ret)
{
    printf("hitls_peer: FAILED: %s: 0x%x\n", what, (unsigned)ret);
    fflush(stdout);
    return 1;
}

static const char *NameOf(const Name *table, size_t n, uint16_t id)
{
    for (size_t i = 0; i < n; i++) {
        if (table[i].id == id) {
            return table[i].name;
        }
    }
    return "unknown";
}

/* Parses a comma-separated list of names into ids. Returns the count, or -1. */
static int ParseList(const char *arg, const Name *table, size_t n, uint16_t *out)
{
    char buf[256];
    int count = 0;
    if (strlen(arg) >= sizeof(buf)) {
        return -1;
    }
    strcpy(buf, arg);
    for (char *save = NULL, *tok = strtok_r(buf, ",", &save); tok != NULL; tok = strtok_r(NULL, ",", &save)) {
        size_t i;
        for (i = 0; i < n && strcmp(table[i].name, tok) != 0; i++) {
        }
        if (i == n || count == MAX_LIST) {
            fprintf(stderr, "hitls_peer: unknown or too many names in %s\n", arg);
            return -1;
        }
        out[count++] = table[i].id;
    }
    return count;
}

static void SetTimeouts(int fd)
{
    struct timeval tv = {IO_TIMEOUT_S, 0};
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

static bool Retry(int32_t ret)
{
    return ret == HITLS_REC_NORMAL_RECV_BUF_EMPTY || ret == HITLS_REC_NORMAL_IO_BUSY;
}

/* One read: the application data of the peer's next record(s). Records without application
 * data (a NewSessionTicket) make HITLS_Read ask to be called again. */
static int32_t ReadSome(HITLS_Ctx *ctx, uint8_t *buf, uint32_t size, uint32_t *len)
{
    int32_t ret;
    *len = 0;
    for (int i = 0; i < 1000; i++) {
        ret = HITLS_Read(ctx, buf, size - 1, len);
        if (ret == HITLS_SUCCESS && *len > 0) {
            buf[*len] = '\0';
            return HITLS_SUCCESS;
        }
        if (ret != HITLS_SUCCESS && !Retry(ret)) {
            return ret;
        }
        usleep(10000);
    }
    return HITLS_REC_NORMAL_RECV_BUF_EMPTY;
}

static void PrintReceived(const uint8_t *buf, uint32_t len)
{
    printf("hitls_peer: received ");
    for (uint32_t i = 0; i < len; i++) {
        if (buf[i] == '\n') {
            printf("\\n");
        } else if (buf[i] == '\r') {
            printf("\\r");
        } else if (buf[i] < 0x20 || buf[i] > 0x7e) {
            printf("\\x%02x", buf[i]);
        } else {
            putchar(buf[i]);
        }
    }
    printf("\n");
}

static void Report(HITLS_Ctx *ctx, bool isServer)
{
    uint16_t version = 0;
    uint16_t group = 0;
    uint16_t suite = 0;
    HITLS_SignHashAlgo scheme = 0;
    if (HITLS_GetNegotiatedVersion(ctx, &version) == HITLS_SUCCESS) {
        printf("hitls_peer: protocol 0x%04x%s\n", version, version == HITLS_VERSION_TLS13 ? " (TLS 1.3)" : "");
    }
    HITLS_Session *session = HITLS_GetDupSession(ctx);
    if (session != NULL && HITLS_SESS_GetCipherSuite(session, &suite) == HITLS_SUCCESS) {
        printf("hitls_peer: cipher suite 0x%04x\n", suite);
    }
    HITLS_SESS_Free(session);
    if (HITLS_GetNegotiateGroup(ctx, &group) == HITLS_SUCCESS) {
        printf("hitls_peer: group 0x%04x (%s)\n", group, NameOf(GROUPS, sizeof(GROUPS) / sizeof(GROUPS[0]), group));
    }
    int32_t ret = isServer ? HITLS_GetLocalSignScheme(ctx, &scheme) : HITLS_GetPeerSignScheme(ctx, &scheme);
    if (ret == HITLS_SUCCESS) {
        printf("hitls_peer: signature scheme 0x%04x (%s)\n", (unsigned)scheme,
            NameOf(SIGALGS, sizeof(SIGALGS) / sizeof(SIGALGS[0]), (uint16_t)scheme));
    }
    if (!isServer) {
        HITLS_ERROR verify = -1;
        if (HITLS_GetVerifyResult(ctx, &verify) == HITLS_SUCCESS) {
            printf("hitls_peer: certificate verification result %d%s\n", (int)verify,
                verify == HITLS_X509_V_OK ? " (ok)" : "");
        }
    }
    fflush(stdout);
}

static int ListenSocket(void)
{
    struct sockaddr_in addr;
    socklen_t addrLen = sizeof(addr);
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        perror("socket");
        return -1;
    }
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK); /* 127.0.0.1 only */
    addr.sin_port = 0;
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(fd, 1) != 0 ||
        getsockname(fd, (struct sockaddr *)&addr, &addrLen) != 0) {
        perror("bind/listen");
        close(fd);
        return -1;
    }
    printf("listening 127.0.0.1:%u\n", (unsigned)ntohs(addr.sin_port));
    fflush(stdout);
    return fd;
}

static int ConnectSocket(uint16_t port)
{
    struct sockaddr_in addr;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        perror("socket");
        return -1;
    }
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        perror("connect");
        close(fd);
        return -1;
    }
    return fd;
}

static int32_t AddCa(HITLS_Config *config, const char *caFile)
{
    HITLS_CERT_X509 *ca = HITLS_CFG_ParseCert(config, (const uint8_t *)caFile, (uint32_t)strlen(caFile),
        TLS_PARSE_TYPE_FILE, TLS_PARSE_FORMAT_PEM);
    if (ca == NULL) {
        return -1;
    }
    int32_t ret = HITLS_CFG_AddCertToStore(config, ca, TLS_CERT_STORE_TYPE_DEFAULT, true);
    HITLS_CFG_FreeCert(config, ca);
    return ret;
}

static int Run(bool isServer, const char *groupArg, const char *sigArg, const char *file1, const char *file2)
{
    uint16_t groups[MAX_LIST];
    uint16_t sigs[MAX_LIST];
    int nGroups = ParseList(groupArg, GROUPS, sizeof(GROUPS) / sizeof(GROUPS[0]), groups);
    int nSigs = strcmp(sigArg, "default") == 0 ? 0 : ParseList(sigArg, SIGALGS, sizeof(SIGALGS) / sizeof(SIGALGS[0]), sigs);
    if (nGroups <= 0 || nSigs < 0) {
        return 2;
    }
    long port = 0;
    if (!isServer) {
        char *end = NULL;
        port = strtol(file2, &end, 10);
        if (end == file2 || *end != '\0' || port <= 0 || port > 65535) {
            fprintf(stderr, "hitls_peer: bad port %s\n", file2);
            return 2;
        }
    }

    int32_t ret = CRYPT_EAL_Init(CRYPT_EAL_INIT_ALL);
    if (ret != CRYPT_SUCCESS) {
        return Fail("CRYPT_EAL_Init", ret);
    }
    HITLS_CertMethodInit();
    HITLS_CryptMethodInit();

    HITLS_Config *config = HITLS_CFG_NewTLS13Config();
    if (config == NULL) {
        return Fail("HITLS_CFG_NewTLS13Config", -1);
    }
    int rc = 1;
    int listenFd = -1;
    int fd = -1;
    HITLS_Ctx *ctx = NULL;
    BSL_UIO *uio = NULL;
    uint8_t buf[16384];
    uint32_t len = 0;
    uint32_t written = 0;
    char host[] = "localhost";

    if ((ret = HITLS_CFG_SetGroups(config, groups, (uint32_t)nGroups)) != HITLS_SUCCESS) {
        Fail("HITLS_CFG_SetGroups", ret);
        goto out;
    }
    if (nSigs > 0 && (ret = HITLS_CFG_SetSignature(config, sigs, (uint16_t)nSigs)) != HITLS_SUCCESS) {
        Fail("HITLS_CFG_SetSignature", ret);
        goto out;
    }
    if (isServer) {
        if ((ret = HITLS_CFG_SetClientVerifySupport(config, false)) != HITLS_SUCCESS) {
            Fail("HITLS_CFG_SetClientVerifySupport", ret);
            goto out;
        }
        if ((ret = HITLS_CFG_LoadCertFile(config, file1, TLS_PARSE_FORMAT_PEM)) != HITLS_SUCCESS) {
            Fail("HITLS_CFG_LoadCertFile", ret);
            goto out;
        }
        if ((ret = HITLS_CFG_LoadKeyFile(config, file2, TLS_PARSE_FORMAT_PEM)) != HITLS_SUCCESS) {
            Fail("HITLS_CFG_LoadKeyFile", ret);
            goto out;
        }
        if ((ret = HITLS_CFG_CheckPrivateKey(config)) != HITLS_SUCCESS) {
            Fail("HITLS_CFG_CheckPrivateKey", ret);
            goto out;
        }
        listenFd = ListenSocket();
        if (listenFd < 0) {
            goto out;
        }
        fd = accept(listenFd, NULL, NULL);
        if (fd < 0) {
            perror("accept");
            goto out;
        }
    } else {
        if ((ret = AddCa(config, file1)) != HITLS_SUCCESS) {
            Fail("loading the CA certificate", ret);
            goto out;
        }
        if ((ret = HITLS_CFG_SetVerifyNoneSupport(config, false)) != HITLS_SUCCESS) {
            Fail("HITLS_CFG_SetVerifyNoneSupport", ret);
            goto out;
        }
        if ((ret = HITLS_CFG_SetHost(config, host)) != HITLS_SUCCESS) {
            Fail("HITLS_CFG_SetHost", ret);
            goto out;
        }
        fd = ConnectSocket((uint16_t)port);
        if (fd < 0) {
            goto out;
        }
    }
    SetTimeouts(fd);

    ctx = HITLS_New(config);
    uio = BSL_UIO_New(BSL_UIO_TcpMethod());
    if (ctx == NULL || uio == NULL) {
        Fail("HITLS_New / BSL_UIO_New", -1);
        goto out;
    }
    if ((ret = BSL_UIO_Ctrl(uio, BSL_UIO_SET_FD, sizeof(fd), &fd)) != BSL_SUCCESS) {
        Fail("BSL_UIO_SET_FD", ret);
        goto out;
    }
    BSL_UIO_SetInit(uio, true);
    if ((ret = HITLS_SetUio(ctx, uio)) != HITLS_SUCCESS) {
        Fail("HITLS_SetUio", ret);
        goto out;
    }

    do {
        ret = isServer ? HITLS_Accept(ctx) : HITLS_Connect(ctx);
        if (Retry(ret)) {
            usleep(1000);
        }
    } while (Retry(ret));
    if (ret != HITLS_SUCCESS) {
        Fail("handshake failed", ret);
        goto out;
    }
    Report(ctx, isServer);

    if (!isServer) {
        ret = HITLS_Write(ctx, (const uint8_t *)CLIENT_LINE, (uint32_t)strlen(CLIENT_LINE), &written);
        if (ret != HITLS_SUCCESS) {
            Fail("HITLS_Write", ret);
            goto out;
        }
    }
    if ((ret = ReadSome(ctx, buf, sizeof(buf), &len)) != HITLS_SUCCESS) {
        Fail("HITLS_Read", ret);
        goto out;
    }
    PrintReceived(buf, len);
    if (isServer) {
        ret = HITLS_Write(ctx, (const uint8_t *)SERVER_LINE, (uint32_t)strlen(SERVER_LINE), &written);
        if (ret != HITLS_SUCCESS) {
            Fail("HITLS_Write", ret);
            goto out;
        }
    }
    rc = 0;

out:
    if (ctx != NULL) {
        (void)HITLS_Close(ctx);
        HITLS_Free(ctx);
    }
    BSL_UIO_Free(uio);
    HITLS_CFG_FreeConfig(config);
    if (fd >= 0) {
        close(fd);
    }
    if (listenFd >= 0) {
        close(listenFd);
    }
    CRYPT_EAL_Cleanup(CRYPT_EAL_INIT_ALL);
    fflush(stdout);
    return rc;
}

int main(int argc, char *argv[])
{
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (argc == 6 && strcmp(argv[1], "server") == 0) {
        return Run(true, argv[2], argv[3], argv[4], argv[5]);
    }
    if (argc == 6 && strcmp(argv[1], "client") == 0) {
        return Run(false, argv[2], argv[3], argv[4], argv[5]);
    }
    fprintf(stderr, "usage: hitls_peer server <groups> <sigalgs> <chain.pem> <key.pem>\n"
                    "       hitls_peer client <groups> <sigalgs> <ca.pem> <port>\n");
    return 2;
}
