# ncprovider: libnewciphers as an OpenSSL 3 provider

libnewciphers does not contain a TLS stack. For C and Python, TLS comes from OpenSSL, and this
directory makes the library's algorithms available to OpenSSL 3 as a loadable **provider**
(`ncprovider.so`, `ncprovider.dll`): through the EVP API (`EVP_PKEY_*`, `openssl genpkey`,
`openssl req`, ...) and, for the hybrid key-exchange groups and ML-DSA and SLH-DSA
certificates, in TLS 1.3 (`SSL_CTX_set1_groups_list`, `openssl s_server -groups ...`, Python's `ssl` module)
and, with OpenSSL 4.1 and later, in DTLS 1.3.

It is a project of its own (own `CMakeLists.txt`). The library builds without OpenSSL and the
root build never enters this directory.

OpenSSL 3.5 and later have ML-KEM, ML-DSA, SLH-DSA and the hybrid TLS groups themselves: for
the final standards a stock OpenSSL 3.5 already does TLS with post-quantum key exchange, without
this provider. What the provider adds:

1. TLS key exchange and signatures running on **this library's implementation** (the one whose
   constant-time evidence is in `docs/CT_EVIDENCE.md`),
2. algorithms OpenSSL does not have: **HQC** and **X-Wing** as KEMs,
3. the post-quantum algorithms for **OpenSSL 3.0 - 3.4**, which lack them.

## What is exposed

All algorithms carry the property `provider=ncprovider`.

| Algorithm (OpenSSL name) | Operations | Standard / code point | Key files | Offered | Status |
|---|---|---|---|---|---|
| `ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024` | KEYMGMT, KEM | FIPS 203 | SPKI / PKCS#8 (RFC 9935), DER and PEM | overlap | final standard |
| `X25519MLKEM768` | KEYMGMT, KEM, **TLS 1.3 group**, DTLS 1.3 group (OpenSSL >= 4.1) | RFC 10024, group 0x11EC (4588) | none (ephemeral) | overlap | final standard |
| `SecP256r1MLKEM768` | KEYMGMT, KEM, **TLS 1.3 group**, DTLS 1.3 group (OpenSSL >= 4.1) | RFC 10024, group 0x11EB (4587) | none | overlap | final standard |
| `SecP384r1MLKEM1024` | KEYMGMT, KEM, **TLS 1.3 group**, DTLS 1.3 group (OpenSSL >= 4.1) | RFC 10024, group 0x11ED (4589) | none | overlap | final standard |
| `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` | KEYMGMT, SIGNATURE, **TLS 1.3 signature algorithm** (OpenSSL >= 3.2; DTLS 1.3 with OpenSSL >= 4.1), X.509 | FIPS 204; SignatureScheme mldsa44 0x0904, mldsa65 0x0905, mldsa87 0x0906 | SPKI / PKCS#8 (RFC 9881) | overlap | final standard |
| `SLH-DSA-SHA2-128s` ... `SLH-DSA-SHAKE-256f` (12 sets) | KEYMGMT, SIGNATURE, **TLS 1.3 signature algorithm** (OpenSSL >= 3.2; DTLS 1.3 with OpenSSL >= 4.1), X.509 | FIPS 205; SignatureScheme slhdsa_sha2_128s 0x0911 ... slhdsa_shake_256f 0x091C (draft-reddy-tls-slhdsa-02) | SPKI / PKCS#8 (RFC 9909) | overlap | final standard; the TLS code points are **PROVISIONAL** (Internet-Draft), see "SLH-DSA in TLS 1.3" |
| `HQC-1`, `HQC-3`, `HQC-5` | KEYMGMT, KEM | HQC submission v5.1.1 (selected by NIST, FIPS 207 not yet published) | none: no standard OID | always | **not a final standard**: encodings will change |
| `X-Wing` | KEYMGMT, KEM | draft-connolly-cfrg-xwing-kem-11 | none | always | **PROVISIONAL** (Internet-Draft) |

"Offered: overlap" is explained in the next section. The names and aliases of the algorithms
OpenSSL 3.5 has itself are exactly OpenSSL's (`ML-KEM-768:MLKEM768:id-alg-ml-kem-768:2.16.840.1.101.3.4.4.2`
and so on), so both implementations are the same algorithm for OpenSSL and the property query
decides which one runs.

Not exposed:

- The round-3 signature candidates (MAYO, UOV, QR-UOV, SNOVA, FAEST, MQOM, SDitH, SQIsign): they
  have no object identifiers and no TLS code points, and their parameter sets are still moving.
  They stay available through the C API of the library only.
- HashML-DSA / HashSLH-DSA (pre-hash variants). (External mu for ML-DSA is exposed: the
  signature parameter `mu`, see "Use".)
- X-Wing and HQC as TLS groups (no final code points).
- Symmetric algorithms, hashes, X25519 and ECDH on their own: OpenSSL's are used.

### The three TLS groups are not general KEMs

`X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` can also be called through
`EVP_PKEY_encapsulate` / `EVP_PKEY_decapsulate` (that is how libssl uses them, and OpenSSL's own
implementation offers the same). Their "shared secret" is the plain concatenation of the two
component secrets (64 or 80 bytes) and **must only be fed into the TLS 1.3 key schedule or
another KDF**, never used as a key (see `include/nc_hybrid.h`). For a general-purpose hybrid KEM
use `X-Wing`.

### DTLS 1.3

OpenSSL 4.1 has DTLS 1.3 (RFC 9147) and offers its own hybrid groups and ML-DSA there
(OpenSSL commit 406f94b26c, 2026-08-25; `providers/common/capabilities.c` of 4.1.1 gives
X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 and ML-DSA the minimum DTLS version
`DTLS1_3_VERSION` and no maximum). Since 2026-12-20 ncprovider declares the same for its
three groups (TLS-GROUP capability) and for ML-DSA (the optional DTLS entries of the
TLS-SIGALG capability).

- **It depends on the OpenSSL the module is built for.** The declaration is made where
  `<openssl/prov_ssl.h>` defines `DTLS1_3_VERSION`, that is OpenSSL 4.1 and later. A module
  built for OpenSSL 3.0 to 4.0 declares "not usable in DTLS" as before: those versions have
  no DTLS 1.3, and neither a KEM group nor ML-DSA exists in DTLS 1.2.
- **What the declaration changes**, observed with OpenSSL 4.1.1: libssl keeps the TLS-GROUP
  entries of all loaded providers and takes the protocol versions of a group from the entry
  of the provider that was **loaded first**; which implementation runs is decided by the
  property query. Where the default provider is loaded before ncprovider (as in the examples
  of this page), DTLS 1.3 handshakes with `?provider=ncprovider` ran the key exchange on
  ncprovider already before this change, because the group's versions came from OpenSSL's
  entry. Where ncprovider is loaded first, the same handshakes failed before the change and
  work now.
- **For ML-DSA the declaration made no observable difference** with 4.1.1: its libssl treats
  every signature algorithm that comes from a provider as usable in DTLS 1.3
  (`ssl_setup_sigalgs()` in `ssl/t1_lib.c`), so handshakes with ML-DSA certificates on
  ncprovider worked in DTLS 1.3 before and after, in both load orders. The provider states
  the range nevertheless, as OpenSSL's own entries do.
- **Datagram sizes.** A key share is 1216 (X25519MLKEM768), 1249 (SecP256r1MLKEM768) or
  1665 bytes (SecP384r1MLKEM1024) in the ClientHello and 1120, 1153 or 1665 bytes in the
  ServerHello; an ML-DSA certificate with its signature and the handshake signature add 8 to
  14 kilobytes. A ClientHello with one such key share comes close to or exceeds one Ethernet
  datagram, and every server flight exceeds it. libssl fragments the handshake messages
  (RFC 9147 Sec. 5.5) to the MTU it is given; the provider has no part in this. What the
  `tls` test saw with 4.1.1 over an in-memory datagram pair, ncprovider on both sides, per
  connection (handshake, acknowledgements and one application record in each direction):

  | Key exchange, certificate | MTU 1472 | MTU 1280 | MTU 576 | MTU 256 |
  |---|---|---|---|---|
  | X25519MLKEM768, ECDSA P-256 | 3 datagrams to the server, 6 to the client (1505 + 2405 bytes) | 4 + 6 | 5 + 8 | 8 + 14 |
  | SecP256r1MLKEM768, ECDSA P-256 | 3 + 6 (1538 + 2437 bytes) | 4 + 6 | 5 + 8 | 9 + 14 |
  | SecP384r1MLKEM1024, ECDSA P-256 | 4 + 6 (1979 + 2942 bytes) | 4 + 6 | 6 + 9 | 10 + 16 |
  | X25519MLKEM768, ML-DSA-44 | 3 + 10 (1490 + 8469 bytes) | | | |
  | X25519MLKEM768, ML-DSA-65 | 3 + 12 (1490 + 10955 bytes) | | | |
  | X25519MLKEM768, ML-DSA-87 | 3 + 14 (1490 + 14265 bytes) | | 5 + 29 (1540 + 14791 bytes) | |

  No datagram was larger than the MTU set. With a HelloRetryRequest (client's first share
  for X25519) one more datagram went in each direction. An in-memory datagram pair has no
  path MTU: left alone, libssl fell back to 256-byte datagrams, so the test sets the MTU
  itself. Consequences for a deployment: a handshake is several datagrams in each direction,
  so the loss of one costs a retransmission timeout, and a server answers a ClientHello of
  about 1.5 kilobytes with 2.4 to 14 kilobytes, which is why DTLS servers on open networks
  use the cookie exchange. **Not tested:** packet loss, reordering and retransmission, the
  cookie exchange (`SSL_OP_COOKIE_EXCHANGE`, `DTLSv1_listen`, `SSL_new_listener`), a real
  network path with a smaller MTU than the interface, SCTP.

### SLH-DSA in TLS 1.3: provisional code points

Since 2026-12-20 the twelve SLH-DSA parameter sets are TLS 1.3 signature algorithms of this
provider (TLS-SIGALG capability, registered the same way as ML-DSA; OpenSSL 3.2 and later).
A server can authenticate with an SLH-DSA certificate and a client can verify it.

| SignatureScheme | Code point | Algorithm | Signature size |
|---|---|---|---|
| `slhdsa_sha2_128s` | 0x0911 | `SLH-DSA-SHA2-128s` | 7856 bytes |
| `slhdsa_sha2_128f` | 0x0912 | `SLH-DSA-SHA2-128f` | 17088 |
| `slhdsa_sha2_192s` | 0x0913 | `SLH-DSA-SHA2-192s` | 16224 |
| `slhdsa_sha2_192f` | 0x0914 | `SLH-DSA-SHA2-192f` | 35664 |
| `slhdsa_sha2_256s` | 0x0915 | `SLH-DSA-SHA2-256s` | 29792 |
| `slhdsa_sha2_256f` | 0x0916 | `SLH-DSA-SHA2-256f` | 49856 |
| `slhdsa_shake_128s` | 0x0917 | `SLH-DSA-SHAKE-128s` | 7856 |
| `slhdsa_shake_128f` | 0x0918 | `SLH-DSA-SHAKE-128f` | 17088 |
| `slhdsa_shake_192s` | 0x0919 | `SLH-DSA-SHAKE-192s` | 16224 |
| `slhdsa_shake_192f` | 0x091A | `SLH-DSA-SHAKE-192f` | 35664 |
| `slhdsa_shake_256s` | 0x091B | `SLH-DSA-SHAKE-256s` | 29792 |
| `slhdsa_shake_256f` | 0x091C | `SLH-DSA-SHAKE-256f` | 49856 |

**The code points come from an Internet-Draft and can change.** Where they are from, all read
on 2026-12-20 and all in agreement:

- **draft-reddy-tls-slhdsa-02**, "Use of SLH-DSA in TLS 1.3" (T. Reddy, T. Hollebeek, J. Gray,
  S. Fluhrer), dated 18 November 2025: the `SignatureScheme` enum of Section 3 and the table
  of Section 6. It is an individual Internet-Draft, not adopted by a working group; it
  **expired on 22 May 2026** and the IETF datatracker showed no later revision.
- The IANA registry "TLS SignatureScheme" lists the twelve values with these names,
  Recommended "N", reference draft-reddy-tls-slhdsa-01.
- OpenSSL 4.1.1: `include/internal/tlssigalgs.h` (`TLSEXT_SIGALG_slhdsa_*`) and
  `providers/common/capabilities.c`, added by OpenSSL commit 4a08aa1346 (2026-06-23).
  OpenSSL 3.5 to 4.0 have SLH-DSA but not as a TLS signature algorithm.

What the draft requires and how it is met: the pure variant of SLH-DSA with an empty context
string over the CertificateVerify content of RFC 8446 Sec. 4.4.3 (libssl passes that content
to the provider's one-shot signature without a context string; hedged signing, which the
draft allows); the schemes must not be used in TLS 1.2 (declared as TLS 1.3 only; in DTLS,
DTLS 1.3 with OpenSSL 4.1 and later); the certificate carries the matching `id-slh-dsa-*`
object identifier (RFC 9909, the provider's encoders and decoders).

If a later revision or an RFC changes names or values, a module with the old values does not
interoperate with peers that use the new ones (the handshake fails: no common signature
algorithm). The values are constants in `src/ncprov.c`. Do not rely on them for a deployment
that has to keep working without updating both sides.

Use (`$P` and `NCPROVIDER_OVERLAP` as in "Use" below):

```sh
openssl genpkey $P -propquery '?provider=ncprovider' -algorithm SLH-DSA-SHA2-128f -out slh.key
openssl req -x509 -new $P -propquery '?provider=ncprovider' -key slh.key -subj /CN=localhost -days 30 -out slh.crt
openssl s_server $P -propquery '?provider=ncprovider' -tls1_3 -groups SecP384r1MLKEM1024:X25519MLKEM768 -cert slh.crt -key slh.key -accept 4433
openssl s_client $P -propquery '?provider=ncprovider' -tls1_3 -groups SecP384r1MLKEM1024:X25519MLKEM768 -sigalgs slhdsa_sha2_128f -CAfile slh.crt -connect localhost:4433
```

- **A context that uses the provider offers the twelve schemes without being asked.** This
  changes the ClientHello of every such client: its `signature_algorithms` extension carries
  twelve more values (24 bytes), and a peer can see from them that the client has SLH-DSA.
  It is the behaviour of stock OpenSSL 4.1 for its own SLH-DSA schemes and is kept on
  purpose (decision of 2026-12-20); there is no switch for it in the provider. libssl
  appends the signature algorithms of providers to its default list: observed in the
  ClientHello of a default client context with `?provider=ncprovider` (32 schemes with OpenSSL
  3.2.6 and 3.5.9, 33 with 4.1.1, the SLH-DSA ones among them). A server with only an SLH-DSA
  certificate therefore works with such a client without any option. Stock OpenSSL 4.1.1
  does the same with its own SLH-DSA schemes (`s_client` without `-sigalgs` accepted an
  SLH-DSA certificate of an ncprovider server). To restrict a side to one scheme use
  `SSL_CTX_set1_sigalgs_list()` / `-sigalgs`.
- **The name in a signature algorithm list depends on the OpenSSL version.** Observed:
  3.5.9 and 4.1.1 accept the SignatureScheme name (`slhdsa_sha2_128f`) and the algorithm
  name (`SLH-DSA-SHA2-128f`); 3.2.6 and 3.4.8 accept the algorithm name only, and report the
  peer signature type by that name.
- **DTLS 1.3** (OpenSSL 4.1 and later): the schemes are declared for DTLS 1.3 like ML-DSA.
  Seen in the `tls` test with 4.1.1 and an MTU of 1472 bytes: 17 datagrams (18 kilobytes)
  from the server with SLH-DSA-SHA2-128s, 75 datagrams (104 kilobytes) with
  SLH-DSA-SHAKE-256f; with an MTU of 576 bytes 191 datagrams for the latter. The caveats of
  "DTLS 1.3" above apply all the more: nothing was tested with packet loss.
- **Sizes and speed.** A certificate and the handshake signature each carry one signature
  of the size above: 16 to 100 kilobytes per handshake in addition to the key exchange.
  libssl's default limit for a certificate chain is 100 kilobytes
  (`SSL_CTX_set_max_cert_list`); a self-signed certificate of the largest set (about 50
  kilobytes) is below it. Chains were not tested. The "s" sets sign slowly (the FIPS 205
  trade-off: small signature, slow signing); a server signs once per handshake.
- Client certificates (mutual TLS) with SLH-DSA were not tested.

## Which implementation runs: `overlap` and the property query

Two things decide whether OpenSSL's own code or this library runs an algorithm that both have.

**1. `overlap`: what the provider offers.** HQC and X-Wing are always offered. The algorithms
that OpenSSL >= 3.5 has itself (ML-KEM, ML-DSA, SLH-DSA, the three TLS groups, with their
encoders, decoders and TLS capabilities) are offered

- always, when the libcrypto that loads the provider is older than 3.5 (nothing overlaps),
- with OpenSSL >= 3.5 **only on request**:
  - `overlap = on` in the provider's section of `openssl.cnf`, or
  - the same as a parameter of `OSSL_PROVIDER_load_ex()`, or
  - if neither is given, the environment variable `NCPROVIDER_OVERLAP=on` (meant for
    `openssl ... -provider ncprovider` on the command line).

`overlap = off` hides them on every version; `auto` is the default described above; any other
value makes the provider refuse to load. The provider parameter `nc-overlap` (int) reports the
state.

The reason for the switch: without a property query OpenSSL does not define which of two
implementations of the same algorithm a fetch returns or which decoder reads a key from a file
or a certificate. Observed with 3.5.9: an unqualified fetch (KEM, key management, signature)
returned the implementation of the provider that was loaded first, while keys read from PEM
files went to this provider's decoders in either load order. With the switch off, loading the
provider for HQC or X-Wing cannot change anything else.

**2. The property query: which of the offered implementations is used.**

| Property query | Meaning |
|---|---|
| `?provider=ncprovider` | prefer this provider where it has the algorithm, OpenSSL's own for everything else. **Use this one.** |
| `provider=ncprovider` | this provider or failure. Only for a single fetch of an algorithm it has (`EVP_PKEY_CTX_new_from_name(ctx, "ML-KEM-768", "provider=ncprovider")`); as a default it breaks everything else (digests, ciphers, file loading). |
| `provider=default` | OpenSSL's own implementation, even with `overlap = on`. |
| (none) | with `overlap = on` and OpenSSL >= 3.5: not defined by OpenSSL. Do not rely on it. |

Where to put it: `default_properties` in `openssl.cnf` (whole process),
`EVP_set_default_properties(libctx, ...)` (one library context), the `propq` argument of
`SSL_CTX_new_ex()` (one TLS context: libssl uses it for the key exchange, the signature
algorithms and the certificates it parses), or the `propq` argument of individual EVP calls.

**How to check** which implementation ran: the provider counts its successful operations.
`OSSL_PROVIDER_get_params()` with the int parameters `nc-keygen-count`, `nc-encaps-count`,
`nc-decaps-count`, `nc-sign-count`, `nc-verify-count` (per provider instance; they wrap around).
A TLS client that used this provider for the key exchange shows one more key generation and one
more decapsulation per handshake, a server one more encapsulation. The tests use exactly this.

## Build

Requirements: CMake >= 3.16, a C11 compiler, OpenSSL >= 3.0 with its development headers.

```sh
cd integrations/openssl-provider
cmake -S . -B build -G Ninja                 # builds the needed parts of libnewciphers from ../..
cmake --build build
ctest --test-dir build --output-on-failure   # see "Tests"
```

- Another OpenSSL than the system one: `-DOPENSSL_ROOT_DIR=/opt/openssl-3.4`.
- Against an installed libnewciphers instead of the source tree:
  `-DNCPROV_USE_INSTALLED_NEWCIPHERS=ON` (`find_package(newciphers)` with the components
  mlkem, mldsa, slhdsa, hqc, hybrid, keys; add `-DCMAKE_PREFIX_PATH=<prefix>`).
  This mode was configured in the design but **not tested** (see "What was not tested").
- `-DNCPROV_BUILD_TESTS=OFF` builds the module only.

The module links libnewciphers statically and exports one symbol, `OSSL_provider_init`. It links
libcrypto dynamically and **must be loaded by the libcrypto (same major.minor version) it was
built for**. A module built for one OpenSSL must not be loaded into a process that uses
another one (for example a Python whose `ssl` module brings its own OpenSSL).

## Install and configure

```sh
cmake --install build      # copies ncprovider.so into OpenSSL's module directory
openssl version -m         # shows that directory (MODULESDIR)
```

Without installing: `-provider-path <dir>` on the `openssl` command line, the environment
variable `OPENSSL_MODULES=<dir>`, `OSSL_PROVIDER_set_default_search_path()`, or an absolute
`module = ...` path in the configuration file.

`openssl.cnf` snippet (the file named by `OPENSSL_CONF`, or the system file). The default
provider must be activated explicitly once any provider section exists:

```ini
openssl_conf = openssl_init

[openssl_init]
providers = provider_sect
alg_section = evp_properties

[provider_sect]
default = default_sect
ncprovider = ncprovider_sect

[default_sect]
activate = 1

[ncprovider_sect]
activate = 1
# module = /absolute/path/ncprovider.so     # if it is not in the module directory
overlap = on            # also offer ML-KEM / ML-DSA / SLH-DSA / the TLS groups on OpenSSL >= 3.5

[evp_properties]
default_properties = ?provider=ncprovider   # and prefer them over OpenSSL's own
```

To use the provider only for HQC and X-Wing, leave out `overlap` and `[evp_properties]`.

## Use

Command line (no configuration file; `NCPROVIDER_OVERLAP` is only needed with OpenSSL >= 3.5):

```sh
P="-provider-path build -provider default -provider ncprovider"
openssl list -providers $P
export NCPROVIDER_OVERLAP=on
openssl genpkey $P -propquery '?provider=ncprovider' -algorithm ML-DSA-87 -out key.pem
openssl req -x509 -new $P -propquery '?provider=ncprovider' -key key.pem -subj /CN=localhost -days 30 -out cert.pem
openssl s_server $P -propquery '?provider=ncprovider' -tls1_3 -groups SecP384r1MLKEM1024:X25519MLKEM768 -cert cert.pem -key key.pem -accept 4433
openssl s_client $P -propquery '?provider=ncprovider' -tls1_3 -groups SecP384r1MLKEM1024:X25519MLKEM768 -CAfile cert.pem -connect localhost:4433
```

With the configuration file above none of the `-provider` / `-propquery` options are needed.

The examples use the strongest choices: the group list holds hybrid groups only, the strongest
first (`SecP384r1MLKEM1024`, then `X25519MLKEM768`), and the certificate key is `ML-DSA-87`.
Such a list **fails closed**: against a peer that has no RFC 10024 hybrid group the handshake
ends with `handshake_failure` instead of falling back to a classical key exchange. Between
the two commands above `s_client` reports `Negotiated TLS1.3 group: SecP384r1MLKEM1024` and
`Peer signature type: mldsa87`; if one side has only `X25519MLKEM768`, that group is used.
(ML-DSA certificates in a TLS handshake need OpenSSL >= 3.2, see "What is exposed"; the
command-line examples of this section were run with OpenSSL 3.5.9 only.)

**Interoperability variant, weaker:** only where peers without a hybrid group must be reached,
append a classical group as the last entry. A connection to such a peer then has no
post-quantum protection of the key exchange:

```sh
# classical fallback (X25519 comes from OpenSSL's default provider): NOT the recommended setting
openssl s_client $P -propquery '?provider=ncprovider' -tls1_3 -groups SecP384r1MLKEM1024:X25519MLKEM768:X25519 -CAfile cert.pem -connect localhost:4433
```

C, TLS with this library's hybrid groups, SecP384r1MLKEM1024 preferred:

```c
OSSL_LIB_CTX *libctx = OSSL_LIB_CTX_new();
OSSL_PARAM on[] = { OSSL_PARAM_construct_utf8_string("overlap", "on", 0), OSSL_PARAM_construct_end() };
OSSL_PROVIDER_load(libctx, "default");
OSSL_PROVIDER_load_ex(libctx, "ncprovider", on);          /* OpenSSL >= 3.2; before: OSSL_PROVIDER_load */
SSL_CTX *ctx = SSL_CTX_new_ex(libctx, "?provider=ncprovider", TLS_client_method());
SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
SSL_CTX_set1_groups_list(ctx, "SecP384r1MLKEM1024:X25519MLKEM768");   /* hybrids only: fails closed */
/* Interoperability variant, weaker (classical fallback for peers without a hybrid group):
 * SSL_CTX_set1_groups_list(ctx, "SecP384r1MLKEM1024:X25519MLKEM768:X25519"); */
```

C, a KEM that OpenSSL does not have:

```c
EVP_PKEY_CTX *g = EVP_PKEY_CTX_new_from_name(libctx, "HQC-3", NULL);
EVP_PKEY_keygen_init(g); EVP_PKEY_keygen(g, &pkey);
EVP_PKEY_CTX *e = EVP_PKEY_CTX_new_from_pkey(libctx, pkey, NULL);
EVP_PKEY_encapsulate_init(e, NULL);
EVP_PKEY_encapsulate(e, ct, &ctlen, ss, &sslen);          /* NULL buffers first to get the sizes */
```

Parameters:

| Where | Parameter | |
|---|---|---|
| key (get, import, export) | `pub`, `priv` | raw public key; raw private key in the library's format (expanded key for ML-KEM / ML-DSA) |
| key (get, import, export, keygen) | `seed` | ML-KEM (64 bytes, d\|\|z) and ML-DSA (32 bytes, xi) only; a key generated here always has it |
| key (get, set) | `encoded-pub-key` | KEMs: the public key / TLS key share; setting it validates the peer's share. It can be set on an empty key only (see "Keys are immutable") |
| key (get) | `bits`, `security-bits`, `max-size`, `mandatory-digest` (`""` for signature keys) | |
| key (get) | `security-category` (int) | the NIST post-quantum security category, 1 to 5; only in a module built for OpenSSL >= 3.6 (see "Security category") |
| key (get), ML-KEM only | `ri-type` (int), `kemri-kdf-alg` (DER) | CMS: the key is used through a KEMRecipientInfo (`CMS_RECIPINFO_KEM`, RFC 9629), by default with HKDF-SHA256; the values of OpenSSL's own ML-KEM. Only in a module built for OpenSSL >= 3.6 with CMS (see "CMS") |
| signature context | `context-string` (0..255 bytes), `deterministic` (int) | FIPS 204 / FIPS 205 context string; deterministic variant instead of the hedged default |
| signature context, ML-DSA only | `mu` (int) | external mu, with the semantics of OpenSSL 3.5 and later (`EVP_SIGNATURE-ML-DSA(7)`), offered with every OpenSSL version: nonzero makes sign and verify take the 64-byte mu of FIPS 204 Algorithm 7 line 6 instead of the message; any other length is refused, the context string is ignored, update/final is refused. Every init starts with 0 |
| signature context (get) | `algorithm-id` | DER AlgorithmIdentifier for X.509 |

Signatures are the pure variants over the whole message: `EVP_DigestSignInit_ex(ctx, NULL, NULL,
...)` with **no digest name** (a digest name is refused), then `EVP_DigestSign` (one shot) or
update/final. Update/final buffers the message in memory (limit 1 GiB), because these schemes
cannot be driven by a running digest through this interface. `EVP_PKEY_sign_message_init()` /
`EVP_PKEY_verify_message_init()` followed by `EVP_PKEY_sign()` / `EVP_PKEY_verify()` (OpenSSL
>= 3.4; the only way OpenSSL's own ML-DSA and SLH-DSA offer) work as well, and so do
`EVP_PKEY_sign_init()` / `EVP_PKEY_verify_init()` (they take the message, not a digest).

External mu (ML-DSA): the signer computes mu = SHAKE256(SHAKE256(pk, 64) || 0x00 || len(ctx) ||
ctx || M, 64) elsewhere (for example in an HSM front end) and signs it with `mu` = 1, exactly as
OpenSSL documents it:

```c
int one = 1;
OSSL_PARAM p[] = { OSSL_PARAM_int("mu", &one), OSSL_PARAM_END };
EVP_PKEY_CTX *s = EVP_PKEY_CTX_new_from_pkey(libctx, key, "?provider=ncprovider");
EVP_SIGNATURE *alg = EVP_SIGNATURE_fetch(libctx, "ML-DSA-65", "?provider=ncprovider");
EVP_PKEY_sign_message_init(s, alg, p);
EVP_PKEY_sign(s, sig, &siglen, mu, 64);          /* an ordinary ML-DSA signature of M */
```

The result verifies as a signature of M with the context string, by this provider and by
OpenSSL's own ML-DSA; with `deterministic` = 1 it is byte for byte the signature of M. SLH-DSA
has no mu: the parameter is not offered and, set anyway, ignored (as by OpenSSL's SLH-DSA).

### CMS

With OpenSSL 3.6 and later, CMS encrypts for a certificate with an ML-KEM public key through a
KEMRecipientInfo (RFC 9629), `CMS_encrypt_ex()` and `CMS_decrypt()`. With an ML-KEM key of
this provider the encapsulation or decapsulation runs here; the key reports the RecipientInfo type and the default KDF
(HKDF-SHA256) through `ri-type` and `kemri-kdf-alg`, as OpenSSL's own ML-KEM does. The `evp`
test encrypts and decrypts all three parameter sets in both directions against OpenSSL's ML-KEM
(same key pair from the seed) with OpenSSL 3.6.5, 4.0.4 and 4.1.1. HQC, X-Wing and the TLS
groups have no CMS specification and do not report the parameters. The `openssl cms` command
itself was not run.

Key files: private keys are written as unencrypted PKCS#8 in the **seed form** when the seed is
known (the form RFC 9935 / RFC 9881 recommend), otherwise as the expanded key; all three forms
(seed, expandedKey, both) are read, and for "both" the expanded key must be the expansion of the
seed.

Encrypted key files: the provider's encoder does not encrypt. A direct request for an encrypted
private key (`openssl genpkey -aes256 ...`, `PEM_write_bio_PrivateKey` with a cipher) is
**refused with an error**; it never results in a clear-text file. The working way is OpenSSL's
PKCS#8 tool around the provider's encoder, `openssl pkcs8 -topk8 -in key.pem -out key.enc.pem`
(PBES2), and reading such a file works like any other key file: OpenSSL decrypts, this
provider decodes (tested with 3.0.22, 3.2.6, 3.4.8 and 3.5.9).

`openssl pkey -text` of a key of this provider prints the public key only, never private key
bytes.

### Security category

OpenSSL 3.6 introduced the key parameter `security-category`
(`OSSL_PKEY_PARAM_SECURITY_CATEGORY`, read with `EVP_PKEY_get_security_category()`): the NIST
post-quantum security category of the algorithm, 0 to 5. Since 2026-12-20 every key of this
provider reports it, in a module built with headers that define the parameter (OpenSSL 3.6
and later). Built for 3.0 to 3.5 the parameter does not exist and is not offered.

| Algorithm | Category | Source |
|---|---|---|
| `ML-KEM-512` / `-768` / `-1024` | 1 / 3 / 5 | FIPS 203, Section 8 |
| `ML-DSA-44` / `-65` / `-87` | 2 / 3 / 5 | FIPS 204, Section 4, Table 1 ("Claimed security strength") |
| `SLH-DSA-*-128s`, `-128f` / `-192s`, `-192f` / `-256s`, `-256f` | 1 / 3 / 5 | FIPS 205, Section 11, Table 2 |
| `HQC-1` / `HQC-3` / `HQC-5` | 1 / 3 / 5 | HQC specification, version 5.1 (2026/11/09, `hqc_specifications_v5.1.pdf` on pqc-hqc.org, the version the library implements), Section 4.1, Table 8 "Parameter sets for HQC", column "Security": NIST-1 / NIST-3 / NIST-5. Not a final standard |
| `X-Wing` | 1 | draft-connolly-cfrg-xwing-kem-11, Section 1.2: "We aim for "128 bits" security (NIST PQC level 1)" |
| `X25519MLKEM768`, `SecP256r1MLKEM768` | 3 | no category in RFC 10024; OpenSSL's convention, see below |
| `SecP384r1MLKEM1024` | 5 | the same |

**X-Wing reports 1 and X25519MLKEM768 reports 3, although both combine X25519 with
ML-KEM-768.** This is not an oversight. Where the governing document claims a category, the
provider reports that claim (the X-Wing draft: level 1) and not a higher value derived from a
component. RFC 10024 states no category for the TLS groups, so there OpenSSL's convention of
reporting the ML-KEM part is followed, which keeps the value equal to that of OpenSSL's own
X25519MLKEM768 key.

Conventions taken from OpenSSL (read in the sources of 4.1.1,
`providers/implementations/keymgmt/`): its own hybrid groups report the category of their
ML-KEM part (`mlx_kmgmt.c`), which is followed for the three TLS groups; its key types that
are not post-quantum (RSA, EC, X25519, DH, DSA) report 0, and this provider has no such key
type; a key whose provider does not offer the parameter gives -1 from
`EVP_PKEY_get_security_category()` (ncprovider keys did so with OpenSSL 3.6 and later before
this change, by reading; this was not run). The `evp` test compares the values with OpenSSL's own keys for ML-KEM, ML-DSA, SLH-DSA
and the three TLS groups (21 algorithms) on 3.6.5, 4.0.4 and 4.1.1; for HQC and X-Wing
OpenSSL has nothing to compare with.

The category is a property of the algorithm, not a measurement, and it is not the same scale
as `security-bits` (which stays as it was: 128 / 192 / 256).

### Keys are immutable

A key object is written once. As soon as it holds a public or a private key, no call replaces,
frees or adds key material in it:

- A call that brings **another value** fails (`EVP_PKEY_set1_encoded_public_key` with another
  key share, and the key management's import, set-parameters and generate functions on a
  filled key). The error is `PROV_R_KEY_IMMUTABLE_ONCE_SET` where the OpenSSL headers the
  module was built with have that code (OpenSSL 4.1), otherwise
  `PROV_R_OPERATION_NOT_SUPPORTED_FOR_THIS_KEYTYPE`; in both cases with the text
  "ncprovider: keys are immutable once key material has been set".
- A call that brings **exactly what the key already holds** succeeds. The value is compared
  in place; nothing is written, freed or allocated.
- Nothing is added either: a public key does not get a private key afterwards, a private key
  without a public key (HQC and the three TLS groups imported from the raw private key alone)
  does not get one, and a key imported in its expanded form does not get a seed.

The reason: operation contexts and other threads hold references to the same key object and
read it without a lock. Up to and including the state of 2026-12-19 a second
`EVP_PKEY_set1_encoded_public_key()` on a public key replaced and freed the buffer, and an
import into a key pair cleared it; another thread that was using the key at that moment read
freed memory, and without threads an existing context silently continued with the new key.
OpenSSL closed the same gap for its own post-quantum keys in the commits 2fabd5d274
(2026-06-25) and 6c59c6c0e7 (2026-11-16); it refuses every import into a filled key, this
provider additionally accepts the identical value. libssl is not affected by the change: it
creates a new key object for every key share it receives.

An **empty** key that is still being filled must not be shared between threads; the check and
the first write are not one atomic step. The EVP layer and libssl do not share such keys.

## Python

Python's `ssl` module uses the OpenSSL it was built with (`ssl.OPENSSL_VERSION`). Findings on
the machines used here (Windows: CPython 3.14.10, MSVC build, with its own `libcrypto-3.dll`
in `DLLs\`; WSL / Photon OS 5: CPython 3.14.10 on the system OpenSSL; both report OpenSSL
3.5.9):

- With OpenSSL >= 3.5 **stock Python does post-quantum hybrid key exchange without any
  provider**. Observed on WSL: a default `ssl.SSLContext(PROTOCOL_TLS_CLIENT)` connecting to a
  stock `openssl s_server` makes the server report `Peer Temp Key: X25519MLKEM768`; and the
  test below forces that group on both sides through the configuration file.
- Python 3.14 has **no API to choose a group**: `SSLContext.set_groups()` does not exist and
  `SSLContext.set_ecdh_curve("X25519MLKEM768")` raises `ValueError: unknown elliptic curve name`.
  It also cannot report the negotiated group (`SSLSocket.group()` does not exist).
- What works on every Python: the OpenSSL configuration file. OpenSSL applies
  `[system_default_sect]` to every `SSL_CTX`, including Python's, and loads the providers named
  there. Set `OPENSSL_CONF` before the interpreter starts (the file is read once per process):

  ```ini
  # in addition to the provider sections shown above
  [openssl_init]
  ssl_conf = ssl_sect
  [ssl_sect]
  system_default = system_default_sect
  [system_default_sect]
  # hybrid groups only, strongest first: no connection to peers without a hybrid group
  Groups = SecP384r1MLKEM1024:X25519MLKEM768
  # Interoperability variant, weaker (classical fallback as the last entry):
  # Groups = SecP384r1MLKEM1024:X25519MLKEM768:X25519
  ```

  (The Python test described below ran with X25519MLKEM768 as the only group. The list
  shown here was tried separately with OpenSSL 3.5.9: `openssl s_server` / `s_client` and a
  default Python 3.14 `SSLContext` client, each configured only through such a file,
  negotiate SecP384r1MLKEM1024.)

- The provider works in Python **when Python uses the same OpenSSL the module was built for**
  (a distribution Python and the distribution's OpenSSL). Tested on WSL: server and client
  negotiate X25519MLKEM768 with this provider on either side against stock OpenSSL on the
  other, and on both sides; the provider's counters, read with `ctypes` from the libcrypto of
  the `ssl` module, show one encapsulation on the server and one key generation plus one
  decapsulation on the client.
- **Not done:** the Windows build of Python carries its own `libcrypto-3.dll`. A module
  built against another OpenSSL build (MSYS2 / Git for Windows) would pull a second libcrypto
  into the process. Loading the provider into that Python needs a module built against the
  very OpenSSL build Python ships (headers and import library of that build); this was not
  done. On Windows only the stock part of the test was run (it passes).

`tests/test_python_tls.py` demonstrates all of this with the standard library only.

## Tests

`ctest --test-dir build` runs four tests. Parts that need a newer OpenSSL are skipped with a
line starting with `SKIP:` that says what was skipped and why.

| Test | Content |
|---|---|
| `evp` (`tests/test_evp.c`) | provider parameters and the `overlap` switch; for all 10 KEMs: generate, encapsulate, decapsulate, raw import / export, seed import, wrong lengths, small buffers, modified ciphertext; key shares through `encoded-pub-key` incl. invalid ML-KEM keys and points; ML-KEM against OpenSSL's ML-KEM in both directions (raw keys, seeds, PKCS#8, SPKI); the three TLS groups against OpenSSL's at the EVP level in both role assignments; for 15 signature parameter sets: sign, verify, tampering, context string, deterministic and hedged, update/final, PEM round trips, and against OpenSSL's ML-DSA / SLH-DSA in both directions; ML-DSA external mu (mu computed with OpenSSL's SHAKE256, ordinary verification, deterministic signature equal to that of the message, wrong lengths, message init, update refused; against OpenSSL's ML-DSA in both directions with byte-identical deterministic signatures, OpenSSL >= 3.5); CMS EnvelopedData with KEMRecipientInfo for the three ML-KEM sets in both directions against OpenSSL's ML-KEM (OpenSSL >= 3.6); 8 threads on shared keys; immutability of filled keys: a second key share on all 10 KEMs through EVP, the key management's import and generate functions called directly for all 25 algorithms (another value refused, the identical value accepted, nothing added), and 6 threads using a key while a seventh keeps trying to set it; the security category of every algorithm against the value of its standard and, for the 21 algorithms OpenSSL has itself, against OpenSSL's own key (OpenSSL >= 3.6). About 2 minutes (the SLH-DSA "s" sets); `test_evp <dir> quick` shortens it. |
| `tls` (`tests/test_tls.c`) | TLS 1.3 handshakes in one process over memory BIOs between a library context with only OpenSSL's default provider and one that prefers ncprovider: the three RFC 10024 groups with an ECDSA P-256 certificate, in both role assignments and ncprovider on both sides, with HelloRetryRequest; application data in both directions; the negotiated group; the provider's counters; tampered key shares with the resulting alerts; OpenSSL's pure MLKEM groups on this provider's ML-KEM; ML-DSA-44/65/87 certificates in both role assignments. A third library context loads ncprovider before the default provider (the order decides whose TLS-GROUP entry libssl uses). With OpenSSL >= 4.1: the same groups and ML-DSA certificates in DTLS 1.3 over in-memory datagram pairs, in both role assignments, both load orders, with HelloRetryRequest and with MTUs of 1472, 1280, 576 and 256 bytes; the datagrams of every connection are counted and checked against the MTU. SLH-DSA certificates (OpenSSL >= 3.2): all twelve sets with both sides restricted to the one scheme, where the test reads the ClientHello and checks that it offers exactly the code point of the table above; one handshake with the default lists; against OpenSSL's own SLH-DSA schemes in both role assignments (OpenSSL >= 4.1); in DTLS 1.3 the smallest and the largest signature. |
| `cli` (`tests/test_cli.sh`) | the `openssl` command: loading with `-provider` and through a configuration file, the `overlap` switch through the environment, `genpkey`, `pkey`, `req -x509`, `verify`, `pkeyutl`, and `s_server` / `s_client` connections where one side uses ncprovider and the other the stock configuration, for the three groups and with ML-DSA certificates; with OpenSSL >= 4.1 the same over DTLS 1.3 (UDP on the loopback interface), once with `-mtu 576` and three times with ncprovider loaded before the default provider. SLH-DSA certificates (OpenSSL >= 3.2): with the default lists and with `-sigalgs`, against stock OpenSSL in both role assignments where it has the schemes (>= 4.1), there also over DTLS 1.3. |
| `python` (`tests/test_python_tls.py`) | see "Python". |

### Results

OpenSSL versions the provider was **built against and tested with** (Linux x86_64, Photon OS 5
in WSL 2; GCC 12.5 and clang 22, see below which compiler ran what; no compiler warnings with
`-Wall -Wextra -Wpedantic -Wshadow` and with `-DNCPROV_EXTRA_WARNINGS=ON`):

| OpenSSL | Where from | `evp` | `tls` | `cli` | `python` |
|---|---|---|---|---|---|
| **4.1.1** | built from the release tarball | pass, 2130 checks, nothing skipped | pass, 1239 checks, nothing skipped | pass, 56 checks, nothing skipped | stock part only |
| **4.0.4** | built from the release tarball | pass, 2130 checks, nothing skipped | pass, 529 checks; skipped: DTLS 1.3, SLH-DSA against native | pass, 38 checks; skipped: the same two | stock part only |
| **3.6.5** | built from the release tarball | pass, 2130 checks, nothing skipped | pass, 529 checks; skipped: the same two | pass, 38 checks; skipped: the same two | stock part only |
| **3.5.9** | system package (Photon OS 5) | pass, 1962 checks; skipped: security category (needs 3.6) | pass, 529 checks; skipped: the same two | pass, 38 checks; skipped: the same two | pass, all parts (Python 3.14.10 uses this OpenSSL) |
| **3.4.8** | built from the release tarball | pass, 1726 checks | pass, 289 checks | pass, 29 checks | stock part only |
| **3.2.6** | built from the release tarball | pass, 1726 checks | pass, 289 checks | pass, 28 checks | stock part only |
| **3.0.22** | built from the release tarball | pass, 1704 checks | pass, 115 checks | pass, 25 checks | stock part only |

The numbers are those of the last run of 2026-12-20, on the state with all changes of
that day. The complete suite was run **with GCC 12.5 and with clang 22 against each of the
seven versions**: the numbers of the table for both compilers, no failed check. With
`-DNCPROV_EXTRA_WARNINGS=ON` the module and the tests were built with both compilers
against 3.0.22, 3.5.9, 3.6.5 and 4.1.1: no warnings.

ML-DSA external mu and CMS KEMRecipientInfo were added on 2026-12-22 and run on GitHub only
(ubuntu-24.04 runners; workflow `integration-hardening.yml` run 51161852566 and `ci.yml` run
51161709006): `evp` passes with GCC and with clang, 2280 checks with 3.6.5, 4.0.4 and 4.1.1
(nothing skipped), 2066 with 3.5.10 (skipped: CMS, needs 3.6), 1809 with 3.4.8, 1806 with
3.2.6, 1784 with 3.0.22 (skipped there in addition: mu against OpenSSL's ML-DSA, needs 3.5;
before 3.4 also the message init); `tls`, `cli` and `python` unchanged. With OpenSSL itself
built with the sanitizer, `evp` in its quick form is clean under AddressSanitizer +
UndefinedBehaviorSanitizer and under ThreadSanitizer: 1826 checks with 3.5.10, 1998 with
4.1.1.

OpenSSL 3.6.5, 4.0.4 and 4.1.1 were added on 2026-12-20. The provider needed no source change
for them, and one test program did: `test_tls.c` now builds the certificate name separately,
because `X509_get_subject_name()` returns a pointer to const from 4.0 on. Provider and tests
compile without warnings on all seven versions.

The versions other than the system one were downloaded from github.com/openssl/openssl
(releases), checked against the published SHA-256 files and built locally. With the versions
older than 3.5 the tests skip, as they
announce: everything that needs OpenSSL's own post-quantum implementation as the other side
(ML-KEM, ML-DSA, SLH-DSA, hybrid groups: needs 3.5), so that TLS runs ncprovider against
ncprovider there; with 3.0.22 also ML-DSA and SLH-DSA certificates in TLS (needs 3.2); with
every version before 4.1 SLH-DSA handshakes against OpenSSL's own schemes; with every version
before 4.1 the DTLS 1.3 parts of `tls` and `cli` (they need a libssl with DTLS 1.3). With every version
other than 3.5.9 the provider part of the Python test is skipped, because the system Python
uses OpenSSL 3.5.9 and a module built for another version must not be loaded into it.

Sanitizers (GCC; libcrypto and libssl themselves not instrumented), 2026-12-20, on the final
state of that day:

| | OpenSSL 3.5.9 | OpenSSL 4.1.1 |
|---|---|---|
| AddressSanitizer + UndefinedBehaviorSanitizer, `evp` in its quick form | clean, 1722 checks pass | clean, 1848 checks pass |
| AddressSanitizer + UndefinedBehaviorSanitizer, `tls` | clean, 529 checks pass | clean, 1239 checks pass (with the DTLS 1.3 and SLH-DSA parts) |
| ThreadSanitizer, `evp` in its quick form | clean, 1722 checks pass | clean, 1848 checks pass |

The same `evp` test program with the provider sources as they were before keys became
immutable reported, in the thread test: AddressSanitizer one heap-use-after-free (an
encapsulation reading the public key that `ncprov_key_set_public` had freed on behalf of
another thread's `EVP_PKEY_set1_encoded_public_key`), ThreadSanitizer 18 data races and one
heap-use-after-free; 345 of the 1722 checks failed, all of them checks of the immutability
tests. Not run under a sanitizer: the `cli` and `python` tests, the full form of `evp` (the
SLH-DSA "s" sets), `tls` under ThreadSanitizer (it has no threads).

Windows 11, MinGW-w64 GCC 13.2, with the OpenSSL 3.5.8 DLLs of Git for Windows:
`ncprovider.dll` builds without warnings, `openssl list -providers` of that OpenSSL shows it,
and `test_tls` (239 checks) and `test_evp quick` (1036 checks) pass. This was a **cross-check,
not a supported build recipe**: the machine has no development headers for that OpenSSL build,
so the public headers of OpenSSL 3.5.9 from the Linux system were used (with the word-size
macro of `configuration.h` corrected) and the DLLs were linked directly. A regular Windows
build needs the headers and import libraries of the OpenSSL that will load the module. The
`cli` test and the provider part of the `python` test were not run on Windows. This is the
state of 2026-12-19; the Windows cross-check was not repeated for the changes of 2026-12-20.

Handshake results with OpenSSL 3.5.9 (`tls` test; "native" = OpenSSL's default provider only):

| Group | client ncprovider, server native | client native, server ncprovider | both ncprovider | HelloRetryRequest (3 combinations) |
|---|---|---|---|---|
| X25519MLKEM768 (0x11EC) | ok | ok | ok | ok |
| SecP256r1MLKEM768 (0x11EB) | ok | ok | ok | ok |
| SecP384r1MLKEM1024 (0x11ED) | ok | ok | ok | ok |

Every "ok" means: handshake complete, TLS 1.3, cipher TLS_AES_256_GCM_SHA384, certificate
verified, the negotiated group is the expected one on both sides, application data read
correctly in both directions, and the provider's counters moved on exactly the side that was
configured to use it.

| Tampering (peer = ncprovider) | Result |
|---|---|
| client share: ML-KEM encapsulation key with a coefficient >= q | server sends `illegal_parameter` (47) |
| client share: EC point not on the curve (SecP groups) | server sends `illegal_parameter` (47) |
| client share: X25519 value with an all-zero result (X25519MLKEM768; passes the validation of the share, the server's encapsulation fails) | server sends `illegal_parameter` (47) with 3.5.9 and with every release that has OpenSSL commit e66097fc66; `internal_error` (80) before, see "Limits" |
| server share: one bit of the ML-KEM ciphertext | client sends `bad_record_mac` (20): implicit rejection gives another secret |
| server share: invalid EC point / X25519 value with an all-zero result | client sends `internal_error` (80), see "Limits" |

ML-DSA-44 / -65 / -87 certificates: handshake ok with the server on ncprovider and the client
native, the reverse, and both on ncprovider; the peer signature type reported by libssl is
`id-ml-dsa-44/65/87`, the provider's sign counter moves by one per handshake on the server side.

DTLS 1.3 handshake results with OpenSSL 4.1.1 (`tls` test, 2026-12-20; same meaning of "ok",
with DTLS 1.3 as the protocol version and every datagram within the MTU):

| Group | client ncprovider, server native | client native, server ncprovider | both ncprovider | HelloRetryRequest (3 combinations) | MTU 1280 / 576 / 256, both ncprovider | MTU 576 against native, both roles | ncprovider loaded first: both, and against native in both roles; HelloRetryRequest |
|---|---|---|---|---|---|---|---|
| X25519MLKEM768 | ok | ok | ok | ok | ok | ok | ok |
| SecP256r1MLKEM768 | ok | ok | ok | ok | ok | ok | ok |
| SecP384r1MLKEM1024 | ok | ok | ok | ok | ok | ok | ok |

ML-DSA-44 / -65 / -87 certificates in DTLS 1.3: ok in the same three role assignments, in both
load orders, and ML-DSA-87 with an MTU of 576 bytes. The last column is the one that fails
with a provider that declares its groups as not usable in DTLS: run against the provider
sources before that change, 12 of the then 820 checks failed, exactly these ("no handshake").
The `cli` test did the same over UDP on the loopback interface (12 connections, among them
three with ncprovider loaded first, which also failed with the old declaration).

SLH-DSA certificates in TLS 1.3 (`tls` test, 2026-12-20; "ok" as for ML-DSA, and in addition
the ClientHello offered exactly the one expected SignatureScheme value):

| OpenSSL | both ncprovider, each of the 12 sets | default lists (SLH-DSA-SHA2-128f) | ncprovider loaded first | client native, server ncprovider; and the reverse (12 sets each) | DTLS 1.3 |
|---|---|---|---|---|---|
| 4.1.1 | ok | ok | ok, also against native | ok | ok: SHA2-128s and SHAKE-256f, the latter also against native in both roles and with MTU 576 |
| 4.0.4, 3.6.5, 3.5.9 | ok | ok | ok | not run: these versions have no SLH-DSA signature schemes of their own | not run: no DTLS 1.3 |
| 3.4.8, 3.2.6 | ok | ok | ok | not run: no SLH-DSA at all | not run |
| 3.0.22 | not run: no provider signature algorithms in TLS | | | | |

The `cli` test: an SLH-DSA-SHA2-128f certificate between two ncprovider sides with the default
lists and with `-sigalgs` (3.2.6 and later); with 4.1.1 also ncprovider as server for a stock
client (with and without `-sigalgs`), a stock server with an SLH-DSA-SHAKE-192f certificate
for an ncprovider client, and both again over DTLS 1.3. Run against the provider sources
before the schemes were registered, the new handshakes fail (the ClientHello lacks the code
point).

### Interoperability with openHiTLS (CI only)

The workflow `interop-openhitls` (`.github/workflows/interop-openhitls.yml`, described in
`docs/CI.md`, "The workflow interop-openhitls") runs `openssl s_server` / `s_client` with
ncprovider loaded and preferred (the configuration of `tests/test_cli.sh`) against
[openHiTLS](https://github.com/openHiTLS/openHiTLS), an independent TLS implementation, built
in CI from a pinned commit (tag `openhitls-0.4.0-alpha21`). The ML-DSA certificates of the
job are made with ncprovider. Not a required check.

Result of run 52762118130 (2026-12-30, Linux x86_64, OpenSSL 3.5.10), all passing:
X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024 x ML-DSA-44 / -65 / -87 certificates
(signature schemes 0x0904 / 0x0905 / 0x0906), ncprovider as client and as server, the group
and the scheme reported by openHiTLS and by OpenSSL (`Negotiated TLS1.3 group`, `Peer
signature type`, `Peer Temp Key`), application data in both directions: 18 connections;
openHiTLS' `hitls s_server` and `hitls s_client` with their defaults (X25519MLKEM768,
ML-DSA-65): 2; refused without a fallback (2): `s_server -groups SecP256r1MLKEM768` against
`hitls s_client`'s defaults, which include x25519 (`no suitable key share`), and `s_client
-groups SecP256r1MLKEM768` against an openHiTLS server offering X25519MLKEM768 and x25519
(`handshake_failure` alert).

### What was not tested

- OpenSSL 3.1 and 3.3; LibreSSL, BoringSSL, AWS-LC (they have no provider interface).
- macOS; MSVC. Windows only as described under "Results".
- `-DNCPROV_USE_INSTALLED_NEWCIPHERS=ON` (building against an installed libnewciphers).
- Interoperability with other TLS implementations than OpenSSL and (in CI only, see above)
  openHiTLS, and with other post-quantum providers (oqs-provider) loaded at the same time.
- Client certificates (mutual TLS) with ML-DSA or SLH-DSA; certificate chains longer than a self-signed
  certificate; OCSP, CRLs; `openssl cms`, `openssl ca`, PKCS#12.
- DTLS 1.3 beyond what "DTLS 1.3" above lists: no packet loss, reordering or retransmission,
  no cookie exchange, no network path with a small MTU, no SCTP. QUIC.
- The FIPS provider next to this one.
- Constant-time measurement of the provider itself (see "Security notes").
- Performance.

## Security notes

- **The provider is glue.** It marshals parameters, checks lengths and calls libnewciphers. It
  has no arithmetic on secrets and no branch on secret values: it branches on lengths, on the
  presence of key parts and on the library's public verdicts (peer value rejected, signature
  invalid, RNG failure, imported key inconsistent). Consistency checks of imported keys
  (seed against expanded key, public against private) use `CRYPTO_memcmp`. This is by
  inspection; the provider was not put through the Valgrind harness. The constant-time
  evidence of the library functions it calls is in `docs/CT_EVIDENCE.md`. Its section 6,
  "The libraries added after the audit", lists the targets that have been run for the
  hybrid, X25519 and ECDH parts (Valgrind, normal mode only); those targets were added to
  `tests/ct/ct_check.c` together with those parts.
- **Lengths from the peer** are checked before the fixed-length library functions are called:
  a key share must have exactly the length of the group, a ciphertext exactly the ciphertext
  length, a signature exactly the signature length. A client key share is validated when
  libssl hands it over (FIPS 203 Sec. 7.2 check, full point validation for the SecP groups).
- **Errors**: every failing function returns 0 with an entry in the OpenSSL error queue, and
  wipes the output buffers it may have written (ciphertext, shared secret, signature).
- **Memory**: private keys, seeds and the DER / PEM images of private keys are kept in
  OpenSSL's secure heap when the application enabled it (`CRYPTO_secure_malloc_init`),
  otherwise in the normal heap, and are wiped before they are freed.
- **Randomness** comes from libnewciphers' `nc_randombytes()`, i.e. directly from the
  operating system (getrandom / BCryptGenRandom), **not from OpenSSL's DRBG**. A custom
  `RAND` method or `RAND` provider configured in OpenSSL has no effect on keys, encapsulations
  and hedged signatures made by this provider.
- **Threads**: no global mutable state. Keys are reference counted with atomic operations and
  are immutable once they hold key material (see "Keys are immutable"): a filled key can be
  used by any number of threads at the same time, also while another thread tries to set it.
  An empty key must be filled by one thread before it is shared.
- **FIPS**: ncprovider is **not a FIPS 140 module** and makes no such claim. Its algorithms
  have the property `provider=ncprovider` and no `fips=yes`; a process that requires
  `fips=yes` will not fetch them.
- **Provisional and unstandardised algorithms**: X-Wing follows an Internet-Draft (pinned to
  draft-connolly-cfrg-xwing-kem-11) and may change. HQC follows the submission v5.1.1, not the
  future FIPS 207; it has no object identifier, so its keys exist only as raw bytes. Do not use
  either for data that has to be read by other software later.
- **`overlap` and unqualified fetches**: see above. With `overlap = on` on OpenSSL >= 3.5
  always give a property query.
- Certificates and keys are parsed by OpenSSL (X.509) and by `nc_keys` (SubjectPublicKeyInfo,
  PKCS#8, strict DER). Input is limited to 64 KiB per key structure.

## Limits

- **Alert for an invalid server key share.** RFC 10024 Sec. 4.3 wants `illegal_parameter` when
  the client rejects the server's share. libssl turns every failure of the decapsulation call
  into `internal_error` (80), for its own implementation as well; a provider cannot choose the
  alert. The handshake is aborted in any case. On the server side (client share) the alert is
  `illegal_parameter` as specified when the share fails its validation, in every release.
  When the share passes validation and only the server's encapsulation fails (an X25519
  value of order 1 in an X25519MLKEM768 share), the alert depends on the OpenSSL release:
  `internal_error` before, `illegal_parameter` since OpenSSL commit e66097fc66 (2025-05-16,
  "s3_lib.c: Use illegal_parameter for failing encapsulation in ml_kem"; backports
  f001f4e061 for 3.0, 8e63e4b42b for 3.2, 645f338684 for 3.3, b8c8b88a8e for 3.4, 51e1bd46ca
  for 3.5). The first releases with it, read from `ssl_encapsulate()` at the release tags:

  | Branch | `internal_error` (80) | `illegal_parameter` (47) |
  |---|---|---|
  | 3.0 | up to 3.0.16 | from 3.0.17 |
  | 3.1 | all releases (3.1.8 is the last) | never |
  | 3.2 | up to 3.2.4 | from 3.2.5 |
  | 3.3 | up to 3.3.3 | from 3.3.4 |
  | 3.4 | up to 3.4.1 | from 3.4.2 |
  | 3.5 | 3.5.0 | from 3.5.1 |
  | 3.6 and later | none | all releases |

  Run: 3.0.13 sends `internal_error`; 3.0.22, 3.2.6, 3.4.8, 3.5.9, 3.6.5, 4.0.4 and 4.1.1
  send `illegal_parameter`. The `tls` test expects the alert of the table for the version it
  runs with; for a version number of the left column it also accepts `illegal_parameter`
  and says so, because a distribution can backport the fix without changing the number.
  `ssl_decapsulate()` sends `internal_error` in all of them. (A text of 2026-12-20 said here
  that no release differs. It was wrong: only late patch releases had been run.)
- No legacy ("type-specific") key formats; the keys are provider-only keys without the legacy
  `EVP_PKEY` method tables.
- OpenSSL 3.0 and 3.1 have no provider signature algorithms in TLS: ML-DSA and SLH-DSA
  certificates work for X.509 and EVP there, not in a handshake. The hybrid groups work from 3.0 on.
- An SLH-DSA private key is taken as it is: its public half is read from the key, the root is
  not recomputed (that would be a full key generation, slow for the "s" sets).
- `EVP_PKEY_sign` / `EVP_PKEY_verify` take the message, not a digest.
- The operation counters are for diagnosis and tests; they are not a security mechanism.

## Files

| | |
|---|---|
| `CMakeLists.txt` | the build |
| `src/ncprov.h` | internal declarations, the algorithm lists |
| `src/ncprov.c` | `OSSL_provider_init`, parameters, `overlap`, TLS-GROUP / TLS-SIGALG capabilities, object identifiers |
| `src/ncprov_algs.c` | algorithm table (which library function does what), key object |
| `src/ncprov_keymgmt.c` | key management: generate, import, export, parameters, key shares |
| `src/ncprov_ops.c` | KEM and signature operations |
| `src/ncprov_encdec.c` | encoders and decoders (SPKI, PKCS#8, PEM, text) on `nc_keys` |
| `src/ncprovider.map`, `src/ncprovider.def` | export lists |
| `tests/` | the four tests |

The structure follows what the OpenSSL provider interface dictates and what the open-source
oqs-provider (Open Quantum Safe, MIT) established for post-quantum providers (capabilities for
groups and signature algorithms, encoders / decoders next to key management). The code is
written for libnewciphers; no file was copied.
