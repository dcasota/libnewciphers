# nc_rustls: libnewciphers cryptography for rustls

libnewciphers does not contain a TLS stack. In Rust, TLS comes from
[rustls](https://github.com/rustls/rustls), which takes all of its cryptography from a
`rustls::crypto::CryptoProvider`. This package (crate `nc_rustls`) supplies that cryptography
from the Rust port of libnewciphers (`../../src_rust/nc_*`).

Written against and pinned to **rustls 0.23.49** (`rustls = "=0.23.49"`, the current stable
release on 2026-12-19; with rustls-webpki 0.103.17 and rustls-pki-types 1.16.0). The provider
traits changed between rustls 0.21, 0.22 and 0.23 and change again in the 0.24 development
releases, so the pin is exact: moving to another rustls version means re-reading
`rustls::crypto` and re-running the tests.

`#![forbid(unsafe_code)]`. This package is **not** a member of the `src_rust` workspace (that
workspace allows no third-party dependency except getrandom); it is its own workspace root with
its own `Cargo.lock`.

## What is provided

| Item | Content |
|---|---|
| `nc_rustls::kx::SECP384R1MLKEM1024`, `X25519MLKEM768`, `SECP256R1MLKEM768` | the post-quantum hybrid key-exchange groups of RFC 10024 (code points 0x11ED, 0x11EC, 0x11EB) as `&'static dyn SupportedKxGroup`, on `nc_hybrid`; usable inside any rustls provider; with rustls' hybrid-component mechanism. These three, in this order, are the default (`DEFAULT_KX_GROUPS`) |
| `nc_rustls::kx::SECP384R1`, `X25519`, `SECP256R1` | the classical groups, on `nc_ecdh` and `nc_x25519`. **Opt-in**: not in the default provider (`ALL_KX_GROUPS` has all six) |
| `nc_rustls::provider()` | a complete **TLS 1.3** `CryptoProvider` with the strongest choices only, see "Defaults" |
| `nc_rustls::cipher_suite::*` | TLS13_AES_256_GCM_SHA384, TLS13_CHACHA20_POLY1305_SHA256 (the default, `DEFAULT_CIPHER_SUITES`) and TLS13_AES_128_GCM_SHA256 (**opt-in**, `ALL_CIPHER_SUITES` has all three): record protection on `nc_aead`, transcript hash on `nc_hash`, key schedule (HKDF, Finished MAC) on `nc_kdf` |
| `nc_rustls::verify::ML_DSA_44/65/87`, `SUPPORTED_SIG_ALGS` | verification of ML-DSA signatures (FIPS 204) on certificates (RFC 9881) and in the handshake (CertificateVerify), on `nc_mldsa` |
| `nc_rustls::verify::SLH_DSA_*` (12 parameter sets) | verification of SLH-DSA signatures (FIPS 205) **on certificates only** (RFC 9909), on `nc_slhdsa` |
| `nc_rustls::verify::extend(..)` | adds the algorithms above to another provider's verification table |
| `nc_rustls::sign::MlDsaSigningKey`, `sign::KeyProvider` | handshake signatures with ML-DSA-44/-65/-87 private keys loaded from PKCS#8 (all three forms of RFC 9881) through `nc_keys` |
| `nc_rustls::SECURE_RANDOM` | `SecureRandom` on `nc_common::randombytes` |

Not provided: TLS 1.2 (no TLS 1.2 cipher suites; rustls is built without its `tls12` feature),
QUIC (the cipher suites have `quic: None`), a session-ticket encrypter (resumption works with
rustls' server-side session cache, which is the default; stateless tickets need a
`ProducesTickets` from elsewhere), an HPKE provider for ECH, RSA / ECDSA / Ed25519, SLH-DSA in
the handshake (rustls 0.23.49 has no `SignatureScheme` for it), the pure ML-KEM groups
(MLKEM768 etc.).

### What the provider can authenticate

`nc_rustls` offers **no RSA, no ECDSA and no Ed25519**: libnewciphers contains no classical
signature scheme at all (its classical parts, X25519, P-256 and P-384, are there only as the
classical halves of the hybrid key exchanges and for the DHKEMs of HPKE). A configuration built
from `nc_rustls::provider()` alone verifies only certificate chains signed with ML-DSA or
SLH-DSA whose end-entity key is an ML-DSA key, and signs the handshake only with an ML-DSA key.
It cannot talk to a server with an RSA or ECDSA certificate. For today's servers use the
second usage style below.

## Defaults

`nc_rustls::provider()` offers the strongest choices only and **fails closed**: a peer that
cannot meet them gets no connection, not a weaker one.

| | Default | Not offered (explicit opt-in) |
|---|---|---|
| Key exchange | **hybrids only, strongest first**: SecP384r1MLKEM1024, X25519MLKEM768, SecP256r1MLKEM768 (`DEFAULT_KX_GROUPS`) | **no classical-only key exchange**: secp384r1, X25519, secp256r1 (`ALL_KX_GROUPS`) |
| Cipher suites | TLS13_AES_256_GCM_SHA384, TLS13_CHACHA20_POLY1305_SHA256 (`DEFAULT_CIPHER_SUITES`) | **no 128-bit suite**: TLS13_AES_128_GCM_SHA256 (`ALL_CIPHER_SUITES`) |
| Protocol | **TLS 1.3 only** | TLS 1.2 does not exist in this crate |
| Authentication | **post-quantum only**: ML-DSA-44/-65/-87 (SLH-DSA on certificates) | RSA / ECDSA / Ed25519 only through another provider (style 2 below) |

RFC 8446 section 9.1 makes TLS_AES_128_GCM_SHA256 mandatory to implement. It **is implemented
and exported** (`cipher_suite::TLS13_AES_128_GCM_SHA256`, tested against the RFC 8448 traces,
ring and OpenSSL); it is only **not offered by default**.

What follows from this (all of it tested, see "Tests"):

* Two default configurations negotiate **SecP384r1MLKEM1024 (0x11ED) with
  TLS13_AES_256_GCM_SHA384** in one round trip.
* A default client against a server that has only X25519MLKEM768: that group, one round trip
  (a key share for it is in the first ClientHello). Only SecP256r1MLKEM768: that group, after
  a HelloRetryRequest.
* A peer with **classical groups only** (either role): the handshake fails, alert
  `handshake_failure`; a rustls server reports `PeerIncompatible::NoKxGroupsInCommon`.
* A peer with **only TLS_AES_128_GCM_SHA256** (either role): the handshake fails, alert
  `handshake_failure` (`PeerIncompatible::NoCipherSuitesInCommon`).
* A peer with a classical certificate: refused (the certificate cannot be verified), unless
  another provider supplies the verification (style 2).
* OpenSSL 3.5 without any option lists X25519MLKEM768 first and does not offer
  SecP384r1MLKEM1024: OpenSSL's defaults against these defaults give X25519MLKEM768 in one
  round trip, in both directions. With `-groups SecP384r1MLKEM1024:X25519MLKEM768` (or
  `Groups =` in `openssl.cnf`) on the OpenSSL side it is SecP384r1MLKEM1024.

The price of the default against the former one (X25519MLKEM768 first), from the tables under
"Performance": a full handshake with SecP384r1MLKEM1024 costs 7.5 to 11.9 ms of computation
(client + server) instead of 3.6 to 4.4 ms with X25519MLKEM768, and the key shares are
1665 / 1665 bytes (client / server) instead of 1216 / 1120. The first ClientHello of a default
client carries two key shares and is 3055 bytes long, see "Key-exchange groups: what rustls
does with the list".

### Opting in to weaker choices

Every weaker choice is one explicit line; nothing else in the provider changes.

```rust
let provider = rustls::crypto::CryptoProvider {
    // adds secp384r1, X25519, secp256r1 behind the hybrids: a peer without a hybrid group
    // is then reached with a classical-only key exchange (no post-quantum protection)
    kx_groups: nc_rustls::ALL_KX_GROUPS.to_vec(),
    // adds TLS13_AES_128_GCM_SHA256 behind the two 256-bit suites
    cipher_suites: nc_rustls::ALL_CIPHER_SUITES.to_vec(),
    ..nc_rustls::provider()
};
```

Opting in does not weaken connections to peers that have the strong choices: the hybrids and
the 256-bit suites stay in front (tested in both roles against a default peer). A client with
`ALL_KX_GROUPS` sends the same two hybrid key shares as a default client and no classical one,
so a classical-only server answers with a HelloRetryRequest (one more round trip).

X25519MLKEM768 as the preferred group (smaller and faster, ML-KEM-768 instead of ML-KEM-1024)
is also an explicit choice: `kx_groups: vec![nc_rustls::kx::X25519MLKEM768,
nc_rustls::kx::SECP384R1MLKEM1024, nc_rustls::kx::SECP256R1MLKEM768]`.

## How to use it

Rust 1.85 or newer is needed: the crate does not build with Rust 1.83, because one of its
dependencies needs edition 2024, and it builds with 1.85, which `Cargo.toml` declares
(`rust-version = "1.85"`). Versions between were not tried. The Rust port itself, `src_rust`,
builds with 1.83.

```toml
[dependencies]
nc_rustls = { path = ".../integrations/rustls" }
rustls = { version = "=0.23.49", default-features = false, features = ["std"] }
```

### Style 1: the hybrid groups inside another provider

Exactly as `rustls-post-quantum` is used. Hybrids only, strongest first, is the list that
fails closed:

```rust
// rustls = { version = "=0.23.49", default-features = false, features = ["std", "ring"] }
let mut provider = rustls::crypto::ring::default_provider(); // or aws_lc_rs
provider.kx_groups = nc_rustls::DEFAULT_KX_GROUPS.to_vec();
// Interoperability variant, weaker: keep the other provider's classical groups behind the
// hybrids. Peers without a hybrid group are then reached with a classical-only key
// exchange, after a HelloRetryRequest:
//   use rustls::crypto::ring::kx_group;
//   provider.kx_groups.extend([kx_group::SECP384R1, kx_group::X25519, kx_group::SECP256R1]);
let config = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(provider))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots)
    .with_no_client_auth();
```

(rustls 0.23.49 marks `ring::default_provider()` as deprecated because ring has no
post-quantum algorithms; adding them is the point here.)

Where classical servers are the common case and the extra round trip matters, the order
`[X25519MLKEM768, kx_group::X25519, ...]` makes rustls send the X25519 share as a by-product of
the hybrid one (the hybrid-component mechanism: no second key generation, no
HelloRetryRequest against X25519 servers). That is a deliberate step down from the default:
X25519MLKEM768 instead of SecP384r1MLKEM1024 as the preferred group. Both orders are tested
(`tests/mixed_provider.rs`).

### Style 2: the whole provider

Post-quantum certificates only:

```rust
let provider = std::sync::Arc::new(nc_rustls::provider());
let client = rustls::ClientConfig::builder_with_provider(provider.clone())
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots)                 // ML-DSA or SLH-DSA roots
    .with_no_client_auth();
let server = rustls::ServerConfig::builder_with_provider(provider)
    .with_safe_default_protocol_versions()?
    .with_no_client_auth()
    .with_single_cert(chain, key)?;                // ML-DSA certificate, PKCS#8 ML-DSA key
```

The practical case, **our key exchange and record protection, classical certificates from
another provider**: `CryptoProvider` is a plain struct, so the providers are combined field by
field. The other provider is a dependency of the application, not of `nc_rustls`.

```rust
let classical = rustls::crypto::ring::default_provider(); // or aws_lc_rs
let provider = rustls::crypto::CryptoProvider {
    // RSA / ECDSA / Ed25519 from the other provider, plus ML-DSA and SLH-DSA from this crate
    signature_verification_algorithms:
        nc_rustls::verify::extend(classical.signature_verification_algorithms),
    // private keys: RSA / ECDSA / Ed25519 from the other provider
    // (leave this line out to load ML-DSA keys with nc_rustls instead)
    key_provider: classical.key_provider,
    // cipher suites, key-exchange groups, random numbers: libnewciphers, with its defaults
    // (hybrid groups only, 256-bit suites only)
    ..nc_rustls::provider()
};
```

This takes classical *certificates* from the other provider, not classical key exchange: such
a client still does not connect to a server without a hybrid group (tested against the
unmodified ring provider in both roles). Add `kx_groups: nc_rustls::ALL_KX_GROUPS.to_vec()`
to allow that.

`verify::extend` allocates the two combined tables once and never frees them (they must be
`'static`): call it once at start-up. Both styles are tested (`tests/mixed_provider.rs`,
`tests/openssl_interop.rs`).

### Key-exchange groups: what rustls does with the list

`provider().kx_groups` is SecP384r1MLKEM1024, X25519MLKEM768, SecP256r1MLKEM768
(`kx::DEFAULT_KX_GROUPS`). How rustls 0.23.49 uses a list (read in its source: `src/client/
client_conn.rs` `PostQuantumAndClassical`, `src/client/tls13.rs` `KeyShares::initial`,
`src/server/hs.rs` `choose_suite_and_kx_group`, `src/msgs/enums.rs` `NamedGroup::rank` and
`post_quantum_secure`; and measured by `tests/handshake.rs`):

**Client: which key shares are sent.** All groups of the list are offered in
`supported_groups`, in list order. The default `ClientConfig::kx_selector`
(`PostQuantumAndClassical`) sends a key share for the first group for which
`NamedGroup::post_quantum_secure()` is true and for the first group for which it is false.
That function lists X25519MLKEM768 and SecP256r1MLKEM768 but not SecP384r1MLKEM1024 (an
omission in rustls 0.23.49). With the default list the result is two hybrid shares:

| First ClientHello of a client with `provider()` (server name `localhost`) | Key shares | Bytes on the wire |
|---|---|---|
| default `kx_selector`, first connection | SecP384r1MLKEM1024 (1665) + X25519MLKEM768 (1216) | 3055 |
| default `kx_selector`, the session store remembers the server's group | SecP384r1MLKEM1024 (1665), with a resumption offer | 1930 |
| a `kx_selector` that selects position 0 only | SecP384r1MLKEM1024 (1665) | 1835 |

So a default client reaches servers with SecP384r1MLKEM1024 or X25519MLKEM768 in one round
trip, generates both key pairs for it, and sends a ClientHello of three TCP segments at the
usual 1460-byte segment size (two with one share). To send one share, set `ClientConfig::kx_selector` to a selector that returns
`KeyShareSelection::new().with(hint.unwrap_or(0))`; servers without SecP384r1MLKEM1024 then
need a HelloRetryRequest. After a connection, the client's session store remembers the group
the server chose for that server name and the next ClientHello carries that share only.

**Server: which group is chosen.** A rustls server does **not** use the order of its own
list. It ranks the groups the client offers that it has as well: groups with a post-quantum
part first (the three hybrids are equal), then secp384r1, then X25519 and secp256r1; among
equals **the order of the client's `supported_groups` decides**. Whether the client sent a
key share for the chosen group plays no role: if not, the server sends a HelloRetryRequest.
`ServerConfig::ignore_client_order` is about cipher suites only (with it the server's suite
order decides, without it the client's). Consequently:

* a client with the default list gets SecP384r1MLKEM1024 from every rustls server that has it;
* a server with the default list gives a client that lists X25519MLKEM768 first
  X25519MLKEM768, although the server lists SecP384r1MLKEM1024 first. This is not a fallback
  to something classical: a default server has hybrid groups only;
* a server that must never negotiate less than SecP384r1MLKEM1024 lists that group alone
  (`kx_groups: vec![nc_rustls::kx::SECP384R1MLKEM1024]`); clients without it are refused;
* a server that wants SecP384r1MLKEM1024 whenever the client offers it, and still serves the
  others, chooses its `ServerConfig` per ClientHello: `rustls::server::Acceptor`, then
  `accepted.client_hello().named_groups()`, then `into_connection` with a configuration
  whose provider has that group alone (tested in `default_server_group_choice`). There is
  no hook in `SupportedKxGroup` that changes the ranking.

## Standards

| Part | Specification | Status |
|---|---|---|
| X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 | RFC 10024 (August 2026) | published |
| TLS 1.3 key schedule and record protection | RFC 8446 | published |
| ML-DSA / SLH-DSA in certificates, ML-DSA private keys | RFC 9881, RFC 9909 | published |
| ML-DSA in the TLS 1.3 handshake (SignatureScheme 0x0904, 0x0905, 0x0906; pure ML-DSA, empty context) | draft-ietf-tls-mldsa-06 (11 September 2026) | **PROVISIONAL**: an Internet-Draft; the code points are the ones rustls 0.23.49 and OpenSSL 3.5 implement |

## Dependencies

Direct: `rustls` and the path crates of the library. Everything else comes in through them.
Versions as locked in `Cargo.lock` (41 packages including this one and the platform-specific
ones).

Used by the library (`cargo tree -e normal`):

| Crate | Version | Licence | Through |
|---|---|---|---|
| rustls | 0.23.49 | Apache-2.0 OR ISC OR MIT | direct (`default-features = false`, feature `std`) |
| rustls-pki-types | 1.16.0 | MIT OR Apache-2.0 | rustls |
| rustls-webpki | 0.103.17 | ISC | rustls (X.509 path validation; its signature checks call back into this crate) |
| once_cell | 1.21.4 | MIT OR Apache-2.0 | rustls |
| subtle | 2.6.1 | BSD-3-Clause | rustls |
| zeroize | 1.9.2 | Apache-2.0 OR MIT | rustls, rustls-pki-types |
| untrusted | 0.9.0 | ISC | rustls-webpki |
| getrandom | 0.3.4 | MIT OR Apache-2.0 | nc_common (the library's one third-party dependency) |
| cfg-if | 1.0.5 | MIT OR Apache-2.0 | getrandom |
| libc | 0.2.191 | MIT OR Apache-2.0 | getrandom, Unix targets only |
| r-efi | 5.3.0 | MIT OR Apache-2.0 OR LGPL-2.1-or-later | getrandom, UEFI targets only |
| wasip2, wit-bindgen | 1.0.4+wasi-0.2.12, 0.57.1 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | getrandom, WASI targets only |
| nc_common, nc_hash, nc_kdf, nc_aead, nc_x25519, nc_ecdh, nc_hybrid, nc_keys | 0.1.3 | MIT | path (`../../src_rust`) |
| nc_mlkem, nc_mldsa, nc_slhdsa | 0.1.3 | Apache-2.0 OR ISC OR MIT | path (nc_mlkem through nc_hybrid) |

On Windows the library build contains no platform crate at all (getrandom calls the system
directly). No cryptography of rustls, ring or aws-lc-rs is compiled into the library build.

Only for the tests (`[dev-dependencies]`: rustls with its `ring` feature):

| Crate | Version | Licence |
|---|---|---|
| ring | 0.17.14 | Apache-2.0 AND ISC |
| cc, find-msvc-tools, shlex (build of ring) | 1.15.0, 0.1.18, 2.0.1 | MIT OR Apache-2.0 |
| getrandom | 0.2.17 | MIT OR Apache-2.0 |
| wasi | 0.11.1+wasi-snapshot-preview1 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| windows-sys, windows-targets, windows_* (8 crates) | 0.52.0, 0.52.6 | MIT OR Apache-2.0 |

ring was chosen over aws-lc-rs for the tests because it is the smaller dependency and needs
only a C compiler (gcc) on Windows/MinGW; aws-lc-sys additionally uses CMake and, without its
prebuilt objects, NASM, and was not tried here. The recipes work the same way with
`rustls::crypto::aws_lc_rs::default_provider()`, but that combination is untested.

## Tests

    CARGO_TARGET_DIR=<dir outside the repository> cargo test --release

(`CARGO_TARGET_DIR` only matters on Windows/MinGW when the repository path contains
non-ASCII characters; `codegen-units = 1` in `Cargo.toml` is there for the same reason.)

| Test | What it covers |
|---|---|
| `tests/kx.rs` (8) | code points and share sizes; the three lists (`DEFAULT_KX_GROUPS` and `HYBRID_KX_GROUPS`: the hybrids, strongest first; `ALL_KX_GROUPS`); agreement in both roles; the hybrid groups against the functions of `nc_hybrid`; the hybrid-component mechanism; wrong share lengths; invalid curve points, low-order X25519 points, ML-KEM keys that fail the FIPS 203 check (all `InvalidKeyShare`); a changed ML-KEM ciphertext (different secret, no error); RNG failure at every request |
| `tests/rfc8448.rs` (5) | RFC 8448 section 3, values parsed from the RFC text: X25519 key pairs and shared secret, transcript hashes, every step of the key schedule, traffic keys and IVs, both Finished MACs, the resumption secret, all seven protected records byte for byte in both directions; changed bytes, truncation and wrong sequence numbers are rejected |
| `tests/handshake.rs` (22) | in-process client/server handshakes over memory: **the defaults** (provider content; default against default gives SecP384r1MLKEM1024 and AES-256-GCM, `Full`; the default ClientHello parsed from the wire: suites 0x1302 0x1303, groups 0x11ED 0x11EC 0x11EB, TLS 1.3 only, ML-DSA only, key shares and lengths; single-hybrid servers with and without HelloRetryRequest; classical-only peers and AES-128-only peers refused in both roles and reached with the opt-in lists; the server's group choice, `ignore_client_order`, the `Acceptor` recipe); every group x every cipher suite (18, each chosen explicitly) with application data in both directions (including 40 kB messages) and KeyUpdate from both sides; ML-DSA-44/-65/-87 chains; the three private-key forms; client authentication; SLH-DSA roots; resumption for every suite; a client with an explicit hybrid-and-classical list against classical servers with and without HelloRetryRequest; negative tests: unknown issuer (`unknown_ca`), wrong name (`bad_certificate`), key that does not match the certificate (`decrypt_error`), classical certificate or key refused, corrupted record in both directions (`bad_record_mac`), damaged key shares in both directions for all six groups (`illegal_parameter`), nothing in common (`handshake_failure`); RNG failure at every request of a whole connection |
| `tests/mixed_provider.rs` (4) | style 2 with ring for an ECDSA chain (SecP384r1MLKEM1024 negotiated); style 2 against the unmodified ring provider: refused in both roles, connected with `ALL_KX_GROUPS`; interoperability with the unmodified ring provider in both roles for the three classical groups x three suites, each chosen explicitly, full and resumed (36 handshakes); style 1 (hybrids inside the ring provider) in the strongest-first order and in the X25519-component order |
| `src/tests.rs` (5) | algorithm identifiers against `nc_keys`; ML-DSA and SLH-DSA verification including wrong lengths; `verify::extend`; record keys of the wrong length; the random source |
| `tests/openssl_interop.rs` (6, opt-in) | see below |

RFC 8448 has traces for TLS_AES_128_GCM_SHA256 only. The SHA-384 key schedule, AES-256-GCM
and ChaCha20-Poly1305 are covered by the interoperability tests (ring, OpenSSL) and by the
known-answer tests of `nc_hash`, `nc_kdf` and `nc_aead` themselves.

### Interoperability with OpenSSL

    cargo test --release --test openssl_interop -- --ignored --test-threads=1 --nocapture

Needs the `openssl` program, version 3.5 or later (which has the RFC 10024 groups and ML-DSA
natively), on the PATH or named by `NC_RUSTLS_OPENSSL`; TCP on 127.0.0.1. Result with
**OpenSSL 3.5.8** (Windows, 2026-12-19), all passing:

* `groups_and_suites`: rustls client with this provider against `openssl s_server`, and
  rustls server with this provider against `openssl s_client`, for X25519MLKEM768,
  SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519, P-256, P-384 x the three cipher suites,
  ML-DSA-65 certificates and handshake signatures in both directions, application data in both
  directions: 36 connections.
* `certificates`: ML-DSA-44 and ML-DSA-87, and SLH-DSA-SHA2-128s / SLH-DSA-SHAKE-128f roots,
  both directions.
* `classical_certificate_with_mixed_provider`: style 2 with an ECDSA certificate against
  OpenSSL for the three hybrid groups, both directions.
* `resumption_by_s_client`: `s_client -sess_out` / `-sess_in` against our server: resumed
  handshakes for the three hybrid groups x three suites.
* `defaults`: OpenSSL without any group or cipher-suite option against the default provider,
  `s_client` against our server and our client against `s_server`: X25519MLKEM768 with
  TLS_AES_256_GCM_SHA384 in one round trip both times (OpenSSL lists X25519MLKEM768 first
  and does not offer SecP384r1MLKEM1024 by default). With
  `-groups SecP384r1MLKEM1024:X25519MLKEM768` on the OpenSSL side and ML-DSA-87
  certificates: SecP384r1MLKEM1024 in one round trip, both directions.
* `defaults_fail_closed`: the default client against `s_server -groups X25519`,
  `-groups P-384` and `-ciphersuites TLS_AES_128_GCM_SHA256` is refused each time
  (`handshake_failure`); a client with `ALL_KX_GROUPS` and `ALL_CIPHER_SUITES` connects to
  the same servers (the classical ones after a HelloRetryRequest).

### Interoperability with openHiTLS (CI only)

The workflow `interop-openhitls` (`.github/workflows/interop-openhitls.yml`, described in
`docs/CI.md`, "The workflow interop-openhitls") runs this provider against
[openHiTLS](https://github.com/openHiTLS/openHiTLS), an independent TLS implementation, built
in CI from a pinned commit (tag `openhitls-0.4.0-alpha21`). This crate's side is the test-only
example `examples/interop_peer.rs` (a one-connection client or server over 127.0.0.1 with the
key exchange restricted to the groups on its command line; it prints the negotiated group and
the signature scheme of the server's CertificateVerify). Not a required check.

Result of run 52762118130 (2026-12-30, Linux x86_64, Rust 1.100.1), all passing: X25519MLKEM768,
SecP256r1MLKEM768 and SecP384r1MLKEM1024 x ML-DSA-44 / -65 / -87 certificates (signature
schemes 0x0904 / 0x0905 / 0x0906), this crate as client and as server, the group and the
scheme reported by both sides, application data in both directions: 18 connections; openHiTLS'
`hitls s_server` and `hitls s_client` with their defaults (X25519MLKEM768, ML-DSA-65): 2;
refused without a fallback (2): a server with SecP256r1MLKEM768 only against `hitls
s_client`'s defaults, which include x25519 (`NoKxGroupsInCommon`), and a client with
SecP256r1MLKEM768 only against an openHiTLS server offering X25519MLKEM768 and x25519
(`handshake_failure` alert).

### Not tested

Constant-time behaviour (see below); TLS 1.2 and QUIC (not provided); early data (0-RTT);
stateless tickets; ECH; certificate revocation; behaviour under memory exhaustion; other TLS
implementations than rustls+ring, OpenSSL 3.5.8 and (in CI only, see above) openHiTLS;
platforms other than x86_64-pc-windows-gnu (Rust 1.97) and, for the openHiTLS cases,
x86_64 Linux.

## Performance

`cargo run --release --example measure` (client and server in one thread, records passed
through memory; handshake times are the sum of both sides). Intel Core i9-13905H, Windows 11,
Rust 1.97, three runs on a machine that was busy with other builds, so read these as rough
figures:

| Full handshake, TLS13_AES_256_GCM_SHA384 | client + server |
|---|---|
| X25519MLKEM768, ML-DSA-65 chain | 3.6 to 4.4 ms |
| SecP256r1MLKEM768, ML-DSA-65 chain | 5.4 to 6.3 ms |
| SecP384r1MLKEM1024, ML-DSA-65 chain | 7.5 to 11.9 ms |
| X25519 / secp256r1 / secp384r1, ML-DSA-65 chain | 3.2 to 4.2 / 4.0 to 5.7 / 7.5 to 10.7 ms |
| X25519MLKEM768, ML-DSA-44 chain / ML-DSA-87 chain | 2.2 to 3.8 / 4.9 to 6.0 ms |
| X25519MLKEM768, resumed | 1.3 to 1.8 ms |

The rows above name the group that was configured alone on both sides. The provider as it
comes negotiates SecP384r1MLKEM1024, and in a full handshake its client also generates and
sends an X25519MLKEM768 key share. Measured later the same day (two runs, the machine again
busy; in these runs the SecP384r1MLKEM1024 row above came out at 9.5 and 10.5 ms and the
X25519MLKEM768 row at 4.4 and 4.7 ms):

| `nc_rustls::provider()` on both sides, TLS13_AES_256_GCM_SHA384 | client + server |
|---|---|
| full handshake, ML-DSA-65 chain / ML-DSA-87 chain | 10.4 to 11.5 / 10.8 to 12.0 ms |
| resumed (PSK with a SecP384r1MLKEM1024 key exchange) | 8.1 to 8.5 ms |

**Cost of the default.** SecP384r1MLKEM1024 instead of X25519MLKEM768: 7.5 to 11.9 ms instead
of 3.6 to 4.4 ms per full handshake (client + server), key shares of 1665 / 1665 bytes
instead of 1216 / 1120 bytes (client / server), and a first ClientHello of 3055 bytes. A
resumed handshake repeats the key exchange and is therefore about as expensive as the key
exchange itself. Judging by the secp384r1 row, most of the time is the P-384 arithmetic of
`nc_ecdh`, not ML-KEM-1024. Where this is too much, X25519MLKEM768 is one explicit line away, see
"Opting in to weaker choices".

| Record protection, 16384-byte records | send | receive |
|---|---|---|
| TLS13_AES_256_GCM_SHA384 | 30 to 38 MB/s | 28 to 37 MB/s |
| TLS13_CHACHA20_POLY1305_SHA256 | 110 to 180 MB/s | 100 to 175 MB/s |
| TLS13_AES_128_GCM_SHA256 (opt-in, not in the default provider) | 19 to 67 MB/s | 19 to 67 MB/s |

AES-GCM here is the portable, table-free (bitsliced) implementation of `nc_aead` without
AES-NI / PCLMULQDQ; providers that use those instructions are far faster (not measured here).
Where bulk
throughput matters, prefer TLS13_CHACHA20_POLY1305_SHA256 (put it first in `cipher_suites`;
it is one of the two default suites and has a 256-bit key),
or use style 1 (another provider's record protection with the hybrid groups of this crate).
`nc_aead` has no keyed context in its public API, so the AES key schedule and the GHASH key
are recomputed for every record; this matters for small records.

## Security notes

* **Defaults fail closed.** `provider()` has hybrid key-exchange groups only, 256-bit cipher
  suites only, TLS 1.3 only and post-quantum signatures only; see "Defaults". What a rustls
  *server* negotiates among the hybrid groups follows the client's order, not the server's
  (see "Key-exchange groups: what rustls does with the list"); it is never a classical group.
* **Constant time not measured.** The Rust port keeps the constant-time structure of the C
  library (no secret-dependent branches or table indices, constant-time tag comparison), but
  it has NOT been measured with Valgrind or dudect. This crate adds no secret-dependent
  control flow of its own: it checks public lengths, then calls the library.
* **Wiping is best effort.** There is no `unsafe`, so the compiler may leave moved copies of
  secrets behind. Buffers this crate owns are overwritten on drop: the private state of a key
  exchange, AEAD keys, HKDF pseudorandom keys, the ML-DSA signing key (`nc_keys::Secret`).
  Shared secrets are handed to rustls in `SharedSecret`, which rustls zeroizes.
* **Authentication failures release no plaintext.** `nc_aead` verifies the tag before it
  decrypts and zeroes the buffer on failure (tested with the RFC 8448 records).
* **No hardware AES**, see Performance.
* **Peer key shares are validated**: length first (in this crate), then full public-key
  validation of P-256 / P-384 points, the ML-KEM encapsulation-key check of FIPS 203 section
  7.2 and the all-zero check for X25519 (in the library). Rejected values end the handshake
  with `illegal_parameter`. A modified ML-KEM ciphertext cannot be detected as such (implicit
  rejection): the handshake then fails with `bad_record_mac`.
* **Randomness** comes from `nc_common::randombytes` (the operating-system generator unless
  the application installed another one there). A failing generator makes the handshake fail
  with `FailedToGetRandomBytes` (tested at every request); ML-DSA signatures are hedged.
* **Allocation failure aborts** the process (Rust's default).
* X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024 follow RFC 10024; certificates with
  ML-DSA follow RFC 9881; the use of ML-DSA in the TLS handshake follows an Internet-Draft and
  is provisional.
* The provider alone accepts post-quantum signatures only. Whether a pure ML-DSA public-key
  infrastructure is what you want (rather than a hybrid of classical and post-quantum
  signatures) is a deployment decision this crate does not make for you.
* **Not a FIPS 140 module**; `CryptoProvider::fips()` is `false`.
* The test keys under `tests/data` are public. Do not use them.
