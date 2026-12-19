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
| `nc_rustls::kx::X25519MLKEM768`, `SECP256R1MLKEM768`, `SECP384R1MLKEM1024` | the post-quantum hybrid key-exchange groups of RFC 10024 (code points 0x11EC, 0x11EB, 0x11ED) as `&'static dyn SupportedKxGroup`, on `nc_hybrid`; usable inside any rustls provider; with rustls' hybrid-component mechanism |
| `nc_rustls::kx::X25519`, `SECP256R1`, `SECP384R1` | the classical groups, on `nc_x25519` and `nc_ecdh` |
| `nc_rustls::provider()` | a complete **TLS 1.3** `CryptoProvider` |
| `nc_rustls::cipher_suite::*` | TLS13_AES_256_GCM_SHA384, TLS13_AES_128_GCM_SHA256, TLS13_CHACHA20_POLY1305_SHA256: record protection on `nc_aead`, transcript hash on `nc_hash`, key schedule (HKDF, Finished MAC) on `nc_kdf` |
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

The Rust port of libnewciphers has **no RSA, no ECDSA and no Ed25519** (Ed25519 is not
implemented in any of the three languages). A configuration built
from `nc_rustls::provider()` alone verifies only certificate chains signed with ML-DSA or
SLH-DSA whose end-entity key is an ML-DSA key, and signs the handshake only with an ML-DSA key.
It cannot talk to a server with an RSA or ECDSA certificate. For today's servers use the
second usage style below.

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

Exactly as `rustls-post-quantum` is used. The classical group of the hybrid should be the
first classical group in the list: rustls then sends its key share as a by-product of the
hybrid one (no second key generation, no HelloRetryRequest against servers without hybrids).

```rust
// rustls = { version = "=0.23.49", default-features = false, features = ["std", "ring"] }
use rustls::crypto::ring::kx_group;
let mut provider = rustls::crypto::ring::default_provider(); // or aws_lc_rs
provider.kx_groups = vec![
    nc_rustls::kx::X25519MLKEM768,
    kx_group::X25519,
    kx_group::SECP256R1,
    kx_group::SECP384R1,
];
let config = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(provider))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots)
    .with_no_client_auth();
```

(rustls 0.23.49 marks `ring::default_provider()` as deprecated because ring has no
post-quantum algorithms; adding them is the point here.)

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
    // cipher suites, key-exchange groups, random numbers: libnewciphers
    ..nc_rustls::provider()
};
```

`verify::extend` allocates the two combined tables once and never frees them (they must be
`'static`): call it once at start-up. Both styles are tested (`tests/mixed_provider.rs`,
`tests/openssl_interop.rs`).

### Order of the key-exchange groups

`provider().kx_groups` is X25519MLKEM768, SecP256r1MLKEM768, X25519, SecP384r1MLKEM1024,
secp256r1, secp384r1 (`kx::DEFAULT_KX_GROUPS`). X25519 stands before SecP384r1MLKEM1024 on
purpose: a rustls 0.23.49 client sends key shares for the first group that
`NamedGroup::post_quantum_secure()` knows and for the first group it does not know, and that
function does not list SecP384r1MLKEM1024. With all hybrids first (`kx::ALL_KX_GROUPS`) a
client would send two hybrid shares (about 2.9 kB) and no classical share, and every server
without a hybrid group would need a HelloRetryRequest. With the default order the ClientHello
carries X25519MLKEM768 and, at no extra cost, X25519. A different choice is possible through
`ClientConfig::kx_selector`. A rustls server ignores the order and prefers groups with a
post-quantum part by its own ranking.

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
| nc_common, nc_hash, nc_kdf, nc_aead, nc_x25519, nc_ecdh, nc_hybrid, nc_keys | 0.1.0 | MIT | path (`../../src_rust`) |
| nc_mlkem, nc_mldsa, nc_slhdsa | 0.1.0 | Apache-2.0 OR ISC OR MIT | path (nc_mlkem through nc_hybrid) |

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
| `tests/kx.rs` (8) | code points and share sizes; agreement in both roles; the hybrid groups against the functions of `nc_hybrid`; the hybrid-component mechanism; wrong share lengths; invalid curve points, low-order X25519 points, ML-KEM keys that fail the FIPS 203 check (all `InvalidKeyShare`); a changed ML-KEM ciphertext (different secret, no error); RNG failure at every request |
| `tests/rfc8448.rs` (5) | RFC 8448 section 3, values parsed from the RFC text: X25519 key pairs and shared secret, transcript hashes, every step of the key schedule, traffic keys and IVs, both Finished MACs, the resumption secret, all seven protected records byte for byte in both directions; changed bytes, truncation and wrong sequence numbers are rejected |
| `tests/handshake.rs` (17) | in-process client/server handshakes over memory: every group x every cipher suite (18) with application data in both directions (including 40 kB messages) and KeyUpdate from both sides; ML-DSA-44/-65/-87 chains; the three private-key forms; client authentication; SLH-DSA roots; resumption for every suite; hybrid client against classical server with and without HelloRetryRequest; negative tests: unknown issuer (`unknown_ca`), wrong name (`bad_certificate`), key that does not match the certificate (`decrypt_error`), classical certificate or key refused, corrupted record in both directions (`bad_record_mac`), damaged key shares in both directions for all six groups (`illegal_parameter`), nothing in common (`handshake_failure`); RNG failure at every request of a whole connection |
| `tests/mixed_provider.rs` (3) | style 2 with ring for an ECDSA chain; interoperability with the unmodified ring provider in both roles for the three classical groups x three suites, full and resumed (36 handshakes); style 1 (hybrids inside the ring provider) |
| `src/tests.rs` (5) | algorithm identifiers against `nc_keys`; ML-DSA and SLH-DSA verification including wrong lengths; `verify::extend`; record keys of the wrong length; the random source |
| `tests/openssl_interop.rs` (5, opt-in) | see below |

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
* `defaults`: `openssl s_client` without any option against the default provider negotiates
  X25519MLKEM768 in one round trip.

### Not tested

Constant-time behaviour (see below); TLS 1.2 and QUIC (not provided); early data (0-RTT);
stateless tickets; ECH; certificate revocation; behaviour under memory exhaustion; other TLS
implementations than rustls+ring and OpenSSL 3.5.8; platforms other than
x86_64-pc-windows-gnu (Rust 1.97).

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

| Record protection, 16384-byte records | send | receive |
|---|---|---|
| TLS13_AES_256_GCM_SHA384 | 30 to 38 MB/s | 28 to 37 MB/s |
| TLS13_AES_128_GCM_SHA256 | 19 to 67 MB/s | 19 to 67 MB/s |
| TLS13_CHACHA20_POLY1305_SHA256 | 110 to 180 MB/s | 100 to 175 MB/s |

AES-GCM here is the portable, table-free (bitsliced) implementation of `nc_aead` without
AES-NI / PCLMULQDQ; providers that use those instructions are far faster (not measured here).
Where bulk
throughput matters, prefer TLS13_CHACHA20_POLY1305_SHA256 (put it first in `cipher_suites`),
or use style 1 (another provider's record protection with the hybrid groups of this crate).
`nc_aead` has no keyed context in its public API, so the AES key schedule and the GHASH key
are recomputed for every record; this matters for small records.

## Security notes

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
