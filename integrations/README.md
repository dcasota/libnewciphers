# Integrations

libnewciphers is a library of algorithms. **It does not ship a TLS stack**, and that is a
decision, not a gap: a TLS implementation is a large protocol state machine with its own long
history of vulnerabilities (parsing, state confusion, downgrade, certificate validation), and
writing another one would add risk without adding anything the established stacks lack. TLS
therefore comes from the stack that the language ecosystem already trusts, and the library
plugs its cryptography into that stack through the stack's own extension interface:

| Directory | Stack | Languages | What it is |
|---|---|---|---|
| [`openssl-provider/`](openssl-provider/README.md) | OpenSSL 3 (3.0 and later) | C, C++, Python (`ssl` module) and everything else that uses OpenSSL | `ncprovider`, a loadable OpenSSL provider: ML-KEM, ML-DSA, SLH-DSA, HQC and X-Wing through the EVP API; the hybrid TLS 1.3 groups X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 (RFC 10024) and ML-DSA and SLH-DSA certificates in TLS 1.3 (with OpenSSL 4.1 and later also in DTLS 1.3; the SLH-DSA code points are those of draft-reddy-tls-slhdsa-02), implemented by the C library. The provider sets no group list; the examples of its page use `SecP384r1MLKEM1024:X25519MLKEM768` (hybrids only, fails closed) and ML-DSA-87 |
| [`rustls/`](rustls/README.md) | rustls | Rust | `nc_rustls`, a rustls `CryptoProvider` on the Rust port of the library. Its defaults are the strongest choices only and fail closed: hybrid groups only (SecP384r1MLKEM1024, X25519MLKEM768, SecP256r1MLKEM768), TLS_AES_256_GCM_SHA384 and TLS_CHACHA20_POLY1305_SHA256, TLS 1.3 only. Classical groups and TLS_AES_128_GCM_SHA256 are implemented and exported for explicit opt-in |

Each integration is a project of its own with its own build, tests and README. Neither is part
of the library build: the C library builds without OpenSSL, the Rust workspace without rustls.

Rust versions: the Rust workspace (`src_rust`) builds with Rust 1.83. `rustls/` does not build
with 1.83, because one of its dependencies needs edition 2024; it builds with 1.85, and its
`Cargo.toml` declares `rust-version = "1.85"`. Versions between were not tried.

Good to know before choosing one:

- For the final standards, current stacks already have post-quantum key exchange themselves:
  OpenSSL 3.5 and later negotiate X25519MLKEM768 by default. The integrations are for running
  that key exchange (and ML-DSA authentication) on this library's implementations, for the
  algorithms the stacks do not have, and for older OpenSSL versions.
- A rustls server does not enforce its own group order among the hybrid groups: the order
  of the client decides (rustls 0.23.49). A default `nc_rustls` server therefore negotiates
  X25519MLKEM768 with a client that lists it first, as OpenSSL 3.5 does by default. To force
  SecP384r1MLKEM1024, list it alone or choose the configuration per ClientHello with
  `rustls::server::Acceptor` (`rustls/README.md`).
- The integrations add the library's algorithms to a stack; the stack still does the
  protocol, the certificate validation and, unless stated otherwise in the integration's
  README, the symmetric cryptography.
- Each README lists exactly which versions were tested and what was not tested.
