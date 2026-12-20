# nc_keys (Rust): key encodings, encoding layer

Native Rust port of `src/keys` of the C library (`include/nc_keys.h`). Safe Rust
(`#![forbid(unsafe_code)]`), depends on `nc_common` only. For the standards, the exact handling
of the private-key formats and the list of what is not implemented see `../../src/keys/README.md`;
this file lists what differs.

## What is ported

| Rust | C |
|---|---|
| `Alg` (`#[repr(u16)]`, same numbers), `Alg::info/from_id/from_name/from_oid`, `ALGS`, `AlgInfo`, `Kind`, `SkFormat` | `nc_keys_alg`, `nc_keys_alg_*` |
| `der::Reader` (`read`, `expect`, `at_end`), `der::get_uint`, `check_oid`, `get_bits`, `check_tree`, `tlv_len`, `put_header` | `nc_keys_der_*` |
| `spki_parse`, `spki_encode`, `spki_decode`, `SpkiRaw` | `nc_keys_spki_*` |
| `pkcs8_parse`, `pkcs8_encode`, `pkcs8_decode`, `Pkcs8Raw`, `PrivateKey`, `Form` | `nc_keys_pkcs8_*` |
| `pem::encode`, `pem::decode`, `pem::encoded_len`, labels `pem::PUBLIC`, `PRIVATE`, `RAW_PUBLIC`, `RAW_PRIVATE` | `nc_keys_pem_*` |
| `raw_encode`, `raw_decode` (the library's own container, not a standard) | `nc_keys_raw_*` |
| `check::mlkem_import`, `check::mldsa_import`, `check::slhdsa_import` (cargo features) | `nc_keys_<scheme>_import` |

Standards: SubjectPublicKeyInfo (RFC 5280), PKCS#8 / OneAsymmetricKey (RFC 5958), PEM (RFC 7468),
ML-KEM (RFC 9935), ML-DSA (RFC 9881), SLH-DSA (RFC 9909), X25519 (RFC 8410). HQC and the
round-3 candidates have no standard object identifier: `spki_encode` / `pkcs8_encode` return
`NcError::Unsupported` for them; only the raw container exists. Ed25519 is not an algorithm of
the library: an Ed25519 key of RFC 8410 passes `spki_parse` / `pkcs8_parse` and is refused by
`spki_decode` / `pkcs8_decode` with `NcError::Unsupported`.

A PKCS#8 file with version 1 (v2) and no public key is refused with `NcError::InvalidInput` (RFC
5958 section 2), although OpenSSL reads it. `openssl pkey -in key.pem -out key-v1.pem` writes it
again with version 0; see `src/keys/README.md`, "Version and public key".

Errors (`nc_common::NcError`): `InvalidInput` = malformed DER / PEM or invalid argument,
`Unsupported` = unknown OID or no standard encoding, `InvalidLength` = wrong key length,
`VerificationFailed` = consistency check failed, `Rng` = RNG failure in the ML-KEM pairwise test.

Decoders borrow from the input (`&[u8]`), encoders return owned buffers of exactly the final
size (no reallocation that would leave copies of a key behind). Encoders of private-key material
(`pkcs8_encode`, `raw_encode`, the private keys of the import functions) return `Secret`, which
wipes its memory on drop. `pem::encode` and `pem::decode` return `Vec<u8>`: wrap the result in
`Secret::new` when it belongs to a private key.

## Optional scheme checks

The checks that need the scheme are behind cargo features, off by default, so the crate itself
has no dependency beyond `nc_common`:

    nc_keys = { path = "../nc_keys", features = ["mlkem", "mldsa", "slhdsa"] }

`mlkem` pulls in `nc_mlkem`, `mldsa` `nc_mldsa`, `slhdsa` `nc_slhdsa`. What they check is the
same as in C (seed against expanded key bytewise, hash check and pairwise test for an
expanded-only ML-KEM key, `pk_from_sk` for ML-DSA, PK.root for SLH-DSA, public key if present).

## Constant time

The structure of the C code is kept: the DER code looks at tags and lengths only, base64 maps
characters by arithmetic and masks (no table indexed by secret data), control flow in the PEM
decoder depends only on the class of a character, comparisons of key material use
`nc_common::ct::ct_eq`. The Rust port has NOT been checked with Valgrind or dudect (the C code
was, see the C README). Memory that the caller passes in or receives as plain `Vec<u8>` is the
caller's to wipe.

## Tests

`tests/kat.rs` reads the same vectors as the C test (`../../tests/kat/keys/`, manifests
`rfc.txt`, `openssl.txt`, `negative.txt`: 172 files): RFC example keys, OpenSSL 3.5.8 samples
reproduced byte for byte, malformed inputs with the expected error; unit tests, round trips for
every algorithm, the raw container and the mutation fuzzer (about 148 000 inputs; nothing may
panic, and whatever is accepted re-encodes to itself).

    CARGO_TARGET_DIR=<dir> cargo test -p nc_keys -j2 --release
    CARGO_TARGET_DIR=<dir> cargo test -p nc_keys -j2 --release --features mlkem,mldsa,slhdsa

The second form also runs all 57 ML-KEM / ML-DSA / SLH-DSA private keys of the vector set
through the import checks (including the inconsistent keys of RFC 9935 C.4.1 and RFC 9881 C.4).

## Key management layer (cargo feature `envelope`)

    nc_keys = { path = "../nc_keys", features = ["envelope"] }

Off by default; pulls in `nc_hpke`, `nc_aead`, `nc_kdf`, `nc_hash`. Port of
`src/keys/nc_keys_envelope.c` and `nc_keys_hierarchy.c`; format, security argument, suite table,
storage back ends and the list of what is not implemented: `../../src/keys/README.md`, part 2.

- `envelope::{wrap, unwrap, rewrap, wrapped_parse, kwp_wrap, kwp_unwrap}`, `WrapTo`
  (`Kek` / `Recipient`), `UnwrapWith`, `Meta`, `WrappedInfo`, `Suite`, `SUITE_DEFAULT`,
  `SUITE_MLKEM1024_P384`, `SUITE_XWING`, `SUITE_MLKEM1024`, `SUITE_CLASSICAL_P384`,
  `SUITE_CLASSICAL_X25519`, `PEM_WRAPPED`.
- `hierarchy::{derive, derive_info, DeriveHash}`.

The wrapped-key container is **a format of this library; no independent implementation reads
it**. HPKE suites with ML-KEM or a hybrid KEM are **PROVISIONAL** (Internet-Drafts).

Which method: for data that must stay secret for a long time, `WrapTo::Kek` (AES-256-KWP) is
the only wrapping method here that is both a final standard and quantum-safe. For a recipient
key pair, `SUITE_DEFAULT` is the strongest named suite, at present `SUITE_MLKEM1024_P384`
(MLKEM1024-P384, 0x0051, + HKDF-SHA384 + AES-256-GCM; draft-ietf-hpke-pq-05 with
draft-irtf-cfrg-hybrid-kems-12 and draft-irtf-cfrg-concrete-hybrid-kems-04). The container
records the suite but not the draft revision. "Default" may name another suite later; code that
stores a choice names `SUITE_MLKEM1024_P384` or `SUITE_XWING`.

The default was X-Wing (`SUITE_XWING`) in earlier revisions. Containers written then still
unwrap (the suite is stored and authenticated in the header). `wrap` with `SUITE_DEFAULT` and an
X-Wing recipient key now returns `InvalidInput`; name `SUITE_XWING`, or `rewrap` to a key pair
of the new default.

Errors: `VerificationFailed` = wrong key, modified container, or a container whose method does
not fit the keys supplied (C: `NC_KEYS_ERR_AUTH`); `InvalidInput` = malformed container or bad
argument; `Unsupported`; `InvalidLength`; `Rng`. Unwrapped keys and derived keys are returned
as `Secret` (wiped on drop). `rewrap` keeps the key in a `Secret` between the two halves; unlike
the C function it allocates. Not measured for constant time.

    CARGO_TARGET_DIR=<dir> cargo test -p nc_keys -j2 --release --features envelope

`tests/envelope.rs`: NIST CAVP KWP vectors, the self-generated cross-language vectors
(`tests/kat/keys/envelope/vectors.txt`: unwrap, octet-identical re-creation from the recorded
RNG output, 52 negative containers, 11 derivations), construction against `nc_hpke` / `nc_aead` /
`nc_kdf`, every octet of a container modified, method mismatches, substitution, re-wrap between
all pairs, a parser fuzzer.
