# Test vectors of nc_keys

All files are PEM text. Three manifests say what each file is and what a decoder must do with
it; the C, Rust and Python tests read the same manifests.

    <file> <kind> <alg> <form> <expect> <pair> # <source / what was changed>

- `kind`: `pub` (label `PUBLIC KEY`, SubjectPublicKeyInfo) or `priv` (label `PRIVATE KEY`,
  PKCS#8 / OneAsymmetricKey).
- `alg`: library name of the algorithm (`mlkem_768`), `-` if it is not one of this library.
- `form`: `seed`, `expanded`, `both` (ML-KEM, ML-DSA), `raw` (SLH-DSA, X25519, Ed25519), `-`.
- `expect`:
  - `ok`: decodes; algorithm and form as stated; encoding the result again gives the same DER
    octets and (for the directories in strict PEM layout) the same PEM text; with the scheme
    available, the import check passes and the derived public key equals the one in `pair`.
  - `mismatch`: the encoding is valid (decodes and re-encodes as above), but the scheme's import
    check must reject the key.
  - `attrs`: a valid key that carries an `attributes` field: it decodes (algorithm and form as
    stated, `has_attributes` set, `publicKey` present and equal to the key in `pair`); the
    encoder refuses to write it with attributes, and without them writes a shorter encoding
    that decodes to the same private and public key.
  - `format`: the PEM armour is fine, the DER structure must be rejected as malformed.
  - `length`: the structure is fine, a key has the wrong length for its algorithm.
  - `unsupported`: a well-formed structure of an algorithm this library does not have (the
    generic parser accepts it, the typed decoder reports "unsupported").
  - `pem`: the PEM text itself must be rejected.
- `pair`: the public key file that belongs to a private key, or `-`.

## rfc.txt: examples of the standards (41 files)

Extracted from the RFC text files with `src/keys/tools/extract_rfc_vectors.py`; every PEM block
is copied verbatim (only the indentation of the RFC is removed).

| Directory | Source | Content |
|---|---|---|
| `rfc9935/` | <https://www.rfc-editor.org/rfc/rfc9935.txt> (RFC 9935, March 2026), appendix C | ML-KEM-512/768/1024: private key in seed, expanded and both form (C.1), public keys (C.2), four inconsistent ML-KEM-512 private keys (C.4.1) |
| `rfc9881/` | <https://www.rfc-editor.org/rfc/rfc9881.txt> (RFC 9881), appendix C | ML-DSA-44/65/87: private key in seed, expanded and both form (C.1), public keys (C.2), three inconsistent ML-DSA-44 private keys (C.4) |
| `rfc9909/` | <https://www.rfc-editor.org/rfc/rfc9909.txt> (RFC 9909), appendix C.1, C.2 | SLH-DSA-SHA2-128s public and private key (the RFC has examples for this one parameter set only) |
| `rfc8410/` | <https://www.rfc-editor.org/rfc/rfc8410.txt> (RFC 8410), section 10 and appendix A | see below |

RFC 8410 has no stand-alone X25519 key, only an X25519 certificate (section 10.2). Its
SubjectPublicKeyInfo (44 octets at offset 115 of the certificate, as the RFC's own dump shows) is
cut out and re-armoured as `rfc8410/x25519_pub_from_cert.pem`: the only file in `rfc.txt` that is
not a verbatim copy. The Ed25519 examples of section 10 are decoded as keys of `nc_ed25519`: the
public key of section 10.1, the private key of section 10.3 (`ok`) and the same private key
"encoded with an attribute and the public key" (`attrs`). The tests also compare the decoded
octets with the values printed in the RFC (private key `D4 EE 72 DB ... 58 42`, public key
`19 BF 44 09 ... 66 E1`); that the two belong together is checked by the tests of `nc_ed25519`,
because `nc_keys` does no arithmetic. The keys of
appendix A ("Invalid Encodings") must be rejected: one is BER with indefinite lengths (valid
BER; this library reads DER only), the other three tag the publicKey field 0xA1 instead of 0x81.

The certificates of the appendices are not used (X.509 is not implemented).

## openssl.txt: interoperability samples (36 files)

`openssl-3.5.8/`: generated on the development machine with
`OpenSSL 3.5.8 25 Aug 2026 (Library: OpenSSL 3.5.8 25 Aug 2026)`, platform mingw64 (Git Bash):

    openssl genpkey -algorithm ML-KEM-768 -out mlkem_768_both.pem          # OpenSSL's default: "both"
    openssl pkey -in mlkem_768_both.pem -provparam ml-kem.output_formats=seed-only -out mlkem_768_seed.pem
    openssl pkey -in mlkem_768_both.pem -provparam ml-kem.output_formats=priv-only -out mlkem_768_expanded.pem
    openssl pkey -in mlkem_768_both.pem -pubout -out mlkem_768_pub.pem
    # the same for ML-KEM-512, ML-KEM-1024 and (with ml-dsa.output_formats) ML-DSA-44/65/87
    openssl genpkey -algorithm SLH-DSA-SHA2-128s -out slhdsa_sha2_128s_priv.pem
    openssl pkey -in slhdsa_sha2_128s_priv.pem -pubout -out slhdsa_sha2_128s_pub.pem
    # the same for SLH-DSA-SHAKE-128f, SLH-DSA-SHA2-192f, SLH-DSA-SHAKE-256s, X25519 and ED25519

These are throw-away keys made for this test. The tests check that the decoder accepts every
file, that the encoder reproduces it byte for byte (DER and PEM text), that the three forms of
one key are consistent and that the private key yields the public key OpenSSL wrote (the last
check needs an import function of `nc_keys`, which exists for ML-KEM, ML-DSA and SLH-DSA; for
X25519 and Ed25519 the key pair is decoded and re-encoded only).

## negative.txt: self-made inputs (97 files)

`negative/` (88 files) and `variant/` (9 files) come from **no standard**. They are written by
`src/keys/tools/make_negative_vectors.py`, which mutates the RFC example keys above with its own
few lines of DER and base64 handling (it uses nothing of the library); each manifest line says
what was changed. `negative/`: malformed DER (lengths, tags, versions, OIDs, the private-key
CHOICE, public-key fields) and malformed PEM (labels, alphabet, padding, non-canonical bits, text
around the block). `variant/`: the RFC 9935 ML-KEM-512 seed key in unusual but valid PEM
layouts (CRLF, CR, one line, 76 columns, one character per line, blank lines, trailing white
space), which must be accepted.

## envelope/vectors.txt: wrapped-key container and key hierarchy (SELF-GENERATED)

Written by `src/keys/tools/gen_envelope_vectors.py` with the **Python port of this library**
(fixed seeds, deterministic). The wrapped-key container is a format of this library; no
independent implementation reads it, so these vectors show that the C, Rust and Python code
agree with each other - nothing more. The layers below have their own standard vectors (AES-KWP:
NIST CAVP in `../aead`; HPKE: RFC 9180 and draft vectors in `../hpke`, among them vectors of
draft-ietf-hpke-pq-05 for MLKEM1024-P384; HKDF: `../kdf`).

How the file is made and checked (the same procedure before and after the change of the
default suite):

1. `cd src_python && NEWCIPHERS_BACKEND=pure python ../src/keys/tools/gen_envelope_vectors.py`:
   the pure-Python port wraps with an RNG hook that returns octets of a seeded generator and
   records them (`Rng`), unwraps every container again, and checks that every negative
   container fails with the recorded error. Running it twice gives the same file.
2. The C test (`tests/test_keys_env.c`), the Rust test (`src_rust/nc_keys/tests/envelope.rs`)
   and the Python tests (`src_python/tests/test_keys_env.py`, also with the native backend)
   read the file: each unwraps every container and reproduces it octet for octet from `Rng`.
   None of them wrote the file they check, except the pure-Python port; agreement of C and
   Rust with it is the evidence.

Regenerated on 2026-12-19, when the default HPKE suite of `nc_keys` changed from X-Wing
(0x647a) to MLKEM1024-P384 (0x0051):

- Records named `hpke-default-*` follow `SUITE_DEFAULT`, so they are MLKEM1024-P384 containers
  now, and the 38 negative records derived from them changed with them.
- The three X-Wing containers of the former default are kept under the names `hpke-xwing-*`.
  They are **octet for octet the former `hpke-default-*` records** (same keys, same `Rng`, same
  container; the PSK identifier of the third one therefore still reads
  `psk hpke-default-psk-opaque-64`): a container written under the former default still
  unwraps. Eleven negative records were added for X-Wing under its own name; with
  `hpke-kem-xwing-to-mlkem768`, which keeps its X-Wing base, that makes twelve.
- Two records pin the new suite by name (`hpke-mlkem1024-p384-*`).
- Two seeded generators: the first (seed 20261220) feeds every record that existed before, in
  the old order, so that all of those keep their octets (the 17 former containers, the 17
  negative KWP records and the 11 derivations are unchanged; checked against the previous file
  record by record); the second (seed 20261219) feeds the five containers that were added.

Records are separated by blank lines, values are hex unless they are numbers:

- `Kind = wrap` (22): method, suite, algorithm and form of the key, identifiers, the secrets
  (`Kek` or `Sk`, `Psk`, `PskId`), the key, `Rng` = the octets the RNG returned while wrapping,
  and the container. Every port must unwrap the container to `Key` and must produce the
  identical container when its RNG returns `Rng`.
- `Kind = negative` (67): a mutated container; unwrapping it with the secrets of the record
  named by `Base` must fail with `Expect` (`auth`, `format` or `unsupported`). Downgrade,
  substitution and truncation attempts.
- `Kind = derive` (11): key hierarchy inputs, the `info` octets and the derived key.

The keys in these records are test material. The suites with ML-KEM or a hybrid KEM follow
Internet-Drafts (PROVISIONAL): if `nc_hpke` moves to a later draft, this file must be
regenerated.
