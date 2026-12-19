# Test vectors of nc_keys

All files are PEM text. Three manifests say what each file is and what a decoder must do with
it; the C, Rust and Python tests read the same manifests.

    <file> <kind> <alg> <form> <expect> <pair> # <source / what was changed>

- `kind`: `pub` (label `PUBLIC KEY`, SubjectPublicKeyInfo) or `priv` (label `PRIVATE KEY`,
  PKCS#8 / OneAsymmetricKey).
- `alg`: library name of the algorithm (`mlkem_768`), `-` if it is not one of this library.
- `form`: `seed`, `expanded`, `both` (ML-KEM, ML-DSA), `raw` (SLH-DSA, X25519), `-`.
- `expect`:
  - `ok`: decodes; algorithm and form as stated; encoding the result again gives the same DER
    octets and (for the directories in strict PEM layout) the same PEM text; with the scheme
    available, the import check passes and the derived public key equals the one in `pair`.
  - `mismatch`: the encoding is valid (decodes and re-encodes as above), but the scheme's import
    check must reject the key.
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
not a verbatim copy. The Ed25519 examples of section 10 (Ed25519 is not an algorithm of this
library) exercise the generic parser, including the attributes and publicKey fields. The keys of
appendix A ("Invalid Encodings") must be rejected: one is BER with indefinite lengths (valid
BER; this library reads DER only), the other three tag the publicKey field 0xA1 instead of 0x81.

The certificates of the appendices are not used (X.509 is not implemented).

## openssl.txt: interoperability samples (34 files)

`openssl-3.5.8/`: generated on the development machine with
`OpenSSL 3.5.8 25 Aug 2026 (Library: OpenSSL 3.5.8 25 Aug 2026)`, platform mingw64 (Git Bash):

    openssl genpkey -algorithm ML-KEM-768 -out mlkem_768_both.pem          # OpenSSL's default: "both"
    openssl pkey -in mlkem_768_both.pem -provparam ml-kem.output_formats=seed-only -out mlkem_768_seed.pem
    openssl pkey -in mlkem_768_both.pem -provparam ml-kem.output_formats=priv-only -out mlkem_768_expanded.pem
    openssl pkey -in mlkem_768_both.pem -pubout -out mlkem_768_pub.pem
    # the same for ML-KEM-512, ML-KEM-1024 and (with ml-dsa.output_formats) ML-DSA-44/65/87
    openssl genpkey -algorithm SLH-DSA-SHA2-128s -out slhdsa_sha2_128s_priv.pem
    openssl pkey -in slhdsa_sha2_128s_priv.pem -pubout -out slhdsa_sha2_128s_pub.pem
    # the same for SLH-DSA-SHAKE-128f, SLH-DSA-SHA2-192f, SLH-DSA-SHAKE-256s and X25519

These are throw-away keys made for this test. The tests check that the decoder accepts every
file, that the encoder reproduces it byte for byte (DER and PEM text), that the three forms of
one key are consistent and that the private key yields the public key OpenSSL wrote.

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
(fixed seed, deterministic). The wrapped-key container is a format of this library; no
independent implementation reads it, so these vectors show that the C, Rust and Python code
agree with each other - nothing more. The layers below have their own standard vectors (AES-KWP:
NIST CAVP in `../aead`; HPKE: RFC 9180 and draft vectors in `../hpke`; HKDF: `../kdf`).

Records are separated by blank lines, values are hex unless they are numbers:

- `Kind = wrap` (17): method, suite, algorithm and form of the key, identifiers, the secrets
  (`Kek` or `Sk`, `Psk`, `PskId`), the key, `Rng` = the octets the RNG returned while wrapping,
  and the container. Every port must unwrap the container to `Key` and must produce the
  identical container when its RNG returns `Rng`.
- `Kind = negative` (52): a mutated container; unwrapping it with the secrets of the record
  named by `Base` must fail with `Expect` (`auth`, `format` or `unsupported`). Downgrade,
  substitution and truncation attempts.
- `Kind = derive` (11): key hierarchy inputs, the `info` octets and the derived key.

The keys in these records are test material. The suites with ML-KEM or a hybrid KEM follow
Internet-Drafts (PROVISIONAL): if `nc_hpke` moves to a later draft, this file must be
regenerated.
