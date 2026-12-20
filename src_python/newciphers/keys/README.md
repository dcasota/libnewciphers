# newciphers.keys: key encodings, encoding layer (pure Python)

Pure-Python port of `src/keys` of the C library (`include/nc_keys.h`), standard library only.
For the standards, the exact handling of the private-key formats and the list of what is not
implemented see `../../../src/keys/README.md`; this file lists what differs.

## What is ported

| Python | C |
|---|---|
| `Alg` (IntEnum, same numbers), `alg_info`, `alg_from_name`, `alg_from_oid`, `ALGS`, `AlgInfo` | `nc_keys_alg`, `nc_keys_alg_*` |
| `der.Reader` (`read`, `expect`, `at_end`), `der.get_uint`, `check_oid`, `get_bits`, `check_tree`, `header`, `tlv` | `nc_keys_der_*` |
| `spki_parse`, `spki_encode`, `spki_decode` | `nc_keys_spki_*` |
| `pkcs8_parse`, `pkcs8_encode`, `pkcs8_decode`, `PrivateKey`, forms `SEED`, `EXPANDED`, `BOTH`, `RAW` | `nc_keys_pkcs8_*` |
| `pem.encode`, `pem.decode`, labels `pem.PUBLIC`, `pem.PRIVATE`, `pem.RAW_PUBLIC`, `pem.RAW_PRIVATE` | `nc_keys_pem_*` |
| `raw_encode`, `raw_decode` (the library's own container, not a standard) | `nc_keys_raw_*` |
| `check.mlkem_import`, `check.mldsa_import`, `check.slhdsa_import` | `nc_keys_<scheme>_import` |

Standards: SubjectPublicKeyInfo (RFC 5280), PKCS#8 / OneAsymmetricKey (RFC 5958), PEM (RFC 7468),
ML-KEM (RFC 9935), ML-DSA (RFC 9881), SLH-DSA (RFC 9909), X25519 (RFC 8410). HQC and the
round-3 candidates have no standard object identifier: `spki_encode` / `pkcs8_encode` raise
`KeysError("unsupported")` for them; only the raw container exists. Ed25519 is not an algorithm
of the library: an Ed25519 key of RFC 8410 passes `spki_parse` / `pkcs8_parse` and is refused by
`spki_decode` / `pkcs8_decode` with `KeysError("unsupported")`.

A PKCS#8 file with version 1 (v2) and no public key is refused with `KeysError("format")` (RFC
5958 section 2), although OpenSSL reads it. `openssl pkey -in key.pem -out key-v1.pem` writes it
again with version 0; see `src/keys/README.md`, "Version and public key".

    from newciphers import keys
    from newciphers.keys import pem, check

    k = keys.pkcs8_decode(pem.decode(pem.PRIVATE, open("key.pem", "rb").read()))
    pk, sk = check.mlkem_import(k)                      # consistency checks, see the C README
    text = pem.encode(pem.PUBLIC, keys.spki_encode(k.alg, pk))

Inputs and outputs are `bytes` (PEM text too; `pem.decode` also takes `str`). Errors are
`KeysError`, a subclass of `newciphers.common.NcError`, with `code` = `"format"`,
`"unsupported"`, `"length"`, `"mismatch"` or `"arg"`.

`newciphers.keys` imports no scheme. `check` imports `newciphers.mlkem` / `mldsa` / `slhdsa`
only when one of its functions is called; the scheme operations then run in whichever backend is
selected.

## Security statement

Pure Python cannot be made constant-time (big integers, table lookups and the interpreter itself
are data-dependent). In particular the PEM code uses the standard `base64` module, which is
**not constant time**, and `bytes` objects cannot be wiped. The Python port is for study,
testing and interoperability, not for protecting secrets. Secrets belong to the C library.

**Backend:** this package is wired to the native backend (`__init__.py` ends with
`_backend.wire(__name__)`). With the default backend every function listed above is one or two
calls of the C library (`nc_keys`, `nc_keys_envelope`, `nc_keys_mlkem` / `_mldsa` / `_slhdsa`):
DER, PEM (the constant-time base64 of the C library), SubjectPublicKeyInfo, PKCS#8, the raw
container, the import checks, and the algorithm table (`alg_info` then returns the rows of the C
library; `keys.keys_alg_at(i)` reads the C table by index and exists only natively). The Python
shapes stay the same: named tuples in, named tuples and `bytes` out, `KeysError` with the name of
the C error code. `der.ctx` / `der.ctx_cons` (macros in C) and `envelope.to_pem` / `from_pem`
(compositions of two wired functions) are the same Python code in every mode. The pure code of
this package runs only with `NEWCIPHERS_BACKEND=pure`.

## Tests

`tests/test_keys.py` reads the same vectors as the C test (`../tests/kat/keys/`, 172 files): RFC
example keys, OpenSSL 3.5.8 samples reproduced byte for byte, malformed inputs with the expected
error code; all 57 ML-KEM / ML-DSA / SLH-DSA private keys go through the import checks. Plus
unit tests, round trips for every algorithm, the raw container and a mutation fuzzer (about
54 000 inputs by default, the C test's number with `NC_FULL_KAT=1`).

    NEWCIPHERS_BACKEND=pure python -m unittest tests.test_keys      # about 20 s

## Key management layer: `envelope` and `hierarchy`

Pure-Python port of `src/keys/nc_keys_envelope.c` and `nc_keys_hierarchy.c`. Format, security
argument, suite table, storage back ends and the list of what is not implemented:
`../../../src/keys/README.md`, part 2.

    from newciphers.keys import envelope as env, hierarchy

    kek = hierarchy.derive(master, "kek", b"tenant-17", epoch=3)          # HKDF, structured info
    c = env.wrap(env.WrapTo.with_kek(kek, b"tenant-17/3"), data_key, key_id=b"file-0042")
    key, info = env.unwrap(env.UnwrapWith(kek=kek), c)
    c2 = env.rewrap(env.UnwrapWith(kek=kek), env.WrapTo.recipient(pk, env.SUITE_DEFAULT), c)
    env.wrapped_parse(c2)        # header only, no key needed

- `envelope`: `wrap`, `unwrap`, `rewrap`, `wrapped_parse`, `kwp_wrap`, `kwp_unwrap`, `to_pem`,
  `from_pem`, `WrapTo.with_kek` / `WrapTo.recipient`, `UnwrapWith`, `WrappedInfo`, `Suite`,
  `SUITE_DEFAULT`, `SUITE_MLKEM1024_P384`, `SUITE_XWING`, `SUITE_MLKEM1024`,
  `SUITE_CLASSICAL_P384`, `SUITE_CLASSICAL_X25519`.
- `hierarchy`: `derive`, `derive_info`, `SHA256`, `SHA384`, `SHA512`.
- Errors: `KeysError` with `code` `"auth"` (wrong key, modified container, or a method that does
  not fit the keys supplied), `"format"`, `"unsupported"`, `"length"`, `"arg"`, `"rng"`.

Which method: for data that must stay secret for a long time, `WrapTo.with_kek` (AES-256-KWP)
is the only wrapping method here that is both a final standard and quantum-safe. For a
recipient key pair, `SUITE_DEFAULT` (also the default argument of `WrapTo.recipient`) is the
strongest named suite, at present `SUITE_MLKEM1024_P384` (MLKEM1024-P384, 0x0051, +
HKDF-SHA384 + AES-256-GCM; draft-ietf-hpke-pq-05 with draft-irtf-cfrg-hybrid-kems-12 and
draft-irtf-cfrg-concrete-hybrid-kems-04). The container records the suite but not the draft
revision. "Default" may name another suite later; code that stores a choice names
`SUITE_MLKEM1024_P384` or `SUITE_XWING`.

The default was X-Wing (`SUITE_XWING`) in earlier revisions. Containers written then still
unwrap (the suite is stored and authenticated in the header). `wrap` with the default suite and
an X-Wing recipient key now raises `KeysError` with code `"arg"`; pass `SUITE_XWING`, or
`rewrap` to a key pair of the new default.

The wrapped-key container is **a format of this library; no independent implementation reads
it**. HPKE suites with ML-KEM or a hybrid KEM are **PROVISIONAL** (Internet-Drafts). The modules
import HPKE, AES-KWP and HKDF only when a function is called. With the native backend `wrap`,
`unwrap`, `rewrap`, `wrapped_parse`, `kwp_wrap`, `kwp_unwrap`, `derive` and `derive_info` are
calls of `nc_keys_envelope` (the key of `rewrap` then never leaves the C library); with
`NEWCIPHERS_BACKEND=pure` the container code is pure Python, not constant time, and `bytes`
cannot be wiped: `rewrap` there keeps the key out of the caller's hands, not out of process
memory.

Command-line tool: `../../../tools/keys/nc_keytool.py` (`inspect`, `wrap`, `unwrap`, `rewrap`,
`derive`).

    NEWCIPHERS_BACKEND=pure python -m unittest tests.test_keys_env      # about 35 s

`tests/test_keys_env.py`: NIST CAVP KWP vectors, the self-generated cross-language vectors
(`../tests/kat/keys/envelope/vectors.txt`), construction against `newciphers.hpke` / `.aead` /
`.kdf`, every octet of a container modified, method mismatches, substitution, re-wrap between
all pairs, a parser fuzzer, and the command-line tool driven in a temporary directory
(including path confinement). `NC_FULL_KAT=1` runs the larger iteration counts.
