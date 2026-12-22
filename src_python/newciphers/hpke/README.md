# newciphers.hpke

Pure-Python port of `nc_hpke` (`../../../include/nc_hpke.h`, `../../../src/hpke`): Hybrid Public
Key Encryption. Standard library only (`hashlib`, `hmac`) plus the packages `newciphers.aead`,
`newciphers.x25519`, `newciphers.ecdh`, `newciphers.mlkem`.

- **RFC 9180** (stable): modes Base, PSK, Auth, AuthPSK; DHKEM over P-256, P-384, X25519
  (three of the five KEMs of the RFC);
  HKDF-SHA256/384/512; AES-128-GCM, AES-256-GCM, ChaCha20Poly1305, export-only. DHKEM(P-521)
  0x0012 and DHKEM(X448) 0x0021 are not implemented: `hpke_suite_is_supported` is false, the
  size lookups return 0, every other function raises `HpkeError` with `ERR_UNSUPPORTED`.
- **PROVISIONAL** (Internet-Drafts, may change): draft-ietf-hpke-pq-05 with
  draft-ietf-hpke-hpke-05, draft-irtf-cfrg-hybrid-kems-12, draft-irtf-cfrg-concrete-hybrid-kems-04
  and RFC 9861: ML-KEM-512/768/1024 (0x0040-0x0042), MLKEM768-P256 0x0050, MLKEM1024-P384 0x0051,
  MLKEM768-X25519 = X-Wing 0x647a; one-stage KDFs SHAKE128 0x0010, SHAKE256 0x0011, TurboSHAKE128
  0x0012, TurboSHAKE256 0x0013 (TurboSHAKE: own Keccak-p[1600, 12] in Python). No Auth modes for
  these KEMs.

Suite tables, rules, limits and what HPKE does not provide: `../../../src/hpke/README.md`.
Outputs are bit-identical to the C library for the same inputs and randomness.

## API

Names are the C names without `nc_`; outputs are returned, errors raise `HpkeError` (a subclass
of `NcError`) whose `.code` is the C return value (`ERR_FAIL`, `ERR_KEY`, `ERR_OPEN`, `ERR_LIMIT`,
`ERR_RNG`, `ERR_UNSUPPORTED`). `None` stands for an empty `info`, `psk`, `psk_id`, `aad`.

- `HpkeSuite(kem, kdf, aead)` (a named tuple; a plain 3-tuple works too), constants `KEM_*`,
  `KDF_*`, `AEAD_*`, `MODE_*`, lookups `hpke_kem_nsecret/nenc/npk/nsk/nrandom/has_auth`,
  `hpke_kdf_nh/is_one_stage`, `hpke_aead_nk/nn/nt`, `hpke_suite_is_supported/is_provisional`
- `hpke_generate_key_pair(kem) -> (pk, sk)`, `hpke_derive_key_pair(kem, ikm) -> (pk, sk)`,
  `hpke_public_from_private(kem, sk)`, `hpke_deserialize_public_key(kem, data)`,
  `hpke_deserialize_private_key(kem, data)`. `ikm` has at least Nsk bytes for every KEM
  (32; 48 for P-384; 64 for ML-KEM); shorter is `ERR_FAIL`, for the DHKEMs also for `ikmE`
  below (RFC 9180 section 7.1.3: "SHOULD have length at least Nsk", enforced here as a
  hardening; see `src/hpke/README.md`)
- `hpke_seal(suite, pkR, info, aad, pt) -> (enc, ct)`, `hpke_open(suite, enc, skR, info, aad, ct) -> pt`
  and `hpke_seal_psk / hpke_open_psk (..., psk, psk_id)`, `hpke_seal_auth (..., skS)` /
  `hpke_open_auth (..., pkS)`, `hpke_seal_auth_psk (..., psk, psk_id, skS)` /
  `hpke_open_auth_psk (..., psk, psk_id, pkS)`
- `hpke_setup_sender(suite, mode, pkR, info=b"", psk=b"", psk_id=b"", skS=None) -> (enc, ctx)`,
  `hpke_setup_sender_derand(suite, mode, pkR, info, psk, psk_id, skS, ikmE)`,
  `hpke_setup_receiver(suite, mode, enc, skR, info=b"", psk=b"", psk_id=b"", pkS=None) -> ctx`
- `HpkeContext`: `seal(aad, pt)`, `open(aad, ct)`, `export(exporter_context, outlen)`, `clear()`,
  properties `role`, `seq`, `suite`; also `hpke_context_seal(ctx, aad, pt)`,
  `hpke_context_open(ctx, aad, ct)`, `hpke_context_export(ctx, outlen, exporter_context)`,
  `hpke_context_clear(ctx)`. A context refuses `copy` and `pickle`.
- building blocks: `hpke_kem_encap_derand(kem, pkR, skS, ikmE) -> (shared_secret, enc)`,
  `hpke_kem_decap(kem, enc, skR, pkS=None)`, `hpke_key_schedule(suite, role, mode, shared_secret,
  info, psk, psk_id, trace=None)`, `HpkeKatTrace`, `hpke_kdf_derive(kdf, outlen, ikm)`

Difference from C: `hpke_setup_sender` returns `(enc, ctx)` (the order of RFC 9180), the C
function has the context as first output. The sequence number is capped at 2^64 - 1 like in C.

## Backend

Wired to the native backend (`__init__.py` ends with `backend.wire(__name__)`): with the
default backend every function is a call of the C library `nc_hpke`, and errors carry the C
return code in `HpkeError.code`. A context made by `hpke_setup_sender`, `hpke_setup_receiver`
or `hpke_key_schedule` is then an `HpkeContext` whose key, base nonce and exporter secret stay
inside a C `nc_hpke_ctx` (wiped by `clear()` and when the object is collected); like the pure
one it refuses `copy.copy`, `copy.deepcopy` and pickling. The private attributes `_key`,
`_base_nonce` and `_exporter_secret` that the vector tests read exist for a native context only
in the mode `native+reference`; the strict mode `native` refuses them, and it refuses to build a
context from raw keys (`HpkeContext(...)`). The pure code runs only with
`NEWCIPHERS_BACKEND=pure`.

## Security statement

Pure Python cannot be made constant-time (big integers, table lookups and the interpreter itself
are data-dependent), and it cannot wipe secrets (`bytes` are immutable; `clear()` only drops the
references). The Python port is for study, testing and interoperability, not for protecting
secrets. Secrets belong to the native backend (`newciphers.backend`), which runs the same
operation in the C library.

## Tests

`NEWCIPHERS_BACKEND=pure python -m unittest tests.test_hpke` (from `src_python`), about 22 s:
the same vector files as the C test (all 64 RFC 9180 vectors with every intermediate value, all
12 vectors of draft-ietf-hpke-pq-05, the TurboSHAKE vectors of RFC 9861 with messages up to
17^4 bytes - 15 of 19; all with `NC_FULL_KAT=1`), KEM 0x647a against `newciphers.hybrid.xwing`,
round trips of all 672 valid suite/mode combinations through the context (single-shot for a
third of them; all with `NC_FULL_KAT=1`), tampering (a sample of the byte positions for the
slow KEMs), cross-suite confusion, PSK rules, limits, invalid keys, roles, failed open,
sequence-number limit, RNG use and failure. Sequence numbers 5 to 254, which the vector file
skips, are reached by setting the private counter (the C and Rust tests send real messages).

`tests/test_hpke_wycheproof.py`: all 367 tests of the twelve Project Wycheproof HPKE files
(`wycheproof_hpke_*.txt`; X25519 and ML-KEM-512/768/1024; encap, decrypt and sequence tests),
none not applicable, about 7 s with the pure backend (`../../../tests/kat/hpke/README.md`).
