# newciphers.mldsa: ML-DSA (FIPS 204) in pure Python

A native port of `../../../src/mldsa` (mldsa-native behind `include/nc_mldsa.h`), written from
FIPS 204 and checked against the C library's vectors. Standard library only (`hashlib` for
SHAKE128 and SHAKE256).

## Security statement

Pure Python cannot be made constant-time (big integers, table lookups and the interpreter
itself are data-dependent). The Python port is for study, testing and interoperability, not
for protecting secrets.

## What is ported

All three parameter sets, as the objects `mldsa_44`, `mldsa_65`, `mldsa_87`:

| Set | NIST category | pk | sk | sig |
|---|---|---|---|---|
| ML-DSA-44 | 2 | 1312 | 2560 | 2420 |
| ML-DSA-65 | 3 | 1952 | 4032 | 3309 |
| ML-DSA-87 | 5 | 2592 | 4896 | 4627 |

| Python | C (`nc_mldsa_<ps>_...`) | Notes |
|---|---|---|
| `keypair() -> (pk, sk)` | `keypair` | one 32-byte RNG request (xi) |
| `sign(msg, sk) -> sig` | `sign` | pure ML-DSA, empty context, hedged (one 32-byte RNG request) |
| `verify(sig, msg, pk) -> bool` | `verify` | |
| `sign_ctx(msg, ctx, sk) -> sig` | `sign_ctx` | context of 0..255 bytes |
| `verify_ctx(sig, msg, ctx, pk) -> bool` | `verify_ctx` | |
| `sign_ctx_deterministic(msg, ctx, sk) -> sig` | `sign_ctx_deterministic` | deterministic variant (rnd = 0^32), no RNG |
| `hash_sign_digest(ph, ctx, hashalg, sk) -> sig` | `hash_sign_digest` | HashML-DSA (Algorithm 4), hedged, on the digest `ph = PH(M)` |
| `hash_sign_digest_deterministic(ph, ctx, hashalg, sk)` | `hash_sign_digest_deterministic` | |
| `hash_verify_digest(sig, ph, ctx, hashalg, pk) -> bool` | `hash_verify_digest` | HashML-DSA (Algorithm 5) |
| `compute_mu(msg, ctx, pk) -> mu` | `compute_mu` | external mu: `H(H(pk) \|\| 0 \|\| len(ctx) \|\| ctx \|\| M)`, 64 bytes |
| `sign_extmu(mu, sk)`, `sign_extmu_deterministic(mu, sk)` | `sign_extmu`, `sign_extmu_deterministic` | Algorithm 7 on a caller-computed mu |
| `verify_extmu(sig, mu, pk) -> bool` | `verify_extmu` | |
| `pk_from_sk(sk) -> pk` | `pk_from_sk` | secret-key validation; raises `NcError` for an inconsistent key |
| `keypair_internal(xi) -> (pk, sk)` | `keypair_internal` | Algorithm 6: key pair from the 32-byte seed |
| `sign_internal(mprime, rnd, sk) -> sig` | `sign_internal` | Algorithm 7 on the formatted M'; all-zero rnd = deterministic |
| `verify_internal(sig, mprime, pk) -> bool` | `verify_internal` | Algorithm 8 |
| `PUBLICKEYBYTES`, `SECRETKEYBYTES`, `BYTES` | `NC_MLDSA_<PS>_*` | |

```python
from newciphers.mldsa import mldsa_65
pk, sk = mldsa_65.keypair()
sig = mldsa_65.sign(b"message", sk)
assert mldsa_65.verify(sig, b"message", pk)
```

The argument order follows the C functions with the output buffers and length arguments
removed. Signatures are detached and always `BYTES` long.

`hashalg` is a member of the enum `Prehash` (same values as `NC_MLDSA_PH_*`): `SHA2_224`,
`SHA2_256`, `SHA2_384`, `SHA2_512`, `SHA2_512_224`, `SHA2_512_256`, `SHA3_224`, `SHA3_256`,
`SHA3_384`, `SHA3_512`, `SHAKE_128` (32-byte digest), `SHAKE_256` (64-byte digest); the ACVP
names (`"SHA2-512/256"` and so on) are accepted as well. As in C, the HashML-DSA functions
take the digest, not the message; a digest of the wrong length raises `NcError`.

```python
import hashlib
from newciphers.mldsa import mldsa_65, Prehash
ph = hashlib.sha512(b"message").digest()
sig = mldsa_65.hash_sign_digest(ph, b"ctx", Prehash.SHA2_512, sk)
assert mldsa_65.hash_verify_digest(sig, ph, b"ctx", Prehash.SHA2_512, pk)
```

Differences from the C API (Python conventions of `PORTING.md`):

- `verify*` return `True` or `False`. A signature of the wrong length is an invalid signature
  and gives `False` (the C functions return the same error code for both).
- A key of the wrong length, a context longer than 255 bytes, an `xi` or `rnd` that is not 32
  bytes, a `mu` that is not 64 bytes, an unknown pre-hash function, a digest of the wrong
  length, a non-bytes argument and an RNG failure raise `NcError`.
- `pk_from_sk` returns the public key and raises `NcError` for an invalid secret key (C: return
  code and zeroized pk).
- Signing with a malformed secret key cannot loop forever: when the 16-bit ExpandMask counter is
  exhausted `NcError` is raised (the C library returns an error at the same point).

Not ported: the optional key-generation pairwise consistency test of the C build
(`NC_MLDSA_KEYGEN_PCT`, a FIPS 140-3 module self-test that is off by default in C as well).

## Tests

`python -m unittest tests.test_mldsa` (from `src_python`), 11 tests, about 80 s in total.

- NIST ACVP vectors from `../tests/kat/mldsa/`, **all 228, all pass**:
  - `mldsa_siggen_ext.txt`: 66 vectors of the ACVP preHash (HashML-DSA, all 12 hash functions
    per set, deterministic and hedged) and externalMu groups. The digest of each preHash
    message is recomputed here with `hashlib` (SHA-512/224 and SHA-512/256 through
    `newciphers.slhdsa.sha512t`, which does not need OpenSSL) and compared with the `ph` field
    the converter stored for the C test. The vectors carry no pk: it comes from `pk_from_sk`.
  - `mldsa_sigver_ext.txt`: 78 vectors, preHash and externalMu, 16 valid and 62 invalid.
  - every deterministic external vector of `mldsa_siggen.txt` is also reproduced through
    `sign_ctx_deterministic` and `compute_mu` + `sign_extmu_deterministic` with a failing RNG
    installed; every keyGen vector also checks `pk_from_sk(sk) == pk`.
  - `mldsa_keygen.txt`: 12 vectors (4 per set), xi -> pk, sk byte-exact.
  - `mldsa_siggen.txt`: 42 vectors (15 / 14 / 13 for ML-DSA-44 / 65 / 87), deterministic and
    hedged, external (pure with context) and internal interface. External vectors run through
    `sign_ctx` with the vector's rnd delivered by the `randombytes` hook, through `sign` when
    the context is empty, and through `sign_internal` on a locally formatted M'. Every
    signature is compared byte for byte and then verified.
  - `mldsa_sigver.txt`: 30 vectors (10 per set), 6 valid and 24 invalid (modified message,
    commitment, z, hint).
- The full set runs by default; nothing is cut, so `NC_FULL_KAT` has no effect here.
- Per set: round trips with contexts of 0, 85 and 255 bytes; rejection of a tampered message,
  signature (challenge, z, hint area), signature length, public key and context; hedged
  signatures differ; the deterministic variant is reproducible; `keypair` and `sign` draw
  exactly 32 bytes each; a 256-byte context, wrong key lengths and an RNG failure raise
  `NcError`.
- Per set: HashML-DSA round trips (all 12 pre-hash functions for ML-DSA-44, three each for the
  larger sets) with wrong OID / digest / context / length rejected and pure-vs-pre-hash domain
  separation; external-mu signatures verify as pure signatures and vice versa; `pk_from_sk`
  rejects a modified rho, tr, t0 and an out-of-range s1; the RNG failure is raised by `keypair`,
  `sign`, `sign_ctx`, `hash_sign_digest` and `sign_extmu`, and the deterministic functions run
  with a failing RNG; signing with an all-ones s1/s2 ends (signature or `NcError`), never hangs.

## Speed

Measured with CPython 3.14 on a loaded desktop machine, so only a rough guide. Signing time
varies with the number of rejection-sampling rounds.

| Set | keypair | sign (mean of 10) | verify |
|---|---|---|---|
| ML-DSA-44 | 35 ms | 0.20 s | 41 ms |
| ML-DSA-65 | 48 ms | 0.27 s | 69 ms |
| ML-DSA-87 | 58 ms | 0.29 s | 81 ms |
