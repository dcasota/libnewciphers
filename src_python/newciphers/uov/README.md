# newciphers.uov: UOV in pure Python

Port of `../../../src/uov` (pqov, NIST round-3 code, portable `ref` build). Standard library
only.

## What is ported

| Object (`newciphers.uov`) | C suffix | upstream name | (n, m, GF) | pk | sk | signature |
|---|---|---|---|---:|---:|---:|
| `uov_ip` | `ip` | uov-Ip | 119, 45, GF(256) | 321300 | 278087 | 135 |
| `uov_ip_pkc` | `ip_pkc` | uov-Ip-pkc | 119, 45, GF(256) | 46591 | 278087 | 135 |
| `uov_ip_pkc_skc` | `ip_pkc_skc` | uov-Ip-pkc-skc | 119, 45, GF(256) | 46591 | 32 | 135 |
| `uov_is` | `is` | uov-Is | 160, 64, GF(16) | 412160 | 348704 | 96 |
| `uov_is_pkc` | `is_pkc` | uov-Is-pkc | 160, 64, GF(16) | 66576 | 348704 | 96 |
| `uov_is_pkc_skc` | `is_pkc_skc` | uov-Is-pkc-skc | 160, 64, GF(16) | 66576 | 32 | 96 |
| `uov_iii` | `iii` | uov-III | 193, 72, GF(256) | 1347912 | 1167440 | 209 |
| `uov_iii_pkc` | `iii_pkc` | uov-III-pkc | 193, 72, GF(256) | 189232 | 1167440 | 209 |
| `uov_iii_pkc_skc` | `iii_pkc_skc` | uov-III-pkc-skc | 193, 72, GF(256) | 189232 | 32 | 209 |
| `uov_v` | `v` | uov-V | 259, 96, GF(256) | 3232320 | 2801024 | 275 |
| `uov_v_pkc` | `v_pkc` | uov-V-pkc | 259, 96, GF(256) | 446992 | 2801024 | 275 |
| `uov_v_pkc_skc` | `v_pkc_skc` | uov-V-pkc-skc | 259, 96, GF(256) | 446992 | 32 | 275 |

All twelve parameter sets of `include/nc_uov.h` (= of the round-3 specification). Naming: `is` is a Python keyword, so every set
is exported with a `uov_` prefix. The bare C suffixes exist as well (`ip`, `ip_pkc`,
`ip_pkc_skc`, `is_pkc`, `is_pkc_skc`, and `is_` for `is`), and `PARAMETER_SETS["is"]` maps the
exact C suffix to the object.

```python
from newciphers.uov import uov_ip_pkc_skc as ps
pk, sk = ps.keypair()
sig = ps.sign(b"message", sk)          # detached, fixed length ps.BYTES
assert ps.verify(sig, b"message", pk)  # -> bool
```

- `keypair() -> (pk, sk)`, `sign(msg, sk) -> sig`, `verify(sig, msg, pk) -> bool`
- constants `PUBLICKEYBYTES`, `SECRETKEYBYTES`, `BYTES`
- a key of the wrong length raises `NcError`; a signature of the wrong length is rejected
  (`verify` returns `False`), as in the C library
- GF(256) is the AES field (0x11b), GF(16) is GF(2)[x]/(x^4+x+1), as in pqov round 3

Not ported: upstream's 4-round-AES variants (not built by the C library either).

## How it is done

A batch vector (one field element per equation) is one Python integer; a multiplication by a
constant is one `bytes.translate`, a linear combination sorts its vectors into bins first. The
public-seed PRNG is AES-128-CTR (zero nonce, 32-bit big-endian block counter), taken from
`newciphers.common.aes`; hashing is SHAKE256.

One deliberate difference in method, not in output: the oil system is solved with a plain
Gaussian elimination instead of pqov's constant-time one. A regular system has exactly one
solution and a singular one is detected by both, so signatures are identical (the KAT proves
it). The `pkc_skc` signer leaves `S` implicit, as the C code does.

## Test status

`python -m unittest tests.test_uov` (from `src_python`): **all pass**.

- Known-answer test, the same mechanism as `tests/test_uov.c`: the complete
  `PQCsignKAT_*.rsp` text (100 vectors, seeds and messages from the NIST CTR_DRBG seeded with
  bytes 0..47) is regenerated in memory and its SHA-256 is compared with upstream's
  `../tests/kat/uov/SHA256SUMS`. A match proves all 100 public keys, secret keys and signatures.
  **All six level-1 sets match**; the level-3/5 sets match on their first vectors (see below).
  Every signature is also verified.
- Level 1 (`ip`, `is`; six sets): all 100 vectors are always run (default and `NC_FULL_KAT=1` are
  the same), about one minute per set.
- Levels 3 and 5 (`iii`, `v`; six sets) are 5 to 15 times slower. Default: the first 3 official
  vectors, compared bit-exactly (SHA-256 of pk, sk and sm) with
  `../tests/kat/uov/nc_uov_first_vectors.h`; the C test checks that table in the run that
  reproduces the official whole-file digest. About 7 s (`iii`) and 25 s (`v`) per set.
  `NC_FULL_KAT=1` runs all 100 vectors of these sets against the whole-file digest.
- Round trip, modified message / signature / salt rejected, wrong signature length rejected,
  wrong key lengths raise `NcError`, empty message, and the three key formats of one family
  give the same signature.

Measured (one loaded desktop machine, CPython 3.14):

| Set | keygen | sign | verify | KAT, 100 vectors |
|---|---:|---:|---:|---:|
| `ip` | 0.45 s | 0.02 s | 0.03 s | 53 s |
| `ip_pkc` | 0.39 s | 0.02 s | 0.07 s | 76 s |
| `ip_pkc_skc` | 0.31 s | 0.12 s | 0.11 s | 50 s |
| `is` | 0.53 s | 0.04 s | 0.01 s | 56 s |
| `is_pkc` | 0.60 s | 0.05 s | 0.14 s | 61 s |
| `is_pkc_skc` | 0.42 s | 0.19 s | 0.17 s | 65 s |

The whole test file runs in about 6.5 minutes.

## Security statement

Pure Python cannot be made constant-time (big integers, table lookups and the interpreter
itself are data-dependent). The Python port is for study, testing and interoperability, not
for protecting secrets.
