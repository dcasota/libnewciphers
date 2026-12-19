# newciphers.snova: SNOVA in pure Python

Port of `../../../src/snova` (SNOVA v3.1, NIST round 3; q = 16, l = 4, public key expanded
with SHAKE). Standard library only.

## What is ported

| Object (`newciphers.snova`) | C prefix | (v, o, q, l, r, m1) | pk | sk | signature |
|---|---|---|---:|---:|---:|
| `snova_i_k` | `nc_snova_i_k_` | 29, 3, 16, 4, 8, 5 | 376 | 96 | 528 |
| `snova_i_b` | `nc_snova_i_b_` | 27, 4, 16, 4, 6, 5 | 656 | 96 | 388 |
| `snova_i_s` | `nc_snova_i_s_` | 27, 5, 16, 4, 4, 5 | 1016 | 96 | 272 |
| `snova_iii_k` | `nc_snova_iii_k_` | 38, 4, 16, 4, 8, 7 | 912 | 96 | 688 |
| `snova_iii_b` | `nc_snova_iii_b_` | 38, 5, 16, 4, 6, 7 | 1416 | 96 | 532 |
| `snova_iii_s` | `nc_snova_iii_s_` | 38, 6, 16, 4, 5, 7 | 2032 | 96 | 456 |
| `snova_v_k` | `nc_snova_v_k_` | 40, 4, 16, 5, 8, 6 | 1216 | 96 | 896 |
| `snova_v_b` | `nc_snova_v_b_` | 40, 5, 16, 5, 6, 6 | 1891 | 96 | 691 |
| `snova_v_s` | `nc_snova_v_s_` | 40, 6, 16, 5, 5, 6 | 2716 | 96 | 591 |

All nine parameter sets of `include/nc_snova.h` (the SHAKE sets of SNOVA v3.1, levels 1, 3, 5;
l = 4 or 5). The short names `i_k` ... `v_s` and `PARAMETER_SETS` refer to the same objects.

```python
from newciphers.snova import snova_i_s
pk, sk = snova_i_s.keypair()
sig = snova_i_s.sign(b"message", sk)          # detached, fixed length snova_i_s.BYTES
assert snova_i_s.verify(sig, b"message", pk)  # -> bool
```

- `keypair() -> (pk, sk)`, `sign(msg, sk) -> sig`, `verify(sig, msg, pk) -> bool`
- constants `PUBLICKEYBYTES`, `SECRETKEYBYTES`, `BYTES`
- a key of the wrong length raises `NcError`; a signature of the wrong length is rejected
  (`verify` returns `False`), as in the C library
- as in `nc_snova_api.c`: 48 random bytes for the key pair (16 public seed, 32 private seed),
  16 random bytes of salt per signature, message digest = SHAKE256(m, 64 bytes)

Not ported: the `_AES` variants (not in the C library either), and upstream's
expanded-key API (`sk_expand`, `pk_expand` are done inside `sign` and `verify`).

## How it is done

`snova_opt.c` is a bitsliced, table-driven implementation; this port computes the same maps
with plain linear algebra over GF(16): rows are nibble-packed Python integers, linear
combinations sort their rows into 16 bins. The signature is "whipped" with the powers of S,
the quadratic part is `W^t P W`, and `A`, `B`, `q1 q2` are applied as in `apply_E`. The
coefficient matrix of the oil system is built from the same formulas as `gen_gauss`. It is
solved with a plain Gaussian elimination: a regular system has one solution and a singular one
makes both implementations retry with the next counter, so signatures are identical.

`_tables.py` holds the fixed tables `A`, `B`, `q1[a]*q2[b]` and the powers of S. It is a
transcription of `src/snova/upstream/abq/abq_snova_i_*.h`, `abq_opt_i_*.h` and `abq_snova.h`,
produced by a script that also checked `q12[a][b] = q1[a] * q2[b]` against the C tables.

## Test status

`python -m unittest tests.test_snova` (from `src_python`): **all pass**.

- Known-answer test, default run: `../tests/kat/snova/PQCsignKAT_<name>_first3.rsp` for all nine
  sets, read and seeded as `tests/test_snova.c` does (NIST AES-256 CTR_DRBG per vector, `keypair`
  then `sign`). pk, sk and sm = sig || msg are compared byte for byte, then the signature is
  verified. Result: 3/3 for every set. (The level-I files are trimmed copies of the official
  files; the level-III/V files were written by the C test from the build whose whole-file digests
  match the official ones.)
- `NC_FULL_KAT=1`: all 100 official vectors of every set; the complete `.rsp` text is regenerated
  and its SHAKE256 digest (24 bytes) is compared with `../tests/kat/snova/KATs` (upstream
  `dist/KATs`). About 1 to 3 minutes per set.
- Round trip (3 key pairs per set), modified message / signature / salt / public key rejected,
  wrong signature length rejected, wrong key lengths raise `NcError`, empty message.

Measured (one loaded desktop machine, CPython 3.14):

| Set | keygen | sign | verify | KAT (3 vectors) |
|---|---:|---:|---:|---:|
| SNOVA_I_K | 0.06 s | 0.43 s | 0.10 s | 1.1 s |
| SNOVA_I_B | 0.07 s | 0.36 s | 0.09 s | 1.0 s |
| SNOVA_I_S | 0.04 s | 0.24 s | 0.06 s | 0.8 s |

The whole test file runs in about 10 s.

## Security statement

Pure Python cannot be made constant-time (big integers, table lookups and the interpreter
itself are data-dependent). The Python port is for study, testing and interoperability, not
for protecting secrets.
