# newciphers.qruov: QR-UOV in pure Python

Port of `../../../src/qruov` (QR-UOV round-3 reference code, `ref` build, with the
libnewciphers leak-free signing mode). Standard library only.

## What is ported

| Object (`newciphers.qruov`) | C suffix | (q, L, v, m) | pk | sk | signature |
|---|---|---|---:|---:|---:|
| `qruov_1q127l3_aes` | `1q127l3_aes` | 127, 3, 156, 54 | 24256 | 32 | 200 |
| `qruov_1q127l3_shake` | `1q127l3_shake` | 127, 3, 156, 54 | 24256 | 32 | 200 |
| `qruov_1q127l10_aes` | `1q127l10_aes` | 127, 10, 540, 60 | 11041 | 32 | 541 |
| `qruov_1q127l10_shake` | `1q127l10_shake` | 127, 10, 540, 60 | 11041 | 32 | 541 |
| `qruov_1q31l3_aes` | `1q31l3_aes` | 31, 3, 165, 60 | 23641 | 32 | 157 |
| `qruov_1q31l3_shake` | `1q31l3_shake` | 31, 3, 165, 60 | 23641 | 32 | 157 |
| `qruov_1q31l10_aes` | `1q31l10_aes` | 31, 10, 600, 70 | 12266 | 32 | 435 |
| `qruov_1q31l10_shake` | `1q31l10_shake` | 31, 10, 600, 70 | 12266 | 32 | 435 |
| `qruov_1q7l10_aes` | `1q7l10_aes` | 7, 10, 740, 100 | 20641 | 32 | 331 |
| `qruov_1q7l10_shake` | `1q7l10_shake` | 7, 10, 740, 100 | 20641 | 32 | 331 |

All ten parameter sets of `include/nc_qruov.h` (`_aes` / `_shake` = public-seed expansion with
AES-128-CTR / SHAKE128). The C suffixes start with a digit, so the objects carry a `qruov_`
prefix; `PARAMETER_SETS` maps the exact C suffix to the object.

```python
from newciphers.qruov import qruov_1q127l3_aes as ps
pk, sk = ps.keypair()
sig = ps.sign(b"message", sk)                       # leak-free signing, the library default
sig2 = ps.sign(b"message", sk, spec_compat=True)    # exact round-3 procedure (official KATs)
assert ps.verify(sig, b"message", pk) and ps.verify(sig2, b"message", pk)
```

- `keypair() -> (pk, sk)`, `sign(msg, sk, spec_compat=False) -> sig`,
  `verify(sig, msg, pk) -> bool`; constants `PUBLICKEYBYTES`, `SECRETKEYBYTES`, `BYTES`
- a key of the wrong length raises `NcError`; a signature of the wrong length, a non-canonical
  signature vector or a coefficient equal to q is rejected (`verify` returns `False`)

## The two signing modes

- **Default (leak-free), as the C library signs by default.** A rank-deficient oil system is
  never used: `sign` draws a fresh vinegar seed with `randombytes(32)` and tries again, at most
  64 attempts (`nc_qruov_api.c`, `qruov_common_sign_solve_oil`). With full rank the first salt
  is always consistent.
- **`spec_compat=True`, as the C library built with `-DNC_QRUOV_SPEC_COMPAT=ON`.** The exact
  round-3 procedure: a system of rank >= m - delta is kept and salts are squeezed from
  SHAKE256(seed_r) until the target is consistent. This mode reproduces the official KATs.

Key generation and verification are the same in both modes. For the same random bytes both
modes return the same signature unless the first vinegar gives a rank-deficient system (about
1/q of the cases: 1 to 8 of 100 KAT vectors for q = 127 and 31, 14 to 25 of 100 for q = 7).

## How it is done

The scheme works over R = F_q[x]/(x^L - fc x^fe - fc0). An element of R is a Python integer
with one slot per coefficient (Kronecker substitution), a vector is one integer with one entry
slot per element, wide enough for an unreduced product. A matrix-vector product is a sum of
(small integer) x (big integer) products, and the reductions modulo q (a Mersenne prime) and
modulo the ring polynomial are done on all slots at once with masks and shifts. Rejection
sampling is done with `bytes.translate`, `split` and `join`. The LU decomposition, the
consistency check and the solution sampling of `linsys.c` are ported step by step (without
the masking), because with a rank-deficient system the result depends on them.

Each object keeps the expansion of the last public seed it used (public data, up to about
4 MB for q7/L10), so `sign` and `verify` after `keypair` do not expand it again.

## Test status

`python -m unittest tests.test_qruov` (from `src_python`): **all pass**, default and
`NC_FULL_KAT=1`.

- Known-answer test, the mechanism of `tests/test_qruov.c` in its spec-exact build
  (`test_qruov_spec`): the complete `PQCsignKAT_32.rsp` text (100 vectors) is regenerated with
  `keypair()` and `sign(..., spec_compat=True)` and its SHA-256 is compared with upstream's
  `../tests/kat/qruov/KAT_SHA256SUMS.txt`. A match proves all 100 public keys, secret keys and
  signatures. **With `NC_FULL_KAT=1` all ten sets match.**
- The default (leak-free) signer has no reference vectors; the C test of the default build
  runs without KAT too (`test_qruov --no-kat`). Here it is run on the same random bytes as the
  spec signer: the signatures must be equal when no vinegar was resampled, different otherwise,
  and must verify. Checked on all 100 vectors of all ten sets with `NC_FULL_KAT=1` (60
  resampled signatures in total), on the first 10 (or 2) vectors by default.
- Round trip in both modes, modified message / salt / signature / public seed rejected, wrong
  signature length rejected, negated (non-canonical) signature and coefficients equal to q
  rejected, wrong key lengths raise `NcError`, empty message.

**N by default.** The reference is a hash of the whole file, so a set is either run in full or
not compared with the C library at all:

| Set | default run | full KAT (`NC_FULL_KAT=1`), 100 vectors |
|---|---|---:|
| `1q127l3_aes` | full, 100 vectors | 93 s |
| `1q127l3_shake` | full, 100 vectors | 110 s |
| `1q31l3_aes` | full, 100 vectors | 84 s |
| `1q31l3_shake` | full, 100 vectors | 87 s |
| `1q127l10_aes` | N = 2, self-consistency only | 179 s |
| `1q127l10_shake` | N = 2, self-consistency only | 141 s |
| `1q31l10_aes` | N = 2, self-consistency only | 313 s |
| `1q31l10_shake` | N = 2, self-consistency only | 252 s |
| `1q7l10_aes` | N = 2, self-consistency only | 427 s |
| `1q7l10_shake` | N = 2, self-consistency only | 283 s |

The full times include the leak-free signer on every vector. For the six L = 10 sets the
default run proves nothing about bit-exactness; that proof needs `NC_FULL_KAT=1` (whole test
file: about 34 minutes; default run: about 5 minutes, 42 to 68 s for each of the four
full sets). The full-KAT column was measured while the machine was under heavier load than
during the default run, so the numbers are upper bounds rather than a fair comparison.

Single operations (one loaded desktop machine, CPython 3.14; `sign` and `verify` right after
`keypair`, i.e. with the public seed already expanded):

| Parameters | keygen (shake / aes) | sign | verify |
|---|---:|---:|---:|
| q127, L3 | 0.4 s / 0.5 s | 0.1 s | 0.1 s |
| q31, L3 | 0.4 s / 0.55 s | 0.1 s | 0.1 s |
| q127, L10 | 0.4 s / 0.7 s | 0.2 s | 0.15 s |
| q31, L10 | 0.8 s / 1.2 s | 0.25 s | 0.25 s |
| q7, L10 | 1.4 s / 2.8 s | 0.4 s | 0.35 s |

## Security statement

Pure Python cannot be made constant-time (big integers, table lookups and the interpreter
itself are data-dependent). The Python port is for study, testing and interoperability, not
for protecting secrets. In particular the "leak-free" default mode only reproduces the
*behaviour* of the C library (which vinegar is used); it does not give the Python port the
timing properties of the C code.
