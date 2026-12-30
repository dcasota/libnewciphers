# newciphers.slhdsa: SLH-DSA (FIPS 205) in pure Python

A native port of `../../../src/slhdsa` (slhdsa-c behind `include/nc_slhdsa.h`), written from
FIPS 205 and checked against the C library's vectors. Standard library only: `hashlib` for
SHA-256, SHA-512 and SHAKE256, `hmac` for PRF_msg of the SHA-2 sets. Nothing depends on the
OpenSSL build behind `hashlib`: the two pre-hash functions CPython does not implement itself
(SHA-512/224, SHA-512/256) have a pure-Python fallback in `sha512t.py`.

## Security statement

Pure Python cannot be made constant-time (big integers, table lookups and the interpreter
itself are data-dependent). The Python port is for study, testing and interoperability, not
for protecting secrets.

## What is ported

All 12 parameter sets, as objects named like the C suffix (also collected in the dict
`PARAMETER_SETS`):

| Object | Set | n | pk | sk | sig |
|---|---|---|---|---|---|
| `sha2_128s` / `shake_128s` | SLH-DSA-SHA2-128s / SHAKE-128s | 16 | 32 | 64 | 7856 |
| `sha2_128f` / `shake_128f` | SLH-DSA-SHA2-128f / SHAKE-128f | 16 | 32 | 64 | 17088 |
| `sha2_192s` / `shake_192s` | SLH-DSA-SHA2-192s / SHAKE-192s | 24 | 48 | 96 | 16224 |
| `sha2_192f` / `shake_192f` | SLH-DSA-SHA2-192f / SHAKE-192f | 24 | 48 | 96 | 35664 |
| `sha2_256s` / `shake_256s` | SLH-DSA-SHA2-256s / SHAKE-256s | 32 | 64 | 128 | 29792 |
| `sha2_256f` / `shake_256f` | SLH-DSA-SHA2-256f / SHAKE-256f | 32 | 64 | 128 | 49856 |

| Python | C (`nc_slhdsa_<ps>_...`) | Notes |
|---|---|---|
| `keypair() -> (pk, sk)` | `keypair` | one RNG request of 3n bytes (SK.seed \|\| SK.prf \|\| PK.seed) |
| `sign(msg, sk) -> sig` | `sign` | pure, empty context, hedged (one RNG request of n bytes) |
| `verify(sig, msg, pk) -> bool` | `verify` | |
| `sign_ctx(msg, ctx, sk)` | `sign_ctx` | context of 0..255 bytes, hedged |
| `sign_ctx_deterministic(msg, ctx, sk)` | `sign_ctx_deterministic` | opt_rand = PK.seed |
| `verify_ctx(sig, msg, ctx, pk)` | `verify_ctx` | |
| `hash_sign(msg, ctx, ph, sk)` | `hash_sign` | HashSLH-DSA, hedged |
| `hash_sign_deterministic(msg, ctx, ph, sk)` | `hash_sign_deterministic` | |
| `hash_verify(sig, msg, ctx, ph, pk)` | `hash_verify` | |
| `keypair_internal(sk_seed, sk_prf, pk_seed)` | `keypair_internal` | Algorithm 18 |
| `sign_internal(msg, sk, addrnd=None)` | `sign_internal` | Algorithm 19; `None` = deterministic |
| `verify_internal(sig, msg, pk)` | `verify_internal` | Algorithm 20 |
| `N`, `PUBLICKEYBYTES`, `SECRETKEYBYTES`, `BYTES` | `NC_SLHDSA_<PS>_*` | |

`ph` is a member of the enum `Prehash` (same values as `nc_slhdsa_prehash`): `SHA2_224`,
`SHA2_256`, `SHA2_384`, `SHA2_512`, `SHA2_512_224`, `SHA2_512_256`, `SHA3_224`, `SHA3_256`,
`SHA3_384`, `SHA3_512`, `SHAKE_128` (256-bit output), `SHAKE_256` (512-bit output). The ACVP
names (`"SHA2-512/256"` and so on) are accepted as well.

A pre-hash weaker than the parameter set is refused, as in the C library (FIPS 205 section
10.2 asks for "at least 8n bits of classical security strength against both collision and
second preimage attacks"; table and reasons in `src/slhdsa/README.md`, "Minimum strength of the
pre-hash"): the three 224-bit functions on every set, `SHA2_256`, `SHA2_512_256`, `SHA3_256`
and `SHAKE_128` on the 192 and 256 sets, `SHA2_384` and `SHA3_384` on the 256 sets.
`hash_sign`, `hash_sign_deterministic` and `hash_verify` raise `NcError` for them, with both
backends (`hash_verify` raises rather than returning `False`, as for an unknown pre-hash).

```python
from newciphers.slhdsa import sha2_128f, Prehash
pk, sk = sha2_128f.keypair()
sig = sha2_128f.sign(b"message", sk)
assert sha2_128f.verify(sig, b"message", pk)
sig = sha2_128f.hash_sign(b"message", b"ctx", Prehash.SHA2_256, sk)
assert sha2_128f.hash_verify(sig, b"message", b"ctx", Prehash.SHA2_256, pk)
```

Differences from the C API (Python conventions of `PORTING.md`):

- `verify*` return `True` or `False`. A signature of the wrong length is an invalid signature
  and gives `False` (the C functions return the same error code for both; the ACVP "too
  small" / "too large" vectors rely on this).
- A key of the wrong length, a context longer than 255 bytes, an unknown pre-hash function or
  one weaker than the set, a seed or `addrnd` that is not n bytes, a non-bytes argument and an
  RNG failure raise `NcError`.
- `Prehash.SHA2_512_224` and `Prehash.SHA2_512_256` use `hashlib.new("sha512_224")` /
  `hashlib.new("sha512_256")` when the Python build has them (they come from OpenSSL) and are
  verified against a test input at import time. Otherwise `newciphers/slhdsa/sha512t.py`
  computes them with its own SHA-512 compression function and the FIPS 180-4 section 5.3.6
  initial values, so all 12 pre-hash functions are available on every Python build. The tests
  check the pure code against FIPS 180-4 values, against `hashlib` over every padding case, and
  reproduce the ACVP HashSLH-DSA vectors for SHA-512/256 with `hashlib`'s versions disabled
  (SHA-512/224, 112 bits of collision strength, is refused as a pre-hash on every set; its
  function is still checked against the FIPS 180-4 values).

Implementation note: an XMSS or FORS tree is built once in full and the authentication path is
read from it, instead of calling `xmss_node` / `fors_node` once per path node as Algorithms 10
and 16 are written. The output is identical and the number of hash calls is about half. The
first SHA-2 block (PK.seed and its padding) is hashed once per key and copied for each call.

Not ported: nothing of the public API is missing.

## Tests

`python -m unittest tests.test_slhdsa` (from `src_python`): 113 tests (6 skipped without
`NC_FULL_KAT=1`), **all pass**.

NIST ACVP vectors from `../tests/kat/slhdsa/`: 48 keyGen, 60 + 57 sigGen, 38 + 7 sigVer.
**179 of the 210 run by default**: everything except the 31 additional "s"-set sigGen vectors
of `slhdsa_siggen_ext.txt` (5 to 15 s per signature in pure Python), which run with
`NC_FULL_KAT=1`. Every parameter set has bit-exact keyGen, sigGen and sigVer checks in the
default run (table below), and the default run covers all 12 pre-hash functions (the HashSLH-DSA
sigGen vectors of the 128f sets from `slhdsa_siggen_ext.txt`): the nine that some set accepts
signed, the three 224-bit ones as refusals.

23 of the 210 are expected refusals: pre-hash vectors whose pre-hash is weaker than their set
(4 + 13 sigGen, 1 + 5 sigVer; 7 of the sigGen ones are in the `NC_FULL_KAT` part). Signing must
raise `NcError` without an RNG request, verification must raise `NcError` whatever the expected
result; the number per set and file is asserted. `test_prehash_policy` (every set) checks
every pre-hash function: refusals on signing and verification - on the "f" sets for a
signature that FIPS 205 Algorithm 25 without the rule accepts (`sign_internal` over M' built
with `hashlib`) - and, on the "f" sets, a round trip of each accepted one with
`verify_internal` over the same M'.

- keyGen: seeds -> pk, sk byte-exact.
- sigGen: the file stores each expected signature as its length and SHA-256 digest; the
  digest of the produced signature is compared, and the signature is verified. Hedged
  external vectors get `additionalRandomness` through the `randombytes` hook.
- sigVer: valid signatures and all ACVP failure reasons (modified message, modified R /
  SIG_FORS / SIG_HT, signature too small / too large).

| Set | keyGen | sigGen | sigVer | default run time, all tests of the set |
|---|---|---|---|---|
| SHA2-128s | 4 | 4 (pure det/hedged, internal det, pre-hash hedged) | 9 | 44 s |
| SHA2-128f | 4 | 8 | 2 | 9 s |
| SHA2-192s | 4 | 1 (pure det) | 2 | 28 s |
| SHA2-192f | 4 | 8 | 2 | 11 s |
| SHA2-256s | 4 | 1 (pure det) | 2 | 23 s |
| SHA2-256f | 4 | 8 | 2 | 16 s |
| SHAKE-128s | 4 | 4 | 9 | 39 s |
| SHAKE-128f | 4 | 8 | 2 | 8 s |
| SHAKE-192s | 4 | 1 (pure det) | 2 | 30 s |
| SHAKE-192f | 4 | 8 | 2 | 14 s |
| SHAKE-256s | 4 | 1 (pure det) | 2 | 32 s |
| SHAKE-256f | 4 | 8 | 2 | 22 s |

Round trips, all 12 sets: key pair from a fixed RNG equals `keypair_internal`; sign and verify;
rejection of a tampered message, R, SIG_FORS, signature body, SIG_HT, signature length,
PK.seed, PK.root and context; pure versus internal domain separation. The "f" sets also run
the empty message, 255-byte contexts, deterministic versus hedged signing, pre-hash signing
with two hash functions, and the internal interface with explicit randomness. For the "s"
sets this second half (8 more signatures per set) runs only with `NC_FULL_KAT=1`; that is the
only thing the variable changes here (the C test reduces the "s" round trips in the same way).
Measured before the additional vector files were added: default run 4.6 minutes,
`NC_FULL_KAT=1` run 14.3 minutes. The additional files add about 10 s to the default run (22
"f"-set signatures, 7 verifications) and about 4 minutes to the `NC_FULL_KAT=1` run.

Argument checks, all 12 sets: 256-byte context, bad pre-hash id, wrong key / seed / addrnd
lengths, non-bytes input and RNG failure raise `NcError`.

## Speed

Measured with CPython 3.14 on a loaded desktop machine, single runs, so only a rough guide.
One signature of an "s" set costs 2 to 4 million hash calls.

| Set | keypair | sign | verify |
|---|---|---|---|
| SHA2-128s | 0.6 s | 4.8 s | 3 ms |
| SHA2-128f | 0.01 s | 0.26 s | 8 ms |
| SHA2-192s | 1.4 s | 12.0 s | 10 ms |
| SHA2-192f | 0.02 s | 0.68 s | 23 ms |
| SHA2-256s | 1.0 s | 9.8 s | 13 ms |
| SHA2-256f | 0.05 s | 1.2 s | 42 ms |
| SHAKE-128s | 1.1 s | 7.0 s | 13 ms |
| SHAKE-128f | 0.01 s | 0.26 s | 14 ms |
| SHAKE-192s | 2.1 s | 14.8 s | 7 ms |
| SHAKE-192f | 0.03 s | 0.56 s | 46 ms |
| SHAKE-256s | 1.1 s | 10.9 s | 16 ms |
| SHAKE-256f | 0.03 s | 1.1 s | 43 ms |
