# Test vectors of nc_mldsa

Nothing in this directory was produced by the code under test. The C, Rust and Python tests
read the same files.

| Files | What | Source |
|---|---|---|
| `mldsa_keygen.txt`, `mldsa_siggen.txt`, `mldsa_sigver.txt`, `mldsa_siggen_ext.txt`, `mldsa_sigver_ext.txt` | NIST ACVP, 228 test cases | usnistgov/ACVP-Server; commit and source files are in the file headers, the description in `src/mldsa/README.md` |
| `wycheproof_*.txt` (9 files) | Project Wycheproof, 1138 tests | see below |
| `LICENSE.wycheproof` | Apache License 2.0, the licence of the Wycheproof files | the file `LICENSE` of the Wycheproof repository at the commit below, unchanged (SHA-256 `58d1e17ffe5109a7ae296caafcadfdbe6a7d176f0bc4ab01e12a689b0499d8bd`) |

## Project Wycheproof

Source: <https://github.com/C2SP/wycheproof>, directory `testvectors_v1/`, commit
`cb2308fa39a7451e03405ef4796d62dc9924d82d` (2026-12-14), downloaded on 2026-12-20. These are
all the ML-DSA files of that directory at that commit. How to apply them is described in
`doc/mldsa.md` of that repository; the tests follow it.

Licence: Apache-2.0, text in `LICENSE.wycheproof`; the repository has no `NOTICE` file. The
`wycheproof_*.txt` files are a changed form of the originals: they were converted by
`tools/wycheproof/convert_mlkem_mldsa.py`, which copies every test of a file in file order and
every value unchanged, and computes nothing. The JSON originals are not in this repository
(18551361 bytes for the 21 ML-KEM and ML-DSA files together); the script fetches them from the
commit above and checks their SHA-256:

```
python -I tools/wycheproof/convert_mlkem_mldsa.py fetch   <new directory>
python -I tools/wycheproof/convert_mlkem_mldsa.py check   <that directory> tests/kat
python -I tools/wycheproof/convert_mlkem_mldsa.py convert <that directory> tests/kat
```

`check` converts again and compares the result byte for byte with the files here, then reads
the files here back with a second reader and compares every group and every test with the
JSON. `convert` rewrites the files; its output depends on the pinned commit only.

| File | Upstream file in `testvectors_v1/` | Tests | valid / invalid | Groups | Bytes |
|---|---|---|---|---|---|
| `wycheproof_mldsa_44_sign_seed_test.txt` | `mldsa_44_sign_seed_test.json` | 86 | 82 / 4 | 28 | 496147 |
| `wycheproof_mldsa_44_sign_noseed_test.txt` | `mldsa_44_sign_noseed_test.json` | 73 | 68 / 5 | 23 | 529084 |
| `wycheproof_mldsa_44_verify_test.txt` | `mldsa_44_verify_test.json` | 180 | 77 / 103 | 27 | 983074 |
| `wycheproof_mldsa_65_sign_seed_test.txt` | `mldsa_65_sign_seed_test.json` | 105 | 101 / 4 | 42 | 862898 |
| `wycheproof_mldsa_65_sign_noseed_test.txt` | `mldsa_65_sign_noseed_test.json` | 78 | 73 / 5 | 23 | 779252 |
| `wycheproof_mldsa_65_verify_test.txt` | `mldsa_65_verify_test.json` | 210 | 79 / 131 | 25 | 1534221 |
| `wycheproof_mldsa_87_sign_seed_test.txt` | `mldsa_87_sign_seed_test.json` | 96 | 92 / 4 | 42 | 1092860 |
| `wycheproof_mldsa_87_sign_noseed_test.txt` | `mldsa_87_sign_noseed_test.json` | 69 | 64 / 5 | 23 | 952120 |
| `wycheproof_mldsa_87_verify_test.txt` | `mldsa_87_verify_test.json` | 241 | 71 / 170 | 26 | 2418710 |

Total: 1138 tests, 9648366 bytes.

| Upstream file | SHA-256 of the upstream file | SHA-256 of the converted file |
|---|---|---|
| `mldsa_44_sign_seed_test.json` | `cc12df1c6c7dd5591195151ed2ae98708bf5de2df24bb06dc00b031f7c60b8cd` | `f436ec84b746126566ebe00b937964f5e913a874e6b2e39633db33847b2cebdf` |
| `mldsa_44_sign_noseed_test.json` | `82191a3caf22c00a2c0686ca7e29dbf45b91b6d1c361bdd5687fb228d423d442` | `a01c1d210a91444920f905bda3b71966445dabd95a7f7a6b7d7530161e54aca9` |
| `mldsa_44_verify_test.json` | `f70759c95146ff3057ae9708438f6e8d25ba822e3af11d2e87bb20d9a9c39d0e` | `f5a8195a9df4ad35c435562a35276ddb23428f5717cdb82d7b37f50ee6579b43` |
| `mldsa_65_sign_seed_test.json` | `e26b2bb9ab8d45ed570ba6828c7e40b6fa3e1545bb8bc2c449c77531760133e0` | `62f55193aedf69838cf0fc5cb2d480a86af6f8b2f14119665c62e7784944039b` |
| `mldsa_65_sign_noseed_test.json` | `a83aa58a50bad259d34e0ad626e7eacd095ee7ae80d9717c4cbe1c765edd7223` | `fc666f2959ad0cb8875393c8e53d652508509ac7fd4de38b2738b865dce5205e` |
| `mldsa_65_verify_test.json` | `1ca235f61928421a173a171780beb00264ae9155dc33c52a11e1766cc7979034` | `761a53f0a11dccd8e0ea65e505c2b23d23017fa8bc4f4e844a5f4f5ac511fc91` |
| `mldsa_87_sign_seed_test.json` | `6e801c2916fee64e71cd845928513726cdbfe688ef41be4544e472e4d8742c8e` | `5e89f24205d56d884e3165539cd888f0dc2e584b7c1ea7b9c5d5d03b60d90c87` |
| `mldsa_87_sign_noseed_test.json` | `911e90bfc5a40e1ebed21580c079bb5e7233e6bd87a35fa285af5870ecfb79ad` | `5f70bea9a7948a2094b721606a18b1aa347924ea9532a4c5e48786d6d0430044` |
| `mldsa_87_verify_test.json` | `54adffe10f6dad7941ffd97f77ad4e5c85cb3a54d44cf5ce1c95cb1757b9ba14` | `510524ef732b2c0edd0608ab289a44ea7a70f5c3944e1eac16ee8a1605e5d7ab` |

Flags in the files (number of tests): `ValidSignature` (628), `ManySteps` (417),
`BoundaryCondition` (361), `InfinityNormViolation` (166), `ZeroPublicKey` (153),
`InvalidSignature` (147), `Internal` (69), `InvalidHintsEncoding` (26), `ModifiedSignature`
(25), `InvalidContext` (21), `IncorrectPrivateKeyLength` (15), `IncorrectPublicKeyLength` (12),
`InvalidPrivateKey` (12), `IncorrectSignatureLength` (9), `Randomized` (6), `MissingReduction`
(2). `InvalidSignature` has no entry in the `notes` of the upstream files; all others do.

### Record format

UTF-8, LF line ends, `key = value` lines; `#` starts a comment line.

- File level, once: `algorithm`, `schema`, `numberOfTests`, `groups` (number of test groups),
  and one `note = <flag> | <bugType> | <description>` line per entry of the JSON `notes`.
- `group = <n>` starts a test group (counted from 1, in file order), followed by `type`,
  `source = <name> | <version>`, the key material of the group in hex (`privateSeed`,
  `privateKey`, `publicKey`, as far as the JSON has them) and `tests` (number of tests of the
  group).
- `tcId = <n>` starts a test, followed by `comment`, `flags` (comma-separated, empty if none),
  `result` and the hex values `msg`, `ctx`, `mu`, `rnd`, `sig` that the JSON has; the line `end`
  closes the test.
- A key that is absent in the JSON has no line. A key with an empty string has a line with an
  empty value (`ctx = `, with the blank after the equals sign). The difference matters: an
  absent `ctx` and an empty `ctx` are both the empty context, an absent `mu` means that mu
  cannot be computed. A JSON `null` (the `publicKey` of groups whose private key has a wrong
  length) is written like an absent key.

Not copied from the JSON: `header` (two lines of documentation) and the DER encodings of keys
that are in the file in raw form as well, `publicKeyDer` (SubjectPublicKeyInfo, all groups of
the verify files) and `privateKeyPkcs8` (most groups of the sign_seed files). The ML-DSA tests
work on the raw FIPS 204 encodings; the DER encodings belong to `nc_keys`, which is tested
with the example keys of RFC 9881. These two fields are the only data of the files that no
test uses.

### How the tests use the files

| Upstream file | What is checked |
|---|---|
| `mldsa_*_sign_seed_test` | Per group: `keypair_internal(privateSeed)` returns `publicKey`. Then every test as described below |
| `mldsa_*_sign_noseed_test` | Per group: `pk_from_sk(privateKey)` returns `publicKey`. Then every test as described below. The 2 tests per file with `InvalidPrivateKey`: see "Secret keys with s1 or s2 out of range" below |
| `mldsa_*_verify_test` | valid: `verify_ctx(sig, msg, ctx, publicKey)` accepts, and `verify` (empty context) accepts exactly when the context is empty. Invalid: both refuse; these are modified signatures, invalid hint encodings, infinity-norm violations, signatures of a wrong length (3 per file) and contexts of 256 bytes (5 per file). Invalid, `publicKey` of a wrong length (4 per file): the functions refuse |

A signing test (all of this for each test):

- without `rnd`: `sign_ctx_deterministic(msg, ctx)` must return `sig`, with a random number
  generator installed that fails, so that no random byte can be used;
- with `rnd` (1 per file, flag `Randomized`): the hedged `sign_ctx` must return `sig` when
  `nc_randombytes()` delivers `rnd`, and so must `sign_internal` on M' with that `rnd`;
- `sig` must verify (`verify_ctx`, `verify_internal`, and `verify` if the context is empty);
- `compute_mu(msg, ctx, publicKey)` must return `mu`;
- `sign_extmu_deterministic(mu)` (with `rnd`: `sign_extmu`) must return `sig`, and
  `verify_extmu` must accept it. A test with the flag `Internal` (8 / 17 / 17 per sign_seed
  file, 7 / 10 / 10 per sign_noseed file) has only `mu` and is run through these functions
  alone;
- the 1 invalid test per file with a context of 256 bytes: `sign_ctx_deterministic`,
  `sign_ctx`, `compute_mu` and `verify_ctx` must fail.

Every test program counts the tests of each file and fails unless the tests run plus the
tests counted as not applicable equal `numberOfTests`, and unless both equal the numbers
written into the test program. A flag that the test program does not know is an error.

Tests run, of 1138:

| | Run | Not applicable | Reason |
|---|---|---|---|
| C (`tests/test_mldsa.c`) | 1111 | 27 | The C functions take keys and the seed as pointers to buffers of the fixed size; there is no length argument. Not applicable are therefore, per parameter set, the 3 seeds, 2 secret keys and 4 public keys of a wrong length. Signatures and contexts have a length argument: those tests are run |
| Rust (`src_rust/nc_mldsa/tests/wycheproof.rs`) | 1129 | 9 | `keypair_internal` takes `&[u8; 32]`: the 3 seeds of a wrong length per parameter set cannot be passed. Keys of a wrong length are run and must give `NcError::InvalidLength` (signing) or `false` (verification) |
| Python (`src_python/tests/test_mldsa.py`), both backends | 1138 | 0 | Wrong lengths must raise `NcError` |

By flag: `IncorrectPublicKeyLength` (12 tests) is run in Rust and Python and is not
applicable in C. `IncorrectPrivateKeyLength` (15 tests: 9 seeds, 6 secret keys) is run in
Python, in Rust for the 6 secret keys, and is not applicable in C. Every test with any other
flag is run in all three languages; for `InvalidPrivateKey` see the section below.

Result on 2026-12-20: every test that was run passes, in all three languages and in both
Python backends.

### Secret keys with s1 or s2 out of range

The two tests per sign_noseed file with the flag `InvalidPrivateKey` (six in all) give a secret
key whose s1 or s2 has a coefficient outside [-eta, eta] and expect that signing fails. When
these vectors were first run (2026-12-20), `pk_from_sk` refused the six keys but the signing
functions of all three implementations accepted them and returned a signature that verified
under the public key of the group: the check of a secret key was `pk_from_sk` alone. That was
changed on the same day. Every signing function now checks the range of s1 and s2 before it
does anything else (`include/nc_mldsa.h`, `src/mldsa/README.md`), because a signature made
with such a key can leak secret information. The tests require, in C, Rust and both Python
backends:

- every signing function (`sign`, `sign_ctx`, `sign_ctx_deterministic`, `sign_internal`,
  `sign_extmu`, `sign_extmu_deterministic`, `hash_sign_digest`,
  `hash_sign_digest_deterministic`) fails for each of the six keys, with a zeroized output in
  C, and without asking for random bytes;
- `pk_from_sk` refuses each of the six keys (and leaves no output).

The range check in signing does not replace `pk_from_sk` for an imported key: it does not
compare t0 and tr with the public key. An application that imports secret keys in the expanded
encoding should still call `pk_from_sk` (or import through `nc_keys`, see
`src/keys/README.md`).
