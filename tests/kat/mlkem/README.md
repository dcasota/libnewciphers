# Test vectors of nc_mlkem

Nothing in this directory was produced by the code under test. The C, Rust and Python tests
read the same files.

| Files | What | Source |
|---|---|---|
| `acvp_mlkem.txt` | NIST ACVP, 240 test cases | usnistgov/ACVP-Server; commit, source files and their SHA-256 are in the file header, the description in `src/mlkem/README.md` |
| `wycheproof_*.txt` (12 files) | Project Wycheproof, 1725 tests | see below |
| `LICENSE.wycheproof` | Apache License 2.0, the licence of the Wycheproof files | the file `LICENSE` of the Wycheproof repository at the commit below, unchanged (SHA-256 `58d1e17ffe5109a7ae296caafcadfdbe6a7d176f0bc4ab01e12a689b0499d8bd`) |

## Project Wycheproof

Source: <https://github.com/C2SP/wycheproof>, directory `testvectors_v1/`, commit
`cb2308fa39a7451e03405ef4796d62dc9924d82d` (2026-12-14), downloaded on 2026-12-20. These are
all the ML-KEM files of that directory at that commit. (The nine `hpke_mlkem*` files there
are HPKE vectors and are not part of this set.)

Licence: Apache-2.0, text in `LICENSE.wycheproof`; the repository has no `NOTICE` file. The
`wycheproof_*.txt` files are a changed form of the originals: they were converted by
`tools/wycheproof/convert_mlkem_mldsa.py`, which copies every test of a file in file order and
every value unchanged, and computes nothing. The JSON originals are not in this repository
(18551361 bytes for the 21 ML-KEM and ML-DSA files together); the script fetches them from the commit above and
checks their SHA-256:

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
| `wycheproof_mlkem_512_keygen_seed_test.txt` | `mlkem_512_keygen_seed_test.json` | 100 | 100 / 0 | 1 | 511659 |
| `wycheproof_mlkem_512_encaps_test.txt` | `mlkem_512_encaps_test.json` | 261 | 133 / 128 | 2 | 664285 |
| `wycheproof_mlkem_512_test.txt` | `mlkem_512_test.json` | 200 | 160 / 40 | 3 | 643483 |
| `wycheproof_mlkem_512_semi_expanded_decaps_test.txt` | `mlkem_512_semi_expanded_decaps_test.json` | 9 | 3 / 6 | 2 | 60536 |
| `wycheproof_mlkem_768_keygen_seed_test.txt` | `mlkem_768_keygen_seed_test.json` | 100 | 100 / 0 | 1 | 742059 |
| `wycheproof_mlkem_768_encaps_test.txt` | `mlkem_768_encaps_test.json` | 265 | 133 / 132 | 2 | 954606 |
| `wycheproof_mlkem_768_test.txt` | `mlkem_768_test.json` | 201 | 161 / 40 | 3 | 911035 |
| `wycheproof_mlkem_768_semi_expanded_decaps_test.txt` | `mlkem_768_semi_expanded_decaps_test.json` | 9 | 3 / 6 | 2 | 87036 |
| `wycheproof_mlkem_1024_keygen_seed_test.txt` | `mlkem_1024_keygen_seed_test.json` | 100 | 100 / 0 | 1 | 972461 |
| `wycheproof_mlkem_1024_encaps_test.txt` | `mlkem_1024_encaps_test.json` | 269 | 133 / 136 | 2 | 1289845 |
| `wycheproof_mlkem_1024_test.txt` | `mlkem_1024_test.json` | 202 | 162 / 40 | 3 | 1244603 |
| `wycheproof_mlkem_1024_semi_expanded_decaps_test.txt` | `mlkem_1024_semi_expanded_decaps_test.json` | 9 | 3 / 6 | 2 | 116415 |

Total: 1725 tests, 8198023 bytes.

| Upstream file | SHA-256 of the upstream file | SHA-256 of the converted file |
|---|---|---|
| `mlkem_512_keygen_seed_test.json` | `877ae6f5550d0e802086e5812bdbd23c16afa31cd3bff9669cd9661d3fbf2d85` | `48561d65e0d002df816c74a181b3cc62f165c156b3880adb9f7c62041d13ff16` |
| `mlkem_512_encaps_test.json` | `85a69664f2e8243f5085f01fb22f9635b100b16a8935cf2b2ac94c127511a20c` | `44226731948d8422cb27148a23a4d27c8437ce3058e80f2c994cd3eff20d9ab1` |
| `mlkem_512_test.json` | `18bc5455d5bf8226b3ab1d1deb51f3ed7c44b3d90039eb25416d40fa77e76f20` | `699ff7ad02cd1b209883eb1d2ec9fd952bfc9d06f469bea527832cd44a3c8fa6` |
| `mlkem_512_semi_expanded_decaps_test.json` | `bb90c7997dc3695e52882608b7c79675a012c031dd50dc08e76c4775a762ad14` | `8da0a255d11546f07ffb243ccc2f7a5298f0469c849c113a8b4c852eabb676a3` |
| `mlkem_768_keygen_seed_test.json` | `fde5abe284396f4cb3c4610b90d680f0b57782e94c3365c97aee59e24881ebe4` | `253d0146f6dcab2e1a17151ee23ed14998234cb1767061cb69756a8e60135cd4` |
| `mlkem_768_encaps_test.json` | `9d4381f94c40853bba430245b94968b7390d9175aacd9f1ae4e250a71c78b713` | `34d4455e77fb652a95e3d9755f23a5088c16c39b2e08ef72ed094a1955afbd81` |
| `mlkem_768_test.json` | `c59c067ae794c343df575dd90f6f7458f51881b11a22d6e9d8677c8d9ee21e90` | `42daa87b0ace743fd57cc50b6b33500a54286f39f0ccdb2e5477dc8b85495040` |
| `mlkem_768_semi_expanded_decaps_test.json` | `e4438ab7d4dd7b6ace7165e45aeed4403082f981f86300c8369f69d3d071060a` | `e2342ee03ea56818c868df1634fec8fe68ae364b09ec90df654c4dc5e1699297` |
| `mlkem_1024_keygen_seed_test.json` | `cd9241bf5d65a78e005866ea2c660615c17f50caa9afc2b96fd1573cc65617b5` | `28508efd9488ac2b1fb3da4c1efc9cd08cff475962ccb4e2600672a08507309c` |
| `mlkem_1024_encaps_test.json` | `da41e8daf57e40a6b334a722e3f56067817352f5583fdb2434da1a2cd611358e` | `c8aded943c60b61e4ae50f7217d266ad8d70e58189eb033870156b1418ea8ab0` |
| `mlkem_1024_test.json` | `17c5b764d78c05522f1980fcb41d82add573f11de5d13004ae0b83bf46d9c43a` | `0f3c8b860e098f3f2bba1285b788db20921594403d2df9b53e7dacf030d88396` |
| `mlkem_1024_semi_expanded_decaps_test.json` | `a4a7c88152df3d8d4b3f33aad584167dfaff67195cfde08aac4b981030b4d05c` | `29aa562953c2bd3e4beadb4655bb1068c2b6a895835430c46dba513b96aa9e1c` |

Flags in the files (number of tests): `ModulusOverflow` (36), `MalleableCiphertext` (30),
`Strcmp` (3), `IncorrectCiphertextLength` (6), `IncorrectDecapsulationKeyLength` (6),
`InvalidDecapsulationKey` (6). Most tests carry no flag.

### Record format

UTF-8, LF line ends, `key = value` lines; `#` starts a comment line.

- File level, once: `algorithm`, `schema`, `numberOfTests`, `groups` (number of test groups),
  and one `note = <flag> | <bugType> | <description>` line per entry of the JSON `notes`.
- `group = <n>` starts a test group (counted from 1, in file order), followed by `type`,
  `source = <name> | <version>`, `parameterSet` and `tests` (number of tests of the group).
- `tcId = <n>` starts a test, followed by `comment` (if the JSON has one), `flags`
  (comma-separated, empty if none), `result` and the hex values `seed`, `ek`, `dk`, `m`, `c`,
  `K` that the JSON has; the line `end` closes the test.
- A key that is absent in the JSON has no line. A key with an empty string has a line with an
  empty value (`K = `, with the blank after the equals sign).

Not copied from the JSON: nothing for ML-KEM (the files have no `header` and no DER
encodings).

### How the tests use the files

| Upstream file | What is checked |
|---|---|
| `mlkem_*_keygen_seed_test` | `keypair_derand(seed)` returns `ek` and `dk`; both pass `check_pk` / `check_sk` |
| `mlkem_*_encaps_test` | valid: `encaps_derand(ek, m)` returns `c` and `K`. Invalid, a coefficient of `ek` is not reduced (108 / 112 / 116 tests): `check_pk`, `encaps_derand` and `encaps` fail with the invalid-key error, and C checks that nothing was written. Invalid, `ek` of a wrong length (20 per file): the functions fail with the length error |
| `mlkem_*_test` | valid: `keypair_derand(seed)` returns `ek`, and `decaps(c, dk)` returns `K`. In 131 tests per file `K` is the key of an accepted ciphertext; in the other 29 / 30 / 31 the ciphertext is random or modified and `K` is the implicit-rejection key J(z, c) (21 tests without a flag, 1 with `Strcmp`, 7 / 8 / 9 with `MalleableCiphertext`). Invalid, `c` of a wrong length (20 per file): `decaps` fails with the length error. Invalid, `seed` of a wrong length (20 per file): `keypair_derand` fails |
| `mlkem_*_semi_expanded_decaps_test` | valid: `check_sk(dk)` passes, `dk` contains `ek`, `decaps(c, dk)` returns `K` (1 accepted ciphertext; 2 with `MalleableCiphertext`, where the last byte of c1 or c2 is zeroed and `K` is the implicit-rejection key). Invalid, H(ek) or the embedded `ek` is corrupted (2 per file): `check_sk` and `decaps` fail with the invalid-key error. Invalid, `dk` or `c` of a wrong length (2 + 2 per file): the functions fail with the length error |

Every test program counts the tests of each file and fails unless the tests run plus the
tests counted as not applicable equal `numberOfTests`, and unless both equal the numbers
written into the test program. A flag that the test program does not know is an error.

Tests run, of 1725:

| | Run | Not applicable | Reason |
|---|---|---|---|
| C (`tests/test_mlkem.c`) | 1533 | 192 | The C functions take keys, seeds and ciphertexts as pointers to buffers of the fixed size; there is no length argument. Not applicable are therefore, per parameter set, the 20 `ek`, 20 `seed`, 20 + 2 `c` and 2 `dk` of a wrong length (`include/nc_mlkem.h`: the lengths are the caller's responsibility) |
| Rust (`src_rust/nc_mlkem/tests/wycheproof.rs`) | 1665 | 60 | `keypair_derand` takes `&[u8; 64]`: the 20 seeds of a wrong length per parameter set cannot be passed. All other wrong lengths are run and must give `NcError::InvalidLength` |
| Python (`src_python/tests/test_mlkem.py`), both backends | 1725 | 0 | Wrong lengths must raise `NcError` |

By flag: every test with `ModulusOverflow`, `Strcmp`, `MalleableCiphertext` or
`InvalidDecapsulationKey` is run in all three languages. `IncorrectCiphertextLength` and
`IncorrectDecapsulationKeyLength` (6 tests each) are run in Rust and Python and are not
applicable in C. The wrong lengths of the `encaps` and `mlkem_*_test` files carry no flag.

Result on 2026-12-20: every test that was run passes, in all three languages and in both
Python backends.
