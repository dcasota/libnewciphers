# Classic McEliece KEM in libnewciphers

Code-based KEM of the Classic McEliece team (<https://classic.mceliece.org/>); round-4
candidate of the NIST PQC process, standardised by ISO in June 2026. API: `include/nc_mceliece.h`.

## Specification

- "Classic McEliece: conservative code-based cryptography: cryptosystem specification",
  round 4, 2022-10-23 (`mceliece-spec-20221023.pdf`, <https://classic.mceliece.org/spec.html>).
  The parameter sets are those of the round-4 submission (`mceliece-param-20221023.pdf` on the
  same page).
- ISO standardised Classic McEliece in June 2026 (the team's ISO page,
  <https://classic.mceliece.org/iso.html>; the team's draft for ISO is `iso-mceliece-20230419.pdf`
  there). ISO's selection is 460896, 6688128, 6960119 and 8192128, each with f, pc and pcf; the
  team states that it is compatible with the round-4 specification. The ISO text itself was not
  read for this work.
- NIST has not standardised Classic McEliece; its 2025 status report defers the decision to the
  outcome of the ISO process.

## Upstream

- libmceliece, version **20260622**, by the Classic McEliece team: <https://lib.mceliece.org/>,
  archive <https://lib.mceliece.org/libmceliece-20260622.tar.gz>, 1,165,171 bytes,
  SHA-256 `a30b93fcc51281881a31007c0b82cdfaff532a9d2dba87c7f99760f1f83266b7`
  (`.claude/skills/upstream-drift-review/reference/upstreams.yml`, entry `libmceliece`).
- libmceliece packages the official implementations; the team's software page
  (<https://classic.mceliece.org/impl.html>) names it as the place where the official
  implementations are updated. It was preferred over the round-4 submission package of
  2022 because the later releases changed the constant-time code: the team's statement of
  2025-11-20 on "You Only Decapsulate Once" describes how clang turns the older mask code into
  branches, and the cryptoint library (below) is the fix; libmceliece-20260622's change log
  reads "Use cryptoint more in crypto_kem/*/*/kem_dec.c".
- Imported: the **vec** implementation (portable C on 64-bit words, no intrinsics) of the ten
  sets, `crypto_kem/<set>/vec/`; `cryptoint/` (cryptoint 20250414 plus the `__FILC__` tweak, its
  `version` file); the portable sorting networks `crypto_sort/int{16,32,64}/portable4/`; SHAKE256
  `crypto_xof/shake256/tweet/`; `crypto_xof/bitwrite16/64/`; libmceliece's `version`. Not imported:
  the AVX2 implementation, the build system, the command-line tools, the tests, the Python
  wrapper, `crypto_hash`, `randombytes`, the other implementations of the primitives.
- The first commit of the import (`mceliece: vendor the vec code of libmceliece-20260622
  unchanged`) holds these files byte for byte as in the archive; the local changes below are
  a separate commit.
- Licence: `LICENSE` (libmceliece's `doc/license.md`): "libmceliece is hereby placed into the
  public domain", SPDX `LicenseRef-PD-hp OR CC0-1.0 OR 0BSD OR MIT-0 OR MIT`. cryptoint has the
  same statement (`upstream/cryptoint/LICENSE`).

## Parameter sets

| Set | Functions | m | n | t | pk | sk | ct | ss |
|---|---|---|---|---|---|---|---|---|
| mceliece348864 | `nc_mceliece_348864_*` | 12 | 3488 | 64 | 261,120 | 6,492 | 96 | 32 |
| mceliece348864f | `nc_mceliece_348864f_*` | 12 | 3488 | 64 | 261,120 | 6,492 | 96 | 32 |
| mceliece460896 | `nc_mceliece_460896_*` | 13 | 4608 | 96 | 524,160 | 13,608 | 156 | 32 |
| mceliece460896f | `nc_mceliece_460896f_*` | 13 | 4608 | 96 | 524,160 | 13,608 | 156 | 32 |
| mceliece6688128 | `nc_mceliece_6688128_*` | 13 | 6688 | 128 | 1,044,992 | 13,932 | 208 | 32 |
| mceliece6688128f | `nc_mceliece_6688128f_*` | 13 | 6688 | 128 | 1,044,992 | 13,932 | 208 | 32 |
| mceliece6960119 | `nc_mceliece_6960119_*` | 13 | 6960 | 119 | 1,047,319 | 13,948 | 194 | 32 |
| mceliece6960119f | `nc_mceliece_6960119f_*` | 13 | 6960 | 119 | 1,047,319 | 13,948 | 194 | 32 |
| mceliece8192128 | `nc_mceliece_8192128_*` | 13 | 8192 | 128 | 1,357,824 | 14,120 | 208 | 32 |
| mceliece8192128f | `nc_mceliece_8192128f_*` | 13 | 8192 | 128 | 1,357,824 | 14,120 | 208 | 32 |

Each set has `keypair(pk, sk)`, `encaps(ct, ss, pk)`, `decaps(ss, ct, sk)`, the size macros
`NC_MCELIECE_<SET>_{PUBLICKEYBYTES,SECRETKEYBYTES,CIPHERTEXTBYTES,BYTES}` (`<SET>` in upper
case, `348864F` for the f set), and returns `NC_OK` or `NC_ERR`.

Which sets, and why:

- **All five round-4 sets.** 348864 is in the round-4 specification and has NIST KATs, but not in
  ISO's selection; it is kept because it is by far the smallest and fastest set, with the
  smallest public key (261,120 bytes).
- **The f variants.** They differ only in key generation: the f key generation looks for a
  semi-systematic form (the pivots may move within a 32 x 64 block, recorded in 8 bytes of the
  secret key), so it fails less often and is faster for the big sets; encapsulation and
  decapsulation are the same algorithms with the same sizes. The outputs are **not** identical
  to those of the non-f sets: from the same random seed the two key generations produce
  different public and secret keys, and the official KATs of an f set differ from those of its
  non-f set from the public key on (`tests/kat/mceliece/README.md`). Since the code is that of
  upstream and has its own official KATs, the cost of including them was small (ten more object
  libraries, 30 more public functions); ISO includes them.
- **Not the pc and pcf variants** ("plaintext confirmation": the ciphertext carries 32 more
  bytes, a hash of the error vector, and decapsulation checks it). They are a different
  ciphertext format, and the official KAT archive of round 4 has no known answers for them (it
  holds the ten sets here). libmceliece-20260622 ships them (`crypto_kem/<set>pc{,f}/vec`, not
  imported) and ISO includes them; adding them is a follow-up (`LIMITATIONS.md`).

## Layout and local changes

- `upstream/` holds the imported tree (paths as in the archive, above). The ten
  `crypto_kem/<set>/vec/` directories are compiled once each (OBJECT library
  `nc_mceliece_obj_<set>`) from their own directory, with every `.c` file except `wrap_*.c`
  (SUPERCOP entry points that would need upstream's build system; `nc_mceliece_api.c` replaces
  them). The primitives are compiled once (`nc_mceliece_obj_{cryptoint,sort_int16,sort_int32,
  sort_int64,xof_shake256,xof_bitwrite16}`).
- `nc_mceliece_namespace.h`, force-included in every file: `CRYPTO_NAMESPACE(x)` and
  `CRYPTO_SHARED_NAMESPACE(x)` (upstream passes them on the command line) become
  `nc_mceliece_<set>_x`, cryptoint's optimisation blockers `mceliece_*_optblocker` become
  `nc_mceliece_*_optblocker`. Every global symbol of `libnc_mceliece.a` starts with
  `nc_mceliece_` (checked with `nm -g` after the first build); on MinGW the objects are
  compiled with `-mcmodel=small` so that GCC emits no `.refptr.*` stubs. All files are compiled
  with `-fwrapv`, as cryptoint's README asks.
- `shim/`: the headers that upstream's build system generates, mapped onto libnewciphers:
  `randombytes.h` (`nc_randombytes`, which can fail), `crypto_declassify.h` (`NC_CT_DECLASSIFY`,
  `include/nc_ct.h`; `crypto_declassify_uses_valgrind` is 1 under `NC_CT_TESTING`),
  `crypto_sort_int{16,32,64}.h`, `crypto_xof_shake256.h`, `crypto_xof_bitwrite16.h` (the
  `nc_mceliece_` names of the primitives) and one directory per primitive with the generic
  `crypto_sort.h` / `crypto_xof.h` its implementation includes.
- `nc_mceliece_api.c`, compiled once per set: the three public functions, static assertions of
  the sizes of `include/nc_mceliece.h` against upstream's `params.h` (pk = PK_NROWS x
  PK_ROW_BYTES, sk = 40 + IRR_BYTES + COND_BYTES + n/8, ct = SYND_BYTES, ss = 32), the heap
  buffer of key generation, and the zeroed outputs on failure.
- Changes inside `upstream/crypto_kem/<set>/vec/` (identical in the ten sets, each marked with
  a comment `libnewciphers:`):
  1. `pk_gen.c`, `pk_gen.h`, `operations.h`, `kem_keypair.c`: the matrix of the systematic form
     and, where pk_gen keeps one, the matrix of row operations `ops` are no longer local
     arrays; `pk_gen()` gets a pointer to a buffer allocated by `nc_mceliece_api.c` (see Memory).
  2. `kem_keypair.c`: `operation_keypair()` returns `int`; a failure of `randombytes` (the one
     call of key generation, 32 bytes) returns -1 before anything is written. The seed, the
     random bytes of the attempt, the polynomial, the permutation and (f sets) the pivots are
     wiped before returning.
  3. `encrypt.c`, `encrypt.h`, `kem_enc.c`: `gen_e()` and `pke_encrypt()` return -1 when
     `randombytes` fails (also after rejected draws); `operation_enc()` then returns -1 with
     nothing written to the ciphertext (`nc_mceliece_api.c` zeroes the shared secret). The
     error vector, its positions and the random buffer are wiped.
  4. `kem_dec.c`: the error vector and the hash input are wiped before returning.
  No change touches the arithmetic, the decoder, the hashing or the declassification sites.

## Memory

All figures from the code (array sizes) or measured with `-fstack-usage` (MinGW-w64 GCC
13.2, Release build, `-O3`); other compilers and `-O0` builds can need more stack.

- **Heap**: one block per key generation, the matrix of the systematic form plus, in the sets
  whose `pk_gen` records row operations, that matrix; zeroed and freed before `keypair`
  returns. `malloc` returning NULL makes `keypair` return `NC_ERR` with nothing written (the
  test forces it with `-Wl,--wrap=malloc`). `encaps` and `decaps` allocate nothing.

  | Set | Matrix | Row operations | Block |
  |---|---|---|---|
  | 348864, 348864f | 337,920 | 73,728 | 411,648 |
  | 460896 | 718,848 | 199,680 | 918,528 |
  | 460896f | 718,848 | - | 718,848 |
  | 6688128 | 1,397,760 | 346,112 | 1,743,872 |
  | 6688128f | 1,397,760 | - | 1,397,760 |
  | 6960119 | 1,348,984 | 309,400 | 1,658,384 |
  | 6960119f | 1,348,984 | - | 1,348,984 |
  | 8192128 | 1,703,936 | 346,112 | 2,050,048 |
  | 8192128f | 1,703,936 | - | 1,703,936 |

- **Stack** (bytes): the largest frames are `pk_gen` (the bit-sliced evaluation tables of the
  Goppa polynomial and the sort list of the permutation), `operation_keypair` (the permutation
  and its sort keys, 2^m entries), `decrypt` and `genpoly_gen`:

  | Set | `pk_gen` | `operation_keypair` | `decrypt` | `genpoly_gen` |
  |---|---|---|---|---|
  | 348864 | 52,304 | 42,064 | 20,768 | 8,480 |
  | 348864f | 52,528 | 42,096 | 20,768 | 8,480 |
  | 460896 | 117,232 | 83,344 | 44,336 | 18,800 |
  | 460896f | 106,944 | 83,376 | 44,336 | 18,800 |
  | 6688128 | 107,232 | 83,808 | 44,336 | 33,200 |
  | 6688128f | 106,944 | 83,840 | 44,336 | 33,200 |
  | 6960119 | 119,632 | 83,808 | 44,336 | 28,736 |
  | 6960119f | 106,944 | 83,840 | 44,336 | 28,736 |
  | 8192128 | 107,072 | 83,984 | 43,312 | 33,200 |
  | 8192128f | 106,960 | 84,016 | 43,312 | 33,200 |

  The deepest path is key generation, `operation_keypair` + `pk_gen`: at most 203,440 bytes
  (6960119), 94,624 bytes for 348864f. With upstream's local arrays the `pk_gen` frame alone was
  up to 2,157,072 bytes (8192128: 453,136 measured with the row operations still on the stack,
  plus the 1,703,936-byte matrix), more than the default thread stack of Windows (1 MB) and of
  many thread libraries. Encapsulation needs a few kilobytes, decapsulation about 50 KB.
- The caller holds pk (up to 1.36 MB) and sk; the API does not copy them.

## Constant time

- Upstream's design: the decoder (Benes network for the support, additive FFT, Berlekamp-Massey,
  weight check) and the implicit rejection run without secret-dependent branches or memory
  addresses; the comparisons use cryptoint. Decapsulation chooses the hash input, the decoded
  error vector or the secret string s of the key (implicit rejection), with a mask byte by byte
  and hashes once (`kem_dec.c`); the weight check of the decoded vector is a mask too.
- The rejection steps of key generation and of the error-vector sampler are declassified by
  upstream (`crypto_declassify`, 58 sites in the ten sets); the list with the argument for each
  is in `docs/CT_DECLASSIFICATIONS.md`, section "Classic McEliece". Decapsulation has none.
- Checked here, in the workflow `ct-evidence` of the pull request (run 52820577505):
  `tests/ct/ct_check` targets `mceliece348864` to `mceliece8192128f` under Valgrind (key
  generation, encapsulation, decapsulation of the valid and of a modified ciphertext; secret: all
  RNG output and the secret key): 0 errors from 0 contexts for all ten sets in all four entries
  (linux-x86_64 and linux-arm64, GCC 13.3 and zig, `-O2`). The dudect target
  `mceliece348864_decaps` (decapsulation with 17 keys, the implicit-rejection path for 16 of
  them): 17 of 18 runs on the six platforms below 4.5; one of the three runs on windows-arm64
  reached max|t| = 4.75 (a slower phase of that machine; unresolved). Figures:
  `docs/CT_EVIDENCE.md`, section 17.
- Not done: BINSEC, the strict mode (all markings ignored), dudect of key generation and of the
  larger sets, and `ct_audit` (the targets `mceliece348864` to `mceliece8192128f` exist in
  `tests/ct/ct_audit.c` but have not been run; the tool is run by hand).

## Known answers and tests

`tests/test_mceliece.c` (ctest `mceliece_<set>`, one per set; `tests/kat/mceliece/README.md`):
the ten official round-4 KAT records of each set regenerated and compared field by field,
decapsulation of each, and the SHA-256 of the whole regenerated `.rsp` against that of the
official file; round trips with tampered ciphertexts and keys; RNG failure in `keypair` and
`encaps` (also after rejected draws); the padding checks of 6960119{,f}; allocation failure.
`tests/test_all.c` has a round trip and the RNG-failure checks of mceliece348864f.
The Python native backend exposes the ten sets (`newciphers.mceliece`, native only).

## Run times in CI

Wall time in seconds of each ctest `mceliece_<set>` in run 52794304040 (pull request #49,
GitHub-hosted runners, `ctest -j <processors>`, so the tests shared the processors with the rest
of the suite). One test is the whole of `tests/test_mceliece.c` for one set: in the four
Release entries the 10 KAT records (10 key generations, encapsulations and decapsulations, plus
the decapsulation of the official ciphertext) and one more key generation for the round trip
(the RNG-failure and allocation-failure checks stop before the work); in the sanitizer
entries 2 KAT records (`NC_MCELIECE_KAT_RECORDS=2`) and the same checks.

| Set | gcc linux-x86_64 | clang linux-x86_64 | gcc linux-arm64 | MinGW gcc windows-x86_64 | ASan, 2 records | UBSan, 2 records |
|---|---|---|---|---|---|---|
| 348864 | 0.72 | 0.82 | 0.52 | 0.93 | 0.36 | 0.28 |
| 348864f | 0.52 | 0.60 | 0.35 | 0.67 | 0.24 | 0.24 |
| 460896 | 2.81 | 3.47 | 2.08 | 3.99 | 0.86 | 0.88 |
| 460896f | 1.61 | 1.72 | 1.04 | 2.42 | 0.72 | 0.93 |
| 6688128 | 6.78 | 8.66 | 5.15 | 9.60 | 3.12 | 3.10 |
| 6688128f | 3.13 | 3.47 | 2.16 | 3.54 | 1.56 | 1.57 |
| 6960119 | 5.93 | 6.99 | 4.81 | 7.91 | 1.71 | 1.61 |
| 6960119f | 2.83 | 3.15 | 1.93 | 3.27 | 1.37 | 1.81 |
| 8192128 | 5.85 | 6.48 | 4.39 | 7.22 | 3.45 | 2.32 |
| 8192128f | 3.59 | 4.05 | 2.36 | 4.04 | 1.73 | 2.08 |

The ten tests together take 24.8 (gcc linux-arm64) to 43.6 seconds (MinGW) of a Release entry; the whole
suite of such an entry took 255 to 460 seconds of wall time in that run. The Python tests of
the set (`src_python/tests/test_mceliece.py`, 2 records per set and a round trip) took 9.0 s
(Python 3.11) and 12.2 s (Python 3.14) in the native-backend entries.

## Notes for callers

- `decaps` uses implicit rejection: a ciphertext of the right length that does not decrypt
  gives a pseudorandom shared secret derived from the secret key and the ciphertext, and
  `NC_OK`. It returns `NC_ERR` only for mceliece6960119{,f} when the 5 padding bits of the
  last ciphertext byte are not zero; then `ss` is zeroed.
- `encaps` returns `NC_ERR` when the RNG fails, and for mceliece6960119{,f} when a padding
  bit of the public key (the top 3 bits of the last byte of each 677-byte row) is set; the
  outputs are then zeroed. No other check of the public key is made (the specification
  defines none).
- Key generation is slow and its time varies (it restarts on failed attempts). It needs the
  heap block above.
- There is no Rust and no pure-Python port, and no OpenSSL provider or rustls exposure yet
  (`LIMITATIONS.md`).
