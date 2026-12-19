# FAEST in libnewciphers

FAEST is a VOLE-in-the-head signature scheme whose security rests on AES (or Even-Mansour
built from AES). NIST advanced it to round 3 of the Additional PQC Signatures process
(NIST IR 8610).

## Upstream

- Source: the NIST round-3 ("tweaked") submission package `FAEST_round3.zip`,
  https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/FAEST_round3.zip
  (SHA-256 `cd3d2228db4244a825e8931daf90c1ca6f795184339358f1b32c4f14fd64bc48`). This repo copies
  `Reference_Implementation/faest_<ps>/`.
- The package matches faest-ref tag `v3.0.0` (commit `ebefcbd8adda5faf447ef3dba5103794d17b4281`,
  2026-08-31, FAEST specification v3.0) at https://github.com/faest-sign/faest-ref. The package
  ships the files that faest-ref generates at build time (`parameters.h`, `faest_aes_*.c`,
  `faest_<ps>.c/.h`, `tables/`), so you don't need meson or the table generator to build it.
- Homepage: https://faest.info
- License: MIT (`LICENSE` and `AUTHORS` are copied from faest-ref). The NIST `rng.c` is not used.
  `tests/test_faest.c` has its own CTR_DRBG.
- faest-ref has newer releases on the same v3.0 spec (v3.0.1 to v3.0.4, up to 2026-12-10). They add
  speed-ups, extra clearing of secrets and bug fixes. This repo has not taken them, because they
  only build through meson-generated files. It uses the frozen round-3 package, which matches the
  official KATs.

## Parameter sets

Every set is built from the same shared core, which selects parameters at runtime through
`instances.c`.

| API suffix | Name | Level | pk | sk | sig |
|---|---|---|---|---|---|
| `128s` | FAEST-128s | L1 | 32 | 32 | 4066 |
| `128f` | FAEST-128f | L1 | 32 | 32 | 5170 |
| `192s` | FAEST-192s | L3 | 48 | 40 | 9410 |
| `192f` | FAEST-192f | L3 | 48 | 40 | 11738 |
| `256s` | FAEST-256s | L5 | 48 | 48 | 16626 |
| `256f` | FAEST-256f | L5 | 48 | 48 | 20856 |
| `em_128s` | FAEST-EM-128s | L1 | 32 | 32 | 3466 |
| `em_128f` | FAEST-EM-128f | L1 | 32 | 32 | 4170 |
| `em_192s` | FAEST-EM-192s | L3 | 48 | 48 | 7874 |
| `em_192f` | FAEST-EM-192f | L3 | 48 | 48 | 9818 |
| `em_256s` | FAEST-EM-256s | L5 | 64 | 64 | 14554 |
| `em_256f` | FAEST-EM-256f | L5 | 64 | 64 | 18084 |

The API lives in `include/nc_faest.h`. Each set has

- `nc_faest_<ps>_keypair(pk, sk)`,
- `nc_faest_<ps>_sign(sig, &siglen, m, mlen, sk)`: detached, randomized (`lambda/8` fresh random
  bytes `rho`), fixed signature length,
- `nc_faest_<ps>_sign_with_randomness(sig, &siglen, m, mlen, sk, rho, rholen)`: FAEST.Sign with
  caller-supplied `rho` of any length (deterministic for fixed inputs; `rholen = 0` is the
  deterministic variant of the specification; no RNG use),
- `nc_faest_<ps>_verify(sig, siglen, m, mlen, pk)`,
- `nc_faest_<ps>_validate_keypair(pk, sk)`: checks the key-generation rule on the OWF key and that
  `pk` belongs to `sk`. `sign` does not check the secret key, so call this for keys that come from
  storage or from another party.

All functions return 0 on success. `keypair` and `sign` fail (and wipe their outputs) if the random
number generator fails; every function fails cleanly if a heap allocation fails (see below).

Not exposed: upstream's unpacked-key API (`faest_<ps>_unpack_private_key`, `..._unpacked_sign`).
It only saves the witness extension (one AES key schedule and encryption) per signature, which is
negligible next to the VOLE commitment, and it would put the expanded witness, a secret, into
caller-managed memory.

## Changes from upstream

- `upstream/` holds the shared reference sources, `sha3/` (XKCP opt64 Keccak in plain C),
  `tables/` and `faest_<ps>.c/.h` for all 12 sets. These files are unmodified except:
  - `aes.c` / `aes.h`: upstream's optional OpenSSL (`HAVE_OPENSSL`, EVP AES-ECB) backend for the
    seed-expansion PRG was removed. This library never builds it (no OpenSSL dependency).
  - `aes.c` (`generic_prg`, `aes_extend_witness_7`) and `owf.c` (`owf_128/192/256`): the AES
    context is released before a failed backend call ends the API call (see "Failure handling"),
    and the variable of one `assert()` condition is declared unconditionally.
  Outputs and KATs are identical.
- Dropped: `randomness.c`, `crypto_sign.c/.h`, `api.h`, the `Makefile`, `NIST-KATs/` and `tests/`.
  `nc_faest.c` provides `rand_bytes()` on top of `nc_randombytes()`, plus the libnewciphers API.
- Namespacing: `nc_faest_namespace.h` is force-included into every object (`-include`). It renames
  every non-static upstream symbol to `nc_faest_<name>`. Examples: `faest_128s_sign` becomes
  `nc_faest_faest_128s_sign`, and Keccak/AES/field helpers become `nc_faest_KeccakP1600_*`,
  `nc_faest_aes128_init_round_keys` and so on. The header was generated from `nm` output.
- AES backends: there is no `config.h`, so upstream's `compat.h` enables its AES-NI and
  AES-NI+AVX2 code for x86 builds by itself. That code is compiled with per-function target
  attributes and selected at run time (`cpu.c`, CPUID), so the library still runs on CPUs without
  AES-NI. Without AES-NI the seed-expansion PRG and the OWF use Windows CNG (BCrypt) AES-ECB on
  `_WIN32` (upstream's own default; `bcrypt` is linked) and the built-in C AES elsewhere. Field
  arithmetic uses GCC vector extensions, so `-Wno-psabi` is set.

## Failure handling (added by libnewciphers)

The reference code has no error path. Its heap allocations (65 to 120 per signature, 50 to 90 per
verification; peak heap use per signature from 0.3 MB for FAEST-128f to 14 MB for FAEST-256s,
about half of that per verification) are checked with `assert()` or not
at all, and so are the return codes of the BCrypt AES backend. In a release build (`NDEBUG`) a
failed allocation was a NULL dereference and a failed BCrypt call left the PRG output
uninitialized; in a debug build either one aborted the process. Random number generator failures
were ignored. Now:

- `nc_faest_namespace.h` redirects `malloc` / `calloc` / `aligned_alloc` / `free` of the upstream
  sources to a tracked heap in `nc_faest.c` (`HAVE_ALIGNED_ALLOC` is defined so that upstream's
  `faest_aligned_alloc` goes there too).
- `nc_compat/assert.h` shadows `<assert.h>` for this target: a false `assert()` condition calls
  `nc_faest_fail()` in every build type. All of upstream's `assert()` conditions test public values
  (pointers, backend return codes, parameters of the parameter set), so no secret-dependent branch
  is added.
- A failed allocation or check returns to the API function with `longjmp()`. The API function
  wipes and frees every block the call still holds, wipes its outputs and returns `NC_ERR`.
- Every block is wiped when it is freed. Upstream frees the buffers that hold the VOLE secrets
  (`u`, `V`, the GGM tree nodes) without clearing them.
- `rand_bytes()` failures set a per-call flag that turns the result into `NC_ERR` with wiped
  outputs.

The state is per thread and per call (`_Thread_local`); nothing is shared between threads.
Stack use is small: the largest frame on the public call paths is 6.6 kB (`-fstack-usage`,
GCC 13, `-O3`), the working memory is on the heap.

`tests/test_faest.c` makes every single allocation of a signature and of a verification fail in
turn (GNU ld `--wrap=malloc`, no hook in the library) and checks the error return, the wiped
output and that no block is leaked.

## KAT status

`tests/kat/faest/PQCsignKAT_faest_<ps>.rsp` holds the first 5 records of each of the 12 official
known-answer files (`KAT/faest_<ps>/PQCsignKAT_faest_<ps>.rsp` of the round-3 package, cut after
record 4, 1.3 MB in total; the official files have 100 records and 38 MB).

`tests/test_faest.c` runs the NIST AES-256 CTR_DRBG, with a portable AES in the test only, and

- regenerates these 5 records per parameter set and compares them byte for byte with the stored
  file, i.e. seed, message, public key, secret key and signed message field by field. A mismatch
  is reported with record number and field name. The SHA-256 of each stored file is compared with
  the digest of the same prefix of the official file. **All 12 match.**
- with `NC_FULL_KAT=1` in the environment regenerates all 100 records of every file and compares
  the SHA-256 of the text with the SHA-256 of the complete official file (about half an hour;
  run on 2026-12-18: all 12 match).

Also tested for every set: round trip; altered message, altered signature (six positions),
truncated and empty signature and wrong public key are rejected; `sign_with_randomness` is
deterministic, does not touch the RNG and reproduces the KAT signature when given the DRBG output
that `sign` would draw; `validate_keypair`; RNG failure on each RNG call; NULL arguments;
allocation failure (see above).

## Caveats

- This is the reference implementation, and it is slow: the test takes a few minutes for all
  12 sets on x86-64 with `-O3`.
- FAEST is a round-3 candidate of the NIST Additional Signatures process, not a standard. The
  specification can still change.
- Secrets in stack frames of the upstream code are not wiped (heap blocks are, see "Failure
  handling"). faest-ref v3.0.1 and later clear more of them.
- See "Constant-time" below.

## Constant-time

`tests/ct/ct_check faest_128s|faest_128f|faest_em_128s` (Valgrind/ctgrind, RNG output and secret
key poisoned) is clean. With `-DNC_CT_TESTING=ON` the CMake file defines upstream's `WITH_VALGRIND`,
which maps upstream's own `faest_declassify()` (`macros.h`) to `VALGRIND_MAKE_MEM_DEFINED`. Two
markings were added for `validate_keypair` (its own verdict: the key-generation rule and the
one-bit comparison result, in each `faest_*.c`); upstream's are all public by design:
- keygen restart flag `done` (rejects AES keys whose first two bits are both 1; only reveals that a
  discarded key was rejected);
- OWF input and OWF output (together = the public key);
- `chall_3`, the Fiat-Shamir challenge that is written into the signature. Grinding
  (`check_challenge_3`), `decode_all_chall_3`, and every index used by `bavc_open` (`pos_in_tree`,
  the tree walk, the `faest_mempcpy` offsets) are functions of `chall_3`, so the signing loop and
  the BAVC opening only branch/index on public data.

AES: the portable C AES in `aes.c` (used for the OWF and, on non-Windows platforms, also for the
seed-expansion PRG) computes the S-box arithmetically (`bf8_inv` = x^254 via masked shift-and-add
GF(2^8) multiplications) without tables or secret branches, so non-Windows builds are constant time
too; no replacement was needed. On Windows the PRG uses BCrypt AES (CNG, AES-NI backed). Division
and modulo in the core only appear on public loop indices and sizes.
