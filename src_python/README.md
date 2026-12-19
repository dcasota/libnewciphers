# newciphers: the Python package of libnewciphers

One Python API, two backends:

| Backend | What runs | Constant-time | Needs |
|---|---|---|---|
| `native` (default) | the C library in `../src`, loaded as the shared library `newciphers_native` through `ctypes` | as far as the C library is (see `../docs/CT_EVIDENCE.md`) | the shared library, built once with `native/build.py` |
| `pure` | a pure-Python port of the same algorithms, one package per scheme | **no** | nothing but Python 3.11+ |

Both produce the same keys, ciphertexts and signatures for the same random bytes. Neither needs
a third-party Python package at run time: the binding uses `ctypes` from the standard library.

## Security statement

**Pure Python cannot hide secrets from timing, and no change to the Python code can fix that.**
Integers are arbitrary-precision objects whose arithmetic time depends on their value; every
intermediate value is a new heap object; `bytes`, `int`, `list` and `dict` operations branch on
their contents; the garbage collector and the interpreter's caches react to the data; and
immutable objects that held key material cannot be wiped. The pure backend is for study, testing
and interoperability, not for protecting secrets.

The answer is the one every serious Python cryptography library gives: the secret-dependent
computation does not run in Python. With the `native` backend each public operation is one call
into the C library, which is the code the timing evidence of this repository is about.

What the native backend does and does not protect:

- **Protected:** the computation itself. Key generation, signing, decapsulation, encryption and
  so on run entirely in C. The binding (`newciphers/_native/_ffi.py`) decides only on types,
  lengths and the C return code; it never reads, compares, indexes or converts a byte of a key,
  message, signature or shared secret. Random bytes come from the C library's OS generator and
  never pass through Python.
- **Not constant-time in C either, so not here:** SQIsign key generation and signing (see
  `../docs/CT_EVIDENCE.md`), and the values the C library deliberately treats as public
  (`../docs/CT_DECLASSIFICATIONS.md`), for example the number of rejection-loop rounds in ML-DSA.
- **Keys in Python objects cannot be wiped.** Keys, shared secrets and plaintexts are returned as
  immutable `bytes`; they stay in memory until the object is freed, and the freed memory is not
  cleared. Mutable buffers that the binding itself creates (output buffers, copies of
  `bytearray` / `memoryview` arguments, C contexts of `Rijndael256` and the incremental Ascon
  classes) are wiped with `nc_memzero`. Memory is not locked: it can reach swap or a core dump.
- **Lengths are public.** Message, signature and key lengths, the error/success result and the
  total running time of variable-length operations are visible, as in the C library.
- **The RNG hook is a test facility.** While `set_randombytes_hook` is installed, the C library
  fetches its random bytes from Python (so the known-answer tests work); those bytes live in
  Python objects and the callback is not constant-time. The hook is process-wide in both backends.
- **Pure-only operations** (QR-UOV `sign(..., spec_compat=True)`, private helpers the tests call)
  have no C counterpart. In `native` mode they raise `ReferenceOnlyError`.
- **Not measured:** the timing evidence was gathered on the static C library. A Valgrind
  (ctgrind) run of the shared library through the Python binding has not been done yet; the
  dudect-style measurement through the Python API (`native/ct_timing.py`, numbers below) is a
  plausibility check for two operations, not a proof.
- Everything in the warning of the root README still applies: most schemes are candidates.
  The complete list of limitations of all three languages is in `../LIMITATIONS.md`.

## Backends: selecting and inspecting

```python
from newciphers import backend

backend.require_native()        # raises BackendUnavailableError unless the library is loaded and verified
backend.info()                  # mode, library path, API hash, RNG source, what is wired to which C function
backend.select("pure")          # process-wide; "native" | "native+reference" | "pure"
with backend.use("pure"):       # current thread only
    ...
```

| Mode | C-backed operations | Pure-only operations | Library missing |
|---|---|---|---|
| `native` (default) | C library | `ReferenceOnlyError` | `BackendUnavailableError` on every operation |
| `native+reference` | C library | pure Python, with a `ReferenceBackendWarning` | `BackendUnavailableError` |
| `pure` | pure Python | pure Python | works |

The environment variable `NEWCIPHERS_BACKEND` sets the mode at import; a value that is not one of
the three names is an `ImportError`. **There is no automatic fall-back from native to pure in any
mode**: a missing or mismatching library is a hard error, and pure Python runs only where it was
selected by name. `BackendUnavailableError` and `ReferenceOnlyError` derive from `RuntimeError`,
not from `NcError`, so code that catches `NcError` for bad input cannot swallow them.

Every public operation shows where it goes: `mlkem_768.decaps.newciphers_native` is
`"nc_mlkem_768_decaps"`, `.newciphers_pure` is the pure implementation.

## Building the native library

Needs CMake 3.19+, Ninja or Make, and GCC or clang (MinGW-w64 GCC on Windows). No other
dependency. From `src_python`:

```
python native/build.py --build-dir <directory outside the repository> --jobs 2
```

It writes `newciphers_native.dll` (Windows), `.so` (Linux) or `.dylib` (macOS) into the build
directory and prints its path. The package looks for the library in exactly two places, by
absolute path (no `PATH` / `LD_LIBRARY_PATH` search, no download):

1. the file named by the environment variable `NEWCIPHERS_NATIVE_LIB`;
2. `newciphers/_native/lib/`, where `build.py --install` copies it. The file is a build product
   and is ignored by git; never commit it.

Notes per platform:

- **Windows (MinGW-w64, tested with GCC 13.2):** use a build directory with a plain ASCII path
  outside OneDrive. The DLL links the compiler run time statically and imports only
  `KERNEL32.dll`, `msvcrt.dll` and `bcrypt.dll`. MSVC is not supported by the C library.
- **Linux (GCC or clang) and macOS (Apple clang):** the same command. The link step hides every
  symbol except three (`-Wl,--exclude-libs,ALL -Bsymbolic` on ELF, `-exported_symbol` on macOS).
  These two builds are written but have **not been run** by the author of the binding.
- Python and the library must have the same word size (both 64-bit); the loader checks it.

How the pieces fit:

- `native/gen_bindings.py` reads `../include/nc_*.h` (through `cc -E`) and derives, for every
  public function, the role and length of each parameter. Lengths that a prototype cannot express
  are stated in `native/rules.py`; a buffer without a known length stops the generator. It writes
  `newciphers/_native/_spec.py` (committed) and `nc_native_exports.c` (in the build directory).
- `nc_native_exports.c` is compiled into the library. It assigns every function to a typed
  function pointer, so the **C compiler rejects the build if the generator misread a prototype**,
  and it exports the table of functions, the values of all size macros and the layout of the
  public structures as the compiler sees them, plus a hash of the whole interface.
- At load time the package checks that hash against `_spec.py`, the word size and the structure
  layouts, and takes every buffer size from the library itself. A library built from other
  headers is refused.
- After a change to `../include`: run `python native/build.py ...` again (it regenerates
  `_spec.py`); `python native/gen_bindings.py --check` tells whether `_spec.py` is current.

The binding layer in short: `bytes` arguments are passed by pointer without a copy, other
buffers are copied to a private buffer and wiped afterwards; every length is checked before the
call; output buffers are allocated by the binding, carry a guard zone that is checked after the
call (a violation aborts the process), and are wiped after their content was copied into the
returned `bytes`; the GIL is released during every C call, so threads run in parallel; the C
functions keep no shared state except the process-wide RNG override.

## What was verified (2026-12-19, Windows 11, MinGW-w64 GCC 13.2, Python 3.14)

| Check | Result |
|---|---|
| Whole suite, `NEWCIPHERS_BACKEND=native+reference` (all known-answer tests through the C library) | 453 tests, OK, 8 skipped (the `NC_FULL_KAT=1` ones) |
| Whole suite, `NEWCIPHERS_BACKEND=pure` | 453 tests, OK, 8 skipped |
| Native against pure, same random bytes, keys / signatures / ciphertexts compared bit for bit (`NC_FULL_KAT=1`) | all 115 signature parameter sets and all 6 KEM sets identical |
| Error behaviour of both backends side by side (`NC_FULL_KAT=1`) | 5805 invalid calls, no difference in the rules of PORTING.md (863 wrong-type calls where a pure port is laxer than `NcError`) |
| Every function of `../include/nc_*.h` called through the Python API | 590 of 590 |
| Library missing, wrong file, built from other headers, misspelt backend name | hard errors, no key material produced (subprocess tests) |
| Eight threads, four schemes; GIL released during a C call | OK |

Timing through the Python API (`native/ct_timing.py`, Welch t-test, fixed against random
secret; |t| > 10 would indicate a secret-dependent difference, |t| < 4.5 means nothing detected):

| Target | native, 3 runs of 100,000 samples | pure, 8,000 samples (ML-DSA: 2,000) |
|---|---|---|
| ML-KEM-768 decaps, control (nothing differs) | max \|t\| 1.61 | 0.55 |
| ML-KEM-768 decaps, only the secret vector differs | max \|t\| 1.98 | 2.30 |
| ML-KEM-768 decaps, valid against rejected ciphertext | max \|t\| 1.81 | 2.71 |
| ML-DSA-44 sign, fixed against other keys | max \|t\| 2.53 | 1.38 |
| mean time of one ML-KEM-768 decaps | about 40 microseconds | about 8 milliseconds |

How to read this: for the native backend no difference was found (the ML-KEM targets behave like the
control), so the binding adds nothing measurable on top of the C code for these two operations. For the pure backend the test
found nothing either, **which does not make it safe**: its calls are 200 times longer and vary by
hundreds of microseconds from run to run, so this many samples cannot resolve the effects that
make pure Python unsafe. That it is not constant-time follows from how the interpreter works
(see the security statement), not from this measurement. Two traps showed up while writing the
script and are documented in it: comparing keys with different public parts measures the public
rejection sampling of the ML-KEM matrix (|t| up to 53), and a fixed class that is always copied
from the same Python object is about 80 ns faster for cache reasons (|t| up to 17).

Not done: a build on Linux or macOS; a Valgrind (ctgrind) run of the shared library through the
binding; timing measurements of the other schemes.

## Running the tests

From this directory (`src_python`), with the native library built:

```
set NEWCIPHERS_NATIVE_LIB=<path of newciphers_native.dll>      (export ... on Linux / macOS)
set NEWCIPHERS_BACKEND=native+reference
python -m unittest discover -s tests
```

`native+reference` is the mode for the suites: every operation that exists in C runs in C, and
the few pure-only test hooks still run (the strict default `native` refuses them by design).
`python native/run_suite.py --backend native+reference` does the same and prints the library it
used. To test the pure port alone, without any library: `NEWCIPHERS_BACKEND=pure`. Without a
library and without `NEWCIPHERS_BACKEND=pure` the scheme tests fail with
`BackendUnavailableError`; that is the intended behaviour, not a broken checkout.

One scheme only, for example the shared code: `python -m unittest tests.test_common`

The known-answer files are read from `../tests/kat/`, so keep the repository layout intact.
Pure Python is slow, so long known-answer sets are cut to their first vectors by default.
Set the environment variable `NC_FULL_KAT=1` to run them in full.

Tests of the backend itself: `tests/test_native_backend.py` (selection, missing or wrong
library, RNG hook, argument checks, threads) and `tests/test_native_cross.py` (every parameter
set natively, native against pure bit for bit, error behaviour of both backends side by side,
and a check that every function of `../include/nc_*.h` was called through the Python API).
`python native/ct_timing.py --backend native|pure` is the dudect-style timing comparison.

## Layout

```
src_python/
  PORTING.md                  conventions every port follows
  pyproject.toml              package metadata (no dependencies)
  native/                     build of the shared library: build.py, gen_bindings.py, rules.py,
                              inject.cmake + native.cmake, run_suite.py, ct_timing.py
  newciphers/
    backend.py                backend selection and dispatch
    _native/                  the ctypes binding (_spec.py is generated; lib/ holds the built library)
    common/                   shared code: RNG, NIST CTR_DRBG, AES, errors
    <scheme>/                 one package per scheme, named like ../src/<scheme>
    <scheme>/README.md        what is ported, test status, speed
  tests/
    test_common.py            tests of the shared code
    test_<scheme>.py          one test file per scheme
    test_native_*.py          the native backend and its comparison with the pure port
```

## Using it

No installation is needed: run Python from `src_python`, or add this directory to
`PYTHONPATH`. (`pip install .` also works; run `native/build.py --install` first so that the
shared library is inside the package.) Build the native library, or select the pure backend
explicitly, before the first operation.

Each parameter set mirrors the C API of `../include/nc_<scheme>.h`:

- KEM: `keypair() -> (pk, sk)`, `encaps(pk) -> (ct, ss)`, `decaps(ct, sk) -> ss`
- Signature: `keypair() -> (pk, sk)`, `sign(msg, sk) -> sig`, `verify(sig, msg, pk) -> bool`

Inputs and outputs are `bytes` (`bytearray` and `memoryview` are accepted as inputs). Errors
raise `newciphers.common.NcError`; a signature of the wrong length is simply invalid (`False`).
The API is the same in both backends; code written against one runs on the other unchanged.

### Shared code (`newciphers.common`)

| Name | Purpose |
|---|---|
| `randombytes(n)` | `n` random bytes from the system RNG, or from the hook if one is set (the native backend draws its random bytes inside the C library instead) |
| `set_randombytes_hook(fn)` | install `fn(n) -> bytes` as the RNG of both backends; `None` restores the system RNG |
| `NistCtrDrbg(seed48).random_bytes(n)` | the NIST AES-256 CTR_DRBG behind the known-answer files |
| `aes.AES(key)` | AES-128/192/256: `encrypt_block`, `decrypt_block`, `encrypt_blocks` |
| `aes.ctr_keystream(key, iv16, n)` | `n` bytes of AES-CTR keystream (128-bit big-endian counter) |
| `aes.ecb_encrypt(key, data)` | AES-ECB over whole blocks |
| `ct_eq(a, b)` | byte string comparison (`hmac.compare_digest`) |
| `NcError` | the exception raised on bad input or failed verification |

A deterministic run, as the known-answer tests do it:

```python
from newciphers.common import NistCtrDrbg, set_randombytes_hook

set_randombytes_hook(NistCtrDrbg(seed).random_bytes)   # seed: 48 bytes
# ... keypair(), encaps(), sign() now draw from the DRBG ...
set_randombytes_hook(None)                              # back to the system RNG
```

## Status

The table describes the pure port; `newciphers/<scheme>/README.md` is the authoritative, more
detailed source for each scheme. The native backend covers every function and parameter set of
`../include/nc_*.h` (590 functions at the time of writing; `tests/test_native_cross.py` fails if
one is not reachable through the Python API).

| Scheme | Status of the pure port (default test run; more with `NC_FULL_KAT=1`) |
|---|---|
| mlkem | complete: 512/768/1024, 240 ACVP vectors |
| mldsa | complete: 44/65/87 with HashML-DSA, external mu and secret-key validation, 228 ACVP vectors |
| slhdsa | complete: all 12 sets and all 12 pre-hash functions; bit-exact key generation, signing and verification vectors for every set (about 5 minutes) |
| ascon | complete: all official vectors, incremental hashing, truncated tags and nonce masking |
| hqc | complete: HQC-1/3/5, 100 vectors per set (5 field by field, the rest by checksum) |
| rijndael256 | complete: 576 vectors |
| wgcm | complete: 3 profiles, 45 AEAD and 32 hash vectors |
| accordion | complete: 6 modes, 780 vectors plus 3 third-party CHCTR2 vectors |
| faest | complete: all 12 sets, 2 official records per set field by field, 5 with `NC_FULL_KAT=1` (about 9 minutes) |
| mayo | complete: 4 sets; all 100 official vectors for MAYO-1/2, for MAYO-3/5 with `NC_FULL_KAT=1` |
| uov | complete: 12 sets; 100 vectors per level-I set by checksum, the first 3 official vectors for levels III/V (about 8 minutes) |
| qruov | complete: 30 sets, leak-free and spec-exact signing; every set has a bit-exact check in the default run (4 sets in full, 6 sets 2 vectors, levels 3/5 the first vector; up to 25 minutes) |
| snova | complete: the 9 SHAKE sets, the first 3 official vectors per set, 100 with `NC_FULL_KAT=1` |
| mqom | complete: 18 sets; 3 vectors per category-1 set and 1 per category-3/5 set, 10 per set with `NC_FULL_KAT=1` |
| sdith | complete: 12 sets; 20 vectors (3 per category-1 set, 1 per category-3/5 set), 80 with `NC_FULL_KAT=1` |
| sqisign | complete: levels 1/3/5; key generation and signing for 3/2/1 vectors and 5 verifications per level, all 100 per level with `NC_FULL_KAT=1` |

The shared code (`newciphers.common`) is complete and tested.
