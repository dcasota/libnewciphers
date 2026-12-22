# Python port of libnewciphers: conventions (every port follows these)

Goal: a native, pure-Python port of the C library in `../src`, one package per scheme. The port itself
contains no bindings to the C code and uses no third-party packages (standard library only; `hashlib`
supplies SHA-2, SHA-3 and SHAKE). Target: Python 3.11+. All text in English.

The pure port is the reference. What protects secrets is the native backend, which sits behind the same
API and is NOT part of a scheme package: see "Backends" at the end of this file.

## Layout
- `src_python/newciphers/common/`      shared code (owner: the "common" port; nobody else edits it)
- `src_python/newciphers/<scheme>/`    one package per scheme, same names as `../src/<scheme>`
- `src_python/tests/test_<scheme>.py`  one test file per scheme (unittest; runnable with `python -m unittest`)
- `src_python/newciphers/<scheme>/README.md`  what is ported, what is not, test status, speed
- Known-answer files are read from `../tests/kat/<scheme>/` (do not copy them).
Only touch your own scheme packages, your own test files and nothing else.

## Common API (`newciphers.common`)
- `randombytes(n: int) -> bytes`               system RNG (`secrets.token_bytes`) unless a hook is set
- `set_randombytes_hook(fn | None)`            fn(n) -> bytes; tests use it for deterministic KATs
- `NistCtrDrbg(seed48: bytes)` with `.random_bytes(n) -> bytes`   the NIST AES-256 CTR_DRBG of the KAT files
- `aes.AES(key: bytes)` with `.encrypt_block(b16) -> bytes`, `.decrypt_block(b16) -> bytes` (AES-128/192/256),
  plus `aes.ctr_keystream(key, iv16, n)` and `aes.ecb_encrypt(key, data)`
- `ct_eq(a: bytes, b: bytes) -> bool`          (`hmac.compare_digest`)
- `class NcError(Exception)`

## Public API of a scheme (mirror the C API in `../include/nc_<scheme>.h`)
One class or module-level namespace per parameter set, named like the C suffix, for example
`newciphers.mlkem.mlkem_768`:
- KEM:        `keypair() -> (pk, sk)`, `encaps(pk) -> (ct, ss)`, `decaps(ct, sk) -> ss`
- Signature:  `keypair() -> (pk, sk)`, `sign(msg, sk) -> sig`, `verify(sig, msg, pk) -> bool`
- Size constants: `PUBLICKEYBYTES`, `SECRETKEYBYTES`, `CIPHERTEXTBYTES`, `BYTES`
- Symmetric schemes: functions named like the C ones without the `nc_` prefix; errors raise `NcError`
  (a failed AEAD tag check raises `NcError` and returns no plaintext).
Inputs and outputs are `bytes`.

## Correctness (the acceptance criterion)
- The port must be bit-compatible with the C library: same keys, ciphertexts and signatures for the same
  random bytes. Prove it with the vectors in `../tests/kat/<scheme>/` (see `../tests/test_<scheme>.c` for
  how the C test reads them and seeds the DRBG).
- Pure Python is slow. Where the full KAT set would take more than about 2 minutes per parameter set, test
  the first N vectors by default and the full set when the environment variable `NC_FULL_KAT=1` is set.
  State N and the measured time in the scheme README.
  This rule is for the known-answer files of a scheme. It does not apply to an external conformance
  suite (Project Wycheproof, NIST ACVP) whose purpose is that every vector is run: such a suite runs
  completely by default, in both backends, whatever it takes, and is never put behind `NC_FULL_KAT`.
  State the measured time in the scheme README. In use: the Wycheproof tests of ML-KEM and ML-DSA
  (`tests/test_mlkem.py`, `tests/test_mldsa.py`).
- Also test: round trip, a modified ciphertext/signature/tag is rejected, wrong key lengths raise `NcError`.
  A signature of the wrong length is simply invalid: `verify` returns `False`, as the C functions do.
- Port every parameter set the C header exposes. If one cannot be finished, say so in the README and in
  your final report. Never fake a result, never hard-code expected outputs, never skip a failing test.
- QR-UOV: port the default leak-free signing behaviour of the C library (see `../src/qruov/README.md`).

## Security statement (put it in each scheme README)
Pure Python cannot be made constant-time (big integers, table lookups and the interpreter itself are
data-dependent). The Python port is for study, testing and interoperability, not for protecting secrets.
Secrets belong to the native backend (`newciphers.backend`), which runs the same operation in the C library.

## Backends (`newciphers.backend`, `newciphers/_native/`, `native/`)
Every scheme package ends with

    from .. import backend as _backend
    _backend.wire(__name__)

which replaces, in place, the public operations of the package by dispatchers: C library by default, the
pure code of the package only when the mode `pure` (or, for pure-only operations, `native+reference`) was
selected by name. There is no automatic fall-back. Keep these two lines last in `__init__.py`.

What a scheme package must keep true so that the wiring stays mechanical:
- A function `nc_<scheme>_<ps>_<method>` is the method `<method>` of the parameter-set object, found as
  `PARAMETER_SETS[<ps>]`, `PARAMETER_SETS["<scheme>_<ps>"]`, `<scheme>_<ps>` or `<ps>` in the package.
  A function without a parameter set, `nc_<scheme>_<name>`, is the module-level function `<scheme>_<name>`.
- The Python parameters are the C inputs in C order, without output buffers and lengths (`sign(msg, sk)`
  for `sign(sig, siglen, m, mlen, sk)`). Extra Python parameters must come last and have defaults; a call
  that sets one of them to a non-default value is a pure-only operation.
- Results are the C outputs in C order (`keypair() -> (pk, sk)`); a single output is returned bare;
  functions named `verify*`, `*_verify*`, `check_*`, `validate_*` return `bool`; everything else raises
  `NcError` when the C function fails.
- Wrong type or wrong length of a fixed-size input: `NcError`. A signature of the wrong length: `False`.
  A bad argument to a verify function (context longer than 255 bytes, unknown pre-hash function, digest of
  the wrong length) is `NcError`, not `False`. Both backends must agree; `tests/test_native_cross.py`
  (class `ErrorParity`) compares them call by call. Known difference: for a wrong TYPE the native backend
  always raises `NcError`, while several pure ports raise `TypeError` or accept an `int` as `bytes(int)`.
- Rules like these that concern only public values (lengths, algorithm identifiers, the `None` = empty
  input of the symmetric schemes) are implemented as small adapters in `newciphers/_native/_schemes.py`.
- Public methods of a parameter-set object, and functions in `__all__`, that have no C counterpart are
  treated as pure-only (refused in mode `native`). Helpers that touch no key material are listed in
  `NEUTRAL` in `newciphers/_native/_schemes.py`.
- Stateful public classes (`Rijndael256`, the incremental Ascon classes, `WgcmIvgen`, `Hash`, `Hmac`,
  `AeadNoncegen`, `HpkeContext`, `keys.der.Reader`) have a hand-written native counterpart in
  `newciphers/_native/_schemes.py`; a new public method needs one there too (the wiring refuses to start if
  one is missing). A native object that holds key material keeps it in a C structure, wipes it on `clear()`
  and when it is collected, and cannot be copied or pickled.
- A package whose Python API has another shape than the C one is wired function by function in
  `_schemes.py` (`_wire_hpke`, `_wire_keys`): a suite is a tuple in Python and a structure in C, errors
  carry the C code (`HpkeError.code`, `KeysError.code`), keys and parse results are named tuples in Python
  and structures of pointers in C, and several C outputs are returned in another order
  (`hpke_setup_sender -> (enc, ctx)`). A new public function of such a package needs an entry there; the
  wiring refuses to start if a C function of the package has no Python operation.
- `newciphers.common.rng` must keep the module attribute `_hook` and `randombytes`: the native backend reads
  them to pass the RNG hook on to the C library.

After a change to `../include/nc_*.h`:
1. `python native/gen_bindings.py` (needs a C compiler for `cc -E`). It regenerates
   `newciphers/_native/_spec.py` and `../src/common/nc_exports.txt`, the export list of the shared C
   library. If it stops with "no length rule", add the length of the named buffer to
   `native/rules.py`; never add a default there. Commit both files. What the generator reads from a
   prototype and what a rule can say is listed at the top of `rules.py`: besides fixed sizes and sizes
   computed from input lengths, a capacity may be the result of a size function of the library itself
   (`("lookup", "nc_hash_digest_len", "id")`), an output may come with its capacity
   (`uint8_t *out, size_t outcap, size_t *outlen`), a function may return a size, a yes/no answer
   (`rules.RESULT_VALUES`), an enum or a row of a constant table, and a structure may contain other
   structures and pointers; the meaning of every pointer field is stated in `rules.STRUCT_POINTERS`. A new
   scheme header is added to `SCHEMES` in `gen_bindings.py`. Anything the generator does not understand
   stops it.
2. `python native/build.py --build-dir <dir>` to rebuild the shared library (a library built from older
   headers is refused at load time: the interface hash differs).
3. `python native/run_suite.py --backend native+reference` (the last test of `test_native_cross.py` fails if
   a C function was not exercised through the Python API; add it to that file).

The binding (`newciphers/_native/_ffi.py`) must never look at buffer contents: it may branch only on types,
lengths and C return codes. Do not add per-scheme Python code that touches key or message bytes; if a
conversion is needed, it belongs in C.
