# newciphers.lms: LMS / HSS signature verification

Pure-Python port of `../../../src/lms` (C API `include/nc_lms.h`): RFC 8554 and NIST
SP 800-208, all 20 LMS and 16 LM-OTS parameter sets (SHA-256, SHA-256/192, SHAKE256/256,
SHAKE256/192, from `hashlib`).

| C | Python |
|---|---|
| `nc_lms_verify` | `lms_verify(sig, msg, pk) -> bool` |
| `nc_lms_hss_verify` | `lms_hss_verify(sig, msg, pk) -> bool` |

Verification only, like the C library: no key generation, no signing (LMS is stateful; the
reasons are in `../../../src/lms/README.md`). The same strict parsing rules as the C code. An
argument that is not `bytes`, `bytearray` or `memoryview` raises `NcError`. By default the two
functions run in the C library (`newciphers.backend`); the pure code runs with the backend
`pure`. The inputs are public, so timing is not a concern here; the pure code is slower (up to
34 x 255 = 8,670 chain hashes per LMS signature with w = 8 and n = 32).

Tests: `tests/test_lms.py` reads every file of `../../../tests/kat/lms` (2 RFC 8554 and 4 draft
HSS signatures, 16 ACVP sigVer tests, 62 ACVP sigGen signatures, each through both functions)
and derives invalid inputs from them; `tests/test_native_cross.py` (`Classical.test_lms`)
compares the two backends on the IETF vectors and random changes of them.
