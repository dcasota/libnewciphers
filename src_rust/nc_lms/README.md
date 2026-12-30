# nc_lms (Rust): LMS / HSS signature verification

Native Rust port of `../../src/lms` (C API `include/nc_lms.h`): RFC 8554 and NIST SP 800-208,
all 20 LMS and 16 LM-OTS parameter sets (SHA-256, SHA-256/192, SHAKE256/256, SHAKE256/192).

| C | Rust |
|---|---|
| `nc_lms_verify(sig, siglen, m, mlen, pk, pklen)` | `nc_lms::verify(sig, msg, pk) -> bool` |
| `nc_lms_hss_verify(sig, siglen, m, mlen, pk, pklen)` | `nc_lms::hss_verify(sig, msg, pk) -> bool` |
| `NC_LMS_BYTES`, `NC_LMS_PUBKEY_MAXBYTES`, `NC_LMS_HSS_BYTES`, `NC_LMS_HSS_PUBKEY_MAXBYTES`, `NC_LMS_HSS_MAX_LEVELS` | `BYTES`, `PUBKEY_MAXBYTES`, `HSS_BYTES`, `HSS_PUBKEY_MAXBYTES`, `HSS_MAX_LEVELS` |

Verification only, like the C library: no key generation, no signing (LMS is stateful; the
reasons are in `../../src/lms/README.md`). The same strict parsing rules as the C code
(unknown typecodes, inexact lengths, types that differ from the key's, mixed hash functions,
HSS levels outside 1..8: `false`). The hash functions are those of `nc_common` (`sha2::Sha256`,
`keccak::Shake256`). Inputs are public; the code is not constant-time and needs not be.
`#![forbid(unsafe_code)]`; every index is into a slice whose length was checked first.

Tests (`cargo test --release -p nc_lms`): `tests/kat.rs` reads every file of
`../../tests/kat/lms` (2 RFC 8554 and 4 draft HSS signatures, 16 ACVP sigVer tests and 62
ACVP sigGen signatures, each through both functions), derives invalid inputs from them
(truncations, extensions, typecodes, q, levels, Nspk, flipped bits) and runs a deterministic
mutation fuzzer; the unit tests check the parameter table against the formulas of RFC 8554
Appendix B. Not checked with Valgrind or dudect (there is no secret).
