# Classic McEliece known-answer digests

Source: the official known answers of the Classic McEliece team, round-4 submission,
`mceliece-kat-20221023.tar.gz` from <https://classic.mceliece.org/nist.html>
(<https://classic.mceliece.org/nist/mceliece-kat-20221023.tar.gz>, 97,874,450 bytes,
SHA-256 `e63963668d05b78c37bf33994579a12e5792ca086d8d7f2a65df1abc3739dbc3`), files
`KAT/kem/mceliece<set>/kat_kem.rsp`. Ten records per parameter set, generated with the NIST
AES-256 CTR_DRBG seeded with the bytes 00..2F. Neither the libmceliece tarball nor this
repository contains the `.rsp` files: with a public key of 261,120 to 1,357,824 bytes per
record they are 5.4 MB to 27.4 MB each (172 MB together).

What is here instead, per set, `kat_<set>.txt` (5.5 KB to 7.8 KB each), written by
`tools/digest_rsp.py`:

- the header line of the `.rsp` (`# kem/mceliece<set>`), the SHA-256 and the length of the
  whole `.rsp`, the number of records;
- per record `count`, `seed`, `ct` and `ss` copied from the `.rsp`, and `pk_sha256`,
  `sk_sha256`: the SHA-256 of the public and secret key bytes.

| Set | `.rsp` bytes | SHA-256 of the `.rsp` |
|---|---|---|
| 348864 | 5,356,212 | `76351ed2e95a616ca76230bac579cead21012d89181c7398381d0bbe904ab92c` |
| 348864f | 5,356,213 | `d0d5ea348a181740862dcc8476ff7d00ce44d1c6e36b2145289d97f580f2cd7d` |
| 460896 | 10,760,532 | `fd785edfe1b721fb24fe159cb9f30cc17daec3d188d59a4bf47a83388880192e` |
| 460896f | 10,760,533 | `552da50baff2666db7b64486c88da4e2b65b25c3d5424be682ca08ffce15a356` |
| 6688128 | 21,184,693 | `3f926328959729c61a11b11ab6326246a42d9b3e76943bba2625342ea33723e2` |
| 6688128f | 21,184,694 | `7b64c9882a00bc984e0ca9d3748d0b1bd9215d1bcf921643ee88d28d539303d8` |
| 6960119 | 21,231,273 | `e4d608fa9795c1a1704709ab9df3940ae1dbf0f708cc0dbdf76c8f3173088e46` |
| 6960119f | 21,231,274 | `d6d3e929ff505108fd545d14df5f5bac234cd6d882f0eed3fd628f122e3093c6` |
| 8192128 | 27,445,093 | `beb28fc0d1555a0028afeb6ebc72b8337f424a826be3d49b47759b8bda50db90` |
| 8192128f | 27,445,094 | `3fdb40d47705829c16de4fb5a81f7c095eb4dadc306cfc2c89eff2f483c42402` |

The f files are one byte longer because their header line names the set with the `f`. Their
public and secret keys differ from those of the set without `f` (a different systematic form,
the f secret key records its pivots), so each set has its own digests; ciphertexts differ with
the keys.

## Who reads them

- `tests/test_mceliece.c` (ctest `mceliece_<set>`, one per set): regenerates the records with
  the DRBG installed as the RNG hook, compares every field, decapsulates the regenerated
  ciphertext, and, when all ten records ran, compares the SHA-256 of the regenerated `.rsp`
  text with `rsp_sha256`. The number of records comes from the second argument or from
  `NC_MCELIECE_KAT_RECORDS` (the sanitizer jobs of CI use 2; `docs/CI.md`); by default all
  ten run.
- `src_python/tests/test_mceliece.py`: the same through the Python API (native backend only,
  there is no pure-Python port); the first 2 records of each set by default, all 10 and the
  whole-file digest with `NC_FULL_KAT=1`.
- No Rust test: there is no Rust port yet.

## Regenerating

Download the archive into an empty directory of its own, check its SHA-256 against the value
above, unpack it there, and run

    python -I tests/kat/mceliece/tools/digest_rsp.py <dir>/KAT/kem tests/kat/mceliece

(`--check` compares instead of writing). The script uses only the standard library and parses
the `.rsp` strictly.

Licence: the KAT archive holds only the `.rsp` files, without a licence file. The NIST page of
the Classic McEliece team lists it as the "KAT files accompanying round-4 submission package",
and its implementation page states "All of the official software is in the public domain"
(<https://classic.mceliece.org/impl.html>; libmceliece's own statement is
`src/mceliece/LICENSE`). The digests here are derived from those files.
