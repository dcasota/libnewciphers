# Test vectors for nc_hash

All files were downloaded on 2026-12-19. No expected value was produced by this library.

## NIST CAVP response files (byte-oriented)

Source page: <https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/secure-hashing>

| Archive | URL | SHA-256 of the archive |
|---|---|---|
| `shabytetestvectors.zip` (CAVS 11.0 / 11.1; SHA-512/256 files CAVS 21.1, 2017) | `https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/shs/shabytetestvectors.zip` | `929ef80b7b3418aca026643f6f248815913b60e01741a44bba9e118067f4c9b8` |
| `sha-3bytetestvectors.zip` (CAVS 19.0, 2016) | `.../documents/sha3/sha-3bytetestvectors.zip` | `cd07701af2e47f5cc889d642528b4bf11f8b6eb55797c7307a96828ed8d8fc8c` |
| `shakebytetestvectors.zip` (CAVS 19.0, 2016) | `.../documents/sha3/shakebytetestvectors.zip` | `debfebc3157b3ceea002b84ca38476420389a3bf7e97dc5f53ea4689a16de4c7` |

Files taken (`<A>` = `SHA224`, `SHA256`, `SHA384`, `SHA512`, `SHA512_256`, `SHA3_224`, `SHA3_256`,
`SHA3_384`, `SHA3_512`):

| File | Content | Vectors here |
|---|---|---|
| `<A>ShortMsg.rsp` | every message length from 0 to one block, in bytes | unchanged: 65, 65, 129, 129, 129, 145, 137, 105, 73 |
| `<A>LongMsg.rsp` | long messages (up to about 13 kB) | **trimmed**: 17, 17, 33, 33, 33, 26, 26, 26, 26 |
| `<A>Monte.rsp` | Monte Carlo test, 100 checkpoints of 1000 hashes each | unchanged |
| `SHAKE128ShortMsg.rsp`, `SHAKE256ShortMsg.rsp` | fixed output length (128 / 256 bits) | unchanged: 337, 273 |
| `SHAKE128LongMsg.rsp`, `SHAKE256LongMsg.rsp` | long messages | **trimmed**: 26, 26 |
| `SHAKE128VariableOut.rsp`, `SHAKE256VariableOut.rsp` | output lengths from 16 to 140 bytes (SHAKE128) and 2 to 250 bytes (SHAKE256) | unchanged: 1126, 1246 |
| `SHAKE128Monte.rsp`, `SHAKE256Monte.rsp` | Monte Carlo test with varying output length | unchanged |

Not taken: the SHA-1 and SHA-512/224 files (functions not implemented), the `*Monte.txt` files
with intermediate values, and the bit-oriented archives.

### Trimming rule

The `*LongMsg.rsp` files are the large ones (up to 1.7 MB each, 15 MB together). Of each, the
vectors with index 0, 4, 8, ... (every fourth) and the last (longest) one are kept; every kept
vector is byte-for-byte the NIST one, and the first two lines of each trimmed file say so. All
other files are complete. Line ends are normalised to LF. The script is
`src/hash/tools/prep_vectors.py`.

### Monte Carlo procedures

The tests implement the procedures of the validation-system documents: SHAVS section 6.4
(SHA-2: each message is the concatenation of the three previous digests), SHA3VS section 6.2.3
(SHA-3: each message is the previous digest) and SHA3VS section 6.3.3 (SHAKE: the message is the
leftmost 128 bits of the previous output, zero-padded if the output was shorter; the next output
length is `min + (last 16 bits of the output mod (max - min + 1))` bytes, starting with the
maximum). The procedures were written from memory of those documents; that they are right is
shown by all 100 checkpoints of every file matching.

## `million_a.rsp`

Digest of one million bytes `0x61` for SHA-224, SHA-256, SHA-384, SHA-512 (the long-message
example of FIPS 180) and SHA3-224/256/384/512 (Keccak team known-answer tests), extracted by
`src/hash/tools/million_a.py` from the table at <https://www.di-mgt.com.au/sha_testvectors.html>.
That table has no value for SHA-512/256 or SHAKE, so there is no million-`a` test for those.
