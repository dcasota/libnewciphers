# Test vectors for nc_hpke

The RFC and draft sources were downloaded on 2026-12-19, the Wycheproof files on 2026-12-22.
No expected value was produced by this library.

| File | Source | Content |
|---|---|---|
| `rfc9180_cfrg.txt` | `test-vectors.json` of <https://github.com/cfrg/draft-irtf-cfrg-hpke>, commit `b1f7cb0cdeab6906c61b3d6574e8bdfdbe1cd3fb` (SHA-256 of the file `61fc662f01996cd06d713dacf5e133167bd309a1f329442d53f1e21a47b3ede6`): the machine-readable vectors of RFC 9180 | 64 of its 128 vectors: KEMs 0x0010 (P-256), 0x0020 (X25519) x KDFs 0x0001, 0x0003 x AEADs 0x0001, 0x0002, 0x0003, 0xFFFF x modes 0-3. Per vector: ikmR/ikmE/ikmS, all serialised keys, enc, shared_secret, key_schedule_context, secret, key, base_nonce, exporter_secret, 6 encryptions (none for export-only: 48 x 6 = 288), 3 exports (192) |
| `hpke_pq_05.txt` | `test-vectors.json` of <https://github.com/hpkewg/hpke-pq>, commit `6433c8fce0b8b749dfc86c1095081a88698ccfab` (file last changed in `11b5b9541e9976fc9ce25902011d20dacc089066`, 6 July 2026; SHA-256 `35c59f4a0132e5631e50ac039d8ca3a72e99f5e92dfd94d45338d6ae243f613c`): the vectors of **draft-ietf-hpke-pq-05** (appendix A). PROVISIONAL | 12 of its 13 vectors, all base mode: ML-KEM-512/768 + HKDF-SHA256 + AES-128-GCM; ML-KEM-1024 + HKDF-SHA384 + AES-256-GCM; MLKEM768-P256 + HKDF-SHA256 + AES-128-GCM; MLKEM768-X25519 + HKDF-SHA256 + ChaCha20Poly1305; MLKEM1024-P384 + HKDF-SHA384 + AES-256-GCM; DHKEM(P-256) + SHAKE128 + AES-128-GCM; DHKEM(P-384) + SHAKE256 + AES-256-GCM; DHKEM(X25519) + TurboSHAKE128 + ChaCha20Poly1305; MLKEM768-P256 + SHAKE128 + AES-256-GCM; MLKEM768-X25519 + SHAKE256 + ChaCha20Poly1305; ML-KEM-1024 + TurboSHAKE256 + AES-128-GCM. Per vector: ikmR, ikmE, keys, enc, shared_secret, suite_id, key, base_nonce, exporter_secret, 10 encryptions (120), 5 exports (60) |
| `rfc9861_turboshake.txt` | RFC 9861 (October 2025), section 5, <https://www.rfc-editor.org/rfc/rfc9861.txt> (SHA-256 of the text `ce6d2bc42c4f69e435fec1c3f237e100181c35c188fc672736c92d764e65899d`) | the 19 TurboSHAKE128 / TurboSHAKE256 vectors with D = 0x1F (the domain byte HPKE uses) |
| `wycheproof_hpke_*.txt` (12 files) | Project Wycheproof, downloaded on 2026-12-22; see "Project Wycheproof" below | 367 tests: base mode with DHKEM(X25519), ML-KEM-512, ML-KEM-768 and ML-KEM-1024; encapsulation-key validation, single-shot Open, message sequences |
| `LICENSE.wycheproof` | the file `LICENSE` of the Wycheproof repository at the commit below, unchanged (SHA-256 `58d1e17ffe5109a7ae296caafcadfdbe6a7d176f0bc4ab01e12a689b0499d8bd`) | Apache License 2.0, the licence of the Wycheproof files |

## What was changed

- `tools/convert.py` turns the two JSON files into `name = value` lines. Only the layout
  changes. The sequence number of an encryption (`seq`) is implicit in the JSON files; the
  script writes it and checks it against `nonce XOR base_nonce`.
- **Dropped:** every vector with DHKEM(X448, HKDF-SHA512) (kem_id 0x0021; 32 vectors of the CFRG
  file, 1 of the hpke-pq file): the library has no X448. Every vector with DHKEM(P-521,
  HKDF-SHA512) (kem_id 0x0012; 32 vectors of the CFRG file, none in the hpke-pq file): the
  library has no P-521 (no post-quantum hybrid uses it), so KEM 0x0012 is not implemented.
- **Trimmed (CFRG file only, it is 5.9 MB):** of the 257 encryption records per vector the six
  with sequence numbers 0, 1, 2, 4, 255, 256 are kept - the ones RFC 9180 appendix A prints.
  Every key-schedule value and every export record is kept. The tests fill the gaps with real
  messages (C, Rust), so the sequence numbers 255 and 256 are reached through the context.
- **RFC 9180 appendix A:** `tools/convert.py` also parses appendix A of the RFC text
  (<https://www.rfc-editor.org/rfc/rfc9180.txt>, SHA-256
  `f45a8b7c30231b26d668b1e8168074e5ab514b174d656b67e859895117f1f8f6`) and checks that each of
  its 28 vectors (A.1 - A.7, four modes each; 574 setup values, 144 encryptions, 84 exports) is
  identical to the JSON vector of the same suite and mode. It is. 24 of the 28 are in
  `rfc9180_cfrg.txt`, so no separate file is kept; the other four (A.6, DHKEM(P-521)) are
  compared with the JSON by the script and then not written, like all vectors of that KEM.
- `tools/rfc9861.py` extracts the TurboSHAKE vectors from the RFC text (layout only).

Re-create: `python -I tools/convert.py <cfrg json> <rfc9180.txt> <hpke-pq json> .` and
`python -I tools/rfc9861.py <rfc9861.txt> .`

## What the vectors do NOT cover

- **DHKEM(P-521) and DHKEM(X448):** not implemented, their vectors are dropped. The library
  therefore has three of the five KEMs of RFC 9180. HKDF-SHA512 as the KDF of the key schedule
  (0x0003) is still covered, with DHKEM(P-256) and DHKEM(X25519); HKDF-SHA512 inside a DHKEM
  was used by those two KEMs only and no longer occurs.
- **DHKEM(P-384, HKDF-SHA384) and HKDF-SHA384 under RFC 9180:** the official RFC 9180 vectors
  contain neither. They are covered only through the hpke-pq file (DHKEM(P-384) with SHAKE256;
  HKDF-SHA384 with ML-KEM-1024 and MLKEM1024-P384), in base mode.
- **PSK mode with a one-stage KDF, and every mode other than base for the post-quantum KEMs:**
  the hpke-pq file has base-mode vectors only. The PSK path of the one-stage key schedule is
  implemented from the text of draft-ietf-hpke-hpke-05 section 5.1 and tested by round trips
  and by agreement of the three languages, not by an independent vector.
- **Auth / AuthPSK with a one-stage KDF:** no specification text beyond the generic key schedule
  and no vector (the revised HPKE draft has no Auth modes).
- The test vectors of draft-irtf-cfrg-concrete-hybrid-kems-04 appendix B (hybrid KEMs alone)
  were not extracted; the hybrid KEMs are covered through the five hpke-pq vectors that use
  them, and MLKEM768-X25519 additionally by comparison with the X-Wing of `nc_hybrid`.
- The Project Wycheproof files (below) are base mode only, with HKDF and the three AEADs; they
  have no vectors for the PSK, Auth and AuthPSK modes, for DHKEM(P-256) / DHKEM(P-384), for the
  hybrid KEMs or for the one-stage KDFs. OpenSSL 3.5.8 is installed on the build machine but its
  HPKE implementation (`OSSL_HPKE_*`) is a library API without a command-line program
  (`openssl list -commands` shows none), so no interoperability samples were produced.

## Project Wycheproof

Source: <https://github.com/C2SP/wycheproof>, directory `testvectors_v1/`, commit
`cb2308fa39a7451e03405ef4796d62dc9924d82d` (2026-12-14), downloaded on 2026-12-22. These are
all twelve HPKE files of that directory at that commit; every KEM, KDF and AEAD they use is
implemented, so none is left out.

Licence: Apache-2.0, text in `LICENSE.wycheproof`; the repository has no `NOTICE` file. The
`wycheproof_*.txt` files are a changed form of the originals: they were converted by
`tools/wycheproof/convert_hpke_ascon.py`, which copies every test of a file in file order and
every value unchanged, and computes nothing. Not copied: `header` and the `effect` and `links`
of the notes (documentation). The JSON originals are not in this repository; the script fetches
them from the commit above and checks their SHA-256:

```
python -I tools/wycheproof/convert_hpke_ascon.py fetch   <new directory>
python -I tools/wycheproof/convert_hpke_ascon.py check   <that directory> tests/kat
python -I tools/wycheproof/convert_hpke_ascon.py convert <that directory> tests/kat
```

`check` converts again and compares the result byte for byte with the files here, then reads
the files here back with a second reader and compares every group and every test with the
JSON. `convert` rewrites the files; its output depends on the pinned commit only.

| File | Upstream file in `testvectors_v1/` | Tests | valid / invalid / acceptable | Groups | Bytes |
|---|---|---|---|---|---|
| `wycheproof_hpke_x25519_encap_test.txt` | `hpke_x25519_encap_test.json` | 19 | 1 / 17 / 1 | 1 | 13697 |
| `wycheproof_hpke_x25519_decrypt_test.txt` | `hpke_x25519_decrypt_test.json` | 83 | 19 / 55 / 9 | 3 | 69289 |
| `wycheproof_hpke_x25519_sequence_test.txt` | `hpke_x25519_sequence_test.json` | 14 | 14 / 0 / 0 | 2 | 68277 |
| `wycheproof_hpke_mlkem512_encap_test.txt` | `hpke_mlkem512_encap_test.json` | 14 | 2 / 12 / 0 | 1 | 31535 |
| `wycheproof_hpke_mlkem512_decrypt_test.txt` | `hpke_mlkem512_decrypt_test.json` | 43 | 22 / 20 / 1 | 1 | 166803 |
| `wycheproof_hpke_mlkem512_sequence_test.txt` | `hpke_mlkem512_sequence_test.json` | 7 | 7 / 0 / 0 | 1 | 57216 |
| `wycheproof_hpke_mlkem768_encap_test.txt` | `hpke_mlkem768_encap_test.json` | 18 | 2 / 16 / 0 | 1 | 53699 |
| `wycheproof_hpke_mlkem768_decrypt_test.txt` | `hpke_mlkem768_decrypt_test.json` | 88 | 46 / 40 / 2 | 2 | 457339 |
| `wycheproof_hpke_mlkem768_sequence_test.txt` | `hpke_mlkem768_sequence_test.json` | 7 | 7 / 0 / 0 | 1 | 67072 |
| `wycheproof_hpke_mlkem1024_encap_test.txt` | `hpke_mlkem1024_encap_test.json` | 22 | 2 / 20 / 0 | 1 | 80937 |
| `wycheproof_hpke_mlkem1024_decrypt_test.txt` | `hpke_mlkem1024_decrypt_test.json` | 45 | 24 / 20 / 1 | 1 | 312211 |
| `wycheproof_hpke_mlkem1024_sequence_test.txt` | `hpke_mlkem1024_sequence_test.json` | 7 | 7 / 0 / 0 | 1 | 79170 |

Total: 367 tests

| Upstream file | SHA-256 of the upstream file | SHA-256 of the converted file |
|---|---|---|
| `hpke_x25519_encap_test.json` | `c77686bef493473500b8080dd1408260a4de63ea71dff5007576e439e8437d59` | `9c844dd68d8294b58d05853165eefb4d26f1eea6124512e1ec5f4b804c898c49` |
| `hpke_x25519_decrypt_test.json` | `191cac36573d996fb792298a0368e4272dd4d761dcf628593ec129b553a48a58` | `692e968064eac2dbd8359cf91f42ee2b50e9f1c610d8bd150e85d23f4fdcdd16` |
| `hpke_x25519_sequence_test.json` | `9149b05ef21c2639dbe61e25d545b0c614d300bc1b0cbc0c95ad1a6237c21caf` | `ac9bfc74ab18df063b52476b7259ec6796b4661a8e208c2c58c4154318cae347` |
| `hpke_mlkem512_encap_test.json` | `ac7c0989d99cb27cd8f3e5788ba37368cf203ed2fa6b0647d9043e454b8eacc0` | `35b7757a2a9f3926b30db3a42c9cfa98a8c622fe2cca7873b7c9310af8761bf6` |
| `hpke_mlkem512_decrypt_test.json` | `6e6078851a603b4936216300295a140f1c708c723e3947bedfd5be3f72583110` | `fae0fd94a7053a15b6f84469099089d6e1799a3bc49164067508b4e6fb482373` |
| `hpke_mlkem512_sequence_test.json` | `a50c2da80ba2bd6312520a93f8fa77e19b2f3055c6b0d3a69df39d8759981c14` | `e92d6f7cfa1fbdc08bb3a287a2501de2f6f1b2442acccf19fbe36dddab762bc1` |
| `hpke_mlkem768_encap_test.json` | `e00d8b9d830cb94063b5f1e2bb6a7406747818822f896747f085fd023a83804e` | `cd328811f22e799f5f63799b17749d3364fb444159d672bce084614e3b908512` |
| `hpke_mlkem768_decrypt_test.json` | `4818d8d0590ecc24038accd489000e0fb8b93e85e445d0c66ee0d27492bdf072` | `dd3250b7aaf08dd35b48a21165dd0ac477f33d7b55b9d932b788c906058b8615` |
| `hpke_mlkem768_sequence_test.json` | `211ddb4fd46bc89402ad304c214bf2ab8f81ad82e1292d92b91fb9ff204cc4c2` | `0728aa2b884656ce4dbe4c5e13cd050c56f0ad1ae55cba9a6bb6af4977a8f32a` |
| `hpke_mlkem1024_encap_test.json` | `d25b393ef1a1375cc141b5795d81a7639bf76eeaf25da7259c78c6ee24ec228d` | `3a10481d48f61fdec375c6a9450dcb6f3973c1fd5b6c5d072df70628818a9fb5` |
| `hpke_mlkem1024_decrypt_test.json` | `877d98e4a567e0183b018d141120048c79bb90fdad331b4d9aa1eca2591cfef0` | `9c73e6a9aa77a02fa4018464153d7df269d220b7dd650139c31025a5bc8ce239` |
| `hpke_mlkem1024_sequence_test.json` | `9198094a31bacc15dd40da33509bc441bc27e40eb14237f56a4611714e15e35f` | `56f18376bbc443097b5db8d7b93f277c3f1c546db8c9c07c8d30f2fb8ffdcb99` |

The sequence files hold 1380 Opens in their 35 tests (552 in the X25519 file, 276 in each
ML-KEM file), among them one sequence of 257 messages per group (sequence number 256).

Suites (kemId, kdfId, aeadId): X25519 (0x0020) with (1, 1), (2, 2) and (3, 3) in the decrypt
file, (1, 1) in the encap file, (1, 1) and (1, 3) in the sequence file; ML-KEM-512 (0x0040)
with (1, 1); ML-KEM-768 (0x0041) with (1, 1), and (1, 3) in the decrypt file; ML-KEM-1024
(0x0042) with (2, 2).

### Record format

UTF-8, LF line ends, `key = value` lines; `#` starts a comment line.

- File level, once: `algorithm`, `schema`, `numberOfTests`, `groups`, and one
  `note = <flag> | <bugType> | <description>` line per entry of the JSON `notes`.
- `group = <n>` starts a test group (counted from 1, in file order), followed by
  `source = <name> | <version>`, `type`, `kem`, `kdf`, `aead`, `kemId`, `kdfId`, `aeadId` and
  `tests`.
- `tcId = <n>` starts a test, followed by `comment`, `flags` (comma-separated), `result` and
  the hex values the JSON has: `skRm`, `pkRm`, `ikmE`, `skEm`, `info`, `aad`, `enc`, `ct`, `pt`
  (encap files: `pt` before `enc` and `ct`). A sequence test has, instead of `aad`, `ct` and
  `pt`, one block per entry of `decryptions`: `decryption = <sequenceNumber>`, `dresult`,
  `daad`, `dct`, `dpt`. The line `end` closes the test.
- A key that is absent in the JSON has no line; a key with an empty string has a line with an
  empty value (`info = `).

### How the tests use the files

`tests/test_hpke.c` (`test_wycheproof`), `src_rust/nc_hpke/tests/wycheproof.rs` and
`src_python/tests/test_hpke_wycheproof.py` run every test of every file; there is no case
that is not applicable. Each program checks that it ran as many tests as `numberOfTests` says.

- encap: SetupBaseS with the given `ikmE` must reproduce `enc` and `ct` (valid) or fail
  (invalid). Where `skEm` is given, it must equal the private key of DeriveKeyPair(`ikmE`);
  where `skRm` is given, Open must return `pt`.
- decrypt: SetupBaseR and Open must return `pt` (valid) or fail (invalid). For a valid test,
  `pkRm` must be the public key of `skRm`, and a test with `ikmE` is encapsulated again and must
  give `enc` and `ct`.
- sequence: one SetupBaseR, then every listed Open in order with its own result; before each
  Open the number of successful Opens so far must equal the listed sequence number (a failed
  Open does not advance the context).
- acceptable (14 tests): either result is allowed, but an Open that succeeds must return `pt`.
  The library accepts all 14: `LongInfo` (7, info of 1024 bytes; 3 in the X25519 decrypt file,
  4 in the ML-KEM decrypt files), `NonCanonicalEncLargeOrder` (3) and `Twist` (3) in the X25519
  decrypt file, `NonCanonicalPkRmLargeOrder` (1) in the X25519 encap file. RFC 9180 and RFC 7748 allow each of these.
