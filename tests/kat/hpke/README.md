# Test vectors for nc_hpke

All sources were downloaded on 2026-12-19. No expected value was produced by this library.

| File | Source | Content |
|---|---|---|
| `rfc9180_cfrg.txt` | `test-vectors.json` of <https://github.com/cfrg/draft-irtf-cfrg-hpke>, commit `b1f7cb0cdeab6906c61b3d6574e8bdfdbe1cd3fb` (SHA-256 of the file `61fc662f01996cd06d713dacf5e133167bd309a1f329442d53f1e21a47b3ede6`): the machine-readable vectors of RFC 9180 | 64 of its 128 vectors: KEMs 0x0010 (P-256), 0x0020 (X25519) x KDFs 0x0001, 0x0003 x AEADs 0x0001, 0x0002, 0x0003, 0xFFFF x modes 0-3. Per vector: ikmR/ikmE/ikmS, all serialised keys, enc, shared_secret, key_schedule_context, secret, key, base_nonce, exporter_secret, 6 encryptions (none for export-only: 48 x 6 = 288), 3 exports (192) |
| `hpke_pq_05.txt` | `test-vectors.json` of <https://github.com/hpkewg/hpke-pq>, commit `6433c8fce0b8b749dfc86c1095081a88698ccfab` (file last changed in `11b5b9541e9976fc9ce25902011d20dacc089066`, 6 July 2026; SHA-256 `35c59f4a0132e5631e50ac039d8ca3a72e99f5e92dfd94d45338d6ae243f613c`): the vectors of **draft-ietf-hpke-pq-05** (appendix A). PROVISIONAL | 12 of its 13 vectors, all base mode: ML-KEM-512/768 + HKDF-SHA256 + AES-128-GCM; ML-KEM-1024 + HKDF-SHA384 + AES-256-GCM; MLKEM768-P256 + HKDF-SHA256 + AES-128-GCM; MLKEM768-X25519 + HKDF-SHA256 + ChaCha20Poly1305; MLKEM1024-P384 + HKDF-SHA384 + AES-256-GCM; DHKEM(P-256) + SHAKE128 + AES-128-GCM; DHKEM(P-384) + SHAKE256 + AES-256-GCM; DHKEM(X25519) + TurboSHAKE128 + ChaCha20Poly1305; MLKEM768-P256 + SHAKE128 + AES-256-GCM; MLKEM768-X25519 + SHAKE256 + ChaCha20Poly1305; ML-KEM-1024 + TurboSHAKE256 + AES-128-GCM. Per vector: ikmR, ikmE, keys, enc, shared_secret, suite_id, key, base_nonce, exporter_secret, 10 encryptions (120), 5 exports (60) |
| `rfc9861_turboshake.txt` | RFC 9861 (October 2025), section 5, <https://www.rfc-editor.org/rfc/rfc9861.txt> (SHA-256 of the text `ce6d2bc42c4f69e435fec1c3f237e100181c35c188fc672736c92d764e65899d`) | the 19 TurboSHAKE128 / TurboSHAKE256 vectors with D = 0x1F (the domain byte HPKE uses) |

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
- Project Wycheproof has no HPKE vectors. OpenSSL 3.5.8 is installed on the build machine but
  its HPKE implementation (`OSSL_HPKE_*`) is a library API without a command-line program
  (`openssl list -commands` shows none), so no interoperability samples were produced.
