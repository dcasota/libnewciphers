# nc_lms: LMS / HSS signature verification

Public header: `include/nc_lms.h`. Specifications: RFC 8554 (April 2019), "Leighton-Micali
Hash-Based Signatures", and NIST SP 800-208 (October 2020), "Recommendation for Stateful
Hash-Based Signature Schemes", Section 4 (the parameter sets with SHA-256/192, SHAKE256/256 and
SHAKE256/192; their typecodes are those of the IANA registry "Leighton-Micali Signatures (LMS)"
and of draft-fluhrer-lms-more-parm-sets-19).

## Verification only, by decision

The library verifies LMS and HSS signatures and does nothing else with LMS: no key generation,
no signing, no private-key format. LMS is a stateful scheme. Each signature uses a one-time key
(the leaf index q), and two signatures under the same one-time key allow forgeries. Safe signing
needs a guarantee that no index is ever used twice, also after a crash, a restore from a backup,
a cloned virtual machine or a key shared by two processes; SP 800-208 Section 8.1 requires that
the incremented index is in non-volatile storage before a signature leaves the module, and
approves key and signature generation only in hardware cryptographic modules. A general-purpose
software library cannot keep that promise, so it does not offer the operation. Verification
uses public data only and has no state. Adding signing later would need its own design and
review (state storage, reservation of index ranges, recovery); it is not a missing piece of this
directory.

## Implementation

Written for libnewciphers (MIT, root `LICENSE`); no third-party code. One file, `nc_lms.c`:

- the parameter tables (all 16 LM-OTS and all 20 LMS parameter sets: RFC 8554 Tables 1 and 2,
  SP 800-208 Tables 2 to 7);
- the hash functions over `nc_hash` (`include/nc_hash.h`): SHA-256, SHA-256 truncated to 24
  bytes, SHAKE256 with 32 or 24 bytes of output; the SHA-256 of `nc_hash` uses the SHA-NI /
  ARMv8 compression where the processor has it (`src/hash/README.md`);
- RFC 8554 Algorithm 4b (candidate LM-OTS public key, with Algorithm 2 for the checksum),
  Algorithms 6 and 6a (LMS verification), Section 6.3 (HSS verification).

Why not an upstream implementation: verification is 320 lines of C, works on public data only,
and the two hash functions are already in the library (with their own known-answer tests and a
hardware path). The candidates with a compatible licence (Cisco's `hash-sigs`, BSD-3-Clause text;
the LMS code of OpenSSL 3.6, Apache-2.0) carry their own SHA-256 and SHAKE code, signing and
key-management code that this library would not use, and their own error and memory
conventions; vendoring them would add more code to review than writing the verifier from the
RFC. The vectors below are the check of this choice.

Rules beyond the algorithms of RFC 8554 (the same in the Rust and Python ports):

- the LM-OTS typecode of an LMS public key must use the same hash function as its LMS typecode
  (SP 800-208 Section 4: "the hash function used for the LMS system shall be the same as the
  hash function used in the LM-OTS keys");
- every level of an HSS key uses the hash function of the top level (SP 800-208 Section 4: "the
  hash function used for the tree at level 0 shall be used for every LMS tree at every other
  level"); the LMS and LM-OTS parameter sets may differ between levels, as RFC 8554 allows;
- lengths must be exact: no byte after the public key or after the last LMS signature;
- the HSS signature is parsed completely (every level's typecodes and lengths, and the end)
  before the first hash is computed. RFC 8554 Section 6.3 interleaves parsing and verification;
  the result is the same for every input.

Every input is public (a public key, a message, a signature), so the code does not try to be
constant-time; it has no secret and no `NC_CT_DECLASSIFY`. Every read of an input buffer
follows a check, in terms of the remaining length, that the bytes are there; all lengths are
computed from table values (at most 9,324 bytes per LMS signature), so no arithmetic can
overflow. `nc_lms.c` exports only the two functions of the header.

## Tests

`tests/test_lms.c` (ctest `lms`), with the vectors of `tests/kat/lms` (README.md there): the 2
HSS signatures of RFC 8554 Appendix F, the 4 of draft-fluhrer-lms-more-parm-sets-19 Appendix A
(SHA-256/192, SHAKE256/192, SHAKE256/256), the 16 NIST ACVP sigVer tests and the 62 NIST ACVP
sigGen signatures (verified under the public key of their group), each through both functions;
negative tests derived from them (every truncation, extensions, every typecode field set to 35
other values, LM-OTS types of another hash function, q = 2^h, HSS levels 0 to 10 and
2^32 - 1, Nspk, flipped bits); a deterministic mutation fuzzer whose inputs sit in heap buffers
of exactly their length, so that the sanitizer jobs of CI see any read beyond them. The
all-in-one test `test_all` verifies test case 1 of the draft. The same vectors run in the Rust
(`src_rust/nc_lms`) and Python (`src_python/newciphers/lms`) ports.

Not covered by an external vector (see `tests/kat/lms/README.md`): tree heights 15 and 25,
SHAKE with w = 1, 2 or 4, HSS with more than two levels.

## Not here

- Key generation and signing (see above); also no "private key import" of any kind.
- XMSS and XMSS^MT (RFC 8391, SP 800-208 Section 5): not implemented.
- The ASN.1 forms (RFC 9708, id-alg-hss-lms-hashsig): the functions take the XDR byte strings
  of RFC 8554 Section 3.3, which are the contents of the RFC 9708 octet strings; `nc_keys`
  has no LMS entry.
- The OpenSSL provider and the rustls integration do not offer LMS (follow-up).
