# Register of "this value is public" markings

Every `NC_CT_DECLASSIFY` (and every upstream hook routed through it, see `include/nc_ct.h`) is listed
and independently reviewed in:

- `docs/ct_review/group_A.md` – FAEST, MQOM, SDitH, SNOVA, MAYO
- `docs/ct_review/group_B.md` – SQIsign, HQC, QR-UOV, UOV, Ascon, wGCM, Accordion, Rijndael-256
- ML-KEM / ML-DSA / SLH-DSA – listed with justification in `src/mlkem/README.md`,
  `src/mldsa/README.md`, `src/slhdsa/README.md` (upstream CT hooks, FIPS 203/204/205 references)

Mechanical checks of the markings (public-output containment, key independence) and the overall
evidence are described in `docs/CT_EVIDENCE.md`.
