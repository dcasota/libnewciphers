"""MQOM v3 (MQ on my Mind, NIST round 3) signatures, pure Python.

One object per parameter set, named like the C suffix of ``nc_mqom.h``::

    from newciphers.mqom import cat1_gf16_fast_ct as mqom
    pk, sk = mqom.keypair()
    sig = mqom.sign(b"message", sk)
    assert mqom.verify(sig, b"message", pk)

Each object has ``keypair() -> (pk, sk)``, ``sign(msg, sk) -> sig``,
``verify(sig, msg, pk) -> bool`` and the size constants ``PUBLICKEYBYTES``,
``SECRETKEYBYTES`` and ``BYTES``.  Signatures are detached and fixed-size.

Not constant-time: for study, testing and interoperability only (see README.md).
"""

from ._mqom import PARAMETER_SETS, Mqom

cat1_gf16_fast_ct = PARAMETER_SETS["cat1_gf16_fast_ct"]
cat1_gf16_fast_ot = PARAMETER_SETS["cat1_gf16_fast_ot"]
cat1_gf16_short_ct = PARAMETER_SETS["cat1_gf16_short_ct"]
cat1_gf16_short_ot = PARAMETER_SETS["cat1_gf16_short_ot"]
cat1_gf2_shorter_ct = PARAMETER_SETS["cat1_gf2_shorter_ct"]
cat1_gf2_shorter_ot = PARAMETER_SETS["cat1_gf2_shorter_ot"]

__all__ = [
    "Mqom",
    "PARAMETER_SETS",
    "cat1_gf16_fast_ct",
    "cat1_gf16_fast_ot",
    "cat1_gf16_short_ct",
    "cat1_gf16_short_ot",
    "cat1_gf2_shorter_ct",
    "cat1_gf2_shorter_ot",
]
