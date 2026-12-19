"""MQOM v3 (MQ on my Mind, NIST round 3) signatures, pure Python.

One object per parameter set, named like the C suffix of ``nc_mqom.h``: all 18 instances of
the specification, ``cat{1,3,5}_gf16_fast_{ct,ot}``, ``cat{1,3,5}_gf16_short_{ct,ot}`` and
``cat{1,3,5}_gf2_shorter_{ct,ot}``::

    from newciphers.mqom import cat1_gf16_fast_ct as mqom
    pk, sk = mqom.keypair()
    sig = mqom.sign(b"message", sk)
    assert mqom.verify(sig, b"message", pk)

Each object has ``keypair() -> (pk, sk)``, ``sign(msg, sk) -> sig``,
``verify(sig, msg, pk) -> bool`` and the size constants ``PUBLICKEYBYTES``,
``SECRETKEYBYTES`` and ``BYTES``.  Signatures are detached and fixed-size.  A signature of the
wrong length is invalid (``verify`` returns False); a key of the wrong length raises ``NcError``.

Not constant-time: for study, testing and interoperability only (see README.md).
"""

from ._mqom import PARAMETER_SETS, Mqom

cat1_gf16_fast_ct = PARAMETER_SETS["cat1_gf16_fast_ct"]
cat1_gf16_fast_ot = PARAMETER_SETS["cat1_gf16_fast_ot"]
cat1_gf16_short_ct = PARAMETER_SETS["cat1_gf16_short_ct"]
cat1_gf16_short_ot = PARAMETER_SETS["cat1_gf16_short_ot"]
cat1_gf2_shorter_ct = PARAMETER_SETS["cat1_gf2_shorter_ct"]
cat1_gf2_shorter_ot = PARAMETER_SETS["cat1_gf2_shorter_ot"]
cat3_gf16_fast_ct = PARAMETER_SETS["cat3_gf16_fast_ct"]
cat3_gf16_fast_ot = PARAMETER_SETS["cat3_gf16_fast_ot"]
cat3_gf16_short_ct = PARAMETER_SETS["cat3_gf16_short_ct"]
cat3_gf16_short_ot = PARAMETER_SETS["cat3_gf16_short_ot"]
cat3_gf2_shorter_ct = PARAMETER_SETS["cat3_gf2_shorter_ct"]
cat3_gf2_shorter_ot = PARAMETER_SETS["cat3_gf2_shorter_ot"]
cat5_gf16_fast_ct = PARAMETER_SETS["cat5_gf16_fast_ct"]
cat5_gf16_fast_ot = PARAMETER_SETS["cat5_gf16_fast_ot"]
cat5_gf16_short_ct = PARAMETER_SETS["cat5_gf16_short_ct"]
cat5_gf16_short_ot = PARAMETER_SETS["cat5_gf16_short_ot"]
cat5_gf2_shorter_ct = PARAMETER_SETS["cat5_gf2_shorter_ct"]
cat5_gf2_shorter_ot = PARAMETER_SETS["cat5_gf2_shorter_ot"]

__all__ = [
    "Mqom",
    "PARAMETER_SETS",
    "cat1_gf16_fast_ct",
    "cat1_gf16_fast_ot",
    "cat1_gf16_short_ct",
    "cat1_gf16_short_ot",
    "cat1_gf2_shorter_ct",
    "cat1_gf2_shorter_ot",
    "cat3_gf16_fast_ct",
    "cat3_gf16_fast_ot",
    "cat3_gf16_short_ct",
    "cat3_gf16_short_ot",
    "cat3_gf2_shorter_ct",
    "cat3_gf2_shorter_ot",
    "cat5_gf16_fast_ct",
    "cat5_gf16_fast_ot",
    "cat5_gf16_short_ct",
    "cat5_gf16_short_ot",
    "cat5_gf2_shorter_ct",
    "cat5_gf2_shorter_ot",
]

# Route the public operations of this package through the selected backend: the constant-time
# C library by default, this pure-Python code only when it is asked for (see newciphers.backend).
from .. import backend as _backend  # noqa: E402

_backend.wire(__name__)
