"""SDitH (Syndrome Decoding in the Head), round-3 "v3" VOLE-in-the-head signature.

Pure-Python port of ``src/sdith`` (upstream tag v3.0.0). One object per parameter set,
named like the C suffix (``nc_sdith_<name>_*``)::

    from newciphers.sdith import cat1_fast
    pk, sk = cat1_fast.keypair()
    sig = cat1_fast.sign(b"message", sk)
    assert cat1_fast.verify(sig, b"message", pk)

Every object offers ``keypair() -> (pk, sk)``, ``sign(msg, sk) -> sig``,
``verify(sig, msg, pk) -> bool`` and the constants ``PUBLICKEYBYTES``, ``SECRETKEYBYTES``
and ``BYTES``. Signatures are detached and of fixed length. Wrong key lengths raise
``NcError``; an invalid signature (including one of the wrong length) makes ``verify``
return False.

Not constant-time: for study, testing and interoperability only (see README.md).
"""

from .core import ParameterSet

__all__ = [
    "ParameterSet",
    "PARAMETER_SETS",
    "cat1_short",
    "cat1_fast",
    "cat1_short_cipherpow",
    "cat1_fast_cipherpow",
    "cat3_short",
    "cat3_fast",
    "cat3_short_cipherpow",
    "cat3_fast_cipherpow",
    "cat5_short",
    "cat5_fast",
    "cat5_short_cipherpow",
    "cat5_fast_cipherpow",
]

# RSD instance and mux tree per security category (shared by the four sets of a category)
_CAT1 = dict(lam=128, rsd_w=56, rsd_n=10360, mux_arities=(4, 4, 4, 3))
_CAT3 = dict(lam=192, rsd_w=73, rsd_n=18396, mux_arities=(4, 4, 4, 4))
_CAT5 = dict(lam=256, rsd_w=104, rsd_n=19864, mux_arities=(4, 4, 4, 3))


def _ps(name, cat, kappa, tau, target_topen, proofow_w, cipherpow=False):
    return ParameterSet(
        name, kappa=kappa, tau=tau, target_topen=target_topen, proofow_w=proofow_w, cipherpow=cipherpow, **cat
    )


# values of sdith_signature_parameters.c; "cipherpow" = proof of work over the block cipher
cat1_short = _ps("cat1_short", _CAT1, 11, 11, 109, 9)
cat1_fast = _ps("cat1_fast", _CAT1, 7, 18, 107, 4)
cat1_short_cipherpow = _ps("cat1_short_cipherpow", _CAT1, 11, 11, 109, 9, True)
cat1_fast_cipherpow = _ps("cat1_fast_cipherpow", _CAT1, 7, 17, 101, 11, True)

cat3_short = _ps("cat3_short", _CAT3, 11, 17, 169, 7)
cat3_fast = _ps("cat3_fast", _CAT3, 7, 27, 161, 5)
cat3_short_cipherpow = _ps("cat3_short_cipherpow", _CAT3, 11, 17, 169, 7, True)
cat3_fast_cipherpow = _ps("cat3_fast_cipherpow", _CAT3, 7, 26, 155, 12, True)

cat5_short = _ps("cat5_short", _CAT5, 11, 23, 228, 5)
cat5_fast = _ps("cat5_fast", _CAT5, 7, 36, 216, 6)
cat5_short_cipherpow = _ps("cat5_short_cipherpow", _CAT5, 11, 23, 228, 5, True)
cat5_fast_cipherpow = _ps("cat5_fast_cipherpow", _CAT5, 7, 36, 216, 6, True)

PARAMETER_SETS = {
    ps.name: ps
    for ps in (
        cat1_short,
        cat1_fast,
        cat1_short_cipherpow,
        cat1_fast_cipherpow,
        cat3_short,
        cat3_fast,
        cat3_short_cipherpow,
        cat3_fast_cipherpow,
        cat5_short,
        cat5_fast,
        cat5_short_cipherpow,
        cat5_fast_cipherpow,
    )
}

# Route the public operations of this package through the selected backend: the constant-time
# C library by default, this pure-Python code only when it is asked for (see newciphers.backend).
from .. import backend as _backend  # noqa: E402

_backend.wire(__name__)
