"""QR-UOV signatures (the thirty parameter sets of ``include/nc_qruov.h``), pure Python.

    from newciphers.qruov import qruov_1q127l3_aes as ps
    pk, sk = ps.keypair()
    sig = ps.sign(b"message", sk)                    # leak-free signing (library default)
    sig2 = ps.sign(b"message", sk, spec_compat=True) # exact round-3 procedure (official KATs)
    assert ps.verify(sig, b"message", pk) and ps.verify(sig2, b"message", pk)

The C suffixes start with a digit (``1q127l3_aes``), so the objects carry a ``qruov_`` prefix;
``PARAMETER_SETS`` maps the exact C suffix to the object.
"""

from ._qruov import Qruov

# All fifteen parameter sets of the round-3 specification; the leading digit of the name is
# the NIST security category (1, 3, 5).
# (q, L, v, m, fc, fc0, fe, (tau_n1, tau_n2, tau_v, tau_m))
_PARAMS = {
    "1q127l3": (127, 3, 156, 54, 1, 1, 1, (4267, 2916, 192, 82)),
    "1q127l10": (127, 10, 540, 60, 2, 1, 3, (15135, 3357, 594, 89)),
    "1q31l3": (31, 3, 165, 60, 1, 1, 1, (4959, 3571, 226, 104)),
    "1q31l10": (31, 10, 600, 70, 5, 1, 3, (19242, 4518, 704, 116)),
    "1q7l10": (7, 10, 740, 100, 2, 1, 1, (32629, 8947, 1024, 201)),
    "3q127l3": (127, 3, 228, 78, 1, 1, 1, (9020, 6123, 283, 120)),
    "3q127l10": (127, 10, 820, 90, 2, 1, 3, (34603, 7600, 902, 134)),
    "3q31l3": (31, 3, 246, 87, 1, 1, 1, (10878, 7655, 338, 154)),
    "3q31l10": (31, 10, 890, 100, 5, 1, 3, (41974, 9507, 1046, 169)),
    "3q7l10": (7, 10, 1100, 140, 2, 1, 1, (71432, 18461, 1526, 289)),
    "5q127l3": (127, 3, 306, 105, 1, 1, 1, (16144, 11018, 380, 162)),
    "5q127l10": (127, 10, 1040, 110, 2, 1, 3, (55473, 11760, 1148, 168)),
    "5q31l3": (31, 3, 324, 114, 1, 1, 1, (18738, 13145, 447, 203)),
    "5q31l10": (31, 10, 1120, 120, 5, 1, 3, (66236, 14326, 1324, 210)),
    "5q7l10": (7, 10, 1490, 190, 2, 1, 1, (130305, 33694, 2065, 391)),
}

PARAMETER_SETS = {}
for _p, _args in _PARAMS.items():
    for _prg in ("aes", "shake"):
        _suffix = "%s_%s" % (_p, _prg)
        PARAMETER_SETS[_suffix] = Qruov("qruov-" + _suffix, *_args, _prg, category=int(_p[0]))

qruov_1q127l3_aes = PARAMETER_SETS["1q127l3_aes"]
qruov_1q127l3_shake = PARAMETER_SETS["1q127l3_shake"]
qruov_1q127l10_aes = PARAMETER_SETS["1q127l10_aes"]
qruov_1q127l10_shake = PARAMETER_SETS["1q127l10_shake"]
qruov_1q31l3_aes = PARAMETER_SETS["1q31l3_aes"]
qruov_1q31l3_shake = PARAMETER_SETS["1q31l3_shake"]
qruov_1q31l10_aes = PARAMETER_SETS["1q31l10_aes"]
qruov_1q31l10_shake = PARAMETER_SETS["1q31l10_shake"]
qruov_1q7l10_aes = PARAMETER_SETS["1q7l10_aes"]
qruov_1q7l10_shake = PARAMETER_SETS["1q7l10_shake"]
for _s, _o in PARAMETER_SETS.items():       # the level-3 and level-5 objects: qruov_3q..., qruov_5q...
    globals()["qruov_" + _s] = _o

__all__ = ["Qruov", "PARAMETER_SETS"] + ["qruov_" + _s for _s in PARAMETER_SETS]

# Route the public operations of this package through the selected backend: the constant-time
# C library by default, this pure-Python code only when it is asked for (see newciphers.backend).
from .. import backend as _backend  # noqa: E402

_backend.wire(__name__)
