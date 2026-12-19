"""SNOVA signatures (the nine parameter sets of ``include/nc_snova.h``), pure Python.

    from newciphers.snova import snova_i_s
    pk, sk = snova_i_s.keypair()
    sig = snova_i_s.sign(b"message", sk)
    assert snova_i_s.verify(sig, b"message", pk)

Sets: ``i_k``, ``i_b``, ``i_s`` (level 1), ``iii_k``, ``iii_b``, ``iii_s`` (level 3), ``v_k``,
``v_b``, ``v_s`` (level 5): all SHAKE parameter sets of SNOVA v3.1.  The ``_AES`` variants are
not ported (the C library does not have them either).
"""

from . import _tables
from ._snova import Snova

# C suffix -> (v, o, l, r, m1)
_PARAMS = {
    "i_k": (29, 3, 4, 8, 5),
    "i_b": (27, 4, 4, 6, 5),
    "i_s": (27, 5, 4, 4, 5),
    "iii_k": (38, 4, 4, 8, 7),
    "iii_b": (38, 5, 4, 6, 7),
    "iii_s": (38, 6, 4, 5, 7),
    "v_k": (40, 4, 5, 8, 6),
    "v_b": (40, 5, 5, 6, 6),
    "v_s": (40, 6, 5, 5, 6),
}

PARAMETER_SETS = {}
for _s, (_v, _o, _l, _r, _m1) in _PARAMS.items():
    _u = _s.upper()
    PARAMETER_SETS[_s] = Snova("SNOVA_" + _u, v=_v, o=_o, r=_r, l=_l, m1=_m1,
                               A_hex=getattr(_tables, _u + "_A"), B_hex=getattr(_tables, _u + "_B"),
                               q12_hex=getattr(_tables, _u + "_Q12"))

snova_i_k = PARAMETER_SETS["i_k"]
snova_i_b = PARAMETER_SETS["i_b"]
snova_i_s = PARAMETER_SETS["i_s"]
snova_iii_k = PARAMETER_SETS["iii_k"]
snova_iii_b = PARAMETER_SETS["iii_b"]
snova_iii_s = PARAMETER_SETS["iii_s"]
snova_v_k = PARAMETER_SETS["v_k"]
snova_v_b = PARAMETER_SETS["v_b"]
snova_v_s = PARAMETER_SETS["v_s"]

i_k = snova_i_k
i_b = snova_i_b
i_s = snova_i_s
iii_k = snova_iii_k
iii_b = snova_iii_b
iii_s = snova_iii_s
v_k = snova_v_k
v_b = snova_v_b
v_s = snova_v_s

__all__ = (["Snova", "PARAMETER_SETS"] + ["snova_" + _s for _s in PARAMETER_SETS]
           + list(PARAMETER_SETS))

# Route the public operations of this package through the selected backend: the constant-time
# C library by default, this pure-Python code only when it is asked for (see newciphers.backend).
from .. import backend as _backend  # noqa: E402

_backend.wire(__name__)
