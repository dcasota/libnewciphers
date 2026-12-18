"""QR-UOV signatures (the ten parameter sets of ``include/nc_qruov.h``), pure Python.

    from newciphers.qruov import qruov_1q127l3_aes as ps
    pk, sk = ps.keypair()
    sig = ps.sign(b"message", sk)                    # leak-free signing (library default)
    sig2 = ps.sign(b"message", sk, spec_compat=True) # exact round-3 procedure (official KATs)
    assert ps.verify(sig, b"message", pk) and ps.verify(sig2, b"message", pk)

The C suffixes start with a digit (``1q127l3_aes``), so the objects carry a ``qruov_`` prefix;
``PARAMETER_SETS`` maps the exact C suffix to the object.
"""

from ._qruov import Qruov

# (q, L, v, m, fc, fc0, fe, (tau_n1, tau_n2, tau_v, tau_m))
_PARAMS = {
    "1q127l3": (127, 3, 156, 54, 1, 1, 1, (4267, 2916, 192, 82)),
    "1q127l10": (127, 10, 540, 60, 2, 1, 3, (15135, 3357, 594, 89)),
    "1q31l3": (31, 3, 165, 60, 1, 1, 1, (4959, 3571, 226, 104)),
    "1q31l10": (31, 10, 600, 70, 5, 1, 3, (19242, 4518, 704, 116)),
    "1q7l10": (7, 10, 740, 100, 2, 1, 1, (32629, 8947, 1024, 201)),
}

PARAMETER_SETS = {}
for _p, _args in _PARAMS.items():
    for _prg in ("aes", "shake"):
        _suffix = "%s_%s" % (_p, _prg)
        PARAMETER_SETS[_suffix] = Qruov("qruov-" + _suffix, *_args, _prg)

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

__all__ = ["Qruov", "PARAMETER_SETS"] + ["qruov_" + _s for _s in PARAMETER_SETS]
