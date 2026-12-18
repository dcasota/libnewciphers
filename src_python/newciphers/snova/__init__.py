"""SNOVA signatures (the three parameter sets of ``include/nc_snova.h``), pure Python.

    from newciphers.snova import snova_i_s
    pk, sk = snova_i_s.keypair()
    sig = snova_i_s.sign(b"message", sk)
    assert snova_i_s.verify(sig, b"message", pk)
"""

from . import _tables
from ._snova import Snova

snova_i_k = Snova("SNOVA_I_K", v=29, o=3, r=8, A_hex=_tables.I_K_A, B_hex=_tables.I_K_B, q12_hex=_tables.I_K_Q12)
snova_i_b = Snova("SNOVA_I_B", v=27, o=4, r=6, A_hex=_tables.I_B_A, B_hex=_tables.I_B_B, q12_hex=_tables.I_B_Q12)
snova_i_s = Snova("SNOVA_I_S", v=27, o=5, r=4, A_hex=_tables.I_S_A, B_hex=_tables.I_S_B, q12_hex=_tables.I_S_Q12)

i_k, i_b, i_s = snova_i_k, snova_i_b, snova_i_s

PARAMETER_SETS = {"i_k": snova_i_k, "i_b": snova_i_b, "i_s": snova_i_s}

__all__ = ["Snova", "PARAMETER_SETS", "snova_i_k", "snova_i_b", "snova_i_s", "i_k", "i_b", "i_s"]
