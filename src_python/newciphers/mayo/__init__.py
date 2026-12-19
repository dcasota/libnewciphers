"""MAYO signatures (the four parameter sets of ``include/nc_mayo.h``), pure Python.

    from newciphers.mayo import mayo_1
    pk, sk = mayo_1.keypair()
    sig = mayo_1.sign(b"message", sk)
    assert mayo_1.verify(sig, b"message", pk)
"""

from ._mayo import Mayo

_F_TAIL_64 = (8, 0, 2, 8)
_F_TAIL_80 = (2, 0, 4, 2)
_F_TAIL_108 = (8, 0, 1, 7)
_F_TAIL_142 = (4, 0, 8, 1)

# whipping schedules: (row, column) of label l at [2l], [2l+1]
_WHIP_POS_5 = (
    1,1, 3,2, 4,1, 2,0, 3,0, 4,2, 4,0, 4,4,
    2,2, 4,3, 3,1, 0,0, 3,3, 1,0, 2,1,
)
_WHIP_POS_10 = (
    5,1, 6,4, 8,5, 8,8, 9,2, 8,0, 1,1, 2,0,
    7,2, 9,7, 0,0, 6,1, 6,0, 5,5, 7,1, 3,3,
    3,2, 7,5, 9,4, 4,1, 7,6, 8,2, 4,4, 8,3,
    5,0, 1,0, 5,3, 9,0, 9,9, 8,7, 5,2, 9,8,
    7,0, 5,4, 9,3, 7,4, 6,6, 8,1, 7,7, 4,3,
    4,0, 8,4, 4,2, 9,6, 3,0, 2,1, 6,5, 9,5,
    6,3, 8,6, 3,1, 2,2, 9,1, 6,2, 7,3,
)
_WHIP_POS_11 = (
    5,4, 9,6, 10,8, 8,5, 4,0, 4,3, 2,2, 5,0,
    10,5, 9,8, 7,3, 3,1, 9,1, 1,0, 7,0, 3,2,
    6,2, 10,6, 3,3, 5,1, 10,1, 5,3, 5,5, 10,4,
    9,3, 8,8, 7,7, 6,5, 6,3, 7,4, 8,6, 10,3,
    3,0, 10,10, 7,2, 0,0, 8,1, 6,6, 4,4, 2,0,
    6,0, 10,7, 2,1, 8,0, 8,2, 7,6, 9,2, 5,2,
    9,5, 7,1, 10,2, 8,3, 8,7, 9,9, 8,4, 1,1,
    6,4, 4,2, 6,1, 9,7, 9,4, 7,5, 9,0, 4,1,
    10,0, 10,9,
)
_WHIP_POS_12 = (
    5,0, 9,5, 7,4, 11,9, 8,4, 6,3, 6,4, 1,1,
    10,3, 9,1, 7,2, 10,2, 7,0, 11,10, 6,6, 11,1,
    4,3, 9,3, 7,3, 11,2, 9,0, 10,5, 6,5, 8,5,
    4,0, 6,0, 3,2, 5,4, 9,9, 7,6, 1,0, 6,1,
    11,0, 8,8, 9,2, 8,1, 10,8, 2,1, 11,4, 10,7,
    8,2, 4,4, 8,3, 4,1, 8,6, 5,2, 10,9, 7,1,
    11,5, 7,5, 10,10, 9,4, 2,0, 3,0, 6,2, 3,1,
    11,7, 10,0, 7,7, 9,7, 5,3, 3,3, 0,0, 5,5,
    2,2, 9,6, 11,11, 8,7, 10,4, 10,1, 5,1, 8,0,
    11,6, 9,8, 11,8, 11,3, 4,2, 10,6,
)

mayo_1 = Mayo("MAYO-1", n=88, m=80, o=8, k=10, f_tail=_F_TAIL_80, whip_pos=_WHIP_POS_10,
              salt_bytes=24, digest_bytes=32, sk_seed_bytes=24)
mayo_2 = Mayo("MAYO-2", n=86, m=64, o=13, k=5, f_tail=_F_TAIL_64, whip_pos=_WHIP_POS_5,
              salt_bytes=24, digest_bytes=32, sk_seed_bytes=24)
mayo_3 = Mayo("MAYO-3", n=118, m=108, o=10, k=11, f_tail=_F_TAIL_108, whip_pos=_WHIP_POS_11,
              salt_bytes=32, digest_bytes=48, sk_seed_bytes=32)
mayo_5 = Mayo("MAYO-5", n=154, m=142, o=12, k=12, f_tail=_F_TAIL_142, whip_pos=_WHIP_POS_12,
              salt_bytes=40, digest_bytes=64, sk_seed_bytes=40)

PARAMETER_SETS = {"mayo_1": mayo_1, "mayo_2": mayo_2, "mayo_3": mayo_3, "mayo_5": mayo_5}

__all__ = ["Mayo", "mayo_1", "mayo_2", "mayo_3", "mayo_5", "PARAMETER_SETS"]

# Route the public operations of this package through the selected backend: the constant-time
# C library by default, this pure-Python code only when it is asked for (see newciphers.backend).
from .. import backend as _backend  # noqa: E402

_backend.wire(__name__)
