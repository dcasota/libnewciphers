"""HCTR2 (ePrint 2021/1441), CHCTR2 (Naito, Algorithm 2) and the experimental HCTR2 over
Rijndael-256, as in ``src/accordion/nc_accordion.c``. One block-size-generic core
(B = 16 for AES, B = 32 for Rijndael-256).
"""

from ..common import NcError
from ..common.aes import AES
from ..rijndael256 import Rijndael256
from .polyval import Polyval

HCTR2_BLOCKBYTES = 16
HCTR2_MINBYTES = 16
HCTR2_AES128_KEYBYTES = 16
HCTR2_AES192_KEYBYTES = 24
HCTR2_AES256_KEYBYTES = 32
CHCTR2_AES128_KEYBYTES = 32
CHCTR2_AES256_KEYBYTES = 64
HCTR2_R256_EXPERIMENTAL = 1
HCTR2_R256_BLOCKBYTES = 32
HCTR2_R256_MINBYTES = 32
HCTR2_R256_KEYBYTES = 32

# Default per-mode input caps in bytes (message and tweak, each); see README.md.
HCTR2_MAX_BITS_LOG2 = 48
CHCTR2_MAX_BITS_LOG2 = 64
HCTR2_MAXBYTES = 1 << (HCTR2_MAX_BITS_LOG2 - 3)
CHCTR2_MAXBYTES = 1 << (CHCTR2_MAX_BITS_LOG2 - 3)
HCTR2_R256_MAXBYTES = (1 << 64) - 1  # SIZE_MAX of a 64-bit build of the C library

_caps = {"hctr2": HCTR2_MAXBYTES, "chctr2": CHCTR2_MAXBYTES, "hctr2_r256": HCTR2_R256_MAXBYTES}


def set_max_bits_log2(hctr2=HCTR2_MAX_BITS_LOG2, chctr2=CHCTR2_MAX_BITS_LOG2, hctr2_r256=None):
    """Lower the caps at run time: the counterpart of the C compile-time macros
    ``NC_ACCORDION_{HCTR2,CHCTR2,HCTR2_R256}_MAX_BITS_LOG2``.

    Each value is log2 of the cap in bits. Allowed: ``hctr2`` in [8, 48], ``chctr2`` in
    [8, 64], ``hctr2_r256`` in [8, 66] or ``None`` (no cap except 2^64 - 1 bytes).
    Calling it without arguments restores the defaults. Caps can never be raised above
    the defaults. Process-wide; not thread-safe.
    """
    def chk(v, hi, name):
        if not isinstance(v, int) or isinstance(v, bool) or not 8 <= v <= hi:
            raise NcError("accordion: %s cap must be an integer in [8, %d]" % (name, hi))

    chk(hctr2, 48, "hctr2")
    chk(chctr2, 64, "chctr2")
    if hctr2_r256 is not None:
        chk(hctr2_r256, 66, "hctr2_r256")
    _caps["hctr2"] = 1 << (hctr2 - 3)
    _caps["chctr2"] = 1 << (chctr2 - 3)
    _caps["hctr2_r256"] = HCTR2_R256_MAXBYTES if hctr2_r256 is None else 1 << (hctr2_r256 - 3)


def get_caps():
    """The caps currently in force, in bytes: ``{"hctr2": .., "chctr2": .., "hctr2_r256": ..}``."""
    return dict(_caps)


def _is_bytes(x):
    return isinstance(x, (bytes, bytearray, memoryview))


def _hash_msg(p0, B, msg):
    """POLYVAL over ``msg``, continuing from the tweak-prefixed state ``p0``; returns an int."""
    p = p0.copy()
    n = len(msg)
    full = n - n % B
    p.update(msg[:full])
    if full < n:  # pad(M || 1)
        p.update(msg[full:] + b"\x01" + bytes(B - (n - full) - 1))
    return p.s


def _xctr(cipher, B, s, data):
    """data ^ (E(S ^ le(1)) || E(S ^ le(2)) || ...)"""
    n = len(data)
    if not n:
        return b""
    nblocks = (n + B - 1) // B
    ctr = b"".join([(s ^ i).to_bytes(B, "little") for i in range(1, nblocks + 1)])
    ks = cipher.encrypt_blocks(ctr)
    return (int.from_bytes(data, "little") ^ int.from_bytes(ks[:n], "little")).to_bytes(n, "little")


def _hctr2(key, keylen, B, maxbytes, tweak, data, decrypt):
    if tweak is None:
        tweak = b""
    if not _is_bytes(key) or not _is_bytes(tweak) or not _is_bytes(data):
        raise NcError("accordion: key, tweak and data must be bytes")
    # lengths first (public values), before any data is touched, as in the C code
    length = len(data)
    tweaklen = len(tweak)
    if length < B:
        raise NcError("accordion: the data must be at least %d bytes" % B)
    if length > maxbytes or tweaklen > maxbytes:
        raise NcError("accordion: data or tweak longer than the mode's cap")
    if len(key) != keylen:
        raise NcError("accordion: the key must be %d bytes" % keylen)
    key = bytes(key)
    tweak = bytes(tweak)
    data = bytes(data)
    cipher = Rijndael256(key) if B == 32 else AES(key)
    n = length - B

    hkey = cipher.encrypt_block(bytes(B))                         # h = E_k(bin_n(0))
    L = int.from_bytes(cipher.encrypt_block(b"\x01" + bytes(B - 1)), "little")  # E_k(bin_n(1))

    # hash prefix: bin_n(2|T| + 2 (+1 if B does not divide |N|)) || pad(T), |T| in bits
    p0 = Polyval(hkey)
    p0.update(((tweaklen << 4) + (3 if n % B else 2)).to_bytes(B, "little"))
    if tweaklen % B:
        tweak += bytes(B - tweaklen % B)
    p0.update(tweak)

    first = int.from_bytes(data[:B], "little")
    rest = data[B:]
    h = _hash_msg(p0, B, rest)
    if not decrypt:
        mm = first ^ h                                            # MM = M ^ H(T, N)
        uu = int.from_bytes(cipher.encrypt_block(mm.to_bytes(B, "little")), "little")
    else:
        uu = first ^ h                                            # UU = U ^ H(T, V)
        mm = int.from_bytes(cipher.decrypt_block(uu.to_bytes(B, "little")), "little")
    s = mm ^ uu ^ L                                               # S = MM ^ UU ^ L
    out_rest = _xctr(cipher, B, s, rest)
    h = _hash_msg(p0, B, out_rest)
    return ((mm if decrypt else uu) ^ h).to_bytes(B, "little") + out_rest


def _chctr2(key, klen, tweak, data, decrypt):
    # CHCTR2: C = HCTR2[K2](T, HCTR2[K1](T, M)); both layers run under the CHCTR2 cap
    if not _is_bytes(key):
        raise NcError("accordion: key, tweak and data must be bytes")
    if len(key) != 2 * klen:
        raise NcError("accordion: the key must be %d bytes (K1 || K2)" % (2 * klen))
    key = bytes(key)
    k1, k2 = key[:klen], key[klen:]
    cap = _caps["chctr2"]
    if not decrypt:
        return _hctr2(k2, klen, 16, cap, tweak, _hctr2(k1, klen, 16, cap, tweak, data, False), False)
    return _hctr2(k1, klen, 16, cap, tweak, _hctr2(k2, klen, 16, cap, tweak, data, True), True)


def accordion_hctr2_aes128_encrypt(key: bytes, tweak: bytes, data: bytes) -> bytes:
    return _hctr2(key, 16, 16, _caps["hctr2"], tweak, data, False)


def accordion_hctr2_aes128_decrypt(key: bytes, tweak: bytes, data: bytes) -> bytes:
    return _hctr2(key, 16, 16, _caps["hctr2"], tweak, data, True)


def accordion_hctr2_aes192_encrypt(key: bytes, tweak: bytes, data: bytes) -> bytes:
    return _hctr2(key, 24, 16, _caps["hctr2"], tweak, data, False)


def accordion_hctr2_aes192_decrypt(key: bytes, tweak: bytes, data: bytes) -> bytes:
    return _hctr2(key, 24, 16, _caps["hctr2"], tweak, data, True)


def accordion_hctr2_aes256_encrypt(key: bytes, tweak: bytes, data: bytes) -> bytes:
    return _hctr2(key, 32, 16, _caps["hctr2"], tweak, data, False)


def accordion_hctr2_aes256_decrypt(key: bytes, tweak: bytes, data: bytes) -> bytes:
    return _hctr2(key, 32, 16, _caps["hctr2"], tweak, data, True)


def accordion_hctr2_r256_encrypt(key: bytes, tweak: bytes, data: bytes) -> bytes:
    """EXPERIMENTAL Acc256 candidate - NOT NIST Acc256."""
    return _hctr2(key, 32, 32, _caps["hctr2_r256"], tweak, data, False)


def accordion_hctr2_r256_decrypt(key: bytes, tweak: bytes, data: bytes) -> bytes:
    """EXPERIMENTAL Acc256 candidate - NOT NIST Acc256."""
    return _hctr2(key, 32, 32, _caps["hctr2_r256"], tweak, data, True)


def accordion_chctr2_aes128_encrypt(key: bytes, tweak: bytes, data: bytes) -> bytes:
    return _chctr2(key, 16, tweak, data, False)


def accordion_chctr2_aes128_decrypt(key: bytes, tweak: bytes, data: bytes) -> bytes:
    return _chctr2(key, 16, tweak, data, True)


def accordion_chctr2_aes256_encrypt(key: bytes, tweak: bytes, data: bytes) -> bytes:
    return _chctr2(key, 32, tweak, data, False)


def accordion_chctr2_aes256_decrypt(key: bytes, tweak: bytes, data: bytes) -> bytes:
    return _chctr2(key, 32, tweak, data, True)
