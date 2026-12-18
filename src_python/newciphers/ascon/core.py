"""Ascon core: the permutation and the four SP 800-232 algorithms.

The state is five 64-bit words; bytes are loaded little-endian (byte i of the input is
bits 8i..8i+7 of the word), as in the ascon-c reference code the C library wraps.
"""

from ..common import NcError, ct_eq

AEAD128_KEYBYTES = 16
AEAD128_NONCEBYTES = 16
AEAD128_TAGBYTES = 16
HASH256_BYTES = 32
CXOF128_MAX_CUSTOMBYTES = 256

_M = 0xFFFFFFFFFFFFFFFF
_RC = (0xF0, 0xE1, 0xD2, 0xC3, 0xB4, 0xA5, 0x96, 0x87, 0x78, 0x69, 0x5A, 0x4B)
_RC12 = _RC
_RC8 = _RC[4:]

# IV = variant | pa << 16 | pb << 20 | (tag or hash bits) << 24 | rate << 40
_IV_AEAD128 = 1 | (12 << 16) | (8 << 20) | (128 << 24) | (16 << 40)
_IV_HASH256 = 2 | (12 << 16) | (12 << 20) | (256 << 24) | (8 << 40)
_IV_XOF128 = 3 | (12 << 16) | (12 << 20) | (8 << 40)
_IV_CXOF128 = 4 | (12 << 16) | (12 << 20) | (8 << 40)


def _permute(x0, x1, x2, x3, x4, rcs):
    M = _M
    for c in rcs:
        x2 ^= c
        # substitution layer
        x0 ^= x4
        x4 ^= x3
        x2 ^= x1
        t0 = x0 ^ ((x1 ^ M) & x2)
        t1 = x1 ^ ((x2 ^ M) & x3)
        t2 = x2 ^ ((x3 ^ M) & x4)
        t3 = x3 ^ ((x4 ^ M) & x0)
        t4 = x4 ^ ((x0 ^ M) & x1)
        t1 ^= t0
        t0 ^= t4
        t3 ^= t2
        t2 ^= M
        # linear diffusion layer (rotations to the right)
        x0 = t0 ^ (((t0 >> 19) | (t0 << 45)) ^ ((t0 >> 28) | (t0 << 36))) & M
        x1 = t1 ^ (((t1 >> 61) | (t1 << 3)) ^ ((t1 >> 39) | (t1 << 25))) & M
        x2 = t2 ^ (((t2 >> 1) | (t2 << 63)) ^ ((t2 >> 6) | (t2 << 58))) & M
        x3 = t3 ^ (((t3 >> 10) | (t3 << 54)) ^ ((t3 >> 17) | (t3 << 47))) & M
        x4 = t4 ^ (((t4 >> 7) | (t4 << 57)) ^ ((t4 >> 41) | (t4 << 23))) & M
    return x0, x1, x2, x3, x4


def _bytes_arg(x, what, allow_none=True):
    if x is None and allow_none:
        return b""
    if not isinstance(x, (bytes, bytearray, memoryview)):
        raise NcError("Ascon: %s must be bytes" % what)
    return bytes(x)


def _length_arg(n):
    if not isinstance(n, int) or isinstance(n, bool) or n < 0:
        raise NcError("Ascon: the output length must be a non-negative integer")
    return n


# ------------------------------------------------------------------- Ascon-AEAD128
def _aead_start(k, npub, ad):
    """Initialization and associated data; returns the state and the key words."""
    le = int.from_bytes
    k0 = le(k[:8], "little")
    k1 = le(k[8:], "little")
    s = _permute(_IV_AEAD128, k0, k1, le(npub[:8], "little"), le(npub[8:], "little"), _RC12)
    x0, x1, x2, x3, x4 = s
    x3 ^= k0
    x4 ^= k1
    adlen = len(ad)
    if adlen:
        full = adlen - adlen % 16
        for i in range(0, full, 16):
            x0 ^= le(ad[i : i + 8], "little")
            x1 ^= le(ad[i + 8 : i + 16], "little")
            x0, x1, x2, x3, x4 = _permute(x0, x1, x2, x3, x4, _RC8)
        # final block with padding (the pad byte 0x01 follows the data)
        last = le(ad[full:] + b"\x01", "little")
        x0 ^= last & _M
        x1 ^= last >> 64
        x0, x1, x2, x3, x4 = _permute(x0, x1, x2, x3, x4, _RC8)
    x4 ^= 0x80 << 56  # domain separation
    return x0, x1, x2, x3, x4, k0, k1


def _aead_tag(x0, x1, x2, x3, x4, k0, k1):
    x0, x1, x2, x3, x4 = _permute(x0, x1, x2 ^ k0, x3 ^ k1, x4, _RC12)
    return (x3 ^ k0).to_bytes(8, "little") + (x4 ^ k1).to_bytes(8, "little")


def _aead_check(ad, npub, k):
    ad = _bytes_arg(ad, "ad")
    npub = _bytes_arg(npub, "npub", allow_none=False)
    k = _bytes_arg(k, "k", allow_none=False)
    if len(k) != AEAD128_KEYBYTES:
        raise NcError("Ascon-AEAD128: the key must be 16 bytes")
    if len(npub) != AEAD128_NONCEBYTES:
        raise NcError("Ascon-AEAD128: the nonce must be 16 bytes")
    return ad, npub, k


def ascon_aead128_encrypt(m: bytes, ad: bytes, npub: bytes, k: bytes) -> bytes:
    """Encrypt ``m`` with associated data ``ad``; returns ciphertext || 16-byte tag."""
    m = _bytes_arg(m, "m")
    ad, npub, k = _aead_check(ad, npub, k)
    x0, x1, x2, x3, x4, k0, k1 = _aead_start(k, npub, ad)
    le = int.from_bytes
    mlen = len(m)
    full = mlen - mlen % 16
    out = []
    for i in range(0, full, 16):
        x0 ^= le(m[i : i + 8], "little")
        x1 ^= le(m[i + 8 : i + 16], "little")
        out.append(((x1 << 64) | x0).to_bytes(16, "little"))
        x0, x1, x2, x3, x4 = _permute(x0, x1, x2, x3, x4, _RC8)
    r = mlen - full
    last = le(m[full:], "little")
    x0 ^= last & _M
    x1 ^= last >> 64
    out.append(((x1 << 64) | x0).to_bytes(16, "little")[:r])
    pad = 1 << (8 * r)
    x0 ^= pad & _M
    x1 ^= pad >> 64
    out.append(_aead_tag(x0, x1, x2, x3, x4, k0, k1))
    return b"".join(out)


def ascon_aead128_decrypt(c: bytes, ad: bytes, npub: bytes, k: bytes) -> bytes:
    """Verify and decrypt ``c`` = ciphertext || tag. Raises ``NcError`` if ``c`` is shorter
    than the tag or if the tag does not verify (no plaintext is returned)."""
    c = _bytes_arg(c, "c", allow_none=False)
    ad, npub, k = _aead_check(ad, npub, k)
    if len(c) < AEAD128_TAGBYTES:
        raise NcError("Ascon-AEAD128: the ciphertext is shorter than the tag")
    tag = c[-AEAD128_TAGBYTES:]
    c = c[:-AEAD128_TAGBYTES]
    x0, x1, x2, x3, x4, k0, k1 = _aead_start(k, npub, ad)
    le = int.from_bytes
    clen = len(c)
    full = clen - clen % 16
    out = []
    for i in range(0, full, 16):
        c0 = le(c[i : i + 8], "little")
        c1 = le(c[i + 8 : i + 16], "little")
        out.append((((x1 ^ c1) << 64) | (x0 ^ c0)).to_bytes(16, "little"))
        x0 = c0
        x1 = c1
        x0, x1, x2, x3, x4 = _permute(x0, x1, x2, x3, x4, _RC8)
    r = clen - full
    # final block: the first r rate bytes become the ciphertext bytes, the rest stays
    rate = (x1 << 64) | x0
    last = le(c[full:], "little")
    mask = (1 << (8 * r)) - 1
    out.append(((rate ^ last) & mask).to_bytes(16, "little")[:r])
    rate = (rate & ~mask & ((1 << 128) - 1)) | last
    rate ^= 1 << (8 * r)
    x0 = rate & _M
    x1 = rate >> 64
    if not ct_eq(_aead_tag(x0, x1, x2, x3, x4, k0, k1), tag):
        raise NcError("Ascon-AEAD128: tag mismatch")
    return b"".join(out)


# ------------------------------------------------- Ascon-Hash256 / XOF128 / CXOF128
def _absorb(x0, x1, x2, x3, x4, data):
    """Absorb ``data`` with rate 8 and padding; ends with a permutation."""
    le = int.from_bytes
    n = len(data)
    full = n - n % 8
    for i in range(0, full, 8):
        x0, x1, x2, x3, x4 = _permute(x0 ^ le(data[i : i + 8], "little"), x1, x2, x3, x4, _RC12)
    x0 ^= le(data[full:] + b"\x01", "little")
    return _permute(x0, x1, x2, x3, x4, _RC12)


def _squeeze(x0, x1, x2, x3, x4, outlen):
    out = [x0.to_bytes(8, "little")]
    for _ in range((outlen - 1) // 8):
        x0, x1, x2, x3, x4 = _permute(x0, x1, x2, x3, x4, _RC12)
        out.append(x0.to_bytes(8, "little"))
    return b"".join(out)[:outlen]


def ascon_hash256(data: bytes) -> bytes:
    """Ascon-Hash256: the 32-byte hash of ``data``."""
    data = _bytes_arg(data, "the input")
    s = _permute(_IV_HASH256, 0, 0, 0, 0, _RC12)
    return _squeeze(*_absorb(*s, data), HASH256_BYTES)


def ascon_xof128(outlen: int, data: bytes) -> bytes:
    """Ascon-XOF128: ``outlen`` bytes of output for ``data``."""
    outlen = _length_arg(outlen)
    data = _bytes_arg(data, "the input")
    if outlen == 0:
        return b""
    s = _permute(_IV_XOF128, 0, 0, 0, 0, _RC12)
    return _squeeze(*_absorb(*s, data), outlen)


def ascon_cxof128(outlen: int, data: bytes, cs: bytes) -> bytes:
    """Ascon-CXOF128: ``outlen`` bytes of output for ``data`` and the customization string
    ``cs`` (at most 256 bytes; longer strings raise ``NcError``)."""
    outlen = _length_arg(outlen)
    data = _bytes_arg(data, "the input")
    cs = _bytes_arg(cs, "the customization string")
    if len(cs) > CXOF128_MAX_CUSTOMBYTES:
        raise NcError("Ascon-CXOF128: the customization string is longer than 256 bytes")
    if outlen == 0:
        return b""
    x0, x1, x2, x3, x4 = _permute(_IV_CXOF128, 0, 0, 0, 0, _RC12)
    s = _permute(x0 ^ (8 * len(cs)), x1, x2, x3, x4, _RC12)   # customization length in bits
    s = _absorb(*s, cs)
    return _squeeze(*_absorb(*s, data), outlen)
