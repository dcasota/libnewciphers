"""AES-GCM (SP 800-38D), ChaCha20-Poly1305 (RFC 8439), AES Key Wrap KW / KWP (SP 800-38F,
RFC 3394, RFC 5649) and the nonce helper: pure-Python port of ``src/aead/nc_aead.c``.

Pure Python is NOT constant time (table AES, big integers, the interpreter). This code is for
study, testing and interoperability; secrets belong to the native backend.
"""

import struct

from ..common import NcError, ct_eq, randombytes
from ..common.aes import AES

# ---------------------------------------------------------------- constants (as in nc_aead.h)
AES128_KEYBYTES = 16
AES192_KEYBYTES = 24
AES256_KEYBYTES = 32
AES_GCM_KEYBYTES = 32            # the default: AES-256-GCM
AES_GCM_NONCEBYTES = 12
AES_GCM_TAGBYTES = 16
AES_GCM_MINTAGBYTES = 12
AES_GCM_MAX_PT_BYTES = (1 << 36) - 32
AES_GCM_MAX_AAD_BYTES = (1 << 61) - 1
AES_GCM_MAX_IV_BYTES = (1 << 61) - 1

CHACHA20_POLY1305_KEYBYTES = 32
CHACHA20_POLY1305_NONCEBYTES = 12
CHACHA20_POLY1305_TAGBYTES = 16
CHACHA20_POLY1305_MAX_PT_BYTES = ((1 << 32) - 1) * 64

AES_KW_OVERHEAD = 8
AES_KW_MIN_PT_BYTES = 16
AES_KW_MAX_PT_BYTES = ((1 << 54) - 1) * 8
AES_KWP_MAX_PT_BYTES = (1 << 32) - 1

NONCEBYTES = 12
NONCE_FIXEDBYTES = 4
NONCE_COUNTERBYTES = 8
NONCE_MAX_DETERMINISTIC = (1 << 64) - 1
NONCE_MAX_RANDOM = 1 << 32

_M32 = 0xFFFFFFFF
_M128 = (1 << 128) - 1


def _bytes(x, what):
    """None = empty input; anything that is not bytes-like is an error."""
    if x is None:
        return b""
    if not isinstance(x, (bytes, bytearray, memoryview)):
        raise NcError("aead: %s must be bytes" % what)
    return bytes(x)


def _fixed(x, n, what):
    x = _bytes(x, what)
    if len(x) != n:
        raise NcError("aead: %s must be %d bytes" % (what, n))
    return x


# ================================================================ AES-GCM
_R = 0xE1 << 120


def _gf_mul(x: int, h: int) -> int:
    """X * H in GF(2^128), SP 800-38D algorithm 1 (integers hold the blocks big-endian, so the
    block's bit 0 is the integer's bit 127)."""
    z = 0
    v = h
    for i in range(127, -1, -1):
        if (x >> i) & 1:
            z ^= v
        v = (v >> 1) ^ _R if v & 1 else v >> 1
    return z


def _ghash(h: int, y: int, data: bytes) -> int:
    """Continue GHASH over ``data``, the last block zero-padded."""
    for i in range(0, len(data), 16):
        blk = data[i:i + 16]
        if len(blk) < 16:
            blk = blk + bytes(16 - len(blk))
        y = _gf_mul(y ^ int.from_bytes(blk, "big"), h)
    return y


def _gctr(aes: AES, j0: bytes, data: bytes) -> bytes:
    """GCTR from inc32(J0): 32-bit big-endian counter in the last four bytes, wrapping."""
    if not data:
        return b""
    prefix = j0[:12]
    c = int.from_bytes(j0[12:], "big")
    nblocks = (len(data) + 15) // 16
    blocks = b"".join([prefix + ((c + 1 + i) & _M32).to_bytes(4, "big") for i in range(nblocks)])
    ks = aes.encrypt_blocks(blocks)
    return (int.from_bytes(data, "big") ^ int.from_bytes(ks[:len(data)], "big")).to_bytes(len(data), "big")


def _gcm_setup(key, iv, aad, n):
    key = _bytes(key, "key")
    iv = _bytes(iv, "IV")
    aad = _bytes(aad, "AAD")
    if len(key) not in (16, 24, 32):
        raise NcError("AES-GCM: the key must be 16, 24 or 32 bytes")
    if not 1 <= len(iv) <= AES_GCM_MAX_IV_BYTES:
        raise NcError("AES-GCM: the IV must have at least 1 byte")
    if n > AES_GCM_MAX_PT_BYTES or len(aad) > AES_GCM_MAX_AAD_BYTES:
        raise NcError("AES-GCM: input too long")
    aes = AES(key)
    h = int.from_bytes(aes.encrypt_block(bytes(16)), "big")
    if len(iv) == 12:
        j0 = iv + b"\x00\x00\x00\x01"
    else:
        y = _ghash(h, 0, iv)
        y = _gf_mul(y ^ (len(iv) * 8), h)
        j0 = y.to_bytes(16, "big")
    return aes, h, j0, aad


def _gcm_tag(aes, h, j0, aad, ct):
    y = _ghash(h, 0, aad)
    y = _ghash(h, y, ct)
    y = _gf_mul(y ^ ((len(aad) * 8) << 64 | (len(ct) * 8)), h)
    return (int.from_bytes(aes.encrypt_block(j0), "big") ^ y).to_bytes(16, "big")


def _taglen_ok(t):
    return isinstance(t, int) and not isinstance(t, bool) and AES_GCM_MINTAGBYTES <= t <= AES_GCM_TAGBYTES


def aead_aes_gcm_encrypt_iv(key, iv, aad, pt, taglen=AES_GCM_TAGBYTES):
    """AES-GCM with an IV of any length from 1 byte -> ``(ct, tag)``. For ``len(iv) != 12`` J0 is
    derived with GHASH (SP 800-38D section 7.1); use that only for interoperability."""
    pt = _bytes(pt, "plaintext")
    if not _taglen_ok(taglen):
        raise NcError("AES-GCM: the tag length must be 12..16 bytes")
    aes, h, j0, aad = _gcm_setup(key, iv, aad, len(pt))
    ct = _gctr(aes, j0, pt)
    return ct, _gcm_tag(aes, h, j0, aad, ct)[:taglen]


def aead_aes_gcm_decrypt_iv(key, iv, aad, ct, tag):
    """Verify ``tag`` (12..16 bytes), then decrypt -> ``pt``. Raises ``NcError`` (and returns no
    plaintext) if the tag does not match."""
    ct = _bytes(ct, "ciphertext")
    tag = _bytes(tag, "tag")
    if not _taglen_ok(len(tag)):
        raise NcError("AES-GCM: the tag length must be 12..16 bytes")
    aes, h, j0, aad = _gcm_setup(key, iv, aad, len(ct))
    if not ct_eq(_gcm_tag(aes, h, j0, aad, ct)[:len(tag)], tag):
        raise NcError("AES-GCM: authentication failed")
    return _gctr(aes, j0, ct)


def aead_aes_gcm_encrypt(key, nonce, aad, pt, taglen=AES_GCM_TAGBYTES):
    """AES-GCM with a 96-bit nonce -> ``(ct, tag)``. The key length (16, 24 or 32 bytes) selects
    AES-128/192/256; AES-256 is the default choice. The nonce MUST be unique per key."""
    return aead_aes_gcm_encrypt_iv(key, _fixed(nonce, AES_GCM_NONCEBYTES, "the nonce"), aad, pt, taglen)


def aead_aes_gcm_decrypt(key, nonce, aad, ct, tag):
    """Verify the tag, then decrypt -> ``pt``; ``NcError`` on failure."""
    return aead_aes_gcm_decrypt_iv(key, _fixed(nonce, AES_GCM_NONCEBYTES, "the nonce"), aad, ct, tag)


def aead_aes_gcm_seal(key, nonce, aad, pt):
    """Combined form: ``ciphertext || tag`` (16-byte tag, 96-bit nonce)."""
    ct, tag = aead_aes_gcm_encrypt(key, nonce, aad, pt)
    return ct + tag


def aead_aes_gcm_open(key, nonce, aad, data):
    """Verify and decrypt ``ciphertext || tag``; ``NcError`` on failure."""
    data = _bytes(data, "input")
    if len(data) < AES_GCM_TAGBYTES:
        raise NcError("AES-GCM: input shorter than a tag")
    return aead_aes_gcm_decrypt(key, nonce, aad, data[:-16], data[-16:])


# ================================================================ ChaCha20
def _chacha20_block(key_words, counter, nonce_words) -> bytes:
    init = (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574) + key_words + (counter,) + nonce_words
    x = list(init)

    def qr(a, b, c, d):
        xa, xb, xc, xd = x[a], x[b], x[c], x[d]
        xa = (xa + xb) & _M32
        xd ^= xa
        xd = ((xd << 16) | (xd >> 16)) & _M32
        xc = (xc + xd) & _M32
        xb ^= xc
        xb = ((xb << 12) | (xb >> 20)) & _M32
        xa = (xa + xb) & _M32
        xd ^= xa
        xd = ((xd << 8) | (xd >> 24)) & _M32
        xc = (xc + xd) & _M32
        xb ^= xc
        xb = ((xb << 7) | (xb >> 25)) & _M32
        x[a], x[b], x[c], x[d] = xa, xb, xc, xd

    for _ in range(10):
        qr(0, 4, 8, 12)
        qr(1, 5, 9, 13)
        qr(2, 6, 10, 14)
        qr(3, 7, 11, 15)
        qr(0, 5, 10, 15)
        qr(1, 6, 11, 12)
        qr(2, 7, 8, 13)
        qr(3, 4, 9, 14)
    return struct.pack("<16I", *[(a + b) & _M32 for a, b in zip(x, init)])


def _chacha20_len_ok(counter, n):
    return (n + 63) // 64 <= (1 << 32) - counter


def _chacha20_stream(key, nonce, counter, data):
    kw = struct.unpack("<8I", key)
    nw = struct.unpack("<3I", nonce)
    ks = b"".join([_chacha20_block(kw, counter + i, nw) for i in range((len(data) + 63) // 64)])
    if not data:
        return b""
    return (int.from_bytes(data, "big") ^ int.from_bytes(ks[:len(data)], "big")).to_bytes(len(data), "big")


def aead_chacha20_xor(key, nonce, counter, data):
    """Raw ChaCha20 (RFC 8439 section 2.4): ``data`` XOR keystream blocks ``counter``,
    ``counter + 1``, ... Raises ``NcError`` if the 32-bit block counter would have to wrap.

    MISUSE RISKS: encryption WITHOUT authentication (an attacker can flip any plaintext bit); a
    (key, nonce, counter) triple used twice reveals the XOR of the two plaintexts. Use
    ``aead_chacha20_poly1305_*`` unless a protocol requires the bare stream."""
    key = _fixed(key, 32, "the ChaCha20 key")
    nonce = _fixed(nonce, 12, "the ChaCha20 nonce")
    data = _bytes(data, "data")
    if not isinstance(counter, int) or isinstance(counter, bool) or not 0 <= counter <= _M32:
        raise NcError("ChaCha20: the counter must be a 32-bit integer")
    if not _chacha20_len_ok(counter, len(data)):
        raise NcError("ChaCha20: the block counter would wrap")
    return _chacha20_stream(key, nonce, counter, data)


# ================================================================ Poly1305
_P1305 = (1 << 130) - 5
_CLAMP = 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF


def _poly1305(key: bytes, chunks) -> bytes:
    """Poly1305 over the concatenation of ``chunks``, each a list of byte strings whose blocks
    are taken as given (a short block gets its 0x01 byte right after its last byte)."""
    r = int.from_bytes(key[:16], "little") & _CLAMP
    s = int.from_bytes(key[16:], "little")
    acc = 0
    for data in chunks:
        for i in range(0, len(data), 16):
            blk = data[i:i + 16]
            acc = ((acc + int.from_bytes(blk, "little") + (1 << (8 * len(blk)))) * r) % _P1305
    return ((acc + s) & _M128).to_bytes(16, "little")


def aead_poly1305(key, msg):
    """Poly1305 one-time MAC (RFC 8439 section 2.5) -> 16-byte tag.

    MISUSE RISKS: the key is ONE-TIME (two messages under one key reveal r and allow forgeries);
    it must be secret and unpredictable; compare tags only with ``ct_eq``. Not a general MAC."""
    return _poly1305(_fixed(key, 32, "the Poly1305 key"), [_bytes(msg, "message")])


# ================================================================ AEAD_CHACHA20_POLY1305
def _chapoly_tag(key, nonce, aad, ct):
    otk = _chacha20_block(struct.unpack("<8I", key), 0, struct.unpack("<3I", nonce))[:32]
    pad = lambda d: d + bytes(-len(d) % 16)  # noqa: E731
    return _poly1305(otk, [pad(aad), pad(ct), struct.pack("<QQ", len(aad), len(ct))])


def _chapoly_args(key, nonce, aad, data):
    key = _fixed(key, CHACHA20_POLY1305_KEYBYTES, "the ChaCha20-Poly1305 key")
    nonce = _fixed(nonce, CHACHA20_POLY1305_NONCEBYTES, "the ChaCha20-Poly1305 nonce")
    aad = _bytes(aad, "AAD")
    data = _bytes(data, "data")
    if not _chacha20_len_ok(1, len(data)):
        raise NcError("ChaCha20-Poly1305: input too long")
    return key, nonce, aad, data


def aead_chacha20_poly1305_encrypt(key, nonce, aad, pt):
    """AEAD_CHACHA20_POLY1305 -> ``(ct, tag)``. The nonce MUST be unique per key."""
    key, nonce, aad, pt = _chapoly_args(key, nonce, aad, pt)
    ct = _chacha20_stream(key, nonce, 1, pt)
    return ct, _chapoly_tag(key, nonce, aad, ct)


def aead_chacha20_poly1305_decrypt(key, nonce, aad, ct, tag):
    """Verify the 16-byte tag, then decrypt -> ``pt``; ``NcError`` on failure."""
    key, nonce, aad, ct = _chapoly_args(key, nonce, aad, ct)
    tag = _fixed(tag, CHACHA20_POLY1305_TAGBYTES, "the tag")
    if not ct_eq(_chapoly_tag(key, nonce, aad, ct), tag):
        raise NcError("ChaCha20-Poly1305: authentication failed")
    return _chacha20_stream(key, nonce, 1, ct)


def aead_chacha20_poly1305_seal(key, nonce, aad, pt):
    """Combined form: ``ciphertext || tag``."""
    ct, tag = aead_chacha20_poly1305_encrypt(key, nonce, aad, pt)
    return ct + tag


def aead_chacha20_poly1305_open(key, nonce, aad, data):
    """Verify and decrypt ``ciphertext || tag``; ``NcError`` on failure."""
    data = _bytes(data, "input")
    if len(data) < 16:
        raise NcError("ChaCha20-Poly1305: input shorter than a tag")
    return aead_chacha20_poly1305_decrypt(key, nonce, aad, data[:-16], data[-16:])


# ================================================================ AES Key Wrap
_ICV1 = b"\xA6" * 8
_ICV2 = b"\xA6\x59\x59\xA6"


def _kek(kek):
    kek = _bytes(kek, "the key-encryption key")
    if len(kek) not in (16, 24, 32):
        raise NcError("AES key wrap: the key-encryption key must be 16, 24 or 32 bytes")
    return AES(kek)


def _w(aes, a: bytes, r: list) -> bytes:
    """W (SP 800-38F algorithm 1): returns A || R_1 .. R_n."""
    n = len(r)
    t = 0
    for _ in range(6):
        for i in range(n):
            b = aes.encrypt_block(a + r[i])
            t += 1
            a = (int.from_bytes(b[:8], "big") ^ t).to_bytes(8, "big")
            r[i] = b[8:]
    return a + b"".join(r)


def _w_inv(aes, c: bytes):
    """W^-1 (SP 800-38F algorithm 2): returns (A, R_1 || .. || R_n)."""
    a = c[:8]
    r = [c[i:i + 8] for i in range(8, len(c), 8)]
    n = len(r)
    t = 6 * n
    for _ in range(6):
        for i in range(n - 1, -1, -1):
            b = aes.decrypt_block((int.from_bytes(a, "big") ^ t).to_bytes(8, "big") + r[i])
            t -= 1
            a = b[:8]
            r[i] = b[8:]
    return a, b"".join(r)


def aead_aes_kw_wrap(kek, pt):
    """KW (RFC 3394): ``pt`` a multiple of 8 bytes, at least 16 -> ciphertext, 8 bytes longer."""
    pt = _bytes(pt, "plaintext")
    if len(pt) < AES_KW_MIN_PT_BYTES or len(pt) % 8 or len(pt) > AES_KW_MAX_PT_BYTES:
        raise NcError("AES-KW: the plaintext must be a multiple of 8 bytes, at least 16")
    return _w(_kek(kek), _ICV1, [pt[i:i + 8] for i in range(0, len(pt), 8)])


def aead_aes_kw_unwrap(kek, ct):
    """KW unwrap; ``NcError`` if the lengths are wrong or the integrity check fails."""
    ct = _bytes(ct, "ciphertext")
    if len(ct) < AES_KW_MIN_PT_BYTES + 8 or len(ct) % 8 or len(ct) - 8 > AES_KW_MAX_PT_BYTES:
        raise NcError("AES-KW: the ciphertext must be a multiple of 8 bytes, at least 24")
    a, p = _w_inv(_kek(kek), ct)
    if not ct_eq(a, _ICV1):
        raise NcError("AES-KW: integrity check failed")
    return p


def aes_kwp_ctbytes(n: int) -> int:
    """Length of the KWP ciphertext of an ``n``-byte plaintext."""
    return (n + 7) // 8 * 8 + 8


def aead_aes_kwp_wrap(kek, pt):
    """KWP (RFC 5649): 1 .. 2^32 - 1 bytes -> ciphertext of ``aes_kwp_ctbytes(len(pt))`` bytes."""
    pt = _bytes(pt, "plaintext")
    if not 1 <= len(pt) <= AES_KWP_MAX_PT_BYTES:
        raise NcError("AES-KWP: the plaintext must have 1 .. 2^32 - 1 bytes")
    aes = _kek(kek)
    aiv = _ICV2 + len(pt).to_bytes(4, "big")
    padded = pt + bytes(-len(pt) % 8)
    if len(padded) == 8:
        return aes.encrypt_block(aiv + padded)
    return _w(aes, aiv, [padded[i:i + 8] for i in range(0, len(padded), 8)])


def aead_aes_kwp_unwrap(kek, ct):
    """KWP unwrap -> plaintext; ``NcError`` if the lengths are wrong or the initial value, the
    length field or the padding do not check."""
    ct = _bytes(ct, "ciphertext")
    if len(ct) < 16 or len(ct) % 8 or len(ct) - 8 > AES_KWP_MAX_PT_BYTES + 1:
        raise NcError("AES-KWP: the ciphertext must be a multiple of 8 bytes, at least 16")
    aes = _kek(kek)
    if len(ct) == 16:
        b = aes.decrypt_block(ct)
        a, p = b[:8], b[8:]
    else:
        a, p = _w_inv(aes, ct)
    mli = int.from_bytes(a[4:], "big")
    ok = ct_eq(a[:4], _ICV2)
    ok &= len(p) - 8 < mli <= len(p)
    ok &= ct_eq(p[mli:] if mli <= len(p) else b"x", bytes(max(len(p) - mli, 0)))
    if not ok:
        raise NcError("AES-KWP: integrity check failed")
    return p[:mli]


# ================================================================ nonce helper
class AeadNoncegen:
    """96-bit nonce generator, ONE PER KEY (the C struct ``nc_aead_noncegen``).

    deterministic: nonce = fixed (4 bytes) || counter (64-bit big-endian, from 0); refuses after
                   2^64 - 1 nonces (it never wraps);
    random:        96 bits from ``randombytes``; refuses after 2^32 nonces (SP 800-38D 8.3).
    """

    __slots__ = ("fixed", "count", "random")

    def __init__(self, fixed=None):
        if fixed is None:
            self.fixed = bytes(NONCE_FIXEDBYTES)
            self.random = 1
        else:
            self.fixed = _fixed(fixed, NONCE_FIXEDBYTES, "the fixed field")
            self.random = 0
        self.count = 0

    def next(self) -> bytes:
        if self.count >= (NONCE_MAX_RANDOM if self.random else NONCE_MAX_DETERMINISTIC):
            raise NcError("aead: nonce limit for this key reached")
        if self.random:
            nonce = randombytes(NONCEBYTES)      # a failed draw raises and is not counted
            if not isinstance(nonce, (bytes, bytearray)) or len(nonce) != NONCEBYTES:
                raise NcError("aead: the random number generator failed")
            nonce = bytes(nonce)
        else:
            nonce = self.fixed + self.count.to_bytes(NONCE_COUNTERBYTES, "big")
        self.count += 1
        return nonce


def aead_noncegen_init_deterministic(fixed) -> AeadNoncegen:
    if fixed is None:
        raise NcError("aead: the fixed field must be 4 bytes")
    return AeadNoncegen(fixed)


def aead_noncegen_init_random() -> AeadNoncegen:
    return AeadNoncegen()


def aead_noncegen_next(g: AeadNoncegen) -> bytes:
    if not isinstance(g, AeadNoncegen):
        raise NcError("aead: not a nonce generator")
    return g.next()


def aead_random_nonce() -> bytes:
    """One random 96-bit nonce, without a counter: at most 2^32 messages per key."""
    nonce = randombytes(NONCEBYTES)
    if not isinstance(nonce, (bytes, bytearray)) or len(nonce) != NONCEBYTES:
        raise NcError("aead: the random number generator failed")
    return bytes(nonce)
