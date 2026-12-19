"""Ed25519, Ed25519ctx and Ed25519ph (RFC 8032) with Python integers.

NOT constant-time (see the package README). The verification rules are those of the C library
(``include/nc_ed25519.h``), checked in the same order of strictness:

1. the signature is 64 bytes (anything else is simply invalid: ``False``);
2. ``S < L``;
3. ``A`` decodes strictly (RFC 8032 Sec. 5.1.3): y below p, a point of the curve, and not
   "x = 0 with sign bit 1";
4. ``A`` is not of small order;
5. ``R`` decodes strictly and is not of small order;
6. the cofactorless equation ``[S]B = R + [k]A`` holds (the encoding of ``[S]B - [k]A`` equals
   the bytes ``R``).
"""

import hashlib

from ..common import NcError, randombytes

PUBLICKEYBYTES = 32
SECRETKEYBYTES = 32
SEEDBYTES = 32
BYTES = 64
CTX_MAXBYTES = 255

_P = (1 << 255) - 19
_L = (1 << 252) + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _P - 2, _P) % _P
_D2 = 2 * _D % _P
_SQRTM1 = pow(2, (_P - 1) // 4, _P)
_BY = 4 * pow(5, _P - 2, _P) % _P
_BX = 15112221349535400772501151409588531511454012693041857206046113283949847762202
# extended homogeneous coordinates (X, Y, Z, T), x = X/Z, y = Y/Z, x*y = T/Z
_IDENTITY = (0, 1, 1, 0)
_BASE = (_BX, _BY, 1, _BX * _BY % _P)
_DOM2_PREFIX = b"SigEd25519 no Ed25519 collisions"


def _bytes_arg(value, what, length=None):
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise NcError("ed25519: %s must be bytes" % what)
    value = bytes(value)
    if length is not None and len(value) != length:
        raise NcError("ed25519: %s must be %d bytes, got %d" % (what, length, len(value)))
    return value


def _add(p, q):
    """p + q: the complete addition of RFC 8032 Sec. 5.1.4."""
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = (y1 - x1) * (y2 - x2) % _P
    b = (y1 + x1) * (y2 + x2) % _P
    c = t1 * _D2 * t2 % _P
    d = z1 * 2 * z2 % _P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def _double(p):
    """2p: the doubling of RFC 8032 Sec. 5.1.4."""
    x1, y1, z1, _ = p
    a = x1 * x1 % _P
    b = y1 * y1 % _P
    c = 2 * z1 * z1 % _P
    h = a + b
    e = h - (x1 + y1) * (x1 + y1) % _P
    g = a - b
    f = c + g
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def _scalarmult(s: int, p):
    """[s]p for 0 <= s < 2^256: 64 windows of 4 bits from the top, as the C code (which does
    it without data-dependent branches; this pure code is not constant-time)."""
    tab = [_IDENTITY, p]
    for _ in range(14):
        tab.append(_add(tab[-1], p))
    acc = _IDENTITY
    for i in range(63, -1, -1):
        acc = _double(_double(_double(_double(acc))))
        acc = _add(acc, tab[(s >> (4 * i)) & 15])
    return acc


def _encode(p) -> bytes:
    """RFC 8032 Sec. 5.1.2: canonical y with the low bit of x in bit 255."""
    zinv = pow(p[2], _P - 2, _P)
    x = p[0] * zinv % _P
    y = p[1] * zinv % _P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _decode_strict(s: bytes):
    """RFC 8032 Sec. 5.1.3, strictly: ``None`` if y is not below p, if no x exists, or if
    x = 0 and the sign bit is 1."""
    n = int.from_bytes(s, "little")
    sign = n >> 255
    y = n & ((1 << 255) - 1)
    if y >= _P:
        return None
    u = (y * y - 1) % _P
    v = (_D * y * y + 1) % _P
    x = u * pow(v, 3, _P) * pow(u * pow(v, 7, _P), (_P - 5) // 8, _P) % _P
    vxx = v * x * x % _P
    if vxx != u:
        if vxx != (_P - u) % _P:
            return None
        x = x * _SQRTM1 % _P
    if (x & 1) != sign:
        if x == 0:
            return None
        x = _P - x
    return (x, y, 1, x * y % _P)


def _is_small_order(p) -> bool:
    q = _double(_double(_double(p)))
    return q[0] % _P == 0 and (q[1] - q[2]) % _P == 0


def _dom2(phflag, ctx: bytes) -> bytes:
    """dom2(phflag, ctx) of RFC 8032 Sec. 2; empty for pure Ed25519 (``phflag is None``)."""
    if phflag is None:
        return b""
    return _DOM2_PREFIX + bytes([phflag, len(ctx)]) + ctx


def _sha512_int(*parts) -> int:
    return int.from_bytes(hashlib.sha512(b"".join(parts)).digest(), "little")


def _expand(seed: bytes):
    """RFC 8032 Sec. 5.1.5: ``(s, prefix, pk)`` from the seed."""
    h = hashlib.sha512(seed).digest()
    s = int.from_bytes(h[:32], "little")
    s &= (1 << 254) - 8
    s |= 1 << 254
    return s, h[32:], _encode(_scalarmult(s, _BASE))


def _check_ctx(ctx, phflag):
    ctx = _bytes_arg(ctx, "context")
    if len(ctx) > CTX_MAXBYTES:
        raise NcError("ed25519: the context must be at most 255 bytes, got %d" % len(ctx))
    if phflag == 0 and len(ctx) == 0:
        raise NcError("ed25519: Ed25519ctx needs a context of 1 to 255 bytes")
    return ctx


def _sign(msg, ctx, sk, phflag) -> bytes:
    msg = _bytes_arg(msg, "message")
    if phflag is not None:
        ctx = _check_ctx(ctx, phflag)
    sk = _bytes_arg(sk, "private key", SECRETKEYBYTES)
    dom = _dom2(phflag, ctx)
    if phflag == 1:
        msg = hashlib.sha512(msg).digest()
    s, prefix, pk = _expand(sk)
    r = _sha512_int(dom, prefix, msg) % _L
    renc = _encode(_scalarmult(r, _BASE))
    k = _sha512_int(dom, renc, pk, msg) % _L
    return renc + ((r + k * s) % _L).to_bytes(32, "little")


def _verify(sig, msg, ctx, pk, phflag) -> bool:
    if not isinstance(sig, (bytes, bytearray, memoryview)):
        raise NcError("ed25519: signature must be bytes")
    sig = bytes(sig)
    msg = _bytes_arg(msg, "message")
    if phflag is not None:
        ctx = _check_ctx(ctx, phflag)
    pk = _bytes_arg(pk, "public key", PUBLICKEYBYTES)
    if len(sig) != BYTES:
        return False
    renc = sig[:32]
    s = int.from_bytes(sig[32:], "little")
    if s >= _L:
        return False
    a = _decode_strict(pk)
    if a is None or _is_small_order(a):
        return False
    rpt = _decode_strict(renc)
    if rpt is None or _is_small_order(rpt):
        return False
    dom = _dom2(phflag, ctx)
    if phflag == 1:
        msg = hashlib.sha512(msg).digest()
    k = _sha512_int(dom, renc, pk, msg) % _L
    neg_a = ((_P - a[0]) % _P, a[1], a[2], (_P - a[3]) % _P)
    check = _add(_scalarmult(s, _BASE), _scalarmult(k, neg_a))
    return _encode(check) == renc


def ed25519_public_from_private(sk) -> bytes:
    """The public key of the private key (seed) ``sk`` (RFC 8032 Sec. 5.1.5)."""
    return _expand(_bytes_arg(sk, "private key", SECRETKEYBYTES))[2]


def ed25519_keypair_derand(seed):
    """``(pk, sk)`` from a given 32-byte seed, without randomness: ``sk`` is the seed."""
    seed = _bytes_arg(seed, "seed", SEEDBYTES)
    return _expand(seed)[2], seed


def ed25519_keypair():
    """``(pk, sk)``: ``sk`` is 32 random bytes (the seed), ``pk`` its public key."""
    return ed25519_keypair_derand(randombytes(SEEDBYTES))


def ed25519_sign(msg, sk) -> bytes:
    """Ed25519 signature (64 bytes) of ``msg`` under the private key (seed) ``sk``.
    Deterministic."""
    return _sign(msg, b"", sk, None)


def ed25519_verify(sig, msg, pk) -> bool:
    """``True`` if ``sig`` is a valid Ed25519 signature of ``msg`` under ``pk`` by the rules at
    the top of this module. A signature of the wrong length is ``False``; a public key of the
    wrong length raises ``NcError``."""
    return _verify(sig, msg, b"", pk, None)


def ed25519_sign_ctx(msg, ctx, sk) -> bytes:
    """Ed25519ctx signature: Ed25519 with a context of 1 to 255 bytes."""
    return _sign(msg, ctx, sk, 0)


def ed25519_verify_ctx(sig, msg, ctx, pk) -> bool:
    """Verify an Ed25519ctx signature. An empty or too long context raises ``NcError``."""
    return _verify(sig, msg, ctx, pk, 0)


def ed25519_sign_ph(msg, ctx, sk) -> bytes:
    """Ed25519ph signature: ``msg`` is hashed with SHA-512 here, the digest is signed with the
    context (0 to 255 bytes)."""
    return _sign(msg, ctx, sk, 1)


def ed25519_verify_ph(sig, msg, ctx, pk) -> bool:
    """Verify an Ed25519ph signature of the message ``msg`` (hashed here)."""
    return _verify(sig, msg, ctx, pk, 1)
