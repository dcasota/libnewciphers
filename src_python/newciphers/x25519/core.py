"""X25519 (RFC 7748) with Python integers. NOT constant-time (see the package README)."""

from ..common import NcError, randombytes

PUBLICKEYBYTES = 32
SECRETKEYBYTES = 32
BYTES = 32
SCALARBYTES = 32

_P = (1 << 255) - 19
_A24 = 121665  # (486662 - 2) / 4, RFC 7748 Sec. 5
_BASE = b"\x09" + bytes(31)


def _bytes32(value, what):
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise NcError("x25519: %s must be bytes" % what)
    value = bytes(value)
    if len(value) != 32:
        raise NcError("x25519: %s must be 32 bytes, got %d" % (what, len(value)))
    return value


def _ladder(scalar: bytes, u: bytes) -> bytes:
    """X25519(k, u) exactly as RFC 7748 Sec. 5 writes it."""
    # decodeScalar25519: clamp
    k = int.from_bytes(scalar, "little")
    k &= ~7
    k &= (1 << 255) - 1
    k |= 1 << 254
    # decodeUCoordinate: ignore bit 255; non-canonical values are reduced mod p
    x_1 = (int.from_bytes(u, "little") & ((1 << 255) - 1)) % _P
    x_2, z_2 = 1, 0
    x_3, z_3 = x_1, 1
    swap = 0
    for t in range(254, -1, -1):
        k_t = (k >> t) & 1
        swap ^= k_t
        if swap:  # data-dependent: pure Python is not constant-time anyway
            x_2, x_3 = x_3, x_2
            z_2, z_3 = z_3, z_2
        swap = k_t
        a = (x_2 + z_2) % _P
        aa = a * a % _P
        b = (x_2 - z_2) % _P
        bb = b * b % _P
        e = (aa - bb) % _P
        c = (x_3 + z_3) % _P
        d = (x_3 - z_3) % _P
        da = d * a % _P
        cb = c * b % _P
        x_3 = (da + cb) % _P
        x_3 = x_3 * x_3 % _P
        z_3 = (da - cb) % _P
        z_3 = x_1 * (z_3 * z_3 % _P) % _P
        x_2 = aa * bb % _P
        z_2 = e * ((aa + _A24 * e) % _P) % _P
    if swap:
        x_2, x_3 = x_3, x_2
        z_2, z_3 = z_3, z_2
    return (x_2 * pow(z_2, _P - 2, _P) % _P).to_bytes(32, "little")


def x25519_scalarmult(scalar, u) -> bytes:
    """``X25519(scalar, u)`` of RFC 7748 Sec. 5: clamps the scalar, ignores bit 255 of ``u``,
    reduces ``u`` mod 2^255 - 19, returns the canonical 32-byte u-coordinate. No all-zero check."""
    return _ladder(_bytes32(scalar, "scalar"), _bytes32(u, "u-coordinate"))


def x25519_public_from_private(sk) -> bytes:
    """``X25519(sk, 9)``: the public key of the private key ``sk``."""
    return _ladder(_bytes32(sk, "private key"), _BASE)


def x25519_keypair():
    """``(pk, sk)``: ``sk`` is 32 random bytes, stored unclamped; ``pk = X25519(sk, 9)``."""
    sk = randombytes(SECRETKEYBYTES)
    return x25519_public_from_private(sk), sk


def x25519_shared_secret_raw(sk, peer_pk) -> bytes:
    """``X25519(sk, peer_pk)`` WITHOUT the all-zero check: a low-order ``peer_pk`` returns
    32 zero bytes. For constructions whose specification uses the bare X25519 output."""
    return _ladder(_bytes32(sk, "private key"), _bytes32(peer_pk, "peer public key"))


def x25519_check_nonzero(ss) -> bool:
    """The check of RFC 7748 Sec. 6.1: ``True`` if ``ss`` is not all zero, ``False`` if it is."""
    ss = _bytes32(ss, "shared secret")
    acc = 0
    for byte in ss:
        acc |= byte
    return acc != 0


def x25519_shared_secret(sk, peer_pk) -> bytes:
    """``X25519(sk, peer_pk)`` WITH the all-zero check of RFC 7748 Sec. 6.1: raises ``NcError``
    (and returns nothing) if the result is all zero, i.e. ``peer_pk`` is a low-order point."""
    ss = x25519_shared_secret_raw(sk, peer_pk)
    if not x25519_check_nonzero(ss):
        raise NcError("x25519: all-zero shared secret (low-order peer public key)")
    return ss
