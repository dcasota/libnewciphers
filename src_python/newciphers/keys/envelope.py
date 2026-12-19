"""Envelope encryption of keys: the wrapped-key container of libnewciphers (pure Python port of
``src/keys/nc_keys_envelope.c``).

A key (a private key in its PKCS#8 form, a private key in the library's raw container, or an
opaque symmetric key) is wrapped either under a 256-bit key-encryption key (AES-256-KWP,
SP 800-38F / RFC 5649) or to a recipient's KEM public key (HPKE, RFC 9180, Base or PSK mode).
The result is a self-describing binary container::

    "NCWK" | version 1 | method | kem | kdf | aead | key_alg | key_form | 0 | len(key_id) |
    len(kek_id) | len(enc) (2) | len(ct) (4) | key_id | kek_id | enc | ct

``header`` = everything before ``enc``. It is authenticated in both methods:

- HPKE: ``info = aad = header``.
- KWP (no associated data exists): the KWP plaintext is ``SHA-384(header) || key``; after
  unwrapping, the 48 octets are compared with the hash of the header that was received.

THIS IS A FORMAT OF THIS LIBRARY. No independent implementation reads it. The post-quantum and
hybrid HPKE suites follow Internet-Drafts and are PROVISIONAL (see ``newciphers.hpke``).

Not constant-time, and ``bytes`` cannot be wiped: for study, testing and interoperability. With
the default backend the functions of this module are calls of the C library
(``nc_keys_envelope``); this pure code runs only when the backend ``pure`` is selected.
"""

from collections import namedtuple

from ..common import NcError, ct_eq
from . import pem
from .alg import SKFMT_NONE, alg_info
from .errors import KeysError
from .pkix import pkcs8_decode, raw_decode

MAGIC = b"NCWK"
VERSION = 1
FIXED_HEADERBYTES = 24
BINDBYTES = 48                      # SHA-384(header) inside a KWP container
KEKBYTES = 32                       # AES-256
MAX_KEYBYTES = 1 << 24              # largest key a container carries (16 MiB)
MAX_IDBYTES = 255
PEM_WRAPPED = "NEWCIPHERS WRAPPED KEY"   # PEM label of a container (NOT a standard)

# wrapping methods
METHOD_KWP, METHOD_HPKE_BASE, METHOD_HPKE_PSK = 1, 2, 3
# what the wrapped octets are
FORM_OPAQUE, FORM_PKCS8, FORM_RAW = 0, 1, 2

Suite = namedtuple("Suite", "kem kdf aead")
# For long-lived data where both sides can hold a shared 256-bit key, prefer the KWP method
# (WrapTo.with_kek): the only wrapping method here that is a final standard AND quantum-safe.
#
# Strongest hybrid: MLKEM1024-P384 (0x0051), HKDF-SHA384, AES-256-GCM. Secure if either
# ML-KEM-1024 or ECDH over P-384 holds. PROVISIONAL: the KEM follows Internet-Drafts; the
# container records the suite identifiers but not the draft revision.
SUITE_MLKEM1024_P384 = Suite(0x0051, 0x0002, 0x0002)
# Hybrid X-Wing (MLKEM768-X25519, 0x647a), HKDF-SHA384, AES-256-GCM. PROVISIONAL. The default
# of earlier revisions of this library.
SUITE_XWING = Suite(0x647A, 0x0002, 0x0002)
# Pure post-quantum: ML-KEM-1024 (0x0042), HKDF-SHA384, AES-256-GCM. PROVISIONAL.
SUITE_MLKEM1024 = Suite(0x0042, 0x0002, 0x0002)
# The default: the strongest suite, at present SUITE_MLKEM1024_P384. It may name another suite
# in a later revision; a stored configuration that must not move with it names its suite
# explicitly. Earlier revisions used SUITE_XWING: containers written then still unwrap (the
# suite is stored and authenticated in the header), but wrapping with the default to an X-Wing
# recipient key is now an error (wrong public key length); name SUITE_XWING.
SUITE_DEFAULT = SUITE_MLKEM1024_P384
# Final standards only (RFC 9180); NOT post-quantum.
SUITE_CLASSICAL_P384 = Suite(0x0011, 0x0002, 0x0002)
SUITE_CLASSICAL_X25519 = Suite(0x0020, 0x0001, 0x0002)

_AEAD_EXPORT_ONLY = 0xFFFF

WrappedInfo = namedtuple(
    "WrappedInfo", "version method suite key_alg key_form key_id kek_id enc ct header")
WrappedInfo.__doc__ = """Parsed container. ``suite`` is None for KWP; ``key_alg`` is the
algorithm number (0 for an opaque key); ``header`` is the authenticated prefix. Nothing in it is
secret, and nothing in it is authenticated until ``unwrap`` has succeeded."""


class WrapTo(namedtuple("WrapTo", "method kek suite pk psk psk_id kek_id")):
    """Where a key is wrapped to. Use ``WrapTo.with_kek(...)`` or ``WrapTo.recipient(...)``."""

    __slots__ = ()

    @classmethod
    def with_kek(cls, kek, kek_id=b""):
        """AES-256-KWP under the 32-byte key-encryption key ``kek``; ``kek_id`` names it."""
        return cls(METHOD_KWP, kek, None, None, None, None, kek_id)

    @classmethod
    def recipient(cls, pk, suite=SUITE_DEFAULT, psk=None, psk_id=None, kek_id=b""):
        """HPKE to the public key ``pk`` (format of ``newciphers.hpke`` for the KEM of the
        suite). With ``psk`` and ``psk_id`` the PSK mode is used, otherwise the Base mode."""
        method = METHOD_HPKE_BASE if psk is None and psk_id is None else METHOD_HPKE_PSK
        return cls(method, None, Suite(*suite), pk, psk, psk_id, kek_id)

    def __repr__(self):
        return "WrapTo(method=%d)" % self.method


class UnwrapWith(namedtuple("UnwrapWith", "kek sk psk psk_id")):
    """The secrets for unwrapping: ``kek`` for a KWP container, ``sk`` (HPKE private key; for
    ML-KEM the 64-byte seed) for an HPKE container, plus ``psk`` and ``psk_id`` for the PSK
    mode. A container whose method does not fit what is given is rejected."""

    __slots__ = ()

    def __new__(cls, kek=None, sk=None, psk=None, psk_id=None):
        return super().__new__(cls, kek, sk, psk, psk_id)

    def __repr__(self):
        return "UnwrapWith(...)"


def _b(x, what, lo=0, hi=None):
    if not isinstance(x, (bytes, bytearray, memoryview)):
        raise KeysError("arg", "%s must be bytes" % what)
    x = bytes(x)
    if len(x) < lo or (hi is not None and len(x) > hi):
        raise KeysError("length", "%s has the wrong length" % what)
    return x


def _auth():
    return KeysError("auth", "wrong key or modified container")


def _hpke():
    from .. import hpke
    return hpke


def _check_suite(suite):
    hpke = _hpke()
    s = Suite(*suite)
    if not hpke.hpke_suite_is_supported(s) or s.aead == _AEAD_EXPORT_ONLY:
        raise KeysError("unsupported", "HPKE suite not available")
    return s


def _check_payload(key_alg, key_form, key):
    """The wrapped octets must be what the header says they are (tags and lengths only)."""
    if key_form == FORM_OPAQUE:
        if key_alg != 0:
            raise KeysError("arg", "an opaque key has no algorithm")
        return
    a = alg_info(key_alg)
    if a is None:
        raise KeysError("unsupported", "unknown algorithm identifier")
    if key_form == FORM_PKCS8:
        if a.sk_format == SKFMT_NONE:
            raise KeysError("unsupported", "%s has no PKCS#8 encoding" % a.name)
        if pkcs8_decode(key).alg != a.alg:
            raise KeysError("format", "the PKCS#8 structure is for another algorithm")
    elif key_form == FORM_RAW:
        alg, is_private, _ = raw_decode(key)
        if alg != a.alg or not is_private:
            raise KeysError("format", "the raw container is not a private key of this algorithm")
    else:
        raise KeysError("arg", "unknown key form")


def _header(method, suite, key_alg, key_form, key_id, kek_id, enc_len, ct_len):
    s = suite or Suite(0, 0, 0)
    return (MAGIC + bytes([VERSION, method]) + s.kem.to_bytes(2, "big") + s.kdf.to_bytes(2, "big")
            + s.aead.to_bytes(2, "big") + int(key_alg).to_bytes(2, "big")
            + bytes([key_form, 0, len(key_id), len(kek_id)]) + enc_len.to_bytes(2, "big")
            + ct_len.to_bytes(4, "big") + key_id + kek_id)


def _sha384(data):
    from .. import hash as nc_hash
    return bytes(nc_hash.hash_sha384(data))


def wrapped_parse(data):
    """Strict parser of a container -> ``WrappedInfo``. Checks the structure only."""
    data = _b(data, "container")
    bad = KeysError("format", "malformed wrapped-key container")
    if len(data) < FIXED_HEADERBYTES or data[:4] != MAGIC:
        raise bad
    if data[4] != VERSION:
        raise KeysError("unsupported", "unknown container version")
    method, key_form = data[5], data[14]
    kem, kdf, aead, key_alg = (int.from_bytes(data[i:i + 2], "big") for i in (6, 8, 10, 12))
    kid_len, kek_len = data[16], data[17]
    enc_len = int.from_bytes(data[18:20], "big")
    ct_len = int.from_bytes(data[20:24], "big")
    if method not in (METHOD_KWP, METHOD_HPKE_BASE, METHOD_HPKE_PSK) or data[15] != 0:
        raise bad
    if key_form not in (FORM_OPAQUE, FORM_PKCS8, FORM_RAW) or (key_form == FORM_OPAQUE) != (key_alg == 0):
        raise bad
    hlen = FIXED_HEADERBYTES + kid_len + kek_len
    if len(data) != hlen + enc_len + ct_len:
        raise bad  # truncated or trailing data
    if method == METHOD_KWP:
        if kem or kdf or aead or enc_len:
            raise bad
        if ct_len % 8 or ct_len < BINDBYTES + 16 or ct_len > BINDBYTES + MAX_KEYBYTES + 16:
            raise bad
        suite = None
    else:
        suite = _check_suite((kem, kdf, aead))
        if enc_len != _hpke().hpke_kem_nenc(kem) or not 17 <= ct_len <= MAX_KEYBYTES + 16:
            raise bad
    if key_alg != 0:
        a = alg_info(key_alg)
        if a is None or (key_form == FORM_PKCS8 and a.sk_format == SKFMT_NONE):
            raise KeysError("unsupported", "unknown algorithm identifier")
    kid_end = FIXED_HEADERBYTES + kid_len
    return WrappedInfo(VERSION, method, suite, key_alg, key_form, data[FIXED_HEADERBYTES:kid_end],
                       data[kid_end:hlen], data[hlen:hlen + enc_len], data[hlen + enc_len:], data[:hlen])


def wrap(to, key, key_alg=0, key_form=FORM_OPAQUE, key_id=b""):
    """Wrap ``key`` -> container (bytes).

    ``key_form``: ``FORM_OPAQUE`` (any octets, ``key_alg`` 0: a symmetric key),
    ``FORM_PKCS8`` (the DER of ``pkcs8_encode``; ``key_alg`` must be its algorithm) or
    ``FORM_RAW`` (the raw container of ``raw_encode`` with a private key of ``key_alg``).
    ``key_id`` (0..255 octets) names the wrapped key; it is authenticated, not encrypted."""
    if not isinstance(to, WrapTo):
        raise KeysError("arg", "WrapTo expected")
    key = _b(key, "key", 1, MAX_KEYBYTES)
    key_id = _b(key_id, "key_id", 0, MAX_IDBYTES)
    kek_id = _b(to.kek_id, "kek_id", 0, MAX_IDBYTES)
    key_alg = int(key_alg)
    _check_payload(key_alg, key_form, key)
    if to.method == METHOD_KWP:
        from .. import aead
        kek = _b(to.kek, "kek", KEKBYTES, KEKBYTES)
        ct_len = (BINDBYTES + len(key) + 7) // 8 * 8 + 8
        header = _header(METHOD_KWP, None, key_alg, key_form, key_id, kek_id, 0, ct_len)
        ct = aead.aead_aes_kwp_wrap(kek, _sha384(header) + key)
        return header + bytes(ct)
    if to.method not in (METHOD_HPKE_BASE, METHOD_HPKE_PSK):
        raise KeysError("arg", "unknown wrapping method")
    hpke = _hpke()
    suite = _check_suite(to.suite)
    pk = _b(to.pk, "recipient public key")
    header = _header(to.method, suite, key_alg, key_form, key_id, kek_id,
                     hpke.hpke_kem_nenc(suite.kem), len(key) + 16)
    try:
        if to.method == METHOD_HPKE_PSK:
            if to.psk is None or to.psk_id is None:
                raise KeysError("arg", "the PSK mode needs psk and psk_id")
            enc, ct = hpke.hpke_seal_psk(suite, pk, header, header, key, _b(to.psk, "psk"), _b(to.psk_id, "psk_id"))
        else:
            enc, ct = hpke.hpke_seal(suite, pk, header, header, key)
    except hpke.HpkeError as e:
        if e.code == hpke.ERR_RNG:
            raise KeysError("rng", "the random number generator failed") from None
        raise KeysError("arg", "HPKE refused the recipient key or the PSK") from None
    return header + bytes(enc) + bytes(ct)


def unwrap(with_, data):
    """Unwrap a container -> ``(key, WrappedInfo)``. ``KeysError("auth")`` if the key is wrong
    or anything in the container was changed; nothing is returned in that case."""
    if not isinstance(with_, UnwrapWith):
        raise KeysError("arg", "UnwrapWith expected")
    info = wrapped_parse(data)
    if info.method == METHOD_KWP:
        from .. import aead
        if with_.kek is None or with_.sk is not None or with_.psk is not None:
            raise _auth()  # the container is not of the kind the caller holds keys for
        kek = _b(with_.kek, "kek", KEKBYTES, KEKBYTES)
        try:
            pt = bytes(aead.aead_aes_kwp_unwrap(kek, info.ct))
        except NcError:
            raise _auth() from None
        if len(pt) <= BINDBYTES or not ct_eq(pt[:BINDBYTES], _sha384(info.header)):
            raise _auth()
        key = pt[BINDBYTES:]
    else:
        hpke = _hpke()
        want_psk = info.method == METHOD_HPKE_PSK
        if with_.sk is None or with_.kek is not None or (with_.psk is not None) != want_psk:
            raise _auth()
        sk = _b(with_.sk, "sk")
        try:
            if want_psk:
                if with_.psk_id is None:
                    raise _auth()
                key = hpke.hpke_open_psk(info.suite, info.enc, sk, info.header, info.header, info.ct,
                                         _b(with_.psk, "psk"), _b(with_.psk_id, "psk_id"))
            else:
                key = hpke.hpke_open(info.suite, info.enc, sk, info.header, info.header, info.ct)
        except hpke.HpkeError:
            raise _auth() from None
        key = bytes(key)
    if not 1 <= len(key) <= MAX_KEYBYTES:
        raise _auth()
    try:
        _check_payload(info.key_alg, info.key_form, key)
    except KeysError:
        raise KeysError("format", "the wrapped octets are not what the header says") from None
    return key, info


def rewrap(with_, to, data):
    """Unwrap a container and wrap the key again for ``to`` -> new container. Algorithm, form
    and key identifier are kept; the recipient identifier is the one of ``to``."""
    key, info = unwrap(with_, data)
    return wrap(to, key, info.key_alg, info.key_form, info.key_id)


def kwp_wrap(kek, key):
    """Plain AES-256-KWP (SP 800-38F / RFC 5649) of ``key`` under the 32-byte ``kek``: the
    interoperable primitive, without container and without any bound metadata."""
    from .. import aead
    return bytes(aead.aead_aes_kwp_wrap(_b(kek, "kek", KEKBYTES, KEKBYTES), _b(key, "key", 1, MAX_KEYBYTES)))


def kwp_unwrap(kek, ct):
    """Inverse of ``kwp_wrap``; ``KeysError("auth")`` if the integrity check fails."""
    from .. import aead
    ct = _b(ct, "ciphertext", 16, MAX_KEYBYTES + 16)
    kek = _b(kek, "kek", KEKBYTES, KEKBYTES)
    try:
        return bytes(aead.aead_aes_kwp_unwrap(kek, ct))
    except NcError:
        raise _auth() from None


def to_pem(container):
    """PEM armour with the label ``NEWCIPHERS WRAPPED KEY`` (not a standard label)."""
    wrapped_parse(container)
    return pem.encode(PEM_WRAPPED, container)


def from_pem(text):
    """Container octets of a ``NEWCIPHERS WRAPPED KEY`` PEM block (structure checked)."""
    data = pem.decode(PEM_WRAPPED, text)
    wrapped_parse(data)
    return data
