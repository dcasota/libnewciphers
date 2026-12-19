"""SubjectPublicKeyInfo (RFC 5280), PKCS#8 / OneAsymmetricKey (RFC 5958) with the key formats of
RFC 9935 (ML-KEM), RFC 9881 (ML-DSA), RFC 9909 (SLH-DSA) and RFC 8410 (X25519, Ed25519), and the
library's own raw container."""

from collections import namedtuple

from . import der
from .alg import SKFMT_CURVE, SKFMT_NONE, SKFMT_RAW, SKFMT_SEED_CHOICE, alg_from_oid, alg_info
from .errors import KeysError

# forms of a private key
SEED, EXPANDED, BOTH, RAW = "seed", "expanded", "both", "raw"

SpkiRaw = namedtuple("SpkiRaw", "oid params key unused_bits")
SpkiRaw.__doc__ = """SubjectPublicKeyInfo of any algorithm: OID content octets, the complete
parameters element or None, the BIT STRING data octets and its unused bits."""

Pkcs8Raw = namedtuple("Pkcs8Raw", "version oid params private_key attributes public_key")
Pkcs8Raw.__doc__ = """OneAsymmetricKey of any algorithm: version (0 or 1), OID content octets,
the complete parameters element or None, the content of the privateKey OCTET STRING, the content
of the attributes field or None, the public key octets or None."""


class PrivateKey(namedtuple("PrivateKey", "alg form seed key public has_attributes")):
    """A private key: algorithm, form (``SEED``, ``EXPANDED``, ``BOTH`` for ML-KEM and ML-DSA,
    ``RAW`` for SLH-DSA, X25519 and Ed25519), the seed and/or the key in the library's format, and the
    optional public key of OneAsymmetricKey v2. Neither the encoder nor the decoder checks that
    seed, key and public key belong together: see ``newciphers.keys.check``."""

    __slots__ = ()

    def __new__(cls, alg, form, seed=None, key=None, public=None, has_attributes=False):
        return super().__new__(cls, alg, form, seed, key, public, has_attributes)

    def __repr__(self):  # never print key material
        return "PrivateKey(alg=%r, form=%r)" % (self.alg, self.form)


def _std_alg(alg):
    a = alg_info(alg)
    if a is None:
        raise KeysError("arg", "unknown algorithm")
    if a.oid is None or a.sk_format == SKFMT_NONE:
        raise KeysError("unsupported", "%s has no standard encoding" % a.name)
    return a


def _algid(a):
    return der.tlv(der.SEQUENCE, der.tlv(der.OID, a.oid))


def _parse_algid(val):
    r = der.Reader(val)
    oid = r.expect(der.OID)
    der.check_oid(oid)
    if r.at_end():
        return oid, None
    start = r.pos
    r.read()
    if not r.at_end():
        raise KeysError("format", "malformed AlgorithmIdentifier")
    params = val[start:]
    der.check_tree(params)
    return oid, params


def _bytes(x, what):
    if not isinstance(x, (bytes, bytearray, memoryview)):
        raise KeysError("arg", "%s must be bytes" % what)
    return bytes(x)


# ---- SubjectPublicKeyInfo ----

def spki_parse(data):
    """Structure of a SubjectPublicKeyInfo of any algorithm -> ``SpkiRaw``."""
    top = der.Reader(_bytes(data, "der"))
    seq = top.expect(der.SEQUENCE)
    if not top.at_end():
        raise KeysError("format", "trailing data")
    r = der.Reader(seq)
    oid, params = _parse_algid(r.expect(der.SEQUENCE))
    key, unused = der.get_bits(r.expect(der.BIT_STRING))
    if not r.at_end():
        raise KeysError("format", "unknown field")
    return SpkiRaw(oid, params, key, unused)


def spki_encode(alg, pk):
    """SubjectPublicKeyInfo of a public key (parameters absent, raw key in the BIT STRING)."""
    a = _std_alg(alg)
    pk = _bytes(pk, "pk")
    if len(pk) != a.pk_len:
        raise KeysError("length", "wrong public key length")
    return der.tlv(der.SEQUENCE, _algid(a) + der.tlv(der.BIT_STRING, b"\x00" + pk))


def spki_decode(data):
    """``(alg, pk)`` of a SubjectPublicKeyInfo of a known algorithm: absent parameters, no
    unused bits, exact key length. The key itself is not validated."""
    raw = spki_parse(data)
    alg = alg_from_oid(raw.oid)
    if alg is None:
        raise KeysError("unsupported", "unknown object identifier")
    a = _std_alg(alg)
    if raw.params is not None or raw.unused_bits != 0:
        raise KeysError("format", "parameters must be absent")
    if len(raw.key) != a.pk_len:
        raise KeysError("length", "wrong public key length")
    return alg, raw.key


# ---- PKCS#8 / OneAsymmetricKey ----

def pkcs8_parse(data):
    """Structure of a OneAsymmetricKey of any algorithm -> ``Pkcs8Raw``. Enforces: version 0
    or 1; version 1 if and only if publicKey is present (RFC 5958 section 2); attributes, if
    present, are well-formed DER; nothing after the last known field."""
    top = der.Reader(_bytes(data, "der"))
    seq = top.expect(der.SEQUENCE)
    if not top.at_end():
        raise KeysError("format", "trailing data")
    r = der.Reader(seq)
    version = der.get_uint(r.expect(der.INTEGER))
    if version > 1:
        raise KeysError("format", "unknown version")
    oid, params = _parse_algid(r.expect(der.SEQUENCE))
    private_key = r.expect(der.OCTET_STRING)
    attributes = public_key = None
    if not r.at_end():
        cur = r.read()
        if cur[0] == der.ctx_cons(0):
            der.check_tree(cur[1])
            attributes = cur[1]
            cur = None if r.at_end() else r.read()
        if cur is not None and cur[0] == der.ctx(1):
            public_key, unused = der.get_bits(cur[1])
            if unused != 0:
                raise KeysError("format", "publicKey with unused bits")
            cur = None
        if cur is not None or not r.at_end():
            raise KeysError("format", "unknown field")
    if (version == 1) != (public_key is not None):
        raise KeysError("format", "version does not match the presence of publicKey")
    return Pkcs8Raw(version, oid, params, private_key, attributes, public_key)


def pkcs8_encode(key):
    """OneAsymmetricKey of a ``PrivateKey``: version 0 without public key, version 1 with it."""
    if not isinstance(key, PrivateKey):
        raise KeysError("arg", "PrivateKey expected")
    a = _std_alg(key.alg)
    choice = a.sk_format == SKFMT_SEED_CHOICE
    if key.form not in ((SEED, EXPANDED, BOTH) if choice else (RAW,)):
        raise KeysError("arg", "form does not fit the algorithm")
    need_seed = key.form in (SEED, BOTH)
    need_key = key.form != SEED
    if (key.seed is not None) != need_seed or (key.key is not None) != need_key or key.has_attributes:
        raise KeysError("arg", "inconsistent key description")
    seed = _bytes(key.seed, "seed") if need_seed else b""
    sk = _bytes(key.key, "key") if need_key else b""
    pub = _bytes(key.public, "public") if key.public is not None else None
    if (need_seed and len(seed) != a.seed_len) or (need_key and len(sk) != a.sk_len) \
            or (pub is not None and len(pub) != a.pk_len):
        raise KeysError("length", "wrong key length")
    if key.form == SEED:
        inner = der.tlv(der.ctx(0), seed)
    elif key.form == EXPANDED:
        inner = der.tlv(der.OCTET_STRING, sk)
    elif key.form == BOTH:
        inner = der.tlv(der.SEQUENCE, der.tlv(der.OCTET_STRING, seed) + der.tlv(der.OCTET_STRING, sk))
    elif a.sk_format == SKFMT_CURVE:
        inner = der.tlv(der.OCTET_STRING, sk)
    else:
        inner = sk
    body = bytes([der.INTEGER, 1, 1 if pub is not None else 0]) + _algid(a) + der.tlv(der.OCTET_STRING, inner)
    if pub is not None:
        body += der.tlv(der.ctx(1), b"\x00" + pub)
    return der.tlv(der.SEQUENCE, body)


def pkcs8_decode(data):
    """``PrivateKey`` of a OneAsymmetricKey of a known algorithm: absent parameters and exactly
    the private-key structure of the RFC for that algorithm (the CHOICE alternative is selected
    by the tag: 0x80 seed, 0x04 expandedKey, 0x30 both; all lengths exact)."""
    raw = pkcs8_parse(data)
    alg = alg_from_oid(raw.oid)
    if alg is None:
        raise KeysError("unsupported", "unknown object identifier")
    a = _std_alg(alg)
    if raw.params is not None:
        raise KeysError("format", "parameters must be absent")
    if raw.public_key is not None and len(raw.public_key) != a.pk_len:
        raise KeysError("length", "wrong public key length")
    attrs = raw.attributes is not None

    def exact(v, n):
        if len(v) != n:
            raise KeysError("length", "wrong private key length")
        return v

    if a.sk_format == SKFMT_RAW:
        return PrivateKey(alg, RAW, None, exact(raw.private_key, a.sk_len), raw.public_key, attrs)
    r = der.Reader(raw.private_key)
    tag, v = r.read()
    if not r.at_end():
        raise KeysError("format", "trailing data in privateKey")
    if a.sk_format == SKFMT_CURVE:
        if tag != der.OCTET_STRING:
            raise KeysError("format", "CurvePrivateKey expected")
        return PrivateKey(alg, RAW, None, exact(v, a.sk_len), raw.public_key, attrs)
    if tag == der.ctx(0):
        return PrivateKey(alg, SEED, exact(v, a.seed_len), None, raw.public_key, attrs)
    if tag == der.OCTET_STRING:
        return PrivateKey(alg, EXPANDED, None, exact(v, a.sk_len), raw.public_key, attrs)
    if tag == der.SEQUENCE:
        s = der.Reader(v)
        seed = s.expect(der.OCTET_STRING)
        sk = s.expect(der.OCTET_STRING)
        if not s.at_end():
            raise KeysError("format", "trailing data in 'both'")
        return PrivateKey(alg, BOTH, exact(seed, a.seed_len), exact(sk, a.sk_len), raw.public_key, attrs)
    raise KeysError("format", "unknown private-key alternative")


# ---- raw container (NOT a standard) ----

RAW_HEADERBYTES = 12
_RAW_MAGIC = b"NCRK"


def _raw_len_ok(a, is_private, n):
    if not is_private:
        return n == a.pk_len
    return n == a.sk_len or (a.seed_len != 0 and n == a.seed_len)


def raw_encode(alg, is_private, key):
    """The library's own raw container (other software does not read it):
    ``"NCRK" | 0x01 | type (1 public, 2 private) | algorithm id (u16 BE) | length (u32 BE) | key``.
    Usable for every algorithm; private keys of ML-KEM / ML-DSA may be the expanded key or the
    seed (the length tells which)."""
    a = alg_info(alg)
    if a is None or not isinstance(is_private, bool):
        raise KeysError("arg", "invalid argument")
    key = _bytes(key, "key")
    if len(key) == 0 or len(key) > 0xFFFFFFFF or not _raw_len_ok(a, is_private, len(key)):
        raise KeysError("length", "wrong key length")
    return (_RAW_MAGIC + bytes([1, 2 if is_private else 1]) + int(a.alg).to_bytes(2, "big")
            + len(key).to_bytes(4, "big") + key)


def raw_decode(data):
    """``(alg, is_private, key)`` of a raw container."""
    data = _bytes(data, "data")
    if len(data) < RAW_HEADERBYTES or data[:4] != _RAW_MAGIC or data[4] != 1 or data[5] not in (1, 2):
        raise KeysError("format", "not a raw key container")
    is_private = data[5] == 2
    a = alg_info(int.from_bytes(data[6:8], "big"))
    if a is None:
        raise KeysError("unsupported", "unknown algorithm identifier")
    key = data[RAW_HEADERBYTES:]
    if int.from_bytes(data[8:12], "big") != len(key):
        raise KeysError("format", "truncated or trailing data")
    if not _raw_len_ok(a, is_private, len(key)):
        raise KeysError("length", "wrong key length")
    return a.alg, is_private, key
